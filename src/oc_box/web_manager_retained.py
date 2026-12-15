"""Explicit retained workspace ownership for the internal Studio foreground."""

from contextvars import Context
from dataclasses import dataclass
import os
import re
import socket
import stat
from threading import current_thread, main_thread

if __package__:
    from . import web_manager_foreground as foreground
    from . import (
        web_studio_compat,
        web_studio_guest_owner as guest,
        workspace_service as service,
    )
    from .web_guest_worker_drain import DrainReview
else:
    import web_manager_foreground as foreground
    import web_studio_compat
    import web_studio_guest_owner as guest
    import workspace_service as service
    from web_guest_worker_drain import DrainReview


# One exact main-foreground scope per process. Keeping a process root prevents
# generator finalization from closing the original lock on an abandoned result.
_active = None
_UNREVIEWED = object()


class ScopeError(ValueError):
    def __init__(self):
        super().__init__(
            "Studio requires an explicit retained foreground workspace scope."
        )


@dataclass(frozen=True, slots=True)
class Release:
    verdict: DrainReview
    detail: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Published:
    proof: guest.GuestOwnerProof
    child: object
    stdin: object
    stdout: object
    connection: dict
    listener: socket.socket
    socket_stamp: tuple
    address_stamp: tuple
    thread: object


def _fresh(owner):
    return (
        owner._guest_proof is None
        and owner.child is None
        and owner.listener is None
        and not owner.bound
        and not owner.ready
        and not owner.closing
        and not hasattr(owner, "errors")
        and not hasattr(owner, "token")
    )


def _address_stamp(address):
    info = address.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        raise ScopeError()
    return info.st_dev, info.st_ino


class _RetainedStudio:
    def __init__(self, owner):
        self.owner = owner
        self._path, self._address = owner.path, owner.address
        self._context = Context()
        self._foreground = current_thread()
        self._lock_context = self._held = self._stamp = None
        self._published = None
        self._resident_requested = False
        self._resident_producer = self._resident_owner = self._resident_launch = None
        self._passive_requested = False
        self._passive_generation = None
        self._installed_resources = None
        self._release = None
        self._shutting_down = False

    def _acquire(self):
        # Do not put this manager in an ExitStack or a finally block.
        self._lock_context = self.owner.box.workspace_lock(self._path)
        self._lock_context.__enter__()
        self._held = service.LIFECYCLE_LOCK.get()
        self._stamp = guest._lock_stamp(self._path, self._held[1])
        self._require_held()

    def _require_held(self):
        if (
            _active is not self
            or self.owner._retained_studio is not self
            or current_thread() is not self._foreground
            or self.owner.path != self._path
            or self.owner.address != self._address
            or type(self._held) is not tuple
            or self._held[0] != self._path
            or service.LIFECYCLE_LOCK.get() is not self._held
            or self.owner.box.runtime_safeguard.current() is not None
        ):
            raise ScopeError()
        try:
            if guest._lock_stamp(self._path, self._held[1]) != self._stamp:
                raise ScopeError()
        except (OSError, ValueError):
            raise ScopeError() from None

    def _outside(self):
        if (
            _active is not self
            or current_thread() is not self._foreground
            or service.LIFECYCLE_LOCK.get() is not None
            or service.live_connection() is not None
            or self.owner.box.runtime_safeguard.current() is not None
        ):
            raise ScopeError()

    def in_foreground(self, action):
        """Run trusted host preparation in this retained context, not a with-scope.

        This seam does not start an owner. A future owning caller can use the
        original owner here, but must not supply ordinary ExitStack teardown.
        """
        self._outside()
        if self._release is not None or not callable(action):
            raise ScopeError()

        def held():
            self._require_held()
            return action(self.owner)

        return self._context.run(held)

    def launch(self, *, mode, capabilities):
        """Run the existing browser foreground; its return never releases ownership."""

        def serve(owner):
            proof = owner._guest_proof
            if not self._may_launch(proof):
                raise ScopeError()
            return foreground.launch(proof, mode=mode, capabilities=capabilities)

        return self.in_foreground(serve)

    def start_prepared_native(
        self, *, deadline, approved_init=None, generation=None, terminal_root=None
    ):
        """Start the one prepared resident under this retained workspace lock.

        This path does not enter the ordinary Owner, publish a Unix controller
        or install an exit callback. Preserve the producer before any possible
        spawn. The caller still needs separately verified native ingress and
        retirement before this can be used as an installed browser route.
        """
        if __package__:
            from .web_studio_guest_resident_producer import ResidentOwnerProducer
        else:
            from web_studio_guest_resident_producer import ResidentOwnerProducer

        def start(owner):
            if (
                self._resident_requested
                or self._published is not None
                or not _fresh(owner)
                or generation is not self._passive_generation
                or (self._passive_requested and generation is None)
                or (terminal_root is not None and generation is None)
            ):
                raise ScopeError()
            self._resident_requested = True
            if generation is None:
                proof = guest.GuestOwnerProof(owner, owner._guest_stop_token)
            else:
                if __package__:
                    from . import web_studio_installed as installed
                else:
                    import web_studio_installed as installed

                installed.verify_passive_generation(
                    owner, generation, approved_init, deadline=deadline
                )
                proof = guest.GuestOwnerProof(
                    owner,
                    owner._guest_stop_token,
                    engine=generation.prefix,
                    engine_env=dict(generation.environment),
                    running=(generation.container_id, generation.started_at),
                    deadline=deadline,
                )
            self._resident_producer = ResidentOwnerProducer(proof)
            self._resident_owner = self._resident_producer.start_prepared(
                deadline=deadline,
                require_graceful_stop=True,
                approved_init=approved_init,
                **(
                    {
                        "startup": generation.reservation,
                        "boot_mounts": generation.mounts,
                        "boot_home": generation.home,
                        "boot_init": generation.held_init,
                        **(
                            {
                                "boot_measured": generation.measured_oci,
                                "boot_crun_root": generation.crun_root,
                            }
                            if generation.measured_oci is not None
                            else {}
                        ),
                        **(
                            {"terminal_root": terminal_root}
                            if terminal_root is not None
                            else {}
                        ),
                        **(
                            {"native_send_review": generation.native_send_review}
                            if generation.native_send_review is not None
                            else {}
                        ),
                    }
                    if generation is not None
                    else {}
                ),
            )
            return self._resident_owner

        return self.in_foreground(start)

    def boot_passive(
        self,
        *,
        prefix,
        environment,
        approved_init,
        deadline,
        native_send_review=None,
        measure_oci=False,
    ):
        """Retain the exact pre-spawn engine and generation handoff, once."""
        if __package__:
            from . import web_studio_installed as installed
        else:
            import web_studio_installed as installed

        def boot(owner):
            if self._passive_requested or self._resident_requested or not _fresh(owner):
                raise ScopeError()
            self._passive_requested = True
            self._passive_generation = installed.start_passive(
                owner.box,
                owner.path,
                owner.data,
                stop_token=owner._guest_stop_token,
                prefix=prefix,
                environment=environment,
                approved_init=approved_init,
                resources=self._installed_resources,
                deadline=deadline,
                native_send_review=native_send_review,
                measure_oci=measure_oci,
            )
            return self._passive_generation

        return self.in_foreground(boot)

    def launch_prepared_native(self, *, mode, capabilities, selected_root):
        """Serve the same-tab manager and native view from the prepared owner."""
        return self.in_foreground(
            lambda _: foreground.launch_resident(
                self._resident_owner,
                mode=mode,
                capabilities=capabilities,
                selected_root=selected_root,
            )
        )

    def pending_prepared_terminal_shutdown(self):
        """Observe the terminal-only closure within the original retained scope."""
        return self.in_foreground(
            lambda _: (
                self._original_resident_launch()._workspace_terminal_stop_pending()
            )
        )

    def checked_prepared_history(self, *, deadline, terminal_pending=None):
        """Join the original browser closure to the original prepared pipe."""

        def check(_):
            return self._original_resident_launch().checked_resident_history(
                deadline=deadline, terminal_pending=terminal_pending
            )

        return self.in_foreground(check)

    def archive_prepared_history(self, checked, *, deadline):
        """Verify host readback and publish the checkpoint; do not retire."""
        if __package__:
            from . import web_studio_guest_host_history as history
        else:
            import web_studio_guest_host_history as history

        return self.in_foreground(
            lambda _: history.archive(
                self._original_resident_launch(), checked, deadline=deadline
            )
        )

    def keep_prepared_workspace_history(self, checked, *, deadline):
        """Verify the original workspace store without opening a host archive."""

        def keep(_):
            launch = self._original_resident_launch()
            return launch.owner.custody.keep_workspace_history(
                checked, foreground=launch, deadline=deadline
            )

        return self.in_foreground(keep)

    def retire_prepared_native(self, receipt, *, deadline):
        """Consume the exact final grant/reap protocol; keep the lifecycle lock."""

        def retire(_):
            launch = self._original_resident_launch()
            return launch.owner.custody.retire_prepared(
                receipt, foreground=launch, deadline=deadline
            )

        return self.in_foreground(retire)

    def finish_prepared_native(self, receipt, *, deadline):
        """Stop the positively reaped original and release only on exact proof."""
        global _active
        if self._release is not None:
            return self._release
        self._outside()
        self._release = Release(DrainReview.UNCONFIRMED, "resident-stop-unconfirmed")

        def finish():
            if __package__:
                from . import web_studio_guest_passive_stop as passive
            else:
                import web_studio_guest_passive_stop as passive

            launch = self._original_resident_launch()
            owner, producer = launch.owner, self._resident_producer
            custody = owner.custody
            if (
                owner._producer is not producer
                or producer._custody is not custody
                or producer._run is not owner.run
            ):
                return self._release
            stopped = passive.stop_and_release(
                launch, owner.run._ticket, history_receipt=receipt, deadline=deadline
            )
            if stopped is passive.Result.INTERRUPTED:
                raise KeyboardInterrupt
            if stopped is not passive.Result.RELEASE_AUTHORIZED:
                return self._release

            # Only the returned process-local authorization permits releasing
            # these already reaped resources. Disk receipts grant nothing.
            self._require_held()
            custody._input.close()
            custody._output.close()
            os.close(custody.pidfd)
            producer._prepared_resources.close()
            if not (custody._input.closed and custody._output.closed):
                return Release(DrainReview.UNCONFIRMED, "resident-handles-unconfirmed")
            return self._unlock_verified()

        try:
            self._release = self._context.run(finish)
        except KeyboardInterrupt:
            raise
        except Exception:
            return self._release
        if self._release.verdict is DrainReview.VERIFIED:
            self.owner._retained_studio = None
            _active = None
        return self._release

    def _original_resident_launch(self):
        self._require_held()
        launch = self._resident_launch
        if (
            type(launch) is not foreground._ForegroundLaunch
            or launch.owner is not self._resident_owner
        ):
            raise ScopeError()
        return launch

    def _may_launch_resident(self, resident):
        self._require_held()
        return (
            self._release is None
            and self._resident_requested
            and self._resident_owner is resident
            and self._resident_producer is resident._producer
            and self._resident_launch is None
            and self._published is None
            and resident.owner is self.owner
        )

    def _may_launch(self, proof):
        self._require_held()
        pinned = self._published
        return (
            self._release is None
            and not self._resident_requested
            and pinned is not None
            and pinned.proof is proof
            and self.owner.ready
            and not self.owner.closing
            and self._matching_owner(pinned)
        )

    def _pin_publication(self, owner):
        self._require_held()
        if owner is not self.owner:
            raise ScopeError()
        if self._published is not None:
            if not self._matching_owner(self._published):
                raise ScopeError()
            return
        proof, listener = owner._guest_proof, owner.listener
        if (
            type(proof) is not guest.GuestOwnerProof
            or proof.owner is not owner
            or not proof._in_original_scope()
            or (proof._lock_fd, proof._lock_identity) != self._stamp
            or owner.child is not proof._child
            or owner.child is None
            or owner.child.stdin is None
            or owner.child.stdin.closed
            or owner.child.stdout is None
            or owner.child.stdout.closed
            or owner.connection is not proof._connection
            or service.live_connection() is not owner.connection
            or not owner.bound
            or type(listener) is not socket.socket
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN)
            != socket.AF_UNIX
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            != socket.SOCK_STREAM
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            or listener.get_inheritable()
            or listener.getsockname() != str(self._address)
            or not owner.thread.is_alive()
        ):
            raise ScopeError()
        self._published = _Published(
            proof,
            owner.child,
            owner.child.stdin,
            owner.child.stdout,
            owner.connection,
            listener,
            service._gateway_socket_identity(listener),
            _address_stamp(self._address),
            owner.thread,
        )

    def _matching_owner(self, pinned):
        owner = self.owner
        return (
            owner._guest_proof is pinned.proof
            and owner.child is pinned.child
            and pinned.child.stdin is pinned.stdin
            and not pinned.stdin.closed
            and pinned.child.stdout is pinned.stdout
            and not pinned.stdout.closed
            and owner.connection is pinned.connection
            and service.live_connection() is pinned.connection
            and owner.thread is pinned.thread
            and owner.listener is pinned.listener
            and service._gateway_socket_identity(pinned.listener) == pinned.socket_stamp
            and _address_stamp(self._address) == pinned.address_stamp
        )

    def _may_shutdown(self, owner, token):
        if not (token is self and self._shutting_down and owner is self.owner):
            return False
        self._require_held()
        return self._published is not None and self._matching_owner(self._published)

    def _retire_controller(self):
        pinned = self._published
        if not self._may_shutdown(
            self.owner, self
        ) or not service._close_exact_gateway_socket(
            pinned.listener, pinned.socket_stamp
        ):
            raise ScopeError()
        pinned.thread.join(timeout=2)
        if (
            pinned.thread.is_alive()
            or _address_stamp(self._address) != pinned.address_stamp
        ):
            raise ScopeError()
        self._address.unlink()
        try:
            self._address.lstat()
        except FileNotFoundError:
            return
        raise ScopeError()

    def _retire(self):
        self._require_held()
        owner, pinned = self.owner, self._published
        if self._passive_requested:
            return Release(DrainReview.UNCONFIRMED, "resident-retirement-required")
        resident = self._resident_producer
        if resident is not None and (
            resident._attempted
            or resident._run is not None
            or resident.retained_exec is not None
        ):
            # The resident has no legacy Owner child or controller. The
            # ordinary release cannot decide that its store or worker is safe.
            return Release(DrainReview.UNCONFIRMED, "resident-retirement-required")
        if pinned is None:
            if not _fresh(owner):
                return Release(DrainReview.UNCONFIRMED, "owner-publication-unconfirmed")
        else:
            launch = pinned.proof._foreground_studio
            if launch is not None:
                if (
                    type(launch) is not foreground._ForegroundLaunch
                    or launch.owner is not pinned.proof
                ):
                    return Release(DrainReview.UNCONFIRMED, "browser-launch-changed")
                verdict = launch.retire()
                if verdict is not DrainReview.VERIFIED:
                    return Release(verdict, "browser-drain")
            with owner.condition:
                if owner.closing or not self._matching_owner(pinned):
                    return Release(DrainReview.UNCONFIRMED, "original-owner-changed")
                if type(owner.clients) is not int or owner.clients < 0:
                    return Release(
                        DrainReview.UNCONFIRMED, "original-owner-clients-unverified"
                    )
                if owner.clients:
                    return Release(DrainReview.WAITING, "original-owner-clients")
                owner.closing = True  # No new native control lease beyond this point.
            self._shutting_down = True
            try:
                owner.shutdown(
                    _studio_scope=self
                )  # Only the existing no-force guest reap.
            finally:
                self._shutting_down = False
            if (
                type(pinned.child.returncode) is not int
                or pinned.child.returncode != 0
                or not pinned.stdin.closed
                or not pinned.stdout.closed
                or pinned.listener.fileno() >= 0
                or pinned.thread.is_alive()
                or service.live_connection() is not None
            ):
                return Release(DrainReview.UNCONFIRMED, "owner-retirement-unconfirmed")

        return self._unlock_verified()

    def _unlock_verified(self):
        # Child/transport evidence is independent from the final exact unlock.
        self._require_held()
        self._lock_context.__exit__(None, None, None)
        if service.LIFECYCLE_LOCK.get() is not None or not self._held[1].closed:
            return Release(DrainReview.UNCONFIRMED, "lock-release-unconfirmed")
        return Release(DrainReview.VERIFIED, "released")

    def release(self):
        """Explicit bounded retirement; only a known pending stage can be retried."""
        global _active
        if self._release is not None and self._release.verdict is DrainReview.VERIFIED:
            return self._release
        self._outside()
        if (
            self._release is not None
            and self._release.verdict is DrainReview.UNCONFIRMED
        ):
            return self._release
        self._release = Release(
            DrainReview.UNCONFIRMED, "retirement-interrupted-or-failed"
        )
        try:
            self._release = self._context.run(self._retire)
        except (KeyboardInterrupt, Exception):
            return self._release
        if self._release.verdict is DrainReview.VERIFIED:
            self.owner._retained_studio = None
            _active = None
        return self._release


def prepare(owner, *, capture_stop=False, reviewed_stop=_UNREVIEWED):
    """Retain the real lock before a compatible guest owner starts. No startup."""
    global _active
    if (
        _active is not None
        or type(capture_stop) is not bool
        or (
            (
                reviewed_stop is not None
                and (
                    type(reviewed_stop) is not str
                    or re.fullmatch(r"[a-f0-9]{64}", reviewed_stop) is None
                )
            )
            if capture_stop
            else reviewed_stop is not _UNREVIEWED
        )
        or current_thread() is not main_thread()
        or not guest._regular_host()
        or type(owner) is not service.Owner
        or not _fresh(owner)
        or owner._retained_studio is not None
        or (
            owner._guest_stop_token is not None
            if capture_stop
            else (
                type(owner._guest_stop_token) is not str
                or re.fullmatch(r"[a-f0-9]{64}", owner._guest_stop_token) is None
            )
        )
        or owner._named_stop_token is not None
        or not web_studio_compat.is_supported_studio_version(
            owner.data.get("opencode_version")
        )
        or owner.data.get("ready") is not True
        or owner.data.get("podman_args")
        or owner.data.get("devices")
        or service.LIFECYCLE_LOCK.get() is not None
        or service.live_connection() is not None
        or owner.box.runtime_safeguard.current() is not None
    ):
        raise ScopeError()
    scope = _active = _RetainedStudio(owner)
    owner._retained_studio = scope
    try:

        def acquire():
            scope._acquire()
            if capture_stop:
                if __package__:
                    from . import workspace_control
                else:
                    import workspace_control

                selected, data = owner.box.find_workspace(owner.data["project"])
                if selected != owner.path or data != owner.data:
                    raise ScopeError()
                owner._guest_stop_token = workspace_control.capture_reviewed(
                    owner.path, reviewed_stop
                )

        scope._context.run(acquire)
    except (KeyboardInterrupt, Exception):
        if scope._context.get(service.LIFECYCLE_LOCK) is not None:
            scope._release = Release(
                DrainReview.UNCONFIRMED, "lock-acquisition-unconfirmed"
            )
            return scope
        owner._retained_studio = None
        _active = None
        raise ScopeError() from None
    return scope
