"""Foreground-reviewed terminal client for the original private resident.

The resident ingress supplies the real native witness and the original
document's spent proof on one accepted manager stream. No ordinary owner
control, native credential publication, discovery, restart or shell fallback.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import secrets
from threading import Lock, current_thread
from time import monotonic
from typing import Callable

if __package__:
    from . import session_terminal, tui_backend, workspace_control
    from . import web_guest_worker_drain as workers
    from . import web_manager_access as access, web_manager_terminal_browser as wire
    from . import web_manager_terminal_frames as frames
    from . import web_manager_terminal_stream as streams
    from .web_studio_guest_durable_fence import RunningGuest
    from .web_studio_guest_owner import GuestOwnerIdentity
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import session_terminal
    import tui_backend
    import workspace_control
    import web_guest_worker_drain as workers
    import web_manager_access as access
    import web_manager_terminal_browser as wire
    import web_manager_terminal_frames as frames
    import web_manager_terminal_stream as streams
    from web_studio_guest_durable_fence import RunningGuest
    from web_studio_guest_owner import GuestOwnerIdentity
    from web_studio_guest_resident_producer import HeldResidentOwner


_SESSION = re.compile(r"ses[A-Za-z0-9_-]{1,200}")
_PTY = re.compile(r"pty[A-Za-z0-9_-]{1,200}")
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_PASSWORD = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_ENDPOINT = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")
_REVIEW_SECONDS = 60
_START_SECONDS = 3
_SOURCE_LIMIT = 64 * 1024
_PYTHON = "/usr/bin/python3"
_ISOLATED = ("-I", "-S", "-B")
_PRIVATE_ENV = (
    "import os,sys; p=os.environ['OPENCODE_PASSWORD']; "
    "os.execve('/usr/bin/python3',sys.argv[1:],"
    "{'OPENCODE_PASSWORD':p, 'TERM':'xterm-256color', 'LANG':'C.UTF-8'})"
)


class ResidentTerminalError(ValueError):
    def __init__(self):
        super().__init__("The reviewed resident terminal could not be verified.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativeTerminal:
    """Verified native session location and an exact running PTY."""

    identity: GuestOwnerIdentity
    session_id: str
    pty_id: str
    directory: str
    pty_pid: int | None = None


def _same_terminal(original, observed):
    return (
        type(observed) is NativeTerminal
        and observed.identity is original.identity
        and observed.session_id == original.session_id
        and observed.pty_id == original.pty_id
        and observed.directory == original.directory
        and observed.pty_pid == original.pty_pid
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _EmptyTerminal:
    """Positive evidence of an empty native list and no current PTY."""

    identity: GuestOwnerIdentity
    session_id: str
    directory: str
    project: str


def _same_selection(original, observed):
    if type(original) is _EmptyTerminal:
        return (
            type(observed) is _EmptyTerminal
            and observed.identity is original.identity
            and observed.session_id == original.session_id
            and observed.directory == original.directory
            and observed.project == original.project
        )
    return _same_terminal(original, observed)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativeAttempt:
    """Nonsecret correlation for this remote client, not native evidence."""

    terminal: NativeTerminal
    attachment_id: str
    minted_project: str | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ResidentTerminalWitness:
    """Trusted, host-only interface implemented by the resident ingress.

    ``current(owner, *, deadline)`` returns the original identity only while
    the original native listener is currently proven. Must support bounded
    hot-path checks, never poll/reap the resident child or acquire admission.
    ``selected(owner, session_id, *, deadline)`` independently authenticates
    the same service and validates that session's working directory and current
    running PTY without creating or changing it.
    ``retired(owner, attempt, *, deadline)`` returns that exact attempt only
    after the original remote exec cannot attach/re-attach and its exact
    native attachment has retired. Missing/ambiguous observation is None,
    not success. Local exit, successful command dispatch, a different
    controller or missing metadata alone never provides this evidence. A caller
    explicitly selecting single_lifetime does not supply or use this witness.
    """

    owner: HeldResidentOwner
    current: Callable
    selected: Callable
    retired: Callable | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TerminalReview:
    scope: access.ResidentTerminalScope
    document: object
    project: str
    terminal: NativeTerminal | _EmptyTerminal
    single_lifetime: bool = False


def _selected(scope, witness, session_id, deadline):
    target = witness.selected(scope.owner, session_id, deadline=deadline)
    if (
        monotonic() >= deadline
        or type(target) is not NativeTerminal
        or target.identity is not scope.identity
        or target.session_id != session_id
        or type(target.pty_id) is not str
        or _PTY.fullmatch(target.pty_id) is None
        or type(target.directory) is not str
        or not 1 < len(target.directory) <= 1024
        or not target.directory.startswith("/")
        or not target.directory.isprintable()
        or str(PurePosixPath(target.directory)) != target.directory
        or target.directory != scope.owner.custody._scope.workdir
        or (
            target.pty_pid is not None
            and (type(target.pty_pid) is not int or not 0 < target.pty_pid <= 2**31 - 1)
        )
    ):
        raise ResidentTerminalError()
    return target


def _native_current(scope, witness, deadline):
    return (
        monotonic() < deadline
        and scope._pair_current()
        and witness.current(scope.owner, deadline=deadline) is scope.identity
        and scope._pair_current()
        and monotonic() < deadline
    )


def _command(scope, attempt):
    owner, identity = scope.owner, scope.identity
    plan = owner.custody._scope
    box = owner._producer._box
    environment = dict(plan.engine_environment)
    password = owner.ready.password
    endpoint = _ENDPOINT.fullmatch(identity.endpoint)
    if (
        environment != box.maintenance_host_env()
        or "OPENCODE_PASSWORD" in environment
        or type(password) is not str
        or _PASSWORD.fullmatch(password) is None
        or endpoint is None
        or int(endpoint[1]) > 65535
        or type(identity.native_pid) is not int
        or not 0 < identity.native_pid <= 2**31 - 1
    ):
        raise ResidentTerminalError()
    with Path(session_terminal.__file__).open("rb") as source:
        body = source.read(_SOURCE_LIMIT + 1)
    if not 0 < len(body) <= _SOURCE_LIMIT:
        raise ResidentTerminalError()
    environment["OPENCODE_PASSWORD"] = password
    terminal = attempt.terminal
    mode = (
        session_terminal.RESIDENT_ARGUMENT
        if attempt.minted_project is None
        else session_terminal.RESIDENT_MINTED_ARGUMENT
    )
    return box.ContainerCommand(
        [
            *owner._producer._engine(),
            "exec",
            "-i",
            "-t",
            "--workdir",
            terminal.directory,
            "--env",
            "OPENCODE_PASSWORD",
            identity.container_id,
            _PYTHON,
            *_ISOLATED,
            "-c",
            _PRIVATE_ENV,
            _PYTHON,
            *_ISOLATED,
            "-c",
            body.decode("utf-8"),
            identity.endpoint,
            terminal.session_id,
            terminal.directory,
            mode,
            terminal.pty_id,
            str(identity.native_pid),
            attempt.attachment_id,
            *(() if terminal.pty_pid is None else (str(terminal.pty_pid),)),
            *(() if attempt.minted_project is None else (attempt.minted_project,)),
        ],
        environment,
    )


class _PreparedTerminal:
    def __init__(self, review, witness, admission, observe_exchange, counted=None):
        self._review = review
        self._witness = witness
        self._admission = admission
        self._observe_exchange = observe_exchange
        self._counted = counted
        self._spent = Lock()
        self._created = None
        self._native_attempt = None
        self._native_exit = None

    def _create_first(self, create, *, deadline):
        reviewed = self._review.terminal
        scope, counted = self._review.scope, self._counted
        if (
            type(reviewed) is not _EmptyTerminal
            or counted is None
            or counted.dispatched
            or not counted.workers.current(counted.use)
            or not scope.owner._terminal_claim.locked()
        ):
            raise ResidentTerminalError()
        created = create(reviewed, deadline)
        if (
            not counted.dispatched
            or type(created) is not NativeTerminal
            or created.identity is not reviewed.identity
            or created.session_id != reviewed.session_id
            or created.directory != reviewed.directory
            or type(created.pty_id) is not str
            or _PTY.fullmatch(created.pty_id) is None
            or type(created.pty_pid) is not int
            or not 0 < created.pty_pid <= 2**31 - 1
        ):
            raise ResidentTerminalError()
        self._created = created
        return created

    @property
    def native_attempt(self) -> NativeAttempt | None:
        """Correlation latched before spawn; never a readiness or exit witness.

        A claimed review with no published attempt can still start. Inspect
        only once the original worker has actually ended for final accounting.
        """
        return self._native_attempt

    def pending_for_stop(self, *, owner, coordinator):
        """Observe this exact call after the accepted-worker census closed.

        The workspace-only caller must separately verify its listeners,
        acceptors, ingress, held owner and history. This does not authorize
        native settlement, an owner stop, or another terminal.
        """
        admission, scope = self._admission, self._review.scope
        attempt = self._native_attempt
        if (
            not admission.single_lifetime
            or type(attempt) is not NativeAttempt
            or owner is not scope.owner
            or coordinator is not scope.coordinator
            or current_thread() is not coordinator._foreground
            or coordinator._listening is not scope._listening
            or not coordinator._fenced.is_set()
            or not coordinator._owns()
            or owner.identity is not scope.identity
            or attempt.terminal.identity is not scope.identity
            or not owner._terminal_claim.locked()
            or not owner._control_withheld()
            or admission.workers is not coordinator._workers
        ):
            return None
        return admission.workers._terminal_after_local_drain(
            call=admission._claim, attempt=attempt, native_exit=self._native_exit
        )

    def verify_original_stop(
        self, pending, *, owner, coordinator, ticket, verify_stopped, deadline
    ):
        """Compose this pending call with the original stop's fixed verifier.

        Use inside the exact no-force stop pass's finalizer verifier, after
        TERM and init-exit checks. ``verify_stopped(ticket, pending, *, deadline)`` must
        independently verify the original stopped runtime on that pass and
        return the held run's target. The registry and terminal claim stay
        fenced; the caller must still commit final lifecycle evidence.
        """
        if (
            type(pending) is not workers._PendingTerminal
            or not callable(verify_stopped)
            or ticket is None
            or type(deadline) not in (int, float)
            or not monotonic() < deadline < float("inf")
            or self.pending_for_stop(owner=owner, coordinator=coordinator)
            is not pending
        ):
            raise ResidentTerminalError()
        identity = pending.attempt.terminal.identity
        run = owner.run
        target = run._target
        if (
            run._ticket is not ticket
            or run._identity is not identity
            or run._release_attempted is not True
            or type(target) is not RunningGuest
            or target.workspace_id != identity.workspace_id
            or target.container_id != identity.container_id
            or target.started_at != identity.started_at
            or target.generation != identity.generation
            or monotonic() >= deadline
            or verify_stopped(ticket, pending, deadline=deadline) is not target
            or owner.run is not run
            or run._target is not target
            or run._ticket is not ticket
            or run._identity is not identity
            or self.pending_for_stop(owner=owner, coordinator=coordinator)
            is not pending
            or monotonic() >= deadline
        ):
            raise ResidentTerminalError()
        return target

    def serve(self, *, rechecked=None):
        """Only on the original worker, while the spent proof is current.

        For the single-lifetime broker, ``rechecked`` is the same worker's
        fresh observation on the original metadata tunnel. The tunnel has
        retired; its counted terminal activity continues through this attach.
        """
        admission = self._admission
        scope, reviewed = self._review.scope, self._review.terminal
        minted = type(reviewed) is _EmptyTerminal
        target = self._created if minted else reviewed
        owner, coordinator = scope.owner, scope.coordinator
        use, site = admission.use, scope._listening.prelisten.manager
        witness = self._witness
        single_lifetime = admission.single_lifetime
        end = admission.approval.grant.expires_at
        attempt = issued = None
        closed = False

        def exact(deadline):
            return (
                coordinator._worker_current(site, use)
                and self._observe_exchange(
                    admission.document, use, admission.upgrade, deadline=deadline
                )
                is admission.document
                and _native_current(scope, witness, deadline)
                and coordinator._worker_current(site, use)
            )

        if not self._spent.acquire(blocking=False):
            raise ResidentTerminalError()
        try:
            if minted and (target is None or rechecked is not target):
                raise ResidentTerminalError()
            if rechecked is not None and (
                not single_lifetime
                or target.pty_pid is None
                or not _same_terminal(target, rechecked)
            ):
                raise ResidentTerminalError()
            if not exact(min(end, monotonic() + _START_SECONDS)):
                raise ResidentTerminalError()
        except BaseException:
            # The original worker has not entered the pump or tried to attach.
            if not single_lifetime:
                owner._terminal_claim.release()
            raise

        def observe(original, *, lease, deadline):
            if (
                original is admission
                and (lease is None or (lease is issued and not closed))
                and exact(deadline)
            ):
                return admission
            return None

        def close():
            nonlocal closed
            if closed:
                raise ResidentTerminalError()
            closed = True  # Local handle only; do not discharge native activity here.

        @contextmanager
        def spawn_guard():
            deadline = min(end, monotonic() + _START_SECONDS)
            path = owner._producer._path
            if self._native_attempt is not None or closed or not exact(deadline):
                raise ResidentTerminalError()
            with workspace_control.admission(
                path, timeout=max(0, deadline - monotonic())
            ):
                if (
                    not workspace_control.unchanged(path, owner.stop_token)
                    or not exact(deadline)
                    or not workspace_control.unchanged(path, owner.stop_token)
                    or monotonic() >= deadline
                ):
                    raise ResidentTerminalError()
                # Set before Popen: uncertainty is not non-admission.
                self._native_attempt = attempt
                yield

        def attach(workspace, session, *, existing_only):
            nonlocal issued, attempt
            deadline = min(end, monotonic() + _START_SECONDS)
            if (
                existing_only is not True
                or workspace != scope.workspace_id
                or session != target.session_id
                or issued is not None
                or not exact(deadline)
            ):
                raise ResidentTerminalError()
            latest = (
                _selected(scope, witness, session, deadline)
                if rechecked is None
                else rechecked
            )
            if not _same_terminal(target, latest) or not exact(deadline):
                raise ResidentTerminalError()
            attempt = NativeAttempt(
                target, secrets.token_urlsafe(18), reviewed.project if minted else None
            )
            command = _command(scope, attempt)
            issued = tui_backend.TerminalHandle(
                command,
                command.environment,
                close,
                target.session_id,
                existing_only=True,
                spawn_guard=spawn_guard,
            )
            return issued

        def observe_released(original, *, lease, deadline):
            if (
                original is admission
                and lease is issued
                and closed
                and (
                    self._native_attempt is None
                    or witness.retired(owner, attempt, deadline=deadline) is attempt
                )
                and monotonic() < deadline
            ):
                return lease
            return None

        def observe_local_reap(original, *, lease, native_exit_verified):
            if (
                original is admission
                and lease is issued
                and closed
                and self._native_attempt is attempt
            ):
                if minted and native_exit_verified is True:
                    self._native_exit = workers._NativeTerminalExit(attempt)
                return attempt, self._native_exit
            return None, None

        result = streams.pump_terminal_stream(
            admission,
            observe=observe,
            attach=attach,
            observe_released=None if single_lifetime else observe_released,
            observe_local_reap=observe_local_reap if single_lifetime else None,
            _counted=self._counted,
            _minted=minted,
        )
        # A single-lifetime approval spends the slot for the original owner's
        # whole lifetime. Only the legacy mode can reuse it after live proof.
        if (
            not single_lifetime
            and type(result) is streams.StreamResult
            and result.activity_confirmed is True
        ):
            owner._terminal_claim.release()
        return result


def review_terminal(
    scope,
    witness,
    document,
    use,
    upgrade,
    browser,
    session_id,
    *,
    observe_exchange,
    confirm_local,
    single_lifetime=False,
):
    """Mint one exact grant on the original foreground after a second review.

    The route must already have consumed the original document's terminal
    proof on this exact worker. ``observe_exchange`` returns that document
    only while the same role, stream and proof are current, on both threads.
    ``confirm_local`` must display the reviewed project/session and selected
    mode, and return the exact review only from a new explicit controlling-
    foreground decision.
    ``single_lifetime=True`` spends this owner's claim when the review succeeds,
    even before spawn. The caller retains the original owner through a
    separately verified whole-owner stop; this API never clears the claim.
    """
    return _review_terminal(
        scope,
        witness,
        document,
        use,
        upgrade,
        browser,
        session_id,
        observe_exchange=observe_exchange,
        confirm_local=confirm_local,
        single_lifetime=single_lifetime,
    )


def _review_terminal(
    scope,
    witness,
    document,
    use,
    upgrade,
    browser,
    session_id,
    *,
    observe_exchange,
    confirm_local,
    single_lifetime,
    first=None,
    counted=None,
):
    """The broker may additionally review a positively empty original root."""
    if __package__:
        from .web_manager_possession import DocumentPossession
    else:
        from web_manager_possession import DocumentPossession

    if (
        type(scope) is not access.ResidentTerminalScope
        or type(witness) is not ResidentTerminalWitness
        or witness.owner is not scope.owner
        or type(document) is not DocumentPossession
        or type(use) is not workers.AcceptedWorker
        or type(upgrade) is not wire.Upgrade
        or upgrade.origin != scope.manager_origin
        or type(browser) is not access.GuestGrant
        or not access._browser_expires(browser, monotonic())
        or type(session_id) is not str
        or _SESSION.fullmatch(session_id) is None
        or type(single_lifetime) is not bool
        or (
            counted is not None
            and (
                not single_lifetime
                or type(counted) is not streams._CountedTerminal
                or counted.workers is not scope.coordinator._workers
                or counted.use is not use
                or counted.activity is None
            )
        )
        or (
            first is not None
            and (
                counted is None
                or type(first) is not _EmptyTerminal
                or first.identity is not scope.identity
                or first.session_id != session_id
                or first.directory != scope.owner.custody._scope.workdir
                or type(first.project) is not str
                or _PROJECT.fullmatch(first.project) is None
            )
        )
        or (
            witness.retired is not None
            if single_lifetime
            else not callable(witness.retired)
        )
        or not all(
            callable(fn)
            for fn in (
                witness.current,
                witness.selected,
                observe_exchange,
                confirm_local,
            )
        )
        or current_thread() is not scope.coordinator._foreground
        or not scope.owner._control_withheld()
        or not upgrade._review_claim.acquire(blocking=False)
    ):
        raise ResidentTerminalError()

    claim = scope.owner._terminal_claim
    if not claim.acquire(blocking=False):
        raise ResidentTerminalError()
    prepared = None
    try:
        deadline = min(browser.expires_at, monotonic() + _REVIEW_SECONDS)
        coordinator = scope.coordinator

        def cancelled():
            return (
                monotonic() >= deadline
                or use.cancelled
                or not scope._pair_current()
                or not coordinator._workers.retains(use.stream)
                or observe_exchange(document, use, upgrade, deadline=deadline)
                is not document
            )

        def current():
            return not cancelled() and _native_current(scope, witness, deadline)

        if not current():
            raise ResidentTerminalError()
        target = (
            _selected(scope, witness, session_id, deadline) if first is None else first
        )
        review = TerminalReview(
            scope,
            document,
            scope.owner._producer._proof.data["project"],
            target,
            single_lifetime=single_lifetime,
        )
        if (
            not current()
            or confirm_local(review, deadline=deadline, cancelled=cancelled)
            is not review
            or not scope.owner._control_withheld()
            or not current()
            or (
                first is None
                and not _same_terminal(
                    target, _selected(scope, witness, session_id, deadline)
                )
            )
            or not current()
        ):
            raise ResidentTerminalError()

        registry = access.ManagerAccess(
            scope,
            observe_owner=lambda: scope if scope._pair_current() else None,
            observe_browser=lambda claimant: (
                browser if claimant is browser and not use.cancelled else None
            ),
        )
        grant = registry.approve(browser, access._TERMINAL_ONLY)
        terminal_target = frames.TerminalTarget(scope, target.session_id)
        approval = frames.TerminalApproval(grant, terminal_target)
        admission = streams.TerminalStreamAdmission(
            coordinator._workers,
            use,
            document,
            registry,
            approval,
            browser,
            scope.manager_origin,
            upgrade=upgrade,
            single_lifetime=single_lifetime,
            **({"_claim": counted.claim} if counted is not None else {}),
        )
        prepared = _PreparedTerminal(
            review, witness, admission, observe_exchange, counted=counted
        )
        return prepared
    finally:
        if prepared is None:
            claim.release()
