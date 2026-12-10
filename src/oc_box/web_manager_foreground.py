"""Foreground-only Studio launch for an already-held, compatible guest owner."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
import os
import select
import termios
from threading import current_thread, main_thread
from time import monotonic, sleep

if __package__:
    from . import web_manager_native_pair as pairing, web_manager_owner as owners
    from . import web_manager_foreground_settings as settings_driver
    from . import (
        web_manager_reservations as ports,
        web_studio_compat,
        web_studio_guest_owner as guest,
    )
    from .web_guest_worker_drain import (
        DrainReview,
        _NativeTerminalExit,
        _PendingTerminal,
    )
    from .web_manager_acceptors import DrainReceipt
    from .web_manager_access import Capability
    from .web_manager_document_reads import ReadReview
    from .web_manager_stock_session import valid_session
    from .web_studio_guest_prepared_carrier import (
        CheckedHistory,
        Custody,
        _TerminalBinding,
    )
    from .web_studio_guest_prepared_wire import TERMINAL_SECONDS
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import web_manager_native_pair as pairing
    import web_manager_foreground_settings as settings_driver
    import web_manager_owner as owners
    import web_manager_reservations as ports
    import web_studio_compat
    import web_studio_guest_owner as guest
    from web_guest_worker_drain import (
        DrainReview,
        _NativeTerminalExit,
        _PendingTerminal,
    )
    from web_manager_acceptors import DrainReceipt
    from web_manager_access import Capability
    from web_manager_document_reads import ReadReview
    from web_manager_stock_session import valid_session
    from web_studio_guest_prepared_carrier import (
        CheckedHistory,
        Custody,
        _TerminalBinding,
    )
    from web_studio_guest_prepared_wire import TERMINAL_SECONDS
    from web_studio_guest_resident_producer import HeldResidentOwner


_SLICE = 0.1
# Pre-pair creator exclusion and live Debian 13.8 rootless Podman qualification passed.
_WORKSPACE_TERMINAL_ENABLED = True
_CAPABILITIES = frozenset(
    {
        Capability.STATUS,
        Capability.SESSIONS,
        Capability.LOGS,
        Capability.STORAGE,
        Capability.STORAGE_MEASURE,
    }
)


class Mode(Enum):
    READ_ONLY_2_4_1 = "read-only-2.4.1"
    REVIEWED_SEND_2_4_1 = "reviewed-send-2.4.1"
    REVIEWED_SETTINGS_2_4_1 = "reviewed-settings-2.4.1"
    REVIEWED_WORKSPACE_2_4_1 = "reviewed-workspace-2.4.1"


class Outcome(Enum):
    CLOSED = "closed"
    EXPIRED = "expired"
    OWNER_LOST = "owner-lost"
    NOT_APPROVED = "not-approved"
    INTERRUPTED = "interrupted"
    REFUSED = "refused"


class LaunchError(ValueError):
    def __init__(self):
        super().__init__(
            "Studio requires its original held foreground workspace owner and compatible mode."
        )


class _Terminal:
    def __init__(self, fd):
        self.fd = fd

    def check(self):
        if not os.isatty(self.fd) or os.tcgetpgrp(self.fd) != os.getpgrp():
            raise OSError()
        flags = termios.tcgetattr(self.fd)[3]
        if not (flags & termios.ICANON and flags & termios.ISIG):
            raise OSError()

    def write(self, text, *, deadline):
        data = memoryview(text.encode("ascii"))
        while data:
            self.check()
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError()
            if select.select([], [self.fd], [], min(remaining, _SLICE))[1]:
                try:
                    count = os.write(self.fd, data)
                except BlockingIOError:
                    continue
                if not count:
                    raise OSError()
                data = data[count:]

    def line(self, *, deadline, cancelled):
        while not cancelled() and monotonic() < deadline:
            self.check()
            if not select.select(
                [self.fd], [], [], min(_SLICE, max(0, deadline - monotonic()))
            )[0]:
                continue
            self.check()
            if monotonic() >= deadline or cancelled():
                return None
            try:
                value = os.read(self.fd, 32)
            except BlockingIOError:
                continue
            if not value:
                raise EOFError()
            return value  # No decoding, echoing, logging, or second prompt.
        return None

    def discard_typeahead(self):
        self.check()
        termios.tcflush(self.fd, termios.TCIFLUSH)


@contextmanager
def _terminal():
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    try:
        terminal = _Terminal(fd)
        terminal.check()
        yield terminal
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ResidentRestoreReview:
    launch: object
    prepared: object
    deadline: float


class _ForegroundLaunch:
    """Keep the original owner, allocation, mint and worker handles together."""

    def __init__(
        self,
        proof,
        identity,
        capabilities,
        *,
        settings=False,
        send_only_chat=False,
        workspace_only=False,
    ):
        self.owner = proof
        self._identity = identity
        self._capabilities = capabilities
        self._settings = settings
        self._send_only_chat = send_only_chat
        self._workspace_only = workspace_only
        self.allocation = self.pair = self.transport = self.state = None
        self.sockets = self.browser = self.outcome = self._retirement = None
        self._history = None
        self._workspace_handoff = None
        self._resident_restore = None
        self._archive_receiver = None
        self._terminal_broker = None
        self._terminal_closure = None
        self._first_terminal_review = None
        self._terminal_binding = None

    @property
    def retirement(self):
        return self._retirement

    @property
    def cleanup_verified(self):
        return self.retirement is DrainReview.VERIFIED

    @property
    def terminal_prepared(self):
        broker = self._terminal_broker
        return broker.prepared if broker is not None else None

    def pending_terminal_for_stop(self):
        """Only this original terminal after the paired worker census closed."""
        prepared = self.terminal_prepared
        if prepared is not None:
            return prepared.pending_for_stop(
                owner=self.owner, coordinator=self.state.coordinator
            )
        return None

    def _arm_terminal(self, grant):
        if __package__:
            from .web_manager_access import ResidentTerminalScope
            from .web_manager_terminal_selection import (
                TerminalBroker,
                TerminalSelection,
            )
        else:
            from web_manager_access import ResidentTerminalScope
            from web_manager_terminal_selection import TerminalBroker, TerminalSelection

        binding = self._terminal_binding
        if (
            type(binding) is not _TerminalBinding
            or binding is not self.owner.custody._first_terminal
            or binding.pin.foreground is not self
        ):
            raise LaunchError()
        scope = ResidentTerminalScope(
            self.owner,
            self.state.coordinator,
            deadline=min(grant.expires_at, monotonic() + 3),
        )
        self._terminal_broker = self.state._terminal_broker = TerminalBroker(
            TerminalSelection(
                scope,
                self.transport,
                self.state._reads,
                grant,
                prepared_terminal=binding.created,
            )
        )

    def _first_terminal_decision(self, root):
        """Read only the original carrier's pre-spawn Terminal decision."""
        return self.owner.custody._first_terminal_decision(root)

    def _retain_allocation(self, allocation):
        self.allocation = allocation

    def _serve(self, terminal, selected_root):
        # A selected root identifies what to display. It does not grant
        # prompt or composer mutations in the read-only foreground mode.
        resident_chat = (
            selected_root is not None and type(self.owner) is HeldResidentOwner
        )
        read_only_chat = resident_chat and not (self._settings or self._send_only_chat)
        if (
            _WORKSPACE_TERMINAL_ENABLED
            and self._workspace_only
            and resident_chat
            and Capability.SESSIONS in self._capabilities
        ):
            decision = self._first_terminal_decision(selected_root)
            if decision is None:
                return Outcome.OWNER_LOST
            if decision is True:
                custody = self.owner.custody
                try:
                    self._first_terminal_review = selected_root
                    deadline = monotonic() + TERMINAL_SECONDS
                    binding = custody.prepare_first_terminal(
                        self, selected_root, deadline=deadline
                    )
                    if binding is not None:
                        if (
                            custody.accept_first_terminal(
                                self, binding, selected_root, deadline=deadline
                            )
                            is not binding
                        ):
                            raise LaunchError()
                except KeyboardInterrupt:
                    custody.abort_first_terminal(self)
                    raise
                except Exception:
                    custody.abort_first_terminal(self)
                    binding = None
                finally:
                    self._first_terminal_review = None
                if (
                    type(binding) is not _TerminalBinding
                    or self._terminal_binding is not binding
                    or binding.pin.foreground is not self
                    or binding.pin.root != selected_root
                ):
                    terminal.write(
                        "\nStudio could not verify first terminal creation before pairing.\n",
                        deadline=monotonic() + 3,
                    )
                    return Outcome.REFUSED
        manager_terminal = self._terminal_binding is not None
        ports.DualReservations(_retain=self._retain_allocation)
        self.pair = self.allocation.take()
        self.transport = pairing.OriginalPairTransport(
            self.owner, self.allocation, self.pair
        )
        resident_writes = resident_chat and self._settings and not self._send_only_chat
        reviewed_views = read_only_chat or self._send_only_chat
        workspace_review = (
            self._settings
            and type(self.owner) is HeldResidentOwner
            and Capability.STORAGE in self._capabilities
        )
        if workspace_review:
            if __package__:
                from .web_manager_archive_receiver import Receiver
            else:
                from web_manager_archive_receiver import Receiver

            try:
                self._archive_receiver = Receiver(self.pair.manager.origin)
            except (OSError, ValueError):
                pass  # Read-only archive inspection does not need a receiver.
        self.state = self.transport.bind(
            before_mount=True,
            stock_mount=True,
            stock_events=True,
            stock_session=selected_root,
            stock_send=resident_writes or self._send_only_chat,
            stock_composer=resident_writes,
            manager_page=True,
            manager_workspace_reads=True,
            manager_settings=self._settings,
            chat=resident_chat,
            read_only_chat=read_only_chat,
            archive_result=(
                self._archive_receiver.origin
                if self._archive_receiver is not None
                else None
            ),
            **({"send_only_chat": True} if self._send_only_chat else {}),
            **({"workspace_only": True} if self._workspace_only else {}),
            **({"manager_terminal": True} if manager_terminal else {}),
        )
        defer_panels = (
            workspace_review or self._workspace_only
        ) and self.state._reads.expect_workspace_review()
        if self._workspace_only and not defer_panels:
            return Outcome.REFUSED
        coordinator = self.state.coordinator
        if (
            coordinator._listening._scope is not self._identity
            or not coordinator.start()
        ):
            return Outcome.REFUSED
        if self._send_only_chat and not self.transport.reviewed_send_ready():
            # Start the original census so this no-invitation outcome can
            # use the ordinary verified drain and workspace-only close.
            try:
                terminal.write(
                    "\nStudio could not verify the selected session's saved model "
                    "and reviewed provider in the original OpenCode workspace.\n",
                    deadline=min(self.state._expires, monotonic() + 3),
                )
            except (OSError, termios.error):
                pass  # The refusal can still drain after terminal loss.
            return Outcome.NOT_APPROVED
        invite = self.state.take_invitation()
        if invite is None:
            return Outcome.REFUSED
        fragment = base64.urlsafe_b64encode(invite).rstrip(b"=").decode("ascii")
        instructions = (
            "Open this one-use Studio link privately, then finish the host reviews "
            "before selecting Show approved panels.\n"
            if self._settings
            else "Open this one-use Studio link privately, then return here for read approval.\n"
        )
        terminal.write(
            instructions
            + "Press Ctrl-C to disconnect.\n"
            + f"{self.pair.manager.origin}/studio#{fragment}\n",
            deadline=self.state._expires,
        )
        del invite, fragment

        def held():
            return owners._foreground(self.owner) and coordinator._live()

        while held() and monotonic() < self.state._expires:
            terminal.check()
            if self.state._review_ready() or (
                resident_chat and self.state._chat_ready()
            ):
                break
            sleep(_SLICE)
        else:
            return Outcome.EXPIRED if held() else Outcome.OWNER_LOST

        def confirm(review, *, deadline, cancelled):
            if (
                type(review) is not ReadReview
                or review.scope.service is not self._identity
                or review.capabilities != self._capabilities
                or review.project != self.owner.data["project"]
                or not held()
                or cancelled()
            ):
                return None
            terminal.discard_typeahead()
            if self._send_only_chat:
                subject = (
                    "Subject: original manager document and its Chat and "
                    f"Original OpenCode views for session {selected_root}.\n"
                )
                if self._workspace_only:
                    subject += (
                        "Both composers can send text with the reviewed native provider and model.\n"
                        "Manager writes require separate host approval.\n"
                    )
                else:
                    subject += "Browser access: reviewed text Send only.\n"
            elif read_only_chat:
                subject = (
                    "Subject: original manager document and its read-only Chat and "
                    f"Original OpenCode views for session {selected_root}.\n"
                )
            else:
                subject = (
                    "Subject: original manager document (not the native iframe).\n"
                )
            terminal.write(
                f"\nStudio read review for workspace {self._identity.workspace_id}\n"
                f"Project: {review.project!a}\n"
                + subject
                + "Read capabilities: "
                + ", ".join(sorted(cap.value for cap in review.capabilities))
                + "\nType APPROVE and press Enter to allow these reads: ",
                deadline=deadline,
            )
            value = terminal.line(
                deadline=deadline, cancelled=lambda: not held() or cancelled()
            )
            return (
                review
                if value in (b"APPROVE\n", b"APPROVE\r\n")
                and held()
                and not cancelled()
                else None
            )

        grant = self.state.approve_manager_reads(
            self._capabilities, confirm_local=confirm
        )
        if grant is None:
            if not held():
                return Outcome.OWNER_LOST
            if reviewed_views or selected_root is None or not self.state._chat_ready():
                return Outcome.NOT_APPROVED
            terminal.write(
                "\nWorkspace panels were not approved. Native Chat is still linked.\n"
                "Press Enter or Ctrl-C to disconnect Studio.\n",
                deadline=self.state._expires,
            )
            ended = terminal.line(
                deadline=self.state._expires, cancelled=lambda: not held()
            )
            if not held():
                return Outcome.OWNER_LOST
            return Outcome.CLOSED if ended is not None else Outcome.EXPIRED
        broker = None
        session_actions = None
        session_backup = None
        workspace_actions = None
        reviewed = None
        if workspace_review and defer_panels:
            if __package__:
                from .web_manager_workspace_proposals import review_arm
            else:
                from web_manager_workspace_proposals import review_arm

            try:
                reviewed = review_arm(self, terminal, grant, held=held)
            except Exception:
                pass
            if not self._workspace_only:
                workspace_actions = self.state._reads.finish_workspace_review(
                    grant, reviewed
                )
        if self._settings:
            if type(self.owner) is HeldResidentOwner:
                session_actions = self.state._reads.arm_session_actions(grant)
                try:
                    session_backup = self.state._reads.arm_session_backup(self, grant)
                except Exception:
                    session_backup = None
            broker = settings_driver.arm(
                terminal, self.state, grant, identity=self._identity, held=held
            )
            if not held():
                return Outcome.OWNER_LOST
            if monotonic() >= grant.expires_at:
                return Outcome.EXPIRED
            terminal.write(
                "\nSettings proposals enabled. Return here for each exact save review.\n"
                if broker is not None
                else "\nSettings was not enabled.\n",
                deadline=min(grant.expires_at, monotonic() + 3),
            )
        if self._workspace_only:
            # One approval response activates both composers and the panels.
            # Publish it only after the independent proposal decisions.
            if manager_terminal:
                self._arm_terminal(grant)
            workspace_actions = self.state._reads.finish_workspace_review(
                grant, reviewed
            )
        terminal.write(
            "\nRead approval recorded. Use Show approved panels in the original manager page.\n"
            "Press Enter or Ctrl-C to disconnect Studio.\n",
            deadline=min(grant.expires_at, monotonic() + 3),
        )

        observation = scope = None
        if manager_terminal or (
            resident_chat
            and self._workspace_only
            and self._settings
            and self._send_only_chat
        ):
            scope = self.owner.owner._retained_studio
            observation = getattr(scope, "_installed_observation", None)
            if observation is not None and not manager_terminal:
                if __package__:
                    from .web_studio_installed import _InstalledObservation
                else:
                    from web_studio_installed import _InstalledObservation

                # The archive fixture can use the same pinned observer without
                # starting a shell. Missing review never counts as a decline.
                custody = self.owner.custody
                if not (
                    Capability.SESSIONS in self._capabilities
                    and type(observation) is _InstalledObservation
                    and type(custody) is Custody
                    and custody._first_terminal_decision(selected_root) is False
                ):
                    observation = None

        def service_proposals():
            if self._terminal_broker is not None:
                self._terminal_broker.service(terminal)
            if workspace_actions is not None:
                handoff = workspace_actions.service(terminal, held=held)
                if handoff is not None and handoff is self._workspace_handoff:
                    return handoff
            if session_actions is not None:
                session_actions.service(terminal, held=held)
            if session_backup is not None:
                handoff = session_backup.service(terminal, held=held)
                if handoff is not None and handoff is self._workspace_handoff:
                    return handoff
            if (
                observation is not None
                and held()
                and (broker is None or getattr(broker, "_reviewed_once", False))
            ):
                observation._service_wait(self, scope, terminal, grant, selected_root)

        have_proposals = observation is not None or any(
            row is not None
            for row in (
                self._terminal_broker,
                session_actions,
                session_backup,
                workspace_actions,
            )
        )
        ended = (
            settings_driver.wait(
                terminal,
                broker,
                grant,
                identity=self._identity,
                held=held,
                service_session=service_proposals if have_proposals else None,
            )
            if broker is not None or have_proposals
            else terminal.line(deadline=grant.expires_at, cancelled=lambda: not held())
        )
        if ended is not None and ended is self._workspace_handoff:
            return Outcome.CLOSED
        if not held():
            return Outcome.OWNER_LOST
        return Outcome.CLOSED if ended is not None else Outcome.EXPIRED

    def retire(self):
        """Only pending joins can be rechecked, on the same held foreground."""
        if not owners._foreground(self.owner):
            raise LaunchError()
        if self.retirement in (DrainReview.VERIFIED, DrainReview.UNCONFIRMED):
            return self.retirement
        first = self.retirement is None
        self._retirement = DrainReview.UNCONFIRMED  # Sticky on exceptions/interrupts.
        uncertain = False
        if first and self.state is not None:
            try:
                self.state.close()
            except (KeyboardInterrupt, Exception):
                uncertain = True
        if self.allocation is not None:
            try:
                self.sockets = self.allocation.close()
            except (KeyboardInterrupt, Exception):
                uncertain = True
        coordinator = (
            self.transport._coordinator if self.transport is not None else None
        )
        if coordinator is not None and coordinator._attempted:
            try:
                self.browser = coordinator.drain_review()
            except (KeyboardInterrupt, Exception):
                uncertain = True
        custody = getattr(self.owner, "custody", None)
        if (
            first
            and self._terminal_broker is None
            and (
                type(self._terminal_binding) is _TerminalBinding
                or (
                    type(custody) is Custody
                    and custody._pending_terminal_socket_client is not None
                )
            )
        ):
            # No Terminal attachment could supply the original exit receipt.
            # Close this loan without authorizing native retirement.
            try:
                if not custody.abort_first_terminal(self):
                    uncertain = True
            except (KeyboardInterrupt, Exception):
                uncertain = True
        if (
            uncertain
            or (self.allocation is not None and not self.sockets.confirmed)
            or (self.transport is not None and not self.transport.mint_retired)
        ):
            return self.retirement
        self._retirement = (
            self.browser.verdict if self.browser is not None else DrainReview.VERIFIED
        )
        # A failed listener/ingress close never reaches this latch. Keep the
        # original aggregate verdict even when this narrower closure is known.
        pending = self._observe_terminal_shutdown()
        if pending is not None:
            self._terminal_closure = self.browser, self.terminal_prepared, pending
        return self.retirement

    def _resident_browser_closed(self):
        owner, transport, state = self.owner, self.transport, self.state
        if (
            type(owner) is not HeldResidentOwner
            or not owner._control_withheld()
            or self.outcome
            not in (
                Outcome.CLOSED,
                Outcome.EXPIRED,
                Outcome.NOT_APPROVED,
                Outcome.INTERRUPTED,
            )
            or type(transport) is not pairing.OriginalPairTransport
            or transport._owner is not owner
            or transport._allocation is not self.allocation
            or transport._pair is not self.pair
            or owner._producer._managed_gateway is not transport
            or owner._producer._reviewed_gateway is not transport
            or transport._resident_ready is not self._identity
            or not transport.mint_retired
            or state is None
            or transport._state is not state
            or not state._closed
        ):
            return False
        coordinator = state.coordinator
        return (
            coordinator is transport._coordinator
            and coordinator._listening is transport._listening
            and coordinator._listening._scope is self._identity
            and coordinator._listening.prelisten is self.pair
            and coordinator._allocation is self.allocation
            and coordinator._owns()
            and coordinator._started
            and coordinator._fenced.is_set()
            and self.browser is not None
            and self.sockets is self.browser.sockets
            and self.sockets is not None
            and self.sockets.confirmed
            and self.pair.manager._socket.fileno() < 0
            and self.pair.native._socket.fileno() < 0
            and all(
                row.started
                and row.finished.is_set()
                and not row.failed.is_set()
                and row.pending is None
                and not row.thread.is_alive()
                for row in (coordinator._manager, coordinator._native)
            )
        )

    def _resident_workers_drained(self):
        return (
            self.retirement is DrainReview.VERIFIED
            and self._resident_browser_closed()
            and self.browser.verdict is DrainReview.VERIFIED
            and self.state.coordinator._workers.drained()
        )

    def _observe_terminal_shutdown(self):
        if (
            self._workspace_only
            and self._settings
            and self._send_only_chat
            and self._terminal_broker is not None
            and self.retirement is DrainReview.UNCONFIRMED
            and type(self.browser) is DrainReceipt
            and self.browser.workers is DrainReview.UNCONFIRMED
            and self.browser.native_acceptor is DrainReview.VERIFIED
            and self.browser.manager_acceptor is DrainReview.VERIFIED
            and self._resident_browser_closed()
            and self.owner.identity is self._identity
            and self.state._terminal_broker is self._terminal_broker
        ):
            pending = self.pending_terminal_for_stop()
            if type(pending) is _PendingTerminal:
                return pending
        return None

    def _workspace_terminal_stop_pending(self):
        """One proven local closure, scoped to the original workspace stop."""
        if self._terminal_closure is None:
            return None
        browser, prepared, pending = self._terminal_closure
        if (
            self.browser is browser
            and self.terminal_prepared is prepared
            and self._observe_terminal_shutdown() is pending
        ):
            return pending
        return None

    def _resident_shutdown_current(self, terminal_pending):
        if terminal_pending is None:
            return self._terminal_binding is None and self._resident_workers_drained()
        return self._workspace_terminal_stop_pending() is terminal_pending

    def _resident_work_fenced(self, *, deadline, terminal_pending=None):
        if not self._resident_shutdown_current(terminal_pending):
            return None
        self.owner.run.review_active(self._identity, deadline=deadline)
        if self._resident_shutdown_current(terminal_pending):
            return self._identity
        return None

    def review_resident_restore(self, terminal, prepared_input, *, deadline):
        """One local approval on this drained original owner, before SETTLE."""
        if __package__:
            from . import studio_session_provenance, workspace_control
        else:
            import studio_session_provenance
            import workspace_control

        if (
            type(prepared_input) is not studio_session_provenance.RestoreInput
            or not prepared_input.pending()
        ):
            return None
        if (
            self._resident_restore is not None
            and self._resident_restore.prepared is prepared_input
        ):
            return None  # Do not discard the earlier accepted handoff.
        approved = None
        try:
            if (
                type(terminal) is not _Terminal
                or current_thread() is not main_thread()
                or not self._settings
                or self._send_only_chat
                or self.outcome is not Outcome.CLOSED
                or self._workspace_handoff is not None
                or self._resident_restore is not None
                or type(self.owner) is not HeldResidentOwner
                or type(self.owner.custody) is not Custody
                or self.owner.custody._restore_review is not None
                or self.owner.custody._history_attempted
                or self.owner.custody._restore_attempted
                or self.owner.custody._retirement_attempted
                or type(deadline) not in (int, float)
                or not 0 < deadline - monotonic() <= 45
            ):
                return None
            source = prepared_input.source
            owner, custody = self.owner, self.owner.custody
            if (
                source.workspace != self._identity.workspace_id
                or source.directory != custody._held._scope.cwd
                or source.subpath != ""
            ):
                return None

            def cancelled():
                return (
                    not self._resident_workers_drained()
                    or not workspace_control.unchanged(
                        owner._producer._path, owner.stop_token
                    )
                )

            def checked():
                return (
                    monotonic() < deadline
                    and not cancelled()
                    and self._resident_work_fenced(
                        deadline=min(deadline, monotonic() + 5)
                    )
                    is self._identity
                    and monotonic() < deadline
                    and not cancelled()
                )

            if not checked():
                return None
            terminal.discard_typeahead()
            terminal.write(
                "\nReview session restore into the original Studio workspace.\n"
                f"Workspace: {source.workspace}\n"
                f"Native project: {source.project!a}\n"
                f"Registered directory: {source.directory!a}\n"
                f"Archived root: {source.root!a}\n"
                "The restore creates fresh session IDs without reviving permissions.\n"
                "Type RESTORE SESSIONS to approve this one attempt: ",
                deadline=deadline,
            )
            if (
                terminal.line(deadline=deadline, cancelled=cancelled)
                != b"RESTORE SESSIONS\n"
            ):
                return None
            terminal.check()
            if checked():
                review = _ResidentRestoreReview(self, prepared_input, deadline)
                custody._restore_review = review
                self._resident_restore = review
                approved = review
            return approved
        except Exception:
            return None
        finally:
            if approved is None:
                prepared_input.close()

    def checked_resident_history(self, *, deadline, terminal_pending=None):
        """One checked live snapshot, not archival, retirement, or stop authority."""
        try:
            if (
                self._history is not None
                or self._resident_restore is not None
                or not self._resident_shutdown_current(terminal_pending)
                or type(self.owner.custody) is not Custody
            ):
                return None
            options = {}
            current = self._resident_work_fenced
            if terminal_pending is not None:
                if self._terminal_binding is not None:
                    exit_receipt = terminal_pending.native_exit
                    if (
                        type(exit_receipt) is not _NativeTerminalExit
                        or exit_receipt.attempt is not terminal_pending.attempt
                        or self.owner.custody.finish_first_terminal(
                            self._terminal_binding,
                            terminal_pending,
                            deadline=min(deadline, monotonic() + TERMINAL_SECONDS),
                        )
                        is not exit_receipt
                    ):
                        return None
                options["terminal_pending"] = terminal_pending

                def current(*, deadline):
                    return self._resident_work_fenced(
                        deadline=deadline, terminal_pending=terminal_pending
                    )

            result = self.owner.custody.checked_history(
                deadline=deadline, current=current, **options
            )
            if (
                type(result) is CheckedHistory
                and result is self.owner.custody._checked
                and result.identity is self._identity
                and result._terminal_pending is terminal_pending
                and self._resident_shutdown_current(terminal_pending)
            ):
                self._history = result
                return result
        except (KeyboardInterrupt, Exception):
            pass
        return None


def launch(proof, *, mode, capabilities, selected_root=None):
    """Run on the original foreground, never as an ordinary launch fallback.

    Only an explicit local selection can request a session; ``None`` keeps
    native Home. The transport verifies the root on this owner before minting
    the invitation and rechecks it on the proof-bearing mount request.

    The caller owns the guest worker and exact lifecycle lock. Retain both
    on WAITING/UNCONFIRMED, even when the browser launch was refused; the
    returned handle stays attached to the original proof. This function
    never releases the owner, runs history, or stops the container.
    """
    if (
        (mode is not Mode.READ_ONLY_2_4_1 and mode is not Mode.REVIEWED_SETTINGS_2_4_1)
        or current_thread() is not main_thread()
        or not guest._regular_host()
        or type(proof) is not guest.GuestOwnerProof
        or not owners._foreground(proof)
        or proof.owner._guest_proof is not proof
        or proof.owner._retained_studio is None
        or proof._foreground_studio is not None
        or proof.owner._guest_stop_token != proof.stop_token
        or proof.owner._named_stop_token is not None
        or proof._gateway_claimed
        or proof.owner.box.runtime_safeguard.current() is not None
        or type(capabilities) is not frozenset
        or not capabilities
        or any(type(capability) is not Capability for capability in capabilities)
        or not capabilities <= _CAPABILITIES
        or (selected_root is not None and not valid_session(selected_root))
    ):
        raise LaunchError()
    if not proof.owner._retained_studio._may_launch(proof):
        raise LaunchError()
    identity = proof.current(deadline=monotonic() + 3)
    if (
        type(identity) is not guest.GuestOwnerIdentity
        or not web_studio_compat.is_supported_studio_version(identity.version)
    ):
        raise LaunchError()
    held = _ForegroundLaunch(
        proof, identity, capabilities, settings=mode is Mode.REVIEWED_SETTINGS_2_4_1
    )
    proof._foreground_studio = held
    return _run_foreground(held, selected_root)


def launch_resident(resident, *, mode, capabilities, selected_root):
    """Serve the paired page on the exact prepared resident, not a legacy Owner."""
    if (
        (
            mode is not Mode.READ_ONLY_2_4_1
            and mode is not Mode.REVIEWED_SETTINGS_2_4_1
            and mode is not Mode.REVIEWED_SEND_2_4_1
            and mode is not Mode.REVIEWED_WORKSPACE_2_4_1
        )
        or current_thread() is not main_thread()
        or not guest._regular_host()
        or type(resident) is not HeldResidentOwner
        or not resident._control_withheld()
        or type(capabilities) is not frozenset
        or not capabilities
        or any(type(capability) is not Capability for capability in capabilities)
        or not capabilities <= _CAPABILITIES
        or not valid_session(selected_root)
    ):
        raise LaunchError()
    scope = resident.owner._retained_studio
    identity = resident.identity
    if (
        scope is None
        or not scope._may_launch_resident(resident)
        or type(identity) is not guest.GuestOwnerIdentity
        or not web_studio_compat.is_supported_studio_version(identity.version)
    ):
        raise LaunchError()
    workspace_only = mode is Mode.REVIEWED_WORKSPACE_2_4_1
    send_only_chat = mode is Mode.REVIEWED_SEND_2_4_1 or workspace_only
    if (
        send_only_chat
        and pairing._resident_send_review(resident, selected_root) is None
    ):
        raise LaunchError()
    held = _ForegroundLaunch(
        resident,
        identity,
        capabilities,
        settings=mode is Mode.REVIEWED_SETTINGS_2_4_1 or workspace_only,
        send_only_chat=send_only_chat,
        workspace_only=workspace_only,
    )
    scope._resident_launch = held
    return _run_foreground(held, selected_root)


def _run_foreground(held, selected_root):
    try:
        with _terminal() as terminal:
            held.outcome = held._serve(terminal, selected_root)
    except KeyboardInterrupt:
        held.outcome = Outcome.INTERRUPTED
    except Exception:
        held.outcome = Outcome.REFUSED
    finally:
        try:
            held.retire()
        finally:
            receiver = held._archive_receiver
            if receiver is not None:
                if (
                    held.outcome is Outcome.CLOSED
                    and held._workspace_handoff is not None
                    and (
                        held.cleanup_verified
                        or held._workspace_terminal_stop_pending() is not None
                    )
                ):
                    receiver.stop_unsealed()
                else:
                    receiver.close()
    return held
