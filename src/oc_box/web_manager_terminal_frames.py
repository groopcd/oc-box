"""Unserved, worker-local publication of approved Studio terminal snapshots."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from threading import Lock, current_thread
from time import monotonic

if __package__:
    from . import web_manager_access as manager
    from . import web_manager_terminal as terminal
    from . import web_manager_terminal_view as view
else:
    import web_manager_access as manager
    import web_manager_terminal as terminal
    import web_manager_terminal_view as view


_COLUMNS, _ROWS = 80, 24
_MAX_COUNTER = (1 << 53) - 1  # Exact JavaScript integers.
_PUBLISH_SECONDS = 5.0  # A loaded computer can stall a delivery for seconds.


class TerminalFramesError(ValueError):
    """Fixed host-only admission or misuse diagnostic."""


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TerminalTarget:
    """One host-selected existing session in the original ManagerScope."""

    scope: manager.ManagerScope | manager.AttachedTerminalScope
    session_id: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TerminalApproval:
    """Private one-use receipt issued only after independent foreground review."""

    grant: manager.ManagerGrant
    target: TerminalTarget
    _claim: Lock = field(default_factory=Lock, init=False)


@dataclass(frozen=True, slots=True)
class ViewportFrame:
    sequence: int
    revision: int
    snapshot: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class ResizeAck:
    revision: int
    columns: int
    rows: int
    command: int | None = None  # Present for an ordered command transport.


@dataclass(frozen=True, slots=True)
class InputAck:
    command: int
    revision: int


class ManagerTerminalFrames:
    """One single-use, independently approved attempt on its owning thread.

    Construct and use as a context manager on the worker thread. Supply the
    original authenticated browser, actual verified origin, exact grant, and
    the exact selected target plus its one-use ``TerminalApproval`` issued
    after separate local terminal approval. The supervisor must bind the
    transport to that same browser/tab and owner, and supply a bounded
    ``observe_target()`` which returns that object only while selection is
    current. No callback or identity is chosen by untrusted request fields.
    ``attach`` uses the existing-only DashboardBackend.terminal seam and must
    bind the acquired lease to the original owner, not discover a replacement.

    ``publish(record, *, deadline, authorize)`` consumes one ViewportFrame
    (compact UTF-8 snapshot bytes only), ResizeAck or InputAck synchronously.
    It must enforce the absolute monotonic deadline in any wait, call ``authorize()``
    on this worker immediately before emission and after every backpressure
    wait, and return literal True only for a complete ordered handoff. No
    queues, retention, retries, or reentrancy. A future adapter must settle
    the browser resize promise before delivering a frame for that revision.
    The worker rechecks independently before handing off and after return.
    A callback that ignores its time bound cannot be preempted here; a failed
    or interrupted publication may already have disclosed bytes. Transport
    must discard partial records/close the attempt and never replay them.

    The supervisor calls poll while idle too, closes on disconnect or other
    termination, and owns any subsequent status reporting. Only revoke() is
    cross-thread; it fences, not detaches. Local cleanup is TerminalStatus,
    independent of delivery or native readiness/release. An optional command
    adapter pins a narrower stream/window check before entry. There is no
    HTTP/WS policy, listener, or activation here.
    """

    def __init__(
        self,
        target,
        *,
        access,
        grant,
        browser,
        origin,
        approval,
        observe_target,
        attach,
        publish,
        read_only=False,
        demo=False,
        _minted=False,
    ):
        if (
            read_only is not False
            or demo is not False
            or os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(target) is not TerminalTarget
            or type(approval) is not TerminalApproval
            or approval.target is not target
            or approval.grant is not grant
            or type(access) is not manager.ManagerAccess
            or type(grant) is not manager.ManagerGrant
            or type(target.scope) not in manager._SCOPE_TYPES
            or target.scope is not grant.scope
            or grant.browser is not browser
            or type(origin) is not str
            or origin != target.scope.manager_origin
            or not callable(observe_target)
            or not callable(attach)
            or not callable(publish)
        ):
            raise TerminalFramesError("terminal-frame-admission-required")

        self._command_authority = None

        def commands_current():
            return self._command_authority is None or self._command_authority() is True

        def current():
            return (
                commands_current()
                and observe_target() is target
                and access.require(
                    grant,
                    browser=browser,
                    origin=origin,
                    capability=manager.Capability.TERMINAL_CONTROL,
                )
                is target.scope
                and observe_target() is target
                and commands_current()
            )

        worker = None
        try:
            worker = terminal.ManagerTerminal(
                target.scope.workspace_id,
                target.session_id,
                approved=True,
                current=current,
                attach=attach,
                _minted=_minted,
            )
        except terminal.ManagerTerminalError:
            pass
        # A claimed approval is never released, including on refusal or loss.
        if worker is None or not approval._claim.acquire(blocking=False):
            raise TerminalFramesError("terminal-frame-admission-required")
        self._thread = current_thread()
        self._busy = self._entered = False
        self._worker = worker
        self._view = None
        self._publish = publish
        self._grant_expiry = grant.expires_at
        self._failure = None
        self._sequence = self._revision = 0
        self._columns, self._rows = _COLUMNS, _ROWS
        self._has_frame = False
        self._allow_stdlib_fallback = (
            type(target.scope) is manager.AttachedTerminalScope
        )

    def _require_worker(self):
        if current_thread() is not self._thread or self._busy:
            raise TerminalFramesError("terminal-frame-worker-required")

    def _bind_commands(self, current):
        """One trusted command channel, installed before any worker admission."""
        self._require_worker()
        if (
            self._entered
            or self._publish is None
            or self._command_authority is not None
        ):
            raise TerminalFramesError("terminal-command-binding-unavailable")
        self._command_authority = current

    @contextmanager
    def _operation(self):
        self._require_worker()
        self._busy = True
        try:
            yield
        except BaseException:
            self.revoke()
            self._close()
            raise
        finally:
            self._busy = False

    @property
    def status(self):
        self._require_worker()
        return self._worker.status

    @property
    def failure(self):
        self._require_worker()
        return self._failure

    def revoke(self):
        self._worker.revoke()

    def _close(self):
        projection, self._view = self._view, None
        self._publish = None
        self._has_frame = False
        try:
            if projection is not None:
                projection.close()
        finally:
            try:
                self._worker.detach()
            finally:
                self._command_authority = None

    def close(self):
        with self._operation():
            self._close()
        return self.status

    def _fail(self, reason):
        if self._failure is None:
            self._failure = reason
        self.revoke()
        self._close()
        return False

    def __enter__(self):
        self._require_worker()
        if self._entered or self._publish is None:
            raise TerminalFramesError("terminal-frame-attempt-spent")
        with self._operation():
            self._entered = True
            if self._worker.check().state == "retired":
                self._close()
                return self
            try:
                self._view = view.ManagerTerminalView(
                    self._worker,
                    columns=self._columns,
                    rows=self._rows,
                    **(
                        {"allow_stdlib_fallback": True}
                        if self._allow_stdlib_fallback
                        else {}
                    ),
                )
            except view.TerminalViewError:
                self._fail("viewport-unavailable")
                return self
            self._worker.drain_with(self._view.drain)
            if (
                self._worker.open(columns=self._columns, rows=self._rows).state
                != "local-client"
            ):
                self._close()
        return self

    def __exit__(self, *_):
        self.close()

    def _active(self):
        if self._view is None:
            return False
        state = self._worker.check().state
        if state == "retired":
            self._close()
        return state == "local-client"

    def _deliver(self, record):
        publish = self._publish
        deadline = min(monotonic() + _PUBLISH_SECONDS, self._grant_expiry)
        if not self._active():
            return False
        if monotonic() >= deadline:
            return self._fail("terminal-delivery-unverified")
        publishing, checked = True, False

        def authorize():
            nonlocal checked
            if not publishing or current_thread() is not self._thread:
                return False
            # Re-observe even on timeout to retain the worker's actual reason
            # if authority was lost while the transport was blocked.
            checked = self._active() and monotonic() < deadline
            return checked

        accepted = False
        try:
            accepted = publish(record, deadline=deadline, authorize=authorize) is True
        except Exception:
            pass  # Never forward transport errors or frame data.
        finally:
            publishing = False
        # Always check after transport, even on a refusal or exception.
        active = self._active()
        if not (active and accepted and checked and monotonic() < deadline):
            return self._fail("terminal-delivery-unverified")
        return True

    @property
    def unpublished(self):
        """Whether drained output still waits for its viewport."""
        return self._view is not None and self._view.unpublished

    def expire_idle(self):
        """Close after the user has been idle too long. True once closed."""
        with self._operation():
            if not self._worker.expire_idle():
                return False
            self._close()
            return True

    def output_fileno(self):
        """Where new output will appear, for the supervisor to wait on."""
        return None if self._view is None else self._worker.output_fileno()

    def poll(self, *, publish=True):
        """Drain output and publish at most one fresh viewport.

        ``publish=False`` only keeps the screen current, except before the first
        viewport of a revision. False is not a delivery receipt.
        """
        with self._operation():
            if not self._active():
                return False
            if self._sequence == _MAX_COUNTER:
                return self._fail("terminal-counter-exhausted")
            try:
                if not publish and self._has_frame:
                    self._view.drain()
                    return False
                snapshot = self._view.poll()
                if snapshot is None:
                    if self._active() and not self._has_frame:
                        return self._fail("viewport-output-unavailable")
                    return False
                payload = view.encode_viewport(snapshot, self._columns, self._rows)
            except Exception:
                pass
            else:
                sequence = self._sequence + 1
                if not self._deliver(ViewportFrame(sequence, self._revision, payload)):
                    return False
                self._sequence, self._has_frame = sequence, True
                return True
            return self._fail("viewport-output-unavailable")

    def _valid_command(self, command):
        return (
            self._command_authority is not None
            and type(command) is int
            and 0 < command <= _MAX_COUNTER
        )

    def input(self, content, *, revision, command):
        """Deliver an exact bounded input once; acknowledge only local PTY acceptance."""
        return self._hand_over(content, revision, command, pasted=False)

    def paste(self, content, *, revision, command):
        """Like input(), for pasted text: sanitized, and bracketed when asked for."""
        return self._hand_over(content, revision, command, pasted=True)

    def _hand_over(self, content, revision, command, *, pasted):
        with self._operation():
            if (
                not self._active()
                or not self._has_frame
                or not self._valid_command(command)
                or type(revision) is not int
                or revision != self._revision
                or type(content) is not bytes
                or not 0 < len(content) <= terminal.MAX_INPUT
            ):
                return False
            if pasted:
                try:
                    self._view.drain()  # The paste mode as of now.
                    content = view.paste_bytes(content, self._view.bracketed_paste)
                except Exception:
                    return self._fail("viewport-output-unavailable")
            accepted = not content or self._worker.send(content)
            if not self._active():
                return False
            if accepted is not True:
                return self._fail("terminal-input-unverified")
            return self._deliver(InputAck(command, revision))

    def resize(self, columns, rows, *, revision, command=None):
        """Accept only a current revision; deliver the exact ordered local ack."""
        with self._operation():
            if (
                not self._active()
                or not self._has_frame
                or not (
                    command is None
                    if self._command_authority is None
                    else self._valid_command(command)
                )
                or type(revision) is not int
                or revision != self._revision
                or not view.valid_viewport_size(columns, rows)
            ):
                return False
            if revision == _MAX_COUNTER:
                return self._fail("terminal-counter-exhausted")
            try:
                accepted = self._view.resize(columns, rows)
            except Exception:
                pass
            else:
                if not self._active():
                    return False
                if accepted is True:
                    ack = ResizeAck(revision + 1, columns, rows, command)
                    if not self._deliver(ack):
                        return False
                    self._revision, self._columns, self._rows = (
                        ack.revision,
                        columns,
                        rows,
                    )
                    self._has_frame = False
                    return True
            return self._fail("viewport-output-unavailable")

    def _detach_command(self):
        """Give the supervisor the local result, not a browser delivery receipt."""
        with self._operation():
            if self._command_authority is None or not self._active():
                return None
            self._close()
            return self._worker.status
