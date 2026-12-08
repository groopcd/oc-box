"""Fixed descriptor plans for an admitted installed foreground.

The exercise loans one primary (two Send slots) or repeat (one Send slot)
plan on the original authenticated bootstrap socket. Each plan has a release
socket and a separate, one-use native/provider result socket.
The installed child adopts only these protocols. Adopting them does not arm
an observation, perform a Send, or authorize a foreground release.

After authorization, bind each ParentSendAttempt to ``plan.held`` with its
own Send window deadline. A finalized result needs all those same child's
Send slots retired, one authenticated packet and EOF, and its exact zero reap.
"""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
import socket
import struct
from threading import active_count, current_thread, main_thread
from time import monotonic, monotonic_ns
from types import SimpleNamespace

from . import send_coordination as send
from . import workspace_release_coordination as release


_ROLES = {
    "primary": (1, ("primary", "primary_original_open_code")),
    "repeat": (2, ("repeat",)),
}
_PLAN = struct.Struct("!BQ32s")  # role, absolute monotonic ns, container digest
_CASE_MAX = 16 * 1024
_SECOND = 10**9
_MAX_SECONDS = 600
_RESULT = b"OSR1"
_REPEAT_RESULT = b"OSR2"
_TERMINAL_CASE_PREFIX = b"OST1\0"
_RESULT_FIELDS = {"binding", "browser", "case_sha256", "role", "sends"}
_REPEAT_PROOF_FIELDS = {
    "repeat_before_send_turns_sha256",
    "repeat_stopped_turns_sha256",
    "repeat_scope_sha256",
    "repeat_verified_prior_stop_receipt_sha256",
    "repeat_reaped_owner_sha256",
}
_SEND_FIELDS = {
    "checks",
    "native",
    "provider_receipt_sha256",
    "provider_requests",
    "queue_id_sha256",
}
_NATIVE_FIELDS = {
    "root_sha256",
    "user_id_sha256",
    "assistant_id_sha256",
    "prompt_sha256",
    "reply_sha256",
}
_CHECKS = {
    "native_assistant_completed",
    "native_inbox_empty",
    "provider_receipt_and_exact_reap",
}
_RESULT_REFUSED = "installed-foreground-result-unverified"


class ForegroundResultRefused(ValueError):
    """Fixed refusal; no partial fields become parent evidence."""


def _result_require(condition):
    if not condition:
        raise ForegroundResultRefused(_RESULT_REFUSED)


def _require(condition):
    if not condition:
        raise ValueError("Unverified installed foreground control plan.")


def _hash(value):
    return sha256(value.encode("ascii")).hexdigest()


def release_scope(commit, admission, workspace, root, container_sha256):
    """Derive the shared scope from frozen inputs plus the pinned container digest."""
    return release.ReleaseScope(
        _hash(commit), admission, _hash(workspace), container_sha256, _hash(root)
    )


def _fresh(expires):
    now = monotonic_ns()
    _require(now < expires <= now + _MAX_SECONDS * _SECOND)


def _case_browser(role, browser):
    return type(browser) is str and (
        browser == "brave" or (browser == "firefox" and role == "primary")
    )


def _result_record(scope, role, browser, case_sha256, evidence, *, repeat=None):
    """Validate the fixed finalized fields independently of other evidence."""
    roles = _ROLES[role][1]
    _result_require(
        _case_browser(role, browser)
        and release._sha(case_sha256)
        and type(evidence) is dict
        and evidence.keys() == set(roles)
    )
    native_ids, provider_ids = set(), set()
    for slot in roles:
        row = evidence[slot]
        _result_require(type(row) is dict and row.keys() == _SEND_FIELDS)
        checks, native = row["checks"], row["native"]
        _result_require(
            type(checks) is dict
            and checks.keys() == _CHECKS
            and all(value is True for value in checks.values())
            and type(native) is dict
            and native.keys() == _NATIVE_FIELDS
            and all(map(release._sha, native.values()))
            and native["root_sha256"] == scope.root_sha256
            and row["queue_id_sha256"] == native["user_id_sha256"]
            and type(row["queue_id_sha256"]) is str
            and type(row["provider_requests"]) is int
            and row["provider_requests"] == 1
            and release._sha(row["provider_receipt_sha256"])
        )
        native_ids.update((native["user_id_sha256"], native["assistant_id_sha256"]))
        provider_ids.add(row["provider_receipt_sha256"])
    _result_require(
        len(native_ids) == 2 * len(roles) and len(provider_ids) == len(roles)
    )
    if role == "repeat":
        _result_require(
            type(repeat) is dict
            and repeat.keys() == _REPEAT_PROOF_FIELDS
            and all(map(release._sha, repeat.values()))
        )
    else:
        _result_require(repeat is None)
    return {
        "binding": scope._wire(),
        "browser": browser,
        "case_sha256": case_sha256,
        "role": role,
        "sends": evidence,
        **({"repeat": repeat} if repeat is not None else {}),
    }


class ParentForegroundControls:
    """Own the fixed windows, scoped role loan, and direct-child result."""

    def __init__(self, role, relay, *, browser, deadline):
        _require(
            type(role) is str
            and role in _ROLES
            and _case_browser(role, browser)
            and type(relay) is release.WorkspaceReleaseRelay
            and type(deadline) in (float, int)
        )
        relay._owned()
        self._expires = int(deadline * _SECOND)
        _fresh(self._expires)
        _require(deadline <= relay._deadline)
        self._role, self._browser, self._relay = role, browser, relay
        self._owner = current_thread(), os.getpid()
        self._reserved = self._spent = self._result_spent = False
        self._terminal_enabled = self._terminal_spent = False
        self._terminal_received = False
        self._scope = self._case_sha256 = None
        self.held = None
        self.repeat_proof = None
        with ExitStack() as cleanup:
            self.attempts = tuple(
                cleanup.enter_context(send.ParentSendAttempt(item))
                for item in _ROLES[role][1]
            )
            self._result, self._result_loan = release._socketpair()
            cleanup.enter_context(self._result)
            cleanup.enter_context(self._result_loan)
            self._result.shutdown(socket.SHUT_WR)
            cleanup.pop_all()

    def _owned(self):
        _require(self._owner == (current_thread(), os.getpid()))

    def reserve(self, commit, admission, workspace, root, *, case_plan):
        """Bind before spawn to the independently reviewed case and role."""
        self._owned()
        _require(not (self._reserved or self._spent))
        scope = self._relay._scope
        _require(
            scope
            == release_scope(commit, admission, workspace, root, scope.container_sha256)
            and self._relay._phase
            == ("new" if self._role == "primary" else "collected")
            and type(case_plan) is bytes
            and len(case_plan) <= _CASE_MAX
        )
        _fresh(self._expires)
        self._scope = scope
        self._case_sha256 = sha256(case_plan).hexdigest()
        self._terminal_enabled = self._role == "primary" and case_plan.startswith(
            _TERMINAL_CASE_PREFIX
        )
        self._reserved = True

    def grant(self, wire, process, pins, *, case_plan=b""):
        """Send the one frame with only the exact Popen's role sockets."""
        self._owned()
        _require(
            self._reserved
            and not self._spent
            and type(case_plan) is bytes
            and len(case_plan) <= _CASE_MAX
            and sha256(case_plan).hexdigest() == self._case_sha256
        )
        self._spent = True
        _fresh(self._expires)
        _require(self._relay._scope is self._scope)
        self.held = send.HeldSendChild(process)
        self.held._live()
        role = _ROLES[self._role][0]
        frame = (
            b"OSF3"
            + pins
            + _PLAN.pack(
                role, self._expires, bytes.fromhex(self._scope.container_sha256)
            )
            + case_plan
        )
        # The existing one-use loans close their sender copies even on failure.
        with self._result_loan, ExitStack() as loans:
            fds = [
                loans.enter_context(attempt.inherit_fd()) for attempt in self.attempts
            ]
            release_fd = (
                self._relay.primary_fd
                if self._role == "primary"
                else self._relay.repeat_fd
            )
            fds.extend((loans.enter_context(release_fd()), self._result_loan.fileno()))
            self.held._live()
            ancillary = [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                    struct.pack(f"={len(fds)}i", *fds),
                )
            ]
            _require(wire.sendmsg([frame], ancillary) == len(frame))

    def take_prepared_terminal(self, witness, clicks, *, workspace, project, deadline):
        """Consume the original live PTY frame before ordinary result collection."""
        from . import prepared_terminal_identity as terminal

        self._owned()
        with terminal._fixed_errors():
            terminal._require(self._terminal_enabled and not self._terminal_spent)
            self._terminal_spent = True
            receipt = terminal.take(self, witness, clicks, workspace, project, deadline)
            self._terminal_received = True
            return receipt

    def _collect_result(self):
        """Return fields only after this foreground's strict EOF and exact reap."""
        self._owned()
        _result_require(not self._result_spent)
        self._result_spent = True
        try:
            with self._result:
                held = self.held
                _result_require(
                    self._spent
                    and (not self._terminal_enabled or self._terminal_received)
                    and self._case_sha256 is not None
                    and self._result_loan.fileno() < 0
                    and type(held) is send.HeldSendChild
                    and not held.custody_lost
                    and held.exit_code is None
                )
                held._owned()
                for attempt in self.attempts:
                    attempt._owned()
                    _result_require(
                        attempt.readback()
                        == send.SendChannelReadback(send.SendPhase.RETIRED, False)
                        and attempt._child is held
                    )

                deadline = self._expires / _SECOND

                def current():
                    send._remaining(deadline)
                    held._peek()  # A still-pinned, unreaped zombie is valid here.

                packet = release._read_one(self._result, held._pid, current, deadline)
                if self._role == "repeat":
                    record = release._decode(
                        packet, _REPEAT_RESULT, _RESULT_FIELDS | {"repeat"}, self._scope
                    )
                    repeat = record["repeat"]
                    _result_require(type(repeat) is dict)
                else:
                    record = release._decode(
                        packet, _RESULT, _RESULT_FIELDS, self._scope
                    )
                    repeat = None
                evidence = record["sends"]
                _result_require(
                    record
                    == _result_record(
                        self._scope,
                        self._role,
                        self._browser,
                        self._case_sha256,
                        evidence,
                        repeat=repeat,
                    )
                )

                if self._role == "primary" and self._browser == "brave":
                    # Preserve the independent history release and its own
                    # exact reap. Both packets must describe the same turns.
                    self._relay.collect(
                        held, chat=self.attempts[0], original=self.attempts[1]
                    )
                    self._match_primary_release(evidence)
                else:
                    held.reap(deadline=min(deadline, monotonic() + send._MAX_SECONDS))
                _result_require(
                    type(held.exit_code) is int
                    and held.exit_code == 0
                    and not held.custody_lost
                )
                self.repeat_proof = repeat
                return evidence
        except Exception:
            raise ForegroundResultRefused(_RESULT_REFUSED) from None

    def _match_primary_release(self, evidence):
        projection = self._relay._record
        for role, ids, provider in zip(
            _ROLES["primary"][1],
            projection.native_ids,
            projection.provider_receipt_sha256s,
            strict=True,
        ):
            row = evidence[role]
            _result_require(
                (row["native"]["user_id_sha256"], row["native"]["assistant_id_sha256"])
                == ids
                and row["provider_receipt_sha256"] == provider
            )

    def close(self):
        """Cancel unretired Send slots; the case owns relay and exact child reap."""
        self._owned()
        self._spent = self._result_spent = True
        self._result.close()
        self._result_loan.close()
        for attempt in self.attempts:
            attempt.cancel()


def _adopt(loans, owner, *args, **kwargs):
    # recvmsg supplied CLOEXEC. Reuse the existing inherited-socket adopter;
    # this very short transition occurs on the single thread before any spawn.
    fd = loans[0]
    os.set_inheritable(fd, True)
    del loans[0]  # The adopter owns closure, including on refusal.
    return owner(fd, *args, **kwargs)


class _ChildResult(release._ReleaseChild):
    """Only the installed console observer can publish a finalized result."""

    def __init__(self, fd, scope, role, case_plan, *, deadline):
        super().__init__(fd, scope, deadline=deadline)
        self._role, self._case_sha256 = role, sha256(case_plan).hexdigest()
        self._terminal_enabled = role == "primary" and case_plan.startswith(
            _TERMINAL_CASE_PREFIX
        )
        self._terminal_spent = False

    def publish(self, *, browser, evidence, repeat=None):
        try:
            with self._use():
                record = _result_record(
                    self._scope,
                    self._role,
                    browser,
                    self._case_sha256,
                    evidence,
                    repeat=repeat,
                )
                release._write_one(
                    self._sock,
                    release._encode(
                        _RESULT if repeat is None else _REPEAT_RESULT, record
                    ),
                    self._current,
                )
        except Exception:
            raise ForegroundResultRefused(_RESULT_REFUSED) from None


@contextmanager
def child_controls(
    frame, loans, *, parent, commit, admission, workspace, root, case_plan
):
    """Consume the exact bootstrap loans before a service or runtime is armed."""
    _require(
        current_thread() is main_thread()
        and active_count() == 1
        and os.getppid() == parent
        and type(frame) is bytes
        and len(frame) == _PLAN.size
        and type(case_plan) is bytes
        and len(case_plan) <= _CASE_MAX
    )
    code, expires, container = _PLAN.unpack(frame)
    _fresh(expires)
    match = next((name for name, row in _ROLES.items() if row[0] == code), None)
    _require(match is not None)
    roles = _ROLES[match][1]
    _require(len(loans) == len(roles) + 2 and not any(map(os.get_inheritable, loans)))
    scope = release_scope(commit, admission, workspace, root, container.hex())
    deadline = expires / _SECOND
    release_type = (
        release.PrimaryReleaseChild
        if match == "primary"
        else release.RepeatReleaseChild
    )
    with ExitStack() as cleanup:
        attempts = {}
        for role in roles:
            attempt = _adopt(loans, send.ChildSendAttempt, role)
            attempts[role] = attempt
            cleanup.callback(attempt.close)
        receiver = _adopt(loans, release_type, scope, deadline=deadline)
        cleanup.callback(receiver.close)
        result = _adopt(loans, _ChildResult, scope, match, case_plan, deadline=deadline)
        cleanup.callback(result.close)
        _require(os.getppid() == parent)
        yield (
            SimpleNamespace(
                role=match,
                scope=scope,
                deadline=deadline,
                sends=attempts,
                release=receiver,
            ),
            result,
        )
