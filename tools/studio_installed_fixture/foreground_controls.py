"""Fixed descriptor plans for an admitted installed foreground.

The exercise loans one primary (two Send slots and release) or repeat (one
Send slot and release) plan on the original authenticated bootstrap socket.
The installed child adopts only these protocols. Adopting them does not arm
an observation, perform a Send, or authorize a foreground release.

After authorization, bind each ParentSendAttempt to ``plan.held`` with its
own Send window deadline. The parent still collects or delivers through the
existing relay and owns the exact direct child's reap.
"""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
import socket
import struct
from threading import active_count, current_thread, main_thread
from time import monotonic_ns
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


class ParentForegroundControls:
    """Own only the case's fixed Send windows and one scoped role loan."""

    def __init__(self, role, relay, *, deadline):
        _require(
            type(role) is str
            and role in _ROLES
            and type(relay) is release.WorkspaceReleaseRelay
            and type(deadline) in (float, int)
        )
        relay._owned()
        self._expires = int(deadline * _SECOND)
        _fresh(self._expires)
        _require(deadline <= relay._deadline)
        self._role, self._relay = role, relay
        self._owner = current_thread(), os.getpid()
        self._reserved = self._spent = False
        self._scope = None
        self.held = None
        with ExitStack() as cleanup:
            self.attempts = tuple(
                cleanup.enter_context(send.ParentSendAttempt(item))
                for item in _ROLES[role][1]
            )
            cleanup.pop_all()

    def _owned(self):
        _require(self._owner == (current_thread(), os.getpid()))

    def reserve(self, commit, admission, workspace, root):
        """Bind before spawn to the independently reviewed case and role."""
        self._owned()
        _require(not (self._reserved or self._spent))
        scope = self._relay._scope
        _require(
            scope
            == release_scope(commit, admission, workspace, root, scope.container_sha256)
            and self._relay._phase
            == ("new" if self._role == "primary" else "collected")
        )
        _fresh(self._expires)
        self._scope = scope
        self._reserved = True

    def grant(self, wire, process, pins, *, case_plan=b""):
        """Send the one frame with only the exact Popen's role sockets."""
        self._owned()
        _require(
            self._reserved
            and not self._spent
            and type(case_plan) is bytes
            and len(case_plan) <= _CASE_MAX
        )
        self._spent = True
        _fresh(self._expires)
        _require(self._relay._scope is self._scope)
        self.held = send.HeldSendChild(process)
        self.held._live()
        role = _ROLES[self._role][0]
        frame = (
            b"OSF2"
            + pins
            + _PLAN.pack(
                role, self._expires, bytes.fromhex(self._scope.container_sha256)
            )
            + case_plan
        )
        # The existing one-use loans close their sender copies even on failure.
        with ExitStack() as loans:
            fds = [
                loans.enter_context(attempt.inherit_fd()) for attempt in self.attempts
            ]
            release_fd = (
                self._relay.primary_fd
                if self._role == "primary"
                else self._relay.repeat_fd
            )
            fds.append(loans.enter_context(release_fd()))
            self.held._live()
            ancillary = [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                    struct.pack(f"={len(fds)}i", *fds),
                )
            ]
            _require(wire.sendmsg([frame], ancillary) == len(frame))

    def close(self):
        """Cancel unretired Send slots; the case owns relay and exact child reap."""
        self._owned()
        self._spent = True
        for attempt in self.attempts:
            attempt.cancel()


def _adopt(loans, owner, *args, **kwargs):
    # recvmsg supplied CLOEXEC. Reuse the existing inherited-socket adopter;
    # this very short transition occurs on the single thread before any spawn.
    fd = loans[0]
    os.set_inheritable(fd, True)
    del loans[0]  # The adopter owns closure, including on refusal.
    return owner(fd, *args, **kwargs)


@contextmanager
def child_controls(frame, loans, *, parent, commit, admission, workspace, root):
    """Consume the exact bootstrap loans before a service or runtime is armed."""
    _require(
        current_thread() is main_thread()
        and active_count() == 1
        and os.getppid() == parent
        and type(frame) is bytes
        and len(frame) == _PLAN.size
    )
    code, expires, container = _PLAN.unpack(frame)
    _fresh(expires)
    match = next((name for name, row in _ROLES.items() if row[0] == code), None)
    _require(match is not None)
    roles = _ROLES[match][1]
    _require(len(loans) == len(roles) + 1 and not any(map(os.get_inheritable, loans)))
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
        _require(os.getppid() == parent)
        yield SimpleNamespace(
            role=match, scope=scope, deadline=deadline, sends=attempts, release=receiver
        )
