"""One private Send window between the exercise and its installed foreground.

The trusted exercise loans one fd via pass_fds to its verified direct launch,
then binds the held Popen. The admitted child adopts the fd before starting
other children and calls ChildSendAttempt.observe on the original foreground
with its PreparedSendWitness. Both sides use a deadline within the current
case and owner's budget. Each kernel-delimited packet has fixed version, role
and operation bytes and the sending process's Linux credentials.

The exercise owns exclusive direct-child waits and the independent provider
and graphical checks. After wait_ready(), recheck the selected control, then
start() and dispatch at most one gesture within the same deadline. Use
finish() after the gesture's checks, or cancel() on uncertainty. The local
flags and ACK do not make witness liveness and GUI dispatch atomic.
wait_retired() checks the channel; the child keeps the actual native receipt.
Reap the held child separately after the real foreground shutdown.
"""

from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import IntEnum
import os
import select
import socket
import struct
from subprocess import Popen
from threading import Event, Thread, current_thread, main_thread
from time import monotonic


_ROLES = {"primary": b"\x01", "primary_original_open_code": b"\x02", "repeat": b"\x03"}
_MAGIC = b"OSW1"
_SIZE = len(_MAGIC) + 2
_READY, _START, _ACK = b"R", b"S", b"A"
_FINISH, _CANCEL, _RETIRED = b"F", b"C", b"X"
_CRED = struct.Struct("=iII")
_MAX_SECONDS = 180
_STEP = 0.01
_EXIT = os.WEXITED | os.WNOHANG
_BROKEN = select.POLLERR | select.POLLHUP | select.POLLNVAL


class SendCoordinationRefused(Exception):
    """Fixed local failure category."""


def _require(ok, category="send-coordination-unverified"):
    if not ok:
        raise SendCoordinationRefused(category)


def _role(role):
    _require(type(role) is str and role in _ROLES, "send-role-unverified")
    return _ROLES[role]


def _deadline(deadline):
    now = monotonic()
    _require(
        type(deadline) in (float, int) and now < deadline <= now + _MAX_SECONDS,
        "send-deadline-unavailable",
    )


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "send-coordination-timeout")
    return remaining


def _poll(fd, mask, seconds=0):
    poll = select.poll()
    poll.register(fd, mask)
    events = poll.poll(int(seconds * 1000))
    return events[0][1] if events else 0


def _credentials(pid):
    return _CRED.pack(pid, os.getuid(), os.getgid())


class HeldSendChild:
    """Retain the caller's exact Popen and its kernel-confirmed direct custody.

    The caller must exclusively own waits from spawn onward. Keep this object
    through foreground shutdown, even if a channel refuses. No signals are
    sent here. A later reap can establish cleanup without erasing prior loss.
    """

    def __init__(self, process):
        _require(
            type(process) is Popen and process.returncode is None,
            "send-child-custody-unverified",
        )
        self._process = process
        self._thread, self._parent = current_thread(), os.getpid()
        self._pid = process.pid
        self._pidfd = None
        self._exit_code = None
        self._custody_lost = False
        try:
            self._pidfd = os.pidfd_open(self._pid)
            self._peek()
        except (AttributeError, OSError, SendCoordinationRefused):
            self._drop()
            raise SendCoordinationRefused("send-child-custody-unverified") from None
        except BaseException:
            self._drop()
            raise

    def _drop(self):
        if self._pidfd is not None:
            os.close(self._pidfd)
            self._pidfd = None

    def _owned(self):
        _require(
            current_thread() is self._thread and os.getpid() == self._parent,
            "send-child-custody-unverified",
        )

    def _peek(self):
        try:
            _require(
                self._pidfd is not None
                and self._process.pid == self._pid
                and self._process.returncode is None,
                "send-child-custody-unverified",
            )
            return os.waitid(os.P_PIDFD, self._pidfd, _EXIT | os.WNOWAIT)
        except (OSError, SendCoordinationRefused):
            self._custody_lost = True
            self._drop()
            raise SendCoordinationRefused("send-child-custody-unverified") from None

    @property
    def exit_code(self):
        return self._exit_code

    @property
    def custody_lost(self):
        return self._custody_lost

    def _live(self):
        self._owned()
        _require(
            not self.custody_lost and self.exit_code is None and self._peek() is None,
            "send-child-not-live",
        )

    def reap(self, *, deadline):
        """Return the measured exit, or None with sticky custody loss."""
        self._owned()
        _deadline(deadline)
        if self.exit_code is not None:
            return self.exit_code
        try:
            while True:
                _remaining(deadline)
                status = self._peek()
                if status is not None:
                    _remaining(deadline)
                    _require(
                        status.si_pid == self._pid
                        and status.si_uid == os.getuid()
                        and status.si_code
                        in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED)
                        and os.waitid(os.P_PIDFD, self._pidfd, _EXIT) == status,
                        "send-child-reap-unverified",
                    )
                    code = status.si_status
                    if status.si_code != os.CLD_EXITED:
                        code = -code
                    # Preserve the measured status on the held Popen; its
                    # fallback for a competing reaper cannot prove an exit.
                    self._process.returncode = self._exit_code = code
                    self._drop()
                    return code
                _poll(self._pidfd, select.POLLIN, _remaining(deadline))
        except OSError:
            self._custody_lost = True
            self._drop()
            return None
        except SendCoordinationRefused:
            self._custody_lost = True
            return None
        except KeyboardInterrupt:
            self._custody_lost = True
            raise


class _Channel:
    def __init__(self, sock, role):
        self.sock, self.role = sock, role

    def send(self, operation):
        _require(self.sock.send(_MAGIC + self.role + operation) == _SIZE)

    def receive(self, pid):
        """One kernel-delimited packet; None means no packet, b'' strict EOF."""
        try:
            data, controls, flags, _ = self.sock.recvmsg(
                _SIZE, socket.CMSG_SPACE(_CRED.size), socket.MSG_CMSG_CLOEXEC
            )
        except BlockingIOError:
            return None
        for level, kind, value in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                # Even a refused packet can install descriptors into this process.
                for (fd,) in struct.iter_unpack("=i", value):
                    os.close(fd)
        _require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        if not (data or controls):
            return b""
        credential = (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _credentials(pid))
        _require(
            controls == [credential]
            and len(data) == _SIZE
            and data.startswith(_MAGIC + self.role)
        )
        return data[-1:]

    def expect(self, operation, pid, deadline, current):
        while True:
            current()
            packet = self.receive(pid)
            if packet is not None:
                _require(packet == operation)
                current()
                return
            _poll(self.sock, select.POLLIN, min(_STEP, _remaining(deadline)))

    def quiet(self, pid):
        _require(self.receive(pid) is None)

    def abort(self):
        with suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)


class SendPhase(IntEnum):
    NEW = 0
    BOUND = 1
    READY = 2
    START_SENT = 3
    ACKNOWLEDGED = 4
    FINISH_SENT = 5
    RETIRED = 6


@dataclass(frozen=True, slots=True)
class SendChannelReadback:
    phase: SendPhase
    lost: bool


class ParentSendAttempt:
    """A fresh socketpair for one already planned role, consumed once."""

    def __init__(self, role):
        role = _role(role)
        self._thread, self._parent = current_thread(), os.getpid()
        self._phase, self._lost, self._exported = SendPhase.NEW, False, False
        self._child = None
        try:
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                for endpoint in (parent, child):
                    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                    endpoint.setblocking(False)
            except BaseException:
                parent.close()
                child.close()
                raise
        except (AttributeError, OSError):
            raise SendCoordinationRefused("send-channel-unavailable") from None
        self._wire, self._inherit = _Channel(parent, role), child

    def _owned(self):
        _require(current_thread() is self._thread and os.getpid() == self._parent)

    @contextmanager
    def inherit_fd(self):
        """One loan for the direct launch via pass_fds; no inheritable parent copy."""
        self._owned()
        _require(not (self._exported or self._lost))
        self._exported = True
        try:
            yield self._inherit.fileno()
        finally:
            self._inherit.close()

    def bind(self, child, *, deadline):
        self._owned()
        _require(
            self._phase is SendPhase.NEW
            and not self._lost
            and self._exported
            and self._inherit.fileno() == -1
            and type(child) is HeldSendChild
        )
        try:
            _deadline(deadline)
            child._live()
        except SendCoordinationRefused:
            self.cancel()
            raise
        self._child, self._deadline = child, deadline
        self._phase = SendPhase.BOUND

    def readback(self):
        return SendChannelReadback(self._phase, self._lost)

    def _current(self):
        _remaining(self._deadline)
        self._child._live()

    @contextmanager
    def _advance(self, previous, following):
        self._owned()
        _require(not self._lost and self._phase is previous)
        try:
            self._current()
            yield self._child._pid
            self._current()
        except OSError:
            self.cancel()
            raise SendCoordinationRefused("send-channel-unavailable") from None
        except BaseException:
            self.cancel()
            raise
        self._phase = following

    def wait_ready(self):
        with self._advance(SendPhase.BOUND, SendPhase.READY) as pid:
            self._wire.expect(_READY, pid, self._deadline, self._current)
            self._wire.quiet(pid)

    def start(self):
        """Authorize only the next gesture, after the child has armed locally."""
        with self._advance(SendPhase.READY, SendPhase.ACKNOWLEDGED) as pid:
            self._wire.quiet(pid)
            self._phase = SendPhase.START_SENT
            self._wire.send(_START)
            self._wire.expect(_ACK, pid, self._deadline, self._current)
            self._wire.quiet(pid)

    def finish(self):
        """After the independent gesture and its checks, half-close the command side."""
        with self._advance(SendPhase.ACKNOWLEDGED, SendPhase.FINISH_SENT) as pid:
            self._wire.quiet(pid)
            self._wire.send(_FINISH)
            self._wire.sock.shutdown(socket.SHUT_WR)

    def wait_retired(self):
        """Require one terminal control and EOF while the same owner is live."""
        with self._advance(SendPhase.FINISH_SENT, SendPhase.RETIRED) as pid:
            self._wire.expect(_RETIRED, pid, self._deadline, self._current)
            self._wire.expect(b"", pid, self._deadline, self._current)
            self._wire.sock.close()

    def cancel(self):
        self._owned()
        if self._lost or self._phase is SendPhase.RETIRED:
            return
        self._lost = True
        if SendPhase.BOUND <= self._phase < SendPhase.FINISH_SENT:
            with suppress(SendCoordinationRefused, OSError):
                self._wire.send(_CANCEL)
        self._wire.abort()
        self._wire.sock.close()
        self._inherit.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cancel()


class ChildSendAttempt:
    """Consume one inherited socket early, then observe on the child foreground."""

    def __init__(self, inherited_fd, role):
        self._role, self._pid = role, os.getpid()
        self._parent = os.getppid()
        encoded = _role(role)
        _require(
            current_thread() is main_thread()
            and self._parent > 0
            and type(inherited_fd) is int
            and inherited_fd >= 3
        )
        adopted = None
        consumed = False
        try:
            _require(os.get_inheritable(inherited_fd))
            consumed = True
            os.set_inheritable(inherited_fd, False)
            adopted = socket.socket(fileno=inherited_fd)
            _require(
                adopted.family == socket.AF_UNIX
                and adopted.type == socket.SOCK_SEQPACKET
                and adopted.getsockname() == adopted.getpeername() == ""
                and adopted.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and adopted.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size
                )
                == _credentials(self._parent)
                and os.getppid() == self._parent
            )
            adopted.setblocking(False)
        except BaseException as error:
            if adopted is not None:
                adopted.close()
            elif consumed:
                with suppress(OSError):
                    os.close(inherited_fd)
            if isinstance(error, (OSError, SendCoordinationRefused)):
                raise SendCoordinationRefused("send-inheritance-unverified") from None
            raise
        self._wire = _Channel(adopted, encoded)
        self._spent = False

    def _parent_live(self, deadline):
        _remaining(deadline)
        # FINISH ends the parent's write half. A later full hangup still
        # cancels the observation while the foreground settles native state.
        _require(os.getppid() == self._parent and not _poll(self._wire.sock, _BROKEN))

    def _coordinate(self, deadline, ready, started, finished, cancelled, done):
        """Bridge the fixed controls to Events; all native work stays foreground."""
        wire, parent = self._wire, self._parent

        def current():
            self._parent_live(deadline)
            _require(not cancelled.is_set())

        def armed():
            current()
            _require(ready.is_set() and not done.is_set())

        clean = False
        try:
            while True:
                current()
                _require(not done.is_set())
                wire.quiet(parent)
                if ready.wait(min(_STEP, _remaining(deadline))):
                    break
            armed()
            wire.quiet(parent)
            wire.send(_READY)
            wire.expect(_START, parent, deadline, armed)
            wire.quiet(parent)
            started.set()
            armed()
            wire.send(_ACK)
            wire.expect(_FINISH, parent, deadline, armed)
            wire.expect(b"", parent, deadline, armed)
            finished.set()
            while not done.wait(min(_STEP, _remaining(deadline))):
                current()
            current()
            clean = True
        except (OSError, SendCoordinationRefused):
            pass
        finally:
            if not clean:
                cancelled.set()
                wire.abort()

    def _owned(self):
        _require(current_thread() is main_thread() and os.getpid() == self._pid)

    def observe(self, witness, *, deadline):
        """Return only the child's local native receipt; spend this slot on refusal."""
        self._owned()
        _require(not self._spent)
        self._spent = True

        ready, started, finished, cancelled, done = (Event() for _ in range(5))
        clean = False
        try:
            from .native_send_witness import NativeReceipt, PreparedSendWitness

            _deadline(deadline)
            _require(type(witness) is PreparedSendWitness)
            self._parent_live(deadline)
            worker = Thread(
                target=self._coordinate,
                args=(deadline, ready, started, finished, cancelled, done),
                daemon=True,
            )
            worker.start()
            try:
                receipt = witness.observe(
                    self._role,
                    deadline=deadline,
                    ready=ready,
                    gesture_started=started,
                    gesture_finished=finished,
                    cancelled=cancelled,
                )
                _require(type(receipt) is NativeReceipt and receipt.role == self._role)
            except BaseException:
                cancelled.set()
                raise
            finally:
                done.set()
                worker.join(max(0, deadline - monotonic()))
            _require(
                not worker.is_alive()
                and not (cancelled.is_set() or ready.is_set())
                and started.is_set()
                and finished.is_set()
            )
            self._parent_live(deadline)
            self._wire.send(_RETIRED)
            self._wire.sock.shutdown(socket.SHUT_WR)
            _remaining(deadline)
            clean = True
            return receipt
        except OSError:
            raise SendCoordinationRefused("send-channel-unavailable") from None
        finally:
            if not clean:
                cancelled.set()
                self._wire.abort()
            self._wire.sock.close()

    def close(self):
        self._owned()
        if not self._spent:
            self._spent = True
            self._wire.abort()
            self._wire.sock.close()
