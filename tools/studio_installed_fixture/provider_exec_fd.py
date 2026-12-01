"""One private inherited socket for the fixed Studio provider bootstrap."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from secrets import token_hex
import select
import socket
from struct import Struct
import sys
from time import monotonic
from typing import Callable

from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.web_studio_guest_resident_producer import _EnginePin

from .provider_guest_process import _UNBOUND, _stamp
from .provider_receipts import _require


QUALIFICATION_ROLES = ("qualification_zero", "qualification_nonzero")
_ROLES = ("primary", "primary_original_open_code", "repeat", *QUALIFICATION_ROLES)
_UCRED = Struct("iII")
_FD = Struct("i")
# Linux x86_64 UAPI; not all supported Python builds expose these names.
_SO_PASSPIDFD = 76
_SCM_PIDFD = 4
_ANCILLARY = socket.CMSG_SPACE(_UCRED.size) + socket.CMSG_SPACE(_FD.size)
_ACK = b"ADMIT\n"
_LIMIT = 128


# Runs with the already loaded isolated bootstrap globals. There are no
# command, file, signal or credential values supplied by the socket.
GUEST_HANDOFF = """\
def verify_provider_fd(fd, hello):
    with socket.socket(fileno=fd) as peer:
        if (
            fd < 3 or peer.family != socket.AF_UNIX
            or peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or peer.getsockname() != "" or peer.getpeername() != ""
        ):
            raise ValueError
        os.set_inheritable(fd, False)
        peer.settimeout(5)
        if peer.send(hello) != len(hello) or peer.recv(7) != b"ADMIT\\n":
            raise ValueError
        # Conmon can still hold its inherited copy. Shut down the shared
        # endpoint as well as closing this process's descriptor.
        peer.shutdown(socket.SHUT_RDWR)
"""


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class CheckedPreservedFD:
    """Independent admission of the deployed local Podman/conmon/crun path.

    The private fixture caller must positively qualify FD preservation,
    stream EOF and attached status propagation on the deployed artifacts and
    store. A flag, version string, fixture input or OCI runtime label is not
    a qualification. ``current`` rechecks those artifact/configuration pins
    and the original owner/store within the deadline, returning this object.
    """

    owner: GuestOwnerIdentity
    engine_pin: _EnginePin
    current: Callable[[float], "CheckedPreservedFD | None"]


class CredentialHandoff:
    """Tie exactly one planned exec to its live kernel sender.

    A fresh unnamed endpoint goes only to that direct Popen. The guest sends
    one bounded packet without user-supplied ancillary data, waits for the
    host to pin its identity, then drops the endpoint before serving.
    """

    def __init__(self, role):
        _require(
            sys.platform == "linux"
            and os.uname().machine == "x86_64"
            and type(role) is str
            and role in _ROLES,
            _UNBOUND,
        )
        self.role = role
        self.hello = f"studio-provider-exec-v1 {role} {token_hex(16)}\n".encode("ascii")
        self._parent, self._guest = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        try:
            self._parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self._parent.setsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD, 1)
            self.fd = self._guest.fileno()
            self.stamp = _stamp(os.fstat(self.fd))
            _require(
                self.fd >= 3
                and not self._parent.get_inheritable()
                and not self._guest.get_inheritable(),
                _UNBOUND,
            )
        except BaseException:
            self._guest.close()
            self._parent.close()
            raise
        self._phase = "prepared"

    def __enter__(self):
        _require(self._phase == "prepared", _UNBOUND)
        return self

    def __exit__(self, *_):
        self._phase = "closed"
        self._guest.close()
        self._parent.close()

    def launch_fd(self):
        _require(
            self._phase == "prepared"
            and self._guest.fileno() == self.fd
            and not self._guest.get_inheritable()
            and _stamp(os.fstat(self.fd)) == self.stamp,
            _UNBOUND,
        )
        self._phase = "launching"
        return self.fd

    def launched(self):
        _require(self._phase == "launching", _UNBOUND)
        self._guest.close()
        self._phase = "launched"

    @contextmanager
    def _packet(self, deadline):
        remaining = deadline - monotonic()
        _require(remaining > 0, _UNBOUND)
        self._parent.settimeout(remaining)
        data, control, flags, _ = self._parent.recvmsg(
            _LIMIT, _ANCILLARY, socket.MSG_CMSG_CLOEXEC
        )
        # Dispose of all delivered descriptors, even on a malformed or
        # truncated frame. SCM_RIGHTS is never accepted by this protocol.
        descriptors = {
            fd
            for level, kind, value in control
            if level == socket.SOL_SOCKET and kind in (socket.SCM_RIGHTS, _SCM_PIDFD)
            for (fd,) in _FD.iter_unpack(value[: len(value) // _FD.size * _FD.size])
        }
        try:
            _require(
                not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and monotonic() < deadline,
                _UNBOUND,
            )
            yield data, control
        finally:
            for fd in descriptors:
                os.close(fd)

    @contextmanager
    def claim(self, deadline):
        """Verify the exact packet and loan its kernel pidfd for pinning."""
        _require(self._phase == "launched", _UNBOUND)
        self._phase = "spent"
        with self._packet(deadline) as (data, control):
            fields = {(level, kind): value for level, kind, value in control}
            credentials = fields.get((socket.SOL_SOCKET, socket.SCM_CREDENTIALS), b"")
            handle = fields.get((socket.SOL_SOCKET, _SCM_PIDFD), b"")
            _require(
                data == self.hello
                and len(control) == len(fields) == 2
                and len(credentials) == _UCRED.size
                and len(handle) == _FD.size,
                _UNBOUND,
            )
            pid, uid, gid = _UCRED.unpack(credentials)
            (pidfd,) = _FD.unpack(handle)
            _require(
                pid > 1
                and (uid, gid) == (os.getuid(), os.getgid())
                and pidfd >= 3
                and not os.get_inheritable(pidfd),
                _UNBOUND,
            )
            yield pid, pidfd
        self._phase = "pinned"

    def release(self, deadline):
        _require(self._phase == "pinned", _UNBOUND)
        self._phase = "spent"
        watch = select.poll()
        watch.register(self._parent, select.POLLIN)
        _require(not watch.poll(0), _UNBOUND)
        remaining = deadline - monotonic()
        _require(remaining > 0, _UNBOUND)
        self._parent.settimeout(remaining)
        _require(self._parent.send(_ACK) == len(_ACK), _UNBOUND)
        with self._packet(deadline) as (data, control):
            _require(not (data or control), _UNBOUND)
