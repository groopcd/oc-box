"""Read one original foreground invitation from the private launcher PTY."""

import base64
from dataclasses import dataclass
import errno
import os
import re
import select
import stat
from time import monotonic

from .send_coordination import HeldSendChild


_PROMPT = (
    b"Open this one-use Studio link privately, then finish the host reviews "
    b"before selecting Show approved panels.\r\n"
    b"Press Ctrl-C to disconnect.\r\n"
)
_URL = re.compile(
    rb"(http://manager\.[a-f0-9]{32}\.localhost:([1-9][0-9]{0,4})/studio)"
    rb"#([A-Za-z0-9_-]{43})\r\n"
)
_LIMIT = 8192


class InvitationRefused(ValueError):
    def __init__(self):
        super().__init__("installed-foreground-invitation-unverified")


def _require(ok):
    if not ok:
        raise InvitationRefused()


def _identity(fd):
    meta = os.fstat(fd)
    _require(stat.S_ISCHR(meta.st_mode) and os.isatty(fd))
    return meta.st_dev, meta.st_ino, meta.st_rdev


@dataclass(slots=True, repr=False)
class _Invitation:
    manager_url: str
    native_origin: str | None
    _link: bytes | None

    def take(self):
        """Return the exact manual-open link once, for private display only."""
        link, self._link = self._link, None
        _require(link is not None)
        return link.decode("ascii")


def _parse(body):
    _require(len(body) <= _LIMIT)
    marker = body.find(_PROMPT)
    if marker < 0:
        return None
    _require(marker == 0 or body[marker - 2 : marker] == b"\r\n")
    start = marker + len(_PROMPT)
    end = body.find(b"\r\n", start)
    if end < 0:
        return None
    raw = bytes(body[start : end + 2])
    link = _URL.fullmatch(raw)
    _require(
        link is not None
        and int(link[2]) <= 65535
        and end + 2 == len(body)
        and body.count(b"/studio#") == 1
    )
    token = base64.urlsafe_b64decode(link[3] + b"=")
    _require(len(token) == 32 and base64.urlsafe_b64encode(token)[:-1] == link[3])
    return _Invitation(link[1].decode("ascii"), None, raw[:-2])


def _owner_listeners(pid, deadline):
    root = f"/proc/{pid}"
    _require(os.path.samefile(f"{root}/ns/net", "/proc/self/ns/net"))
    inodes = set()
    with os.scandir(f"{root}/fd") as members:
        for count, member in enumerate(members, 1):
            _require(count <= 512 and monotonic() < deadline)
            try:
                target = os.readlink(member.path)
            except FileNotFoundError:
                continue
            if match := re.fullmatch(r"socket:\[([1-9][0-9]{0,19})\]", target):
                inodes.add(match[1].encode("ascii"))
    sockets = set()
    for table in ("tcp", "tcp6"):
        with open(f"{root}/net/{table}", "rb") as stream:
            raw = stream.read(256 * 1024 + 1)
        _require(len(raw) <= 256 * 1024 and monotonic() < deadline)
        for row in raw.splitlines()[1:]:
            fields = row.split()
            _require(len(fields) >= 10)
            if fields[3] == b"0A" and fields[9] in inodes:
                _require(table == "tcp")
                match = re.fullmatch(rb"0100007F:([0-9A-F]{4})", fields[1])
                _require(match is not None)
                sockets.add((int(match[1], 16), fields[9]))
    _require(len(sockets) == 2 and len({port for port, _ in sockets}) == 2)
    return sockets


def _bind_native_origin(invitation, child, deadline):
    manager = re.fullmatch(
        r"http://manager\.([a-f0-9]{32})\.localhost:([1-9][0-9]{0,4})/studio",
        invitation.manager_url,
    )
    _require(manager is not None)
    manager_port = int(manager[2])
    child._live()
    first = _owner_listeners(child._pid, deadline)
    _require(_owner_listeners(child._pid, deadline) == first)
    child._live()
    ports = {port for port, _ in first}
    _require(manager_port in ports)
    (native_port,) = ports - {manager_port}
    _require(native_port > 0)
    invitation.native_origin = f"http://native.{manager[1]}.localhost:{native_port}"


def take(master, child, *, deadline):
    """Read the live exact child's invitation. The caller owns the PTY and wait."""
    _require(
        type(master) is int
        and master >= 3
        and type(child) is HeldSendChild
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 600
    )
    child._owned()
    _require(not getattr(child, "_studio_invitation_spent", False))
    child._studio_invitation_spent = True
    body = bytearray()
    try:
        child._live()
        terminal = _identity(master)
        _require(not os.get_blocking(master))
        poller = select.poll()
        poller.register(master, select.POLLIN)
        poller.register(child._pidfd, select.POLLIN)
        while monotonic() < deadline:
            child._live()
            _require(_identity(master) == terminal)
            events = poller.poll(max(1, int((deadline - monotonic()) * 1000)))
            if not events:
                continue
            _require(events == [(master, select.POLLIN)] and monotonic() < deadline)
            try:
                data = os.read(master, min(4096, _LIMIT + 1 - len(body)))
            except OSError as error:
                if error.errno == errno.EAGAIN:
                    continue
                raise
            _require(data)
            body.extend(data)
            if (invitation := _parse(body)) is not None:
                _bind_native_origin(invitation, child, deadline)
                child._live()
                _require(_identity(master) == terminal and monotonic() < deadline)
                _require(not poller.poll(0))
                return invitation
    except Exception:
        raise InvitationRefused() from None
    finally:
        body.clear()
    raise InvitationRefused()
