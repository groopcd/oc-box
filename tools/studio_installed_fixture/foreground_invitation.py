"""Review one synthetic foreground and read its private invitation."""

import base64
from dataclasses import dataclass
import fcntl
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
_TIOCGPTPEER = 0x5441
_SEND_REVIEW = b"Review Send access on this Studio launch only.\r\n"
_TERMINAL_REVIEW = b"Studio Terminal review for this launch only.\r\n"
_CONNECT_REVIEW = b"Studio terminal review for workspace "
_READ_REVIEW = b"Studio read review for workspace "
_WORKSPACE_REVIEW = b"Studio Backup/Restore and Storage proposal review for "
_SETTINGS_REVIEW = b"Separate Studio Settings review for workspace "
_PANELS_READY = (
    b"Settings was not enabled.\r\n\r\n"
    b"Read approval recorded. Use Show approved panels in the original manager page.\r\n"
    b"Press Enter or Ctrl-C to disconnect Studio.\r\n"
)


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

    def discard(self):
        """Retire an invitation that failed before the one-use display."""
        self._link = None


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


def _read(master, child, *, deadline, match):
    terminal = _identity(master)
    _require(not os.get_blocking(master))
    poller = select.poll()
    poller.register(master, select.POLLIN)
    poller.register(child._pidfd, select.POLLIN)
    body = bytearray()
    try:
        while monotonic() < deadline:
            child._live()
            _require(_identity(master) == terminal)
            events = poller.poll(max(1, int((deadline - monotonic()) * 1000)))
            if not events:
                continue
            _require(events == [(master, select.POLLIN)] and monotonic() < deadline)
            try:
                data = os.read(master, min(4096, _LIMIT + 1 - len(body)))
            except BlockingIOError:
                continue
            _require(data)
            body.extend(data)
            _require(len(body) <= _LIMIT)
            if (value := match(body)) is not None:
                child._live()
                _require(_identity(master) == terminal and monotonic() < deadline)
                _require(not poller.poll(0))
                return value
    finally:
        body.clear()
    raise InvitationRefused()


def _binding(master, child):
    """Require the original child's controlling PTY before writing approval."""
    child._live()
    pid = child._pid
    _require(os.getsid(pid) == os.getpgid(pid) == os.tcgetpgrp(master) == pid)
    fd = fcntl.ioctl(master, _TIOCGPTPEER, os.O_RDONLY | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        slave = _identity(fd)
        for stdio in (0, 1, 2):
            info = os.stat(f"/proc/{pid}/fd/{stdio}")
            _require((info.st_dev, info.st_ino, info.st_rdev) == slave)
        child._live()
        return slave
    finally:
        os.close(fd)


def _unique_prompt(body, marker, prompt):
    start = body.find(marker)
    if start < 0:
        return None
    _require(start == 0 or body[start - 2 : start] == b"\r\n")
    candidate = body[start:]
    if candidate == prompt:
        return True
    _require(prompt.startswith(candidate))  # No different scope or surplus output.
    return None


def _review_scope(master, child, workspace, project, root, deadline):
    _require(
        type(master) is int
        and master >= 3
        and type(child) is HeldSendChild
        and type(workspace) is str
        and re.fullmatch(r"[a-f0-9]{32}", workspace)
        and type(project) is str
        and project.startswith("/")
        and len(project) <= 4096
        and "\0" not in project
        and type(root) is str
        and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", root)
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 600
    )
    child._owned()
    return f"{workspace}\r\nProject: {project!a}\r\n".encode("ascii")


def _review_sequence(master, child, prompts, deadline):
    try:
        slave = None
        for marker, prompt, answer in prompts:
            _read(
                master,
                child,
                deadline=deadline,
                match=lambda body: _unique_prompt(body, marker, prompt),
            )
            current = _binding(master, child)
            if slave is None:
                slave = current
            _require(current == slave and monotonic() < deadline)
            if answer is not None:
                _require(os.write(master, answer) == len(answer))
                _require(_binding(master, child) == slave and monotonic() < deadline)
    except Exception:
        raise InvitationRefused() from None


def review_owner(
    master,
    child,
    *,
    workspace,
    project,
    root,
    provider,
    model,
    create_terminal,
    deadline,
):
    """Answer only the two exact synthetic host reviews, on the original PTY."""
    _require(
        type(provider) is str
        and provider == "fixture"
        and type(model) is str
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", model)
        and type(create_terminal) is bool
    )
    scope = b"Workspace: " + _review_scope(
        master, child, workspace, project, root, deadline
    )
    _require(not getattr(child, "_studio_review_spent", False))
    child._studio_review_spent = True
    send_prompt = (
        _SEND_REVIEW
        + scope
        + f"Native root: {root}\r\n".encode("ascii")
        + b"Use the provider and default-variant model already selected in this workspace.\r\n"
        + b"Enter only IDs, never a key or configuration. Enter alone declines.\r\n"
        + b"Type SEND <root> <provider-id> <model-id>: "
    )
    terminal_prompt = (
        _TERMINAL_REVIEW
        + scope
        + f"Root session: {root}\r\n".encode("ascii")
        + b"Enter alone declines this attempt.\r\n"
        + b"Type CREATE TERMINAL to record approval for this one attempt: "
    )
    _review_sequence(
        master,
        child,
        (
            (
                _SEND_REVIEW,
                send_prompt,
                f"SEND {root} {provider} {model}\n".encode("ascii"),
            ),
            (
                _TERMINAL_REVIEW,
                terminal_prompt,
                b"CREATE TERMINAL\n" if create_terminal else b"\n",
            ),
        ),
        deadline,
    )


def review_panels(
    master,
    child,
    *,
    workspace,
    project,
    root,
    enable_workspace,
    deadline,
    enable_settings=False,
):
    """Approve only the exact read and proposal scopes after manual enrollment."""
    scope = _review_scope(master, child, workspace, project, root, deadline)
    _require(
        type(enable_workspace) is bool
        and type(enable_settings) is bool
        and getattr(child, "_studio_invitation_taken", False)
        and not getattr(child, "_studio_panels_spent", False)
    )
    child._studio_panels_spent = True
    ident = workspace.encode("ascii") + b"\r\n"
    reads = (
        _READ_REVIEW
        + scope
        + b"Subject: original manager document and its Chat and "
        + f"Original OpenCode views for session {root}.\r\n".encode("ascii")
        + b"Both composers can send text with the reviewed native provider and model.\r\n"
        + b"Manager writes require separate host approval.\r\n"
        + b"Read capabilities: logs, sessions, status, storage, storage-measure\r\n"
        + b"Type APPROVE and press Enter to allow these reads: "
    )
    operations = (
        _WORKSPACE_REVIEW
        + ident
        + b"Allow only the original manager document to request an independent host review. "
        + b"Paths and archive passwords stay here. An approved backup or restore "
        + b"disconnects Studio and requires a verified shutdown before any writer runs. "
        + b"Storage removal is not available from Studio.\r\n"
        + b"Type ENABLE WORKSPACE and press Enter to allow these proposals: "
    )
    settings = (
        _SETTINGS_REVIEW
        + ident
        + b"Subject: original manager document (not the native iframe).\r\n"
        + b"Allow it to propose the five future-client preference switches only.\r\n"
        + b"Each proposed save still requires its own separate approval here.\r\n"
        + b"Type ENABLE SETTINGS and press Enter to allow proposals: "
    )
    final_wait = (
        (
            b"Settings proposals enabled. Return here for each exact save review.\r\n",
            b"Settings proposals enabled. Return here for each exact save review.\r\n\r\n"
            b"Read approval recorded. Use Show approved panels in the original manager page.\r\n"
            b"Press Enter or Ctrl-C to disconnect Studio.\r\n",
            None,
        )
        if enable_settings
        else (b"Settings was not enabled.\r\n", _PANELS_READY, None)
    )
    _review_sequence(
        master,
        child,
        (
            (_READ_REVIEW, reads, b"APPROVE\n"),
            (
                _WORKSPACE_REVIEW,
                operations,
                b"ENABLE WORKSPACE\n" if enable_workspace else b"\n",
            ),
            (
                _SETTINGS_REVIEW,
                settings,
                b"ENABLE SETTINGS\n" if enable_settings else b"\n",
            ),
            final_wait,
        ),
        deadline,
    )
    child._studio_panels_ready = True


def review_settings_save(master, child, *, workspace, deadline):
    """Approve one exact Studio Settings save review on the original PTY."""
    _require(
        type(master) is int
        and master >= 3
        and type(child) is HeldSendChild
        and type(workspace) is str
        and re.fullmatch(r"[a-f0-9]{32}", workspace)
        and getattr(child, "_studio_panels_ready", False)
        and not getattr(child, "_studio_settings_save_spent", False)
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 600
    )
    child._studio_settings_save_spent = True
    marker = f"Studio Settings save review for workspace {workspace}\r\n".encode(
        "ascii"
    )
    tail = b"Type SAVE SETTINGS and press Enter to approve this exact save; Enter alone declines: "
    try:
        _read(
            master,
            child,
            deadline=deadline,
            match=lambda body: (
                True
                if (start := body.find(marker)) >= 0 and body[start:].endswith(tail)
                else None
            ),
        )
        slave = _binding(master, child)
        answer = b"SAVE SETTINGS\n"
        _require(os.write(master, answer) == len(answer))
        done = b"Workspace preferences saved and verified for future clients.\r\n"
        _read(
            master,
            child,
            deadline=deadline,
            match=lambda body: True if done in body else None,
        )
        _require(_binding(master, child) == slave and monotonic() < deadline)
    except Exception:
        raise InvitationRefused() from None


def review_session_archive(master, child, *, workspace, session_id, action, deadline):
    """Approve one exact Studio Sessions archive/unarchive review on the original PTY."""
    _require(
        type(master) is int
        and master >= 3
        and type(child) is HeldSendChild
        and type(workspace) is str
        and re.fullmatch(r"[a-f0-9]{32}", workspace)
        and type(session_id) is str
        and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", session_id)
        and action in ("ARCHIVE", "UNARCHIVE")
        and getattr(child, "_studio_panels_ready", False)
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 600
    )
    marker = f"Studio Sessions review: {action} {session_id}\r\n".encode("ascii")
    tail = (
        f"Type {action} SESSION and press Enter to approve this exact change: ".encode(
            "ascii"
        )
    )
    try:
        _read(
            master,
            child,
            deadline=deadline,
            match=lambda body: (
                True
                if (start := body.find(marker)) >= 0 and body[start:].endswith(tail)
                else None
            ),
        )
        slave = _binding(master, child)
        answer = f"{action} SESSION\n".encode("ascii")
        _require(os.write(master, answer) == len(answer))
        done = b"Verified the requested session archive state.\r\n"
        _read(
            master,
            child,
            deadline=deadline,
            match=lambda body: True if done in body else None,
        )
        _require(_binding(master, child) == slave and monotonic() < deadline)
    except Exception:
        raise InvitationRefused() from None


def review_terminal_connection(
    master, child, *, workspace, project, root, pty_id, deadline
):
    """Approve the original document's separate attachment to the known PTY."""
    scope = _review_scope(master, child, workspace, project, root, deadline)
    _require(
        type(pty_id) is str
        and re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", pty_id)
        and getattr(child, "_studio_panels_spent", False)
        and not getattr(child, "_studio_terminal_connect_spent", False)
    )
    child._studio_terminal_connect_spent = True
    prompt = (
        _CONNECT_REVIEW
        + scope
        + f"Root session: {root}\r\nExisting terminal: {pty_id}\r\n".encode("ascii")
        + b"Allow this original Studio document to control this terminal once.\r\n"
        + b"Type CONNECT TERMINAL and press Enter to approve: "
    )
    _review_sequence(
        master, child, ((_CONNECT_REVIEW, prompt, b"CONNECT TERMINAL\n"),), deadline
    )
    _read(
        master,
        child,
        deadline=min(deadline, monotonic() + 2.0),
        match=lambda body: True if body == b"CONNECT TERMINAL\r\n" else None,
    )


def disconnect_reviewed_owner(master, child, *, deadline):
    """Send one normal disconnect only at this foreground's matched wait prompt."""
    _require(
        type(child) is HeldSendChild
        and getattr(child, "_studio_panels_ready", False)
        and not getattr(child, "_studio_disconnect_spent", False)
        and monotonic() < deadline
    )
    child._studio_disconnect_spent = True
    slave = _binding(master, child)
    _require(not select.select([master], [], [], 0)[0] and monotonic() < deadline)
    _require(_binding(master, child) == slave and os.write(master, b"\n") == 1)
    # This requests disconnect only. A fast exit is allowed; the caller must
    # collect the original result, strict EOF, exact reap and stopped readback.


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
    try:
        child._live()
        terminal = _identity(master)
        invitation = _read(master, child, deadline=deadline, match=_parse)
        _bind_native_origin(invitation, child, deadline)
        _require(_identity(master) == terminal and monotonic() < deadline)
        poller = select.poll()
        poller.register(master, select.POLLIN)
        _require(not poller.poll(0))
        child._studio_invitation_taken = True
        return invitation
    except Exception:
        raise InvitationRefused() from None
