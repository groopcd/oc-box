"""Native V2 persistent-session shell client.

The ordinary in-workspace client receives its service credential in the
environment and clears it before requesting a shell. Ctrl-] detaches without
removing the persistent terminal. A protected Studio client can supply a
private connected transport for one already-created, verified PTY.
"""

import base64
import hashlib
import json
import os
import re
import select
import signal
import socket
import struct
import sys
import termios
import time
import tty
from urllib.parse import quote, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, ProxyHandler

MAX_FRAME = 16 * 1024 * 1024
EXISTING_ONLY_ARGUMENT = (
    "existing-only"  # Internal helper protocol, not an oc-box CLI option.
)
RESIDENT_ARGUMENT = "resident-existing-pty"  # Internal private Studio helper.
RESIDENT_MINTED_ARGUMENT = "resident-minted-pty"
# Internal to the exact minted helper exec. Disjoint from its error status (1)
# and Podman's exec errors (125–127) or signal-derived statuses (128+).
RESIDENT_MINTED_EXITED_ZERO = 42
_LEGACY_RESIDENT_VERSION = "2.4.1"
_STABLE_V2 = re.compile(r"2\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})")
_NORMAL_CLOSE = struct.pack("!H", 1000)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class WebSocket:
    def __init__(
        self, address, path, authorization, *, _connected=None, _deadline=None
    ):
        if _connected is None:
            self.socket = socket.create_connection(
                (address.hostname, address.port), timeout=10
            )
        else:
            self.socket = _connected
        self.buffer = bytearray()
        self.fragment = bytearray()
        self.fragment_type = None
        try:

            def bounded():
                if _connected is not None:
                    left = _deadline - time.monotonic()
                    if not 0 < left <= 10:
                        raise ValueError("Private terminal WebSocket deadline expired.")
                    self.socket.settimeout(left)

            key = base64.b64encode(os.urandom(16)).decode()
            request = f"GET {path} HTTP/1.1\r\nHost: {address.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: {authorization}\r\n\r\n"
            bounded()
            self.socket.sendall(request.encode())
            while b"\r\n\r\n" not in self.buffer:
                bounded()
                chunk = self.socket.recv(4096)
                if not chunk:
                    raise ValueError("Incomplete terminal WebSocket handshake.")
                self.buffer.extend(chunk)
                if len(self.buffer) > 65536:
                    raise ValueError("Invalid terminal WebSocket handshake.")
            headers, extra = bytes(self.buffer).split(b"\r\n\r\n", 1)
            expected = base64.b64encode(
                hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(),
                    usedforsecurity=False,
                ).digest()
            ).decode()
            values = {
                line.split(b":", 1)[0].lower(): line.split(b":", 1)[1].strip()
                for line in headers.split(b"\r\n")[1:]
                if b":" in line
            }
            status = headers.split(b"\r\n", 1)[0].split(b" ")
            if (
                len(status) < 2
                or status[1] != b"101"
                or values.get(b"sec-websocket-accept") != expected.encode()
                or values.get(b"upgrade", b"").lower() != b"websocket"
            ):
                raise ValueError("Persistent terminal connection was refused.")
            if _connected is not None:
                fields = headers.split(b"\r\n")[1:]
                if (
                    len(values) != len(fields)
                    or status[0] != b"HTTP/1.1"
                    or values.get(b"connection", b"").lower() != b"upgrade"
                    or any(
                        header in values
                        for header in (
                            b"location",
                            b"set-cookie",
                            b"set-cookie2",
                            b"transfer-encoding",
                            b"sec-websocket-extensions",
                            b"sec-websocket-protocol",
                        )
                    )
                ):
                    raise ValueError(
                        "Private persistent terminal upgrade was not verified."
                    )
            self.buffer = bytearray(extra)
            bounded()
            self.socket.settimeout(None)
        except BaseException:
            self.socket.close()
            raise

    def send(self, payload, opcode=2):
        mask = os.urandom(4)
        size = len(payload)
        header = bytes([0x80 | opcode])
        header += (
            bytes([0x80 | size])
            if size < 126
            else bytes([0x80 | 126]) + struct.pack("!H", size)
            if size < 65536
            else bytes([0x80 | 127]) + struct.pack("!Q", size)
        )
        self.socket.sendall(
            header
            + mask
            + bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        )

    def frames(self):
        frames = []
        while len(self.buffer) >= 2:
            first, second = self.buffer[:2]
            length = second & 127
            header = 2 + (2 if length == 126 else 8 if length == 127 else 0)
            if len(self.buffer) < header:
                break
            if length >= 126:
                length = struct.unpack(
                    "!H" if length == 126 else "!Q", self.buffer[2:header]
                )[0]
            if length > MAX_FRAME or first & 0x70 or second & 0x80:
                raise ValueError("Invalid terminal WebSocket frame.")
            if len(self.buffer) < header + length:
                break
            payload = bytes(self.buffer[header : header + length])
            del self.buffer[: header + length]
            opcode = first & 15
            if opcode >= 8:
                if not first & 0x80 or length > 125:
                    raise ValueError("Invalid terminal WebSocket control frame.")
                if opcode == 9:
                    self.send(payload, 10)
                elif opcode == 8:
                    frames.append((8, payload))
                elif opcode != 10:
                    raise ValueError("Unsupported terminal WebSocket control frame.")
                continue
            if opcode in (1, 2):
                if self.fragment_type is not None:
                    raise ValueError("Invalid terminal WebSocket fragmentation.")
                self.fragment_type = opcode
            elif opcode != 0 or self.fragment_type is None:
                raise ValueError("Invalid terminal WebSocket data frame.")
            self.fragment.extend(payload)
            if len(self.fragment) > MAX_FRAME:
                raise ValueError("Oversized terminal WebSocket message.")
            if first & 0x80:
                frames.append((self.fragment_type, bytes(self.fragment)))
                self.fragment.clear()
                self.fragment_type = None
        return frames

    def close(self):
        try:
            self.send(struct.pack("!H", 1000), 8)
        except OSError:
            pass
        self.socket.close()


def output(content):
    view = memoryview(content)
    while view:
        written = os.write(sys.stdout.fileno(), view)
        if not written:
            raise OSError("Terminal output closed.")
        view = view[written:]


def terminal_size():
    try:
        value = os.get_terminal_size(sys.stdout.fileno())
        return min(65535, value.columns or 80), min(65535, value.lines or 24)
    except OSError:
        return 80, 24


def choose_terminal(request, session, cwd, *, existing_only: bool = False):
    if type(existing_only) is not bool:
        raise ValueError("Invalid native session terminal mode.")
    base = "/api/experimental/session/" + session + "/terminal"
    response = request("GET", base)
    if existing_only:
        terminals = response.get("data") if isinstance(response, dict) else None
        read = request("GET", base + "/read")
        current = read.get("data") if isinstance(read, dict) else None
        ident = current.get("ptyID") if isinstance(current, dict) else None
        if (
            not isinstance(terminals, list)
            or not isinstance(ident, str)
            or not re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", ident)
        ):
            raise ValueError("Current session terminal is unavailable.")
        matches = [
            item
            for item in terminals
            if isinstance(item, dict) and item.get("id") == ident
        ]
        if len(matches) != 1 or matches[0].get("status") != "running":
            raise ValueError("Current session terminal is unavailable.")
        return matches[0]
    terminals = response["data"]
    running = [
        terminal for terminal in terminals if terminal.get("status") == "running"
    ]
    if running:
        current = request("GET", base + "/read")["data"]
        return next(
            (
                terminal
                for terminal in running
                if current and terminal["id"] == current["ptyID"]
            ),
            running[-1],
        )
    cols, rows = terminal_size()
    return request(
        "POST",
        base,
        {
            "args": [],
            "cwd": cwd,
            "title": "Terminal",
            "env": {},
            "size": {"cols": cols, "rows": rows},
        },
    )["data"]


def _resident_pty(info, pty_id, session_id, cwd):
    """Pin the running process behind the reviewed native PTY."""
    if (
        type(info) is not dict
        or info.get("id") != pty_id
        or info.get("sessionID") != session_id
        or info.get("cwd") != cwd
        or info.get("status") != "running"
        or type(pid := info.get("pid")) is not int
        or not 0 < pid <= 2**31 - 1
    ):
        raise ValueError("Reviewed persistent terminal changed.")
    return pid


def _verify_first_pty(info, terminals, current, pty_id, pid, session, cwd):
    """Match the mint receipt against both native readbacks before control."""
    if (
        current is not None
        or type(terminals) is not list
        or len(terminals) != 1
        or _resident_pty(terminals[0], pty_id, session, cwd) != pid
        or _resident_pty(info, pty_id, session, cwd) != pid
    ):
        raise ValueError("Reviewed persistent terminal changed.")


def _minted_terminal(request, session, cwd, pty_id, pid):
    base = "/api/experimental/session/" + session + "/terminal"

    def get(path):
        response = request("GET", path)
        if type(response) is not dict or response.keys() != {"data"}:
            raise ValueError("Reviewed persistent terminal unavailable.")
        return response["data"]

    info = get("/api/experimental/persistent-pty/" + pty_id)
    _verify_first_pty(info, get(base), get(base + "/read"), pty_id, pid, session, cwd)
    return info


def _unique_fields(pairs):
    value = {}
    for key, field in pairs:
        if key in value:
            raise ValueError("Reviewed terminal response unavailable.")
        value[key] = field
    return value


def _native_offset(value):
    return type(value) is int and 0 <= value <= 2**53 - 1


def _terminal_events(stream, accepting_input, *, private):
    if not private:
        readers = [stream] + ([sys.stdin] if accepting_input else [])
        readable, _, _ = select.select(readers, [], [], 0.2)
        return stream in readable, sys.stdin in readable

    # The inherited descriptor can be above select(2)'s fd limit. Always
    # observe the client PTY's hangup, even before replay permits input.
    poller = select.poll()
    poller.register(stream, select.POLLIN)
    local_fd = sys.stdin.fileno()
    poller.register(local_fd, select.POLLIN if accepting_input else 0)
    events = dict(poller.poll(200))
    local = events.get(local_fd, 0)
    if local & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
        raise BrokenPipeError()
    return bool(events.get(stream.fileno())), bool(local & select.POLLIN)


def run(
    address,
    session,
    cwd,
    *,
    existing_only: bool = False,
    resident=None,
    minted_project=None,
    resident_version=_LEGACY_RESIDENT_VERSION,
    _transport=None,
):
    if minted_project is not None and (
        type(resident) is not tuple
        or len(resident) != 4
        or type(minted_project) is not str
        or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", minted_project) is None
    ):
        raise ValueError("Invalid reviewed resident terminal identity.")
    if resident is not None and (
        not existing_only
        or type(resident_version) is not str
        or _STABLE_V2.fullmatch(resident_version) is None
        or type(resident) is not tuple
        or len(resident) not in (3, 4)
        or not re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", resident[0])
        or type(resident[1]) is not int
        or not 0 < resident[1] <= 2**31 - 1
        or not re.fullmatch(r"[A-Za-z0-9_-]{24}", resident[2])
        or (
            len(resident) == 4
            and (type(resident[3]) is not int or not 0 < resident[3] <= 2**31 - 1)
        )
    ):
        raise ValueError("Invalid reviewed resident terminal identity.")
    if _transport is not None and minted_project is None:
        raise ValueError("Private terminal transport requires an exact minted PTY.")
    parsed = urlparse(address)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r"ses[A-Za-z0-9_-]{1,200}", session)
    ):
        raise ValueError("Invalid private session terminal endpoint.")
    if _transport is None:
        authorization = (
            "Basic "
            + base64.b64encode(
                ("opencode:" + os.environ.pop("OPENCODE_PASSWORD")).encode()
            ).decode()
        )
        opener = build_opener(
            ProxyHandler({}), *([_NoRedirect()] if resident is not None else [])
        )

        def request(method, path, data=None):
            req = Request(
                address + path,
                method=method,
                data=json.dumps(data).encode() if data is not None else None,
                headers={
                    "Authorization": authorization,
                    "Content-Type": "application/json",
                },
            )
            with opener.open(req, timeout=15) as response:
                if resident is not None:
                    body = response.read(MAX_FRAME + 1)
                    if not 0 < len(body) <= MAX_FRAME:
                        raise ValueError("Reviewed terminal response unavailable.")
                    return json.loads(
                        body,
                        object_pairs_hook=_unique_fields
                        if minted_project is not None
                        else None,
                    )
                return json.load(response)

        def upgrade(path):
            return WebSocket(parsed, path, authorization)
    else:
        request, upgrade = _transport
        if not callable(request) or not callable(upgrade):
            raise ValueError("Private terminal transport is unavailable.")

    info = request("GET", "/api/info")
    capabilities = info.get("capabilities", {})
    if type(capabilities) is not dict:
        raise ValueError("Invalid native session terminal capabilities.")
    if capabilities.get("persistentPty") is False:
        raise ValueError(
            "This OpenCode service does not support session shell terminals."
        )
    if resident is not None:
        expected_pty, expected_pid, attachment = resident[:3]
        if (
            info.get("version") != resident_version
            or type(info.get("pid")) is not int
            or info["pid"] != expected_pid
            or info.get("urls") != [address]
            or capabilities.get("persistentPty") is not True
        ):
            raise ValueError("Original resident terminal service unavailable.")
        details = request("GET", "/api/session/" + session)
        if minted_project is not None and (
            type(details) is not dict or details.keys() != {"data"}
        ):
            raise ValueError("Reviewed terminal session unavailable.")
        details = details.get("data", details) if type(details) is dict else None
        if (
            type(details) is not dict
            or details.get("id") != session
            or details.get("location") != {"directory": cwd}
        ):
            raise ValueError("Reviewed terminal session unavailable.")
        if minted_project is not None and (
            details.get("projectID") != minted_project
            or "parentID" in details
            or "subpath" in details
            or type(times := details.get("time")) is not dict
            or "archived" in times
            or any(
                type(times.get(key)) not in (int, float)
                or not 0 <= times[key] <= 2**53 - 1
                for key in ("created", "updated")
            )
        ):
            raise ValueError("Reviewed terminal session unavailable.")
    if minted_project is None:
        terminal = choose_terminal(request, session, cwd, existing_only=existing_only)
    else:
        terminal = _minted_terminal(request, session, cwd, expected_pty, resident[3])
    if resident is not None:
        pty_pid = _resident_pty(terminal, expected_pty, session, cwd)
        if len(resident) == 4 and pty_pid != resident[3]:
            raise ValueError("Reviewed persistent terminal changed.")
    # This is an observation, not an atomic native admission. Use only its
    # exact PTY ID from here on, even if it disappears before connection.
    ident = quote(terminal["id"], safe="")
    snapshot = request(
        "GET", "/api/experimental/persistent-pty/" + ident + "/snapshot"
    )["data"]
    if resident is None:
        attachment = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
    elif type(snapshot) is not dict or (
        _resident_pty(snapshot.get("info"), expected_pty, session, cwd) != pty_pid
    ):
        raise ValueError("Reviewed persistent terminal changed.")
    tail = snapshot["info"]["output"]["tail"]
    checked_checkpoint = None
    if minted_project is not None:
        checkpoint = snapshot["checkpoint"]
        if (
            not _native_offset(tail)
            or type(checkpoint) is not str
            or len(checkpoint) > MAX_FRAME
        ):
            raise ValueError("Reviewed terminal snapshot unavailable.")
        checked_checkpoint = base64.b64decode(checkpoint, validate=True)
    query = urlencode(
        {
            "cursor": tail,
            "role": "controller",
            "attachment_id": attachment,
            # A Studio review authorizes one new attachment, not evicting an
            # existing native controller. Keep ordinary terminals unchanged.
            "takeover": "true" if resident is None else "false",
            "input_protocol": "1",
        }
    )
    websocket = upgrade(
        "/api/experimental/persistent-pty/" + ident + "/connect?" + query
    )
    previous = None
    resized = True
    ready = False
    attached = False
    controlling = False
    code = 0
    replay_end = exit_deadline = None

    def resize(*_):
        nonlocal resized
        resized = True

    handler = None
    try:
        previous = (
            termios.tcgetattr(sys.stdin.fileno())
            if os.isatty(sys.stdin.fileno())
            else None
        )
        handler = signal.signal(signal.SIGWINCH, resize)
        if previous:
            tty.setraw(sys.stdin.fileno())
        if resident is None:
            output(base64.b64decode(snapshot["checkpoint"]))
        deadline = time.monotonic() + 30
        while True:
            now = time.monotonic()
            if not ready and now >= deadline:
                raise ValueError("Persistent session terminal replay timed out.")
            if exit_deadline is not None and now >= exit_deadline:
                raise ValueError("Reviewed terminal exit unavailable.")
            batch = websocket.frames()
            for index, (opcode, payload) in enumerate(batch):
                if opcode == 8:
                    if exit_deadline is not None:
                        if (
                            payload != _NORMAL_CLOSE
                            or index != len(batch) - 1
                            or websocket.buffer
                            or websocket.fragment_type is not None
                            or time.monotonic() >= exit_deadline
                        ):
                            raise ValueError("Reviewed terminal exit unavailable.")
                        return code
                    if (
                        len(payload) >= 2
                        and struct.unpack("!H", payload[:2])[0] >= 4000
                    ):
                        raise ValueError(
                            "Persistent session terminal became unavailable."
                        )
                    return code
                if exit_deadline is not None and opcode != 1:
                    raise ValueError("Reviewed terminal exit unavailable.")
                if opcode == 2:
                    if resident is not None and not attached:
                        raise ValueError("Reviewed terminal control unavailable.")
                    output(payload)
                    continue
                if minted_project is not None and opcode != 1:
                    raise ValueError("Reviewed terminal control unavailable.")
                event = json.loads(
                    payload.decode("utf-8") if minted_project is not None else payload,
                    object_pairs_hook=_unique_fields
                    if minted_project is not None
                    else None,
                )
                if attached and event == {"type": "keepalive"}:
                    continue
                if exit_deadline is not None:
                    raise ValueError("Reviewed terminal exit unavailable.")
                if resident is not None and (
                    type(event) is not dict
                    or (not attached and event.get("type") != "attached")
                ):
                    raise ValueError("Reviewed terminal control unavailable.")
                if event.get("type") == "attached":
                    if event.get("inputProtocol") != 1:
                        raise ValueError(
                            "Unsupported persistent terminal input protocol."
                        )
                    controlling = event.get("role") == "controller"
                    if resident is not None:
                        if (
                            attached
                            or not controlling
                            or event.get("attachmentID") != attachment
                            or type(event.get("inputProtocol")) is not int
                        ):
                            raise ValueError("Reviewed terminal control unavailable.")
                        if (
                            _resident_pty(event.get("info"), expected_pty, session, cwd)
                            != pty_pid
                        ):
                            raise ValueError("Reviewed persistent terminal changed.")
                        if minted_project is not None:
                            replay = event.get("replay")
                            if type(replay) is not dict or not _native_offset(
                                replay_end := replay.get("endOffset")
                            ):
                                raise ValueError(
                                    "Reviewed terminal replay unavailable."
                                )
                        output(
                            checked_checkpoint
                            if minted_project is not None
                            else base64.b64decode(snapshot["checkpoint"], validate=True)
                        )
                    attached = True
                elif event.get("type") == "controller_changed":
                    controlling = event.get("attachmentID") == attachment
                    if controlling:
                        resized = True
                elif event.get("type") == "replay_complete":
                    if minted_project is not None and (
                        ready
                        or event.keys() != {"type", "endOffset"}
                        or not _native_offset(end_offset := event["endOffset"])
                        or end_offset != replay_end
                    ):
                        raise ValueError("Reviewed terminal replay unavailable.")
                    ready = True
                elif event.get("type") == "resized":
                    output(base64.b64decode(event["checkpoint"]))
                elif event.get("type") == "exited":
                    exit_code = event.get("exitCode")
                    if minted_project is not None:
                        if (
                            not ready
                            or not controlling
                            or event.keys() != {"type", "exitCode", "finalOffset"}
                            or type(exit_code) is not int
                            or not -(2**31) <= exit_code <= 2**31 - 1
                            or not _native_offset(final_offset := event["finalOffset"])
                            or final_offset < replay_end
                        ):
                            raise ValueError("Reviewed terminal exit unavailable.")
                        # Stock sends this text event on the PTY's own attachment,
                        # then queues a normal close. Never forward a shell code.
                        code = RESIDENT_MINTED_EXITED_ZERO if exit_code == 0 else 1
                        exit_deadline = time.monotonic() + 3
                    elif (
                        resident is not None
                        and exit_code is not None
                        and (
                            type(exit_code) is not int
                            or not -(2**31) <= exit_code <= 2**31 - 1
                        )
                    ):
                        raise ValueError("Reviewed terminal exit unavailable.")
                    else:
                        code = exit_code or 0
                if resident is not None and not controlling:
                    raise ValueError("Reviewed terminal control unavailable.")
            cols, rows = terminal_size()
            accepting_input = ready and exit_deadline is None
            if accepting_input and controlling and resized:
                websocket.send(struct.pack("!BHH", 0, cols, rows))
                resized = False
            native_ready, input_ready = _terminal_events(
                websocket.socket,
                accepting_input,
                private=_transport is not None,
            )
            if native_ready:
                chunk = websocket.socket.recv(65536)
                if not chunk:
                    # EOF does not finish a stock exit event sequence.
                    return 1 if exit_deadline is not None else code
                websocket.buffer.extend(chunk)
            if input_ready:
                content = os.read(sys.stdin.fileno(), 4096)
                if not content or b"\x1d" in content:
                    # Detach, preserving the shell and its state in OpenCode.
                    return 0
                if resident is None or controlling:
                    websocket.send(struct.pack("!BHH", 1, cols, rows) + content)
    finally:
        websocket.close()
        if handler is not None:
            signal.signal(signal.SIGWINCH, handler)
        if previous:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, previous)


def _main(arguments):
    if len(arguments) == 3:
        return run(*arguments)
    if len(arguments) == 4 and arguments[3] == EXISTING_ONLY_ARGUMENT:
        return run(*arguments[:3], existing_only=True)
    resident_version = _LEGACY_RESIDENT_VERSION
    if (
        len(arguments) >= 8
        and arguments[3] in (RESIDENT_ARGUMENT, RESIDENT_MINTED_ARGUMENT)
        and _STABLE_V2.fullmatch(arguments[-1])
    ):
        # New owners send the exact admitted release, not a feature claim.
        *arguments, resident_version = arguments
    if (
        len(arguments) in (7, 8)
        and arguments[3] == RESIDENT_ARGUMENT
        and re.fullmatch(r"[1-9][0-9]{0,9}", arguments[5])
        and (len(arguments) == 7 or re.fullmatch(r"[1-9][0-9]{0,9}", arguments[7]))
    ):
        return run(
            *arguments[:3],
            existing_only=True,
            resident=(
                arguments[4],
                int(arguments[5]),
                arguments[6],
                *map(int, arguments[7:]),
            ),
            resident_version=resident_version,
        )
    if (
        len(arguments) == 9
        and arguments[3] == RESIDENT_MINTED_ARGUMENT
        and re.fullmatch(r"[1-9][0-9]{0,9}", arguments[5])
        and re.fullmatch(r"[1-9][0-9]{0,9}", arguments[7])
    ):
        return run(
            *arguments[:3],
            existing_only=True,
            resident=(arguments[4], int(arguments[5]), arguments[6], int(arguments[7])),
            minted_project=arguments[8],
            resident_version=resident_version,
        )
    raise ValueError("Invalid native session terminal arguments.")


if __name__ == "__main__":
    try:
        sys.exit(_main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print(
            "oc-box: Native session terminal connection failed; private response data was not logged.",
            file=sys.stderr,
        )
        sys.exit(1)
