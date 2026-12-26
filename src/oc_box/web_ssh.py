"""Stdlib-only SSH orchestrator for 'oc-box web --ssh-host DEST'."""

import errno
import fcntl
import io
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
from threading import Thread
from time import monotonic
import tty

if __package__:
    from . import host_environment
else:
    import host_environment


PORT_HINTS_ENV = "OC_BOX_SSH_PORT_HINTS"
NONCE_ENV = "OC_BOX_SSH_NONCE"
_DEST_PLAIN = re.compile(r"^[A-Za-z0-9_\[][A-Za-z0-9._@:\[\]-]{0,254}$")
_DEST_URI = re.compile(r"^ssh://[A-Za-z0-9_\[][A-Za-z0-9._@:\[\]-]{0,248}$")
_REMOTE_EXEC = re.compile(
    r"^(?:/|~/)[A-Za-z0-9._/@+~-]{1,510}$|^[A-Za-z0-9._-]{1,128}$"
)
_WORKSPACE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SESSION_ID = re.compile(r"^ses[A-Za-z0-9_-]{1,128}$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_PORT_HINTS = re.compile(r"^([1-9][0-9]{3,4}),([1-9][0-9]{3,4})$")
_SAFE_BARE_SHELL = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
_STUDIO_HEADER_LINE = re.compile(r"^oc-box Studio \([^)]+\):$")
_SSH_PORTS_LINE = re.compile(
    r"^SSH ports: manager=([1-9][0-9]{0,4}) native=([1-9][0-9]{0,4})(?: ref=([0-9a-f]{32}))?$"
)
_STUDIO_URL_LINE = re.compile(
    r"^(https?://manager\.[0-9a-f]{32}\.localhost:([1-9][0-9]{0,4})/studio#[A-Za-z0-9_-]{8,})$"
)
_MAX_LINE_BYTES = 4096
_MAX_BLOCK_LINES = 4
_ABORT_WAIT_SECONDS = 3.0
_DESKTOP_ENV_KEYS = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DESKTOP_SESSION",
    "XDG_DATA_DIRS",
    "DBUS_SESSION_BUS_ADDRESS",
    # xdg-open picks its KDE helper from these; without them it tries kfmclient.
    "KDE_SESSION_VERSION",
    "KDE_FULL_SESSION",
)

# Fixed, constant POSIX sh launcher containing ZERO single quotes, ZERO
# backslashes, and ZERO exclamation marks so single-quoting it is 100% literal
# across sh, bash, zsh, dash, fish, csh, and tcsh login shells.
# Resolves remote oc-box on PATH first, then checks standard user install
# locations (rejecting directories and shell builtins), exports non-secret
# port hints and launch correlation nonce, and execs oc-box directly.
_REMOTE_BOOTSTRAP = (
    "hints=$1; override=$2; nonce=$3; shift 3; "
    'bin=""; '
    'if [ -n "$override" ]; then '
    '  case "$override" in '
    '    "~/"*) cand="$HOME/${override#"~/"}" ;; '
    '    /*) cand="$override" ;; '
    '    *) cand=$(command -v "$override" 2>/dev/null || true) ;; '
    "  esac; "
    '  case "$cand" in '
    '    */*) if [ -x "$cand" ] && [ -f "$cand" ]; then bin="$cand"; fi ;; '
    "  esac; "
    "else "
    "  cand=$(command -v oc-box 2>/dev/null || true); "
    '  case "$cand" in '
    '    */*) if [ -x "$cand" ] && [ -f "$cand" ]; then bin="$cand"; fi ;; '
    "  esac; "
    '  if [ -z "$bin" ]; then '
    '    for cand in "$HOME/.local/bin/oc-box" "$HOME/.local/share/oc-box/bin/oc-box" "/usr/local/bin/oc-box"; do '
    '      if [ -x "$cand" ] && [ -f "$cand" ]; then bin="$cand"; break; fi; '
    "    done; "
    "  fi; "
    "fi; "
    'if [ -z "$bin" ]; then '
    '  echo "oc-box-ssh-error: remote-oc-box-not-found ref=$nonce" >&2; exit 127; '
    "fi; "
    'if [ -n "$hints" ]; then export OC_BOX_SSH_PORT_HINTS="$hints"; fi; '
    'if [ -n "$nonce" ]; then export OC_BOX_SSH_NONCE="$nonce"; fi; '
    'exec "$bin" "$@"'
)


class WebSSHError(RuntimeError):
    """Actionable refusal for SSH-forwarded Studio launches."""


def _has_control_chars(value):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def shell_quote(value):
    """Quote a string safely across POSIX sh, bash, zsh, dash, fish, csh, and tcsh.

    Emits ', \\, and ! outside single quotes as \\', \\\\, and \\!, keeping every
    single-quoted segment free of characters whose quoting semantics differ
    across login shells.
    """
    if not value:
        return "''"
    if _SAFE_BARE_SHELL.fullmatch(value):
        return value
    parts = []
    chunk = []
    for ch in value:
        if ch in ("'", "\\", "!"):
            if chunk:
                parts.append("'" + "".join(chunk) + "'")
                chunk.clear()
            parts.append("\\" + ch)
        else:
            chunk.append(ch)
    if chunk:
        parts.append("'" + "".join(chunk) + "'")
    return "".join(parts)


def validate_destination(dest):
    if not isinstance(dest, str) or not dest or dest.startswith("-"):
        raise WebSSHError(
            "Invalid --ssh-host destination. Pass [user@]host or an ~/.ssh/config host alias."
        )
    if _has_control_chars(dest) or any(ch.isspace() for ch in dest):
        raise WebSSHError(
            "Invalid --ssh-host destination: whitespace and control characters are not allowed."
        )
    if _DEST_PLAIN.fullmatch(dest) or _DEST_URI.fullmatch(dest):
        return dest
    raise WebSSHError(
        "Invalid --ssh-host destination. Use [user@]host, ssh://[user@]host[:port], or an ~/.ssh/config alias."
    )


def validate_remote_executable(path):
    if path is None:
        return None
    if (
        not isinstance(path, str)
        or not path
        or path in (".", "..")
        or path.startswith("-")
        or _has_control_chars(path)
        or any(ch.isspace() for ch in path)
        or not _REMOTE_EXEC.fullmatch(path)
    ):
        raise WebSSHError(
            "Invalid --remote-oc-box path. Pass an executable name, absolute path, or ~/path without whitespace."
        )
    return path


def parse_port_hints(raw):
    if not isinstance(raw, str):
        return None
    match = _PORT_HINTS.fullmatch(raw.strip())
    if not match:
        return None
    first, second = int(match.group(1)), int(match.group(2))
    if 1024 <= first <= 65535 and 1024 <= second <= 65535 and first != second:
        return (first, second)
    return None


def parse_nonce(raw):
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    return stripped if _NONCE.fullmatch(stripped) else None


def choose_local_port_hints(explicit_manager_port=0):
    """Select two distinct unprivileged loopback ports currently free locally."""
    if (
        type(explicit_manager_port) is not int
        or not 0 <= explicit_manager_port <= 65535
    ):
        raise WebSSHError("--port must be 0 (automatic) or 1..65535.")
    sockets = []
    try:
        if explicit_manager_port:
            manager_port = explicit_manager_port
            native_port = 0
            for _ in range(8):
                sock = socket.socket(
                    socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP
                )
                sockets.append(sock)
                sock.bind(("127.0.0.1", 0))
                candidate = sock.getsockname()[1]
                if candidate != manager_port and 1024 <= candidate <= 65535:
                    native_port = candidate
                    break
            if not native_port:
                return None
            return (manager_port, native_port)
        first = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        sockets.append(first)
        first.bind(("127.0.0.1", 0))
        second = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        sockets.append(second)
        second.bind(("127.0.0.1", 0))
        mgr_port = first.getsockname()[1]
        nat_port = second.getsockname()[1]
        if (
            1024 <= mgr_port <= 65535
            and 1024 <= nat_port <= 65535
            and mgr_port != nat_port
        ):
            return (mgr_port, nat_port)
        return None
    except OSError:
        return None
    finally:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass


def build_remote_web_args(web):
    """Build a strictly allowlisted remote 'oc-box web --ssh ...' argv list."""
    project = getattr(web, "project", None)
    workspace = getattr(web, "workspace", None)
    if project is None and not workspace:
        raise WebSSHError(
            "Specify --project REMOTE_PATH or --workspace ID with 'oc-box web --ssh-host DEST' "
            "so remote $HOME is not selected implicitly."
        )
    args = ["web", "--ssh"]
    if workspace:
        if not isinstance(workspace, str) or not _WORKSPACE_ID.fullmatch(workspace):
            raise WebSSHError("Invalid --workspace ID for --ssh-host.")
        args.extend(["--workspace", workspace])
    else:
        project_str = str(project)
        if (
            not project_str
            or len(project_str) > 4096
            or _has_control_chars(project_str)
        ):
            raise WebSSHError("Invalid --project path for --ssh-host.")
        # Use --project=... so paths starting with '-' cannot smuggle flags.
        args.append(f"--project={project_str}")

    session = getattr(web, "session", None)
    if session is not None:
        if not isinstance(session, str) or not _SESSION_ID.fullmatch(session):
            raise WebSSHError("--session must be a valid native session ID.")
        args.extend(["--session", session])
    if getattr(web, "read_only", False):
        args.append("--read-only")
    elif getattr(web, "send_only", False):
        args.append("--send-only")
    port = getattr(web, "port", 0)
    if type(port) is not int or not 0 <= port <= 65535:
        raise WebSSHError("--port must be 0 (automatic) or 1..65535.")
    if port:
        args.extend(["--port", str(port)])
    if getattr(web, "ssl", False):
        args.append("--ssl")
    if getattr(web, "no_vault", False):
        args.append("--no-vault")

    live_sync = getattr(web, "live_history_sync", None)
    if live_sync is True:
        args.append("--live-history-sync")
    elif live_sync is False:
        args.append("--no-live-history-sync")

    live_sidebar = getattr(web, "live_history_sync_sidebar", None)
    if live_sidebar is True:
        args.append("--live-history-sync-sidebar")
    elif live_sidebar is False:
        args.append("--no-live-history-sync-sidebar")

    log_dir = getattr(web, "log_dir", None)
    if log_dir is not None:
        log_dir_str = str(log_dir)
        if (
            not log_dir_str
            or len(log_dir_str) > 4096
            or _has_control_chars(log_dir_str)
        ):
            raise WebSSHError("Invalid --log-dir path for --ssh-host.")
        args.append(f"--log-dir={log_dir_str}")

    journald = getattr(web, "journald", None)
    if journald is True:
        args.append("--journald")
    elif journald is False:
        args.append("--no-journald")

    if getattr(web, "lifecycle_diagnostics", False):
        args.append("--lifecycle-diagnostics")
    if getattr(web, "capture_preparation", False):
        args.append("--capture-preparation")

    verbose = getattr(web, "verbose", None)
    if verbose in ("all", "debug", "info", "warn", "error"):
        args.append(f"--verbose={verbose}")
    return args


def build_remote_command(
    remote_args, *, port_hints=None, remote_oc_box=None, nonce=None
):
    override = validate_remote_executable(remote_oc_box) or ""
    hints = ""
    if port_hints is not None:
        parsed = parse_port_hints(f"{port_hints[0]},{port_hints[1]}")
        if parsed is not None:
            hints = f"{parsed[0]},{parsed[1]}"
    nonce_str = parse_nonce(nonce) or ""
    quoted_args = " ".join(shell_quote(arg) for arg in remote_args)
    return (
        "sh -c "
        + shell_quote(_REMOTE_BOOTSTRAP)
        + " _ "
        + shell_quote(hints)
        + " "
        + shell_quote(override)
        + " "
        + shell_quote(nonce_str)
        + (" " + quoted_args if quoted_args else "")
    )


def _create_control_path():
    candidates = []
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isabs(xdg) and "%" not in xdg:
        try:
            st = os.lstat(xdg)
            if (
                stat.S_ISDIR(st.st_mode)
                and st.st_uid == os.geteuid()
                and not (st.st_mode & 0o077)
            ):
                candidates.append(xdg)
        except OSError:
            pass
    tmp = tempfile.gettempdir()
    if tmp and os.path.isabs(tmp) and "%" not in tmp and tmp not in candidates:
        candidates.append(tmp)
    if "/tmp" not in candidates:
        candidates.append("/tmp")

    for base in candidates:
        ctl_dir = None
        try:
            ctl_dir = tempfile.mkdtemp(prefix="ocbox-ssh-", dir=base)
            os.chmod(ctl_dir, 0o700)
            ctl_path = Path(ctl_dir) / "c"
            # OpenSSH muxserver_listen() appends a 17-byte '.<16 hex>' suffix
            # before rename(); keep <= 84 bytes to fit Linux (107) and BSD/macOS (103).
            if "%" not in str(ctl_path) and len(os.fsencode(str(ctl_path))) <= 84:
                return Path(ctl_dir), ctl_path
        except OSError:
            pass
        if ctl_dir is not None:
            shutil.rmtree(ctl_dir, ignore_errors=True)
    raise WebSSHError("Could not create a private temporary SSH ControlPath directory.")


def build_ssh_master_command(ssh_bin, ctl_path, dest, remote_command):
    return [
        ssh_bin,
        "-M",
        "-S",
        str(ctl_path),
        "-o",
        "ControlPersist=no",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "GatewayPorts=no",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-t",
        "--",
        dest,
        remote_command,
    ]


def build_ssh_forward_command(ssh_bin, ctl_path, dest, manager_port, native_port):
    if (
        type(manager_port) is not int
        or type(native_port) is not int
        or not 1 <= manager_port <= 65535
        or not 1 <= native_port <= 65535
        or manager_port == native_port
    ):
        raise WebSSHError("Invalid Studio loopback ports reported by remote host.")
    return [
        ssh_bin,
        "-F",
        "/dev/null",
        "-S",
        str(ctl_path),
        "-O",
        "forward",
        "-o",
        "ClearAllForwardings=no",
        "-o",
        "GatewayPorts=no",
        "-o",
        "ExitOnForwardFailure=yes",
        "-L",
        f"127.0.0.1:{manager_port}:127.0.0.1:{manager_port}",
        "-L",
        f"127.0.0.1:{native_port}:127.0.0.1:{native_port}",
        "--",
        dest,
    ]


def build_ssh_exit_command(ssh_bin, ctl_path, dest):
    return [
        ssh_bin,
        "-F",
        "/dev/null",
        "-S",
        str(ctl_path),
        "-O",
        "exit",
        "--",
        dest,
    ]


def _sanitized_browser_env(box):
    env = dict(box.maintenance_host_env())
    for key in _DESKTOP_ENV_KEYS:
        value = os.environ.get(key)
        if value:
            env[key] = value
    return host_environment.with_windows_bridge(env)


def _sanitized_ssh_env():
    """Return host env for child ssh with PYTHON* variables stripped."""
    return host_environment.with_windows_bridge(
        {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith("PYTHON")
        }
    )


def _open_browser_link(url, box):
    """Open the Studio URL locally without blocking the SSH PTY or leaking secrets."""
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return
    env = _sanitized_browser_env(box)

    def _launch():
        try:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    "import sys, webbrowser; webbrowser.open(sys.stdin.read())",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd="/",
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            try:
                proc.communicate(input=url.encode("utf-8"), timeout=15)
            except subprocess.TimeoutExpired:
                pass
        except OSError:
            pass

    Thread(target=_launch, daemon=True).start()


def _copy_winsize(src_fd, dst_fd):
    try:
        packed = fcntl.ioctl(
            src_fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0)
        )
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, packed)
    except OSError:
        pass


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                select.select([], [fd], [], 0.1)
                continue
            return False
        if written <= 0:
            return False
        view = view[written:]
    return True


def _strict_ascii_line(raw_bytes):
    """Return stripped printable ASCII line, or None if it contains control/escape bytes.

    Rejects mid-line CR (\\r) and ANSI escape sequences so spoofed or
    visually-overwritten terminal output cannot trigger port forwarding.
    """
    if raw_bytes.endswith(b"\n"):
        raw_bytes = raw_bytes[:-1]
    if raw_bytes.endswith(b"\r"):
        raw_bytes = raw_bytes[:-1]
    if any(byte < 0x20 or byte > 0x7E for byte in raw_bytes):
        return None
    return raw_bytes.decode("ascii").strip()


def _stream_fd(stream):
    try:
        return stream.fileno()
    except (AttributeError, io.UnsupportedOperation, OSError, ValueError):
        return None


def _emit_stdout(stdout_fd, data):
    if stdout_fd is not None:
        return _write_all(stdout_fd, data)
    try:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
        sys.stdout.flush()
        return True
    except OSError:
        return False


def run_ssh_web(box, web, *, open_browser=None):
    """Launch remote 'oc-box web --ssh' over SSH, forward both ports, and open Studio."""
    dest = validate_destination(web.ssh_host)
    remote_exec = validate_remote_executable(getattr(web, "remote_oc_box", None))
    remote_args = build_remote_web_args(web)
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        raise WebSSHError("OpenSSH client 'ssh' was not found on PATH.")

    explicit_port = getattr(web, "port", 0)
    if explicit_port:
        try:
            box.workspace_service.preflight_port(explicit_port)
        except PermissionError:
            raise WebSSHError(
                f"Cannot bind privileged local loopback port 127.0.0.1:{explicit_port}; "
                "use an unprivileged port (1024..65535) or omit --port."
            ) from None
        except OSError:
            raise WebSSHError(
                f"Local loopback port 127.0.0.1:{explicit_port} is already in use; "
                "choose another --port or omit it."
            ) from None

    nonce = secrets.token_hex(16)
    port_hints = choose_local_port_hints(explicit_port)
    remote_cmd = build_remote_command(
        remote_args, port_hints=port_hints, remote_oc_box=remote_exec, nonce=nonce
    )
    ctl_dir, ctl_path = _create_control_path()
    master_cmd = build_ssh_master_command(ssh_bin, ctl_path, dest, remote_cmd)
    browser_opener = (
        open_browser
        if open_browser is not None
        else (lambda url: _open_browser_link(url, box))
    )

    stdin_fd = _stream_fd(sys.stdin)
    stdout_fd = _stream_fd(sys.stdout)
    stdin_is_tty = stdin_fd is not None and os.isatty(stdin_fd)
    orig_termios = None
    orig_winch = None
    orig_term = None
    master_fd = None
    slave_fd = None
    proc = None

    expect_ports = False
    url_lines_left = 0
    forwarded_ports = None
    forward_failed = None
    scheme_mismatch = False
    browser_opened = False
    remote_missing = False
    remote_unsupported = False
    remote_ssl_unsupported = False
    abort_deadline = None
    line_buf = bytearray()
    line_oversized = False
    scan_done = False
    expected_scheme = "https" if getattr(web, "ssl", False) else "http"

    def handle_line(raw_line):
        nonlocal expect_ports, url_lines_left, forwarded_ports, forward_failed
        nonlocal scheme_mismatch, browser_opened, remote_missing
        nonlocal remote_unsupported, remote_ssl_unsupported
        nonlocal abort_deadline, scan_done
        if scan_done:
            return
        clean = _strict_ascii_line(raw_line)
        if clean is None or not clean:
            if expect_ports:
                expect_ports = False
            return
        if clean == f"oc-box-ssh-error: remote-oc-box-not-found ref={nonce}":
            remote_missing = True
            return
        if "unrecognized arguments: --ssh" in clean:
            remote_unsupported = True
            return
        if "unrecognized arguments: --ssl" in clean:
            remote_ssl_unsupported = True
            return
        if forwarded_ports is None:
            if _STUDIO_HEADER_LINE.fullmatch(clean):
                expect_ports = True
                return
            if not expect_ports:
                return
            expect_ports = False
            ports_match = _SSH_PORTS_LINE.fullmatch(clean)
            if not ports_match or ports_match.group(3) != nonce:
                return
            mgr_port = int(ports_match.group(1))
            nat_port = int(ports_match.group(2))
            if explicit_port:
                if mgr_port != explicit_port or not 1024 <= nat_port <= 65535:
                    return
            elif not (1024 <= mgr_port <= 65535 and 1024 <= nat_port <= 65535):
                return
            if mgr_port == nat_port:
                return
            try:
                fwd_cmd = build_ssh_forward_command(
                    ssh_bin, ctl_path, dest, mgr_port, nat_port
                )
                fwd = subprocess.run(
                    fwd_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    cwd="/",
                    env=_sanitized_ssh_env(),
                    timeout=15,
                    check=False,
                )
            except (WebSSHError, OSError, subprocess.SubprocessError):
                fwd = None
            if fwd is None or fwd.returncode != 0:
                forward_failed = (mgr_port, nat_port)
                scan_done = True
                abort_deadline = monotonic() + _ABORT_WAIT_SECONDS
                _emit_stdout(
                    stdout_fd,
                    b"\r\noc-box: Local SSH port forwarding failed; disconnecting remote Studio...\r\n",
                )
                if master_fd is not None:
                    _write_all(master_fd, b"\x03")
                return
            forwarded_ports = (mgr_port, nat_port)
            url_lines_left = _MAX_BLOCK_LINES
            notice = (
                f"\r\noc-box: Forwarded Studio loopback ports {mgr_port} and {nat_port} "
                "on 127.0.0.1 via SSH.\r\n"
            ).encode("utf-8")
            _emit_stdout(stdout_fd, notice)
            return

        if not browser_opened and forwarded_ports is not None:
            url_match = _STUDIO_URL_LINE.fullmatch(clean)
            if url_match and int(url_match.group(2)) == forwarded_ports[0]:
                if not url_match.group(1).startswith(expected_scheme + "://"):
                    scheme_mismatch = True
                    scan_done = True
                    abort_deadline = monotonic() + _ABORT_WAIT_SECONDS
                    _emit_stdout(
                        stdout_fd,
                        b"\r\noc-box: Remote Studio URL scheme did not match requested --ssl mode; disconnecting...\r\n",
                    )
                    if master_fd is not None:
                        _write_all(master_fd, b"\x03")
                    return
                browser_opened = True
                scan_done = True
                if not getattr(web, "no_open", False):
                    browser_opener(url_match.group(1))
                else:
                    _emit_stdout(
                        stdout_fd,
                        b"\r\noc-box: Open the Studio URL above (including #...) in Chromium or Brave on this machine.\r\n",
                    )
                return
            url_lines_left -= 1
            if url_lines_left <= 0:
                scan_done = True

    def feed_bytes(chunk):
        nonlocal line_oversized
        if scan_done:
            return
        for piece in chunk.splitlines(keepends=True):
            if piece.endswith(b"\n"):
                if not line_oversized and len(line_buf) + len(piece) <= _MAX_LINE_BYTES:
                    line_buf.extend(piece)
                    handle_line(bytes(line_buf))
                line_buf.clear()
                line_oversized = False
            elif not line_oversized:
                if len(line_buf) + len(piece) <= _MAX_LINE_BYTES:
                    line_buf.extend(piece)
                else:
                    line_buf.clear()
                    line_oversized = True

    def flush_pending():
        nonlocal line_oversized
        if not scan_done and not line_oversized and line_buf:
            handle_line(bytes(line_buf))
        line_buf.clear()
        line_oversized = False

    try:
        master_fd, slave_fd = pty.openpty()
        if stdin_is_tty:
            _copy_winsize(stdin_fd, slave_fd)
        # Attach slave_fd as child ssh's own controlling TTY in a new session
        # so OpenSSH /dev/tty auth prompts and SIGWINCH resizes work reliably.
        child_code = (
            "import fcntl,os,sys,termios; os.setsid(); "
            "fcntl.ioctl(0,termios.TIOCSCTTY,0); os.execvp(sys.argv[1],sys.argv[1:])"
        )
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", child_code, *master_cmd],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd="/",
            env=_sanitized_ssh_env(),
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = None

        def on_sigterm(_signum, _frame):
            nonlocal abort_deadline
            if abort_deadline is None:
                abort_deadline = monotonic() + _ABORT_WAIT_SECONDS
                if master_fd is not None:
                    _write_all(master_fd, b"\x03")

        orig_term = signal.signal(signal.SIGTERM, on_sigterm)

        if stdin_is_tty:
            orig_termios = termios.tcgetattr(stdin_fd)
            tty.setraw(stdin_fd)

            def on_winch(_signum, _frame):
                if master_fd is not None:
                    _copy_winsize(stdin_fd, master_fd)

            orig_winch = signal.signal(signal.SIGWINCH, on_winch)

        watch_stdin = stdin_is_tty
        while True:
            if abort_deadline is not None and monotonic() >= abort_deadline:
                break
            read_fds = [master_fd]
            if watch_stdin and abort_deadline is None:
                read_fds.append(stdin_fd)
            try:
                ready, _, _ = select.select(read_fds, [], [], 0.1)
            except InterruptedError:
                continue
            if master_fd in ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        flush_pending()
                        break
                    raise
                if not chunk:
                    flush_pending()
                    break
                _emit_stdout(stdout_fd, chunk)
                feed_bytes(chunk)
            if watch_stdin and stdin_fd in ready:
                try:
                    key_data = os.read(stdin_fd, 4096)
                except OSError:
                    watch_stdin = False
                else:
                    if not key_data:
                        watch_stdin = False
                    else:
                        _write_all(master_fd, key_data)
            if proc.poll() is not None:
                while True:
                    try:
                        r, _, _ = select.select([master_fd], [], [], 0)
                    except InterruptedError:
                        continue
                    if not r:
                        break
                    try:
                        tail = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not tail:
                        break
                    _emit_stdout(stdout_fd, tail)
                    feed_bytes(tail)
                flush_pending()
                break
    finally:
        if orig_term is not None:
            try:
                signal.signal(signal.SIGTERM, orig_term)
            except ValueError:
                pass
        if orig_winch is not None:
            try:
                signal.signal(signal.SIGWINCH, orig_winch)
            except ValueError:
                pass
        if orig_termios is not None:
            try:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, orig_termios)
            except termios.error:
                pass
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                    proc.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
        try:
            subprocess.run(
                build_ssh_exit_command(ssh_bin, ctl_path, dest),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd="/",
                env=_sanitized_ssh_env(),
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(ctl_dir, ignore_errors=True)

    rc = proc.returncode if proc is not None and proc.returncode is not None else 1
    if scheme_mismatch:
        raise WebSSHError(
            f"Remote Studio returned a URL that did not match expected scheme {expected_scheme}://; "
            "refusing to open Studio."
        )
    if forward_failed is not None:
        mgr_port, nat_port = forward_failed
        raise WebSSHError(
            f"Could not forward Studio loopback ports {mgr_port} and {nat_port} on local 127.0.0.1. "
            "One of those local ports may already be in use; retry or pass an explicit free --port."
        )
    if forwarded_ports is None and rc != 0:
        if remote_missing:
            raise WebSSHError(
                f"oc-box was not found on remote host {dest!r} "
                "(checked remote PATH, ~/.local/bin/oc-box, ~/.local/share/oc-box/bin/oc-box, and /usr/local/bin/oc-box). "
                "Install oc-box on the remote host or pass --remote-oc-box PATH."
            )
        if remote_ssl_unsupported:
            raise WebSSHError(
                f"Remote oc-box on {dest!r} does not support '--ssl'. "
                "Upgrade oc-box on the remote host to use transient HTTPS over SSH."
            )
        if remote_unsupported:
            raise WebSSHError(
                f"Remote oc-box on {dest!r} does not support '--ssh'. "
                "Upgrade oc-box on the remote host to use automatic SSH forwarding."
            )
    return rc
