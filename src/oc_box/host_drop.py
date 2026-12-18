"""Opt-in native terminal drops; host input is the only selection surface.

No model/server/MCP request can select a host pathname here. Structured Kitty
drops use terminal-offered data; the fallback deliberately authorizes qualifying
pathname pastes, not a purported proof that Spectacle originated the text.
"""

import base64
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import signal
import stat
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit

if __package__:
    from . import host_drop_input, opencode_compat, sharing
else:
    import host_drop_input
    import opencode_compat
    import sharing

MAX_FILE = 8 * 1024 * 1024
MAX_BATCH = 4
MAX_BATCH_BYTES = 16 * 1024 * 1024
MAX_FILES = 32
MAX_CLIENT_BYTES = 64 * 1024 * 1024
MAX_PATH_PASTE = 16384
WINDOWS_TERMINAL_WSL = "windows-terminal-wsl"
_WT_SESSION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_WSL_DRIVE_PATH = re.compile(r"/mnt/[a-z]/")
MIMES = (
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "application/pdf",
)
SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"}
SUFFIX_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
}
REFUSED = b"[oc-box: host file import refused]"
CLIPBOARD_REFUSED = b"[oc-box: host clipboard import refused]"
# Only these fixed labels may enter the native prompt. Never interpolate an
# exception, helper stderr, URI, path, source bytes or clipboard value there.
_CLIPBOARD_ERROR_CODES = {
    "Host clipboard read timed out.": "clipboard-timeout",
    "Host clipboard read failed.": "clipboard-helper",
    "Host clipboard data exceeds its size limit.": "clipboard-size",
    "Host clipboard offered invalid content types.": "clipboard-types",
    "Host clipboard offered too many content types.": "clipboard-types",
    "Host clipboard contains no supported image or copied files.": "clipboard-types",
    "Host clipboard does not contain a PNG image.": "content-type",
    "clipboard-size": "clipboard-size",
    "clipboard-type": "clipboard-types",
    "clipboard-file-list": "file-list",
    "clipboard-file-list-limit": "file-list-limit",
    "non-local-uri": "file-uri",
    "invalid-uri-list": "file-list",
    "uri-list-limit": "file-list-limit",
    "host-source-refused": "source-guard",
    "source-changed": "source-changed",
    "file-limit": "file-limit",
    "batch-limit": "batch-limit",
    "extension-content-mismatch": "content-type",
    "unsupported-content": "content-type",
    "staging-limit": "client-limit",
}
_CLIPBOARD_REFUSALS = {
    label: CLIPBOARD_REFUSED[:-1] + b": " + label.encode("ascii") + b"]"
    for label in (
        *_CLIPBOARD_ERROR_CODES.values(),
        "client-state",
        "client-limit",
        "clipboard-read",
        "file-list",
        "source",
        "transfer",
        "clipboard-cleanup",
        "clipboard-unexpected-read",
        "clipboard-internal",
        "clipboard-disabled",
    )
}
CLIPBOARD_ENABLED = "Experimental host clipboard paste enabled (Ctrl+Y)."
CLIPBOARD_DETAILS = (
    "Ctrl+Y imports a PNG image or up to four copied local "
    "PNG/JPEG/GIF/WebP/PDF files (8 MiB each, 16 MiB per batch) into this "
    "workspace; ordinary Ctrl+V is unchanged. Ctrl+Y is reserved throughout this "
    "client, including shell panes (no shell yank). Imports always copy, never move. "
    "The shortcut authorizes import "
    "anywhere in this connection, not proof of composer focus. Workspace tools "
    "can read imported files; history, provider systems or crashes may retain "
    "copies. Nothing is automatically sent; arbitrary clipboard text is not requested."
)
CLIPBOARD_SYMLINKS_WARNING = (
    "Clipboard file imports follow symlinks by default. Link targets may change "
    "between copying and Ctrl+Y; protected targets remain refused. Use "
    "--no-host-clipboard-symlinks to reject linked sources in this client."
)
CLIPBOARD_STRICT_WARNING = (
    "Strict clipboard sources: symlinks in files or parent folders are refused."
)
DROP_ENABLED = (
    "Experimental host file drops enabled; pasting a supported host path "
    "anywhere in this client can copy the file into the workspace."
)
DROP_DETAILS = (
    "A supported absolute pathname "
    "pasted anywhere in this native TUI connection authorizes a temporary "
    "container copy, not just a Spectacle drag. PNG/JPEG/GIF/WebP/PDF only, "
    "8 MiB each. Model support varies. Files may be read by workspace tools, "
    "retained in history/provider systems or survive a crash. This is not "
    "the separate confirmation-based attachment broker."
)


class DropError(ValueError):
    """Fixed categories only, never private paths, data or native errors."""


class TransferStartError(DropError):
    def __init__(self, *, cleanup_verified):
        super().__init__("Private host-import transfer could not start.")
        self.cleanup_verified = cleanup_verified


def preflight(version=None, *, clipboard=False):
    if version is not None:
        try:
            supported = isinstance(version, str) and opencode_compat.major(version) == 2
        except ValueError:
            supported = False
        if not supported:
            raise DropError(
                "Host file drops and clipboard images require native OpenCode 2.x."
            )
    # Native pathname paste has no version-specific composer API. Retain the
    # private-client validation, transfer handshake and terminal framing checks;
    # a new 2.x minor/patch number is not itself a compatibility failure.
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise DropError("Host file drops require a direct interactive host terminal.")
    if any(
        os.environ.get(key)
        for key in ("TMUX", "STY", "ZELLIJ", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")
    ):
        raise DropError("Host file drops do not yet support multiplexers or SSH.")
    profile = terminal_profile()
    if clipboard and profile == WINDOWS_TERMINAL_WSL:
        raise DropError(
            "Host clipboard importing requires a direct Konsole or Kitty profile."
        )
    return profile


def terminal_profile():
    """Compatibility selection by a trusted host operator, not authentication."""
    profiles = [
        profile
        for profile, marker in (
            (
                "konsole",
                re.fullmatch(r"[0-9]{4,10}", os.environ.get("KONSOLE_VERSION", "")),
            ),
            (
                "kitty",
                re.fullmatch(r"[1-9][0-9]{0,9}", os.environ.get("KITTY_WINDOW_ID", "")),
            ),
            (
                WINDOWS_TERMINAL_WSL,
                _WT_SESSION.fullmatch(os.environ.get("WT_SESSION", "")),
            ),
        )
        if marker is not None
    ]
    if len(profiles) != 1:
        raise DropError(
            "Host drops require one direct Konsole, Kitty, or Windows Terminal WSL 2 profile; "
            "unknown or inherited ambiguous terminal markers are refused."
        )
    profile = profiles[0]
    if (
        profile == WINDOWS_TERMINAL_WSL
        and "-microsoft-standard-wsl2" not in os.uname().release.lower()
    ):
        raise DropError(
            "Windows Terminal host drops require the standard WSL 2 kernel."
        )
    return profile


def mime_type(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    raise DropError("unsupported-content")


def valid_path(path):
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or len(path.encode("utf-8")) > 4096
        or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in path)
        or any(part in ("", ".", "..") for part in path.split("/")[1:])
    ):
        raise DropError("invalid-path")
    return Path(path)


def pasted_paths(payload):
    """A narrow complete-frame grammar, never shell evaluation or expansion."""
    try:
        text = payload.decode("utf-8", errors="strict")
        if len(payload) > MAX_PATH_PASTE or any(
            ord(char) < 32 or 127 <= ord(char) <= 159 for char in text
        ):
            return None
        words = shlex.split(text, comments=False, posix=True)
        if not 1 <= len(words) <= MAX_BATCH:
            return None
        paths = [valid_path(word) for word in words]
        if any(path.suffix.lower() not in SUFFIXES for path in paths):
            return None
        return paths
    except (ValueError, UnicodeError):
        return None


def uri_paths(data):
    """Structured drop URIs are selection data, not general URL fetch requests."""
    try:
        text = data.decode("utf-8", errors="strict")
        if len(data) > MAX_PATH_PASTE:
            raise DropError("uri-list-limit")
        uris = [
            line.strip()
            for line in text.splitlines()
            if line and not line.startswith("#")
        ]
        if not 1 <= len(uris) <= MAX_BATCH:
            raise DropError("uri-list-limit")
        paths = []
        for uri in uris:
            parsed = urlsplit(uri)
            if (
                parsed.scheme != "file"
                or parsed.netloc not in ("", "localhost")
                or parsed.query
                or parsed.fragment
                or re.search(r"%(?![0-9A-Fa-f]{2})", parsed.path)
            ):
                raise DropError("non-local-uri")
            path = valid_path(unquote(parsed.path, encoding="utf-8", errors="strict"))
            if path.suffix.lower() not in SUFFIXES:
                raise DropError("unsupported-content")
            paths.append(path)
        return paths
    except DropError:
        raise
    except (ValueError, UnicodeError):
        raise DropError("invalid-uri-list") from None


@contextlib.contextmanager
def _clipboard_export(path, protected):
    """Follow a clipboard selection once, then use an ordinary strict export.

    Open only O_PATH with kernel NO_MAGICLINKS. Never resolve a proc magic link
    or activate a device/FIFO. The canonical pathname is not authority: match
    the strict export against the still-pinned selection before reading bytes.
    """
    try:
        selected = valid_path(str(path))
    except (ValueError, UnicodeError):
        raise sharing.ShareError("Host source path is unavailable.") from None
    selected = sharing._export_path(selected, protected=protected)
    root = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        pinned = sharing._open_path(root, str(selected), resolve=0x02)
    finally:
        os.close(root)
    try:
        before = os.fstat(pinned)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise DropError("host-source-refused")
        try:
            target = valid_path(os.readlink(f"/proc/self/fd/{pinned}"))
        except (ValueError, UnicodeError):
            raise sharing.ShareError("Host source path is unavailable.") from None
        with sharing.Export(target, protected=protected) as export:
            if sharing._identity(os.fstat(export.fd)) != sharing._identity(before):
                raise DropError("host-source-refused")
            yield export
    finally:
        os.close(pinned)


def capture(paths, protected, *, follow_symlinks=False):
    """Pin every source first; validate/read bounded snapshots before staging."""
    try:
        if type(follow_symlinks) is not bool:
            raise DropError("host-source-refused")
        if not 1 <= len(paths) <= MAX_BATCH:
            raise DropError("batch-limit")
        paths = [Path(path) for path in paths]
        images, total = [], 0
        with contextlib.ExitStack() as stack:
            exports = [
                stack.enter_context(
                    _clipboard_export(path, protected)
                    if follow_symlinks
                    else sharing.Export(path, protected=protected)
                )
                for path in paths
            ]
            for path, export in zip(paths, exports):
                with export.open(".") as (fd, before):
                    if (
                        not stat.S_ISREG(before.st_mode)
                        or not 0 < before.st_size <= MAX_FILE
                    ):
                        raise DropError("file-limit")
                    data = bytearray()
                    while len(data) <= MAX_FILE:
                        chunk = os.pread(
                            fd, min(65536, MAX_FILE + 1 - len(data)), len(data)
                        )
                        if not chunk:
                            break
                        data.extend(chunk)
                    after = os.fstat(fd)
                    if len(data) > MAX_FILE or any(
                        getattr(before, key) != getattr(after, key)
                        for key in (
                            "st_dev",
                            "st_ino",
                            "st_nlink",
                            "st_size",
                            "st_mtime_ns",
                            "st_ctime_ns",
                        )
                    ):
                        raise DropError("source-changed")
                content = bytes(data)
                mime = mime_type(content)
                if (
                    SUFFIX_MIME.get(path.suffix.lower()) != mime
                    or SUFFIX_MIME.get(export.path.suffix.lower()) != mime
                ):
                    raise DropError("extension-content-mismatch")
                total += len(content)
                if total > MAX_BATCH_BYTES:
                    raise DropError("batch-limit")
                images.append((mime, content))
        return images
    except DropError:
        raise
    except (sharing.ShareError, OSError, ValueError, UnicodeError):
        raise DropError("host-source-refused") from None


class Transfer:
    """One private non-PTY helper with pinned temporary storage, no listener."""

    def __init__(self, box, data, connection):
        self.box, self.data, self.connection = box, data, connection
        self.token = secrets.token_hex(16)
        self.root = "/tmp/oc-box-drop-" + self.token
        self.process = None
        self.buffer = bytearray()
        self.files = self.total = 0
        self.closed = self.failed = False
        self.cleanup_verified = True

    def _line(self, deadline):
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(self.buffer) > 4096:
                raise DropError("transfer-timeout")
            ready, _, _ = select.select([self.process.stdout], [], [], remaining)
            if ready:
                chunk = os.read(
                    self.process.stdout.fileno(), min(4096, 4097 - len(self.buffer))
                )
                if not chunk:
                    raise DropError("transfer-closed")
                self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b"\n")
        if len(line) > 4096:
            raise DropError("transfer-response")
        try:
            result = json.loads(line)
        except (ValueError, UnicodeError, RecursionError):
            raise DropError("transfer-response") from None
        if not isinstance(result, dict):
            raise DropError("transfer-response")
        return result

    def exchange(self, value):
        deadline = time.monotonic() + 30
        content = memoryview((json.dumps(value) + "\n").encode())
        while content:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DropError("transfer-timeout")
            _, ready, _ = select.select([], [self.process.stdin], [], remaining)
            if ready:
                try:
                    written = os.write(self.process.stdin.fileno(), content[:65536])
                    content = content[written:]
                except BlockingIOError:
                    continue
        return self._line(deadline)

    def __enter__(self):
        try:
            command = self.box.workspace_service.client_command(
                self.box,
                self.data,
                self.connection,
                [
                    "python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    (self.box.PACKAGE / "host_drop_io.py").read_text(),
                    self.token,
                ],
            )
            self.process = subprocess.Popen(
                command,
                env=command.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                **getattr(command, "engine_spawn_options", {}),
            )
            os.set_blocking(self.process.stdin.fileno(), False)
            os.set_blocking(self.process.stdout.fileno(), False)
            if self._line(time.monotonic() + 10) != {"ok": True, "root": self.root}:
                raise DropError("transfer-start")
            return self
        except (
            DropError,
            OSError,
            ValueError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            self.failed = True
            self.close()
            raise TransferStartError(cleanup_verified=self.cleanup_verified) from None

    def put(self, images):
        if (
            self.closed
            or self.failed
            or not 1 <= len(images) <= MAX_BATCH
            or self.files + len(images) > MAX_FILES
            or self.total + sum(len(data) for _, data in images) > MAX_CLIENT_BYTES
        ):
            raise DropError("staging-limit")
        paths, total = [], 0
        try:
            for mime, data in images:
                if not 0 < len(data) <= MAX_FILE or mime_type(data) != mime:
                    raise DropError("unsupported-content")
                total += len(data)
                if total > MAX_BATCH_BYTES:
                    raise DropError("batch-limit")
            for mime, data in images:
                name = "drop_" + secrets.token_hex(16) + "." + mime.split("/", 1)[1]
                expected = self.root + "/" + name
                response = self.exchange(
                    {
                        "op": "put",
                        "name": name,
                        "data": base64.b64encode(data).decode("ascii"),
                    }
                )
                if response != {"ok": True, "path": expected}:
                    raise DropError("transfer-response")
                paths.append(expected)
            self.files += len(images)
            self.total += total
            return " ".join(shlex.quote(path) for path in paths).encode("utf-8")
        except (
            DropError,
            OSError,
            ValueError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            self.failed = True
            self.close()
            raise DropError("temporary-import-failed") from None

    def close(self):
        if self.closed:
            return
        self.closed = True
        process = self.process
        if process is None:
            return
        try:
            if process.poll() is None and not self.failed:
                response = self.exchange({"op": "close"})
                self.cleanup_verified = response == {"ok": True, "closed": True}
            else:
                self.cleanup_verified = False
        except (
            DropError,
            OSError,
            ValueError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            self.cleanup_verified = False
        finally:
            try:
                process.stdin.close()
            except (OSError, ValueError):
                self.cleanup_verified = False
            for escalation in (signal.SIGTERM, signal.SIGKILL, None):
                try:
                    if process.wait(timeout=3) != 0:
                        self.cleanup_verified = False
                    break
                except subprocess.TimeoutExpired:
                    self.cleanup_verified = False
                    if escalation is not None:
                        try:
                            os.killpg(process.pid, escalation)
                        except ProcessLookupError:
                            pass
                        except (OSError, ValueError):
                            # Do not let signalling failure mask the client exit.
                            pass
                except (OSError, ValueError, subprocess.SubprocessError):
                    self.cleanup_verified = False
                    break
            try:
                process.stdout.close()
            except (OSError, ValueError):
                self.cleanup_verified = False

    def __exit__(self, *_):
        self.close()


class Relay:
    def __init__(
        self,
        box,
        data,
        connection,
        *,
        profile=None,
        paths_enabled=True,
        clipboard=None,
        clipboard_symlinks=True,
    ):
        self.box, self.data, self.connection = box, data, connection
        self.profile = profile or terminal_profile()
        if self.profile not in ("konsole", "kitty", WINDOWS_TERMINAL_WSL):
            raise DropError("unsupported-terminal-profile")
        self.protected = sharing.protected_paths(box)
        if type(paths_enabled) is not bool:
            raise DropError("invalid-path-import-policy")
        self.paths_enabled = paths_enabled
        self.clipboard = clipboard
        if type(clipboard_symlinks) is not bool:
            raise DropError("invalid-clipboard-source-policy")
        self.clipboard_symlinks = clipboard_symlinks
        self.transfer = Transfer(box, data, connection)
        self.refused = 0
        self.clipboard_refused = 0
        self.clipboard_had_unexpected_read = False
        self.clipboard_disable_reason = None
        self.protocol = None
        self.ident = None
        self.structured_registered = False
        self.pending = bytearray()
        self.broken = False
        self.output = (
            host_drop_input.OutputFilter()
            if self.profile == "kitty" and self.paths_enabled
            else None
        )
        self._osc52 = host_drop_input.Osc52Filter()
        self.input = host_drop_input.PasteInput(
            self.paste,
            on_osc72=self.control if self.output is not None else None,
            on_clipboard=self.paste_clipboard if clipboard is not None else None,
            max_paste=MAX_PATH_PASTE,
            reserve_osc72=self.output is not None,
        )

    def __enter__(self):
        self.transfer.__enter__()
        return self

    def _transfer_unavailable(self):
        return self.broken or self.transfer.failed or self.transfer.closed

    def stage(self, images):
        if self._transfer_unavailable():
            raise DropError("temporary-import-failed")
        try:
            return self.transfer.put(images)
        except Exception as error:
            if self.transfer.failed or not isinstance(error, DropError):
                # A request may have partially arrived. Block further imports
                # and cancel queued or in-flight Kitty requests, not just puts.
                self.broken = self.transfer.failed = True
                self.pending.clear()
                protocol, self.protocol = self.protocol, None
                if protocol is not None:
                    protocol.close()
            raise

    def paste(self, payload):
        if not self.paths_enabled:
            return None
        paths = pasted_paths(payload)
        if paths is None:
            return None
        # Windows Terminal can discard a WSL UNC path's distribution name.
        # Only accept the default translated Windows drive path shape here.
        if self.profile == WINDOWS_TERMINAL_WSL and any(
            not _WSL_DRIVE_PATH.match(str(path)) for path in paths
        ):
            return None
        if self._transfer_unavailable():
            return REFUSED
        try:
            return self.stage(capture(paths, self.protected))
        except DropError:
            self.refused += 1
            return REFUSED

    def _refuse_clipboard(self, label, *, disable=False):
        self.clipboard_refused += 1
        if disable:
            self.clipboard_disable_reason = label
        return _CLIPBOARD_REFUSALS.get(label, CLIPBOARD_REFUSED)

    def paste_clipboard(self):
        """Only PasteInput's reserved host keyboard action calls this."""
        if self.clipboard_disable_reason is not None:
            return self._refuse_clipboard("clipboard-disabled")
        phase = "client-state"
        try:
            if self.transfer.failed or self.transfer.closed:
                return self._refuse_clipboard("transfer", disable=True)
            if self.broken or self.clipboard is None:
                raise DropError("clipboard-unavailable")
            phase = "client-limit"
            if (
                self.transfer.files >= MAX_FILES
                or self.transfer.total >= MAX_CLIENT_BYTES
            ):
                raise DropError("staging-limit")
            phase = "clipboard-read"
            try:
                selection = self.clipboard.read_selection()
            except (ValueError, OSError):
                if getattr(self.clipboard, "cleanup_verified", None) is False:
                    return self._refuse_clipboard("clipboard-cleanup", disable=True)
                raise
            except Exception:
                if getattr(self.clipboard, "cleanup_verified", None) is not True:
                    return self._refuse_clipboard("clipboard-cleanup", disable=True)
                if self.clipboard_had_unexpected_read:
                    return self._refuse_clipboard("clipboard-internal", disable=True)
                # Only a later qualifying key event may try again. A successful
                # read does not replenish this connection's recovery allowance.
                self.clipboard_had_unexpected_read = True
                return self._refuse_clipboard("clipboard-unexpected-read")
            mime, data = selection
            if not isinstance(data, bytes) or not data:
                raise DropError("clipboard-size")
            if mime == "image/png":
                if len(data) > MAX_FILE or mime_type(data) != mime:
                    raise DropError("clipboard-type")
                images = [(mime, data)]
            else:
                phase = "file-list"
                if len(data) > MAX_PATH_PASTE:
                    raise DropError("clipboard-file-list-limit")
                if mime == "x-special/gnome-copied-files":
                    operation, separator, data = data.partition(b"\n")
                    if not separator or operation.rstrip(b"\r") not in (
                        b"copy",
                        b"cut",
                    ):
                        raise DropError("clipboard-file-list")
                elif mime != "text/uri-list":
                    raise DropError("clipboard-type")
                paths = uri_paths(data)
                phase = "client-limit"
                if self.transfer.files + len(paths) > MAX_FILES:
                    raise DropError("staging-limit")
                phase = "source"
                images = capture(
                    paths, self.protected, follow_symlinks=self.clipboard_symlinks
                )
            phase = "transfer"
            return self.stage(images)
        except (ValueError, OSError) as error:
            if phase == "transfer" and self.transfer.failed:
                return self._refuse_clipboard("transfer", disable=True)
            label = _CLIPBOARD_ERROR_CODES.get(str(error), phase)
            return self._refuse_clipboard(label)
        except Exception:
            return self._refuse_clipboard("clipboard-internal", disable=True)

    def start(self):
        if self.profile != "kitty" or not self.paths_enabled:
            return
        self.protocol = KittyDrop(self, self.emit)
        self.ident = self.protocol.ident
        self.protocol.start()

    def emit(self, data):
        if len(self.pending) + len(data) > 4096:
            raise DropError("protocol-output-limit")
        self.pending.extend(data)

    def safe_to_inject(self):
        """Respect output framing boundaries before injecting private replies."""
        return (
            self.output is None or self.output.safe_to_inject()
        ) and self._osc52.safe_to_inject()

    def pending_output(self):
        if self.output is None:
            return b""
        try:
            if self.protocol:
                self.protocol.tick()
        except DropError:
            self.disable()
        if not self.safe_to_inject():
            return b""
        data = bytes(self.pending)
        self.pending.clear()
        return data

    def control(self, payload):
        # Protocol 72 is reserved by this opted-in host connection. Never expose
        # its raw file-data replies to the container as keyboard input.
        try:
            protocol = self.protocol
            if protocol is None:
                return True
            result = protocol.receive(payload)
            self.structured_registered |= protocol.registered
            return result
        except DropError:
            self.disable()
            return True

    def disable(self):
        self.broken = True
        self.refused += 1
        self.pending.clear()
        if self.protocol:
            ident = self.protocol.ident
            self.protocol = None
            self.pending.extend(b"\x1b]72;t=A:i=" + ident.encode() + b";\x1b\\")

    def input_bytes(self, data):
        return self.input.feed(data)

    def output_bytes(self, data):
        if self.output is not None:
            try:
                data = self.output.feed(data)
            except host_drop_input.ReservationError:
                raise DropError(
                    "Terminal output exceeded the supported file-drop framing limits."
                ) from None
        return self._osc52.feed(data)

    def finish_input(self):
        return self.input.finish()

    def finish_output(self):
        try:
            trailing = self.output.finish() if self.output is not None else b""
        except host_drop_input.ReservationError:
            raise DropError(
                "Terminal output exceeded the supported file-drop framing limits."
            ) from None
        return self._osc52.feed(trailing) + self._osc52.finish()

    def stop(self):
        # Called only after the native client has exited. Do not send queued
        # data requests during teardown. ST safely closes any truncated native
        # control string before withdrawing our terminal drop registration.
        self.pending.clear()
        protocol, self.protocol = self.protocol, None
        if self.ident is None:
            return b""
        prefix = b"\x1b\\"
        if protocol is not None and protocol.index is not None:
            prefix += b"\x1b]72;t=r:o=0:i=" + self.ident.encode() + b";\x1b\\"
        return prefix + b"\x1b]72;t=A:i=" + self.ident.encode() + b";\x1b\\"

    def __exit__(self, *_):
        # The native PTY no longer accepts input. Seal the parser without
        # forwarding any held bytes, including incomplete private replies.
        self.finish_input()
        self.transfer.__exit__()
        reason = self.clipboard_disable_reason or self.input.disable_reason
        if self.clipboard is not None and reason is not None:
            print(
                f"oc-box: Host clipboard importing disabled for this client ({reason}). "
                "Open a fresh client to try again; nothing was restarted.",
                file=sys.stderr,
            )
            detail = self.input.framing_detail
            if reason == "input-framing" and detail is not None:
                print(
                    f"oc-box: Host input framing stopped at: {detail}.", file=sys.stderr
                )
        elif self.clipboard is not None and self.input.recovered_framing:
            print(
                "oc-box: Host clipboard input framing recovered (input-framing-recovered). "
                "No clipboard read was retried and nothing was restarted.",
                file=sys.stderr,
            )
        if self.paths_enabled and self.input.disable_reason is not None:
            print(
                "oc-box: Host pathname importing was disabled by terminal input "
                "framing. Open a fresh client to try again; nothing was restarted.",
                file=sys.stderr,
            )
        if self.ident is not None and not self.structured_registered:
            print(
                "oc-box: This Kitty client did not confirm structured file drops; "
                "use a supported pathname paste instead.",
                file=sys.stderr,
            )
        if self.clipboard_refused:
            print(
                f"oc-box: {self.clipboard_refused} host clipboard paste(s) refused; "
                "no clipboard text was imported and no automatic retry was made.",
                file=sys.stderr,
            )
        if self.refused:
            print(
                f"oc-box: {self.refused} host file drop(s) refused; no automatic retry was made.",
                file=sys.stderr,
            )
        if not self.transfer.cleanup_verified:
            print(
                "oc-box: Temporary import cleanup could not be verified; container files may remain. No workspace was restarted for cleanup.",
                file=sys.stderr,
            )


class KittyDrop:
    """Bounded OSC 72 DnD client, not the unrelated Kitty graphics protocol."""

    def __init__(self, relay, write, *, clock=time.monotonic):
        self.relay, self.write, self.clock = relay, write, clock
        self.ident = str(secrets.randbelow(2**31 - 1) + 1)
        self.registered = False
        self.index = None
        self.mime = None
        self.data = bytearray()
        self.chain = None
        self.chain_data = bytearray()
        self.deadline = None

    def emit(self, fields, data=b""):
        header = ":".join(
            f"{key}={value}" for key, value in {**fields, "i": self.ident}.items()
        ).encode("ascii")
        self.write(b"\x1b]72;" + header + b";" + data + b"\x1b\\")

    def start(self):
        self.emit({"t": "q"})

    def finish(self, operation=0):
        if self.index is not None:
            self.emit({"t": "r", "o": operation})
        self.index = self.mime = self.deadline = self.chain = None
        self.data.clear()
        self.chain_data.clear()

    def close(self):
        self.finish()
        if self.registered:
            self.emit({"t": "A"})
            self.registered = False

    def tick(self):
        if self.deadline is not None and self.clock() >= self.deadline:
            self.relay.refused += 1
            self.finish()

    @staticmethod
    def metadata(value):
        fields = {}
        for item in value.decode("ascii").split(":"):
            key, separator, data = item.partition("=")
            if (
                not separator
                or key in fields
                or key
                not in {
                    "t",
                    "i",
                    "m",
                    "o",
                    "x",
                    "y",
                    "X",
                    "Y",
                }
            ):
                raise DropError("drop-metadata")
            fields[key] = data
        return fields

    def receive(self, content):
        try:
            if not content.startswith(b"72;") or len(content) > 8192:
                return True
            header, _, payload = content[3:].partition(b";")
            fields = self.metadata(header)
            if fields.get("i") != self.ident:
                return True
            kind = fields.get("t")
            if kind == "q":
                if not self.registered:
                    accepted = b" ".join(
                        mime.encode() for mime in (*MIMES, "text/uri-list")
                    )
                    self.emit({"t": "a"}, accepted)
                    self.registered = True
                return True
            if self.chain is not None:
                # Compliant senders may repeat metadata or omit everything
                # except i/m. Only the FIRST chunk's MIME/index/type applies.
                fields = {**self.chain, "m": fields.get("m", "0")}
                kind = fields.get("t")
            if fields.get("m", "0") not in ("0", "1") or len(payload) > 4096:
                raise DropError("drop-chunk-limit")
            if fields.get("m") == "1" or self.chain is not None:
                if self.chain is None:
                    self.chain = dict(fields)
                self.chain_data.extend(payload)
                maximum = (MAX_FILE + 2) // 3 * 4
                if len(self.chain_data) > maximum:
                    raise DropError("drop-file-limit")
                if fields.get("m") == "1":
                    return True
                payload = bytes(self.chain_data)
                fields, self.chain = self.chain, None
                self.chain_data.clear()
                kind = fields.get("t")
            if kind == "m":
                if fields.get("x") == "-1" and fields.get("y") == "-1":
                    self.finish()
                    return True
                offered = payload.decode("ascii").split()
                choice = next(
                    (mime for mime in (*MIMES, "text/uri-list") if mime in offered),
                    None,
                )
                self.emit(
                    {"t": "m", "o": 1 if choice else 0},
                    choice.encode() if choice else b"",
                )
                return True
            if kind == "M":
                if not self.registered:
                    return True
                self.finish()
                offered = payload.decode("ascii").split()
                if len(offered) > 64:
                    raise DropError("drop-offer-limit")
                self.mime = next(
                    (mime for mime in (*MIMES, "text/uri-list") if mime in offered),
                    None,
                )
                if self.mime is None:
                    return True
                self.index = offered.index(self.mime) + 1
                self.deadline = self.clock() + 30
                self.emit({"t": "r", "x": self.index})
                return True
            if kind in ("R", "E"):
                self.finish()
                self.relay.refused += 1
                return True
            if kind != "r" or self.index is None:
                return True
            if fields.get("x") != str(self.index):
                raise DropError("drop-index")
            if payload:
                try:
                    decoded = base64.b64decode(
                        payload + b"=" * (-len(payload) % 4),
                        validate=True,
                    )
                except (ValueError, UnicodeError):
                    raise DropError("drop-base64") from None
                self.data.extend(decoded)
                limit = MAX_PATH_PASTE if self.mime == "text/uri-list" else MAX_FILE
                if len(self.data) > limit:
                    raise DropError("drop-file-limit")
                return True
            if self.mime == "text/uri-list":
                images = capture(uri_paths(bytes(self.data)), self.relay.protected)
            else:
                image = bytes(self.data)
                mime = mime_type(image)
                if mime != self.mime:
                    raise DropError("offered-content-mismatch")
                images = [(mime, image)]
            replacement = self.relay.stage(images)
            self.finish(operation=1)
            return b"\x1b[200~" + replacement + b"\x1b[201~"
        except (DropError, OSError, ValueError, UnicodeError):
            self.relay.refused += 1
            self.finish()
            return b"\x1b[200~" + REFUSED + b"\x1b[201~"
