"""Relay the normal TUI through a PTY, showing progress until it renders text."""

import codecs
import contextlib
import errno
from concurrent.futures import ThreadPoolExecutor
import fcntl
import os
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time
import tty

if __package__:
    from . import host_drop_input, startup_output
else:
    import host_drop_input
    import startup_output


# Modes under which the host terminal sends input that the user did not type, or
# sends Enter as something else (9001, win32 input).
_REPORTING_MODES = frozenset(
    (9, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2031, 2048, 9001)
)
_CSI = re.compile(rb"\x1b\[([<=>?]?)([0-9;:]*)[ -/]*([@-~])")
_CSI_TAIL = re.compile(rb"\x1b(?:\[[<=>?]?[0-9;:]*[ -/]*|[()*+][^\x18\x1a\x1b0-~]*)?\Z")
# A character set designation for G0 to G3, or a shift between them.
_CHARSET = re.compile(rb"\x1b([()*+])[^\x18\x1a\x1b0-~]*([0-~])|\x1b[no]|[\x0e\x0f]")
# Controls which a sequence carries on past; SO and SI are followed above.
_CSI_SKIPPED = bytes((*range(0x0E), *range(0x10, 0x18), 0x19, *range(0x1C, 0x20), 0x7F))


class _HostModes:
    """Follow the modes that the native app left on the host terminal."""

    def __init__(self):
        self._tail = b""
        self._reporting = {}
        self._hidden_cursor = self._no_wrap = False
        self._newline = self._insert = self._shifted = False
        self._modify_keys = b""
        self._alternate = None
        # Application cursor keys, reverse video and synchronized update.
        self._other = set()
        self._charsets = set()  # G0 to G3 when left other than ASCII
        # Each screen has its own kitty keyboard stack: main, then alternate.
        self._kitty_depth = [0, 0]
        self._kitty_flags = [False, False]

    def feed(self, content):
        data = self._tail + content.translate(None, _CSI_SKIPPED)
        # The 8-bit CSI, as UTF-8 text, does the same as ESC [.
        data = data.replace(b"\xc2\x9b", b"\x1b[")
        end = 0
        for match in _CSI.finditer(data):
            end = match.end()
            # Guest output: tracking may miss a mode, never stop forwarding.
            with contextlib.suppress(Exception):
                self._apply(*match.groups())
        for match in _CHARSET.finditer(data):
            slot, charset = match.groups()
            if slot is None:
                self._shifted = match[0] != b"\x0f"
            elif charset == b"B":
                self._charsets.discard(slot)
            else:
                self._charsets.add(slot)
        tail = _CSI_TAIL.search(data, end)
        self._tail = tail.group() if tail and len(tail.group()) <= 64 else b""
        if not self._tail and data.endswith(b"\xc2"):
            self._tail = b"\xc2"

    def _apply(self, prefix, parameters, final):
        if prefix == b"?" and final in (b"h", b"l"):
            enabled = final == b"h"
            for number in parameters.split(b";"):
                number = number.lstrip(b"0")
                mode = int(number) if number.isdigit() and len(number) <= 5 else None
                if mode == 25:
                    self._hidden_cursor = not enabled
                elif mode == 7:
                    self._no_wrap = not enabled
                elif mode in (47, 1047, 1049):
                    if not enabled:
                        self._kitty_depth[1], self._kitty_flags[1] = 0, False
                    self._alternate = mode if enabled else None
                elif mode in (1, 5, 2026):
                    (self._other.add if enabled else self._other.discard)(mode)
                elif mode in _REPORTING_MODES:
                    # Mouse modes replace each other, so keep the latest last.
                    self._reporting.pop(mode, None)
                    if enabled:
                        self._reporting[mode] = None
        elif not prefix and final in (b"h", b"l"):
            numbers = {number.lstrip(b"0") for number in parameters.split(b";")}
            if b"20" in numbers:
                self._newline = final == b"h"
            if b"4" in numbers:
                self._insert = final == b"h"
        elif prefix in (b">", b"=", b"<") and final == b"u":
            screen = self._alternate is not None
            if prefix == b"<":
                count = int(parameters[:5]) if parameters.isdigit() else 1
                self._kitty_depth[screen] = max(0, self._kitty_depth[screen] - count)
            elif prefix == b">":
                self._kitty_depth[screen] += 1
            else:
                flags = parameters.partition(b";")[0]
                self._kitty_flags[screen] = flags not in (b"", b"0")
        elif prefix == b">" and final == b"m":
            resource, _, value = parameters.partition(b";")
            if resource == b"4" and len(value) <= 5:
                self._modify_keys = b"" if value == b"0" else value

    def _keyboard_off(self, screen):
        depth = self._kitty_depth[screen]
        if depth:
            return b"\x1b[<%du" % depth
        return b"\x1b[=0u" if self._kitty_flags[screen] else b""

    def restore(self):
        """Return bytes undoing what an app left on, as when it was killed.

        Nothing is written after an app that switched its own modes off: leaving
        an alternate screen or keyboard stack it never entered would disturb
        the user's terminal.
        """
        alternate = self._alternate
        output = "".join(f"\x1b[?{mode}l" for mode in self._reporting).encode()
        output += "".join(f"\x1b[?{mode}l" for mode in sorted(self._other)).encode()
        if 1 in self._other:
            output += b"\x1b>"
        if self._modify_keys:
            output += b"\x1b[>4;0m"
        if self._no_wrap:
            output += b"\x1b[?7h"
        if self._newline:
            output += b"\x1b[20l"
        if self._insert:
            output += b"\x1b[4l"
        if alternate is not None:
            # Cursor shape and scroll region, then the screen and its keyboard.
            output += self._keyboard_off(1) + b"\x1b[0 q\x1b[r"
            output += f"\x1b[?{alternate}l".encode()
        output += self._keyboard_off(0)
        # After the screen switch, which brings back a saved cursor's sets.
        output += b"".join(b"\x1b" + slot + b"B" for slot in sorted(self._charsets))
        if self._shifted:
            output += b"\x0f"
        if self._hidden_cursor:
            output += b"\x1b[?25h"
        # CAN ends a sequence cut off by the app's death.
        return b"\x18\x1b[0m" + output if output else b""


class VisibleOutput:
    """Ignore terminal setup, queries, titles, blank frames and control strings."""

    def __init__(self):
        self.state = "text"
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def feed(self, output):
        visible = False
        for char in self.decoder.decode(output):
            if self.state == "text":
                if char == "\x1b":
                    self.state = "escape"
                elif char.isprintable() and not char.isspace():
                    visible = True
            elif self.state == "escape":
                if char == "[":
                    self.state = "csi"
                elif char in "]P_^X":
                    self.state = "string"
                elif " " <= char <= "/":
                    self.state = "esc_intermediate"
                else:
                    self.state = "text"
            elif self.state == "esc_intermediate":
                # ISO-2022 ESC sequences can contain multiple intermediates.
                # A designation's final byte is not rendered UI text.
                if char == "\x1b":
                    self.state = "escape"
                elif char in "\x18\x1a" or "0" <= char <= "~":
                    self.state = "text"
            elif self.state == "csi":
                if "@" <= char <= "~":
                    self.state = "text"
            elif self.state == "string":
                if char == "\x07":
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "string_escape"
            elif self.state == "string_escape":
                self.state = "text" if char == "\\" else "string"
        return visible

    def safe_to_draw(self):
        return self.state == "text" and not self.decoder.getstate()[0]


def write_all(fd, content):
    view = memoryview(content)
    while view:
        try:
            count = os.write(fd, view)
        except InterruptedError:
            continue
        view = view[count:]


def run_tui(
    command,
    *,
    env=None,
    input_fd=None,
    output_fd=None,
    refresh=1.0,
    show_loading=True,
    startup_logo=None,
    file_drops=None,
    preview_relay=None,
    preview_open=None,
    cwd=None,
):
    """Preserve terminal queries/input/resize; stop drawing at first UI text.

    No background writer ever touches a running OpenCode screen. The relay is
    byte-transparent apart from its temporary loading line before text renders,
    unless an explicitly opted-in host file-drop handler was supplied.
    """
    input_fd = sys.stdin.fileno() if input_fd is None else input_fd
    output_fd = sys.stdout.fileno() if output_fd is None else output_fd
    interactive = os.isatty(input_fd) and os.isatty(output_fd)
    if file_drops is not None and not interactive:
        raise ValueError("Host file drops require interactive terminal input/output.")
    if preview_relay is not None and (not interactive or not callable(preview_open)):
        raise ValueError("Host preview opening requires an interactive terminal.")
    host_modes = _HostModes() if interactive else None
    relay_errors = ()
    if preview_relay is not None:
        if __package__:
            from .file_preview_host import RelayError, safe_open_failure
            from .host_drop_input import PasteInput
        else:
            from file_preview_host import RelayError, safe_open_failure
            from host_drop_input import PasteInput
        relay_errors = (RelayError,)
    master = slave = None
    process = None
    old_terminal = None
    preview_failures = set()
    preview_framing_failed = False
    worker = pending_open = None
    clear_banner = None
    handlers = {}
    try:
        if interactive:
            master, slave = pty.openpty()

            def resize(*_):
                try:
                    size = fcntl.ioctl(output_fd, termios.TIOCGWINSZ, b"\0" * 8)
                    fcntl.ioctl(master, termios.TIOCSWINSZ, size)
                except OSError:
                    pass

            resize()
            # A separate session provides the same terminal semantics as a
            # directly attached podman exec. Acquire a controlling terminal.
            child_code = "import fcntl,os,sys,termios; os.setsid(); fcntl.ioctl(0,termios.TIOCSCTTY,0); os.execvp(sys.argv[1],sys.argv[1:])"
            process = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", child_code, *command],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env=env,
                cwd=cwd if cwd is not None else "/",
            )
            os.close(slave)
            slave = None
            old_terminal = termios.tcgetattr(input_fd)
            tty.setraw(input_fd)
            handlers[signal.SIGWINCH] = signal.signal(signal.SIGWINCH, resize)
        else:
            process = subprocess.Popen(
                command, env=env, **({"cwd": cwd} if cwd is not None else {})
            )
        handlers[signal.SIGINT] = signal.signal(signal.SIGINT, signal.SIG_IGN)
        handlers[signal.SIGTERM] = signal.signal(
            signal.SIGTERM, lambda *_: process.terminate()
        )
        if not interactive:
            return process.wait()

        detector = VisibleOutput()
        osc52_filter = host_drop_input.Osc52Filter()
        if file_drops is not None:
            file_drops.start()
        loading = show_loading and os.environ.get("TERM", "") not in ("", "dumb")
        badge = (
            startup_output.relay_badge(input_fd, output_fd, startup_logo)
            if loading
            else startup_output.Badge()
        )
        banner_row = 0
        mark_cleanup = ""
        started = time.monotonic()
        next_update = started
        stdin_open = True

        def banner(clear=False):
            nonlocal banner_row, mark_cleanup
            try:
                size = os.get_terminal_size(output_fd)
            except OSError:
                return
            row = max(size.lines, 1)
            controls = "\x1b7" + mark_cleanup
            if banner_row and (clear or row != banner_row):
                controls += f"\x1b[{min(banner_row, row)};1H\x1b[2K"
            mark_cleanup = ""
            banner_row = 0
            if not clear:
                prefix = badge.fit(size.columns)
                text = (
                    "oc-box: Loading OpenCode, plugins and MCPs... "
                    f"{int(time.monotonic() - started)}s"
                )
                controls += (
                    f"\x1b[{row};1H\x1b[0m\x1b[2K"
                    + prefix.wire
                    + text[: max(size.columns - 1 - prefix.cells, 0)]
                )
                mark_cleanup = prefix.erase
                banner_row = row
            # Repaint badge and text together. DECSC/DECRC restore the cursor;
            # no launcher placement is left for the native app to erase.
            write_all(output_fd, (controls + "\x1b8").encode())

        def safe_to_paint():
            return (
                detector.safe_to_draw()
                and osc52_filter.safe_to_draw()
                and (file_drops is None or file_drops.safe_to_inject())
            )

        def clear_if_drawn():
            if banner_row and safe_to_paint():
                banner(clear=True)

        clear_banner = clear_if_drawn

        if preview_relay is not None:
            preview_input = (
                file_drops.input
                if file_drops is not None
                else PasteInput(lambda _: None)
            )

            preview_input.set_host_mouse(preview_relay.mouse, preview_relay.break_press)
            worker = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="oc-box-host-open"
            )

        while True:
            now = time.monotonic()
            if file_drops is not None:
                private_output = file_drops.pending_output()
                if private_output:
                    write_all(output_fd, private_output)
            if loading and now >= next_update and safe_to_paint():
                banner()
                next_update = now + refresh
            readers = [master] + ([input_fd] if stdin_open else [])
            ready, _, _ = select.select(readers, [], [], refresh)
            if preview_relay is not None:
                preview_relay.check()
            if master in ready:
                try:
                    output = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    output = b""
                if not output:
                    clear_if_drawn()
                    trailing = b""
                    if preview_relay is not None:
                        trailing = preview_relay.finish_output()
                    if file_drops is not None:
                        if trailing:
                            trailing = file_drops.output_bytes(trailing)
                        trailing += file_drops.finish_output()
                    trailing = osc52_filter.feed(trailing) + osc52_filter.finish()
                    if trailing:
                        host_modes.feed(trailing)
                        write_all(output_fd, trailing)
                    break
                # Clear in the previous, already-forwarded state. The Kitty
                # boundary advances while filtering the next chunk, even when
                # that chunk is still waiting to be written to the terminal.
                clear_if_drawn()
                if preview_relay is not None:
                    output = preview_relay.output_bytes(output)
                if file_drops is not None:
                    output = file_drops.output_bytes(output)
                output = osc52_filter.feed(output)
                if loading and detector.feed(output):
                    loading = False
                if output:
                    host_modes.feed(output)
                    write_all(output_fd, output)
            if input_fd in ready:
                content = os.read(input_fd, 65536)
                if content:
                    if file_drops is not None:
                        content = file_drops.input_bytes(content)
                    elif preview_relay is not None:
                        content = preview_input.feed(content)
                    write_all(master, content)
                else:
                    if file_drops is not None:
                        trailing = file_drops.finish_input()
                        if trailing:
                            write_all(master, trailing)
                    elif preview_relay is not None:
                        write_all(master, preview_input.finish())
                    stdin_open = False
            if preview_relay is not None:
                # A concurrently ready fresh click can supersede an old
                # arrival before handing it off to the opener worker.
                candidate = preview_relay.take()
                if pending_open is not None and pending_open.done():
                    if (error := pending_open.exception()) is not None:
                        preview_failures.add(safe_open_failure(error))
                    pending_open = None
                if (
                    candidate is not None
                    and pending_open is None
                    and stdin_open
                    and process.poll() is None
                ):
                    pending_open = worker.submit(preview_open, *candidate)
            if process.poll() is not None and not ready:
                break
        clear_if_drawn()
        return process.wait()
    except relay_errors:
        preview_framing_failed = True
        return 1
    finally:
        if clear_banner is not None:
            try:
                clear_banner()
            except OSError:
                pass
        if old_terminal is not None:
            termios.tcsetattr(input_fd, termios.TCSADRAIN, old_terminal)
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
        for fd in (master, slave):
            if fd is not None:
                os.close(fd)
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if file_drops is not None:
            try:
                write_all(output_fd, file_drops.stop())
            except OSError:
                pass
        if host_modes is not None:
            # A stopped or killed app cannot switch its own modes off.
            try:
                write_all(output_fd, host_modes.restore())
            except OSError:
                pass
        if preview_framing_failed:
            print(
                "oc-box: Host file transfer framing failed. No further opens "
                "will be accepted; an already submitted open can still finish.",
                file=sys.stderr,
            )
        elif preview_relay is not None and preview_relay.startup_unverified():
            print(
                "oc-box: Host file opening stayed off (native-hook-unverified). "
                "The native TUI hook did not confirm startup. If the owner predates "
                "this launcher, exit it normally and start it again.",
                file=sys.stderr,
            )
        if worker is not None:
            # A running worker can be inside an engine query or desktop
            # dispatch. Restore the TTY and reap its foreground client first.
            worker.shutdown(wait=True, cancel_futures=True)
            if pending_open is not None and not pending_open.cancelled():
                if (error := pending_open.exception()) is not None:
                    preview_failures.add(safe_open_failure(error))
        if preview_failures:
            print(
                "oc-box: A host file open was refused or did not complete "
                f"({', '.join(sorted(preview_failures))}).",
                file=sys.stderr,
            )
