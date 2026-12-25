#!/usr/bin/env python3
"""Drive the prototype in a real OpenCode TUI and capture its screens.

    uv run --no-project --with pyte --with pillow python3 -B \\
        tools/prototypes/factory_native/capture.py OUTPUT_DIR

OpenCode gets a private HOME and XDG folders and ``--standalone``; no OpenCode
variable of the calling environment is passed on, so it never opens the calling
user's database or service.
"""

import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
OPENCODE = os.environ.get("OPENCODE_BIN", "opencode")
FONT = "/usr/share/fonts/truetype/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/DejaVuSansMono-Bold.ttf"
# pyte misreads private-marker CSI (">4;2m" as SGR) and string sequences.
UNHANDLED = re.compile(
    rb"\x1b\[[<=>][0-9;:]*[ -/]*[@-~]|\x1b\[\?[0-9;]*\$p|\x1b[P_^][^\x1b]*\x1b\\|"
    rb"\x1b\[\?u|\x1b\[[0-9;]* q|\x1b\][0-9]+;[^\x07\x1b]*(?:\x07|\x1b\\)"
)
KEYS = {
    "enter": b"\r",
    "esc": b"\x1b",
    "up": b"\x1b[A",
    "down": b"\x1b[B",
    "pagedown": b"\x1b[6~",
    "end": b"\x1b[F",
    "home": b"\x1b[H",
    "ctrl+s": b"\x13",
}
NAMED = {
    "default": None,
    "black": "000000",
    "red": "cd3131",
    "green": "0dbc79",
    "brown": "e5e510",
    "blue": "2472c8",
    "magenta": "bc3fbc",
    "cyan": "11a8cd",
    "white": "e5e5e5",
}


class Terminal:
    def __init__(self, root, output, columns, rows):
        self.output, self.columns, self.rows = output, columns, rows
        self.screen = pyte.Screen(columns, rows)
        self.stream = pyte.ByteStream(self.screen)
        for name in ("home", "config/opencode", "data", "state", "cache", "project"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "config/opencode/cli.json").write_text(
            json.dumps({"plugins": [str(HERE)], "animations": False})
        )
        (root / "project/README.md").write_text("prototype fixture\n")
        env = {
            "HOME": str(root / "home"),
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "FACTORY_PROTO_REVISE": "1",
            **{
                f"XDG_{n.upper()}_HOME": str(root / n)
                for n in ("config", "data", "state", "cache")
            },
        }
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        self.process = subprocess.Popen(
            [OPENCODE, "--standalone"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=root / "project",
            env=env,
            start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(slave)

    def pump(self, seconds):
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            if not select.select([self.master], [], [], min(left, 0.05))[0]:
                continue
            try:
                data = os.read(self.master, 65536)
            except OSError:
                return
            for query, answer in (
                (b"\x1b[6n", b"\x1b[1;1R"),
                (b"\x1b[c", b"\x1b[?62;22c"),
                (b"\x1b]11;?", b"\x1b]11;rgb:0000/0000/0000\x07"),
            ):
                if query in data:
                    os.write(self.master, answer)
            self.stream.feed(UNHANDLED.sub(b"", data))

    def text(self):
        return "\n".join(line.rstrip() for line in self.screen.display)

    def wait(self, needle, seconds=30):
        deadline = time.monotonic() + seconds
        while needle not in self.text():
            if time.monotonic() > deadline or self.process.poll() is not None:
                raise AssertionError(f"never saw {needle!r}:\n{self.text()}")
            self.pump(0.2)

    def press(self, *keys, settle=0.5):
        for key in keys:
            os.write(self.master, KEYS.get(key, key.encode()))
            self.pump(0.25 if key == "esc" else 0.1)
        self.pump(settle)

    def resize(self, columns, rows):
        self.columns, self.rows = columns, rows
        self.screen.resize(rows, columns)
        fcntl.ioctl(
            self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0)
        )
        os.killpg(self.process.pid, signal.SIGWINCH)
        self.pump(1)

    def capture(self, name):
        (self.output / f"{name}.txt").write_text(self.text() + "\n")
        regular, bold = ImageFont.truetype(FONT, 14), ImageFont.truetype(BOLD, 14)
        width, height = int(regular.getlength("M")), 18
        image = Image.new("RGB", (self.columns * width, self.rows * height), "#000000")
        draw = ImageDraw.Draw(image)

        def rgb(value, fallback):
            value = NAMED.get(value, value)
            return (
                f"#{value}"
                if value and re.fullmatch("[0-9a-f]{6}", value)
                else fallback
            )

        for y in range(self.rows):
            for x in range(self.columns):
                cell = self.screen.buffer[y][x]
                fg, bg = rgb(cell.fg, "#d4d4d4"), rgb(cell.bg, "#000000")
                if cell.reverse:
                    fg, bg = bg, fg
                draw.rectangle(
                    [x * width, y * height, (x + 1) * width - 1, (y + 1) * height - 1],
                    fill=bg,
                )
                if cell.data.strip():
                    draw.text(
                        (x * width, y * height),
                        cell.data,
                        fill=fg,
                        font=bold if cell.bold else regular,
                    )
        image.save(self.output / f"{name}.png")
        print("captured", name)

    def close(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait(timeout=10)


def open_factory(term):
    term.wait("ctrl+p", 60)
    term.pump(2)
    term.press("/factory", settle=1)
    term.press("enter", settle=1)
    term.wait("agent slots")


def open_run(term, title):
    """Open the listed run with ``title``."""
    for _ in range(8):
        term.press("up", settle=0.05)
    for _ in range(8):
        if any("❯" in line and title in line for line in term.text().split("\n")):
            term.press("enter")
            return
        term.press("down", settle=0.2)
    raise AssertionError(f"no run {title!r}:\n{term.text()}")


def scenario(term, size):
    """Walk every screen; assert what the screen rules promise along the way."""
    open_factory(term)
    term.capture(f"{size}-01-runs")
    # The working run is listed after the two that need the user.
    term.press("enter")
    term.wait("Agents")
    term.capture(f"{size}-02-run")
    before = term.text()
    term.pump(2.2)
    assert term.text() != before, "agent lines did not update"
    term.capture(f"{size}-03-run-live")

    term.press("a")
    term.wait("Permission request")
    term.capture(f"{size}-04-permission")
    term.wait("allow once")
    term.press("\x1b[200~o\x1b[201~", settle=0.5)
    assert "Permission request" in term.text(), "a pasted key answered"
    term.press("o", settle=1)
    term.wait("Agents")
    assert "asks for" not in term.text()

    term.press("esc")
    term.wait("new goal")
    term.press("n")
    term.wait("New goal")
    term.press("Add --json to oc-box status.", "enter", "Keep the table unchanged.")
    term.capture(f"{size}-05-goal")
    term.press("ctrl+s", settle=1)
    term.wait("Model for this run")
    term.capture(f"{size}-06-model")
    term.press("sonnet", settle=1)
    term.capture(f"{size}-07-model-search")
    term.press("enter", settle=1)
    term.wait("Variant of")
    term.capture(f"{size}-08-variant")
    term.press("down", "down", "enter", settle=1)
    term.wait("Agent permissions")
    term.press("enter", settle=0.3)
    term.wait("Start this run?")
    term.wait("s start")
    term.capture(f"{size}-09-start")
    term.pump(1.5)
    term.press("s")
    term.wait("Agents")
    term.wait("The plan waits for you", 15)
    term.capture(f"{size}-10-plan-waits")

    term.press("p")
    term.wait("Plan ·")
    term.capture(f"{size}-11-plan-locked")
    term.press("a", settle=0.3)
    assert "Plan ·" in term.text(), "approval worked before the plan was read"
    for _ in range(12):
        term.press("pagedown", settle=0.3)
    term.pump(1.5)
    term.wait("approve and start")
    term.capture(f"{size}-12-plan-unlocked")
    term.press("a", settle=1)
    term.wait("working")
    term.pump(1)
    term.capture(f"{size}-13-approved")

    # A plan revised while it is being read can no longer be approved.
    term.press("esc")
    term.wait("new goal")
    open_run(term, "Fix flaky")
    term.wait("The plan waits for you")
    term.press("p")
    term.wait("This changed since you opened it", 10)
    term.capture(f"{size}-14-plan-changed")
    term.press("a", settle=0.5)
    assert "Plan ·" in term.text(), "approved a plan that had changed"
    term.press("esc")
    term.wait("The plan waits for you")

    # The finished run: its diff, then apply.
    term.press("esc")
    term.wait("new goal")
    open_run(term, "Tidy logs")
    term.wait("d review changes")
    term.capture(f"{size}-15-ready")
    term.press("x", settle=1)
    term.capture(f"{size}-16-discard-dialog")
    term.press("enter", settle=1)
    assert "d review changes" in term.text(), "Enter alone discarded the run"
    term.press("d")
    term.wait("Review ·")
    term.capture(f"{size}-17-diff-top")
    term.press("end", settle=0.5)
    term.pump(1.5)
    term.capture(f"{size}-18-diff-jumped")
    assert "Read to the end to unlock" in term.text(), (
        "a jump to the end counted as read"
    )
    term.press("y", settle=0.3)
    assert "Type yes to apply" not in term.text(), "apply offered before reading"
    term.press("home")
    for _ in range(40):
        if "y apply" in term.text():
            break
        term.press("pagedown", settle=0.25)
        term.pump(0.2)
        if "Unlocking" in term.text():
            term.pump(1.3)
    term.wait("y apply")
    term.capture(f"{size}-19-diff-read")
    columns, rows = term.columns, term.rows
    term.resize(columns - 4, rows - 2)
    term.wait("Read to the end to unlock")
    term.capture(f"{size}-20-resized-locked")
    term.resize(columns, rows)
    for _ in range(60):
        if "y apply" in term.text():
            break
        term.press("pagedown", settle=0.25)
        if "Unlocking" in term.text():
            term.pump(1.3)
    term.wait("y apply")
    term.press("y", settle=1)
    term.wait("Type yes to apply")
    term.capture(f"{size}-21-apply-dialog")
    term.press("enter", settle=1)
    assert "Review ·" in term.text(), "Enter alone applied"
    term.press("y", settle=1)
    term.press("yes", "enter", settle=1.5)
    term.wait("applied")
    term.capture(f"{size}-22-applied")
    term.press("esc", settle=0.5)
    term.press("esc", settle=1)
    assert "agent slots" not in term.text(), "esc did not leave Factory"


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    version = subprocess.run(
        [OPENCODE, "--version"], capture_output=True, text=True, timeout=60
    ).stdout.strip()
    print(version)
    for columns, rows in ((80, 24), (160, 50)):
        with tempfile.TemporaryDirectory(
            prefix="factory-proto-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as root:
            term = Terminal(Path(root), output, columns, rows)
            try:
                scenario(term, f"{columns}x{rows}")
            except BaseException:
                term.capture(f"{columns}x{rows}-failure")
                raise
            finally:
                term.close()


if __name__ == "__main__":
    main()
