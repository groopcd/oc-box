"""Witness one real Windows Terminal pathname drop in a disposable WSL distro.

Uses production preflight, framing and source capture. The sink records bytes
in memory; this fixture does not start Podman or a native OpenCode session.
"""

import os
from pathlib import Path
import select
import sys
import termios
import time
import tty

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from oc_box import host_drop, oc_box


class ProbeRelay(host_drop.Relay):
    def __init__(self, path):
        self.path = path
        self.expected_bytes = path.read_bytes()
        self.outcome = "no-bracketed-file-drop"
        super().__init__(oc_box, {}, {}, profile=host_drop.WINDOWS_TERMINAL_WSL)

    def paste(self, payload):
        # Refuse to inspect any input file but the synthetic Explorer selection.
        if host_drop.pasted_paths(payload) != [self.path]:
            self.outcome = "unexpected-paste-path"
            return None
        self.outcome = "fixture-source-refused"
        return super().paste(payload)

    def stage(self, images):
        self.outcome = (
            "capture-observed"
            if images == [("image/png", self.expected_bytes)]
            else "unexpected-capture"
        )
        return b"/tmp/synthetic-probe.png"


def probe(work):
    if host_drop.preflight() != host_drop.WINDOWS_TERMINAL_WSL:
        return "windows-terminal-profile-unavailable"

    relay = ProbeRelay(work / "Explorer" / "oc-box-drop-probe.png")
    fd = sys.stdin.fileno()
    tty_state = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        sys.stdout.write("\x1b[?2004hReady for synthetic Explorer drop\r\n")
        sys.stdout.flush()
        (work / "drop-ready").touch(exist_ok=False)
        deadline = time.monotonic() + 30
        while relay.outcome == "no-bracketed-file-drop":
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                break
            data = os.read(fd, 4096)
            if not data:
                break
            relay.input_bytes(data)
        return relay.outcome
    finally:
        sys.stdout.write("\x1b[?2004l")
        sys.stdout.flush()
        termios.tcsetattr(fd, termios.TCSANOW, tty_state)


if __name__ == "__main__":
    work = Path(sys.argv[1])
    if sys.argv[2:] == ["--preflight"]:
        relay = ProbeRelay(work / "Explorer" / "oc-box-drop-probe.png")
        if not relay.expected_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise SystemExit(1)
        (work / "drop-preflight").touch(exist_ok=False)
        raise SystemExit(0)
    (work / "drop-entered").touch(exist_ok=False)
    try:
        result = probe(work)
    except host_drop.DropError:
        result = "windows-terminal-profile-unavailable"
    except (OSError, ValueError):
        result = "drop-witness-unavailable"
    (work / "drop-result").write_text(result + "\n", encoding="ascii")
