#!/usr/bin/env python3
"""The Factory screens in a real OpenCode TUI, reading real runs.

uv run --no-project --with pyte --with pillow python3 -B \\
    tests/smoke_factory_screens.py [--opencode PATH] [--captures DIR] [--keep]

Runs where ``smoke_factory_orch.py`` runs and /run can take the relay's socket
folder, normally inside a workspace container. Real: that smoke's coordinator,
engine and sandboxed agents, the host's channel and gateway, the relay, and the
plugin package oc-box generates, in a stock TUI with a private HOME and
``--standalone``. Stand-ins: the model, and running the relay as a local process
instead of through ``podman exec``. ``--opencode`` picks the TUI under test; the
agents use the runtime's OpenCode. Pillow is only needed for the PNG captures.
"""

import argparse
import contextlib
import fcntl
import json
import os
import pty
import re
import select
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pyte

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import smoke_factory_orch as real  # noqa: E402

from oc_box import (  # noqa: E402
    factory_orch_daemon,
    factory_orch_host,
    factory_ui_channel,
    factory_ui_gateway,
    factory_ui_relay,
    ui_state,
)

check, cli, show, until = real.check, real.cli, real.show, real.until
SIZES = ((80, 24), (160, 50))

# ---- what the agents are asked to do ---------------------------------------------
READY, FAILED, PLANNED, ASKING = (
    "Add a release check with a script that publishes it.",
    "Add a lint step for the changelog.",
    "Write the logging settings to a file.",
    "Keep the downloaded index between builds.",
)
TITLES = {
    READY: "Add a release check",
    FAILED: "Lint the changelog",
    PLANNED: "Save logging settings",
    ASKING: "Cache the package index",
}
TASKS = {
    READY: (
        ("Check", "Add the check, its workflow and the publish script."),
        ("Tests and notes", "Test the check and write the release notes."),
    ),
    FAILED: (("Changelog", "Add CHANGELOG.md."), ("Lint", "Add lint.py.")),
    PLANNED: (
        ("Settings", "Add settings.py with the log level and file."),
        ("Tests", "Test loading and saving the settings."),
    ),
    ASKING: (
        ("Cache", "Keep the index in .cache between builds."),
        ("Fetch", "Fetch the index from the package site."),
    ),
}
CHECKS = {
    READY: [{"name": "Unit tests", "argv": ["python3", "-m", "unittest", "-v"]}],
    FAILED: [{"name": "Changelog lint", "argv": ["python3", "lint.py"]}],
    PLANNED: [{"name": "Unit tests", "argv": ["python3", "-m", "unittest"]}],
    ASKING: [],
}
RELEASE = '''def check(version, changelog):
    """Whether the changelog names this version."""
    return any(line.startswith(f"## {version}") for line in changelog.splitlines())
'''
RELEASE_TEST = """import unittest

from release import check


class ReleaseTests(unittest.TestCase):
    def test_names_the_version(self):
        self.assertTrue(check("1.2", "## 1.2\\n- fixed\\n"))

    def test_refuses_another(self):
        self.assertFalse(check("1.3", "## 1.2\\n"))
"""
# A right-to-left override and a zero-width space, which the screens write out.
PUBLISH = (
    "#!/bin/sh\n# Publish the checked build.\n"
    'echo "uploading \u202egpj.exe"\ncurl\u200b -sS https://releases.example.test/\n'
)
NOTES = "# Release notes\n\n" + "".join(
    f"- 1.{n // 40}.{n % 40}: the release check covers entry {n}.\n"
    for n in range(1100)
)
LINT = """import sys

for number in range(1, 31):
    print(f"CHANGELOG.md:{number}: entry has no version")
print("30 problems")
sys.exit(1)
"""


# Goals whose second reviewer asks for a change: (path, line, what).
UNREADABLE = set()  # goals whose reviewers cannot be read for now
OBJECTIONS = {
    READY: (
        "bin/publish.sh",
        4,
        "The script uploads without asking.\nAdd a --confirm flag.",
    )
}


def _goal(prompt):
    return next((goal for goal in TITLES if goal in prompt), None)


def _script(goal, task):
    write, shell = real._write, real._shell
    if goal == READY and task == "t1":
        return [
            write("release.py", RELEASE),
            write(
                ".github/workflows/release.yml",
                "name: release\non: [push]\njobs: {}\n",
            ),
            write("bin/publish.sh", PUBLISH),
            shell("chmod +x bin/publish.sh"),
            (
                "factory_note",
                {
                    "to": "t2",
                    "kind": "interface",
                    "text": "check(version, changelog) returns a bool.",
                },
            ),
        ]
    if goal == READY:
        return [
            write("test_release.py", RELEASE_TEST),
            write("docs/releases.md", NOTES),
        ]
    if goal == FAILED:
        return (
            [write("CHANGELOG.md", "# Changelog\n")]
            if task == "t1"
            else [write("lint.py", LINT)]
        )
    if task == "t1":  # each asks in turn
        return [shell(f"rm -rf {name}") for name in ("build", "dist", ".cache/index")]
    return [shell("curl -sS -m 30 https://index.example.test/simple/ ; true")]


class Model(BaseHTTPRequestHandler):
    log_message = real.Model.log_message

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = body.get("messages", [])
        users = [i for i, m in enumerate(messages) if m.get("role") == "user"]
        prompt = real._text(messages[users[0]]) if users else ""
        goal = _goal(prompt)
        delta, finish = {"content": "Title"}, "stop"
        if body.get("tools"):
            delta = {"content": "Done."}
            if "You are the planner" in prompt:
                delta = {"content": f"```json\n{json.dumps(self.plan(goal))}\n```"}
            elif "Review the combined changes" in prompt:
                delta = {"content": self.review(prompt, goal, body["model"])}
            elif "Your task (" in prompt or "You are the fixer" in prompt:
                if "You are the fixer" in prompt:  # a fix round's one step
                    script = [real._write("fixed.txt", "ok\n")]
                else:
                    task = "t1" if "Your task (t1," in prompt else "t2"
                    script = _script(goal, task)
                done = sum(1 for m in messages[users[0] :] if m.get("role") == "tool")
                if done < len(script):
                    name, arguments = script[done]
                    call = {"name": name, "arguments": json.dumps(arguments)}
                    delta = {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": f"call_{done}_{len(messages)}",
                                "type": "function",
                                "function": call,
                            }
                        ]
                    }
                    finish = "tool_calls"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        for chunk in (
            {"choices": [{"index": 0, "delta": delta}]},
            {
                "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                "usage": usage,
            },
        ):
            head = {"id": "x", "object": "chat.completion.chunk", "created": 0}
            line = json.dumps({**head, "model": body["model"], **chunk})
            self.wfile.write(f"data: {line}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")

    def plan(self, goal):
        return {
            "version": 1,
            "title": TITLES[goal],
            "summary": f"{goal}\nTwo builders, then one combined check.",
            "tasks": [
                {"id": f"t{n}", "name": name, "goal": text, "paths": []}
                for n, (name, text) in enumerate(TASKS[goal], 1)
            ],
            "checks": CHECKS[goal],
        }

    def review(self, prompt, goal, model):
        if goal in UNREADABLE:
            return "I cannot tell."
        finding = OBJECTIONS.get(goal) if model != "m" else None  # second reviewer
        if "earlier_findings" in prompt:  # a fix round's reviewers are satisfied
            finding = None
        review = {
            "change_set": re.search(r"CS-[A-Z2-7]{8}", prompt)[0],
            "decision": "changes-requested" if finding else "approve",
            "findings": [dict(zip(("path", "line", "text"), finding))]
            if finding
            else [],
            "notes": "It needs a change." if finding else "Small and tested.",
        }
        return f"```json\n{json.dumps(review)}\n```"


# ---- the terminal ----------------------------------------------------------------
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
    "pageup": b"\x1b[5~",
    "pagedown": b"\x1b[6~",
    "end": b"\x1b[F",
    "home": b"\x1b[H",
}
FONTS = "/usr/share/fonts/truetype/DejaVuSansMono{}.ttf"
NAMED = {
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
    """OpenCode in a pseudo-terminal, with a private HOME and ``--standalone``."""

    def __init__(
        self, opencode, project, size, model_port, channel, captures, mouse=True
    ):
        self.columns, self.rows = size
        self.captures, self.raw = captures, b""
        self.screen = pyte.Screen(*size)
        self.stream = pyte.ByteStream(self.screen)
        self.root = Path(tempfile.mkdtemp(prefix="oc-box-screens-", dir="/tmp"))
        for name in ("home", "config/opencode", "data", "state", "cache"):
            (self.root / name).mkdir(parents=True)
        config = self.root / "config/opencode"
        settings = {"animations": False, **({} if mouse else {"mouse": False})}
        (config / "cli.json").write_text(json.dumps(settings))
        package = config / "plugins/oc-box-ui-state"
        package.mkdir(parents=True)
        for name, content in ui_state.package_sources(ROOT / "src/oc_box").items():
            (package / name).write_bytes(content)
        self.quiet_pressure(package / "resource_pressure_tui.js")
        self.notice_plugin(config / "plugins/smoke-notice")
        provider = {
            "package": "aisdk:@ai-sdk/openai-compatible",
            "settings": {"baseURL": f"http://127.0.0.1:{model_port}/v1", "apiKey": "k"},
            "models": {
                "m": {"name": "Fake", "limit": {"context": 100000, "output": 4000}}
            },
        }
        # Nothing of the caller's OpenCode environment is passed on.
        env = {
            "HOME": str(self.root / "home"),
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_CONFIG_CONTENT": json.dumps(
                {"providers": {"fake": provider}, "model": "fake/m"}
            ),
            "OC_BOX_CONTAINER": "1",
            "OC_BOX_FACTORY_TUI": "1",
            **({"OC_BOX_FACTORY_UI": channel} if channel else {}),
            **self.environment(),
            **{
                f"XDG_{n.upper()}_HOME": str(self.root / n)
                for n in ("config", "data", "state", "cache")
            },
        }
        self.master, slave = pty.openpty()
        fcntl.ioctl(
            slave,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", self.rows, self.columns, 0, 0),
        )
        self.process = subprocess.Popen(
            self.command(opencode),
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=project,
            env=env,
            start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(slave)

    def command(self, opencode):
        return [opencode, "--standalone"]

    def environment(self):
        return {}

    def quiet_pressure(self, addon):
        """No resource warning from this machine's load in the middle of a check."""
        source = addon.read_text()
        assert source.count("read = readStatus) {") == 1
        addon.write_text(source.replace("read = readStatus) {", "read = () => null) {"))

    def notice_plugin(self, folder):
        """Another add-on's toast, raised when the smoke asks for one."""
        folder.mkdir(parents=True)
        manifest = {
            "name": "smoke-notice",
            "type": "module",
            "exports": {"./tui": "./tui.js"},
        }
        (folder / "package.json").write_text(json.dumps(manifest))
        (folder / "tui.js").write_text(
            'import { existsSync } from "node:fs"\n'
            'import { Plugin } from "@opencode/plugin/tui"\n'
            "export default Plugin.define({\n"
            '  id: "smoke-notice",\n'
            "  setup(context) {\n"
            "    let up = false\n"
            "    const timer = setInterval(() => {\n"
            f"      const wanted = existsSync({json.dumps(str(self.root / 'notice'))})\n"
            "      if (wanted && !up) context.ui.toast.show({\n"
            '        title: "Elsewhere", message: "From another add-on.", duration: 4000,\n'
            "      })\n"
            "      up = wanted\n"
            "    }, 200)\n"
            "    return () => clearInterval(timer)\n"
            "  },\n"
            "})\n"
        )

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
            self.raw += data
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

    def words(self):
        """The screen as running text: a toast wraps inside its frame."""
        return " ".join(re.sub(r"[\u2500-\u257f]", " ", self.text()).split())

    def start_session(self):
        self.wait("ctrl+p", 60)
        self.pump(2)
        self.press("Say hello.", settle=0.5)
        self.press("enter", settle=1)
        self.wait("Done.", 60)

    def factory(self):
        self.press("/factory", settle=1)
        self.press("enter", settle=1.5)

    def capture(self, name):
        if self.captures is None:
            return
        stem = self.captures / f"{self.columns}x{self.rows}-{name}"
        stem.with_suffix(".txt").write_text(self.text() + "\n")
        try:
            from PIL import Image, ImageDraw, ImageFont
        except ImportError:
            return
        regular = ImageFont.truetype(FONTS.format(""), 14)
        bold = ImageFont.truetype(FONTS.format("-Bold"), 14)
        width, height = int(regular.getlength("M")), 18
        image = Image.new("RGB", (self.columns * width, self.rows * height), "#000000")
        draw = ImageDraw.Draw(image)

        def rgb(value, fallback):
            value = NAMED.get(value, value)
            ok = value and re.fullmatch("[0-9a-f]{6}", value)
            return f"#{value}" if ok else fallback

        for y in range(self.rows):
            for x in range(self.columns):
                cell = self.screen.buffer[y][x]
                fg, bg = rgb(cell.fg, "#d4d4d4"), rgb(cell.bg, "#000000")
                if cell.reverse:
                    fg, bg = bg, fg
                box = [x * width, y * height, (x + 1) * width - 1, (y + 1) * height - 1]
                draw.rectangle(box, fill=bg)
                if cell.data.strip():
                    draw.text(
                        (x * width, y * height),
                        cell.data,
                        fill=fg,
                        font=bold if cell.bold else regular,
                    )
        image.save(stem.with_suffix(".png"))

    def close(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait(timeout=10)
        os.close(self.master)
        shutil.rmtree(self.root, ignore_errors=True)


# ---- the screens -----------------------------------------------------------------
def open_run(term, title):
    for _ in range(8):
        term.press("up", settle=0.05)
    for _ in range(8):
        if any("❯" in line and title in line for line in term.text().split("\n")):
            term.press("enter", settle=1)
            term.wait("esc runs")
            return
        term.press("down", settle=0.2)
    raise AssertionError(f"no run {title!r}:\n{term.text()}")


def back_to_runs(term):
    term.press("esc", settle=1)
    term.wait("o models")


def seen(term):
    """``(rows seen, rows so far)`` from a pager's status line."""
    found = re.search(r"(\d+) of (\d+)\+? rows seen", term.text())
    return (int(found[1]), int(found[2])) if found else None


def page_through(term, limit=600):
    for presses in range(limit):
        if "All of it" in term.text():
            return presses
        term.press("pagedown", settle=0.2)
    raise AssertionError(f"never read to the end:\n{term.text()}")


def read_ready(term, size):
    """The finished run: its screens, and what counts as read."""
    open_run(term, TITLES[READY])
    term.capture("02-run-ready")
    # Below Linux 7.1 a warning pushes the last rows off the small screen.
    shown, pages = term.text(), 0
    while "more row" in term.text() and pages < 5:
        term.press("pagedown", settle=0.5)
        shown, pages = f"{shown}\n{term.text()}", pages + 1
    term.press(*["pageup"] * pages)
    check(
        f"{size}: the run screen names the flags and the objection",
        "3 flagged" in shown or "2 flagged" in shown,
        shown,
    )
    term.press("p", settle=1.5)
    term.wait("Plan ·")
    check(
        f"{size}: a page read to the end says so",
        "All of it has been on screen." in term.text(),
        term.text(),
    )
    term.capture("03-plan")
    term.press("esc", settle=0.5)
    term.press("r", settle=1)
    term.wait("Results ·")
    term.capture("04-results")
    page_through(term)
    term.capture("05-results-read")
    check(
        f"{size}: results say when all was on screen",
        "All of it has been on screen." in term.text(),
        term.text(),
    )
    term.press("esc", settle=0.5)

    term.press("d", settle=2)
    term.wait("Changes ·")
    term.wait("rows seen")
    first = seen(term)
    term.capture("06-diff-top")
    check(
        f"{size}: an opened diff is not read yet",
        first and first[0] < first[1],
        term.text(),
    )
    (term.root / "notice").touch()
    term.wait("From another add-on.", 10)
    term.press("pagedown", settle=0.5)
    term.capture("07-diff-under-a-notice")
    check(
        f"{size}: rows shown under another add-on's toast are not counted",
        seen(term)
        and seen(term)[0] == first[0]
        and "something covers the text" in term.text(),
        (first, term.text()),
    )
    deadline = time.monotonic() + 15
    while "From another add-on." in term.text() and time.monotonic() < deadline:
        term.pump(0.5)
    term.pump(0.5)
    (term.root / "notice").unlink()
    check(
        f"{size}: once it is gone, the rows on screen count",
        seen(term) and seen(term)[0] > first[0],
        (first, term.text()),
    )
    term.press("home", settle=1)
    first = seen(term)
    term.press("end", settle=3)
    term.capture("07-diff-jumped-to-end")
    jumped = seen(term)
    footer = re.search(r"rows \d+–(\d+) of (\d+) ·", term.text())
    check(
        f"{size}: one End reaches the end of a text that was still arriving",
        footer
        and footer[1] == footer[2]
        and int(footer[2]) > 1000
        and "self.assertFalse(check(" in term.text(),
        term.text(),
    )
    check(
        f"{size}: jumping to the end reads nothing in between",
        jumped and jumped[0] == first[0],
        (first, jumped, term.text()),
    )
    term.press("home", settle=1)
    shown = []
    for _ in range(12):
        shown.append(term.text())
        if "⟦U+202E⟧" in shown[-1]:
            term.capture("08-diff-hidden-characters")
            break
        term.press("pagedown", settle=0.3)
    check(
        f"{size}: hidden characters are written out in the diff",
        any("⟦U+202E⟧" in text and "⟦U+200B⟧" in text for text in shown)
        and "\u202e" not in "".join(shown),
        shown[-1],
    )
    page_through(term)
    term.capture("09-diff-read")
    check(
        f"{size}: paging through reads the whole diff",
        "All of it has been on screen." in term.text(),
        term.text(),
    )
    columns, rows = term.columns, term.rows
    term.screen.resize(rows - 2, columns - 4)
    fcntl.ioctl(
        term.master,
        termios.TIOCSWINSZ,
        struct.pack("HHHH", rows - 2, columns - 4, 0, 0),
    )
    os.killpg(term.process.pid, signal.SIGWINCH)
    term.pump(1.5)
    check(
        f"{size}: a resize starts the reading over",
        seen(term) is not None and "All of it" not in term.text(),
        term.text(),
    )

    def resize(width, height):
        term.screen.resize(height, width)
        fcntl.ioctl(
            term.master, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0)
        )
        os.killpg(term.process.pid, signal.SIGWINCH)
        term.pump(1.5)

    resize(columns, rows)
    term.press("end", settle=1)
    resize(columns + 20, rows + 8)
    body = term.text().split("\n")[1:-2]
    check(
        f"{size}: a larger window at the end of a text shows no blank rows",
        len(body) == rows + 5 and all(body[-8:]),
        term.text(),
    )
    resize(columns, rows)
    term.press("esc", settle=0.5)
    term.press("n", settle=1)
    term.wait("Notes ·")
    term.capture("10-notes")
    term.press("esc", settle=0.5)
    back_to_runs(term)


def read_asking(term, size, box, run_id):
    """A run that waits for the user: a question, staleness and a transcript."""
    open_run(term, TITLES[ASKING])
    term.capture("11-run-asking")
    term.press("w", settle=1)
    term.wait("Which question?")
    term.capture("12-which-question")
    run = show(box, run_id)
    asked = next(r for r in run["requests"] if r["kind"] == "permission")
    # The permission is listed first or second; the network question says so.
    listed = [r["kind"] for r in run["requests"]]
    term.press(*["down"] * listed.index("permission"), "enter", settle=1.5)
    term.wait("Waiting for you ·")
    check(
        f"{size}: one question is read at a time",
        "asks to run" in term.text() and "index.example.test" not in term.text(),
        term.text(),
    )
    status, _ = cli(box, "answer", run_id, asked["id"], "once")
    check(f"{size}: a question is answered elsewhere", status == 0, status)
    term.wait("This has changed since you opened it.", 15)
    term.capture("13-waiting-changed")
    term.press("r", settle=1.5)
    check(
        f"{size}: r leaves a question that is gone",
        "Waiting for you ·" not in term.text() and "esc runs" in term.text(),
        term.text(),
    )
    until(
        lambda: any(
            r["kind"] == "permission" and r["id"] != asked["id"]
            for r in show(box, run_id)["requests"]
        ),
        60,
    )
    term.press("t", settle=1)
    term.wait("Whose transcript?")
    term.capture("14-transcript-pick")
    term.press("down", "enter", settle=1.5)
    term.wait("Transcript ·")
    page_through(term)
    term.capture("15-transcript")
    check(
        f"{size}: the transcript shows the builder's commands",
        "rm -rf" in term.text(),
        term.text(),
    )
    term.press("esc", settle=0.5)
    back_to_runs(term)


def walk(term, size, box, runs):
    term.start_session()
    term.factory()
    term.wait("agent slots")
    term.capture("01-runs")
    check(
        f"{size}: /factory opens the list",
        all(title in term.text() for title in TITLES.values()),
        term.text(),
    )
    read_ready(term, size)
    read_asking(term, size, box, runs[ASKING])

    open_run(term, TITLES[FAILED])
    term.capture("16-run-failed")
    term.press("o", settle=1)
    term.wait("Output of which check?")
    term.press("enter", settle=1.5)
    term.wait("Output ·")
    term.capture("17-check-output")
    check(
        f"{size}: the failed check's output is shown",
        "entry has no version" in term.text(),
        term.text(),
    )
    term.press("esc", settle=0.5)
    back_to_runs(term)

    open_run(term, TITLES[PLANNED])
    term.capture("18-run-plan-waits")
    term.press("p", settle=1)
    term.wait("Plan ·")
    term.capture("19-plan-waits")
    term.press("esc", settle=0.5)
    back_to_runs(term)

    term.press("o", settle=1.5)
    term.wait("Factory models", 90)
    term.capture("20-models")
    term.press("enter", settle=2)
    term.capture("21-variants")
    check(
        f"{size}: picking a model says its variants and changes nothing",
        "variants low, medium, high. n starts a run" in term.text()
        and "Variant of" not in term.text(),
        term.text(),
    )
    term.press("esc", settle=1)
    check(
        f"{size}: esc returns to the session",
        "agent slots" not in term.text() and "Done." in term.text(),
        term.text(),
    )


def offline(make, channel):
    """With no coordinator the screens open and say so; nothing is started."""
    term = make((80, 24), channel)
    try:
        term.start_session()
        term.factory()
        term.wait("Factory is not running here.")
        term.capture("00-not-running")
        check(
            "no coordinator: the screens open and start nothing",
            "n new goal (starts Factory)" in term.text(),
            term.text(),
        )
    finally:
        term.close()


def mouse_off(make, channel):
    """With the mouse off in cli.json rows still count, and a toast still blocks."""
    term = make((80, 24), channel, mouse=False)
    try:
        term.start_session()
        term.factory()
        term.wait("agent slots")
        open_run(term, TITLES[READY])
        term.press("r", settle=1.5)
        term.wait("Results ·")
        page_through(term)
        term.capture("24-mouse-off-read")
        check(
            "mouse off: a text read to the end counts",
            "All of it has been on screen." in term.text(),
            term.text(),
        )
        term.press("esc", settle=0.5)
        term.press("d", settle=2)
        term.wait("rows seen")
        first = seen(term)
        (term.root / "notice").touch()
        term.wait("From another add-on.", 10)
        term.press("pagedown", settle=0.8)
        term.capture("25-mouse-off-under-a-toast")
        check(
            "mouse off: rows under a toast are not counted",
            "something covers the text" in term.text() and seen(term)[0] == first[0],
            (first, term.text()),
        )
    finally:
        term.close()


def says_why(label, make, channel, words):
    """``/factory`` must say why it shows no screen, and what to use instead."""
    term = make((80, 24), channel)
    try:
        term.start_session()
        term.factory()
        deadline = time.monotonic() + 10
        while words not in term.words() and time.monotonic() < deadline:
            term.pump(0.2)
        term.capture(f"26-{label.replace(' ', '-')}")
        check(
            f"{label}: /factory says why and what to use instead",
            words in term.words()
            and "on your computer." in term.words()
            and "agent slots" not in term.text(),
            term.text(),
        )
    finally:
        term.close()


# ---- the run ---------------------------------------------------------------------
def make_runs(box, reviewer):
    both = ("--approval", "start", "--permissions", "auto", "--agents", "2")
    runs = {}
    for goal, options in ((READY, (*both, "--reviewer", reviewer)), (FAILED, both)):
        runs[goal] = real.start_run(box, goal, *options)

        def refusing_websites(run, ident=runs[goal]):
            # The workspace's formatter may fetch its program for a new Python file.
            for request in run["requests"]:
                if request["kind"] == "network":
                    cli(box, "answer", ident, request["id"], "deny")
            return real.settled(run)

        run = real.wait_for(box, runs[goal], refusing_websites)
        wanted = "ready" if goal == READY else "failed"
        check(
            f"{TITLES[goal]}: {wanted}",
            run["state"] == wanted,
            (run["state"], run["reason"]),
        )
    runs[PLANNED] = real.start_run(box, PLANNED, "--agents", "2")
    run = real.wait_for(box, runs[PLANNED], lambda r: r["state"] == "awaiting_plan")
    check("a plan waits", run["state"] == "awaiting_plan", run["state"])
    runs[ASKING] = real.start_run(box, ASKING, "--approval", "start", "--agents", "2")
    # t2's command is allowed, so that its network question follows.
    run = real.wait_for(box, runs[ASKING], lambda r: len(r["requests"]) == 2)
    for request in run["requests"]:
        if any("curl" in item for item in request["resources"]):
            cli(box, "answer", runs[ASKING], request["id"], "once")
    run = real.wait_for(
        box,
        runs[ASKING],
        lambda r: sorted(q["kind"] for q in r["requests"]) == ["network", "permission"],
    )
    check(
        "a permission and a network question wait",
        sorted(q["kind"] for q in run["requests"]) == ["network", "permission"],
        run["requests"],
    )
    return runs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--serve", metavar="CONFIG", help=argparse.SUPPRESS)
    parser.add_argument("--opencode", default=real.OPENCODE, help="the TUI under test")
    parser.add_argument("--captures", type=Path, help="save the screens here")
    parser.add_argument("--keep", action="store_true", help="keep the work folder")
    args = parser.parse_args(argv)
    if args.serve:
        return real.serve(json.loads(Path(args.serve).read_text()))

    version = subprocess.run(
        [args.opencode, "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
    ).stdout.strip()
    print(f"TUI under test: {version}")
    if args.captures:
        args.captures.mkdir(parents=True, exist_ok=True)
    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-screens-", dir=cache)))
    os.environ.pop("OC_BOX_CONTAINER", None)
    os.environ.pop("XDG_RUNTIME_DIR", None)
    project = work / "project"
    project.mkdir()
    real.git(project, "init", "-q", "-b", "main")
    (project / "README.md").write_text("A release tool.\n")
    real.git(project, "add", "-A")
    real.git(project, "commit", "-qm", "start")
    registration = work / "registration" / real.WORKSPACE / "workspace.json"
    registration.parent.mkdir(parents=True, mode=0o700)
    registration.write_text("{}")
    (work / "engine-home").mkdir(mode=0o700)
    model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    model_port = model.server_address[1]
    server, port = real.start_workspace_server(work, project, model_port)
    config = {
        "state": str(work / "state"),
        "project": str(project),
        "registration": str(registration),
        "engine_home": str(work / "engine-home"),
        "engine_log": str(work / "engine.log"),
        "serve_log": str(work / "serve.log"),
        "pid_file": str(work / "serve.pid"),
        "window_closed": str(work / "window-closed"),
        "port": port,
    }
    (work / "config.json").write_text(json.dumps(config))
    box = real.Box(config)
    factory_orch_daemon.command = lambda workspace_id: [
        sys.executable,
        "-B",
        os.path.abspath(__file__),
        "--serve",
        str(work / "config.json"),
    ]
    factory_orch_host.WorkspaceHost = lambda box, path, data: real.Host(config)

    def make(size, channel, **options):
        return Terminal(
            args.opencode,
            project,
            size,
            model_port,
            channel,
            args.captures,
            **options,
        )

    relay, runs = None, {}
    try:
        reviewer = real.connect_keys(config, project)
        # An orchestrator that was never started is one that does not answer.
        script = Path(factory_ui_relay.__file__).read_text("utf-8")
        gateway = factory_ui_gateway.Gateway(
            real.WORKSPACE,
            state_root=box.state_root(),
            ready=lambda: True,
            start=lambda: factory_orch_daemon.ensure(box, *box.find_workspace()),
        )
        name = secrets.token_hex(16)
        relay = factory_ui_channel.Channel(
            [sys.executable, "-I", "-S", "-B", "-c", script], gateway, name
        )
        says_why("channel off", make, None, "screens are off in this window")
        says_why("no relay", make, secrets.token_hex(16), "cannot be reached")
        offline(make, name)
        runs = make_runs(box, reviewer)
        mouse_off(make, name)
        for size in SIZES:
            label = "x".join(map(str, size))
            term = make(size, name)
            try:
                walk(term, label, box, runs)
            except AssertionError as error:
                check(f"{label}: the walk reached its end", False, error)
                term.capture("failure")
            finally:
                term.close()
    finally:
        if relay is not None:
            relay.close()
        with contextlib.suppress(Exception):
            cli(box, "stop-run", runs[ASKING])
        real.stop_coordinator(config)
        server.stdin.close()
        server.wait(30)
        model.shutdown()
        if real.FAILURES:
            for name in ("serve.log", "engine.log.err"):
                path = work / name
                if path.exists():
                    print(f"--- {name}\n{path.read_text(errors='replace')[-4000:]}")
        if args.keep or real.FAILURES:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{len(real.FAILURES)} failures")
    return 1 if real.FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
