#!/usr/bin/env python3
"""Whole Factory runs driven from the screens inside OpenCode.

uv run --no-project --with pyte --with pillow python3 -B \\
    tests/smoke_factory_actions.py [--opencode PATH] [--captures DIR] [--keep]

The same stand-ins and the same place as ``smoke_factory_screens.py``, but the
TUI runs inside the host's real terminal relay with the channel
and the apply confirmation, as a workspace window does. Everything is done with
keys in a stock TUI: two goals are started, one plan approved,
questions answered, an agent messaged and stopped, a run paused, stopped,
discarded, removed and cleared, and a failed builder retried, at 80x24 and 160x50. Along the way each screen
rule is tried: keys pressed early, after a jump, pasted, after a resize, under a
toast. What happened is read back with the ``factory``
command line.
"""

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import smoke_factory_screens as screens  # noqa: E402

from oc_box import (  # noqa: E402
    factory_client,
    factory_orch_daemon,
    factory_orch_host,
    factory_orch_protocol,
    factory_terminal,
    factory_terminal_orch,
    factory_ui_channel,
    factory_ui_gateway,
    factory_ui_relay,
    terminal_ui,
)

real = screens.real
check, cli, show, until = real.check, real.cli, real.show, real.until
screens.KEYS["ctrl+s"] = b"\x13"

GREET = "Add a greeting from the screens."
WAIT = "Wait until the screens stop me."
QUICK = "Write one file from the screens."
FLAKY = "Fail once, then write from the screens."
RETRIED = threading.Event()  # set when the failed builder is to succeed
FIXABLE = "Fail a check, then fix it from the screens."
MOVABLE = "Verify and move a result from the screens."
TITLES = {
    GREET: "Greet from the screens",
    WAIT: "Wait to be stopped",
    QUICK: "Write one file",
    FLAKY: "Retry a failed builder",
    FIXABLE: "Fix a failed check",
    MOVABLE: "Move a result",
}
# Long enough that a plan cannot fit on either screen.
STEPS = "".join(f"- step {n}\n" for n in range(1, 61))
TASKS = {
    GREET: (("Module", f"Add hello.py.\n{STEPS}"), ("Tests", f"Test it.\n{STEPS}")),
    WAIT: (("Sleeper", "Wait."), ("Dreamer", "Wait too.")),
    QUICK: (("Writer", "Write a file."), ("Second", "Write another.")),
    FLAKY: (("Flaky", "Write a file."), ("Steady", "Write another.")),
    FIXABLE: (("Half", "Write a file."), ("Rest", "Write another.")),
    MOVABLE: (("Mover", "Write a file."), ("Other", "Write another.")),
}
CHECKS = {
    GREET: [{"name": "Unit tests", "argv": ["python3", "-m", "unittest"]}],
    WAIT: [],
    QUICK: [],
    FLAKY: [],
    MOVABLE: [],
    # Passes only once a fixer has written the marker.
    FIXABLE: [
        {
            "name": "Marker",
            "argv": [
                "python3",
                "-c",
                "import sys; sys.exit(open('fixed.txt').read() != 'ok\\n')",
            ],
        }
    ],
}
WORKFLOW = "name: greet\non: [push]\njobs: {}\n"
# A flagged script too long for one screen.
SCRIPT = "#!/bin/sh\n" + "".join(f"echo step {n}\n" for n in range(1, 61))
HELLO = 'def hello():\n    return "Hello!"\n'
HELLO_TEST = """import unittest

from hello import hello


class HelloTests(unittest.TestCase):
    def test_greets(self):
        self.assertEqual(hello(), "Hello!")
"""
FETCH = "curl -sS -m 30 https://index.example.test/ ; true"
TOO_LONG = "echo " + "x" * factory_orch_protocol.COMMAND_BYTES  # cannot be shown
# Shown whole, over several screens: allowed only once all of it was read.
LONG = "cat >/dev/null <<'E'\n" + "a long line of the heredoc\n" * 200 + "E"


def script(goal, task):
    write, shell = real._write, real._shell
    if goal == WAIT:
        return [shell("sleep 600")]
    if goal == FLAKY and task == "t1" and not RETRIED.is_set():
        blocked = {"to": "coordinator", "kind": "blocker", "text": "Not yet."}
        return [("factory_note", blocked)]
    if goal in (QUICK, FLAKY, FIXABLE, MOVABLE):
        return [write(f"{task}.txt", "done\n")]
    if task == "t1":
        return [
            shell("rm -rf build"),
            shell("mkdir -p docs"),
            shell("mkdir -p docs/more"),  # "for this run" covers it
            shell(TOO_LONG),
            shell(LONG),
            write("hello.py", HELLO),
            write(".github/workflows/greet.yml", WORKFLOW),  # flagged files
            write("scripts/greet.sh", SCRIPT),
        ]
    return [shell(FETCH), shell("sleep 3"), write("test_hello.py", HELLO_TEST)]


screens.TITLES.update(TITLES)
screens.TASKS.update(TASKS)
screens.CHECKS.update(CHECKS)
screens._script = script
screens.OBJECTIONS[GREET] = ("hello.py", 2, "Greet by name too.")
screens.OBJECTIONS[FIXABLE] = ("t1.txt", 1, "Say more than done.")

PASTE = "\x1b[200~{}\x1b[201~"
PAUSE = 6  # seconds the window waits after a refusal, shortened for the smoke
# What the host's confirmation asks, as it arrives at the terminal.
READ = rb"\[Enter\] Read the results  \[q\] Stop: "
MORE = rb"\[Enter\] More \(\d+ lines\)  \[q\] Stop: "
CONTINUE = rb"\[Enter\] Continue: "  # before unread rows would scroll away
FLAGS = rb"confirm you checked the flagged files: "
FINDINGS = rb"apply despite the reviewers' objections: "
CODE = rb"Type (APPLY [0-9a-f]{6}) to apply: "
CONFIRMING = b"Apply to your checkout:"


def daemon_command(config_path):
    return lambda workspace_id: [
        sys.executable,
        "-B",
        os.path.abspath(__file__),
        "--serve",
        config_path,
    ]


def window(config_path, opencode):
    """One workspace window as the launcher builds it: the relay around OpenCode,
    the channel and the confirmation."""
    config = json.loads(Path(config_path).read_text())
    factory_orch_daemon.command = daemon_command(config_path)
    factory_orch_host.WorkspaceHost = lambda box, path, data: real.Host(config)
    factory_terminal_orch.APPLY_PAUSE_SECONDS = PAUSE
    box = real.Box(config)
    registration, data = box.find_workspace()
    owner = SimpleNamespace(closing=False, factory_menu_ready=lambda: True)
    menu = factory_terminal.OwnerMenu(box, registration, data, owner)
    unconfirmed = Path(os.environ["SMOKE_UNCONFIRMED"])
    requests = Path(os.environ["SMOKE_REQUESTS"])  # a failed step is told from it

    class Gateway(factory_ui_gateway.Gateway):
        """While asked to, takes a start and never says what became of it. Notes
        what became of every change and refused read, and how long it took."""

        def answer(self, line):
            if unconfirmed.exists() and b'"orch_start"' in line:
                time.sleep(3)
                reply = {"v": 1, "id": json.loads(line)["id"], "ok": False}
                return (json.dumps({**reply, "error": "unverified"}) + "\n").encode()
            began = time.monotonic()
            reply = super().answer(line)
            answered, action = json.loads(reply), json.loads(line)["action"]
            if not answered["ok"] or action not in factory_ui_gateway.READS:
                outcome = answered.get("error", "ok")
                took = time.monotonic() - began
                with requests.open("a") as log:
                    print(f"{action} {outcome} {took:.1f}s", file=log)
            return reply

    gateway = Gateway(
        real.WORKSPACE,
        state_root=box.state_root(),
        ready=owner.factory_menu_ready,
        start=menu._ensure,
        confirm_apply=menu.confirm_apply,
    )
    script_text = Path(factory_ui_relay.__file__).read_text("utf-8")
    channel = factory_ui_channel.Channel(
        [sys.executable, "-I", "-S", "-B", "-c", script_text],
        gateway,
        os.environ["OC_BOX_FACTORY_UI"],
    )

    try:
        return terminal_ui.run_tui(
            [opencode, "--standalone"],
            env=dict(os.environ),
            cwd=config["project"],
            show_loading=False,
            factory_requests=menu.requests,
        )
    finally:
        channel.close()


class Window(screens.Terminal):
    """The terminal of such a window."""

    def __init__(self, config_path, *arguments, **options):
        self.config_path = config_path
        super().__init__(*arguments, **options)

    def environment(self):
        names = {"SMOKE_UNCONFIRMED": "unconfirmed", "SMOKE_REQUESTS": "requests"}
        return {name: str(self.root / file) for name, file in names.items()}

    def command(self, opencode):
        return [
            sys.executable,
            "-B",
            os.path.abspath(__file__),
            "--window",
            self.config_path,
            opencode,
        ]

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()  # the relay ends OpenCode with itself
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                pass
        super().close()


class Screens:
    """One TUI on the screens, and the facts behind them."""

    def __init__(self, term, size, box):
        self.term, self.size, self.box = term, size, box
        self.mark = 0  # how far the host's prompts have been answered

    def host(self, *patterns, seconds=90):
        """Wait for the next of the host's prompts; returns its match."""
        deadline = time.monotonic() + seconds
        while True:
            matches = [
                match
                for pattern in patterns
                if (match := re.compile(pattern).search(self.term.raw, self.mark))
            ]
            if matches:
                match = min(matches, key=lambda item: item.start())
                self.mark = match.end()
                self.term.pump(0.4)
                return match
            if time.monotonic() > deadline:
                raise AssertionError(f"no {patterns}:\n{self.term.text()}")
            self.term.pump(0.2)

    def ask_to_apply(self):
        self.mark = len(self.term.raw)
        self.press("y", settle=0.3)
        self.host(READ)

    def read_confirmation(self, capture=False):
        """Page through the confirmation and acknowledge; returns the code."""
        taken, pages = set(), 0

        asked = self.mark

        def take(name):
            if capture and name not in taken:
                taken.add(name)
                self.term.capture(name)

        while True:
            match = self.host(MORE, CONTINUE, FLAGS, FINDINGS, CODE)
            take("31-confirm-summary")
            if match.re.pattern in (MORE, CONTINUE):
                pages += 1
                if b"Their changes follow." in self.term.raw[asked:]:
                    take("32-confirm-flagged-changes")
                self.press("enter", settle=0.3)
            elif match.re.pattern == FLAGS:
                take("32-confirm-flagged-changes-end")
                self.press("yes", "enter", settle=0.3)
            elif match.re.pattern == FINDINGS:
                take("33-confirm-objections")
                self.press("yes", "enter", settle=0.3)
            else:
                take("34-confirm-code")
                return match.group(1).decode(), pages

    def check(self, label, condition, detail=""):
        check(f"{self.size}: {label}", condition, detail or self.term.text())

    def runs(self):
        try:
            view = factory_client.orch(
                real.WORKSPACE, "orch_snapshot", state_root=self.box.state_root()
            )
        except factory_client.FactoryError:
            return None
        return {row["id"]: row["state"] for row in view["runs"]}

    def run(self, run_id):
        return show(self.box, run_id)

    def has(self, needle):
        return needle in self.term.text()

    def press(self, *keys, settle=0.5):
        self.term.press(*keys, settle=settle)

    def wait(self, needle, seconds=60):
        self.term.wait(needle, seconds)

    def gone(self, needle, seconds=20):
        deadline = time.monotonic() + seconds
        while self.has(needle):
            if time.monotonic() > deadline:
                raise AssertionError(f"{needle!r} stayed:\n{self.term.text()}")
            self.term.pump(0.2)

    def either(self, *needles, seconds=60):
        deadline = time.monotonic() + seconds
        while True:
            for needle in needles:
                if self.has(needle):
                    return needle
            if time.monotonic() > deadline:
                raise AssertionError(f"none of {needles}:\n{self.term.text()}")
            self.term.pump(0.2)

    def wait_status(self, status, seconds=30):
        """Wait for a whole line: a status is also found inside other text."""
        deadline = time.monotonic() + seconds
        while status not in (line.strip() for line in self.term.text().split("\n")):
            if time.monotonic() > deadline:
                raise AssertionError(f"no status {status!r}:\n{self.term.text()}")
            self.term.pump(0.2)

    def to_last_row(self, limit=400):
        """Page on until every row counted; stops while the keys still arm."""
        for _ in range(limit):
            if not self.has("Read to the end first"):
                return
            self.press("pagedown", settle=0.25)
        raise AssertionError(f"never read to the end:\n{self.term.text()}")

    def resize(self, columns, rows):
        import fcntl
        import signal
        import struct
        import termios

        self.term.screen.resize(rows, columns)
        fcntl.ioctl(
            self.term.master,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", rows, columns, 0, 0),
        )
        os.killpg(self.term.process.pid, signal.SIGWINCH)
        self.term.pump(1.5)

    # ---- a new goal ----------------------------------------------------------
    def pick_model(self, title, query=None, down=0, after=""):
        """Choose in the model list and, where there is one, the variant list."""
        self.wait(title)
        if query:
            self.press(query, settle=1)
        self.press("enter", settle=0.3)
        if self.either("Variant of", after) == "Variant of":
            if down:
                self.press(*["down"] * down, settle=0.3)
            self.press("enter", settle=0.3)
            self.wait(after)

    def new_goal(self, lines, reviewer, start_right_away=False, first=True):
        self.press("n", settle=1)
        self.wait("ctrl+s choose models", 90)
        self.press(PASTE.format(lines[0]), settle=0.5)
        self.press("enter", settle=0.3)
        self.press(lines[1], settle=0.5)
        self.term.capture("02-goal")
        self.check(
            "the goal takes several lines and pasted text",
            all(self.has(line) for line in lines),
        )
        if first:
            columns, rows = self.term.columns, self.term.rows
            self.resize(50, rows)
            self.term.capture("02-goal-at-50-columns")
            said = " ".join(self.term.words().replace("\u21b3", " ").split())
            self.check(
                "the goal's question is whole at 50 columns",
                "What should the agents do? Several lines and paste are fine." in said,
            )
            self.resize(columns, rows)
        self.press("ctrl+s", settle=1)
        self.wait("Model for the planner", 90)
        if first:
            self.term.capture("03-model")
            self.press("fake/m", settle=1)
            self.press("enter", settle=0.5)
            self.wait("Variant of")
            self.term.capture("04-variant")
            self.press("down", "enter", settle=0.3)
            # The builders' list starts on what the planner got.
            self.pick_model("Model for the builders", after="Model for the reviewers")
            self.pick_model("Model for the reviewers", reviewer, after="Agents at once")
            self.press("up", "enter", settle=0.3)
        else:
            # Each list starts on the last choice.
            self.press("esc", settle=0.5)
            self.press(" Again", settle=0.5)
            self.check(
                "the goal takes typing again after a list is left",
                self.has("Nothing else. Again"),
            )
            self.press("ctrl+s", settle=1)
            self.pick_model("Model for the planner", after="Model for the builders")
            self.pick_model("Model for the builders", after="Model for the reviewers")
            self.pick_model("Model for the reviewers", after="Agents at once")
            self.press("enter", settle=0.3)
        self.wait("Start right away")
        self.press(*(["down"] if start_right_away else []), "enter", settle=0.3)
        self.wait("Commands and tools run without")
        self.press(*(["down"] if start_right_away else []), "enter", settle=0.3)
        self.wait("More options")
        self.press("enter", settle=0.3)  # continue without any
        self.wait("Start this run?")
        if first:
            before = self.runs() or {}
            self.press("s", settle=0.3)
            self.check(
                "s does nothing before the delay",
                (self.runs() or {}) == before and self.has("Start this run?"),
            )

    def started(self, before):
        self.wait("esc runs", 90)  # the run's own screen
        new = sorted(set(self.runs()) - set(before))
        self.check("one run was started", len(new) == 1, new)
        return new[0]

    # ---- answering -------------------------------------------------------------
    def next_question(self, run_id):
        """The oldest pending request, once the screen shows it."""
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            run = self.run(run_id)
            if run["state"] in ("ready", "failed", "stopped", "uncertain"):
                return run, None
            if run["requests"]:
                asked = run["requests"][0]
                wanted = asked["host"] or asked["resources"][0]
                shown = wanted.split("\n")[0][:30]  # the preview marks line ends
                if "w waiting" in self.term.text() and shown in self.term.text():
                    return run, asked
            self.term.pump(0.4)
        raise AssertionError(f"the run never moved on:\n{self.term.text()}")

    def open_question(self):
        self.press("w", settle=1)
        if self.either("Which question?", "Waiting for you ·") == "Which question?":
            self.press("enter", settle=1)
        self.wait("Waiting for you ·")

    def answer(self, run_id, asked, first):
        """Answer the open question; returns the answer's note."""
        wanted = asked["host"] or asked["resources"][0]
        if wanted.startswith("echo x"):
            self.wait_status("d deny")
            self.term.capture("14-too-long-to-show")
            self.press("o", settle=1.5)
            self.check(
                "a request that cannot be shown whole can only be denied",
                any(r["id"] == asked["id"] for r in self.run(run_id)["requests"])
                and not self.has("allow once"),
            )
            self.press("d", settle=1)
            self.wait("Enter denies")
            self.press("enter", settle=1)
            self.wait("Denied.")
            return "Denied."
        if wanted.startswith("cat >/dev/null"):
            return self.allow_long(run_id, asked)
        if first:
            self.press("o", settle=0.1)
            self.check(
                "an answer pressed before the delay does nothing",
                any(r["id"] == asked["id"] for r in self.run(run_id)["requests"]),
            )
        self.wait("o allow once")
        if first:
            self.press(PASTE.format("o"), settle=1)
            self.check(
                "a pasted key answers nothing",
                any(r["id"] == asked["id"] for r in self.run(run_id)["requests"]),
            )
        if asked["kind"] == "network":
            self.term.capture("12-network-question")
            self.press("d", settle=1)
            self.wait("Enter denies")
            self.term.capture("13-deny-reply")
            self.press("No network needed.", "enter", settle=1)
            said = "Denied."
        elif wanted.startswith("mkdir"):
            self.press("R", settle=1)
            said = "Allowed for this run."
        else:
            if first:
                self.term.capture("10-question-armed")
            self.press("o", settle=1)
            said = "Allowed once."
        self.wait(said)
        return said

    def allow_long(self, run_id, asked):
        """A command of several screens: nothing until all of it was on screen."""

        def waiting():
            return any(r["id"] == asked["id"] for r in self.run(run_id)["requests"])

        self.check("a long command is shown whole", asked["resources"] == [LONG])
        self.check(
            "and offers no answer for the run",
            factory_orch_protocol.request_answers(asked) == ("once", "deny"),
        )
        self.wait("Read to the end first")
        self.press("o", settle=1.5)
        self.check("a long command is not allowed unread", waiting())
        self.press("end", settle=1.5)
        self.press("o", settle=1)
        self.check("nor after a jump to its end", waiting() and self.has("rows seen"))
        self.press("home", settle=1)
        self.to_last_row()
        self.term.capture("11-long-command-read")
        self.wait("o allow once")
        self.check("nor on screen", not self.has("allow for this run"))
        self.press("o", settle=1)
        self.wait("Allowed once.")
        return "Allowed once."


def full_run(it, reviewer):
    """A goal started, approved, answered and applied, all from the screens."""
    term = it.term
    term.start_session()
    term.factory()
    it.wait("Factory is not running here.")
    term.capture("01-not-running")
    it.check("opening starts nothing", it.runs() is None)

    it.new_goal((GREET, "Keep it tiny."), reviewer)
    term.capture("05-start")
    it.check(
        "the start screen says what will be sent",
        all(
            it.has(text)
            for text in (GREET, "Keep it tiny.", "fake/m#", "Up to 2 agents")
        ),
    )
    before = it.runs() or {}
    it.to_last_row()
    it.wait_status("s start")
    term.capture("06-start-armed")
    it.press("s", settle=0.5)
    run_id = it.started(before)
    run = it.run(run_id)
    it.check(
        "the run is the one chosen",
        (run["max_agents"], run["permissions"]) == (2, "ask"),
        run,
    )

    # ---- the plan --------------------------------------------------------------
    it.wait("p plan (approve)", 120)
    term.capture("07-plan-waits")
    it.press("p", settle=1)
    it.wait("Plan ·")
    it.wait("Read to the end first")
    term.capture("08-plan-unread")

    def waiting():
        return it.run(run_id)["state"] == "awaiting_plan"

    it.press("a", settle=1)
    it.check("approval needs the plan read", waiting() and it.has("Plan ·"))
    it.press("end", settle=1.5)
    it.press("a", settle=1)
    it.check("a jump to the end reads nothing", waiting() and it.has("rows seen"))
    it.press("home", settle=1)
    it.to_last_row()
    it.press("a", settle=0.3)
    it.check("approval needs the delay after the last row", waiting())
    it.wait("a approve and start the agents")
    term.capture("09-plan-armed")
    it.press(PASTE.format("a"), settle=1)
    it.check("a pasted a approves nothing", waiting())

    # Armed, and then something comes over the text.
    (term.root / "notice").touch()
    it.wait("From another add-on.", 10)
    it.press("a", settle=1)
    it.check(
        "an armed key does nothing under a toast, and says why",
        waiting() and it.has("Something covers the text."),
    )
    it.gone("From another add-on.")
    (term.root / "notice").unlink()
    it.term.pump(1)

    columns, rows = term.columns, term.rows
    it.resize(columns - 6, rows - 4)
    it.press("a", settle=0.5)
    it.check(
        "a resize starts the reading over",
        waiting() and it.has("Read to the end first"),
    )
    it.resize(columns, rows)
    it.check("and leaves no blank page", it.has("step ") or it.has("Module"))

    # Another add-on's toast while reading on: nothing counts under it.
    it.press("home", settle=0.8)
    first = screens.seen(term)
    (term.root / "notice").touch()
    it.wait("From another add-on.", 10)
    it.press("pagedown", settle=0.8)
    term.capture("10-plan-under-a-toast")
    it.check(
        "rows under a toast are not counted",
        it.has("something covers the text")
        and screens.seen(term)
        and first
        and screens.seen(term)[0] == first[0],
        (first, term.text()),
    )
    it.press("a", settle=0.3)
    it.check("and nothing is approved under it", waiting())
    it.gone("From another add-on.")
    (term.root / "notice").unlink()
    it.press("home", settle=0.5)
    it.to_last_row()
    it.wait("a approve and start the agents")

    it.press("a", settle=1)
    it.wait("Plan approved.")
    it.check("the plan was approved", not waiting())

    # ---- questions, message and pause -----------------------------------------
    answered, seen_requests, messaged = [], [], False
    while True:
        run, asked = it.next_question(run_id)
        if asked is None:
            break
        seen_requests.append(asked)
        it.open_question()
        answered.append(it.answer(run_id, asked, first=not answered))
        if not messaged:
            messaged = True
            it.press("g", settle=1)
            it.wait("Message which agent?")
            it.press("down", "enter", settle=0.5)
            it.wait("Enter sends it")
            it.press(PASTE.format("Say hello\rtwice."), settle=1.5)
            it.check(
                "a pasted newline sends nothing",
                # Releases before 2.4 name the button in lower case.
                "submit" in term.text().lower()
                and it.has("twice.")
                and not it.has("Message sent."),
            )
            it.press("enter", settle=1)
            it.wait("Message sent.")
            sent = [
                n["text"] for n in it.run(run_id)["notes"] if n["kind"] == "message"
            ]
            it.check("both pasted lines are sent", sent == ["Say hello\ntwice."], sent)
            it.press("z", settle=1)
            it.wait("Paused.")
            it.check("z pauses", it.run(run_id)["paused"])
            term.capture("14-paused")
            it.wait("z resume")
            it.press("z", settle=1)
            it.wait("Resumed.")
            it.check("z resumes", not it.run(run_id)["paused"])
            it.press("s", settle=1)
            it.wait("Stop what?")
            term.capture("15-stop-list")
            it.press("enter", settle=1)
            it.check(
                "Enter alone stops nothing",
                it.run(run_id)["state"] not in ("stopped", "failed")
                and "skipped" not in it.run(run_id)["warnings"],
            )
    run = it.run(run_id)
    it.check(
        "the run became ready", run["state"] == "ready", (run["state"], run["reason"])
    )
    wanted = [r["host"] or r["resources"][0] for r in seen_requests]
    it.check(
        "for this run covered the next command",
        "mkdir -p docs" in wanted
        and "mkdir -p docs/more" not in wanted
        and {"rm -rf build", "index.example.test"} <= set(wanted)
        and any(item.startswith("curl ") for item in wanted),
        wanted,
    )
    it.check(
        "the message was delivered",
        [n["delivery"] for n in run["notes"] if n["from"] == "you"] == ["delivered"],
        run["notes"],
    )

    # ---- the result, applied through the host's confirmation ---------------------
    it.wait("Ready to review.")
    term.capture("16-ready")
    it.check("apply is offered on the screens", it.has("y apply"))
    checkout = Path(it.box.config["project"])

    def unapplied():
        return (
            it.run(run_id)["state"] == "ready" and not (checkout / "hello.py").exists()
        )

    it.ask_to_apply()
    term.capture("30-confirm-start")
    it.check(
        "the host asks, names the run and says what applies",
        it.has("Apply to your checkout:") and it.has("type the code"),
    )
    it.press("enter", settle=0.3)
    code, pages = it.read_confirmation(capture=True)
    shown = bytes(term.raw)
    it.check(
        "the whole of a long flagged change is paged through",
        (pages >= 2 or term.rows >= 50) and b"+echo step 60" in shown,
        (pages, term.text()),
    )
    it.check(
        "the flagged file's changes and the objection were shown",
        b"Their changes follow." in shown
        and b"+name: greet" in shown.split(b"Their changes follow.")[1]
        and b"Greet by name too." in shown,
    )
    it.check("nothing is applied before the code", unapplied())
    it.press("APPLY 000000" if code != "APPLY 000000" else "no", "enter", settle=1)
    it.wait("The code did not match.")
    term.capture("35-wrong-code")
    it.press("enter", settle=2)  # [Enter] Back
    it.wait("Nothing was applied.")
    it.check("a wrong code applies nothing", unapplied())

    confirmations = term.raw.count(CONFIRMING)
    it.press("y", settle=1)  # the first key after the host's screen
    it.check("the first y back is answered: not yet", it.has("Wait half a minute"))
    term.capture("36-paused-after-a-refusal")
    it.check(
        "right after a refusal nothing is drawn",
        term.raw.count(CONFIRMING) == confirmations and unapplied(),
    )
    term.pump(PAUSE)

    it.ask_to_apply()
    it.press("enter", settle=0.3)
    code, _ = it.read_confirmation()
    it.press(code, "enter", settle=2)
    it.wait("Applied to your checkout as uncommitted changes.", 120)
    term.capture("37-applied")
    it.check("the run is applied", it.run(run_id)["state"] == "applied")
    it.check(
        "the files are in the checkout, uncommitted",
        (checkout / "hello.py").read_text() == HELLO
        and (checkout / ".github/workflows/greet.yml").read_text() == WORKFLOW
        and (checkout / "scripts/greet.sh").read_text() == SCRIPT
        and "hello.py" in real.git(checkout, "status", "--short"),
    )
    screens.back_to_runs(term)
    return run_id


def stop_and_tidy(it, reviewer, applied):
    """A second goal started right away, stopped, discarded and removed; the
    applied one is cleared."""
    term = it.term
    it.new_goal((WAIT, "Nothing else."), reviewer, start_right_away=True, first=False)
    it.to_last_row()
    it.wait_status("s start")
    (term.root / "unconfirmed").touch()
    it.press("s", settle=0.5)
    it.wait("Sending…")
    it.press("esc", settle=1)
    it.wait("Not confirmed:")
    (term.root / "unconfirmed").unlink()
    it.press("n", settle=1)
    it.wait("ctrl+s choose models")
    it.check(
        "an unconfirmed start empties the goal, though esc left while it was sent",
        "Wait until the screens stop me." not in term.text(),
    )
    term.capture("24-goal-after-unconfirmed")
    it.press("esc", settle=1)
    before = it.runs()
    it.new_goal((WAIT, "Nothing else."), reviewer, start_right_away=True, first=False)
    it.to_last_row()
    it.wait_status("s start")
    it.press("s", settle=0.5)
    run_id = it.started(before)
    run = it.run(run_id)
    it.check("auto permissions", run["permissions"] == "auto", run)

    def builders():
        return {
            a["id"]: a["state"]
            for a in it.run(run_id)["agents"]
            if a["role"] == "builder"
        }

    it.check(
        "both builders work without an approval",
        until(lambda: list(builders().values()) == ["working", "working"], 120),
        builders(),
    )
    it.wait("g message")
    term.capture("19-working")
    it.press("s", settle=1)
    it.wait("Only the Sleeper agent")
    it.press("down", "down", "enter", settle=1)
    it.wait("Agent stopped; its task is skipped.")
    it.check(
        "one agent was stopped",
        builders() == {"t1": "stopped", "t2": "working"},
        builders(),
    )
    it.press("s", settle=1)
    it.wait("The whole run")
    it.press("down", "enter", settle=1)
    it.wait("Stop requested.")
    it.check("the run is stopped", it.run(run_id)["state"] == "stopped")
    it.wait("X remove")
    it.check("a stopped run keeps nothing to discard", not it.has("x discard"))
    term.capture("20-stopped")
    it.press("X", settle=1)
    it.wait("Keep it")
    it.press("enter", settle=1)
    it.check("Enter alone removes nothing", run_id in it.runs())
    it.press("X", settle=1)
    it.wait("Keep it")
    it.press("down", "enter", settle=1)
    it.wait("Removed from the list.")
    it.check("the run is removed", run_id not in it.runs())

    # A ready run's results can be discarded, and then its record removed.
    run_id = real.start_run(it.box, QUICK, "--agents", "1", "--approval", "start")
    real.wait_for(it.box, run_id, lambda r: r["state"] == "ready")
    it.wait("Changes ready to review", 90)
    screens.open_run(term, TITLES[QUICK])
    it.wait("x discard")
    it.press("x", settle=1)
    it.wait("Keep it")
    term.capture("17-discard-list")
    it.press("enter", settle=1)
    it.check("Enter alone discards nothing", it.run(run_id)["state"] == "ready")
    it.press("x", settle=1)
    it.wait("Keep it")
    it.press("disc", "enter", settle=1)
    it.check("nor does typed text and Enter", it.run(run_id)["state"] == "ready")
    it.press("x", settle=1)
    it.wait("Keep it")
    it.press("down", "enter", settle=1)
    it.wait("Discarded. Your checkout is not changed.")
    it.check("the run is discarded", it.run(run_id)["state"] == "discarded")
    term.capture("18-discarded")
    it.wait("X remove")
    it.press("X", settle=1)
    it.wait("Keep it")
    it.press("down", "enter", settle=1)
    it.wait("Removed from the list.")

    it.wait("c clear")
    it.press("c", settle=0.1)
    it.wait("Clear finished runs")
    it.press("c", settle=0.1)
    it.check("clearing waits for the delay too", applied in it.runs())
    term.capture("21-clear")
    it.wait("c remove them")
    it.press("c", settle=1)
    it.wait("Finished runs removed.")
    it.check("the finished runs are gone", not it.runs(), it.runs())
    term.capture("22-cleared")


def retry_failed(it, reviewer):
    """A builder that failed waits, and ``e`` retries it."""
    term = it.term
    RETRIED.clear()
    before = it.runs()
    it.new_goal((FLAKY, "Nothing else."), reviewer, start_right_away=True, first=False)
    it.to_last_row()
    it.wait_status("s start")
    it.press("s", settle=0.5)
    run_id = it.started(before)

    def offered():
        return [offer["action"] for offer in it.run(run_id)["offers"]]

    it.check(
        "a failed builder waits for the user",
        until(lambda: offered() == ["retry", "drop"], 180),
        it.run(run_id),
    )
    it.wait("e retry")
    it.wait("Failed (attempt 1 of 3)")
    term.capture("25-failed-builder")
    said = " ".join(term.words().replace("\u21b3", " ").split())
    it.check(
        "the run says what waits and what a retry does not undo",
        "t1 failed: retry or drop" in said
        and factory_orch_protocol.RETRY_WARNING in said,
    )
    it.press("s", settle=1)
    it.wait("Drop the Flaky task")
    it.press("esc", settle=1)
    it.press("e", settle=1)
    it.wait("Not now")
    term.capture("26-retry-confirm")
    it.check(
        "the retry confirmation says what is not undone",
        it.has("Posts and installs are not undone"),
    )
    it.press("enter", settle=1)
    it.check("Enter alone retries nothing", offered() == ["retry", "drop"])
    it.press("e", settle=1)
    it.wait("Not now")
    it.press("down", "enter", settle=1)
    it.wait("enter starts the retry")
    RETRIED.set()
    it.press("enter", settle=1)
    it.wait("Attempt 2 requested.")
    run = real.wait_for(it.box, run_id, real.settled)
    it.check("the retried run is ready", run["state"] == "ready", run)
    it.press("esc", settle=1)
    cli(it.box, "discard", run_id)
    status, _ = cli(it.box, "delete-run", run_id, "--confirm")
    it.check("the retried run is removed", status == 0, status)


def fix_failed(it, reviewer):
    """A failed check is fixed by a round started with ``f``, and the result
    applied from here, confirmed on the host."""
    term = it.term
    checkout = Path(it.box.data()["project"])
    before = it.runs()
    it.new_goal(
        (FIXABLE, "Nothing else."), reviewer, start_right_away=True, first=False
    )
    it.to_last_row()
    it.wait_status("s start")
    it.press("s", settle=0.5)
    run_id = it.started(before)
    run = real.wait_for(it.box, run_id, real.settled)
    it.check(
        "the check fails and the work is kept",
        (run["state"], run["reason"]) == ("failed", "checks"),
        run,
    )
    it.wait("f fix")
    it.press("f", settle=1)
    it.wait("Not now")
    term.capture("27-fix-confirm")
    it.check(
        "the fix confirmation says its allowance and what is not undone",
        it.has(factory_orch_protocol.FIX_SHORT),
    )
    it.press("enter", settle=1)
    it.check("Enter alone starts no round", it.run(run_id)["round"] is None)
    it.press("f", settle=1)
    it.wait("Not now")
    it.press("down", "enter", settle=1)
    # Its reviewer objected: all of it is settled, with nothing added.
    it.wait("Continue without picking")
    it.press("enter", settle=1)
    it.wait("Continue without comments")
    it.press("enter", settle=1)
    it.wait("enter starts the round")
    it.press("enter", settle=1)
    it.wait("Fix round 1 requested.")
    run = real.wait_for(
        it.box, run_id, lambda r: (r["round"] or {}).get("outcome") is not None
    )
    it.check(
        "the round fixes the check",
        run["state"] == "ready" and run["round"]["outcome"] == "adopted",
        run,
    )
    it.wait("updated the result.")
    term.capture("28-fixed")
    it.press("r", settle=1)
    it.wait("Changed by the fix rounds")
    for _ in range(5):
        if it.has("Say more than done."):
            break
        it.press("pagedown", settle=0.5)
    term.capture("29-fixed-results")
    it.check(
        "the results keep the earlier objection",
        it.has("On the first result:") and it.has("Say more than done."),
    )
    it.press("esc", settle=1)

    mark = len(term.raw)
    it.ask_to_apply()
    it.press("enter", settle=0.3)
    code, _ = it.read_confirmation()
    shown = bytes(term.raw[mark:])
    it.check(
        "the host shows the round and the earlier objection before the code",
        b"updated the result." in shown and b"On the first result:" in shown,
    )
    it.press(code, "enter", settle=2)
    it.wait("Applied to your checkout as uncommitted changes.", 120)
    it.check(
        "the fixed result is applied",
        it.run(run_id)["state"] == "applied"
        and (checkout / "fixed.txt").read_text() == "ok\n",
    )
    screens.back_to_runs(term)
    status, _ = cli(it.box, "delete-run", run_id, "--confirm")
    it.check("the fixed run is removed", status == 0, status)
    for name in ("fixed.txt", "t1.txt", "t2.txt"):
        (checkout / name).unlink(missing_ok=True)


def move_result(it, reviewer):
    """``v`` verifies what could not be read; after a commit of the user's, a
    refused apply and ``m`` move the result onto it."""
    term = it.term
    checkout = Path(it.box.data()["project"])
    start = real.git(checkout, "rev-parse", "HEAD").strip()
    screens.UNREADABLE.add(MOVABLE)
    before = it.runs()
    it.new_goal(
        (MOVABLE, "Nothing else."), reviewer, start_right_away=True, first=False
    )
    it.to_last_row()
    it.wait_status("s start")
    it.press("s", settle=0.5)
    run_id = it.started(before)
    real.wait_for(it.box, run_id, real.settled)
    screens.UNREADABLE.discard(MOVABLE)
    it.wait("v verify")
    it.check(
        "a run without checks says so",
        factory_orch_protocol.NOT_TESTED_TEXT in " ".join(term.words().split()),
    )
    it.press("v", settle=1)
    it.wait("Not now")
    term.capture("30-verify-confirm")
    it.press("down", "enter", settle=1)
    it.wait("Verification requested.")
    run = real.wait_for(
        it.box, run_id, lambda r: (r["round"] or {}).get("outcome") is not None
    )
    it.check("the verification allows apply", run["result"]["apply"]["allowed"], run)

    (checkout / "mine.txt").write_text("mine\n")
    real.git(checkout, "add", "mine.txt")
    real.git(checkout, "commit", "-qm", "the user's own")
    it.wait("y apply")
    it.ask_to_apply()
    it.press("enter", settle=0.3)
    code, _ = it.read_confirmation()
    it.press(code, "enter", settle=2)
    it.wait("m move", 60)
    term.capture("31-moved-head")
    it.press("m", settle=1)
    it.wait("Not now")
    it.press("down", "enter", settle=1)
    it.wait("Move requested.")
    run = real.wait_for(
        it.box, run_id, lambda r: r["round"]["number"] == 2 and r["round"]["outcome"]
    )
    it.check(
        "the result moved onto the new commit",
        run["round"]["outcome"] == "adopted" and run["result"]["moved_from"] == start,
        run,
    )
    it.wait("The move updated the result.")
    term.capture("32-moved")
    mark = len(term.raw)
    it.ask_to_apply()
    it.press("enter", settle=0.3)
    code, _ = it.read_confirmation()
    shown = bytes(term.raw[mark:])
    it.check(
        "the host says where it moved from and that nothing was tested",
        b"Moved from commit" in shown and b"Not tested" in shown,
    )
    it.press(code, "enter", settle=2)
    it.wait("Applied to your checkout as uncommitted changes.", 120)
    it.check("the moved result is applied", (checkout / "t1.txt").exists())
    screens.back_to_runs(term)
    status, _ = cli(it.box, "delete-run", run_id, "--confirm")
    it.check("the moved run is removed", status == 0, status)
    for name in ("mine.txt", "t1.txt", "t2.txt"):
        (checkout / name).unlink(missing_ok=True)
    real.git(checkout, "reset", "-q", start)


def outdated_approval(it):
    """A plan approved elsewhere while it is open sends nothing from here."""
    term = it.term
    run_id = real.start_run(it.box, GREET, "--agents", "1")
    real.wait_for(it.box, run_id, lambda r: r["state"] == "awaiting_plan")
    it.wait("Waiting for your approval")
    screens.open_run(term, TITLES[GREET])
    it.press("p", settle=1)
    it.to_last_row()
    it.wait("a approve and start the agents")
    status, _ = cli(it.box, "approve-plan", run_id)
    check(f"{it.size}: approved elsewhere", status == 0, status)
    it.press("a", settle=1.5)
    it.check(
        "an outdated plan is told apart, and nothing is sent",
        it.has("This has changed since you opened it.")
        and not it.has("The plan changed or no longer"),
    )
    term.capture("23-approved-elsewhere")
    cli(it.box, "stop-run", run_id)
    status, _ = cli(it.box, "delete-run", run_id, "--confirm")
    check(f"{it.size}: the extra run is removed", status == 0, status)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--serve", metavar="CONFIG", help=argparse.SUPPRESS)
    parser.add_argument("--window", nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--opencode", default=real.OPENCODE, help="the TUI under test")
    parser.add_argument("--captures", type=Path, help="save the screens here")
    parser.add_argument("--keep", action="store_true", help="keep the work folder")
    parser.add_argument(
        "--size",
        choices=[f"{columns}x{rows}" for columns, rows in screens.SIZES],
        help="only this screen size; CI runs each",
    )
    args = parser.parse_args(argv)
    if args.serve:
        return real.serve(json.loads(Path(args.serve).read_text()))
    if args.window:
        return window(*args.window)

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
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-actions-", dir=cache)))
    os.environ.pop("OC_BOX_CONTAINER", None)
    os.environ.pop("XDG_RUNTIME_DIR", None)
    project = work / "project"
    project.mkdir()
    real.git(project, "init", "-q", "-b", "main")
    (project / "README.md").write_text("A greeting tool.\n")
    real.git(project, "add", "-A")
    real.git(project, "commit", "-qm", "start")
    registration = work / "registration" / real.WORKSPACE / "workspace.json"
    registration.parent.mkdir(parents=True, mode=0o700)
    registration.write_text("{}")
    (work / "engine-home").mkdir(mode=0o700)
    model = ThreadingHTTPServer(("127.0.0.1", 0), screens.Model)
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
    factory_orch_daemon.command = daemon_command(str(work / "config.json"))
    factory_orch_host.WorkspaceHost = lambda box, path, data: real.Host(config)
    try:
        reviewer = real.connect_keys(config, project)
        for size in screens.SIZES:
            label = "x".join(map(str, size))
            if args.size not in (None, label):
                continue
            term = Window(
                str(work / "config.json"),
                args.opencode,
                project,
                size,
                model_port,
                secrets.token_hex(16),
                args.captures,
                # The larger size runs with the mouse off in cli.json.
                mouse=size == screens.SIZES[0],
            )
            it = Screens(term, label, box)
            try:
                applied = full_run(it, reviewer)
                stop_and_tidy(it, reviewer, applied)
                retry_failed(it, reviewer)
                fix_failed(it, reviewer)
                move_result(it, reviewer)
                outdated_approval(it)
            except AssertionError as error:
                log = term.root / "requests"
                sent = log.read_text()[-800:] if log.exists() else ""
                told = f"{error}\nThe window's last requests:\n{sent}"
                check(f"{label}: the run reached its end", False, told)
                term.capture("failure")
            finally:
                term.close()
            # The next size starts as the first did: nothing runs, nothing applied.
            cli(box, "shutdown")
            real.stop_coordinator(config)
            real.git(project, "reset", "--hard", "-q")
            real.git(project, "clean", "-fdq")
    finally:
        real.stop_coordinator(config)
        server.stdin.close()
        server.wait(30)
        model.shutdown()
        if real.FAILURES:
            for log in ("serve.log", "engine.log.err"):
                path = work / log
                if path.exists():
                    print(f"--- {log}\n{path.read_text(errors='replace')[-4000:]}")
        if args.keep or real.FAILURES:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{len(real.FAILURES)} failures")
    return 1 if real.FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
