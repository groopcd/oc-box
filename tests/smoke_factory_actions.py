#!/usr/bin/env python3
"""Whole Factory runs driven from the screens inside OpenCode.

uv run --no-project --with pyte --with pillow python3 -B \\
    tests/smoke_factory_actions.py [--opencode PATH] [--captures DIR] [--keep]

The same stand-ins and the same place as ``smoke_factory_screens.py``. Everything
is done with keys in a stock TUI: two goals are started, one plan approved,
questions answered, an agent messaged and stopped, a run paused, stopped,
discarded, removed and cleared, at 80x24 and 160x50. Along the way each screen
rule is tried: keys pressed early, after a jump, pasted, after a resize, under a
toast and after the line menu. What happened is read back with the ``factory``
command line.
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import smoke_factory_screens as screens  # noqa: E402

from oc_box import (  # noqa: E402
    factory_client,
    factory_orch_daemon,
    factory_orch_host,
    factory_ui_channel,
    factory_ui_gateway,
    factory_ui_relay,
)

real = screens.real
check, cli, show, until = real.check, real.cli, real.show, real.until
screens.KEYS["ctrl+s"] = b"\x13"

GREET = "Add a greeting from the screens."
WAIT = "Wait until the screens stop me."
TITLES = {GREET: "Greet from the screens", WAIT: "Wait to be stopped"}
# Long enough that a plan cannot fit on either screen.
STEPS = "".join(f"- step {n}\n" for n in range(1, 61))
TASKS = {
    GREET: (("Module", f"Add hello.py.\n{STEPS}"), ("Tests", f"Test it.\n{STEPS}")),
    WAIT: (("Sleeper", "Wait."), ("Dreamer", "Wait too.")),
}
CHECKS = {
    GREET: [{"name": "Unit tests", "argv": ["python3", "-m", "unittest"]}],
    WAIT: [],
}
HELLO = 'def hello():\n    return "Hello!"\n'
HELLO_TEST = """import unittest

from hello import hello


class HelloTests(unittest.TestCase):
    def test_greets(self):
        self.assertEqual(hello(), "Hello!")
"""
FETCH = "curl -sS -m 30 https://index.example.test/ ; true"
TOO_LONG = "echo " + "x" * 1100  # more than a question can show


def script(goal, task):
    write, shell = real._write, real._shell
    if goal == WAIT:
        return [shell("sleep 600")]
    if task == "t1":
        return [
            shell("rm -rf build"),
            shell("mkdir -p docs"),
            shell("mkdir -p docs/more"),  # "for this run" covers it
            shell(TOO_LONG),
            write("hello.py", HELLO),
        ]
    return [shell(FETCH), shell("sleep 3"), write("test_hello.py", HELLO_TEST)]


screens.TITLES.update(TITLES)
screens.TASKS.update(TASKS)
screens.CHECKS.update(CHECKS)
screens._script = script

PASTE = "\x1b[200~{}\x1b[201~"


class Screens:
    """One TUI on the screens, and the facts behind them."""

    def __init__(self, term, size, box):
        self.term, self.size, self.box = term, size, box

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
        frames = len(self.term.frames())
        self.press(PASTE.format(lines[0]), settle=0.5)
        self.press("enter", settle=0.3)
        self.press(lines[1], settle=0.5)
        self.term.capture("02-goal")
        self.check(
            "the goal takes several lines and pasted text",
            all(self.has(line) for line in lines) and len(self.term.frames()) == frames,
        )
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
        self.wait("Network still asks")
        self.press(*(["down"] if start_right_away else []), "enter", settle=0.3)
        self.wait("Start this run?")
        if first:
            before = self.runs() or {}
            self.press("s", settle=0.3)
            self.check(
                "s does nothing before the delay",
                (self.runs() or {}) == before and self.has("Start this run?"),
            )

    def started(self, before):
        self.wait("Run started.", 90)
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
                if "w waiting" in self.term.text() and wanted[:30] in self.term.text():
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


def full_run(it, reviewer):
    """A goal started, approved, answered and discarded, all from the screens."""
    term = it.term
    term.start_session()
    term.factory()
    it.wait("Factory is not running here.")
    term.capture("01-not-running")
    it.check("opening starts nothing", it.runs() is None and not term.frames())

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

    # The line menu is drawn over the screens by the host, unseen from here.
    frames = len(term.frames())
    it.press("m", settle=1)
    it.check(
        "m asks for the menu and counts as covering",
        len(term.frames()) == frames + 1 and it.has("The line menu was opened"),
    )
    term.capture("11-behind-the-menu")
    it.press("a", settle=0.3)
    it.check("the first key back approves nothing", waiting())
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
                it.has("Submit") and it.has("twice.") and not it.has("Message sent."),
            )
            it.press("enter", settle=1)
            it.wait("Message sent.")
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

    # ---- the result -------------------------------------------------------------
    it.wait("Ready to review.")
    term.capture("16-ready")
    it.check("apply stays in the line menu", it.has("m menu (apply)"))
    frames = len(term.frames())
    it.press("m", settle=1)
    it.check("m opens it", len(term.frames()) == frames + 1)
    it.press("x", settle=1)
    it.check("the first key back discards nothing", not it.has("Keep it"))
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
    screens.back_to_runs(term)
    return run_id


def stop_and_tidy(it, reviewer, discarded):
    """A second goal started right away, stopped, removed; the rest cleared."""
    term = it.term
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

    it.wait("c clear")
    it.press("c", settle=0.1)
    it.wait("Clear finished runs")
    it.press("c", settle=0.1)
    it.check("clearing waits for the delay too", discarded in it.runs())
    term.capture("21-clear")
    it.wait("c remove them")
    it.press("c", settle=1)
    it.wait("Finished runs removed.")
    it.check("the finished runs are gone", not it.runs(), it.runs())
    term.capture("22-cleared")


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
    factory_orch_daemon.command = lambda workspace_id: [
        sys.executable,
        "-B",
        os.path.abspath(__file__),
        "--serve",
        str(work / "config.json"),
    ]
    factory_orch_host.WorkspaceHost = lambda box, path, data: real.Host(config)
    relay = None
    try:
        reviewer = real.connect_keys(config, project)
        script_text = Path(factory_ui_relay.__file__).read_text("utf-8")
        gateway = factory_ui_gateway.Gateway(
            real.WORKSPACE,
            state_root=box.state_root(),
            ready=lambda: True,
            start=lambda: factory_orch_daemon.ensure(box, *box.find_workspace()),
        )
        name = secrets.token_hex(16)
        relay = factory_ui_channel.Channel(
            [sys.executable, "-I", "-S", "-B", "-c", script_text], gateway, name
        )
        for size in screens.SIZES:
            label = "x".join(map(str, size))
            term = screens.Terminal(
                args.opencode, project, size, model_port, name, args.captures
            )
            it = Screens(term, label, box)
            try:
                discarded = full_run(it, reviewer)
                stop_and_tidy(it, reviewer, discarded)
                outdated_approval(it)
            except AssertionError as error:
                check(f"{label}: the run reached its end", False, error)
                term.capture("failure")
            finally:
                term.close()
            # The next size starts as the first did: nothing runs.
            cli(box, "shutdown")
            real.stop_coordinator(config)
    finally:
        if relay is not None:
            relay.close()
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
