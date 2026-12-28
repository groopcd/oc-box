"""The host's apply confirmation: what it shows, and that nothing but the code
typed at it applies, through the real relay on a real terminal."""

import errno
import fcntl
import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pyte

from oc_box import factory_terminal, factory_terminal_orch, terminal_ui
from oc_box import factory_orch_protocol as protocol

try:
    from fake_orchestrator import FakeOrchestrator, WORKSPACE, write_set
except ImportError:
    from tests.fake_orchestrator import FakeOrchestrator, WORKSPACE, write_set

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src"


def _section(path, line):
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        f"@@ -1 +1 @@\n{line}\n"
    )


FLAGGED = (".github/workflows/ci.yml", "scripts/release.sh")
DIFF = (
    _section(FLAGGED[0], "+      run: make publish")
    + _section("src/example_cli.py", "+    unflagged = summarize()")
    + _section(FLAGGED[1], "+curl https://releases.example.test/upload")
)


def _result(**changes):
    result = {
        "head": "b" * 40,
        "flags": [{"path": path, "category": "ci"} for path in FLAGGED],
        "flags_total": 2,
        "details_lost": False,
        "reviews": [],
        "apply": {"allowed": True, "needs": ["flags"], "blockers": []},
    }
    result.update(changes)
    return result


class FlaggedChangesTests(unittest.TestCase):
    def test_only_the_flagged_files_changes_are_chosen(self):
        listed, changes = factory_terminal_orch.flagged_changes(_result(), DIFF)
        self.assertIn(f"! {FLAGGED[0]} · CI workflow", listed)
        self.assertIn("Their changes follow.", listed)
        self.assertIn("make publish", changes)
        self.assertIn("releases.example.test", changes)
        self.assertNotIn("unflagged", changes)

    def test_the_whole_diff_where_a_flagged_file_cannot_be_picked_out(self):
        summed = [{"path": "assets/ (140 files)", "category": "executable"}]
        for result in (
            _result(flags=summed, flags_total=140),
            _result(flags_total=3),  # one was left out of the list
            _result(flags=[{"path": "gone.sh", "category": "script"}], flags_total=1),
        ):
            listed, changes = factory_terminal_orch.flagged_changes(result, DIFF)
            self.assertIn("all of the diff follows", listed)
            self.assertEqual(changes, DIFF.removesuffix("\n"))

    def test_what_the_diff_cannot_show_is_said_plainly(self):
        flags = [{"path": "logo.bin", "category": "not-shown"}]
        diff = _section("logo.bin", "Content not shown (binary or large)")
        listed, _ = factory_terminal_orch.flagged_changes(
            _result(flags=flags, flags_total=1), diff
        )
        self.assertIn("The diff cannot show the content of these.", listed)
        self.assertIn("  ! logo.bin", listed.split("cannot show")[1])

    def test_a_long_path_is_still_found(self):
        path = "a/" * 60 + "é" * 60 + ".sh"
        shown = protocol.clip(path[:200], protocol.PATH_BYTES, shown=True)
        flags = [{"path": shown, "category": "script"}]
        listed, changes = factory_terminal_orch.flagged_changes(
            _result(flags=flags, flags_total=1), DIFF + _section(path, "+long")
        )
        self.assertIn("Their changes follow.", listed)
        self.assertEqual(changes, _section(path, "+long").removesuffix("\n"))


class ProblemTests(unittest.TestCase):
    def reply(self, **run):
        run = {"state": "ready", "result": _result(), "truncated": False, **run}
        return {"generation": "g" * 32, "run": run}

    def test_nothing_is_shown_for_a_request_that_no_longer_holds(self):
        def problem(head="b" * 40, generation="g" * 32, **run):
            return factory_terminal_orch.apply_problem(
                self.reply(**run), head, generation
            )

        self.assertIsNone(problem())
        self.assertEqual(problem(generation="h" * 32), "unavailable")
        self.assertEqual(problem(head="c" * 40), "head-mismatch")
        self.assertEqual(problem(state="applying"), "not-appliable")
        self.assertEqual(problem(result=None), "results-loading")
        blocked = {"allowed": False, "needs": [], "blockers": ["checks"]}
        self.assertEqual(problem(result=_result(apply=blocked)), "not-appliable")
        # Cut to fit: objections may be missing from it.
        self.assertEqual(problem(truncated=True), "confirm-too-large")


class ConsentTests(unittest.TestCase):
    def test_a_refusal_pauses_and_the_third_ends_it(self):
        clock = Mock(return_value=100.0)
        consent = factory_terminal_orch.Consent(clock)
        for refusal in (1, 2):
            self.assertIsNone(consent.blocked())
            consent.refused()
            self.assertEqual(consent.blocked(), "confirm-paused")
            clock.return_value += factory_terminal_orch.APPLY_PAUSE_SECONDS - 1
            self.assertEqual(consent.blocked(), "confirm-paused")
            clock.return_value += 1
        consent.refused()
        clock.return_value += 3600
        self.assertEqual(consent.blocked(), "confirm-off")
        self.assertEqual(factory_terminal_orch.APPLY_PAUSE_SECONDS, 30)
        self.assertEqual(factory_terminal_orch.APPLY_REFUSALS, 3)


class HostRequestTests(unittest.TestCase):
    def test_one_at_a_time_and_nothing_long_after_it_was_asked(self):
        requests = terminal_ui.HostRequests()
        screen = Mock(return_value="shown")
        # Not taken in time: withdrawn, and never run afterwards.
        self.assertIsNone(requests.show(screen, wait=0.05))
        requests.run(lambda hand: hand(Mock(), deadline=1, cancelled=Mock()))
        screen.assert_not_called()

        results = []
        first = threading.Thread(target=lambda: results.append(requests.show(screen)))
        first.start()
        while not requests.waiting():
            time.sleep(0.01)
        self.assertIsNone(requests.show(screen))  # one is already waiting
        requests.run(lambda hand: hand(Mock(), deadline=1, cancelled=Mock()))
        first.join(5)
        self.assertEqual(results, ["shown"])
        screen.assert_called_once()

    def test_the_end_of_the_relay_releases_whoever_waits(self):
        requests = terminal_ui.HostRequests()
        results = []
        waiting = threading.Thread(
            target=lambda: results.append(requests.show(Mock(), wait=30))
        )
        waiting.start()
        while not requests.waiting():
            time.sleep(0.01)
        requests.close()
        waiting.join(5)
        self.assertEqual(results, [None])
        self.assertIsNone(requests.show(Mock(), wait=30))


class _Emulated:
    """A host terminal as its user sees it: what is on screen at each prompt."""

    def __init__(self, columns, rows, answers=()):
        self.columns, self.rows = columns, rows
        self.answers = dict(answers)  # text in a prompt: the reply to it
        self.screen = pyte.Screen(columns, rows)
        self.stream = pyte.Stream(self.screen)
        self.written, self.asked = [], []  # rows, and (prompt, screen rows)

    def write(self, text, *, deadline):
        self.written.extend(line.rstrip() for line in text.split("\n"))
        self.stream.feed(text.replace("\n", "\r\n"))

    def clear(self, *, deadline):
        self.stream.feed("\x1b[H\x1b[J")

    def size(self):
        return self.columns, self.rows

    def line(self, *, deadline, cancelled, prompt=None, **options):
        self.write(prompt, deadline=deadline)
        said = " ".join(prompt.replace("\u21b3", " ").split())
        self.asked.append((said, [line.rstrip() for line in self.screen.display]))
        reply = "yes" if "yes to" in said else ""  # reads everything, applies none
        reply = next((v for k, v in self.answers.items() if k in said), reply)
        self.stream.feed(reply + "\r\n")
        return (reply + "\n").encode()

    def seen_before(self, question):
        """Every row that was on screen at a prompt up to ``question``."""
        rows = set()
        for said, screen in self.asked:
            rows.update(screen)
            if question in said:
                return rows
        raise AssertionError(f"never asked {question!r}: {[a for a, _ in self.asked]}")


class VisibleTests(unittest.TestCase):
    """What the user is asked to confirm was on the screen, at every size."""

    SIZES = ((30, 24), (40, 24), (60, 24), (80, 24), (60, 12), (120, 50))
    FILES = ("scripts/release.sh", ".github/workflows/publish.yml", "assets/logo.bin")

    def test_each_section_is_on_screen_before_the_question_about_it(self):
        flags = [
            {"path": path, "category": category}
            for path, category in zip(self.FILES, ("script", "ci", "not-shown"))
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with FakeOrchestrator(root, WORKSPACE, "ready") as fake:
                run = fake._runs[0]
                view = run.view["result"]
                view.update(
                    flags=flags,
                    flags_total=len(flags),
                    apply={
                        "allowed": True,
                        "needs": ["flags", "findings"],
                        "blockers": [],
                    },
                )
                box = SimpleNamespace(state_root=lambda: root)
                for size in self.SIZES:
                    for fill in range(24):  # every way a last page can be filled
                        with self.subTest(size=size, fill=fill):
                            run.diff = "".join(
                                _section(
                                    name,
                                    "\n".join(f"+echo {n:02}" for n in range(lines)),
                                )
                                for name, lines in zip(self.FILES, (fill + 1, 3, 1))
                            )
                            self.check(box, fake, run, size)

    def test_after_a_restart_the_diff_can_be_read_where_it_is_confirmed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with FakeOrchestrator(root, WORKSPACE, "ready") as fake:
                run = fake._runs[0]
                run.diff = _section("src/core.py", "+rewritten = True")
                view = run.view["result"]
                view["details_lost"] = True
                view["apply"].update(allowed=True, needs=["findings"], blockers=[])
                view["reviews"][1].update(
                    decision="changes-requested", findings=[], notes=""
                )
                box = SimpleNamespace(state_root=lambda: root)
                for size in ((40, 24), (80, 24)):
                    with self.subTest(size=size):
                        terminal = self.ask(
                            box, fake, run, size, {"[d] Read the whole diff": "d"}
                        )
                        seen = terminal.seen_before("despite the reviewers")
                        self.assertIn("+rewritten = True", seen)
                        offer = next(
                            screen
                            for said, screen in terminal.asked
                            if "[d] Read the whole diff" in said
                        )
                        said = " ".join(" ".join(offer).replace("\u21b3", " ").split())
                        self.assertIn("Kept: the diff", said)
                        self.assertIn("Lost: the reviewers' notes", said)
                        stopped = self.ask(
                            box, fake, run, size, {"[d] Read the whole diff": "q"}
                        )
                        prompts = [said for said, _ in stopped.asked]
                        self.assertFalse(any("yes to" in said for said in prompts))
                        self.assertIn(
                            "Nothing was applied.",
                            " ".join(row for _, s in stopped.asked for row in s),
                        )

    def ask(self, box, fake, run, size, answers=()):
        """One confirmation on an emulated terminal; nothing is applied."""
        terminal = _Emulated(*size, answers)
        show, ask, measure, clear = factory_terminal._host_io(
            terminal, lambda: False, time.monotonic() + 60
        )
        self.assertIsNone(
            factory_terminal_orch.confirm(
                box,
                None,
                {"id": WORKSPACE},
                run.view["id"],
                run.view["result"]["head"],
                fake.generation,
                show=show,
                ask=ask,
                size=measure,
                clear=clear,
                checked=lambda: True,
            )
        )
        self.assertFalse([1 for action, _ in fake.calls if action == "orch_apply"])
        return terminal

    def check(self, box, fake, run, size):
        terminal = self.ask(box, fake, run, size)
        result = run.view["result"]
        listed, changes = factory_terminal_orch.flagged_changes(result, run.diff)

        def rows(text, *, diff=False):
            wrapped = factory_terminal_orch._rows(text, size[0], diff=diff)
            return {row.rstrip() for row in wrapped if row.strip()}

        seen = terminal.seen_before("checked the flagged files")
        wanted = (
            rows(factory_terminal_orch._result_text(run.view))
            | rows(listed)
            | rows(changes, diff=True)
        )
        self.assertEqual(wanted - seen, set())
        self.assertEqual(
            rows(factory_terminal_orch._objections_text(result))
            - terminal.seen_before("despite the reviewers' objections"),
            set(),
        )
        everywhere = {row for _, screen in terminal.asked for row in screen}
        self.assertEqual({row for row in terminal.written if row} - everywhere, set())


# The real relay, gateway, window and confirmation, on the fake coordinator.
DRIVER = r"""
import fcntl, json, os, sys, termios, threading, time
from pathlib import Path
from types import SimpleNamespace

from oc_box import factory_terminal, factory_terminal_orch, factory_ui_gateway
from oc_box import terminal_ui

sys.path.insert(0, sys.argv[1])
from fake_orchestrator import FakeOrchestrator, WORKSPACE

os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
assert terminal_ui.factory_terminal_available(0, 1)
root, commands, replies = Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
settings = json.loads(sys.argv[5])
factory_terminal_orch.APPLY_PAUSE_SECONDS = settings["pause"]
terminal_ui._FACTORY_INPUT_SECONDS = settings["input"]
terminal_ui._FACTORY_OPEN_COOLDOWN = 0.1
terminal_ui._FACTORY_SEQUENCE_SECONDS = 0.1
terminal_ui._FACTORY_IDLE_SECONDS = settings.get("idle") or 600.0
# The fake coordinator already answers: nothing is to be started.
factory_terminal_orch.factory_orch_daemon.ensure = lambda *arguments: None
# A coordinator that answers slowly, so that something can be typed ahead.
read = factory_terminal_orch._Confirm.read


def slow(self, *arguments):
    time.sleep(0.5)
    return read(self, *arguments)


factory_terminal_orch._Confirm.read = slow
box = SimpleNamespace(state_root=lambda: root)
owner = SimpleNamespace(closing=False, factory_menu_ready=lambda: True)
menu = factory_terminal.OwnerMenu(
    box, root / "workspace.json", {"id": WORKSPACE}, owner
)
lock = threading.Lock()


def say(value):
    with lock:
        os.write(replies, (json.dumps(value) + "\n").encode())


with FakeOrchestrator(root, WORKSPACE, "ready") as fake:
    fake._runs[0].diff = settings["diff"]
    gateway = factory_ui_gateway.Gateway(
        WORKSPACE, state_root=root, ready=lambda: True, start=lambda: None,
        confirm_apply=menu.confirm_apply,
    )
    gateway._writes = factory_ui_gateway._Bucket((1000, 1000.0), time.monotonic)

    def answer(line):
        say(json.loads(gateway.answer(line.encode() + b"\n")))

    def serve():
        with os.fdopen(commands) as lines:
            for line in lines:
                message = json.loads(line)
                if "line" in message:
                    threading.Thread(
                        target=answer, args=(message["line"],), daemon=True
                    ).start()
                elif "stop" in message:
                    owner.closing = True
                else:
                    say({"applies": [p for a, p in fake.calls if a == "orch_apply"]})

    run = fake._runs[0].view
    say({
        "run_id": run["id"], "head": run["result"]["head"],
        "generation": fake.generation,
    })
    threading.Thread(target=serve, daemon=True).start()
    raise SystemExit(terminal_ui.run_tui(
        [sys.executable, "-I", "-B", "-c", sys.argv[6]],
        show_loading=False, refresh=0.2,
        factory_requests=menu.requests,
    ))
"""

GUEST = r"""
import os, tty
tty.setraw(0)
os.write(1, b"READY;")
while True:
    data = os.read(0, 4096)
    if not data or data == b"Q":
        break
    os.write(1, b"GOT:" + data + b";")
"""

READ = rb"\[Enter\] Read the results  \[q\] Stop: "
MORE = rb"\[Enter\] More \(\d+ lines\)  \[q\] Stop: "
CONTINUE = rb"\[Enter\] Continue: "
FLAGS = rb"confirm you checked the flagged files: "
FINDINGS = rb"apply despite the reviewers' objections: "
CODE = rb"Type (APPLY [0-9a-f]{6}) to apply: "
BACK = rb"\[Enter\] Back: "
HEADING = b"Apply to your checkout: "


class _Window:
    """A workspace window whose app is a stand-in, and the channel's requests."""

    def __init__(self, case, *, pause=2.0, input_seconds=3.0, idle=None):
        self.case = case
        temporary = tempfile.TemporaryDirectory()
        case.addCleanup(temporary.cleanup)
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        commands, self.commands = os.pipe()
        self.replies, replies = os.pipe()
        settings = {"pause": pause, "input": input_seconds, "diff": DIFF, "idle": idle}
        self.process = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-c",
                DRIVER,
                str(ROOT / "tests"),
                temporary.name,
                str(commands),
                str(replies),
                json.dumps(settings),
                GUEST,
            ],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            pass_fds=(commands, replies),
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        for descriptor in (slave, commands, replies):
            os.close(descriptor)
        case.addCleanup(self.close)
        self.output, self.pending, self.answers = bytearray(), bytearray(), []
        self.seen = 0  # how far the prompts have been answered
        self.number = 0
        self.run = self.answer()
        self.expect(b"READY;")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=10)
        for descriptor in (self.master, self.commands, self.replies):
            os.close(descriptor)

    def pump(self, seconds):
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            ready = select.select([self.master, self.replies], [], [], left)[0]
            if self.replies in ready:
                self.pending.extend(os.read(self.replies, 65536))
                while b"\n" in self.pending:
                    line, _, rest = bytes(self.pending).partition(b"\n")
                    self.answers.append(json.loads(line))
                    self.pending = bytearray(rest)
            if self.master in ready:
                try:
                    self.output.extend(os.read(self.master, 65536))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    return

    def until(self, condition, what, seconds=15):
        deadline = time.monotonic() + seconds
        while not (found := condition()):
            if time.monotonic() > deadline or self.process.poll() is not None:
                self.case.fail(f"never {what}: {bytes(self.output[-2000:])!r}")
            self.pump(0.05)
        return found

    def expect(self, text, since=0):
        self.until(lambda: self.output.find(text, since) >= 0, f"showed {text!r}")

    def answer(self):
        self.until(lambda: self.answers, "replied")
        return self.answers.pop(0)

    def type(self, data):
        os.write(self.master, data)

    def press_a_key(self):
        """What the user does on the screens before the request is sent."""
        self.pump(0.8)  # input right after a host screen is not counted
        mark = len(self.output)
        self.type(b"y")
        self.expect(b"GOT:y;", mark)

    def request(self, action="apply", payload=None, generation=None, **extra):
        self.number += 1
        if payload is None:
            payload = {"run_id": self.run["run_id"], "head": self.run["head"], **extra}
        line = json.dumps(
            {
                "v": 1,
                "id": self.number,
                "action": action,
                "payload": payload,
                "generation": generation or self.run["generation"],
            }
        )
        os.write(self.commands, (json.dumps({"line": line}) + "\n").encode())
        return self.number

    def reply(self, number):
        reply = self.answer()
        self.case.assertEqual(reply["id"], number)
        return "ok" if reply["ok"] else reply["error"]

    def applies(self):
        os.write(self.commands, b"{}\n")
        return self.answer()["applies"]

    def prompt(self, *patterns):
        """Wait for the next of these prompts; returns its match."""

        def found():
            matches = [
                match
                for pattern in patterns
                if (match := re.compile(pattern).search(self.output, self.seen))
            ]
            return min(matches, key=lambda m: m.start()) if matches else None

        match = self.until(found, f"asked {patterns}")
        self.seen = match.end()
        return match

    def read_until(self, pattern):
        """Press Enter through the pages up to the prompt ``pattern``."""
        while True:
            match = self.prompt(pattern, MORE, CONTINUE, READ)
            if match.re.pattern == pattern:
                return match
            self.type(b"\r")

    def to_the_code(self):
        self.read_until(FLAGS)
        self.type(b"yes\r")
        self.read_until(FINDINGS)
        self.type(b"yes\r")
        return self.read_until(CODE).group(1)

    def shown(self):
        return self.output.count(HEADING)

    def leave_refused(self):
        """Read what the screen says about it, and go back to the app."""
        self.prompt(BACK)
        self.type(b"\r")


@unittest.skipUnless(sys.platform == "linux", "needs a Linux terminal")
class ConfirmationTests(unittest.TestCase):
    def test_the_typed_code_applies_exactly_the_head_shown(self):
        window = _Window(self)
        window.press_a_key()
        number = window.request()
        code = window.to_the_code()
        screen = bytes(window.output)
        # The summary, then the flagged files' changes, then the objections.
        summary = screen.index(b"Changes \xc2\xb7")
        flagged = screen.index(b"Their changes follow.")
        objections = screen.index(b"The reviewers' objections")
        self.assertLess(summary, flagged)
        self.assertLess(flagged, objections)
        shown = screen[flagged:objections]
        self.assertIn(b"make publish", shown)
        self.assertIn(b"releases.example.test", shown)
        self.assertNotIn(b"unflagged", shown)
        self.assertIn(b"A missing workspace is not handled.", screen[objections:])
        self.assertEqual(window.applies(), [])
        window.type(code + b"\r")
        self.assertEqual(window.reply(number), "ok")
        self.assertEqual(
            window.applies(),
            [
                {
                    "run_id": window.run["run_id"],
                    "head": window.run["head"],
                    "write_set": write_set(window.run["head"]),
                    "ack_flags": True,
                    "ack_findings": True,
                }
            ],
        )
        # And the app has its terminal back.
        window.press_a_key()

    def test_typed_ahead_input_is_discarded(self):
        window = _Window(self)
        window.press_a_key()
        number = window.request()
        # Typed while the confirmation is still reading the run: none of it counts.
        window.expect(b"Opening the apply confirmation")
        window.type(b"\ryes\ryes\rAPPLY 000000\r")
        window.prompt(READ)
        window.pump(1)
        self.assertNotRegex(bytes(window.output), MORE)
        window.type(b"\r")
        window.read_until(FLAGS)
        window.type(b"yes\r")
        # A burst answers one prompt at most: the rest is dropped unread.
        window.read_until(FINDINGS)
        window.type(b"yes\rAPPLY 000000\ryes\r")
        window.read_until(CODE)
        window.pump(1)
        self.assertNotIn(b"did not match", window.output)
        window.type(b"\r")
        window.leave_refused()
        self.assertEqual(window.reply(number), "declined")
        self.assertEqual(window.applies(), [])

    def test_a_confirmation_left_alone_or_stopped_closes_and_applies_nothing(self):
        for why, idle in (
            (b"nothing was typed for", 6),
            (b"the workspace or OpenCode is stopping", None),
        ):
            with self.subTest(why=why):
                window = _Window(self, input_seconds=20.0, idle=idle)
                window.press_a_key()
                number = window.request()
                code = window.to_the_code()
                if idle is None:
                    stop = json.dumps({"stop": True}) + "\n"
                    os.write(window.commands, stop.encode())
                window.expect(b"Factory closed: " + why)
                window.pump(1.2)
                window.type(code + b"\r")  # too late: it applies nothing
                window.pump(1.0)
                if idle is not None:  # the screen is held until an empty line
                    window.type(b"hello")
                    window.pump(1.2)
                    window.type(b"\r")
                    window.pump(1.7)
                    window.type(b"\r")
                    self.assertEqual(window.reply(number), "declined")
                    self.assertNotIn(b"GOT:hello", bytes(window.output))
                self.assertEqual(window.applies(), [])

    def test_pasted_input_applies_nothing(self):
        window = _Window(self)
        window.press_a_key()
        number = window.request()
        code = window.to_the_code()
        # The right code, but pasted: the screen ends and takes nothing from it.
        window.type(b"\x1b[200~" + code + b"\x1b[201~\r")
        window.expect(b"Factory closed:")
        window.pump(1.2)
        window.type(b"\r")
        self.assertEqual(window.reply(number), "declined")
        self.assertEqual(window.applies(), [])

        window.pump(2.0)  # the pause after a refusal
        window.press_a_key()
        number = window.request()
        window.read_until(FLAGS)
        # A pasted block of answers answers the one prompt on screen.
        window.type(b"yes\ryes\ryes\r" + code + b"\r")
        window.prompt(FINDINGS, MORE, CONTINUE)
        window.pump(1)
        self.assertEqual(window.applies(), [])
        window.type(b"\x03")  # Ctrl-C leaves at once
        self.assertEqual(window.reply(number), "declined")
        self.assertEqual(window.applies(), [])

    def test_a_forged_request_draws_nothing(self):
        window = _Window(self, input_seconds=1.0)
        window.press_a_key()
        for expected, request in (
            ("head-mismatch", {"head": "c" * 40}),
            ("unavailable", {"generation": "9" * 32}),
            ("invalid", {"ack_flags": True, "ack_findings": True}),
            (
                "invalid",
                {
                    "action": "orch_apply",
                    "ack_flags": True,
                    "ack_findings": True,
                },
            ),
        ):
            with self.subTest(expected=expected, request=request):
                if "head" in request:
                    payload = {"run_id": window.run["run_id"], **request}
                    number = window.request(payload=payload)
                else:
                    number = window.request(**request)
                self.assertEqual(window.reply(number), expected)
        # With nobody at the keyboard, the screen is not drawn at all.
        window.pump(1.5)
        number = window.request()
        self.assertEqual(window.reply(number), "confirm-unavailable")
        self.assertEqual(window.shown(), 0)
        self.assertEqual(window.applies(), [])

    def test_one_at_a_time_then_paused_then_off(self):
        window = _Window(self, pause=2.0)
        window.press_a_key()
        first = window.request()
        window.prompt(READ)
        # A second request while one is on screen.
        second = window.request()
        self.assertEqual(window.reply(second), "confirm-unavailable")
        self.assertEqual(window.shown(), 1)
        for refusal in (1, 2, 3):
            window.type(b"q\r")
            self.assertEqual(window.reply(first), "declined")
            window.press_a_key()
            again = window.request()
            expected = "confirm-off" if refusal == 3 else "confirm-paused"
            self.assertEqual(window.reply(again), expected)
            self.assertEqual(window.shown(), refusal)
            if refusal == 3:
                break
            window.pump(2.0)
            window.press_a_key()
            first = window.request()
            window.prompt(READ)
        window.pump(2.5)  # longer than the pause
        window.press_a_key()
        self.assertEqual(window.reply(window.request()), "confirm-off")
        self.assertEqual(window.shown(), 3)
        self.assertEqual(window.applies(), [])


if __name__ == "__main__":
    unittest.main()
