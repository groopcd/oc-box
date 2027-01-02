"""The apply confirmation's text and its handling of the coordinator, and the
window's release of the one it started. The Textual view shares the wrapping and
the command quoting."""

import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import factory_client, factory_orch_daemon, factory_terminal
from oc_box import factory_terminal_orch
from oc_box import factory_orch_protocol as protocol

try:
    from fake_orchestrator import FakeOrchestrator, WORKSPACE
except ImportError:
    from tests.fake_orchestrator import FakeOrchestrator, WORKSPACE


class TextTests(unittest.TestCase):
    def test_check_commands_are_quoted_to_be_read(self):
        for argv, shown in (
            (["pytest", "-k", "not slow"], "pytest -k 'not slow'"),
            (["A=b", "c=d"], "'A=b' c=d"),
            (["sh", "-c", "echo 'a b'"], "sh -c \"echo 'a b'\""),
            (["sh", "-c", "'$x' \"y\""], 'sh -c "\'\\$x\' \\"y\\""'),
            (["py", "-c", "print('\\u3164')"], "py -c \"print('\\u3164')\""),
            (["a", "", "it's\\"], "a '' \"it's\\\\\""),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(factory_terminal_orch.command_text(argv), shown)
                # A shell reads the same arguments back.
                read = subprocess.run(
                    ["sh", "-c", "printf '%s\\0' " + shown],
                    capture_output=True,
                    check=True,
                ).stdout
                self.assertEqual(read.decode().split("\0")[:-1], argv)
        # Run as it is shown, the first word is the command: here, a missing one.
        shown = factory_terminal_orch.command_text(["A=b"])
        run = subprocess.run(["sh", "-c", shown], capture_output=True)
        self.assertEqual(run.returncode, 127)

    def test_a_spent_budget_is_shown_in_the_runs_own_words(self):
        run = {
            "state": "failed",
            "reason": "budget",
            "paused": False,
            "summary": "The run used up its tokens.",
        }
        self.assertEqual(factory_terminal_orch.state_text(run, "(R)"), run["summary"])

    def test_long_lines_wrap_between_words(self):
        rows = factory_terminal_orch._rows
        self.assertEqual(
            rows("alpha beta gamma delta", 12),
            ["alpha beta ", "  \u21b3 gamma ", "  \u21b3 delta"],
        )
        # A word too long for any row is split, and nothing is dropped.
        line = "go /" + "a" * 30 + " now  and  then"
        split = rows(line, 12)
        self.assertEqual("".join(r.removeprefix("  \u21b3 ") for r in split), line)
        self.assertTrue(all(len(row) < 12 for row in split))
        # A diff is code: it breaks at the edge, as before.
        self.assertEqual(rows("+alpha beta gamma", 12, diff=True)[0], "+alpha beta")
        self.assertEqual(rows("+alpha betagamma", 12, diff=True)[0], "+alpha beta")

    def test_padding_cannot_put_text_at_the_start_of_a_row(self):
        forged = "Ready to review. Your checkout is unchanged until you apply."
        for text in ("x" + " " * 40 + forged, "x" + " " * 57 + forged):
            rows = factory_terminal_orch._rows(text, 40)
            self.assertTrue(all(len(row) < 40 for row in rows), rows)
            self.assertFalse([r for r in rows if r.startswith(("Ready", "y to"))])

    def test_wrapped_diff_lines_keep_their_sign(self):
        rows = factory_terminal_orch._rows("+" + "a" * 150, 40, diff=True)
        self.assertGreater(len(rows), 1)
        self.assertTrue(all(row.startswith("+") for row in rows), rows)


class ConfirmationTests(unittest.TestCase):
    """``confirm`` against the fake coordinator, every question answered."""

    @contextmanager
    def fake(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                FakeOrchestrator(root, WORKSPACE, "ready") as fake,
                patch.object(factory_orch_daemon, "ensure") as ensure,
            ):
                self.box = SimpleNamespace(state_root=lambda: root)
                fake.ensure = ensure
                yield fake

    def confirm(self, fake, *, checked=lambda: True, at_code=lambda: None):
        run = fake._runs[0].view
        run["result"]["apply"].update(allowed=True, needs=[], blockers=[])
        self.shown = []

        def ask(prompt, **options):
            if "APPLY " in prompt:
                self.code_prompt = prompt
                at_code()
                return "APPLY " + prompt.split("APPLY ")[1][:6]
            return ""

        return factory_terminal_orch.confirm(
            self.box,
            Path("workspace.json"),
            {"id": WORKSPACE},
            run["id"],
            run["result"]["head"],
            fake.generation,
            show=self.shown.append,
            ask=ask,
            size=lambda: (80, 24),
            clear=lambda: None,
            checked=checked,
        )

    def said(self):
        return " ".join("".join(self.shown).replace("\u21b3", " ").split())

    def applied(self, fake):
        return [payload for action, payload in fake.calls if action == "orch_apply"]

    def test_converted_line_endings_are_said_before_the_code(self):
        with self.fake() as fake:
            fake.line_endings = ["app.py"]
            said = []
            self.assertIs(
                self.confirm(fake, at_code=lambda: said.append(self.said())), True
            )
            self.assertIn(f"{protocol.CRLF_TEXT} app.py", said[0])

    def test_usage_and_dropped_tasks_are_said_before_the_code(self):
        with self.fake() as fake:
            run = fake._runs[0]
            fake.meter(run.view["id"])
            builder = next(a for a in run.view["agents"] if a["id"] == "t1")
            builder.update(state="stopped", group="failed")
            seen = []
            self.assertIs(
                self.confirm(fake, at_code=lambda: seen.append(self.said())), True
            )
            used = "Used: 12 of 300 requests \u00b7 about 80k of 8M tokens"
            self.assertIn(used, seen[0])
            self.assertIn(f"{protocol.DROPPED_TEXT} t1", seen[0])

    def test_a_fixed_result_is_confirmed_with_its_round_and_earlier_objections(self):
        with self.fake() as fake:
            view = fake._runs[0].view
            head = view["result"]["head"]
            fake._orch_fix(view["id"], head, 1, "")
            fake.end_round(view["id"])
            self.assertIs(self.confirm(fake), True)
            self.assertEqual(self.applied(fake)[0]["result_round"], 1)
            for text in (
                protocol.round_text("fix", 1, "adopted"),
                "On the first result:",
            ):
                self.assertIn(text, self.said())

    def test_an_untested_result_and_what_was_asked_are_said_before_the_code(self):
        with self.fake() as fake:
            view = fake._runs[0].view
            view["result"]["checks"] = []
            fake._orch_fix(view["id"], view["result"]["head"], 1, "Greet by name.")
            fake.end_round(view["id"])
            prompts = []
            self.assertIs(
                self.confirm(fake, at_code=lambda: prompts.append(self.said())), True
            )
            for text in (protocol.NOT_TESTED_TEXT, protocol.ASKED_TEXT, "by name."):
                self.assertIn(text, prompts[0])
            self.assertIn(protocol.NOT_TESTED_TEXT, self.code_prompt)

    def test_the_code_applies_after_making_sure_the_coordinator_runs(self):
        with self.fake() as fake:
            self.assertIs(self.confirm(fake), True)
            self.assertEqual(len(self.applied(fake)), 1)
            fake.ensure.assert_called()

    def test_replaced_checks_are_read_and_acknowledged(self):
        with self.fake() as fake:
            run = fake._runs[0].view
            run["result"]["checks"][0].update(replaced=["make", "test all"])
            run["result"]["apply"] = {
                "allowed": True,
                "needs": ["replaced"],
                "blockers": [],
            }
            self.shown, asked = [], []

            def ask(prompt, **options):
                asked.append((prompt, self.said()))
                if "APPLY " in prompt:
                    return "APPLY " + prompt.split("APPLY ")[1][:6]
                return "yes" if prompt.startswith("Type yes") else ""

            def decline(prompt, **options):
                asked.append((prompt, self.said()))
                return ""

            for answer, sent in (("", 0), ("yes", 1)):
                with self.subTest(answer=answer):
                    asked.clear()
                    self.shown.clear()
                    reply = factory_terminal_orch.confirm(
                        self.box,
                        Path("workspace.json"),
                        {"id": WORKSPACE},
                        run["id"],
                        run["result"]["head"],
                        fake.generation,
                        show=self.shown.append,
                        ask=ask if answer else decline,
                        size=lambda: (80, 24),
                        clear=lambda: None,
                        checked=lambda: True,
                    )
                    self.assertEqual(len(self.applied(fake)), sent)
                    prompt, before = next(x for x in asked if "replaced" in x[0])
                    self.assertIn("apply although the planner replaced", prompt)
                    self.assertIn(
                        f"{protocol.CHECK_REPLACED_TEXT}: make 'test all'", before
                    )
            self.assertIs(reply, True)
            self.assertIs(self.applied(fake)[0]["ack_replaced"], True)

    def test_an_unprotected_apply_is_warned_of_and_accepted_apart(self):
        with self.fake() as fake:
            fake.unprotected = True
            run = fake._runs[0].view
            run["result"]["apply"] = {"allowed": True, "needs": [], "blockers": []}
            self.shown, asked = [], []

            def ask(prompt, **options):
                asked.append((prompt, self.said()))
                if "APPLY " in prompt:
                    return "APPLY " + prompt.split("APPLY ")[1][:6]
                if prompt.startswith("Type yes"):
                    return self.answer
                return ""

            for self.answer, sent in (("y", 0), ("yes", 1)):
                with self.subTest(answer=self.answer):
                    asked.clear()
                    self.shown.clear()
                    factory_terminal_orch.confirm(
                        self.box,
                        Path("workspace.json"),
                        {"id": WORKSPACE},
                        run["id"],
                        run["result"]["head"],
                        fake.generation,
                        show=self.shown.append,
                        ask=ask,
                        size=lambda: (80, 24),
                        clear=lambda: None,
                        checked=lambda: True,
                    )
                    self.assertEqual(len(self.applied(fake)), sent)
                    prompt, before = next(x for x in asked if "protection" in x[0])
                    self.assertIn(
                        "apply without your computer's protection", prompt
                    )
                    words = " ".join(protocol.NEEDS_TEXT["unprotected"].split())
                    self.assertIn(words, before)
                    self.assertEqual(before.count(words), 1)
            self.assertIs(self.applied(fake)[0]["ack_unprotected"], True)

    def test_nothing_is_sent_once_the_owner_no_longer_verifies(self):
        with self.fake() as fake:
            self.assertEqual(self.confirm(fake, checked=lambda: False), "unavailable")
            self.assertEqual(fake.calls, [])

    def test_a_coordinator_that_restarted_meanwhile_is_sent_nothing(self):
        with self.fake() as fake:

            def restart():
                fake.generation = "f" * len(fake.generation)

            self.assertEqual(self.confirm(fake, at_code=restart), "orch-restarted")
            self.assertEqual(self.applied(fake), [])
            self.assertIn("so nothing was sent", self.said())

    def test_reading_goes_on_after_a_coordinator_exits(self):
        with self.fake() as fake:
            real, left = factory_client.orch, [True]

            def orch(*arguments, **options):
                if left and left.pop():
                    raise factory_client.FactoryError("unavailable")
                return real(*arguments, **options)

            with patch.object(factory_client, "orch", side_effect=orch):
                self.assertIs(self.confirm(fake), True)
            self.assertGreaterEqual(fake.ensure.call_count, 2)

    def test_an_unconfirmed_apply_says_so_and_is_not_sent_again(self):
        with self.fake() as fake:
            real, sent = factory_client.orch, []

            def orch(workspace, action, *arguments, **options):
                if action == "orch_apply":
                    sent.append(action)
                    raise factory_client.FactoryError("unverified")
                return real(workspace, action, *arguments, **options)

            with patch.object(factory_client, "orch", side_effect=orch):
                self.assertEqual(self.confirm(fake), "unverified")
            self.assertEqual(sent, ["orch_apply"])
            self.assertIn("Not confirmed", self.said())


class OwnerCloseTests(unittest.TestCase):
    def test_close_asks_the_coordinator_it_started_to_exit(self):
        for scenario, closed in (("unavailable", True), ("mockup", False)):
            with (
                self.subTest(scenario=scenario),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                box = SimpleNamespace(state_root=lambda: root, BoxError=RuntimeError)
                owner = SimpleNamespace(ready=True, closing=False)
                with FakeOrchestrator(root, WORKSPACE, scenario) as fake:
                    menu = factory_terminal.OwnerMenu(
                        box, None, {"id": WORKSPACE}, owner
                    )
                    menu.close()  # never started: nothing to release
                    menu.start()
                    menu._ensure()  # one already serves: it keeps its own lifecycle
                    menu.close()
                    self.assertEqual(fake.calls, [])
                    with (
                        patch.object(
                            factory_orch_daemon, "running", return_value=False
                        ),
                        patch.object(factory_orch_daemon, "ensure"),
                    ):
                        menu = factory_terminal.OwnerMenu(
                            box, None, {"id": WORKSPACE}, owner
                        )
                        menu.start()
                        menu._ensure()
                    menu.close()
                    self.assertEqual(fake.calls, [("orch_shutdown", {})])
                    self.assertEqual(fake.closed, closed)


if __name__ == "__main__":
    unittest.main()
