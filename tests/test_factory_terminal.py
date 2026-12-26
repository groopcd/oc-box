from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import factory_orch_protocol
from oc_box import factory_terminal as menu


WORKSPACE = "1" * 32
GENERATION = "2" * 32
RUN = "F-" + "5" * 16
CONNECTION = {"url": "http://127.0.0.1:1234", "password": "synthetic-only"}
MODELS = {"coder": "synthetic/coder", "reviewer": "synthetic/reviewer"}


class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.box = SimpleNamespace(
            BoxError=RuntimeError, state_root=lambda: "/synthetic/state"
        )
        self.path = Path("workspace.json")
        self.data = {"id": WORKSPACE}
        self.owner = SimpleNamespace(
            ready=True, closing=False, connection=CONNECTION.copy()
        )
        self.snapshot = {
            "generation": GENERATION,
            "capabilities": ["start_workflow", "model_catalog"],
            "runs": [{"id": RUN, "state": "complete"}],
            "workflows": [{"id": "diff-review", "models": MODELS}],
        }

    def test_owner_starts_and_releases_only_its_own_coordinator(self):
        for running in (True, False):
            with (
                self.subTest(running=running),
                patch.object(menu.factory_orch_daemon, "running", return_value=running),
                patch.object(menu.factory_orch_daemon, "ensure") as ensure,
                patch.object(
                    menu.factory_client, "snapshot", return_value=self.snapshot
                ),
                patch.object(
                    menu.factory_client,
                    "orch",
                    return_value={"generation": GENERATION, "runs": []},
                ) as orch,
            ):
                owner_menu = menu.OwnerMenu(self.box, self.path, self.data, self.owner)
                owner_menu.start()
                ensure.assert_not_called()  # nothing runs until the menu needs it
                owner_menu._ensure()
                owner_menu.close()
                owner_menu.close()
            self.assertEqual(ensure.call_count, int(not running))
            self.assertEqual(
                [call.args[1] for call in orch.call_args_list],
                # A window that did not start it only reads.
                ["orch_snapshot"] if running else ["orch_snapshot", "orch_shutdown"],
            )

    def test_owner_says_what_closing_does_to_unfinished_runs(self):
        stopping, stays, saved = "Stopping Factory", "stays open", "still wait"
        for state, refusal, agents, started, said in (
            ("running", None, (), True, [stopping]),
            ("complete", None, (), True, []),
            ("awaiting_approval", "shutdown-active", (), True, [stays]),
            ("complete", "shutdown-active", ("building",), True, []),
            ("complete", "shutdown-active", ("ready", "building"), True, [saved]),
            ("complete", "shutdown-ready", ("ready",), True, [saved]),
            ("running", "shutdown-ready", ("ready",), True, [saved, stopping]),
            # A window that did not start Factory may still be what stops it.
            ("complete", None, ("ready",), False, [saved]),
            ("complete", "shutdown-ready", ("kept",), True, ["keeps its work"]),
        ):
            view = {**self.snapshot, "runs": [{"id": RUN, "state": state}]}
            kept = {
                "state": "failed",
                "reason": "checks",
                "summary": "x" + factory_orch_protocol.KEPT_SUFFIX,
            }

            def orch(workspace, action, payload=None, **options):
                if action == "orch_shutdown" and refusal:
                    raise menu.factory_client.FactoryError(refusal)
                return {
                    "generation": GENERATION,
                    "runs": [
                        kept if value == "kept" else {"state": value}
                        for value in agents
                    ],
                }

            with (
                self.subTest(state=state, agents=agents, started=started),
                patch.object(
                    menu.factory_orch_daemon, "running", return_value=not started
                ),
                patch.object(menu.factory_orch_daemon, "ensure"),
                patch.object(menu.factory_client, "snapshot", return_value=view),
                patch.object(menu.factory_client, "orch", side_effect=orch),
                patch("builtins.print") as printed,
            ):
                owner_menu = menu.OwnerMenu(self.box, self.path, self.data, self.owner)
                owner_menu.start()
                owner_menu._ensure()
                owner_menu.close()
                owner_menu.close()
            lines = [call.args[0] for call in printed.call_args_list]
            self.assertEqual(len(lines), len(said), lines)
            for line, expected in zip(lines, said):
                self.assertIn(expected, line)
            if saved in said:
                self.assertIn("kept only while the workspace runs", lines[0])

    def test_owner_words_the_reminder_for_each_kind_of_waiting_run(self):
        ready = {"id": RUN, "state": "ready", "recoverable": False}
        unsure = {"id": "F-unsure", "state": "uncertain", "recoverable": True}
        blocked = {"id": "F-blocked", "state": "ready", "recoverable": True}
        for rows, discardable, stuck in (
            ([ready], True, []),
            ([unsure], False, ["F-unsure"]),
            ([blocked], False, ["F-blocked"]),
            ([blocked, unsure, ready], True, ["F-blocked", "F-unsure"]),
        ):
            reply = {"generation": GENERATION, "runs": rows}
            with (
                self.subTest(rows=[row["id"] for row in rows]),
                patch.object(menu.factory_client, "orch", return_value=reply),
                patch("builtins.print") as printed,
            ):
                menu.OwnerMenu(self.box, self.path, self.data, self.owner).close()
            text = "\n".join(call.args[0] for call in printed.call_args_list)
            self.assertEqual("apply or discard them" in text, discardable, text)
            self.assertEqual(
                re.findall(r"oc-box factory recover (\S+)", text), stuck, text
            )
            if stuck:  # said first: nothing else can be applied before it
                self.assertIn("Recover it", printed.call_args_list[0].args[0])

    def test_owner_checks_the_window_and_starts_nothing(self):
        owner_menu = menu.OwnerMenu(self.box, self.path, self.data, self.owner)
        with (
            patch.object(menu.factory_orch_daemon, "ensure") as ensure,
            patch.object(menu.factory_client, "orch") as orch,
        ):
            owner_menu.start()
            self.owner.ready = False
            with self.assertRaisesRegex(self.box.BoxError, "ready private workspace"):
                owner_menu.start()
        ensure.assert_not_called()
        orch.assert_not_called()

    def test_owner_leaves_an_older_coordinator_to_serve_the_workflows(self):
        owner_menu = menu.OwnerMenu(self.box, self.path, self.data, self.owner)
        with (
            patch.object(
                menu.factory_orch_daemon,
                "running",
                side_effect=menu.factory_client.FactoryError("orch-unsupported"),
            ),
            patch.object(menu.factory_orch_daemon, "ensure") as ensure,
        ):
            owner_menu.start()
        ensure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
