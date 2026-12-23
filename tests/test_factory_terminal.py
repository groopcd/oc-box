import os
from contextlib import contextmanager
from pathlib import Path
import re
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import factory_terminal as menu


WORKSPACE = "1" * 32
GENERATION = "2" * 32
BASE, HEAD = "3" * 40, "4" * 40
RUN = "F-" + "5" * 16
CALLER = "ses_native_root"
CONNECTION = {"url": "http://127.0.0.1:1234", "password": "synthetic-only"}
MODELS = {"coder": "synthetic/coder", "reviewer": "synthetic/reviewer"}
CATALOG = [
    {"model": "synthetic/new", "label": "New model", "variants": ["high"]},
    {"model": MODELS["reviewer"], "label": "Reviewer model", "variants": []},
]


class ModelPickerTests(unittest.TestCase):
    CATALOG = [
        {
            "model": f"p/m{number:02}",
            "label": f"Model {number}",
            "variants": ["low", "high"] if number % 2 else [],
        }
        for number in range(1, 46)
    ]

    def pick(self, *replies, default="", size=(80, 24), catalog=CATALOG):
        replies, self.screens, self.prompts = list(replies), [], []

        def ask(prompt, **options):
            self.prompts.append((prompt, options.get("paging", False)))
            return replies.pop(0) if replies else None

        chosen = menu._pick_models(
            ask,
            self.screens.append,
            catalog,
            ("planner",),
            default=default,
            size=lambda: size,
        )
        self.assertEqual(replies, [], "unused replies")
        return chosen and chosen["planner"]

    def rows(self, screen):
        return [int(line.split(".")[0]) for line in screen.split("\n")[1:] if line]

    def test_long_lists_turn_pages_and_numbers_count_through_them(self):
        up, down = menu._PAGE_UP, menu._PAGE_DOWN
        chosen = self.pick("n", down, down, up, "p", "3", "high", "")
        self.assertEqual(chosen, "p/m03#high")
        pages = [self.rows(screen) for screen in self.screens[:-1]]
        self.assertEqual(
            [(page[0], page[-1]) for page in pages],
            [(1, 20), (21, 40), (41, 45), (41, 45), (21, 40), (1, 20)],
        )
        self.assertIn("45 models · page 1 of 3", self.screens[0])
        self.assertTrue(self.prompts[0][1])
        self.assertIn("PgDn/n next · PgUp/p back", self.prompts[0][0])

    def test_variants_follow_the_model_and_can_be_left(self):
        self.assertEqual(self.pick("1", "", ""), "p/m01")
        self.assertIn("Variant of p/m01\n  1. low\n  2. high\n", self.screens[1])
        self.assertEqual(self.pick("2", ""), "p/m02")  # it has none
        self.assertEqual(self.pick("1", "b", "3", "2", ""), "p/m03#high")
        self.assertEqual(self.pick("p/m05", "low", ""), "p/m05#low")
        self.assertEqual(self.pick("1", "max", "1", ""), "p/m01#low")
        self.assertIn("That is not a variant of p/m01", self.screens[2])
        self.assertIsNone(self.pick("1", None))

    def test_search_full_names_and_the_kept_default(self):
        self.assertEqual(self.pick("model 4", "*", "model 4", "2", ""), "p/m40")
        self.assertIn("7 models matching model 4", self.screens[1])
        self.assertIn("45 models", self.screens[2])
        self.assertEqual(self.pick("p/m05#low", ""), "p/m05#low")
        self.assertEqual(self.pick("p/m05#max", None), None)
        self.assertIn("none match p/m05#max", self.screens[1])
        self.assertEqual(self.pick("", "", default="p/m05#high"), "p/m05#high")
        self.assertIsNone(self.pick("", default="p/m02#high"))

    def test_a_small_terminal_shows_fewer_rows_a_page(self):
        self.assertIsNone(self.pick(None, size=(40, 12)))
        screen = self.screens[0]
        shown = [*screen.rstrip("\n").split("\n"), self.prompts[0][0]]
        self.assertLessEqual(sum(1 + (len(line) - 1) // 40 for line in shown), 12)
        self.assertGreater(len(self.rows(screen)), 2)
        self.assertIsNone(self.pick(None, size=(80, 24), catalog=self.CATALOG[:20]))
        self.assertFalse(self.prompts[0][1])
        self.assertEqual(len(self.rows(self.screens[0])), 20)


class FactoryTerminalTests(unittest.TestCase):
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
        ):
            view = {**self.snapshot, "runs": [{"id": RUN, "state": state}]}

            def orch(workspace, action, payload=None, **options):
                if action == "orch_shutdown" and refusal:
                    raise menu.factory_client.FactoryError(refusal)
                return {
                    "generation": GENERATION,
                    "runs": [{"state": value} for value in agents],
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

    def use_menu(
        self,
        replies,
        *,
        owner_pid=os.getpid(),
        before_admit=None,
        finding="Synthetic finding.",
        views=None,
    ):
        terminal = self.terminal = Mock()
        terminal.line.side_effect = replies
        terminal.size.return_value = (80, 24)

        @contextmanager
        def attach(*args, **kwargs):
            yield SimpleNamespace(peer_pid=owner_pid, connection=CONNECTION.copy())

        @contextmanager
        def native(*args):
            yield SimpleNamespace(
                capture=lambda *_: (BASE, HEAD, "private synthetic diff")
            )

        with (
            patch.object(menu.workspace_service, "_attach_control", attach),
            patch.object(
                menu.factory_mcp, "_native_source", return_value="fixed helper"
            ),
            patch.object(menu.factory_mcp, "_native_root", return_value=True),
            patch.object(menu.factory_native, "NativeReview", native),
            patch.object(
                menu.factory_client,
                "snapshot",
                side_effect=views or [self.snapshot, before_admit or self.snapshot],
            ),
            patch.object(
                menu.factory_client,
                "start_review_workflow",
                return_value={"run_id": RUN},
            ) as start,
            patch.object(
                menu.factory_client,
                "read_findings",
                return_value={"text": finding, "truncated": False},
            ) as findings,
            patch.object(
                menu.factory_client, "read_models", return_value={"models": CATALOG}
            ),
            patch.object(menu.secrets, "token_hex", return_value="1b2c3d"),
        ):
            menu.open_menu(
                self.box,
                self.path,
                self.data,
                self.owner,
                CALLER,
                terminal,
                deadline=monotonic() + 10,
                cancelled=lambda: False,
            )
        written = "".join(call.args[0] for call in terminal.write.call_args_list)
        written += "".join(
            call.kwargs["prompt"] for call in terminal.line.call_args_list
        )
        self.assertNotIn(CONNECTION["password"], written)
        self.assertNotIn("private synthetic diff", written)
        return start, findings, written

    def test_only_exact_host_confirmation_admits_a_workflow(self):
        choices = [b"r\n", b"base\n", b"\n", b"1\n", b"\n", b"\n"]
        denied = (
            (b"\n", os.getpid(), None),
            (b"START 1b2c3d\n", os.getpid() + 1, None),
            (b"START 1b2c3d\n", os.getpid(), {**self.snapshot, "generation": "f" * 32}),
        )
        for answer, pid, latest in denied:
            with self.subTest(answer=answer, owner_pid=pid, latest=latest):
                start, _, _ = self.use_menu(
                    [*choices, answer, b"\n"], owner_pid=pid, before_admit=latest
                )
                start.assert_not_called()
        start, _, shown = self.use_menu([*choices, b"START 1b2c3d\n", b"\n"])
        self.assertIn(f"Base: {BASE}\nHead: {HEAD}\n", shown)
        self.assertIn(f"Factory review queued: {RUN}", shown)
        start.assert_called_once()
        self.assertEqual(start.call_args.args, (WORKSPACE,))
        self.assertEqual(
            {
                key: value
                for key, value in start.call_args.kwargs.items()
                if key != "request_key"
            },
            {
                "base": BASE,
                "head": HEAD,
                "source": "terminal",
                "coder": "synthetic/new",
                "reviewer": "synthetic/new",
                "state_root": "/synthetic/state",
                "expected_generation": GENERATION,
            },
        )
        self.assertTrue(
            start.call_args.kwargs["request_key"].startswith(GENERATION + ".")
        )

    def test_a_coordinator_left_by_an_earlier_window_is_named(self):
        why = menu.factory_client.FactoryError("owner-gone")
        start = [b"r\n", b"base\n", b"\n", b"1\n", b"\n", b"\n", b"START 1b2c3d\n"]
        start.append(b"\n")
        for replies, views, older in (
            (start, [self.snapshot, None], False),
            ([b"v\n", b"1\n", b"\n"], [self.snapshot, None], False),
            ([b"\n"], [None], True),  # an older coordinator, refusing from the start
        ):
            running = {"return_value": False}
            if older:
                code = menu.factory_client.FactoryError("orch-unsupported")
                running = {"side_effect": code}
            with (
                self.subTest(replies=replies[0]),
                patch.object(menu.factory_orch_daemon, "running", **running),
                patch.object(menu.factory_client, "why_unavailable", return_value=why),
            ):
                started, _, shown = self.use_menu(replies, views=views)
                self.assertIn(str(why), shown)
                started.assert_not_called()

    def test_a_menu_that_cannot_go_on_holds_the_terminal(self):
        # The user left it: nothing to say.
        self.use_menu([b"\n"])
        self.terminal.abandon.assert_not_called()
        with patch.object(menu, "_show_run", side_effect=ValueError("private")):
            _, _, shown = self.use_menu([b"v\n", b"1\n"])
        self.terminal.abandon.assert_called_once_with("error")
        self.assertNotIn("private", shown)

        def stopping(**_):
            self.owner.closing = True
            return b"\n"

        self.use_menu(stopping)
        self.terminal.abandon.assert_called_once_with("stopping")

    def test_reading_findings_cannot_admit_work(self):
        start, findings, shown = self.use_menu(
            [b"f\n", RUN.encode() + b"\n", b"coder\n", b"\n"]
        )
        start.assert_not_called()
        findings.assert_called_once_with(
            self.box, self.path, self.data, RUN, "coder", expected_generation=GENERATION
        )
        self.assertIn("Synthetic finding.", shown)

    def test_unprintable_model_text_is_shown_instead_of_closing_the_menu(self):
        _, _, shown = self.use_menu(
            [b"f\n", b"1\n", b"coder\n", b"\n"], finding="a\xa0b\u3000c\u202ed"
        )
        self.assertIn("a b c d", shown)

    def test_runs_are_chosen_by_number_and_changes_need_confirmation(self):
        with patch.object(menu.factory_client, "call") as call:
            self.use_menu([b"c\n", b"1\n", b"yes\n", b"\n"])
            _, _, refused = self.use_menu([b"c\n", b"1\n", b"y\n", b"\n"])
            _, _, missing = self.use_menu([b"c\n", b"2\n", b"\n"])
            self.use_menu([b"p\n", b"\n"])
            self.snapshot["paused"] = True
            _, _, resumed = self.use_menu([b"p\n", b"\n"])
        self.assertIn("Nothing was cancelled.", refused)
        self.assertIn("No run was selected.", missing)
        self.assertIn("queue paused", resumed)
        common = {
            "state_root": "/synthetic/state",
            "expected_generation": GENERATION,
        }
        self.assertEqual(
            [(item.args, item.kwargs) for item in call.call_args_list],
            [
                ((WORKSPACE, "cancel_run", {"run_id": RUN}), common),
                ((WORKSPACE, "pause_queue"), common),
                ((WORKSPACE, "resume_queue"), common),
            ],
        )

    def test_implementation_runs_name_their_reviewers_by_their_own_roles(self):
        view = {
            "runs": [
                {
                    "id": RUN,
                    "state": "running",
                    "workflow": menu.factory_client.IMPLEMENTATION_WORKFLOW,
                    "stages": [
                        {"id": "reviewer", "state": "complete"},
                        {"id": "independent_reviewer", "state": "running"},
                    ],
                }
            ]
        }
        shown = Mock()
        menu._show_run(view, RUN, shown)
        text = "".join(call.args[0] for call in shown.call_args_list)
        self.assertIn("Correctness reviewer: complete", text)
        self.assertIn("Independent regression reviewer: running", text)

    def test_implementation_inputs_require_the_exact_source_and_image(self):
        image = "sha256:" + "6" * 64
        values = [
            BASE,
            "file.py",
            image,
            "Synthetic goal.",
        ]
        self.assertEqual(
            menu._implementation_inputs(Mock(side_effect=values)),
            {
                "base": BASE,
                "path": "file.py",
                "image": image,
                "goal": "Synthetic goal.",
            },
        )
        self.assertIsNone(menu._implementation_inputs(Mock(return_value="HEAD")))

    def test_implementation_picker_accepts_mixed_and_shared_model_assignments(self):
        ask = Mock(
            side_effect=["new model", "1", "", "y", "", "2", "synthetic/new#high"]
        )
        roles = ("implementer", "reviewer", "independent_reviewer")
        self.assertEqual(
            menu._pick_models(ask, Mock(), CATALOG, roles),
            {
                "implementer": "synthetic/new",
                "reviewer": "synthetic/reviewer",
                "independent_reviewer": "synthetic/new#high",
            },
        )
