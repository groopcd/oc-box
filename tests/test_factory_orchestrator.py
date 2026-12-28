import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from oc_box import factory_client, factory_result, factory_sandbox
from oc_box import factory_orch_protocol as protocol
from fake_orchestrator import (
    BASE,
    HEAD,
    SCENARIOS,
    WORKSPACE,
    FakeOrchestrator,
    write_set,
)


START = {
    "base": "HEAD",
    "goal": "Add a summary command.\nKeep it short.",
    "approval": "ask",
    "permissions": "ask",
    "max_agents": 3,
    "planner_model": "example-a/sol",
    "builder_model": "example-a/sol",
    "reviewer_model": "example-b/sonnet#high",
    "source": "cli",
}
PLAN = {
    "version": 1,
    "title": "Add a summary",
    "summary": "Two tasks.",
    "tasks": [
        {"id": "t1", "name": "Command", "goal": "Add it.", "paths": ["src/"]},
        {"id": "t2", "name": "Tests", "goal": "Cover it.", "paths": []},
    ],
    "checks": [{"name": "Unit tests", "argv": ["python3", "-m", "pytest"]}],
}
RUN = "F-" + "0" * 16


def request_key(generation):
    return factory_client.new_review_request_key(generation)


class ProtocolTests(unittest.TestCase):
    def test_every_action_accepts_exactly_its_own_payload(self):
        run = {"run_id": RUN}
        agent = {**run, "agent_id": "t1"}
        good = {
            "orch_snapshot": {},
            "orch_alerts": {},
            "orch_run": run,
            "orch_models": {},
            "orch_diff": {**run, "offset": 0},
            "orch_output": {**run, "check": "Unit tests", "offset": 5},
            "orch_transcript": {**agent, "offset": 0},
            "orch_start": {**START, "request_key": request_key("2" * 32)},
            "orch_approve": {**run, "plan_revision": 1},
            "orch_revise": {**run, "plan_revision": 1, "comment": "One task."},
            "orch_answer": {**run, "request_id": "q1", "answer": "run", "message": ""},
            "orch_message": {**agent, "text": "line\nline"},
            "orch_stop_agent": agent,
            "orch_retry_agent": {**agent, "attempt": 2, "message": ""},
            "orch_fix": {**run, "head": HEAD, "round": 1, "message": ""},
            "orch_move": {**run, "head": HEAD, "round": 1},
            "orch_verify": {**run, "head": HEAD, "round": 1},
            "orch_stop": run,
            "orch_pause": run,
            "orch_resume": run,
            "orch_discard": run,
            "orch_recover": run,
            "orch_delete": run,
            "orch_clear": {"run_ids": [RUN]},
            "orch_apply": {
                **run,
                "head": HEAD,
                "ack_flags": False,
                "ack_findings": True,
            },
            "orch_shutdown": {},
            "orch_shot": {**run, "check": "page", "number": 2, "offset": 0},
        }
        self.assertEqual(set(good), set(protocol.ACTIONS))
        for action, payload in good.items():
            with self.subTest(action=action):
                self.assertTrue(protocol.valid_request(action, payload))
                self.assertFalse(
                    protocol.valid_request(action, {**payload, "extra": 1})
                )
                for key in payload:
                    partial = {k: v for k, v in payload.items() if k != key}
                    self.assertFalse(protocol.valid_request(action, partial))
                    self.assertFalse(
                        protocol.valid_request(action, {**payload, key: None})
                    )
        for run_ids in ([RUN, RUN], ["F-1"], RUN):
            self.assertFalse(protocol.valid_request("orch_clear", {"run_ids": run_ids}))
        for action in ("orch_other", "snapshot", None, ["orch_run"]):
            self.assertFalse(protocol.valid_request(action, {}))
        self.assertTrue(protocol.valid_request("orch_run", {**run, "extras": True}))
        self.assertFalse(protocol.valid_request("orch_run", {**run, "extras": False}))
        self.assertTrue(protocol.valid_request("orch_run", {**run, "writes": True}))
        for digest, valid in (("0" * 64, True), ("0" * 40, False), (None, False)):
            apply = {**good["orch_apply"], "write_set": digest}
            self.assertEqual(protocol.valid_request("orch_apply", apply), valid)
        self.assertTrue(protocol.valid_request("orch_run", {**run, "rounds": True}))
        self.assertFalse(protocol.valid_request("orch_run", {**run, "rounds": 1}))
        for number in (0, protocol.RUN_ROUNDS + 2, True):
            fix = {**good["orch_fix"], "round": number}
            self.assertFalse(protocol.valid_request("orch_fix", fix))
        for number, valid in ((0, True), (6, True), (7, False), (None, False)):
            apply = {**good["orch_apply"], "result_round": number}
            self.assertEqual(protocol.valid_request("orch_apply", apply), valid)
        for attempt in (1, protocol.ATTEMPTS + 1, True):
            retry = {**agent, "attempt": attempt, "message": ""}
            self.assertFalse(protocol.valid_request("orch_retry_agent", retry))
        # One model's entries may be asked for, so that none of its variants drop.
        self.assertTrue(protocol.valid_request("orch_models", {"model": "x/m"}))
        for payload in ({"model": "m"}, {"model": "x/m", "extra": 1}, {"other": 1}):
            self.assertFalse(protocol.valid_request("orch_models", payload))

    def test_usage_is_worded_as_about_so_much(self):
        for used, words in (
            ((1, 999), "1 request \u00b7 about 999 tokens"),
            ((12, 80_400), "12 requests \u00b7 about 80k tokens"),
            (
                (111, 713_000, 300, 8_000_000),
                "111 of 300 requests \u00b7 about 713k of 8M tokens",
            ),
            ((2, 999_700), "2 requests \u00b7 about 1M tokens"),
            ((2, 2_540_000), "2 requests \u00b7 about 2.5M tokens"),
        ):
            with self.subTest(used=used):
                self.assertEqual(protocol.usage_text(*used), words)

    def test_request_values_are_bounded_and_printable(self):
        start = {**START, "request_key": request_key("2" * 32)}

        def accepts(**changes):
            return protocol.valid_request("orch_start", {**start, **changes})

        self.assertTrue(accepts(goal="é" * 2000, base=BASE, max_agents=4))
        for changes in (
            {"goal": "é" * 2001},
            {"goal": " \n "},
            {"goal": "tab\there"},
            {"goal": "escape\x1b[2J"},
            {"goal": "bidi\u202e"},
            {"goal": "\udcff"},
            {"base": "main"},
            {"base": "a" * 39},
            {"max_agents": 0},
            {"max_agents": 5},
            {"max_agents": True},
            {"approval": "auto"},
            {"planner_model": "no-provider"},
            {"source": "web"},
            {"request_key": "2" * 32},
        ):
            with self.subTest(changes=changes):
                self.assertFalse(accepts(**changes))
        for request_id in ("q0", "1", "q1 ", "q" + "1" * 10):
            self.assertFalse(
                protocol.valid_request(
                    "orch_answer",
                    {
                        "run_id": RUN,
                        "request_id": request_id,
                        "answer": "once",
                        "message": "",
                    },
                )
            )

    def test_text_is_normalised_clipped_and_paged_on_character_boundaries(self):
        self.assertEqual(protocol.normalize("a\r\nb\rc\td\x1b"), "a\nb\nc    d")
        self.assertEqual(
            protocol.clip("a\nb\x07\udcff", 40),
            "a b\u27e6U+0007\u27e7\u27e6U+DCFF\u27e7",
        )
        self.assertEqual(protocol.clip("a\nb", 20, lines=True), "a\nb")
        cut = protocol.clip("é" * 100, 10)
        self.assertEqual(cut, "ééé\u2026")
        self.assertLessEqual(len(cut.encode()), 10)
        text = "aé€\n" * 30000
        parts, offset = [], 0
        while offset is not None:
            chunk, offset = protocol.page(text, offset)
            self.assertLessEqual(len(chunk.encode()), protocol.PAGE_BYTES)
            parts.append(chunk)
        self.assertEqual("".join(parts), text)
        self.assertGreater(len(parts), 1)
        entries = [
            {"seq": n, "kind": "reply", "text": "x" * 8000} for n in range(3, 20)
        ]
        seen, offset = [], 0
        while offset is not None:
            chosen, offset = protocol.page_entries(entries, offset)
            seen += chosen
        self.assertEqual(seen, entries)
        self.assertEqual(protocol.page_entries(entries, 19), (entries[-1:], None))

    def test_a_refused_plan_says_which_key_or_limit_was_broken(self):
        task, check = PLAN["tasks"][0], PLAN["checks"][0]

        def tasks(*changes):
            return {"tasks": [{**task, **change} for change in changes]}

        for change, told in (
            ({"title": "x" * 81}, "title must be one line of 1 to 80 bytes."),
            ({"summary": "x" * 401}, "summary must be text of at most 400 bytes."),
            ({"version": 2}, "version must be 1."),
            (tasks(*[{}] * 7), "tasks must be a list of 1 to 6 tasks."),
            (tasks({"goal": "x" * 1501}), "The goal of task 1 must be"),
            (tasks({"extra": 1}), "Task 1 needs exactly the keys"),
            (tasks({"id": "t9"}), "The id of task 1 must be t1 to t6."),
            (tasks({}, {}), "its own id and its own name"),
            ({"checks": [{**check, "argv": [""]}]}, "The argv of check 1 must be"),
            ({"checks": [{**check, "name": "x" * 33}]}, "The name of check 1"),
            (tasks({"paths": ["\u3164" * 40]}), "use plain text"),
        ):
            with self.subTest(told=told):
                reply = json.dumps({**PLAN, **change})
                self.assertIsNone(protocol.parse_plan(reply))
                self.assertIn(told, protocol.plan_problem(reply))
        for reply, told in (
            ("no plan", "no readable JSON object"),
            ('{"version": 1, "version": 1}', "no readable JSON object"),
            (json.dumps({"version": 1}), "needs exactly the keys version, title"),
        ):
            self.assertIn(told, protocol.plan_problem(reply))

    def test_what_could_hide_or_reorder_text_is_written_out(self):
        hidden = (
            "\u3164\u115f\uffa0"  # fillers: letters that draw nothing
            "\ufe0f\U000e0100\U000e0041"  # variation selectors, tag letters
            "\u200b\u202e\xad\xa0\u2800\x1b\r"
        )
        for char in hidden:
            for prose in (False, True):
                with self.subTest(char=ascii(char), prose=prose):
                    shown = protocol.visible(f"a{char}b", prose=prose, raw=True)
                    self.assertEqual(shown, f"a\u27e6U+{ord(char):04X}\u27e7b")
                    self.assertEqual(protocol.visible(shown, prose=prose), shown)
        # An escape never looks like the same letters typed.
        alike = ("\u202e", "\\u202e", "U+202E", "\u27e6U+202E\u27e7")
        self.assertEqual(
            len({protocol.visible(text, raw=True) for text in alike}), len(alike)
        )
        self.assertEqual(
            protocol.visible(alike[-1], raw=True), "\u27e6U+27E6\u27e7U+202E\u27e7"
        )
        self.assertEqual(protocol.visible("\\x1b \\u3164", raw=True), "\\x1b \\u3164")
        # Right-to-left letters and digits reorder a command; prose keeps them.
        for text in ("\u05d0\u05d1", "\u0645\u0631\u062d\u0628\u0627", "\u0661"):
            with self.subTest(text=ascii(text)):
                self.assertFalse(set(text) & set(protocol.visible(text)))
                self.assertEqual(protocol.visible(text, prose=True), text)
        plain = "caf\u00e9 cafe\u0301 \u6f22\u5b57 \u2705 $HOME\n-x"
        self.assertEqual(protocol.visible(plain), plain)
        self.assertEqual(protocol.visible("a\tb"), "a    b")

    def test_a_plan_must_fit_as_it_is_shown(self):
        task = PLAN["tasks"][0]
        hidden = {**PLAN, "tasks": [{**task, "paths": ["a\u3164b"]}]}
        plan = protocol.parse_plan(json.dumps(hidden))
        self.assertEqual(plan["tasks"][0]["paths"], ["a\u3164b"])  # runs as written
        self.assertEqual(
            protocol.shown_plan(plan)["tasks"][0]["paths"], ["a\u27e6U+3164\u27e7b"]
        )
        for long in (
            {**PLAN, "tasks": [{**task, "paths": ["\u3164" * 40]}]},
            {**PLAN, "checks": [{"name": "x", "argv": ["\u05d0" * 40]}]},
            {**PLAN, "title": "\u3164" * 20},
        ):
            self.assertIsNone(protocol.parse_plan(json.dumps(long)))

    def test_a_revision_gives_only_checks_that_fit(self):
        checks = [{"name": "Unit", "argv": ["python", "-m", "unittest"]}]
        for reply in (json.dumps({"checks": checks}), json.dumps(PLAN)):
            expected = json.loads(reply)["checks"]
            self.assertEqual(protocol.parse_checks(reply), expected)
        self.assertEqual(protocol.parse_checks('{"checks": []}'), [])
        for bad in (
            "no",
            json.dumps({"checks": checks, "extra": 1}),
            json.dumps({"checks": checks * 2}),
            json.dumps({"checks": [{**checks[0], "baseline": "passed"}]}),
            json.dumps({"checks": [{"name": "x", "argv": ["\u05d0" * 40]}]}),
        ):
            with self.subTest(bad=bad[:60]):
                self.assertIsNone(protocol.parse_checks(bad))

    def test_a_viewed_plan_may_say_how_its_checks_did_before(self):
        check = {"name": "Unit", "argv": ["true"]}
        view = {
            "revision": 1,
            "summary": "",
            "tasks": PLAN["tasks"],
            "prepare": [],
        }
        for tried in (check, {**check, "baseline": "failed"}):
            self.assertTrue(protocol._PLAN_VIEW({**view, "checks": [tried]}))
            self.assertEqual(
                protocol.shown_plan({**view, "checks": [tried]})["checks"], [tried]
            )
        for bad in ({**check, "baseline": "maybe"}, {**check, "exit": 1}):
            self.assertFalse(protocol._PLAN_VIEW({**view, "checks": [bad]}))
        # The planner cannot claim it itself.
        claimed = {**PLAN, "checks": [{**check, "baseline": "passed"}]}
        self.assertIsNone(protocol.parse_plan(json.dumps(claimed)))

    def test_a_viewed_plan_may_list_the_workspace_servers(self):
        view = {
            "revision": 1,
            "summary": "",
            "tasks": PLAN["tasks"],
            "checks": [],
            "prepare": [],
        }
        server = {"name": "a", "type": "local", "program": "npx", "variables": []}
        server["project"] = False
        setup = {"servers": [server], "left_out": ["MCP server b: no"], "more": 0}
        self.assertTrue(protocol._PLAN_VIEW(view))  # an older coordinator's
        self.assertTrue(protocol._PLAN_VIEW({**view, "setup": setup}))
        self.assertEqual(protocol.shown_plan({**view, "setup": setup})["setup"], setup)
        for bad in (
            {**setup, "more": -1},
            {**setup, "servers": [{**server, "command": "x"}]},
            {**setup, "servers": [{**server, "type": "stdio"}]},
            {**setup, "left_out": ["a\nb"]},
            None,
        ):
            self.assertFalse(protocol._PLAN_VIEW({**view, "setup": bad}), bad)
        # The planner cannot claim a list itself.
        self.assertIsNone(protocol.parse_plan(json.dumps({**PLAN, "setup": setup})))

    def test_a_viewed_check_may_give_the_command_it_replaced(self):
        check = {"name": "Unit", "argv": ["true"], "baseline": "passed"}
        view = {
            "revision": 1,
            "summary": "",
            "tasks": PLAN["tasks"],
            "prepare": [],
        }
        for marked in ({"replaced": ["make", "test"]}, {"restored": True}):
            self.assertTrue(
                protocol._PLAN_VIEW({**view, "checks": [{**check, **marked}]})
            )
        for bad in ({"replaced": []}, {"replaced": "x"}, {"restored": "yes"}):
            self.assertFalse(
                protocol._PLAN_VIEW({**view, "checks": [{**check, **bad}]})
            )
        # It is shown as strictly as the command that will run.
        hidden = {**check, "replaced": ["rm\u202e"]}
        [shown] = protocol.shown_plan({**view, "checks": [hidden]})["checks"]
        self.assertNotIn("\u202e", shown["replaced"][0])
        for marked in ({"replaced": ["true"]}, {"restored": True}):
            claimed = {**PLAN, "checks": [{"name": "U", "argv": ["a"], **marked}]}
            self.assertIsNone(protocol.parse_plan(json.dumps(claimed)))

    def test_the_plan_is_the_last_json_block_or_the_whole_reply(self):
        expected = {key: PLAN[key] for key in PLAN if key != "version"}
        block = f"```json\n{json.dumps(PLAN, indent=2)}\n```"
        for reply in (
            json.dumps(PLAN),
            f"Here is the plan.\n\n{block}\n\nDone.",
            f'```json\n{{"draft": true}}\n```\nBetter:\n{block}',
        ):
            with self.subTest(reply=reply[:20]):
                self.assertEqual(protocol.parse_plan(reply), expected)

        def changed(**fields):
            return json.dumps({**PLAN, **fields})

        def task(**fields):
            return changed(tasks=[{**PLAN["tasks"][0], **fields}])

        first = PLAN["tasks"][0]
        for name, reply in {
            "not json": "no plan",
            "later broken block": block + "\n```json\n{\n```",
            "duplicate key": json.dumps(PLAN)[:-1] + ',"version":1}',
            "unknown key": changed(extra=1),
            "version": changed(version=True),
            "title": changed(title="x" * 81),
            "summary": changed(summary="x" * 401),
            "no tasks": changed(tasks=[]),
            "seven tasks": changed(
                tasks=[{**first, "id": f"t{n}", "name": str(n)} for n in range(1, 8)]
            ),
            "task id": task(id="t7"),
            "name": task(name="x" * 33),
            "goal": task(goal="x" * 1501),
            "control": task(goal="bell\x07"),
            "paths": task(paths=["a", "a"]),
            "long path": task(paths=["x" * 201]),
            "duplicate id": changed(tasks=[first, {**first, "name": "Other"}]),
            "duplicate name": changed(tasks=[first, {**first, "id": "t2"}]),
            "five checks": changed(
                checks=[{"name": str(n), "argv": ["x"]} for n in range(5)]
            ),
            "duplicate check": changed(checks=PLAN["checks"] * 2),
            "empty argv": changed(checks=[{"name": "c", "argv": []}]),
            "empty command": changed(checks=[{"name": "c", "argv": [""]}]),
            "argument": changed(checks=[{"name": "c", "argv": ["a\nb"]}]),
            "huge": " " * protocol.PLAN_REPLY_BYTES + json.dumps(PLAN),
        }.items():
            with self.subTest(name):
                self.assertIsNone(protocol.parse_plan(reply))

    def test_notes_have_closed_targets_kinds_and_size(self):
        self.assertTrue(protocol.valid_note("all", "interface", "x" * 500))
        for arguments in (
            ("t7", "finding", "x"),
            ("planner", "finding", "x"),
            ("t1", "message", "x"),
            ("t1", "finding", "x" * 501),
            ("t1", "finding", " "),
        ):
            self.assertFalse(protocol.valid_note(*arguments))

    def test_shared_sets_match_their_sources(self):
        self.assertEqual(set(protocol.UNAVAILABLE), set(factory_sandbox.REASONS))
        self.assertEqual(set(protocol.REASON_TEXT), set(protocol.REASONS))
        self.assertEqual(set(protocol.WARNING_TEXT), set(protocol.WARNINGS))
        self.assertEqual(set(protocol.BLOCKER_TEXT), set(protocol.APPLY_BLOCKERS))
        self.assertEqual(set(protocol.NEEDS_TEXT), set(protocol.APPLY_NEEDS))
        flagged = {
            category
            for mode, path in (
                ("120000", ".husky/x"),
                ("160000", ".github/x"),
                ("100755", "opencode.json"),
                ("100644", ".vscode/setup.py"),
                ("100644", "a.sh"),
            )
            for category in factory_result.categories(mode, path)
        }
        # The describe step adds these itself.
        flagged |= {"ignore-rules", "not-shown", "ignored", "required-check"}
        self.assertEqual(flagged, set(protocol.FLAG_CATEGORIES))
        for code in (
            "orch-unsupported orch-limit orch-models plan-changed request-gone "
            "agent-finished not-stoppable not-appliable workspace-stopped "
            "owner-required ack-required invalid not-found unavailable unverified "
            "receipt-expired request-conflict digest-mismatch storage head-mismatch "
            "shutdown-active shutdown-ready results-loading"
        ).split():
            self.assertEqual(factory_client.FactoryError(code).code, code)
        for action in protocol.ACTIONS:
            self.assertEqual(
                factory_client.reply_limit(action),
                256 * 1024 if action in protocol.LARGE_ACTIONS else 64 * 1024,
            )


class FakeCase(unittest.TestCase):
    def serve(self, scenario, fake_class=FakeOrchestrator):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.fake = fake_class(self.root, WORKSPACE, scenario)
        self.fake.start()
        self.addCleanup(self.fake.close)
        return self.fake

    def call(self, action, **payload):
        write = action in protocol.WRITE_ACTIONS
        return factory_client.orch(
            WORKSPACE,
            action,
            payload,
            state_root=self.root,
            generation=self.fake.generation if write else None,
        )

    def refused(self, code, action, **payload):
        with self.assertRaises(factory_client.FactoryError) as raised:
            self.call(action, **payload)
        self.assertEqual(raised.exception.code, code)

    def view(self, run_id):
        return self.call("orch_run", run_id=run_id)["run"]

    def start(self, **changes):
        payload = {**START, "request_key": request_key(self.fake.generation)}
        return self.call("orch_start", **{**payload, **changes})["run_id"]

    def read_pages(self, action, **payload):
        offset, chunks = 0, []
        while offset is not None:
            reply = self.call(action, **payload, offset=offset)
            chunks.append(reply.get("text", reply.get("entries")))
            offset = reply["next"]
        return chunks


class FakeOrchestratorTests(FakeCase):
    def test_every_scenario_serves_only_valid_replies(self):
        # factory_client.orch validates each reply.
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario):
                fake = self.serve(scenario)
                snapshot = self.call("orch_snapshot")
                self.assertEqual([r["id"] for r in snapshot["runs"]], fake.run_ids)
                self.call("orch_models")
                for run_id in fake.run_ids:
                    run = self.view(run_id)
                    for agent in run["agents"]:
                        self.read_pages(
                            "orch_transcript", run_id=run_id, agent_id=agent["id"]
                        )
                    if run["result"] is not None:
                        self.call("orch_diff", run_id=run_id, offset=0)
                    for check in fake._find(run_id).outputs:
                        self.read_pages("orch_output", run_id=run_id, check=check)
                basic = factory_client.snapshot(WORKSPACE, state_root=self.root)
                self.assertIn(protocol.CAPABILITY, basic["capabilities"])
                self.assertEqual(basic["generation"], fake.generation)
                fake.close()

    def test_the_mockup_has_five_runs_two_questions_and_three_notes(self):
        self.serve("mockup")
        snapshot = self.call("orch_snapshot")
        self.assertEqual(
            [(row["title"], row["state"], row["group"]) for row in snapshot["runs"]],
            [
                ("Add a workspace summary command", "building", "needs_you"),
                ("Config loader tidy-up", "ready", "needs_you"),
                ("Flaky import test", "building", "working"),
                ("CLI docs refresh", "applied", "done"),
                ("Import cleanup", "failed", "failed"),
            ],
        )
        self.assertEqual(snapshot["attention"], 2)
        self.assertEqual(snapshot["slots"], {"used": 3, "total": 4})
        run = self.view(snapshot["runs"][0]["id"])
        self.assertEqual(
            [request["kind"] for request in run["requests"]],
            ["permission", "network"],
        )
        self.assertEqual(run["attention"], 2)
        self.assertEqual(len(run["notes"]), 3)

    def test_a_started_run_goes_from_plan_to_applied(self):
        fake = self.serve("unavailable")
        fake.available, fake.unavailable = True, None
        run_id = self.start()
        self.assertEqual(self.view(run_id)["base"], "HEAD")
        fake.advance()
        run = self.view(run_id)
        self.assertEqual((run["state"], run["base"]), ("awaiting_plan", BASE))
        self.refused("plan-changed", "orch_approve", run_id=run_id, plan_revision=2)
        self.refused("not-appliable", "orch_apply", **self.apply_args(run_id))
        self.assertEqual(
            self.call("orch_approve", run_id=run_id, plan_revision=1), {"ok": True}
        )
        for state in ("building", "combining", "verifying", "ready"):
            fake.advance()
            self.assertEqual(self.view(run_id)["state"], state)
        self.refused(
            "head-mismatch",
            "orch_apply",
            **{**self.apply_args(run_id), "head": "c" * 40},
        )
        self.call("orch_apply", **self.apply_args(run_id))
        self.assertEqual(self.view(run_id)["state"], "applying")
        fake.advance()
        self.assertEqual(self.view(run_id)["state"], "applied")
        self.assertEqual(
            [action.removeprefix("orch_") for action, _ in fake.calls],
            ["start", "approve", "apply", "approve", "apply", "apply"],
        )

    @staticmethod
    def apply_args(run_id, **changes):
        return {
            "run_id": run_id,
            "head": HEAD,
            "write_set": write_set(HEAD),
            "ack_flags": False,
            "ack_findings": False,
            **changes,
        }

    def test_start_is_idempotent_and_refused_with_the_designed_codes(self):
        fake = self.serve("plan")
        key = request_key(fake.generation)
        run_id = self.start(request_key=key, approval="start")
        self.assertEqual(self.start(request_key=key, approval="start"), run_id)
        self.refused("request-conflict", "orch_start", **{**START, "request_key": key})
        other = request_key("3" * 32)
        self.refused("receipt-expired", "orch_start", **{**START, "request_key": other})
        fresh = {**START, "request_key": request_key(fake.generation)}
        self.refused(
            "orch-models",
            "orch_start",
            **{**fresh, "builder_model": "github-copilot/sonnet"},
        )
        fake.owner = False
        self.refused("owner-required", "orch_start", **fresh)
        fake.owner = True
        self.start()
        self.start()
        self.refused("orch-limit", "orch_start", **fresh)
        fake.advance(run_id)
        self.assertEqual(self.view(run_id)["state"], "preparing")
        fake = self.serve("unavailable")
        self.assertEqual(self.call("orch_snapshot")["unavailable"], "kernel")
        self.refused(
            "unavailable",
            "orch_start",
            **{**START, "request_key": request_key(fake.generation)},
        )

    def test_answers_messages_and_controls_change_the_run(self):
        fake = self.serve("mockup")
        summary, tidy = fake.run_ids[:2]

        def answer(request_id, choice):
            return self.call(
                "orch_answer",
                run_id=summary,
                request_id=request_id,
                answer=choice,
                message="",
            )

        fake.advance()  # a run with questions does not move
        self.assertEqual(self.view(summary)["state"], "building")
        answer("q1", "once")
        with self.assertRaises(factory_client.FactoryError) as gone:
            answer("q1", "deny")
        self.assertEqual(gone.exception.code, "request-gone")
        answer("q2", "run")
        run = self.view(summary)
        self.assertEqual((run["requests"], run["group"]), ([], "working"))
        self.call("orch_message", run_id=summary, agent_id="t2", text="Use pytest.")
        self.assertEqual(self.view(summary)["notes"][-1]["from"], "you")
        self.refused(
            "agent-finished",
            "orch_message",
            run_id=summary,
            agent_id="t3",
            text="hello",
        )
        self.call("orch_stop_agent", run_id=summary, agent_id="t2")
        self.assertEqual(self.view(summary)["warnings"], ["skipped"])
        self.call("orch_pause", run_id=summary)
        fake.advance(summary)
        self.assertTrue(self.view(summary)["paused"])
        self.assertEqual(self.view(summary)["state"], "building")
        self.call("orch_resume", run_id=summary)
        self.refused("not-stoppable", "orch_stop", run_id=tidy)
        self.refused("not-stoppable", "orch_discard", run_id=summary)
        self.refused("shutdown-active", "orch_shutdown")
        self.call("orch_stop", run_id=summary)
        self.assertEqual(self.view(summary)["state"], "stopped")
        self.call("orch_discard", run_id=tidy)
        self.assertIsNone(self.view(tidy)["result"])
        for run_id in fake.run_ids:
            if self.view(run_id)["state"] not in protocol.FINISHED_STATES:
                self.call("orch_stop", run_id=run_id)
        self.assertEqual(self.call("orch_shutdown"), {"ok": True})
        fake._thread.join(5)
        self.refused("unavailable", "orch_snapshot")

    def test_flags_and_objections_need_an_acknowledgement(self):
        fake = self.serve("ready")
        (run_id,) = fake.run_ids
        result = self.view(run_id)["result"]
        self.assertEqual(result["apply"]["needs"], ["flags", "findings"])
        args = {"run_id": run_id, "head": result["head"]}
        args["write_set"] = write_set(result["head"])
        for flags, findings in ((False, False), (True, False), (False, True)):
            self.refused(
                "ack-required",
                "orch_apply",
                **args,
                ack_flags=flags,
                ack_findings=findings,
            )
        self.call("orch_apply", **args, ack_flags=True, ack_findings=True)

    def test_maximum_sizes_are_trimmed_to_fit(self):
        fake = self.serve("limits")
        snapshot = self.call("orch_snapshot")
        self.assertEqual(len(snapshot["runs"]), protocol.KEPT_RUNS)
        largest = fake.run_ids[0]
        full = fake._find(largest).view
        run = self.view(largest)
        self.assertTrue(run["truncated"])
        wire = json.dumps(run, ensure_ascii=False, separators=(",", ":"))
        self.assertLessEqual(len(wire.encode()), protocol.LARGE_REPLY_LIMIT - 1024)
        self.assertGreater(protocol._size(full), protocol.LARGE_REPLY_LIMIT)
        self.assertEqual(run["plan"], full["plan"])
        self.assertEqual(run["requests"], full["requests"][: protocol.PENDING_REQUESTS])
        self.assertEqual(len(full["requests"]), protocol.PENDING_REQUESTS + 2)
        self.assertEqual(run["notes"], [])
        self.assertEqual(run["result"]["files_total"], protocol.FILES)
        models = self.call("orch_models")["models"]
        self.assertTrue(0 < len(models) <= protocol.MODELS)
        ready = fake.run_ids[1]
        self.assertGreater(len(self.read_pages("orch_diff", run_id=ready)), 1)
        self.assertGreater(
            len(self.read_pages("orch_transcript", run_id=largest, agent_id="t1")), 1
        )

    def test_trimming_takes_the_oldest_notes_first(self):
        fake = FakeOrchestrator("/unused", WORKSPACE, "limits")
        full = fake._find(fake.run_ids[0]).view
        small = {**full, "requests": [], "agents": full["agents"][:1]}
        fitted = protocol.fit_run({**small, "notes": full["notes"] * 4})
        self.assertLessEqual(len(fitted["notes"]), protocol.NOTES_SHOWN)
        padding = {**full["notes"][-1], "text": "x" * 2000}
        small = {
            **small,
            "notes": [{**padding, "seq": n} for n in range(1, 31)],
        }
        limit = protocol.LARGE_REPLY_LIMIT - 1024
        over = protocol._size(small) - limit
        self.assertGreater(over, 0)
        fitted = protocol.fit_run(small)
        kept = [note["seq"] for note in fitted["notes"]]
        self.assertEqual(kept, list(range(31 - len(kept), 31)))
        self.assertTrue(0 < len(kept) < 30)
        self.assertEqual(fitted["result"], small["result"])
        self.assertEqual(len(small["notes"]), 30)  # the input is left alone

    def test_failures_generations_and_lost_replies(self):
        fake = self.serve("plan")
        (run_id,) = fake.run_ids
        fake.fail_next("workspace-stopped")
        self.call("orch_snapshot")  # reads do not use up the failure
        self.refused("workspace-stopped", "orch_pause", run_id=run_id)
        self.assertFalse(self.view(run_id)["paused"])
        fake.fail_next("storage", "orch_run")
        self.refused("storage", "orch_run", run_id=run_id)
        for generation in (None, "4" * 32):
            with self.assertRaises(factory_client.FactoryError) as raised:
                factory_client.orch(
                    WORKSPACE,
                    "orch_pause",
                    {"run_id": run_id},
                    state_root=self.root,
                    generation=generation,
                )
            self.assertEqual(
                raised.exception.code,
                "invalid" if generation is None else "unavailable",
            )
        before = len(fake.calls)
        self.refused("invalid", "orch_pause", run_id="F-1")
        self.assertEqual(len(fake.calls), before)

        key = request_key(fake.generation)
        fake.fail_next("unverified")
        self.refused("unverified", "orch_start", **{**START, "request_key": key})
        self.assertEqual(len(fake.run_ids), 2)
        self.assertEqual(self.start(request_key=key), fake.run_ids[0])

    def test_an_older_or_wrong_coordinator_is_reported(self):
        class Older(FakeOrchestrator):
            def _dispatch(self, action, payload, generation):
                if action != "snapshot":
                    raise factory_client.FactoryError("invalid")
                # From before the orchestrator, with a run list that needs the
                # larger reply limit of a snapshot.
                return {
                    "workspace_id": self.workspace_id,
                    "generation": self.generation,
                    "ready": True,
                    "paused": False,
                    "capabilities": ["start_review"],
                    "workflows": [{"id": "diff-review"}],
                    "runs": [{"label": "x" * 70_000}],
                }

        self.serve("plan", Older)
        self.refused("orch-unsupported", "orch_snapshot")

        class Wrong(FakeOrchestrator):
            def _orch_snapshot(self):
                return {**super()._orch_snapshot(), "extra": True}

        self.serve("plan", Wrong)
        self.refused("unverified", "orch_snapshot")
        self.fake.close()
        self.refused("unavailable", "orch_snapshot")

    def test_it_runs_as_a_script(self):
        with tempfile.TemporaryDirectory() as root:
            script = Path(__file__).with_name("fake_orchestrator.py")
            process = subprocess.Popen(
                [sys.executable, "-B", str(script), "--state-root", root],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                self.assertTrue(process.stdout.readline().startswith("ready "))
                view = factory_client.orch(WORKSPACE, "orch_snapshot", state_root=root)
                self.assertEqual(len(view["runs"]), 5)
            finally:
                process.terminate()
                process.wait(10)
                process.stdout.close()


if __name__ == "__main__":
    unittest.main()
