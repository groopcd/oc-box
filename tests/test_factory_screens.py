"""The Factory screens inside OpenCode: their Node tests, and that they say what
the coordinator, the host's confirmation and the command line say."""

import contextlib
import io
import json
import re
import shutil
import subprocess
import tempfile
import unicodedata
import unittest
from pathlib import Path
from types import SimpleNamespace

from oc_box import factory_alerts, factory_cli, factory_client, factory_orch
from oc_box import factory_sandbox
from oc_box import factory_terminal_orch, web_manager_orch
from oc_box import factory_orch_protocol as protocol
from oc_box import factory_text, factory_ui_gateway, factory_ui_relay, installation
from oc_box import ui_state

try:
    from fake_orchestrator import FakeOrchestrator, SCENARIOS, WORKSPACE
except ImportError:
    from tests.fake_orchestrator import FakeOrchestrator, SCENARIOS, WORKSPACE


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "oc_box"
RULES = PACKAGE / "factory_tui_rules.mjs"
NODE = shutil.which("node")


def node(body, value=None):
    """Run ``body`` with the rules imported as ``rules`` and ``input`` given."""
    script = (
        f"import * as rules from {json.dumps(RULES.as_uri())}\n"
        "const chunks = []\n"
        "for await (const chunk of process.stdin) chunks.push(chunk)\n"
        "const input = JSON.parse(Buffer.concat(chunks).toString() || 'null')\n" + body
    )
    result = subprocess.run(
        [NODE, "--input-type=module", "-e", script],
        input=json.dumps(value),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    return json.loads(result.stdout)


def runs():
    """Every run view the fake coordinator's scenarios have."""
    views = []
    for scenario in SCENARIOS:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with FakeOrchestrator(root, WORKSPACE, scenario):

                def read(action, payload=None):
                    return factory_client.orch(
                        WORKSPACE, action, payload, state_root=root
                    )

                views += [
                    read("orch_run", {"run_id": row["id"]})["run"]
                    for row in read("orch_snapshot")["runs"]
                ]
    return views


GROUPS = (
    ("needs_you", "Needs you"),
    ("working", "Working"),
    ("done", "Done"),
    ("failed", "Failed"),
)


def lines(text):
    return [line.rstrip() for line in text.split("\n") if line.strip()]


def requests():
    """A run with every shape a request takes."""
    base = {
        "id": "q1",
        "agent_id": "t1",
        "kind": "permission",
        "action": "shell",
        "resources": ["rm -rf build"],
        "patterns": ["rm *"],
        "host": "",
        "message": "",
        "held": True,
    }
    network = {
        **base,
        "kind": "network",
        "action": "network",
        "resources": [],
        "patterns": [],
        "host": "index.example.test",
        "message": protocol.NETWORK_WARNING,
    }
    package = {
        **base,
        "kind": "package",
        "action": "python",
        "resources": ["tabulate==0.9.0", "rich"],
        "patterns": [],
        "message": "For the table output",
    }
    shapes = [
        base,
        package,
        {**package, "action": "system", "resources": ["tree"]},
        {
            **package,
            "kind": "service",
            "action": "service",
            "resources": ["db.local:5432"],
        },
        {**base, "resources": ["echo a\nrm b", "ls"], "message": "Tidy the folder."},
        {**base, "action": "write", "resources": ["notes.txt"], "patterns": []},
        {**base, "message": protocol.HIDDEN_NOTICE},
        {**base, "message": protocol.HIDDEN_PATTERNS_NOTICE},
        {**base, "message": protocol.LONG_NOTICE},
        network,
        {**network, "held": False},
        {
            **base,
            "agent_id": "planner",
            "kind": "question",
            "action": "question",
            "resources": [],
            "patterns": [],
            "message": "Which port should it use?",
        },
    ]
    return {
        "agents": [{"id": "t1", "name": "Cache", "role": "builder"}],
        "requests": shapes,
    }


@unittest.skipUnless(NODE, "node required")
class ScreenRuleTests(unittest.TestCase):
    def test_node_tests(self):
        result = subprocess.run(
            [NODE, "--test", "tests/opencode_factory_screens.test.mjs"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(result.returncode, 0, result.stdout[-4000:])

    def test_rounds_from_a_saved_report_are_said_on_both_screens(self):
        run = next(view for view in runs() if view.get("result"))
        line = "Before the restart: Fix round 1 of 2: updated the result."
        added = {
            "from_report": True,
            "round_before": line,
            "asked": ["Greet by name."],
            "round_files": ["a.py"],
            "round_files_total": 1,
        }
        run = {**run, "round": None, "result": {**run["result"], **added}}
        result, screen = node(
            "console.log(JSON.stringify([rules.resultText(input), "
            "rules.runLines(input).map((row) => row.text)]))",
            run,
        )
        self.assertIn(line, screen)
        host = factory_terminal_orch._result_text(run)
        self.assertEqual([x for x in lines(host) if x not in lines(result)], [])
        for words in (line, "Greet by name.", "  a.py", protocol.FROM_REPORT_TEXT):
            self.assertIn(words, result)

    def test_wording_and_limits_are_the_hosts(self):
        names = (
            "REASON_TEXT WARNING_TEXT BLOCKER_TEXT NEEDS_TEXT FLAG_WORDS DECISIONS "
            "SANDBOX_TEXT STAGE_NAMES GROUPS FINISHED_STATES DETAILS_LOST_TEXT "
            "NETWORK_WARNING HIDDEN_NOTICE HIDDEN_PATTERNS_NOTICE LONG_NOTICE DIRECTORY "
            "ACTIVE_STATES GOAL_BYTES ANSWER_BYTES MESSAGE_BYTES BASELINE_TEXT "
            "KEPT_SUFFIX KEPT_TEXT REQUEST_WORDS REQUEST_WARNINGS SYSTEM_INSTALLS_TEXT "
            "CHECK_REPLACED_TEXT CHECK_RESTORED_TEXT CHECK_LOST_TEXT "
            "SERVERS_TITLE SERVERS_WARNING "
            "NO_SERVERS_TEXT RELAYED_TEXT LEFT_OUT_TITLE PROJECT_REMOTE_TEXT "
            "PROJECT_LOCAL_TEXT ATTEMPTS RETRY_WARNING DROPPED_TEXT ROUNDS FIX_SHORT "
            "UNVERIFIED_TEXT VERIFY_SHORT NOT_TESTED_TEXT ASKED_TEXT UNUSED_TEXT "
            "REPLIES_TEXT REVIEWER2_TEXT REVIEWER_WEB_TEXT REPORTS_KEPT_TEXT "
            "REQUIRED_TEXT REQUIRED_FAILS_TEXT CHECK_DROPPED_TEXT COMMENT_FORMAT "
            "PATH_BYTES COMMENTS COMMENT_BYTES PICKED PLAN_WAITS_TEXT FROM_REPORT_TEXT "
            "ALERTS ALERT_TITLE"
        ).split()
        got = node(
            "console.log(JSON.stringify(Object.fromEntries("
            "input.map((name) => [name, rules[name]]))))",
            names,
        )
        expected = {
            name: getattr(protocol, name, None)
            for name in names
            if hasattr(protocol, name)
        }
        expected.update(
            FLAG_WORDS=factory_terminal_orch.FLAG_WORDS,
            DECISIONS=factory_terminal_orch._DECISIONS,
            SANDBOX_TEXT=factory_sandbox.REASONS,
            STAGE_NAMES=factory_terminal_orch.STAGE_NAMES,
            GROUPS=GROUPS,
            DIRECTORY=factory_ui_relay.DIRECTORY,
            ACTIVE_STATES=factory_orch._ACTIVE,
            ALERTS=factory_alerts.TEXT,
            ALERT_TITLE=factory_alerts.TITLE,
        )
        self.assertEqual(set(expected), set(names))
        self.assertEqual(got, json.loads(json.dumps(expected)))

    def test_a_plan_words_the_workspace_servers_as_the_coordinator_does(self):
        remote = {"name": "docs", "type": "remote", "program": "", "variables": []}
        remote["project"] = False
        local = {**remote, "name": "s", "type": "local", "program": "npx"}
        keyed = {**local, "variables": ["A", "B"]}
        project = [{**server, "project": True} for server in (remote, keyed)]
        setups = [
            {"servers": [], "left_out": [], "more": 0},
            {"servers": [remote, local, keyed, *project], "left_out": [], "more": 3},
            {"servers": [], "left_out": ["MCP server x: no"], "more": 1},
        ]
        self.assertEqual(
            node("console.log(JSON.stringify(input.map(rules.setupSections)))", setups),
            json.loads(json.dumps([protocol.setup_sections(s) for s in setups])),
        )

    def test_the_results_screen_shows_every_line_the_confirmation_shows(self):
        views = runs()
        done = next(view for view in views if view.get("result"))
        dropped = [{"id": "t2", "name": "Two"}]
        views.append({**done, "result": {**done["result"], "dropped": dropped}})
        self.assertIn(protocol.DROPPED_TEXT, factory_terminal_orch._result_text(views[-1]))
        finding = {"path": "a.py", "line": 3, "text": "No test."}
        objection = {"agent_id": "r2", "decision": "changes-requested"}
        objection |= {"findings": [finding], "notes": "Add one."}
        rounds = {"earlier": [{"round": 0, "reviews": [objection]}]}
        rounds |= {"round_files": ["a.py"], "round_files_total": 3}
        rounds |= {"moved_from": "e" * 40, "asked": ["Greet by name."]}
        rounds |= {"checks": [], "unused_message": "Be brief."}
        comment = {"path": "a.py", "side": "old", "line": 4, "text": "Keep it."}
        rounds |= {"unused_comments": [comment]}
        rounds |= {"unused_findings": [{"agent_id": "r2", "number": 1}]}
        reply = {"agent_id": "t1", "name": "Cache", "text": "Done.\nAll of it."}
        rounds |= {"replies": [reply]}
        latest = {"number": 1, "fixes": 1, "kind": "fix", "outcome": "adopted"}
        latest["text"] = protocol.round_text("fix", 1, "adopted")
        views.append({**done, "round": latest, "result": {**done["result"], **rounds}})
        fixed = factory_terminal_orch._result_text(views[-1])
        moved = protocol.moved_text("e" * 40, done["base"])
        said = (protocol.NOT_TESTED_TEXT, protocol.ASKED_TEXT, "Greet by name.")
        said += (protocol.UNUSED_TEXT, "Be brief.", "a.py:old:4: Keep it.")
        said += ("Finding r2:1", protocol.REPLIES_TEXT, "t1 Cache", "All of it.")
        for text in (latest["text"], "On the first result:", "No test.", "2 more", moved, *said):
            self.assertIn(text, fixed)
        check = {"name": "unit", "argv": ["make"], "state": "passed", "exit": 0}
        check |= {"baseline": "failed", "required": True}
        views.append({**done, "result": {**done["result"], "checks": [check]}})
        self.assertIn(
            f"unit ({protocol.REQUIRED_TEXT}): passed",
            factory_terminal_orch._result_text(views[-1]),
        )
        screens = node(
            "console.log(JSON.stringify(input.map((run) => "
            "run.result && rules.resultText(run))))",
            views,
        )
        compared = 0
        for run, shown in zip(views, screens):
            if not run.get("result"):
                continue
            compared += 1
            with self.subTest(run=run.get("id")):
                text = factory_terminal_orch._result_text(run)
                self.assertEqual([x for x in lines(text) if x not in lines(shown)], [])
        self.assertTrue(compared)

    def test_replaced_checks_and_conflicts_read_the_same_everywhere(self):
        run = next(v for v in runs() if v.get("result") and v["state"] == "ready")
        check = {
            "name": "unit",
            "argv": ["python3", "-m", "unittest"],
            "state": "passed",
            "baseline": "passed",
            "exit": 0,
            "replaced": ["make", "test all"],
        }
        lost = {**check, "name": "lost", "argv": [], "replaced": []}
        result = {**run["result"], "checks": [check, lost], "conflicts": ["a.py"]}
        unresolved = {**result, "files": [], "files_total": 0}
        views = [
            {**run, "result": result},
            {**run, "state": "failed", "reason": "agent", "result": unresolved},
            {**run, "state": "combining", "result": unresolved},
        ]
        screens = node(
            "console.log(JSON.stringify(input.map(rules.resultText)))", views
        )
        words = ("resolved", "not resolved", "being resolved")
        for view, shown, word in zip(views, screens, words):
            self.assertEqual(protocol.conflict_outcome(view), word)
            self.assertIn(f"\nConflicts, {word}\n", shown)
            host = factory_terminal_orch._result_text(view)
            self.assertEqual([x for x in lines(host) if x not in lines(shown)], [])
            command_line = io.StringIO()
            with contextlib.redirect_stdout(command_line):
                factory_cli._print_result(protocol, view, view["result"])
            said = command_line.getvalue()
            self.assertIn(f"  Conflict {word}: a.py\n", said)
            self.assertIn("    The planner replaced: make 'test all'\n", said)
            studio = web_manager_orch._words(view)["conflicts"]
            self.assertEqual(studio, f"Conflicts, {word}")
        self.assertIn("    The planner replaced: make 'test all'\n", screens[0])
        self.assertIn("    Runs: python3 -m unittest\n", screens[0])
        self.assertIn(protocol.CHECK_LOST_TEXT, screens[0])

    def test_actions_are_offered_as_the_coordinator_decides(self):
        states = protocol.RUN_STATES
        runs_ = [
            {
                "state": state,
                "recoverable": recoverable,
                "result": result,
                "plan": {"revision": 1},
                "agents": [{"id": "t1", "role": role, "state": agent}],
            }
            for state in states
            for recoverable in (False, True)
            for result in (None, {})
            for role in protocol.ROLES
            for agent in protocol.AGENT_STATES
        ]
        runs_ += [
            {**run, "reason": "checks", "summary": summary}
            for run in runs_
            if run["state"] == "failed"
            for summary in ("x", f"x{protocol.KEPT_SUFFIX}")
        ]
        got = node(
            "console.log(JSON.stringify(input.map((run) => [rules.stoppable(run), "
            "rules.discardable(run), rules.removable(run), rules.approvable(run), "
            "rules.builders(run).length === 1])))",
            runs_,
        )
        stoppable = factory_orch.Orchestrator._unstoppable
        builder = factory_orch.Orchestrator._builder

        for run, offered in zip(runs_, got):
            view = SimpleNamespace(**run)
            agent = SimpleNamespace(**run["agents"][0])
            fake = SimpleNamespace(
                _find=lambda run_id, view=view: view,
                _agent=lambda run, agent_id, agent=agent: agent,
            )
            expected = []
            for call, args in ((stoppable, ("F-1",)), (builder, (view, "t1", "x"))):
                try:
                    call(fake, *args)
                    expected.append(True)
                except factory_client.FactoryError:
                    expected.append(False)
            with self.subTest(run=run):
                self.assertEqual(
                    offered,
                    [
                        expected[0],
                        # What the coordinator would discard, less a discard that
                        # does less than removing: of a finished run that keeps
                        # no results.
                        run["state"] in (*protocol.FINISHED_STATES, "ready")
                        and run["state"] not in ("applied", "discarded")
                        and not run["recoverable"]
                        and not (
                            protocol.removable(run)
                            and run["result"] is None
                            and not (run.get("reason") and protocol.keeps_work(run))
                        ),
                        protocol.removable(run),
                        run["state"] == "awaiting_plan",
                        expected[1],
                    ],
                )

    def test_answers_and_typed_text_are_the_coordinators(self):
        shapes = requests()["requests"]
        self.assertEqual(
            node("console.log(JSON.stringify(input.map(rules.answersFor)))", shapes),
            [list(protocol.request_answers(item)) for item in shapes],
        )
        characters = [
            chr(code)
            for code in range(0x110000)
            if unicodedata.category(chr(code)) not in ("Cn", "Cs")
        ]
        typed = ["a\r\nb\rc\td", "".join(characters[:400]), *characters]
        got = node("console.log(JSON.stringify(input.map(rules.normalize)))", typed)
        self.assertEqual(
            [hex(ord(t[0])) for t, g in zip(typed, got) if g != protocol.normalize(t)],
            [],
        )

    def test_a_spent_budget_is_shown_in_the_runs_own_words(self):
        run = {
            "state": "failed",
            "reason": "budget",
            "paused": False,
            "summary": "The run used up its requests.",
        }
        shown = node("console.log(JSON.stringify(rules.stateText(input)))", run)
        self.assertEqual(shown, run["summary"])

    def test_every_reason_a_confirmation_did_not_apply_has_words(self):
        texts = node(
            "console.log(JSON.stringify(input.map(rules.refusedText)))",
            list(factory_ui_gateway.APPLY_REFUSALS),
        )
        vague = [
            code
            for code, text in zip(factory_ui_gateway.APPLY_REFUSALS, texts)
            if text == "Factory refused that. Nothing was changed."
        ]
        self.assertEqual(vague, ["unverified"])  # which reads as unconfirmed
        self.assertEqual(
            texts[factory_ui_gateway.APPLY_REFUSALS.index("head-mismatch")],
            factory_terminal_orch.error_text("head-mismatch"),
        )

    def test_refusals_say_what_the_command_line_says(self):
        refused = node("console.log(JSON.stringify(rules.REFUSED_TEXT))")
        self.assertEqual(
            refused, {code: factory_client.ERRORS[code] for code in refused}
        )
        source = (PACKAGE / "factory_orch.py").read_text()
        raised = set(re.findall(r'FactoryError\("([a-z-]+)"\)', source))
        # Codes of reads, and of apply and recover, which the screens do not send.
        other = {"ack-required", "head-mismatch", "round-mismatch", "not-appliable"}
        other |= {"output-lost"}
        self.assertEqual(raised - other - set(refused), set())

    def test_the_screens_send_only_what_the_channel_offers(self):
        source = (PACKAGE / "factory_tui.tsx").read_text() + RULES.read_text()
        sent = set(re.findall(r'"(orch_[a-z_]+)"', source))
        self.assertEqual(sent, {*factory_ui_gateway.READS, *factory_ui_gateway.WRITES})
        inputs = {
            "goal": "Add a greeting.\nWith a test.",
            "approval": "ask",
            "permissions": "auto",
            "max_agents": 2,
            "planner_model": "fake/m#high",
            "builder_model": "fake/m",
            "reviewer_model": "groq/openai/gpt-oss-20b",
        }
        payload = node(
            "const sent = []\n"
            "await rules.startRun(async (action, payload) => { sent.push(payload); "
            "return { ok: true, data: { generation: 'f'.repeat(32) } } }, input)\n"
            "console.log(JSON.stringify(sent[1]))",
            inputs,
        )
        # The gateway adds the last two; a payload of its own may not.
        full = {**payload, "base": "HEAD", "source": "terminal"}
        self.assertTrue(protocol.valid_request("orch_start", full), payload)
        options = {"reviewer2": "fake/m#high", "web": True, "askFirst": True}
        more = node(
            "console.log(JSON.stringify(rules.startOptions('fake/m', input)))", options
        )
        self.assertEqual(set(more), {"reviewer2_model", "reviewer_web", "ask_first"})
        self.assertTrue(protocol.valid_request("orch_start", {**full, **more}), more)

    def test_a_fix_round_reads_and_sends_what_the_coordinator_takes(self):
        typed = [
            "a.py:12: Why?\n\n b c.py:old:3: gone  \nREADME.md: too: long",
            "a.py:12:  spaced\u3000\r\n\tb.py:\ttabbed",
            "a.py: see b.py:4: there",
            "a.py:1234567890: nine digits at most",
            "no colon",
            "a.py:0: x",
            "a.py:1:x",
            "a.py:old: x",
            "a.py: ",
            ":12: x",
            "  : x",
            "",
            "a: b\n" * 12,
            "a: b\n" * 13,
            f"a: {'é' * 250}",
            f"a: {'é' * 251}",
            f"{'p' * 201}: x",
        ]
        got = node(
            "console.log(JSON.stringify(input.map((text) => {\n"
            "  const [comments, problem] = rules.parseComments(rules.normalize(text))\n"
            "  return [comments, problem, comments?.map(rules.commentLine) ?? []]\n"
            "})))",
            typed,
        )
        expected = []
        for text in typed:
            comments, problem = protocol.parse_comments(protocol.normalize(text))
            said = [protocol.comment_line(item) for item in comments or ()]
            expected.append([comments, problem, said])
        self.assertEqual(got, expected)
        request = {"message": "", "comments": expected[0][0]}
        request["findings"] = [{"agent_id": "r2", "number": protocol.FINDINGS}]
        sent = node(
            "const sent = []\n"
            "const ask = async (action, payload) => (sent.push(payload), { ok: true })\n"
            "const run = { id: 'F-0000000000000001', result: { head: 'b'.repeat(40) } }\n"
            "await rules.fixRun(ask, run, input, 'g')\n"
            "console.log(JSON.stringify(sent[0]))",
            request,
        )
        self.assertEqual({**sent, **request}, sent)
        self.assertTrue(protocol.valid_request("orch_fix", sent), sent)

    def test_what_python_writes_out_is_written_out_here_too(self):
        hidden = [
            code
            for code in range(0x110000)
            if unicodedata.category(chr(code)) not in ("Cn", "Cs")
            and code != 0x09  # shown as spaces
            and factory_text.visible(chr(code)) != chr(code)
        ]
        self.assertGreater(len(hidden), 4000)
        missed = node(
            "console.log(JSON.stringify(input.filter((code) => "
            "rules.visible(String.fromCodePoint(code)) === String.fromCodePoint(code))))",
            hidden,
        )
        self.assertEqual([hex(code) for code in missed], [])


class ScreenPackagingTests(unittest.TestCase):
    def test_both_files_are_shipped_and_packaged_together(self):
        files = ui_state.FACTORY_SCREEN_RESOURCES
        self.assertEqual(files, ("factory_tui.tsx", "factory_tui_rules.mjs"))
        package = ui_state.package_sources(PACKAGE)
        for name in files:
            self.assertEqual(package[name], (PACKAGE / name).read_bytes())
            self.assertIn(name, installation.RUNTIME_FILES)
        with tempfile.TemporaryDirectory() as directory:
            for name in (*ui_state.RESOURCES, files[0]):
                (Path(directory) / name).write_bytes((PACKAGE / name).read_bytes())
            partial = ui_state.package_sources(directory)
        self.assertIn("ui_state_tui.js", partial)
        self.assertEqual([name for name in files if name in partial], [])


if __name__ == "__main__":
    unittest.main()
