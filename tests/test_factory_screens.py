"""The Factory screens inside OpenCode: their Node tests, and that they say what
the line menu says."""

import json
import shutil
import subprocess
import tempfile
import unicodedata
import unittest
from pathlib import Path

from oc_box import factory_client, factory_sandbox, factory_terminal_orch, factory_text
from oc_box import factory_orch_protocol as protocol
from oc_box import factory_ui_relay, installation, ui_state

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


def lines(text):
    return [line.rstrip() for line in text.split("\n") if line.strip()]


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

    def test_wording_and_limits_are_the_line_menus(self):
        names = (
            "REASON_TEXT WARNING_TEXT BLOCKER_TEXT NEEDS_TEXT FLAG_WORDS DECISIONS "
            "SANDBOX_TEXT STAGE_NAMES GROUPS FINISHED_STATES DETAILS_LOST_TEXT "
            "NETWORK_WARNING HIDDEN_NOTICE HIDDEN_PATTERNS_NOTICE DIRECTORY"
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
            GROUPS=factory_terminal_orch._GROUPS,
            DIRECTORY=factory_ui_relay.DIRECTORY,
        )
        self.assertEqual(set(expected), set(names))
        self.assertEqual(got, json.loads(json.dumps(expected)))

    def test_the_reading_screens_show_every_line_the_menu_shows(self):
        views = runs()
        screens = node(
            "console.log(JSON.stringify(input.map((run) => ({"
            "plan: run.plan && rules.planText(run.plan),"
            "result: run.result && rules.resultText(run),"
            "questions: run.requests.length ? rules.questionsText(run) : null,"
            "}))))",
            views,
        )
        compared = {"plan": 0, "result": 0, "questions": 0}
        for run, screen in zip(views, screens):
            menu = {
                "plan": run["plan"] and factory_terminal_orch._plan_text(run),
                "result": run["result"] and factory_terminal_orch._result_text(run),
                "questions": "".join(
                    factory_terminal_orch._question_text(run, request)
                    for request in run["requests"]
                ),
            }
            for kind, text in menu.items():
                if not text:
                    continue
                compared[kind] += 1
                with self.subTest(run=run["id"], state=run["state"], kind=kind):
                    shown = lines(screen[kind])
                    self.assertEqual(
                        [line for line in lines(text) if line not in shown], []
                    )
        self.assertTrue(all(compared.values()), compared)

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
