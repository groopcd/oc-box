import copy
import itertools
import json
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_client, factory_orch_daemon, factory_terminal_orch
from oc_box import web_manager_orch, web_manager_page
from oc_box import factory_orch_protocol as protocol
from oc_box import web_studio_attach as attach
from fake_orchestrator import DIFF, WORKSPACE, FakeOrchestrator


START = {
    "request_key": "",
    "base": "HEAD",
    "goal": "Add a summary command.\r\n\tKeep it short.\x00",
    "approval": "ask",
    "permissions": "ask",
    "max_agents": 3,
    "planner_model": "example-a/sol",
    "builder_model": "example-a/sol",
    "reviewer_model": "example-b/sonnet#high",
}


@unittest.skipUnless(
    shutil.which("node") and shutil.which("bash"), "Node.js and bash are required"
)
class StudioCommandTextTests(unittest.TestCase):
    def shown(self, commands):
        module = Path(web_manager_orch.__file__).with_name(
            "web_manager_orch_panels.mjs"
        )
        script = (
            "const [module, commands] = process.argv.slice(1);"
            "const {commandText} = await import(module);"
            "console.log(JSON.stringify(JSON.parse(commands).map(commandText)));"
        )
        result = subprocess.run(
            ["node", "--input-type=module", "-e", script]
            + [module.as_uri(), json.dumps(commands)],
            capture_output=True,
            check=True,
            timeout=60,
        )
        return json.loads(result.stdout)

    def test_commands_keep_their_argument_boundaries(self):
        commands = [
            ["pytest", "-k", "not slow"],
            ["pytest", "-k", "not", "slow"],
            ["sh", "-c", "echo 'a b'"],
            ["sh", "-c", "'$x' \"y\""],
            ["py", "-c", "print('\\u3164')"],
            ["a", "", "it's\\"],
        ]
        alphabet = "ab -'\"$`\\;|&<>(){}[]*?~#!=%^\u00e9"
        pick = random.Random(1).choices
        commands += [
            ["tool"] + ["".join(pick(alphabet, k=n % 7)) for n in range(i, i + 4)]
            for i in range(200)
        ]
        shown = self.shown(commands + [["A=b", "c=d"]])
        assigned = shown.pop()
        self.assertEqual(assigned, "'A=b' c=d")  # not an assignment
        self.assertEqual(
            shown, [factory_terminal_orch.command_text(argv) for argv in commands]
        )
        # bash, running each line, gets the same program and arguments.
        script = (
            "command_not_found_handle() { printf '%s\\0' \"$@\" $'\\1'; }\n"
            "PATH=/nonexistent\n" + "\n".join(shown + [assigned])
        )
        read = subprocess.run(
            [shutil.which("bash"), "--norc", "-c", script],
            capture_output=True,
            check=True,
            timeout=60,
        ).stdout.decode()
        self.assertEqual(
            [part.split("\0")[:-1] for part in read.split("\1\0")[:-1]],
            commands + [["A=b", "c=d"]],
        )


class _Tree(HTMLParser):
    """The page's markup as ``[tag, attributes, children]``."""

    def __init__(self, markup):
        super().__init__()
        self.root = ["div", {}, []]
        self.open = [self.root]
        self.feed(markup)

    def handle_starttag(self, tag, attrs):
        node = [tag, {name: value or "" for name, value in attrs}, []]
        self.open[-1][2].append(node)
        if tag != "input":  # the only tag there without an end
            self.open.append(node)

    def handle_endtag(self, tag):
        self.open.pop()

    def handle_data(self, data):
        if data.strip():
            self.open[-1][2].append(data)


class _StudioCase(unittest.TestCase):
    access = "local"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_root = Path(directory.name)
        self.registration = self.state_root / WORKSPACE / "workspace.json"
        self.box = SimpleNamespace(state_root=lambda: self.state_root)

    def fake(self, scenario="mockup"):
        fake = FakeOrchestrator(self.state_root, WORKSPACE, scenario)
        fake.start()
        self.addCleanup(fake.close)
        return fake

    def text(self, action, payload=None, *, generation="", workspace=WORKSPACE):
        return json.dumps(
            {
                "workspace_id": workspace,
                "action": action,
                "generation": generation,
                "payload": payload or {},
            }
        )

    def read(self, text, client=factory_client):
        return web_manager_orch.read(
            client,
            self.state_root,
            self.registration,
            WORKSPACE,
            text,
            access=self.access,
        )

    def write(self, text, client=factory_client):
        return web_manager_orch.write(
            client,
            self.box,
            Path("/fixture"),
            {},
            WORKSPACE,
            text,
            access=self.access,
        )


class StudioOrchestratorTests(_StudioCase):

    def test_view_sends_a_run_once_per_revision(self):
        fake = self.fake()
        first = self.read(self.text("view", workspace=""))
        self.assertEqual(first["status"], "ready")
        self.assertEqual(first["workspace_id"], WORKSPACE)
        self.assertIsNone(first["run"])
        row = first["snapshot"]["runs"][0]
        payload = {"run_id": row["id"], "revision": -1}
        second = self.read(self.text("view", payload, generation=fake.generation))
        self.assertEqual(second["run"]["id"], row["id"])
        self.assertEqual(second["words"]["network"], protocol.NETWORK_WARNING)
        self.assertEqual(
            second["words"]["answers"],
            {
                request["id"]: protocol.request_answers(request)
                for request in second["run"]["requests"]
            },
        )
        payload["revision"] = second["run"]["revision"]
        third = self.read(self.text("view", payload, generation=fake.generation))
        self.assertTrue(third["unchanged"])
        self.assertIsNone(third["run"])
        # Another coordinator's revision numbers mean nothing.
        fourth = self.read(self.text("view", payload, generation="0" * 32))
        self.assertEqual(fourth["run"]["id"], row["id"])

    def test_a_run_that_cannot_be_read_leaves_the_list_and_says_so(self):
        fake = self.fake()
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        real = factory_client.orch

        def orch(workspace_id, action, *args, **kwargs):
            if action == "orch_run":
                raise factory_client.FactoryError("unverified")
            return real(workspace_id, action, *args, **kwargs)

        with patch.object(factory_client, "orch", orch):
            view = self.read(
                self.text(
                    "view",
                    {"run_id": row["id"], "revision": -1},
                    generation=fake.generation,
                )
            )
        self.assertIsNone(view["run"])
        self.assertEqual(view["snapshot"]["runs"][0]["id"], row["id"])
        self.assertEqual(view["error"], factory_client.ERRORS["unverified"])

    def test_a_spent_budget_is_worded_as_the_run_says(self):
        run = {
            "reason": "budget",
            "summary": "The builder 'API' used up its tokens.",
            "warnings": [],
            "requests": [],
            "result": None,
        }
        self.assertEqual(web_manager_orch._words(run)["reason"], run["summary"])

    def test_answers_follow_what_the_coordinator_can_show(self):
        fake = self.fake()
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        permission, network = fake._runs[-1].view["requests"][:2]
        for notice, answers in (
            (protocol.HIDDEN_NOTICE, ("deny",)),
            (protocol.HIDDEN_PATTERNS_NOTICE, ("once", "deny")),
        ):
            # Only a permission is limited; an agent cannot limit a website by name.
            permission["message"] = network["message"] = notice
            view = self.read(self.text("view", {"run_id": row["id"], "revision": -1}))
            self.assertEqual(view["words"]["answers"][permission["id"]], answers)
            self.assertEqual(view["words"]["answers"][network["id"]], protocol.ANSWERS)

    def test_an_unprotected_apply_is_worded_where_it_is_asked_for(self):
        run = {"reason": None, "warnings": [], "requests": [], "result": None}
        self.assertEqual(web_manager_orch._words(run)["unprotected"], "")
        apply = {"allowed": True, "needs": ["unprotected"], "blockers": []}
        run["result"] = {"apply": apply, "write_set": "0" * 64}
        self.assertEqual(
            web_manager_orch._words(run)["unprotected"],
            protocol.NEEDS_TEXT["unprotected"],
        )

    def test_every_heading_the_panels_set_from_the_words_is_text(self):
        # A key given twice keeps its last value, which left a heading an object.
        module = Path(web_manager_orch.__file__).with_name(
            "web_manager_orch_panels.mjs"
        )
        shown = re.findall(
            r"setText\([^,]+, view\.words\.(\w+)\)", module.read_text("utf-8")
        )
        self.assertIn("unused", shown)
        run = {
            "reason": None,
            "result": None,
            "warnings": [],
            "requests": [
                {
                    "id": "q1",
                    "kind": "package",
                    "action": "system",
                    "resources": ["tree"],
                    "message": "To list files",
                }
            ],
        }
        words = web_manager_orch._words(run)
        self.assertEqual(
            [key for key in shown if not isinstance(words.get(key), str)], []
        )
        self.assertIn(protocol.ASKED_TEXT, [words[key] for key in shown])

    def test_a_request_for_a_package_or_service_is_worded_and_not_for_a_run(self):
        run = {
            "reason": None,
            "system_installs": True,
            "result": None,
            "warnings": [],
            "requests": [
                {
                    "id": "q1",
                    "kind": "package",
                    "action": "system",
                    "resources": ["tree"],
                    "message": "To list files",
                }
            ],
        }
        words = web_manager_orch._words(run)
        self.assertEqual(words["answers"]["q1"], ("once", "deny"))
        self.assertEqual(
            words["asked"]["q1"],
            {
                "title": protocol.REQUEST_WORDS["system"],
                "warning": protocol.REQUEST_WARNINGS["system"],
            },
        )
        self.assertIn(protocol.SYSTEM_INSTALLS_TEXT, words["warnings"])
        self.assertEqual(
            (words["check_replaced"], words["check_restored"]),
            (protocol.CHECK_REPLACED_TEXT, protocol.CHECK_RESTORED_TEXT),
        )

    def test_the_words_give_the_servers_of_a_plan(self):
        run = {
            "reason": None,
            "result": None,
            "warnings": [],
            "requests": [],
            "plan": None,
        }
        self.assertEqual(web_manager_orch._words(run)["setup"], [])
        setup = {
            "servers": [
                {
                    "name": "docs",
                    "type": "remote",
                    "program": "",
                    "variables": [],
                    "project": False,
                },
                {
                    "name": "search",
                    "type": "local",
                    "program": "npx",
                    "variables": [],
                    "project": True,
                },
            ],
            "left_out": ["MCP server files: it has no command"],
            "more": 2,
        }
        words = web_manager_orch._words({**run, "plan": {"setup": setup}})
        self.assertEqual(words["setup"], protocol.setup_sections(setup))
        self.assertEqual(words["setup"][0][0], protocol.SERVERS_TITLE)
        self.assertEqual(words["setup"][-1][1][-1], "2 more not shown.")

    def test_the_words_name_failed_checks_and_say_what_is_kept(self):
        run = {
            "reason": "checks",
            "state": "failed",
            "summary": f"Check failed: Unit{protocol.KEPT_SUFFIX}",
            "result": None,
            "warnings": [],
            "requests": [],
        }
        words = web_manager_orch._words(run)
        self.assertEqual(
            (words["reason"], words["kept"]), (run["summary"], protocol.KEPT_TEXT)
        )
        old = {**run, "summary": protocol.REASON_TEXT["checks"]}
        words = web_manager_orch._words(old)
        self.assertEqual((words["reason"], words["kept"]), (old["summary"], ""))

    def test_view_reports_why_there_is_nothing_to_show(self):
        self.assertEqual(
            self.read(self.text("view")),
            {
                "status": "stopped",
                "saved": [],
                "workspace_id": WORKSPACE,
                "remote": False,
            },
        )
        self.assertEqual(
            self.read(self.text("view"), client=SimpleNamespace())["status"],
            "orch-unsupported",
        )
        self.fake("unavailable")
        self.assertIn("Linux 6.12", self.read(self.text("view"))["sandbox"])

    def test_a_stopped_factory_lists_its_saved_runs_and_starts_nothing(self):
        rows = [{"id": "F-" + "1" * 16, "title": "F-" + "1" * 16}]
        with (
            patch.object(factory_orch_daemon, "saved_runs", return_value=rows) as saved,
            patch.object(factory_orch_daemon, "ensure") as ensure,
        ):
            view = self.read(self.text("view"))
            saved.side_effect = factory_client.FactoryError("storage")
            unreadable = self.read(self.text("view"))
        self.assertEqual((view["status"], view["saved"]), ("stopped", rows))
        saved.assert_called_with(self.registration)
        ensure.assert_not_called()
        self.assertEqual(unreadable["saved"], [])
        self.assertEqual(unreadable["message"], factory_client.ERRORS["storage"])

    def test_the_browser_envelope_is_bound_to_this_workspace(self):
        fake = self.fake()
        for text in (
            "not json",
            "[]",
            self.text("view", workspace="2" * 32),
            self.text("orch_models", workspace="", generation=fake.generation),
            self.text("orch_models"),  # no generation
            self.text("orch_stop", generation=fake.generation),  # a write
            self.text("view", generation="short"),
            json.dumps({**json.loads(self.text("view")), "extra": 1}),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.read(text), {"status": "refused"})
        for text in (
            self.text("orch_stop", workspace="", generation=fake.generation),
            self.text("orch_stop", {"run_id": "F-" + "0" * 16}),  # no generation
            self.text("orch_shutdown", generation=fake.generation),
            # Runs are cleared from the host terminal only.
            self.text("orch_clear", {"run_ids": []}, generation=fake.generation),
            self.text("view", generation=fake.generation),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.write(text), {"status": "refused"})
        self.assertEqual(fake.calls, [])

    def test_pages_are_read_for_the_shown_coordinator_only(self):
        fake = self.fake("ready")
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        payload = {"run_id": run_id, "offset": 0}
        reply = self.read(self.text("orch_diff", payload, generation=fake.generation))
        self.assertEqual(reply["status"], "ok")
        self.assertIn("summarize()", reply["data"]["text"])
        old = self.read(self.text("orch_diff", payload, generation="0" * 32))
        self.assertEqual(old["status"], "refused")

    def test_start_is_stamped_as_studio_and_sent_once(self):
        fake = self.fake()
        ensure = Mock()
        key = factory_client.new_review_request_key(fake.generation)
        text = self.text(
            "orch_start",
            {**START, "request_key": key, "source": "cli"},
            generation=fake.generation,
        )
        fake.fail_next("unverified")  # it happens, but the reply is lost
        with patch.object(factory_orch_daemon, "ensure", ensure):
            self.assertEqual(self.write(text)["status"], "unconfirmed")
        ensure.assert_called_once()
        [(action, sent)] = fake.calls
        self.assertEqual(action, "orch_start")
        self.assertEqual(sent["source"], "studio")
        self.assertEqual(sent["goal"], "Add a summary command.\n    Keep it short.")

    def test_start_is_not_sent_to_a_coordinator_the_user_has_not_seen(self):
        fake = self.fake()
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(self.text("orch_start", START, generation="0" * 32))
        self.assertEqual(reply, {"status": "changed"})
        failure = factory_client.FactoryError("unavailable")
        with patch.object(factory_orch_daemon, "ensure", Mock(side_effect=failure)):
            for action in ("connect", "orch_start"):
                reply = self.write(self.text(action, START, generation=fake.generation))
                self.assertEqual(reply["status"], "refused", action)
                self.assertEqual(reply["code"], "unavailable", action)
        self.assertEqual(fake.calls, [])

    def test_a_fix_round_is_offered_worded_and_passed_on(self):
        fake = self.fake("ready")
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        payload = {"run_id": row["id"], "revision": -1}
        view = self.read(self.text("view", payload, generation=fake.generation))
        self.assertIn({"action": "fix"}, view["run"]["offers"])
        words = view["words"]
        self.assertEqual(
            (words["fix"], words["move"], words["verify"]),
            (protocol.FIX_TEXT, protocol.MOVE_TEXT, protocol.VERIFY_TEXT),
        )
        self.assertEqual(words["not_tested"], protocol.NOT_TESTED_TEXT)
        sent = {"run_id": row["id"], "head": view["run"]["result"]["head"]}
        sent |= {"round": 1, "message": "Keep it small."}
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(self.text("orch_fix", sent, generation=fake.generation))
        self.assertEqual(reply["status"], "ok")
        self.assertEqual(fake.calls, [("orch_fix", sent)])
        view = self.read(self.text("view", payload, generation=fake.generation))
        self.assertEqual(view["run"]["round"]["kind"], "fix")

    def test_every_write_ensures_the_coordinator_and_reads_never_do(self):
        fake = self.fake()
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        ensure = Mock()
        payload = {"run_id": run_id}
        with patch.object(factory_orch_daemon, "ensure", ensure):
            self.read(self.text("orch_models", generation=fake.generation))
            ensure.assert_not_called()
            fake.fail_next("not-stoppable")
            reply = self.write(
                self.text("orch_pause", payload, generation=fake.generation)
            )
            ensure.assert_called_once_with(self.box, Path("/fixture"), {})
            old = self.write(self.text("orch_stop", payload, generation="0" * 32))
            self.assertEqual(self.write(self.text("connect")), {"status": "ok"})
        self.assertEqual(reply["code"], "not-stoppable")
        self.assertEqual(reply["message"], factory_client.ERRORS["not-stoppable"])
        self.assertEqual(old, {"status": "changed"})
        self.assertEqual(ensure.call_count, 3)
        self.assertEqual([action for action, _ in fake.calls], ["orch_pause"])

    def test_recovery_is_passed_on_for_the_run_the_user_chose(self):
        fake = self.fake("recover")
        rows = self.read(self.text("view"))["snapshot"]["runs"]
        self.assertTrue(all(row["recoverable"] for row in rows))
        payload = {"run_id": rows[0]["id"]}
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(
                self.text("orch_recover", payload, generation=fake.generation)
            )
        self.assertEqual(reply["status"], "ok")
        self.assertEqual(fake.calls, [("orch_recover", payload)])

    def test_a_finished_run_is_deleted_for_a_local_launch_only(self):
        fake = self.fake("failed")
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        payload = {"run_id": run_id, "revision": -1}
        view = self.text("view", payload, generation=fake.generation)
        delete = self.text(
            "orch_delete", {"run_id": run_id}, generation=fake.generation
        )
        self.assertEqual(
            self.read(view)["words"]["delete"],
            "Record and kept changes go for good. Your checkout is not changed. "
            + protocol.REPORTS_KEPT_TEXT,
        )
        for access in ("remote", "", "Local", None):
            self.access = access
            with self.subTest(access=access), patch.object(
                factory_orch_daemon, "ensure", Mock()
            ) as ensure:
                self.assertEqual(self.read(view)["words"]["delete"], "")
                self.assertEqual(self.write(delete)["code"], "host-only")
                ensure.assert_not_called()
        self.assertEqual(fake.calls, [])
        self.access = "local"
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            fake.fail_next("not-removable")  # it changed since it was shown
            reply = self.write(delete)
            self.assertEqual(
                (reply["status"], reply["code"]), ("refused", "not-removable")
            )
            self.assertEqual(self.write(delete)["status"], "ok")
            self.assertNotIn(run_id, fake.run_ids)
            self.assertEqual(self.write(delete)["code"], "not-found")

    def test_only_a_removable_run_is_worded_for_deletion(self):
        run = self.shown("ready")["run"]
        for state, recoverable in itertools.product(
            protocol.RUN_STATES, (False, True)
        ):
            with self.subTest(state=state, recoverable=recoverable):
                words = web_manager_orch._words(
                    {**run, "state": state, "recoverable": recoverable}
                )
                offered = state in protocol.REMOVABLE_STATES and not recoverable
                self.assertEqual(
                    words["delete"].startswith("Its record goes for good."), offered
                )
                self.assertEqual(bool(words["delete"]), offered)

    def test_attached_owner_serves_only_a_verified_local_workspace(self):
        owner = SimpleNamespace(
            _factory_access=None,
            identity=SimpleNamespace(workspace_id=WORKSPACE),
            owner=SimpleNamespace(box=self.box, path=Path("/fixture")),
            data={},
        )
        fake = self.fake()
        stop = self.text("orch_stop", generation=fake.generation)
        read = attach.AttachedStudioOwner.live_orch_read
        write = attach.AttachedStudioOwner.live_orch_write
        self.assertEqual(read(owner, self.text("view"), check=Mock()), {"orch": None})
        self.assertEqual(
            write(owner, stop, check=Mock()), {"orch": {"status": "refused"}}
        )
        # As is a deletion, which --read-only and --send-only may not reach.
        delete = self.text(
            "orch_delete", {"run_id": "F-" + "0" * 16}, generation=fake.generation
        )
        self.assertEqual(
            write(owner, delete, check=Mock()), {"orch": {"status": "refused"}}
        )
        self.assertEqual(fake.calls, [])
        owner._factory_access = "local"
        view = read(owner, self.text("view"), check=Mock())["orch"]
        self.assertEqual((view["status"], view["remote"]), ("ready", False))
        owner._factory_access = "remote"
        view = read(owner, self.text("view"), check=Mock())["orch"]
        self.assertEqual((view["status"], view["remote"]), ("ready", True))
        for refused in (self.text("orch_apply", generation=fake.generation), delete):
            self.assertEqual(
                write(owner, refused, check=Mock())["orch"]["code"], "host-only"
            )
        self.assertEqual(fake.calls, [])

    def test_a_run_view_asks_for_replies_and_words_the_new_options(self):
        fake = self.fake("ready")
        first = self.read(self.text("view"))
        self.assertEqual(
            first["form"],
            {
                "reviewer2": protocol.REVIEWER2_TEXT,
                "reviewer_web": protocol.REVIEWER_WEB_TEXT,
            },
        )
        payload = {"run_id": first["snapshot"]["runs"][0]["id"], "revision": -1}
        view = self.read(self.text("view", payload, generation=fake.generation))
        self.assertEqual(view["run"]["result"]["replies"], [])
        self.assertEqual(view["words"]["replies"], protocol.REPLIES_TEXT)
        run = view["run"]
        run["models"]["reviewer2"] = "example-b/opus"
        run["reviewer_web"] = True
        words = web_manager_orch._words(run)
        self.assertEqual(
            words["warnings"][-2:],
            [
                f"Second reviewer: example-b/opus. {protocol.REVIEWER2_TEXT}",
                protocol.REVIEWER_WEB_TEXT,
            ],
        )

    def test_typed_comments_are_tidied_before_they_are_sent(self):
        fake = self.fake("plan")
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        sent = {"run_id": run_id, "plan_revision": 1, "comment": "One\r\n\tTwo\x00"}
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(
                self.text("orch_revise", sent, generation=fake.generation)
            )
        self.assertEqual(reply["status"], "ok")
        self.assertEqual(fake.calls[0][1]["comment"], "One\n    Two")

    def shown(self, scenario):
        """What Studio is sent about the first run of a scenario."""
        fake = self.fake(scenario)
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        payload = {"run_id": row["id"], "revision": -1}
        view = self.read(self.text("view", payload, generation=fake.generation))
        fake.close()
        return view

    def changed(self, view, change):
        """A copy of ``view`` with its run changed and worded again."""
        view = copy.deepcopy(view)
        change(view["run"])
        reply = {key: view["snapshot"][key] for key in ("workspace_id", "generation")}
        self.assertTrue(protocol.valid_reply("orch_run", {**reply, "run": view["run"]}))
        view["words"] = web_manager_orch._words(view["run"])
        return view

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_the_panel_offers_what_the_coordinator_now_takes(self):
        def plan(run):
            check = run["plan"]["checks"][0]
            check.update(required=True, baseline="failed")
            run["plan"]["dropped"] = [{"name": "old", "argv": ["make", "old"]}]
            run["models"]["reviewer2"] = "example-b/opus"
            run["reviewer_web"] = True

        def question(run):
            run.update(state="planning", plan=None)
            run["requests"] = [
                {
                    "id": "q1",
                    "agent_id": "planner",
                    "kind": "question",
                    "action": "question",
                    "resources": [],
                    "patterns": [],
                    "host": "",
                    "message": "Which format?\nJSON or <text>?",
                    "held": True,
                    "created_at": 0,
                }
            ]

        comment = {
            "path": "src/example_cli.py",
            "side": "new",
            "line": 3,
            "text": "Handle the error.",
        }

        def ready(run):
            result = run["result"]
            result["checks"][0]["required"] = True
            result["flags"].insert(
                0, {"path": "tests/test_cli.py", "category": "required-check"}
            )
            result["flags_total"] += 1
            result["replies"] = [
                {
                    "agent_id": "t1",
                    "name": "Command",
                    "text": "<b>Done.</b>\nSee the tests.",
                }
            ]
            result["asked"] = ["Keep it small.\nsrc/example_cli.py: Rename it."]
            result["unused_message"] = "Keep it small."
            result["unused_comments"] = [comment]
            result["unused_findings"] = [{"agent_id": "r2", "number": 1}]
            run["offers"] = [{"action": "fix", "needs_message": True}]
            run["round"] = {
                "number": 1,
                "fixes": 1,
                "kind": "fix",
                "outcome": "unchanged",
                "text": "Fix round 1 changed nothing.",
            }

        def replaced(run):
            ready(run)
            result = run["result"]
            result["head"] = "f" * len(result["head"])
            for key in ("unused_message", "unused_comments", "unused_findings"):
                del result[key]

        def large(run):
            ready(run)
            quotes = {**comment, "text": '"' * protocol.COMMENT_BYTES}
            run["result"]["unused_comments"] = [quotes] * protocol.COMMENTS
            run["result"]["unused_message"] = '"' * protocol.MESSAGE_BYTES

        def failed(run):
            run.update(
                state="failed",
                group=protocol.RUN_GROUPS["failed"],
                reason="checks",
                summary=f"Check failed: Unit tests{protocol.KEPT_SUFFIX}",
            )

        planned, result = self.shown("plan"), self.shown("ready")
        views = {
            "plan": self.changed(planned, plan),
            "question": self.changed(planned, question),
            "ready": self.changed(result, ready),
            "replaced": self.changed(result, replaced),
            "large": self.changed(result, large),
            "failed": self.changed(result, failed),
        }
        # What a launch over SSH is sent about the same run.
        views["remote"] = {
            **views["failed"],
            "remote": True,
            "words": web_manager_orch._words(views["failed"]["run"], True),
        }
        head = result["run"]["result"]["head"]
        cut = DIFF.index("print(summary)") + 3
        data = {
            "page": _Tree(web_manager_page._FACTORY.decode()).root,
            "views": views,
            "words": views["ready"]["words"],
            "models": {
                "state": "ready",
                "models": [
                    {"model": "example-a/sol", "label": "Sol", "supported": True},
                    {"model": "example-b/opus", "label": "Opus", "supported": True},
                ],
            },
            "diff": [
                {"head": head, "text": DIFF[:cut], "next": cut},
                {"head": head, "text": DIFF[cut:], "next": None},
            ],
        }
        path = self.state_root / "panel.json"
        path.write_text(json.dumps(data))
        script = Path(__file__).with_name("web_manager_orch_dom.mjs")
        done = subprocess.run(
            ["node", str(script), str(path)],
            capture_output=True,
            check=False,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-4000:])
        writes = json.loads(done.stdout)
        self.assertEqual(
            {action for action, _ in writes},
            {"orch_start", "orch_revise", "orch_answer", "orch_fix", "orch_delete"},
        )
        for action, payload in writes:
            if action == "orch_start":
                payload["source"] = "studio"  # the host's to set
            with self.subTest(action=action):
                self.assertTrue(protocol.valid_request(action, payload))

# The rows of the design: what a launch over SSH may send, and what it may not.
REMOTE = (
    "orch_approve",
    "orch_answer",
    "orch_message",
    "orch_stop_agent",
    "orch_stop",
    "orch_pause",
    "orch_resume",
)
REFUSED = (
    "connect",  # start Factory
    "orch_start",
    "orch_apply",
    "orch_revise",  # it has the planner work again
    "orch_recover",
    "orch_discard",
    "orch_retry_agent",  # it, and each round, starts new agent work
    "orch_fix",
    "orch_move",
    "orch_verify",
    "orch_delete",
    "orch_clear",
    "orch_shutdown",
)
ASKED = (  # (kind, action, what "once" does from a phone)
    ("permission", "shell", "ok"),
    ("network", "network", "host-only"),  # "once" there is for the whole agent
    ("package", "python", "ok"),
    ("package", "npm", "ok"),
    ("package", "system", "host-only"),
    ("service", "service", "host-only"),
    ("something-new", "shell", "host-only"),
    ("question", "question", "ok"),  # the planner's: its words join the goal
)


class RemoteStudioTests(_StudioCase):
    """``web --ssh``: refused by the host, whatever the page shows or sends."""

    access = "remote"

    def stub(self, requests=()):
        """A coordinator that records what reaches it."""
        sent = []

        def orch(workspace_id, action, payload=None, **options):
            if action == "orch_snapshot":
                return {"generation": "a" * 32}
            if action == "orch_run":
                return {"run": {"requests": list(requests)}}
            sent.append((action, payload))
            return {"ok": True}

        client = SimpleNamespace(
            orch=orch, FactoryError=factory_client.FactoryError, sent=sent
        )
        return client

    def test_each_action_is_remote_or_host_only(self):
        self.assertEqual(
            sorted(REMOTE + REFUSED),
            sorted((*protocol.WRITE_ACTIONS, "connect")),
        )
        self.assertEqual(web_manager_orch._REMOTE_WRITES, REMOTE)
        for action in REFUSED:
            with self.subTest(action=action), patch.object(
                factory_orch_daemon, "ensure", Mock()
            ) as ensure:
                client = self.stub()
                reply = self.write(
                    self.text(action, generation="a" * 32), client=client
                )
                self.assertIn(reply.get("code"), ("host-only", None))
                self.assertEqual(reply["status"], "refused")
                self.assertEqual(client.sent, [])
                ensure.assert_not_called()

    def test_screenshots_are_saved_on_the_computer_only(self):
        payload = {"run_id": "F-" + "0" * 16, "check": "Page", "number": 0}
        text = self.text("orch_shot", {**payload, "offset": 0}, generation="a" * 32)
        for access in ("remote", "local"):
            self.access = access
            client = self.stub()
            with self.subTest(access=access):
                # Neither read nor write: the view shows no picture anywhere.
                self.assertEqual(self.read(text, client=client), {"status": "refused"})
                self.assertEqual(self.write(text, client=client)["status"], "refused")
                self.assertEqual(client.sent, [])

    def test_nothing_new_of_verification_or_steering_reaches_a_coordinator(self):
        run = {"run_id": "F-" + "0" * 16}
        comment = {"path": "a", "side": "new", "line": 1, "text": "Keep it."}
        asked = {
            "a revision of the plan": (
                "orch_revise",
                {**run, "plan_revision": 1, "comment": "One task only."},
            ),
            "comments and picks for a fix": (
                "orch_fix",
                {
                    **run,
                    "head": "b" * 40,
                    "round": 1,
                    "message": "",
                    "comments": [comment],
                    "findings": [{"agent_id": "r1", "number": 1}],
                },
            ),
            "a second reviewer with web access": (
                "orch_start",
                {"goal": "Do it.", "reviewer2_model": "a/b", "reviewer_web": True},
            ),
            "questions before the plan": (
                "orch_start",
                {"goal": "Do it.", "ask_first": True},
            ),
            # Host commands only: no action of Studio's sets or reads them.
            "a required check": ("orch_checks", {"add": "mine", "argv": ["true"]}),
            "saved run reports": ("orch_reports", {"on": True}),
        }
        for name, (action, payload) in asked.items():
            with self.subTest(name), patch.object(
                factory_orch_daemon, "ensure", Mock()
            ) as ensure:
                client = self.stub()
                reply = self.write(
                    self.text(action, payload, generation="a" * 32), client=client
                )
                self.assertEqual(reply["status"], "refused")
                self.assertEqual(client.sent, [])
                ensure.assert_not_called()

    def test_a_planners_question_is_answered_in_bounded_text(self):
        asked = {"id": "q1", "kind": "question", "action": "question", "message": "?"}
        run = {
            "reason": None,
            "result": None,
            "warnings": [],
            "state": "planning",
            "summary": "",
            "requests": [asked],
        }
        with patch.object(protocol, "keeps_work", return_value=False):
            words = web_manager_orch._words(run, True)
        self.assertEqual(words["answers"], {"q1": ("once", "deny")})
        self.assertEqual(words["deny_only"], {})
        client = self.stub([asked])
        payload = {
            "run_id": "F-" + "0" * 16,
            "request_id": "q1",
            "answer": "once",
            "message": "Use\r\nsum\tup.",
        }

        def send(**changes):
            text = self.text("orch_answer", {**payload, **changes}, generation="a" * 32)
            return self.write(text, client=client)["status"]

        self.assertEqual(send(), "ok")
        marked = {**payload, "message": "Use\nsum    up.", "via": "ssh"}
        tidied = [("orch_answer", marked)]
        self.assertEqual(client.sent, tidied)
        limit = protocol.ANSWER_BYTES  # of bytes, not of characters
        for changes in (
            {"message": "x" * (limit + 1)},
            {"message": "\u00e9" * (limit // 2 + 1)},
            {"goal": "Another goal."},
        ):
            with self.subTest(changes=list(changes)):
                self.assertEqual(send(**changes), "refused")
                self.assertEqual(client.sent, tidied)

    def test_the_launch_says_where_a_write_came_from_not_the_page(self):
        asked = {"id": "q1", "kind": "question", "action": "question", "message": "?"}
        run_id = {"run_id": "F-" + "0" * 16}
        answer = {**run_id, "request_id": "q1", "answer": "once", "message": "No."}
        message = {**run_id, "agent_id": "t1", "text": "No."}
        for (action, payload), (access, via), claimed in itertools.product(
            (("orch_answer", answer), ("orch_message", message)),
            (("remote", "ssh"), ("local", None)),
            ({}, {"via": "ssh"}, {"via": "here"}),
        ):
            self.access = access
            client = self.stub([asked])
            text = self.text(action, {**payload, **claimed}, generation="a" * 32)
            with (
                self.subTest(action=action, access=access, claimed=claimed),
                patch.object(factory_orch_daemon, "ensure", Mock()),
            ):
                self.assertEqual(self.write(text, client=client)["status"], "ok")
                self.assertEqual(client.sent[0][1].get("via"), via)

    def test_a_hand_built_apply_reaches_no_coordinator(self):
        fake = self.fake("ready")
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        payload = {
            "run_id": row["id"],
            "head": "b" * 40,
            "ack_flags": True,
            "ack_findings": True,
        }
        for access in ("remote", "", "Local", None):
            self.access = access
            with self.subTest(access=access):
                reply = self.write(
                    self.text("orch_apply", payload, generation=fake.generation)
                )
                self.assertEqual(reply["code"], "host-only")
        self.assertEqual(fake.calls, [])

    def test_answers_are_checked_against_what_was_asked(self):
        for kind, action, once in ASKED:
            for answer, expected in (
                ("once", once),
                ("run", "host-only"),
                ("deny", "ok"),
            ):
                with self.subTest(kind=kind, action=action, answer=answer):
                    message = protocol.NETWORK_WARNING
                    asked = {"id": "q1", "kind": kind, "action": action}
                    client = self.stub([{**asked, "message": message}])
                    payload = {
                        "run_id": "F-" + "0" * 16,
                        "request_id": "q1",
                        "answer": answer,
                        "message": "",
                    }
                    reply = self.write(
                        self.text("orch_answer", payload, generation="a" * 32),
                        client=client,
                    )
                    got = reply.get("code") or reply["status"]
                    self.assertEqual(got, expected)
                    self.assertEqual(len(client.sent), expected == "ok")

    def test_an_answer_to_a_question_that_is_not_listed_is_refused(self):
        payload = {
            "run_id": "F-" + "0" * 16,
            "request_id": "q9",
            "answer": "once",
            "message": "",
        }
        client = self.stub()
        reply = self.write(
            self.text("orch_answer", payload, generation="a" * 32), client=client
        )
        self.assertEqual(reply["code"], "request-gone")
        reply = self.write(
            self.text("orch_answer", {"answer": "once"}, generation="a" * 32),
            client=client,
        )
        self.assertEqual(reply["status"], "refused")
        self.assertEqual(client.sent, [])

    def test_the_view_offers_only_what_it_would_accept(self):
        fake = self.fake()
        first = self.read(self.text("view", workspace=""))
        self.assertIs(first["remote"], True)
        rows = first["snapshot"]["runs"]
        seen = {}
        for row in rows:
            view = self.read(
                self.text("view", {"run_id": row["id"], "revision": -1})
            )
            for request in view["run"]["requests"]:
                seen[request["id"]] = view["words"]["answers"][request["id"]]
        self.assertTrue(seen, "the fake scenario asks something")
        for answers in seen.values():
            self.assertNotIn("run", answers)
        self.access = "local"
        view = self.read(self.text("view", {"run_id": rows[0]["id"], "revision": -1}))
        self.assertIs(view["remote"], False)
        self.assertEqual(view["words"]["deny_only"], {})
        self.assertEqual(fake.calls, [])

    def test_the_words_say_why_only_deny_is_left(self):
        run = {
            "reason": None,
            "result": None,
            "warnings": [],
            "state": "building",
            "summary": "",
            "requests": [
                {"id": "q1", "kind": "service", "action": "service", "message": ""},
                {
                    "id": "q2",
                    "kind": "permission",
                    "action": "shell",
                    "message": protocol.HIDDEN_NOTICE,
                },
            ],
        }
        with patch.object(protocol, "keeps_work", return_value=False):
            words = web_manager_orch._words(run, True)
        self.assertEqual(words["answers"], {"q1": ("deny",), "q2": ("deny",)})
        # Too long to show is not because of SSH.
        self.assertEqual(
            words["deny_only"], {"q1": web_manager_orch.DENY_ONLY_TEXT}
        )

    def test_it_never_starts_the_coordinator(self):
        payload = {"run_id": "F-" + "0" * 16}
        with patch.object(factory_orch_daemon, "ensure", Mock()) as ensure:
            reply = self.write(
                self.text("orch_pause", payload, generation="a" * 32)
            )
            view = self.read(self.text("view"))
        self.assertEqual(reply["status"], "refused")
        self.assertEqual((view["status"], view["remote"]), ("stopped", True))
        ensure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
