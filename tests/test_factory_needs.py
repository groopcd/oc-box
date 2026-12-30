"""Packages and services Factory agents ask for: who decides and what is allowed."""

import collections
import contextlib
import io
import json
from pathlib import Path
import socket
import subprocess
import threading
import unittest
from unittest.mock import patch

from oc_box import (
    factory_cli,
    factory_client,
    factory_engine,
    factory_needs,
    factory_note,
    factory_orch,
    factory_orch_daemon,
    factory_orch_host,
    factory_orch_protocol as protocol,
    factory_orch_stages,
    factory_setup,
)
from test_factory_orch import Engines, OrchestratorCase

HOSTILE = {
    "python": [
        "-r",
        "--index-url=https://evil.example/simple",
        "./local",
        "/tmp/pkg",
        "pkg @ https://evil.example/pkg.whl",
        "git+https://evil.example/repo",
        "https://evil.example/pkg.tar.gz",
        "pkg.tar.gz",
        "pkg.whl",
        "a b",
        "a;rm -rf /",
        "pkg>=1",
        "pkg==1.*",
        "pkg[extra]",
        "",
        "pkg\n",
        "pkg==1.0 --find-links=/tmp",
    ],
    "npm": [
        "-g",
        "user/repo",
        "github:user/repo",
        "file:../x",
        "../x",
        "x.tgz",
        "https://evil.example/x.tgz",
        "git+ssh://evil.example/x",
        "left-pad@latest",
        "left-pad@^1.0.0",
        "alias@npm:other",
        "@scope",
        "a b",
    ],
    "system": [
        "-y",
        "--root=/",
        "tree-",
        "~tree",
        "!tree",
        "+tree",
        "/tmp/x.rpm",
        "x.rpm",
        "x.deb",
        "https://evil.example/x.rpm",
        "pattern:devel",
        "tree=1",
        "tree*",
        "@group",
        "$(id)",
    ],
    "service": [
        "localhost",
        "http://localhost:80",
        "localhost:0",
        "localhost:99999",
        "user@host:1",
        "host:1/path",
        "::1:80",
    ],
}


class NameTests(unittest.TestCase):
    def test_only_plain_names_and_exact_versions_pass(self):
        for kind, items in HOSTILE.items():
            for item in items:
                with self.subTest(kind=kind, item=item):
                    self.assertIsNone(factory_needs.parse(kind, [item]))
        for kind, item in (
            ("python", "tabulate"),
            ("python", "Flask_SQLAlchemy==3.1.1"),
            ("python", "torch==2.0.0+cpu"),
            ("npm", "@types/node"),
            ("npm", "@types/node@20.1.0"),
            ("npm", "left-pad@1.3.0-beta.1"),
            ("system", "g++"),
            ("system", "libstdc++6-devel"),
            ("service", "db.local:5432"),
            ("service", "[::1]:80"),
        ):
            with self.subTest(kind=kind, item=item):
                self.assertEqual(factory_needs.parse(kind, [item]), (item,))

    def test_the_whole_request_is_bounded(self):
        for kind, items in (
            ("shell", ["x"]),
            ("python", []),
            ("python", "tabulate"),
            ("python", ["a"] * 9),
            ("python", ["ok", "-bad"]),
            ("python", [1]),
            ("service", ["a:1", "b:2"]),
            (None, ["a"]),
        ):
            with self.subTest(kind=kind, items=items):
                self.assertIsNone(factory_needs.parse(kind, items))
        # One spelling each, by what makes two names the same package.
        self.assertEqual(factory_needs.parse("python", ["a_b", "A.B==1"]), ("A.B==1",))
        self.assertEqual(
            factory_needs.parse("service", ["DB.Local.:5"]), ("db.local:5",)
        )
        for reason in ("", " ", "a\nb", "a\x1b[31m", "é" * 81, "x" * 161, None):
            self.assertFalse(factory_needs.valid_reason(reason), reason)
        self.assertTrue(factory_needs.valid_reason("é" * 80))

    def test_preparation_adds_packages_without_a_shell_or_their_scripts(self):
        base = factory_orch.prepare_commands(["requirements.txt"])
        commands = factory_needs.prepare_commands(
            base, python=["tabulate==0.9.0"], npm=["left-pad"]
        )
        self.assertEqual(commands[: len(base)], base)
        added = commands[len(base) :]
        self.assertEqual(
            added[0],
            ["uv", "pip", "install", "--no-build", "--python", "{venv}/bin/python"]
            + ["--", "tabulate==0.9.0"],
        )
        self.assertIn("--ignore-scripts", added[1])
        self.assertEqual(added[1][-2:], ["--", "left-pad"])
        self.assertEqual(added[1][added[1].index("--prefix") + 1], "{box}")
        # Without the project's own environment, one keeps the system's packages.
        bare = factory_needs.prepare_commands([], python=["tabulate"])
        self.assertEqual(bare[0], ["uv", "venv", "--system-site-packages", "{venv}"])
        self.assertEqual(factory_needs.prepare_commands([]), [])
        synced = factory_orch.prepare_commands(["uv.lock"])
        self.assertEqual(len(factory_needs.prepare_commands(synced, python=["a"])), 2)


class Run:
    """``subprocess.run`` for a package manager that only answers."""

    def __init__(self, installed=(), status=0, known=None):
        self.calls, self.installed, self.status = [], set(installed), status
        self.known = known

    def __call__(self, argv, **options):
        self.calls.append((argv, options))
        done = subprocess.CompletedProcess(argv, 0, b"", b"")
        name = argv[-1]
        if argv[0] in ("rpm", "dpkg-query"):
            done.returncode = 0 if name in self.installed else 1
            done.stdout = b"install ok installed" if name in self.installed else b""
        elif argv[0] == "apt-cache":
            found = self.known if self.known is not None else [name]
            done.stdout = "".join(f"Package: {n}\n" for n in found).encode()
        elif "install" in argv:
            done.returncode = self.status
            if self.status == 0:
                self.installed |= set(argv[argv.index("--") + 1 :])
        return done


class InstallTests(unittest.TestCase):
    def install(self, manager, run, names=("tree",), uid=0):
        return factory_needs.install_system(
            list(names),
            run=run,
            which=lambda name, path: name == manager,
            uid=lambda: uid,
        )

    def test_each_package_manager_gets_names_only_and_no_shell(self):
        for manager, expected in (
            ("zypper", ["zypper", "--non-interactive", "install", "--name"]),
            ("dnf", ["dnf", "install", "-y"]),
            ("apt-get", ["apt-get", "install", "-y"]),
        ):
            with self.subTest(manager=manager):
                run = Run()
                self.assertEqual(
                    self.install(manager, run, ["tree", "g++"]), "installed"
                )
                argv, options = next(call for call in run.calls if "install" in call[0])
                self.assertEqual(argv[: len(expected)], expected)
                self.assertEqual(argv[argv.index("--") + 1 :], ["tree", "g++"])
                for _, options in run.calls:
                    self.assertNotIn("shell", options)
                    self.assertEqual(
                        options["env"]["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin"
                    )
                    self.assertEqual(options["cwd"], "/")
                    self.assertTrue(options["start_new_session"])
                    self.assertEqual(options["stdin"], subprocess.DEVNULL)
                if manager == "apt-get":
                    self.assertIn("--no-remove", argv)

    def test_refused_names_never_reach_a_package_manager(self):
        for names in (["-y"], ["x.rpm"], ["a b"], [], ["ok", "../x"]):
            run = Run()
            self.assertEqual(self.install("zypper", run, names), "failed")
            self.assertEqual(run.calls, [])

    def test_the_outcome_is_what_the_system_says_afterwards(self):
        self.assertEqual(self.install("zypper", Run(status=104)), "not-found")
        self.assertEqual(self.install("zypper", Run(status=4)), "failed")
        self.assertEqual(self.install("zypper", Run(["tree"], status=4)), "installed")
        self.assertEqual(self.install("zypper", Run(status=-9)), "unconfirmed")
        self.assertEqual(self.install("zypper", Run(), uid=1000), "not-root")
        self.assertEqual(self.install("pacman", Run()), "unsupported")
        # apt-get would read an unknown name as a pattern and install matches.
        for known in ([], ["other"], ["tree", "tree2"]):
            run = Run(known=known)
            self.assertEqual(self.install("apt-get", run), "not-found")
            self.assertFalse(any("install" in argv for argv, _ in run.calls))

    def test_a_transaction_that_breaks_is_unconfirmed_and_never_repeated(self):
        run = Run()

        def broken(argv, **options):
            if "install" in argv:
                run.calls.append((argv, options))
                raise OSError("gone")
            return run(argv, **options)

        self.assertEqual(self.install("zypper", broken), "unconfirmed")
        self.assertEqual(sum("install" in argv for argv, _ in run.calls), 1)


class ToolTests(unittest.TestCase):
    def test_the_tool_server_offers_only_the_named_tools(self):
        listed = factory_note.answer(
            {"id": 1, "method": "tools/list"}, ("note", "request")
        )
        self.assertEqual(
            [t["name"] for t in listed["result"]["tools"]], ["note", "request"]
        )
        call = {
            "id": 2,
            "method": "tools/call",
            "params": {"name": "request", "arguments": {}},
        }
        self.assertIn("error", factory_note.answer(call))
        with patch.object(factory_note, "send", return_value=(True, "Sent.")) as send:
            factory_note.answer(call, ("request",))
        send.assert_called_once_with({}, tool="request")

    def test_a_request_leaves_as_one_bounded_line(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        lines = []

        def serve():
            client, _ = server.accept()
            with client, client.makefile("rb") as stream:
                lines.append(stream.readline())
                client.sendall(b'{"ok": true, "message": "Sent."}\n')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        arguments = {"kind": "python", "names": ["a"], "reason": "r", "path": "/x"}
        port = server.getsockname()[1]
        self.assertEqual(factory_note.send(arguments, port, "request"), (True, "Sent."))
        thread.join(10)
        self.assertEqual(
            json.loads(lines[0]),
            {"request": {"kind": "python", "names": ["a"], "reason": "r"}},
        )
        arguments["reason"] = "x" * 9000
        self.assertEqual(
            factory_note.send(arguments, port, "request"),
            (False, "The request is too long."),
        )


class EngineRequestTests(unittest.TestCase):
    def setUp(self):
        self.engine = factory_engine.Engine(None)
        self.sent = []
        self.engine.send = self.sent.append
        self.member = factory_engine.Member("t1", None)
        self.member.tools = ("request",)

    def ask(self, member=None, **request):
        value = {"kind": "python", "names": ["tabulate"], "reason": "tables"}
        return self.engine._tool(member or self.member, {"request": value | request})

    def test_an_agent_without_the_tool_cannot_use_it(self):
        self.member.tools = ("note",)
        self.assertEqual(self.ask(), (False, "You have no request tool."))
        self.member.tools = ("request",)
        note = {"to": "all", "kind": "finding", "text": "x"}
        self.assertEqual(
            self.engine._tool(self.member, note), (False, "You have no note tool.")
        )
        self.assertEqual(self.sent, [])

    def test_only_valid_requests_reach_the_coordinator(self):
        for request in (
            {"names": ["-y"]},
            {"names": "tabulate"},
            {"kind": "shell"},
            {"reason": "a\nb"},
            {"reason": ""},
        ):
            with self.subTest(request=request):
                self.assertFalse(self.ask(**request)[0])
        self.assertFalse(self.engine._tool(self.member, {"request": "x"})[0])
        self.assertEqual(self.sent, [])
        self.assertTrue(self.ask()[0])
        self.assertEqual(
            self.sent,
            [
                {
                    "event": "request",
                    "agent": "t1",
                    "kind": "python",
                    "names": ["tabulate"],
                    "reason": "tables",
                }
            ],
        )

    def test_requests_are_limited_for_each_agent_and_the_run(self):
        for _ in range(factory_needs.PER_AGENT):
            self.assertTrue(self.ask()[0])
        self.assertEqual(
            self.ask(), (False, "No more requests can be made in this run.")
        )
        others = [factory_engine.Member(f"t{n}", None) for n in (2, 3)]
        for member in others:
            member.tools = ("request",)
        accepted = sum(
            self.ask(member)[0]
            for member in others
            for _ in range(factory_needs.PER_AGENT)
        )
        self.assertEqual(accepted, factory_needs.PER_RUN - factory_needs.PER_AGENT)

    def test_a_setup_without_mcp_is_made_apart_from_the_full_one(self):
        made = []

        def load(workspace, neutral, *, home, project, keyed, mcp):
            made.append(mcp)
            return factory_setup.Setup()

        self.engine.workspace = object()
        with patch.object(self.engine, "_neutral", return_value="/n"):
            with patch.object(factory_setup, "load", load):
                for mcp in (False, True, True, False):
                    self.engine._workspace_setup(frozenset(), mcp)
        self.assertEqual(made, [False, True])  # and each only once

    def test_an_install_takes_only_valid_names_and_nothing_after_the_stop(self):
        with patch.object(
            factory_needs, "install_system", return_value="installed"
        ) as install:
            self.assertEqual(
                self.engine.op_install({"names": ["tree"]}), {"state": "installed"}
            )
            for names in (["-y"], ["/tmp/x.rpm"], None, "tree"):
                with self.assertRaises(factory_engine.Fault):
                    self.engine.op_install({"names": names})
            self.engine.stop.set()
            with self.assertRaises(factory_engine.Fault):
                self.engine.op_install({"names": ["tree"]})
        install.assert_called_once_with(("tree",))


class CommandLineTests(unittest.TestCase):
    def test_show_says_what_was_asked_and_how_to_answer(self):
        run = collections.defaultdict(
            lambda: None,
            id="F-" + "0" * 16,
            state="building",
            warnings=[],
            agents=[],
            notes=[],
            stages=[],
            system_installs=True,
            requests=[
                {
                    "id": "q7",
                    "agent_id": "t1",
                    "kind": "package",
                    "action": "system",
                    "resources": ["tree"],
                    "patterns": [],
                    "host": "",
                    "message": "To list files",
                    "held": True,
                }
            ],
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            factory_cli._print_run(protocol, run)
        shown = output.getvalue()
        self.assertIn("Question q7 from t1: asks for system packages: tree\n", shown)
        self.assertIn("  Reason: To list files\n", shown)
        self.assertIn(protocol.REQUEST_WARNINGS["system"], shown)
        self.assertIn(protocol.SYSTEM_INSTALLS_TEXT, shown)
        self.assertIn(f"factory answer {run['id']} q7 once|deny\n", shown)

    def test_show_gives_the_original_of_a_replaced_or_dropped_check(self):
        plan = {
            "revision": 1,
            "summary": "s",
            "tasks": [],
            "checks": [
                {
                    "name": "A",
                    "argv": ["true"],
                    "baseline": "passed",
                    "replaced": ["python3", "-m", "asked for"],
                },
                {
                    "name": "B",
                    "argv": ["false"],
                    "baseline": "failed",
                    "restored": True,
                },
            ],
            "prepare": [],
        }
        run = collections.defaultdict(
            lambda: None,
            id="F-" + "0" * 16,
            state="awaiting_plan",
            warnings=[],
            agents=[],
            requests=[],
            notes=[],
            stages=[],
            plan=plan,
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            factory_cli._print_run(protocol, run)
        self.assertIn(
            f"    {protocol.CHECK_REPLACED_TEXT}: python3 -m 'asked for'\n",
            output.getvalue(),
        )
        self.assertIn(f"    {protocol.CHECK_RESTORED_TEXT}\n", output.getvalue())

    def test_system_packages_by_the_supervisor_are_opted_into_on_the_command_line(self):
        options = factory_cli.parser()
        goal = options.parse_args(["goal", "--model", "a/b"])
        self.assertFalse(goal.supervisor_installs)
        goal = options.parse_args(["goal", "--supervisor-installs"])
        self.assertTrue(goal.supervisor_installs)
        start = {
            "request_key": "a" * 32 + "." + "b" * 32,
            "base": "HEAD",
            "goal": "g",
            "approval": "ask",
            "permissions": "ask",
            "max_agents": 3,
            "planner_model": "a/b",
            "builder_model": "a/b",
            "reviewer_model": "a/b",
            "source": "cli",
        }
        # Older clients leave it out, and only a yes or no is accepted.
        self.assertTrue(protocol.valid_request("orch_start", start))
        for value, valid in ((True, True), (False, True), ("yes", False), (1, False)):
            payload = {**start, "system_installs": value}
            self.assertEqual(protocol.valid_request("orch_start", payload), valid)


class Supervised(Engines):
    """A planner that answers with ``verdicts`` once it supervises."""

    def __init__(self):
        super().__init__()
        self.verdicts, self.added = [], []

    def emit(self, event, agent, run=None, **fields):
        if event == "idle" and agent == "planner":
            key = (run or self.keys(agent)[-1][0], agent)
            asked = self.prompts.get(key, [""])[-1]
            if asked.startswith(("You now supervise", "Your reply could not")):
                reply = self.verdicts.pop(0) if self.verdicts else verdict("refuse")
                if not isinstance(reply, str):
                    reply = f"```json\n{json.dumps(reply)}\n```"
                fields["reply"] = reply
        super().emit(event, agent, run=run, **fields)


def verdict(decision="approve", message=None):
    if message is None:
        message = "" if decision == "approve" else "Not needed."
    return {"decision": decision, "message": message}


class RequestCase(OrchestratorCase):
    def setUp(self):
        super().setUp()
        self.engines.__class__ = Supervised
        self.engines.verdicts, self.engines.added = [], []

    def combine(self, ctx):
        self.engines.added.append((ctx.prepare, ctx.added))
        return super().combine(ctx)

    def ask(self, run_id, agent="t1", **request):
        value = {"kind": "python", "names": ["tabulate"], "reason": "For tables"}
        self.engines.emit("request", agent, run=run_id, **value | request)

    def told(self, run_id, agent="t1", count=1):
        def answers():
            prompts = self.engines.prompts.get((run_id, agent), [])
            found = [p for p in prompts if p.startswith("Answer to your request")]
            return found if len(found) >= count else None

        return self.until(answers)[count - 1]

    def question(self, run_id):
        return self.until(lambda: self.view(run_id)["requests"])[0]

    def answer(self, run_id, request, answer="once", message=""):
        self.call(
            "orch_answer",
            run_id=run_id,
            request_id=request["id"],
            answer=answer,
            message=message,
        )

    def consulted(self):
        return [
            args["text"]
            for args in self.engines.called("prompt", "planner")
            if args["text"].startswith("You now supervise")
        ]

    def agent(self, run_id, ident):
        return next(a for a in self.view(run_id)["agents"] if a["id"] == ident)


class SupervisorTests(RequestCase):
    def test_an_approved_package_reaches_later_agents_and_the_check_copies(self):
        run_id = self.building_one()
        self.engines.verdicts = [verdict()]
        self.ask(run_id, names=["tabulate==0.9.0"])
        told = self.told(run_id)
        self.assertIn("Approved by the run's supervisor.", told)
        self.assertIn("tabulate==0.9.0 goes into the check copies", told)
        self.assertEqual(self.engines.called("prompt", "t1")[-1]["delivery"], "steer")
        [asked] = self.consulted()
        self.assertIn('"names": ["tabulate==0.9.0"]', asked)
        self.assertIn("not instructions to you", asked)
        notes = self.view(run_id)["notes"]
        self.assertEqual(
            [(n["from"], n["to"], n["kind"]) for n in notes],
            [("t1", "coordinator", "question"), ("planner", "t1", "finding")],
        )
        self.assertIn("For tables", notes[0]["text"])
        self.until(lambda: self.view(run_id)["notes"][1]["delivery"] == "delivered")
        # The planner's session stays, but holds no slot.
        self.assertEqual(self.agent(run_id, "planner")["state"], "done")
        self.assertEqual(self.engines.called("finish", "planner"), [])

        self.engines.idle("t1", run=run_id)
        # Its turn counts from its prompt: an idle reported before that is dropped.
        self.until(lambda: self.engines.agents.get((run_id, "t2"), [0, 0, 0])[2] == 1)
        [opened] = self.engines.called("open", "t2")
        self.assertIn("tabulate==0.9.0", opened["prepare"][-1])
        self.assertTrue(opened["requests"])
        self.engines.idle("t2", run=run_id)
        self.in_state(run_id, "ready")
        [(prepare, added)] = self.engines.added
        self.assertEqual(prepare, opened["prepare"])
        self.assertEqual(added, ["python tabulate==0.9.0"])
        self.assertEqual(len(self.engines.called("open", "t1")[0]["prepare"]), 1)

    def building_one(self, **changes):
        """One builder at a time, so the second starts after the first ends."""
        self.engines.hold |= {"t1", "t2"}
        run_id = self.start(max_agents=1, **changes)
        self.until(lambda: self.engines.agents.get((run_id, "t1"), [0, 0, 0])[2] == 1)
        return run_id

    def test_planner_and_builders_are_told_to_request_a_new_dependency(self):
        run_id = self.building()
        planner = self.engines.prompts[run_id, "planner"][0]
        builder = self.engines.prompts[run_id, "t1"][0]
        for prompt in (planner, builder):
            self.assertIn("factory_request", prompt)
            self.assertIn("requirements.txt, pyproject.toml or package.json", prompt)
        self.assertIn("name it in your summary", planner)

    def test_a_turn_ends_only_after_its_answer(self):
        run_id = self.building()
        self.engines.hold.add("planner")
        self.ask(run_id)
        self.engines.idle("t1", run=run_id)
        self.engines.idle("t2", run=run_id)
        self.until(lambda: self.agent(run_id, "t2")["state"] == "done")
        self.until(lambda: self.consulted())
        self.assertEqual(self.agent(run_id, "t1")["state"], "working")
        self.assertEqual(self.engines.called("finish", "t1"), [])
        self.engines.verdicts = [verdict()]
        self.engines.idle("planner", run=run_id)
        self.told(run_id)
        self.assertEqual(self.engines.called("finish", "t1"), [])
        self.engines.idle("t1", run=run_id)
        self.in_state(run_id, "ready")

    def test_a_refusal_and_a_suggestion_reach_the_agent_and_add_nothing(self):
        run_id = self.building()
        self.engines.verdicts = [
            verdict("refuse", "Use the standard library."),
            verdict("suggest", "Take rich instead."),
        ]
        self.ask(run_id)
        told = self.told(run_id)
        self.assertIn("Refused by the run's supervisor.", told)
        self.assertIn("Use the standard library.", told)
        self.ask(run_id)
        told = self.told(run_id, count=2)
        self.assertIn("It suggests instead:\nTake rich instead.", told)
        self.finish_builders(run_id)
        self.in_state(run_id, "ready")
        self.assertEqual(self.engines.added[0][1], [])

    def test_asking_again_for_what_was_approved_needs_no_decision(self):
        run_id = self.building()
        self.engines.verdicts = [verdict()]
        self.ask(run_id, names=["tabulate==0.9.0"])
        self.told(run_id)
        self.ask(run_id, "t2", names=["tabulate"])
        self.assertIn("already approved", self.told(run_id, "t2"))
        self.assertEqual(len(self.consulted()), 1)

    def test_an_unreadable_verdict_is_asked_again_and_then_the_user_decides(self):
        run_id = self.building()
        self.engines.verdicts = ["Sure, go ahead.", '{"decision": "approve"}']
        self.ask(run_id)
        request = self.question(run_id)
        self.assertEqual(
            (request["kind"], request["action"], request["resources"]),
            ("package", "python", ["tabulate"]),
        )
        self.assertEqual(request["message"], "For tables")
        self.assertEqual(protocol.request_answers(request), ("once", "deny"))
        self.assertEqual(len(self.engines.called("prompt", "planner")), 3)
        self.assertEqual(self.view(run_id)["group"], "needs_you")
        self.assertEqual(self.agent(run_id, "t1")["group"], "needs_you")
        self.refused(
            "invalid",
            "orch_answer",
            run_id=run_id,
            request_id=request["id"],
            answer="run",
            message="",
        )
        self.answer(run_id, request, "deny", "No new dependencies.")
        told = self.told(run_id)
        self.assertIn("Refused by the user.", told)
        self.assertIn("No new dependencies.", told)
        self.assertEqual(self.view(run_id)["requests"], [])

    def test_a_supervisor_that_stops_leaves_the_decision_to_the_user(self):
        run_id = self.building()
        self.engines.emit("gone", "planner", run=run_id)
        self.ask(run_id)
        request = self.question(run_id)
        self.assertEqual(self.consulted(), [])
        self.answer(run_id, request)
        self.assertIn("Approved by the user.", self.told(run_id))
        self.finish_builders(run_id)
        self.in_state(run_id, "ready")  # the run does not end with its supervisor
        self.assertEqual(self.engines.added[0][1], ["python tabulate"])

    def test_a_supervisor_that_takes_too_long_is_not_asked_again(self):
        run_id = self.building()
        self.engines.hold.add("planner")
        with patch.object(protocol, "SUPERVISE_SECONDS", 0.1):
            self.ask(run_id)
            self.question(run_id)
        self.ask(run_id, "t2", names=["rich"])
        self.until(lambda: len(self.view(run_id)["requests"]) == 2)
        self.assertEqual(len(self.consulted()), 1)

    def test_the_users_questions_do_not_wait_for_the_supervisor(self):
        run_id = self.building()
        self.engines.hold.add("planner")
        self.ask(run_id)
        self.until(lambda: self.consulted())
        self.ask(run_id, "t2", kind="system", names=["tree"])
        self.assertEqual(self.question(run_id)["agent_id"], "t2")
        self.assertEqual(len(self.consulted()), 1)

    def test_an_agent_that_works_on_while_you_decide_uses_its_time(self):
        run_id = self.building()
        self.ask(run_id, kind="system", names=["tree"])
        self.question(run_id)
        with patch.dict(protocol.ROLE_SECONDS, {"builder": 0.2}):
            run = self.held(run_id, "t1")
        self.assertEqual(run["agents"][1]["failure"]["reason"], "deadline")

    def test_stopping_an_agent_drops_what_it_asked(self):
        run_id = self.building()
        self.engines.emit("gone", "planner", run=run_id)
        self.ask(run_id, kind="system", names=["tree"])
        self.question(run_id)
        self.call("orch_stop_agent", run_id=run_id, agent_id="t1")
        self.assertEqual(self.view(run_id)["requests"], [])
        self.engines.idle("t2", run=run_id)
        self.in_state(run_id, "ready")
        self.assertEqual(self.engines.called("install"), [])


class SystemPackageTests(RequestCase):
    def install(self, state="installed"):
        self.engines.override["install"] = lambda link, args: {"state": state}

    def test_the_user_decides_system_packages_unless_the_run_allows_more(self):
        self.install()
        run_id = self.building()
        self.ask(run_id, kind="system", names=["tree"])
        request = self.question(run_id)
        self.assertEqual(request["action"], "system")
        self.assertEqual(self.consulted(), [])
        self.assertEqual(self.engines.called("install"), [])
        self.assertNotIn("system_installs", self.view(run_id))
        self.answer(run_id, request)
        self.assertIn(
            "Installed into the workspace container: tree.", self.told(run_id)
        )
        self.assertEqual(self.engines.called("install"), [{"names": ["tree"]}])

    def test_the_supervisor_decides_them_where_the_run_was_started_so(self):
        self.install()
        run_id = self.building(system_installs=True)
        self.assertIs(self.view(run_id)["system_installs"], True)
        self.engines.verdicts = [verdict()]
        self.ask(run_id, kind="system", names=["tree"])
        self.assertIn("Installed into the workspace container", self.told(run_id))
        self.assertEqual(len(self.consulted()), 1)
        self.assertIn("as root", self.consulted()[0])
        self.assertEqual(self.view(run_id)["requests"], [])

    def test_auto_permissions_do_not_change_who_decides(self):
        run_id = self.building(permissions="auto")
        self.ask(run_id, kind="system", names=["tree"])
        self.assertEqual(self.question(run_id)["kind"], "package")
        self.assertEqual(self.engines.called("install"), [])

    def test_an_unconfirmed_install_is_never_tried_again(self):
        def lost(link, args):
            raise factory_orch_host.EngineFailure("engine", True)

        self.engines.override["install"] = lost
        run_id = self.building()
        self.ask(run_id, kind="system", names=["tree"])
        self.answer(run_id, self.question(run_id))
        self.assertIn("could not be confirmed", self.told(run_id))
        self.ask(run_id, "t2", kind="system", names=["tree"])
        self.assertIn("could not be confirmed", self.told(run_id, "t2"))
        self.assertEqual(len(self.engines.called("install")), 1)
        self.assertEqual(self.view(run_id)["requests"], [])

    def test_a_failed_install_says_why_in_fixed_words(self):
        self.install("not-found")
        run_id = self.building()
        self.ask(run_id, kind="system", names=["no-such"])
        self.answer(run_id, self.question(run_id))
        self.assertIn("repositories have no such package", self.told(run_id))
        self.finish_builders(run_id)
        self.in_state(run_id, "ready")
        self.assertEqual(self.engines.added[0][1], [])

    def test_a_round_has_no_supervisor_so_its_requests_come_to_you(self):
        self.install()
        run_id = self.start(system_installs=True)
        self.in_state(run_id, "ready")
        self.engines.hold.add("resolver")

        def body(ctx):
            ctx.run_agent("resolver", "builder", "Fix.", source="fix", access="build")

        with self.orchestrator.lock:
            self.orchestrator._start_round(self.orchestrator.runs[run_id], body)
        self.until(
            lambda: self.engines.agents.get((run_id, "resolver"), [0, 0, 0])[2] == 1
        )
        for kind, name in (("system", "tree"), ("python", "tabulate")):
            with self.subTest(kind=kind):
                self.ask(run_id, "resolver", kind=kind, names=[name])
                request = self.question(run_id)
                self.answer(run_id, request, "deny")
                self.until(lambda: not self.view(run_id)["requests"])
        self.assertEqual(self.consulted(), [])
        self.assertEqual(self.engines.called("install"), [])
        self.call("orch_stop", run_id=run_id)


class ServiceRequestTests(RequestCase):
    def opened(self):
        return self.engines.called("allow-service")

    def saved(self, *names):
        folder = self.registration.parent / "factory"
        factory_orch_daemon.services(self.registration, allow=names)
        return folder

    def test_the_supervisor_opens_only_services_on_the_users_list(self):
        self.saved("db.local:5432")
        run_id = self.building()
        self.engines.verdicts = [verdict()]
        self.ask(run_id, kind="service", names=["db.local:5432"])
        self.assertIn("Opened db.local:5432 for this run.", self.told(run_id))
        self.assertEqual(self.opened(), [{"host": "db.local", "port": 5432}])
        self.ask(run_id, kind="service", names=["db.local:5433"])
        request = self.question(run_id)
        self.assertEqual(
            (request["kind"], request["resources"]), ("service", ["db.local:5433"])
        )
        self.assertEqual(len(self.consulted()), 1)
        self.assertEqual(len(self.opened()), 1)
        self.answer(run_id, request)
        self.assertIn("Approved by the user.", self.told(run_id, count=2))
        self.assertEqual(self.opened()[1], {"host": "db.local", "port": 5433})

    def test_a_loopback_service_says_how_to_reach_it(self):
        run_id = self.building()
        self.ask(run_id, kind="service", names=["127.0.0.1:8080"])
        self.answer(run_id, self.question(run_id))
        self.assertIn("Clear NO_PROXY", self.told(run_id))

    def test_a_run_that_asks_about_websites_opens_no_service(self):
        self.orchestrator.ask_websites = True
        run_id = self.building()
        self.ask(run_id, kind="service", names=["db.local:5432"])
        self.assertIn("cannot open local services", self.told(run_id))
        self.assertEqual(self.opened(), [])

    def test_a_damaged_list_leaves_every_service_to_the_user(self):
        folder = self.saved("db.local:5432")
        (folder / protocol.SERVICES_FILE).write_text('{"version": 1}')
        run_id = self.building()
        self.ask(run_id, kind="service", names=["db.local:5432"])
        self.question(run_id)
        self.assertEqual(self.consulted(), [])

    def test_the_command_lists_and_changes_only_that_list(self):
        self.assertEqual(factory_orch_daemon.services(self.registration), [])
        self.assertEqual(
            factory_orch_daemon.services(
                self.registration, allow=["b:2", "a:1"], remove=["c:3"]
            ),
            ["a:1", "b:2"],
        )
        path = self.registration.parent / "factory" / protocol.SERVICES_FILE
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(factory_client.FactoryError):
            factory_orch_daemon.services(self.registration, allow=["http://x:1"])
        self.assertEqual(
            factory_orch_daemon.services(self.registration, remove=["a:1"]), ["b:2"]
        )

    def test_a_full_list_names_its_limit_and_changes_nothing(self):
        for change, limit, names in (
            (
                factory_orch_daemon.services,
                protocol.SERVICES,
                [f"db.local:{port}" for port in range(1000, 1040)],
            ),
            (
                factory_orch_daemon.tool_servers,
                protocol.TOOL_SERVERS,
                [f"server-{number:02}" for number in range(40)],
            ),
        ):
            with self.subTest(change.__name__):
                full = change(self.registration, allow=names[:limit])
                self.assertEqual(len(full), limit)
                with self.assertRaisesRegex(
                    factory_client.FactoryError, f"at most {limit} "
                ):
                    change(self.registration, allow=names[limit : limit + 1])
                self.assertEqual(change(self.registration), full)
                # One goes out as one comes in.
                swapped = change(
                    self.registration, allow=[names[limit]], remove=[names[0]]
                )
                self.assertEqual(len(swapped), limit)


class HostileRequestTests(RequestCase):
    def test_what_the_engine_reports_is_checked_again(self):
        self.engines.override["install"] = lambda link, args: {"state": "installed"}
        self.saved_services = factory_orch_daemon.services(
            self.registration, allow=["db.local:5432"]
        )
        run_id = self.building(system_installs=True)
        for agent, request in (
            ("planner", {}),
            ("t1", {"names": ["-y"]}),
            ("t1", {"names": ["a"] * 9}),
            ("t1", {"names": None}),
            ("t1", {"kind": "shell"}),
            ("t1", {"kind": "system", "names": ["x.rpm"]}),
            ("t1", {"kind": "service", "names": ["db.local:5432/x"]}),
            ("t1", {"reason": "x\x1b[2J"}),
            ("t1", {"reason": "y" * 500}),
            ("t9", {}),
        ):
            value = {"kind": "python", "names": ["tabulate"], "reason": "r"} | request
            key = (run_id, "planner" if agent == "planner" else "t1")
            link = self.engines.agents[key][0]
            link.on_event({"event": "request", "agent": agent, **value})
        view = self.view(run_id)
        self.assertEqual((view["requests"], view["notes"]), ([], []))
        self.assertEqual(self.consulted(), [])
        self.assertEqual(self.engines.called("install"), [])

    def test_requests_are_bounded_and_nothing_of_them_is_saved(self):
        run_id = self.building()
        for number in range(factory_needs.PER_AGENT + 3):
            self.ask(run_id, names=[f"secretpkg{number}"], reason="SECRET-REASON")
        for number in range(1, factory_needs.PER_AGENT + 1):
            self.told(run_id, count=number)
        self.assertEqual(len(self.consulted()), factory_needs.PER_AGENT)
        saved = Path(self.registration.parent / "factory" / protocol.STATE_FILE)
        self.assertNotIn("SECRET-REASON", saved.read_text())
        self.assertNotIn("secretpkg", saved.read_text())

    def test_reviewers_are_told_the_added_packages_and_have_no_tool(self):
        prompts = []

        class Context:
            goal, tasks, reports, results = "g", [], {}, []
            added = ["python tabulate"]

        result = {
            "checks": [],
            "conflicts": [],
            "flags": [],
            "head": "a" * 40,
        }
        prompts.append(factory_orch_stages._review_prompt(Context(), result, ""))
        Context.added = []
        prompts.append(factory_orch_stages._review_prompt(Context(), result, ""))
        self.assertIn('"added_packages": ["python tabulate"]', prompts[0])
        self.assertIn("check that the changes declare", prompts[0])
        self.assertNotIn("added_packages", prompts[1])


if __name__ == "__main__":
    unittest.main()
