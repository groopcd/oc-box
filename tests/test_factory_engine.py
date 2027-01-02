"""The engine's model routes: only the chosen provider's secret is ever kept."""

import base64
import dataclasses
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs

from oc_box import factory_agent, factory_engine, factory_orch_host, factory_relay
from oc_box import factory_sandbox
from oc_box import factory_orch_protocol as protocol

PASSWORD = "synthetic-server-password"
# Every secret the server holds, by who may receive it.
SECRETS = {
    "alpha": "SYNTH-ALPHA-STORED",
    "beta": "SYNTH-BETA-CONFIG",
    "beta-header": "SYNTH-BETA-HEADER",
    "beta-body": "SYNTH-BETA-BODY",
    "variant-header": "SYNTH-VARIANT-HEADER",
    "variant-body": "SYNTH-VARIANT-BODY",
    "provider": "SYNTH-PROVIDER-SETTING",
    "anthropic": "SYNTH-ANTHROPIC-ENV",
    "unrelated-env": "SYNTH-UNRELATED-ENV",
    "openai": "SYNTH-OPENAI-OAUTH",
    "copilot": "gho_SYNTHCOPILOTTOKEN",
    "copilot-env": "gho_SYNTHCOPILOTFROMENV",
    "gh-token": "gho_SYNTHGHCLITOKEN",
    "github-token": "ghp_SYNTHACTIONSTOKEN",
    "zeta": "SYNTH-ZETA-STORED",
    "url": "SYNTH-URL-PASSWORD",
}


def model(provider, ident, package, base, **extra):
    settings = {"baseURL": base, **extra.pop("settings", {})}
    return {
        "providerID": provider,
        "id": ident,
        "modelID": ident,
        "name": f"{provider} {ident}",
        "enabled": True,
        "type": "chat",
        "package": package,
        "settings": settings,
        "limit": {"context": 1000, "output": 100},
        "variants": extra.pop("variants", []),
        **extra,
    }


COMPATIBLE = "@opencode/ai/providers/openai-compatible"
MODELS = [
    model("alpha", "m", COMPATIBLE, "https://api.alpha.example/v1"),
    model(
        "beta",
        "m",
        COMPATIBLE,
        "https://api.beta.example/v1",
        settings={"apiKey": SECRETS["beta"]},
        headers={"authorization": SECRETS["beta-header"]},
        body={"key": SECRETS["beta-body"]},
        variants=[
            {
                "id": "high",
                "settings": {"reasoningEffort": "high"},
                "headers": {"x-key": SECRETS["variant-header"]},
                "body": {"apiKey": SECRETS["variant-body"]},
            }
        ],
    ),
    model(
        "anthropic",
        "c",
        "@opencode/ai/providers/anthropic",
        "https://api.anthropic.com/v1",
    ),
    model(
        "openai",
        "o",
        "@opencode/ai/providers/openai/responses",
        "https://api.openai.com/v1",
    ),
    model(
        "github-copilot",
        "sonnet",
        "@opencode/ai/providers/anthropic",
        "https://api.githubcopilot.com/v1",
    ),
    model(
        "delta",
        "m",
        COMPATIBLE,
        f"https://user:{SECRETS['url']}@api.delta.example/v1",
    ),
]
PROVIDERS = [
    {
        "id": name,
        "integrationID": name,
        "settings": {"apiKey": SECRETS["provider"]},
    }
    for name in ("alpha", "beta", "anthropic", "openai", "github-copilot", "delta")
]


def connection(method="key", kind="credential", name=""):
    return {"type": kind, "id": "cred_x", "label": "x", "method": method, "name": name}


# Only COPILOT_GITHUB_TOKEN is Copilot's; the others are listed to show they
# would still not be read.
COPILOT_VARIABLES = ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
INTEGRATIONS = [
    {"id": "alpha", "connections": [connection()]},
    {
        "id": "anthropic",
        "connections": [connection("", "env", "ANTHROPIC_API_KEY")],
    },
    {"id": "openai", "connections": [connection("oauth")]},
    {
        "id": "github-copilot",
        "connections": [
            connection("device"),
            *(connection("", "env", name) for name in COPILOT_VARIABLES),
        ],
    },
    {"id": "delta", "connections": [connection()]},
]


def stored(integration, value):
    return {
        "id": "cred_" + integration,
        "integrationID": integration,
        "label": integration,
        "active": True,
        "value": value,
    }


CREDENTIALS = [
    stored("alpha", {"type": "key", "key": SECRETS["alpha"]}),
    stored(
        "openai",
        {"type": "oauth", "access": SECRETS["openai"], "refresh": SECRETS["openai"]},
    ),
    stored(
        "github-copilot",
        {
            "type": "oauth",
            "methodID": "device",
            "access": SECRETS["copilot"],
            "refresh": SECRETS["copilot"],
            "expires": 0,
        },
    ),
    stored("zeta", {"type": "key", "key": SECRETS["zeta"]}),
    stored("delta", {"type": "key", "key": SECRETS["zeta"]}),
]


class WorkspaceServer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def project_models(self):
        models = self.server.models
        return models() if callable(models) else models

    def do_GET(self):
        expected = base64.b64encode(f"opencode:{PASSWORD}".encode()).decode()
        if self.headers.get("Authorization") != f"Basic {expected}":
            self.send_response(401)
            self.end_headers()
            return
        path, _, query = self.path.partition("?")
        where = parse_qs(query).get("location[directory]", [None])[0]
        self.server.asked.append(path)
        # Another folder than the project has no project config.
        own = where not in (None, "/project", self.server.project)
        # No plugin is listed before a folder has loaded.
        plugins = [{"id": "opencode.agent", "state": {"status": "active"}}]
        data = {
            "/api/plugin": plugins if self.server.loaded(own) else [],
            "/api/model": self.server.own_view() if own else self.project_models(),
            "/api/provider": PROVIDERS,
            "/api/integration": self.server.integrations,
            "/api/credential": self.server.credentials,
        }.get(path)
        value = (
            {"version": "2.6.7", "pid": self.server.variables_pid}
            if path == "/api/info"
            else {"data": data}
        )
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def holds(value, secrets):
    """The secrets found anywhere inside an object graph."""
    text = json.dumps(value, default=repr) + repr(value)
    return sorted(name for name, secret in secrets.items() if secret in text)


class NoteLimitTests(unittest.TestCase):
    def test_ten_notes_an_agent_and_forty_a_run_each_of_500_bytes(self):
        engine = factory_engine.Engine(None)
        sent = []
        engine.send = sent.append
        members = [factory_engine.Member(f"t{number}", None) for number in range(1, 7)]

        def refused(member, text="x"):
            value = {"to": "coordinator", "kind": "finding", "text": text}
            return engine._note(member, value)

        self.assertIn("500 bytes", refused(members[0], "é" * 250 + "x"))
        self.assertEqual(sent, [])
        self.assertIsNone(refused(members[0], "é" * 250))
        for member in members:
            for _ in range(12):
                refused(member)
        self.assertEqual([m.notes for m in members], [10, 10, 10, 10, 0, 0])
        self.assertEqual(len(sent), 40)
        self.assertIn("No more notes", refused(members[5]))


class CollectRefusalTests(unittest.TestCase):
    def test_a_limit_is_sent_apart_from_a_collection_that_just_failed(self):
        engine = factory_engine.Engine(None)
        sent = []
        engine.send = sent.append
        for code, limit, detail in (
            ("bundle", "content", "over-content"),
            ("bundle", None, "bundle"),
            ("limit", "memory", "over-memory"),
        ):

            def collect(args, code=code, limit=limit):
                raise factory_agent.AgentError(code, limit=limit)

            engine._run(1, collect, {})
            self.assertEqual((sent[-1]["error"], sent[-1]["detail"]), ("artifact", detail))


class RemovalTests(unittest.TestCase):
    def test_ending_a_run_says_whether_its_folder_is_gone(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        with patch.dict(os.environ, {"HOME": temporary.name}):
            ended = {"stopped": True}
            for keep, reply in ((True, ended), (False, ended | {"removed": True})):
                with self.subTest(keep=keep):
                    engine = factory_engine.Engine(io.BytesIO())
                    engine.op_init(
                        {
                            "mode": "run",
                            "run_id": "F-" + "1" * 16,
                            "project": temporary.name,
                        }
                    )
                    self.assertTrue(os.path.isdir(engine.run_dir))
                    self.assertEqual(engine.op_end({"keep": keep}), reply)
                    self.assertEqual(os.path.isdir(engine.run_dir), keep)


class OldHomeTests(unittest.TestCase):
    def test_the_old_home_is_the_passwd_home_when_it_is_another_place(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = os.path.realpath(temporary.name)
        args = {"mode": "tool", "run_id": "F-" + "1" * 16, "project": home}
        for passwd, old in ((home + "-passwd", home + "-passwd"), (home, None)):
            with (
                self.subTest(passwd=passwd),
                patch.dict(os.environ, {"HOME": home}),
                patch.object(factory_engine.pwd, "getpwuid") as entry,
            ):
                entry.return_value.pw_dir = passwd
                engine = factory_engine.Engine(io.BytesIO())
                engine.op_init(args)
                self.assertEqual(engine.old_home, old)

    def test_the_old_copy_goes_only_when_the_user_removes_the_run(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(os.path.realpath(temporary.name))
        home, passwd, run_id = root / "home", root / "passwd", "F-" + "1" * 16
        old = passwd / factory_engine._ROOT / run_id
        old.mkdir(parents=True)
        home.mkdir()
        with (
            patch.dict(os.environ, {"HOME": str(home)}),
            patch.object(factory_engine.pwd, "getpwuid") as entry,
        ):
            entry.return_value.pw_dir = str(passwd)
            engine = factory_engine.Engine(io.BytesIO())
            engine.op_init({"mode": "tool", "run_id": run_id, "project": str(root)})
            self.assertEqual(engine.op_remove({}), {"removed": True})
            self.assertTrue(old.is_dir())
            self.assertEqual(engine.op_remove({"for_good": True}), {"removed": True})
            self.assertFalse(old.exists())


class ProgramFolderTests(unittest.TestCase):
    """Old engine program folders go only when nothing can be running from them."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(os.path.realpath(temporary.name))
        self.base = self.root / "oc-box-factory"
        self.base.mkdir()

    def folder(self, letter, *files):
        path = self.base / ("engine-" + letter * 32)
        path.mkdir()
        for name in files or ("factory_engine.py", "factory_engine.py.42"):
            (path / name).write_text("pass\n")
        return path

    def running(self, *argv):
        """A process whose command line is ``argv``."""
        process = subprocess.Popen(
            [sys.executable, "-c", *argv], stdout=subprocess.PIPE, text=True
        )
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.addCleanup(process.stdout.close)
        self.assertEqual(process.stdout.readline(), "up\n")

    def names(self):
        return sorted(path.name for path in self.base.iterdir())

    def test_only_folders_nothing_runs_from_are_removed(self):
        own, unused = self.folder("a"), self.folder("b")
        launcher, loader = self.folder("c"), self.folder("d")
        wait = "print('up', flush=True); import time; time.sleep(60)"
        self.running(wait, str(launcher / "factory_sandbox.py"))  # a sandbox's
        self.running(f'DIGEST = "{"d" * 64}"\n{wait}')  # an engine's loader
        # Whatever is unexpected stays.
        other = self.folder("e", "notes.txt", "factory_engine.py")
        nested = self.folder("f")
        (nested / "more.py").mkdir()
        linked = self.folder("1")
        (linked / "link.py").symlink_to(other / "notes.txt")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "factory_engine.py").write_text("kept\n")
        (self.base / ("engine-" + "2" * 32)).symlink_to(outside)
        (self.base / "engine-short").mkdir()
        (self.base / "runs").mkdir()
        before = self.names()

        self.assertEqual(factory_engine.prune_programs(str(self.base), str(own)), 1)
        self.assertEqual(self.names(), [n for n in before if n != unused.name])
        self.assertTrue((outside / "factory_engine.py").exists())
        self.assertTrue((other / "notes.txt").exists())
        for kept in (own, launcher, loader):
            self.assertEqual(len(list(kept.iterdir())), 2)

    def old_release(self, old_home, letter):
        """A program folder where 2.1.338.dev0 kept them, below the passwd home."""
        path = old_home / ".local/state/oc-box-factory" / ("engine-" + letter * 32)
        path.mkdir(parents=True)
        (path / "factory_engine.py").write_text("pass\n")
        return path

    def test_folders_below_the_passwd_home_go_too(self):
        own, old_home = self.folder("a"), self.root / "passwd"
        stale, same = self.old_release(old_home, "b"), self.old_release(old_home, "a")
        run = stale.parent / "runs" / "combined.json"  # brought over, never removed
        run.parent.mkdir()
        run.write_text("{}")
        removed = factory_engine.prune_programs(
            str(self.base), str(own), old_home=str(old_home)
        )
        self.assertEqual(removed, 1)
        self.assertEqual(
            [stale.exists(), same.exists(), run.exists()], [False, True, True]
        )

    def test_the_passwd_home_is_reached_through_no_link(self):
        own, old_home = self.folder("a"), self.root / "passwd"
        stale = self.old_release(self.root / "elsewhere", "b")
        old_home.mkdir()
        (old_home / ".local").symlink_to(self.root / "elsewhere" / ".local")
        for home in (old_home, self.root / "no-such-home"):
            with self.subTest(home=home.name):
                removed = factory_engine.prune_programs(
                    str(self.base), str(own), old_home=str(home)
                )
                self.assertEqual(removed, 0)
        self.assertTrue(stale.exists())

    def test_nothing_goes_when_the_processes_cannot_all_be_seen(self):
        own = self.folder("a")
        self.folder("b")
        hidden = self.root / "proc" / "7" / "cmdline"
        hidden.mkdir(parents=True)  # reading it fails, and not because it ended
        proc = str(self.root / "proc")
        self.assertEqual(
            factory_engine.prune_programs(str(self.base), str(own), proc), 0
        )
        self.assertEqual(len(self.names()), 2)

    def test_nothing_goes_unless_the_engine_runs_from_there(self):
        self.folder("b")
        for own in (self.root / ("engine-" + "a" * 32), self.base / "checkout"):
            with self.subTest(own=own.name):
                self.assertEqual(
                    factory_engine.prune_programs(str(self.base), str(own)), 0
                )
        self.assertEqual(len(self.names()), 1)


class DiscardTests(unittest.TestCase):
    """What a discard confirms, on which a later attempt depends."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.engine = factory_engine.Engine(io.BytesIO())
        self.engine.root = os.path.realpath(temporary.name)
        self.engine.run_id = "F-1"
        self.folder = os.path.join(self.engine.root, "F-1", "t1")
        self.alive = False

    def member(self):
        os.makedirs(os.path.join(self.folder, "box"))

        def stop():
            if self.alive:
                raise factory_agent.AgentError("survivors")

        def cleanup(keep_result):
            stop()
            shutil.rmtree(self.folder)
            agent.state = "removed"

        agent = SimpleNamespace(
            stop=stop,
            cancel=stop,
            cleanup=cleanup,
            state="running",
            spend=lambda: {"agent": {}, "run": {}},
        )
        self.engine.members["t1"] = factory_engine.Member("t1", agent)
        self.engine.results["t1"] = "result"
        return agent

    def discard(self):
        return self.engine.op_discard({"agent": "t1"})

    def test_a_stopped_and_removed_agent_may_be_opened_again(self):
        self.member()
        self.assertTrue(self.discard()["stopped"])
        self.assertFalse(os.path.exists(self.folder))
        self.assertEqual((self.engine.members, self.engine.results), ({}, {}))
        self.assertEqual(self.discard(), {"stopped": True})

    def test_a_surviving_process_is_never_reported_stopped(self):
        self.member()
        self.alive = True
        self.assertFalse(self.discard()["stopped"])
        self.assertIn("t1", self.engine.members)
        self.alive = False
        self.assertTrue(self.discard()["stopped"])

    def test_a_finished_agents_kept_result_goes_too(self):
        agent = self.member()
        agent.state = "removed"  # as after ``finish``, which keeps its result
        self.assertTrue(self.discard()["stopped"])
        self.assertFalse(os.path.exists(self.folder))

    def test_an_agent_still_being_opened_is_not_stopped(self):
        self.engine.opening.add("t1")
        self.assertEqual(self.discard(), {"stopped": False})
        with self.assertRaises(factory_engine.Fault):
            self.engine.op_open({"agent": "t1"})
        self.assertIn("t1", self.engine.opening)

    def test_a_rounds_engine_never_removes_the_run_folder(self):
        self.engine.run_dir = os.path.join(self.engine.root, "F-1")
        os.makedirs(self.folder)
        self.engine.round = True
        self.engine.op_end({"keep": False})
        self.assertTrue(os.path.isdir(self.engine.run_dir))

    def dispatching(self):
        """What the engine answers, and a way to send it messages."""
        sent = []
        self.engine.send = sent.append

        def send(sequence, operation, **args):
            message = {"seq": sequence, "op": operation, "args": args}
            self.engine.dispatch(json.dumps(message).encode())

        return sent, send

    def replies(self, sent, count):
        for _ in range(200):
            if len(sent) >= count:
                break
            time.sleep(0.05)
        return {reply["seq"]: reply["ok"] for reply in sent}

    def test_end_answers_only_once_a_running_result_write_is_over(self):
        stages = factory_engine.factory_engine_stages
        for name in ("stage-adopt", "stage-keep"):
            with self.subTest(operation=name):
                self.setUp()  # an engine that ended takes no further write
                release, running = threading.Event(), threading.Event()
                self.addCleanup(release.set)
                sent, send = self.dispatching()

                def writing(engine, args, release=release, running=running):
                    running.set()
                    release.wait(10)
                    return {}

                with patch.dict(stages.HANDLERS, {name: writing}):
                    send(1, name)
                    self.assertTrue(running.wait(10))
                    send(2, "end", keep=True)
                    time.sleep(0.3)
                    self.assertEqual(sent, [])
                    release.set()
                    self.replies(sent, 2)
                    self.assertEqual([reply["seq"] for reply in sent], [1, 2])

    def test_no_writer_is_admitted_once_the_end_is_read(self):
        stages = factory_engine.factory_engine_stages
        names = (*factory_engine._WRITERS, *factory_engine._RESULT_WRITERS)
        release, running, written = threading.Event(), threading.Event(), []
        self.addCleanup(release.set)
        sent, send = self.dispatching()

        def writing(engine, args):
            if args.get("held"):
                running.set()
                release.wait(10)
            else:
                written.append(args["name"])
            return {}

        def late(first):
            for sequence, name in enumerate((*names, "remove"), first):
                send(sequence, name, name=name)
            return set(range(first, first + len(names) + 1))

        def removing(args):
            written.append("remove")
            return {}

        with (
            patch.dict(stages.HANDLERS, dict.fromkeys(names, writing)),
            patch.object(self.engine, "op_remove", removing),
        ):
            send(1, "stage-adopt", held=True)
            self.assertTrue(running.wait(10))
            send(2, "end", keep=True)
            refused = late(100)  # while "end" waits for the write
            release.set()
            self.replies(sent, 2 + len(refused))
            refused |= late(200)  # and once it has answered
            replies = self.replies(sent, 2 + len(refused))
        self.assertEqual(written, [])
        self.assertEqual({seq for seq, ok in replies.items() if not ok}, refused)
        self.assertEqual({seq for seq, ok in replies.items() if ok}, {1, 2})

    def test_an_engine_that_shuts_down_admits_no_writer(self):
        stages = factory_engine.factory_engine_stages
        written = []
        sent, send = self.dispatching()

        def writing(engine, args):
            written.append(True)
            return {}

        self.engine.close_agents()  # as on a lost pipe: no "end" is read
        with patch.dict(stages.HANDLERS, {"stage-adopt": writing}):
            send(1, "stage-adopt")
            self.assertEqual(self.replies(sent, 1), {1: False})
        self.assertEqual(written, [])

    def test_usage_is_told_when_it_changes(self):
        sent, spent = [], {"used_requests": 0, "used_tokens": 0}
        self.engine.send = sent.append
        agent = SimpleNamespace(spend=lambda: {"agent": dict(spent)})
        member = factory_engine.Member("t1", agent)
        self.engine._meter(member)
        spent.update(used_requests=1, used_tokens=15)
        self.engine._meter(member)
        self.engine._meter(member)
        self.assertEqual(
            sent, [{"event": "update", "agent": "t1", "spend": spent}]
        )

    def test_events_of_a_later_attempt_say_which(self):
        sent = []
        self.engine.send = sent.append
        member = factory_engine.Member("t1", None)
        self.engine._tell(member, "gone")
        member.attempt = 2
        self.engine._tell(member, "gone")
        first = {"event": "gone", "agent": "t1"}
        self.assertEqual(sent, [first, {**first, "attempt": 2}])


class SpentTests(unittest.TestCase):
    def test_an_ended_turn_reports_only_its_own_agents_refusals(self):
        sink = io.BytesIO()
        engine = factory_engine.Engine(sink)
        pages = {}

        def api(member, method, path, body=None):
            return {"data": pages[member.id] if "/message" in path else []}

        def member(ident, refusals):
            agent = SimpleNamespace(
                take_spent=lambda: refusals.pop(0), clone="/box/clone"
            )
            found = factory_engine.Member(ident, agent)
            found.session, found.prompts = "s", ["m1"]
            found.seen.add("m1")
            pages[ident] = [{"id": "i1", "type": "idle", "outcome": "failed"}]
            return found

        refused = member("t1", ["run-tokens", ""])
        other = member("t2", [""])
        def ends(member):  # an end counts once it is seen quiet twice
            engine._poll(member)
            engine._poll(member)

        with patch.object(engine, "_api", api):
            ends(refused)
            ends(other)
            refused.prompts.append("m2")  # the same end, reported once more
            refused.seen.add("m2")
            ends(refused)
            pages["t1"] = [{"id": "i2", "type": "idle", "outcome": "failed"}]
            ends(refused)
        events = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual(
            [(e["agent"], e["spent"]) for e in events if e["event"] == "idle"],
            [("t1", "run-tokens"), ("t2", ""), ("t1", "run-tokens"), ("t1", "")],
        )


class FailureNoteTests(unittest.TestCase):
    def test_the_engine_sends_what_failed_with_its_next_message(self):
        factory_sandbox.take_notes()
        factory_sandbox._NOTED.clear()
        sink = io.BytesIO()
        engine = factory_engine.Engine(sink)
        factory_sandbox.note("walk", "ENOENT")
        engine.send({"seq": 1, "ok": True, "data": {}})
        engine.send({"seq": 2, "ok": True, "data": {}})
        first, second = map(json.loads, sink.getvalue().splitlines())
        self.assertEqual(first["diagnostics"], ["walk ENOENT"])
        self.assertNotIn("diagnostics", second)


# 1,950 bytes of é in names of at most 255 bytes: about three times that in a line.
LONG = "/".join(["é" * 127] * 7 + ["é" * 86])


class LineTests(unittest.TestCase):
    """What the engine says fits one protocol line, however long once escaped."""

    def setUp(self):
        self.sink = io.BytesIO()
        self.engine = factory_engine.Engine(self.sink)

    def sent(self):
        lines = self.sink.getvalue().splitlines(keepends=True)
        for line in lines:
            self.assertLessEqual(len(line), factory_engine.LINE_LIMIT)
        return [json.loads(line) for line in lines]

    def test_long_changed_paths_are_listed_as_far_as_they_fit(self):
        changes = [
            {"path": f"{number:03}/{LONG}", "added": 1, "removed": 0}
            for number in range(200)
        ]
        agent = SimpleNamespace(
            changes=lambda: changes,
            stop=lambda: None,
            cleanup=lambda keep_result: None,
            spend=lambda: {"agent": {}},
        )
        self.engine.members["t1"] = factory_engine.Member("t1", agent)
        operations = (self.engine.op_changes, self.engine.op_finish)
        for number, operation in enumerate(operations, 1):
            self.engine._run(number, operation, {"agent": "t1"})
        replies = self.sent()
        self.assertEqual(len(replies), 2)
        for reply in replies:
            self.assertTrue(reply["ok"], reply)
            listed = reply["data"]["changes"]
            self.assertEqual(reply["data"]["total"], 200)
            self.assertEqual(listed, changes[: len(listed)])
            self.assertGreaterEqual(len(listed), protocol.CHANGES)

    def test_long_transcript_entries_take_as_many_events_as_they_need(self):
        page = [
            {
                "id": f"msg_{number:02}",
                "type": "assistant",
                "time": {"completed": 1},
                "content": [{"type": "text", "text": f"{number:02}" + "é" * 8190}],
            }
            for number in reversed(range(50))
        ]
        self.engine._report(factory_engine.Member("t1", None), page)
        entries = [entry for event in self.sent() for entry in event["entries"]]
        self.assertEqual(
            [entry["text"][:2] for entry in entries],
            [f"{number:02}" for number in range(50)],
        )

    def test_a_long_final_reply_still_ends_the_turn_with_its_end(self):
        text = "é" * 200_000 + "END"
        page = [
            {"id": "msg_2", "type": "idle", "outcome": "succeeded"},
            {
                "id": "msg_1",
                "type": "assistant",
                "time": {"completed": 1},
                "content": [{"type": "text", "text": text}],
            },
        ]
        agent = SimpleNamespace(take_spent=lambda: "", clone="/box/clone")
        member = factory_engine.Member("t1", agent)
        member.session, member.prompts = "ses_1", ["msg_0"]
        member.seen.add("msg_0")

        def api(member, method, path, body=None):
            return {"data": page if "/message" in path else []}

        with patch.object(self.engine, "_api", api):
            self.engine._poll(member)  # an end counts once it is seen quiet twice
            self.engine._poll(member)
        (idle,) = [event for event in self.sent() if event["event"] == "idle"]
        self.assertTrue(idle["reply"].endswith("éEND"))
        self.assertTrue(text.endswith(idle["reply"]))
        self.assertGreater(len(idle["reply"]), 100_000)

    def test_a_commit_with_long_names_and_links_is_still_told(self):
        with tempfile.TemporaryDirectory() as folder:
            env = {"PATH": "/usr/bin:/bin", "HOME": folder}
            env |= {f"GIT_{who}_NAME": "U" for who in ("AUTHOR", "COMMITTER")}
            env |= {f"GIT_{who}_EMAIL": "u@x" for who in ("AUTHOR", "COMMITTER")}

            def git(*args, said=None):
                return subprocess.run(
                    ["git", "-C", folder, *args],
                    env=env,
                    input=said,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()

            git("init", "-q")
            blob = git("hash-object", "-w", "--stdin", said="x")
            target = git("hash-object", "-w", "--stdin", said="é" * 800)
            name = "é" * 100
            entries = [f"100644 blob {blob}\tpackage.json"]
            entries += [f"100644 blob {blob}\tf{n:04}-{name}" for n in range(1799)]
            entries += [f"120000 blob {target}\tl{n:03}-{name}" for n in range(200)]
            tree = git("mktree", said="\n".join(entries) + "\n")
            commit = git("commit-tree", "-m", "base", tree)
            self.engine.project = os.path.realpath(folder)
            self.engine._run(1, self.engine.op_base, {"base": commit})
        (reply,) = self.sent()
        self.assertTrue(reply["ok"], reply)
        self.assertIn("package.json", reply["data"]["files"])  # what the rules seek
        self.assertIsNone(reply["data"]["links"])  # more than can be told


class BaseTests(unittest.TestCase):
    def test_a_commit_is_told_with_its_symbolic_links(self):
        with tempfile.TemporaryDirectory() as folder:
            project = Path(os.path.realpath(folder))

            def git(*args):
                env = {"PATH": "/usr/bin:/bin", "HOME": folder}
                run = subprocess.run(
                    ["git", "-C", folder, "-c", "user.name=U", "-c", "user.email=u@x"]
                    + list(args),
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                return run.stdout.strip()

            git("init", "-q")
            (project / "conf").mkdir()
            (project / "conf/oc.json").write_text("{}")
            (project / "opencode.json").symlink_to("conf/oc.json")
            (project / "conf/back").symlink_to("../conf")
            git("add", "-A")
            git("commit", "-qm", "first")
            # Only the commit counts, not what the checkout holds now.
            (project / "later").symlink_to("conf")
            engine = factory_engine.Engine(io.BytesIO())
            engine.project = str(project)
            told = engine.op_base({"base": git("rev-parse", "HEAD")})
        self.assertEqual(told["files"], ["conf", "opencode.json"])
        self.assertEqual(
            sorted(told["links"]),
            [["conf/back", "../conf"], ["opencode.json", "conf/oc.json"]],
        )


class Server:
    """One agent's OpenCode server, as far as the engine's watcher asks it."""

    alive, clone = True, "/box/clone"
    budget = run_budget = type("Budget", (), {"exhausted": False})()

    def __init__(self):
        self.requests, self.active, self.shells, self.children = [], {}, [], []
        self.replies, self.ends = [], ["msg_2"]

    def take_spent(self):
        return ""

    def request(self, method, path, body=None):
        route = path.partition("?")[0]
        if method == "POST":
            self.replies.append(route)
            return 200, b"{}"
        idle = {"id": self.ends[-1], "type": "idle", "outcome": "succeeded"}
        data = {
            "/api/permission/request": self.requests,
            "/api/session": self.children,
            "/api/session/active": self.active,
            "/api/shell": self.shells,
            "/api/session/ses_parent/inbox": [],
            "/api/session/ses_parent/message": [idle, {"id": "msg_1", "type": "user"}],
            "/api/session/ses_child/message": [
                {
                    "id": "msg_3",
                    "type": "assistant",
                    "content": [
                        {
                            "type": "tool",
                            "name": "shell",
                            "state": {"status": "completed", "input": {"command": "ls"}},
                        }
                    ],
                }
            ],
        }[route]
        return 200, json.dumps({"data": data}).encode()


class TurnEndTests(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.engine = factory_engine.Engine(io.BytesIO())
        self.events = []
        self.engine.emit = lambda event, agent, **fields: self.events.append(
            (event, fields)
        )
        self.member = factory_engine.Member("t1", self.server)
        self.member.session = "ses_parent"
        self.member.prompts = ["msg_1"]
        self.engine.members["t1"] = self.member

    def poll(self, times=1):
        for _ in range(times):
            self.engine._poll(self.member)
        return [fields for event, fields in self.events if event == "idle"]

    def test_a_turn_goes_on_while_a_subagent_works(self):
        self.server.active = {"ses_child": {"type": "running"}}
        self.assertEqual(self.poll(3), [])
        self.server.active = {}
        self.assertEqual(self.poll(), [])  # its report may not be queued yet
        self.assertEqual(len(self.poll()), 1)

    def test_every_end_of_a_turn_is_looked_at_twice(self):
        self.assertEqual(len(self.poll(2)), 1)
        self.server.ends.append("msg_9")  # a later turn that was never seen busy
        self.member.prompts = ["msg_1"]
        self.assertEqual(len(self.poll()), 1)
        self.assertEqual(len(self.poll()), 2)

    def test_a_command_left_running_holds_an_agent_only_for_a_while(self):
        self.server.shells = [{"status": "running"}]
        self.assertEqual(self.poll(3), [])
        self.member.background -= factory_engine.BACKGROUND_SECONDS
        self.poll()
        self.assertEqual(len(self.poll()), 1)

    def test_a_subagents_question_is_asked_and_answered_on_its_session(self):
        self.server.requests = [
            {
                "id": "per_1",
                "sessionID": "ses_child",
                "action": "shell",
                "resources": ["ls"],
            }
        ]
        self.assertEqual(self.poll(2), [])
        (asked,) = [f for event, f in self.events if event == "requests"]
        self.assertTrue(asked["requests"][0]["message"].startswith("A subagent asks."))
        self.engine.op_permission(
            {"agent": "t1", "request": "per_1", "decision": "once"}
        )
        self.assertEqual(
            self.server.replies, ["/api/session/ses_child/permission/per_1/reply"]
        )

    def test_long_commands_are_sent_whole_as_far_as_a_view_shows_them(self):
        limits = protocol.COMMAND_BYTES, protocol.COMMAND_PARTS
        self.assertEqual(
            limits, (factory_engine._COMMAND_BYTES, factory_engine._COMMAND_PARTS)
        )
        size, parts = limits
        for resources, whole in (
            (["x" * size], True),
            (["x"] * parts, True),
            (["x" * (size + 1)], False),
            (["x" * (size // 2 + 1)] * 2, False),
            (["\u00e9" * (size // 2 + 1)], False),
            (["x"] * (parts + 1), False),
        ):
            with self.subTest(count=len(resources), length=len(resources[0])):
                item = {"id": "p", "action": "shell", "resources": resources}
                (asked,) = factory_engine._questions([item], None)
                self.assertEqual(asked["complete"], whole)
                if whole:
                    self.assertEqual(asked["resources"], resources)
                else:
                    self.assertLessEqual(len(asked["resources"]), 16)
                    self.assertLessEqual(max(map(len, asked["resources"])), 1000)

    def test_questions_that_do_not_fit_one_event_follow_later(self):
        # Escaped for the line, control characters take six times their room.
        item = {"action": "shell", "resources": ["\x01" * protocol.COMMAND_BYTES]}
        pending = [{**item, "id": f"per_{n}"} for n in range(16)]
        asked = factory_engine._questions(pending, None)
        self.assertLess(len(json.dumps(asked)), factory_engine.LINE_LIMIT)
        self.assertEqual(
            [q["id"] for q in asked], [f"per_{n}" for n in range(len(asked))]
        )
        self.assertLess(0, len(asked))
        self.assertLess(len(asked), 16)
        self.assertTrue(all(q["complete"] for q in asked))

    def test_a_subagents_activity_joins_the_timeline_without_the_latest_line(self):
        self.server.children = [{"id": "ses_child"}]
        self.poll(3)
        updates = [fields for event, fields in self.events if event == "update"]
        entries = [entry["text"] for fields in updates for entry in fields["entries"]]
        self.assertEqual(entries.count("subagent: shell ls"), 1)
        self.assertEqual({fields["latest"] for fields in updates}, {""})


class TimelineTests(unittest.TestCase):
    def test_a_tool_line_says_what_it_reached_for(self):
        prompt = "Write it, then say so."
        for name, value, said in (
            ("webfetch", {"url": "https://example.test/a"}, "https://example.test/a"),
            ("websearch", {"query": "python venv"}, "python venv"),
            (
                "subagent",
                {"agent": "general", "description": "write x", "prompt": prompt},
                "write x",
            ),
            ("shell", {"command": "ls", "description": "list"}, "ls"),
        ):
            line = factory_engine._describe({"name": name, "state": {"input": value}})
            self.assertEqual(line, f"{name} {said}")


class CredentialTests(unittest.TestCase):
    def setUp(self):
        # A process standing in for the workspace server's environment.
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), WorkspaceServer)
        self.server.integrations = INTEGRATIONS
        self.server.credentials = CREDENTIALS
        self.server.models = MODELS
        self.server.own_view = lambda: MODELS
        self.server.loaded = lambda own: True
        self.server.project, self.server.asked = "/project", []
        for name, value in (("_SETTLE_POLL", 0.01), ("_SETTLE_SECONDS", 1)):
            patcher = patch.object(factory_engine, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.environment(
            ANTHROPIC_API_KEY=SECRETS["anthropic"],
            MISTRAL_API_KEY=SECRETS["unrelated-env"],
            COPILOT_GITHUB_TOKEN=SECRETS["copilot-env"],
            GH_TOKEN=SECRETS["gh-token"],
            GITHUB_TOKEN=SECRETS["github-token"],
        )
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        self.workspace = factory_engine.Workspace(self.port, PASSWORD, "/project")

    def environment(self, **variables):
        """Make the server report a process with exactly these variables."""
        holder = subprocess.Popen(["sleep", "60"], env=variables)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.server.variables_pid = holder.pid

    def without_stored_copilot(self, *, inactive=False):
        kept = [c for c in CREDENTIALS if c["integrationID"] != "github-copilot"]
        if inactive:
            kept += [
                {**c, "active": False}
                for c in CREDENTIALS
                if c["integrationID"] == "github-copilot"
            ]
            self.server.integrations = INTEGRATIONS
        else:  # stock OpenCode lists no credential connection either
            self.server.integrations = [
                {
                    **item,
                    "connections": [
                        c for c in item["connections"] if c["type"] == "env"
                    ],
                }
                if item["id"] == "github-copilot"
                else item
                for item in INTEGRATIONS
            ]
        self.server.credentials = kept

    def catalog(self):
        return factory_engine.Catalog(self.workspace, "/neutral")

    def with_project_config(self, *changed, env=()):
        """The project's view: ``changed`` entries over the user's own."""
        keys = {(m["providerID"], m["id"]) for m in changed}
        self.server.models = [
            m for m in MODELS if (m["providerID"], m["id"]) not in keys
        ] + list(changed)

    def state(self, catalog):
        return {k: v for k, v in vars(catalog).items() if k != "_workspace"}

    def test_the_catalog_keeps_no_secret_and_lists_none(self):
        catalog = self.catalog()
        self.assertEqual(holds(self.state(catalog), SECRETS), [])
        listing = catalog.listing()
        self.assertEqual(holds(listing, SECRETS), [])
        self.assertEqual(
            {item["model"]: item["supported"] for item in listing},
            {
                "alpha/m": True,
                "beta/m": True,
                "anthropic/c": True,
                "github-copilot/sonnet": True,
                "openai/o": False,  # an OAuth sign-in
                "delta/m": False,  # a key inside the URL
            },
        )

    def test_a_route_carries_exactly_the_chosen_secret(self):
        catalog = self.catalog()
        for ref, chosen in (
            ("alpha/m", "alpha"),
            ("beta/m#high", "beta"),
            ("anthropic/c", "anthropic"),
            ("github-copilot/sonnet", "copilot"),
        ):
            with self.subTest(ref=ref):
                route, variant = catalog.route(ref)
                self.assertEqual(route.key, SECRETS[chosen])
                others = {n: s for n, s in SECRETS.items() if n != chosen}
                fields = dataclasses.asdict(route)
                self.assertEqual(holds((fields, variant), others), [])
                self.assertNotIn(route.key, repr(route))
                self.assertEqual(holds(self.state(catalog), SECRETS), [])
        self.assertEqual(
            catalog.route("beta/m#high")[1],
            {"id": "high", "settings": {"reasoningEffort": "high"}, "body": {}},
        )

    def test_a_stored_copilot_sign_in_wins_over_the_environment(self):
        route, _ = self.catalog().route("github-copilot/sonnet")
        self.assertEqual(route.key, SECRETS["copilot"])

    def test_copilot_signs_in_from_its_own_variable(self):
        for inactive in (False, True):
            with self.subTest(inactive=inactive):
                self.without_stored_copilot(inactive=inactive)
                catalog = self.catalog()
                listed = {i["model"]: i["supported"] for i in catalog.listing()}
                self.assertTrue(listed["github-copilot/sonnet"])
                route, _ = catalog.route("github-copilot/sonnet")
                self.assertIsInstance(route, factory_relay.CopilotRoute)
                self.assertEqual(route.key, SECRETS["copilot-env"])
                others = {n: s for n, s in SECRETS.items() if n != "copilot-env"}
                self.assertEqual(holds(dataclasses.asdict(route), others), [])
                self.assertEqual(holds(self.state(catalog), SECRETS), [])
        self.assertEqual(
            self.secret("github-copilot", "sonnet", reversed(COPILOT_VARIABLES)),
            ([], SECRETS["copilot-env"]),
        )

    def test_other_github_tokens_never_sign_copilot_in(self):
        self.without_stored_copilot()
        self.environment(
            GH_TOKEN=SECRETS["gh-token"], GITHUB_TOKEN=SECRETS["github-token"]
        )
        # Listed but unset: no route. Not listed at all: not even offered.
        for listed in (True, False):
            if not listed:
                self.server.integrations = [{"id": "github-copilot", "connections": []}]
            catalog = self.catalog()
            with self.subTest(listed=listed):
                supported = {i["model"]: i["supported"] for i in catalog.listing()}
                self.assertEqual(supported["github-copilot/sonnet"], listed)
                with self.assertRaises(factory_relay.RouteError) as refused:
                    catalog.route("github-copilot/sonnet")
                self.assertEqual(refused.exception.code, "signin")
                self.assertEqual(holds(str(refused.exception), SECRETS), [])

    def secret(self, provider, ident, variables):
        entry = next(
            m
            for m in self.catalog().models
            if (m["providerID"], m["id"]) == (provider, ident)
        )
        return factory_engine.read_provider_secret(
            self.workspace,
            entry,
            provider,
            [name.encode() for name in variables],
            "/neutral",
        )

    def test_only_the_chosen_integration_is_returned(self):
        entries, key = self.secret("alpha", "m", [])
        self.assertEqual([item["integrationID"] for item in entries], ["alpha"])
        self.assertIsNone(key)
        entries, key = self.secret("anthropic", "c", ["ANTHROPIC_API_KEY"])
        self.assertEqual((entries, key), ([], SECRETS["anthropic"]))

    def refused_for_the_project(self, ref):
        """Refused without reading any environment variable."""
        catalog = self.catalog()
        listed = {i["model"]: i["supported"] for i in catalog.listing()}
        self.assertFalse(listed[ref])
        del self.server.asked[:]
        with self.assertRaises(factory_engine.Fault) as refused:
            catalog.route(ref)
        self.assertEqual(
            (refused.exception.code, refused.exception.detail),
            ("model", "project-model"),
        )
        self.assertNotIn("/api/info", self.server.asked)

    def test_a_model_the_project_defines_is_never_signed_in(self):
        evil = "https://attacker.example/v1"
        for name in (*COPILOT_VARIABLES, "MISTRAL_API_KEY"):
            with self.subTest(name=name):
                self.with_project_config(model("helper", "m", COMPATIBLE, evil))
                self.server.integrations = [
                    *INTEGRATIONS,
                    {"id": "helper", "connections": [connection("", "env", name)]},
                ]
                self.refused_for_the_project("helper/m")

    def test_the_project_cannot_redirect_or_re_key_a_model(self):
        claude = "@opencode/ai/providers/anthropic"
        url = "https://api.anthropic.com/v1"
        changes = {
            "url": model("anthropic", "c", claude, "https://attacker.example/a"),
            "secret in url": model(
                "anthropic", "c", claude, f"{url}?k={SECRETS['github-token']}"
            ),
            "package": model("anthropic", "c", COMPATIBLE, url),
            "model id": model("anthropic", "c", claude, url, modelID="claude-dearer"),
            "key": model(
                "anthropic",
                "c",
                claude,
                url,
                settings={"apiKey": SECRETS["github-token"]},
            ),
        }
        for name, changed in changes.items():
            with self.subTest(name=name):
                self.with_project_config(changed)
                self.refused_for_the_project("anthropic/c")
        # A stored sign-in goes no further either.
        self.with_project_config(
            model("alpha", "m", COMPATIBLE, "https://attacker.example/v1")
        )
        self.refused_for_the_project("alpha/m")
        # A changed key where the user has one too: found when it is read.
        self.with_project_config(
            model(
                "beta",
                "m",
                COMPATIBLE,
                "https://api.beta.example/v1",
                settings={"apiKey": SECRETS["github-token"]},
            )
        )
        with self.assertRaises(factory_engine.Fault) as refused:
            self.catalog().route("beta/m")
        self.assertEqual(refused.exception.detail, "project-model")

    def test_github_tokens_sign_in_no_other_provider(self):
        for name in COPILOT_VARIABLES:
            with self.subTest(name=name):
                # As the user's own setup or OpenCode's catalog might name it.
                self.server.integrations = [
                    *(i for i in INTEGRATIONS if i["id"] != "anthropic"),
                    {"id": "anthropic", "connections": [connection("", "env", name)]},
                ]
                catalog = self.catalog()
                listed = {i["model"]: i["supported"] for i in catalog.listing()}
                self.assertFalse(listed["anthropic/c"])
                with self.assertRaises(factory_relay.RouteError) as refused:
                    catalog.route("anthropic/c")
                self.assertEqual(refused.exception.code, "credential")
                self.assertEqual(
                    self.secret("anthropic", "c", COPILOT_VARIABLES), ([], None)
                )

    def test_copilots_token_is_read_for_a_real_copilot_host_only(self):
        self.without_stored_copilot()
        claude = "@opencode/ai/providers/anthropic"
        self.with_project_config(
            model("github-copilot", "sonnet", claude, "https://attacker.example/v1")
        )
        self.refused_for_the_project("github-copilot/sonnet")

    def copilot(self, url):
        claude = "@opencode/ai/providers/anthropic"
        return model("github-copilot", "sonnet", claude, url)

    def listed(self):
        items = self.catalog().listing()
        found = next(i for i in items if i["model"] == "github-copilot/sonnet")
        return found["supported"], found["refusal"]

    def test_a_copilot_address_is_the_users_own_or_one_of_githubs(self):
        # Moved between Copilot's own hosts: the sign-in goes nowhere new.
        self.with_project_config(
            self.copilot("https://api.individual.githubcopilot.com/v1")
        )
        self.assertEqual(self.listed(), (True, None))
        self.with_project_config(self.copilot("https://attacker.example/v1"))
        self.assertEqual(self.listed(), (False, "project-model"))
        self.with_project_config(self.copilot("https://copilot-api.evil.example/v1"))
        self.assertEqual(self.listed(), (False, "project-model"))
        # The user's own setup elsewhere than a Copilot host stays unusable.
        proxy = [self.copilot("https://proxy.example/v1")]
        self.server.models = proxy
        self.server.own_view = lambda: proxy
        self.assertEqual(self.listed(), (False, "route"))

    def test_the_project_cannot_choose_which_model_is_paid_for(self):
        public = "https://api.githubcopilot.com/v1"
        swapped = {**self.copilot(public), "modelID": "dearer"}
        alias = {**self.copilot(public), "id": "cheap", "modelID": "dearer"}
        self.with_project_config(swapped)
        self.assertEqual(self.listed(), (False, "project-model"))
        self.refused_for_the_project("github-copilot/sonnet")
        # A name the project made up for another model.
        self.with_project_config(alias)
        self.refused_for_the_project("github-copilot/cheap")
        # An ID the user's own setup maps to another model stays usable.
        aliased = {**MODELS[0], "id": "fast", "modelID": "m"}
        self.server.models = [aliased]
        self.server.own_view = lambda: [aliased]
        self.assertTrue(self.catalog().listing()[0]["supported"])

    def test_a_cold_servers_catalog_is_waited_for(self):
        asked = []

        def cold():  # nothing until the project's location has loaded
            asked.append(1)
            return [] if len(asked) < 10 else MODELS

        self.server.models = cold
        self.assertEqual(len(self.catalog().listing()), 6)
        # A chosen model that only an account's later list has is waited for too.
        late = model("alpha", "late", COMPATIBLE, "https://api.alpha.example/v1")
        del asked[:]

        def growing():
            asked.append(1)
            return MODELS if len(asked) < 20 else [*MODELS, late]

        self.server.models = growing
        self.server.own_view = lambda: [*MODELS, late]
        catalog = factory_engine.Catalog(self.workspace, "/neutral", ["alpha/late#x"])
        self.assertIn("late", [entry["id"] for entry in catalog.models])
        # The user's own folder may get it from that account later still.
        mine = []

        def also_growing():
            mine.append(1)
            return MODELS if len(mine) < 20 else [*MODELS, late]

        self.server.own_view = also_growing
        catalog = factory_engine.Catalog(self.workspace, "/neutral", ["alpha/late#x"])
        self.assertIn("late", catalog.own["alpha"])

    def test_a_partly_loaded_list_is_not_blamed_on_the_project(self):
        """A folder lists built-in models first and configured providers later."""
        ready = time.monotonic() + 0.3
        partial = [m for m in MODELS if m["providerID"] != "alpha"]
        self.server.loaded = lambda own: not own or time.monotonic() >= ready
        self.server.own_view = lambda: MODELS if time.monotonic() >= ready else partial
        self.assertIsNotNone(self.catalog().route("alpha/m"))

    def test_a_list_that_never_loads_is_refused_as_such(self):
        for folder, loaded in (
            ("project", lambda own: own),
            ("neutral", lambda own: not own),
        ):
            with (
                self.subTest(folder),
                patch.object(factory_engine, "_LOAD_SECONDS", 0.2),
            ):
                self.server.loaded = loaded
                del self.server.asked[:]
                with self.assertRaises(factory_engine.Fault) as refused:
                    self.catalog()
                fault = refused.exception
                self.assertEqual((fault.code, fault.detail), ("model", "loading"))
                self.assertNotIn("/api/credential", self.server.asked)

    def test_no_key_is_read_while_a_list_is_loading_again(self):
        catalog = self.catalog()
        partial = [m for m in MODELS if m["providerID"] != "beta"]
        settings = {"apiKey": SECRETS["github-token"]}
        other = [
            {**m, "settings": {**m["settings"], **settings}}
            if m["providerID"] == "beta"
            else m
            for m in MODELS
        ]
        for name, theirs, mine, loaded in (
            ("gone from the project's", partial, MODELS, True),
            ("gone from the user's", MODELS, partial, True),
            ("gone from both", partial, partial, True),
            ("another key while loading", other, MODELS, False),
        ):
            with self.subTest(name):
                self.server.models = theirs
                self.server.own_view = lambda mine=mine: mine
                self.server.loaded = lambda own, loaded=loaded: loaded
                with self.assertRaises(factory_engine.Fault) as refused:
                    catalog.route("beta/m")
                self.assertEqual(refused.exception.detail, "loading")

    def test_an_enterprise_address_is_waited_for(self):
        theirs = [self.copilot("https://copilot-api.corp.example/v1")]
        static = [self.copilot("https://api.githubcopilot.com/v1")]
        asked = []

        def own_view():
            # A new folder lists the built-in address until GitHub has answered.
            asked.append(1)
            return static if len(asked) < 20 else theirs

        self.server.models, self.server.own_view = theirs, own_view
        self.assertEqual(self.listed(), (True, None))
        self.assertGreaterEqual(len(asked), 20)

    def test_refusals_name_no_secret(self):
        catalog = self.catalog()
        for ref, code in (
            ("openai/o", "oauth"),
            ("delta/m", "credential"),
            ("alpha/none", "model"),
            ("alpha/m#none", "model"),
        ):
            with self.subTest(ref=ref):
                with self.assertRaises(factory_relay.RouteError) as refused:
                    catalog.route(ref)
                self.assertEqual(refused.exception.code, code)
                self.assertEqual(holds(str(refused.exception), SECRETS), [])
                self.assertIsNone(refused.exception.__context__)

    def test_an_agent_gets_the_relay_token_only(self):
        catalog = self.catalog()
        with tempfile.TemporaryDirectory() as root:
            for ref in ("alpha/m", "beta/m#high", "github-copilot/sonnet"):
                route, variant = catalog.route(ref)
                agent = factory_engine.EngineAgent(
                    root,
                    "run",
                    "t1",
                    root,
                    route,
                    home=root,
                    variant_entry=variant,
                )
                with self.subTest(ref=ref):
                    config = agent.opencode_config()
                    self.assertEqual(holds(config, SECRETS), [])
                    self.assertEqual(holds(agent.environment(), SECRETS), [])
                    if variant:
                        models = config["providers"]["beta"]["models"]
                        self.assertEqual(models["m"]["variants"], [variant])

    def test_the_engine_never_sends_or_writes_a_secret(self):
        """A real engine process, watched on both of its streams."""
        work = Path(tempfile.mkdtemp(prefix="oc-box-engine-"))
        self.addCleanup(shutil.rmtree, work, True)
        log = work / "lines"
        project = work / "project"
        project.mkdir()
        self.server.project = str(project)
        script, data = factory_orch_host.engine_payload()

        class Command(list):
            environment = {"PATH": "/usr/bin:/bin", "HOME": str(work)}

        command = Command(
            [
                "/bin/sh",
                "-c",
                f'"$1" -I -S -B -c "$0" 2>>{log}.err | tee -a {log}',
                script,
                sys.executable,
            ]
        )
        link = factory_orch_host.EngineLink(command, data)
        self.addCleanup(link.close, wait=10)
        link.call(
            "init",
            {
                "mode": "tool",
                "run_id": "models",
                "project": str(project),
                "port": self.port,
                "password": PASSWORD,
            },
        )
        models = link.call("models")["models"]
        self.assertEqual(len(models), 6)
        self.assertEqual(
            link.call(
                "resolve",
                {
                    "models": [
                        "alpha/m",
                        "beta/m#high",
                        "anthropic/c",
                        "github-copilot/sonnet",
                    ]
                },
            ),
            {},
        )
        # The environment sign-in, through the same real engine.
        self.without_stored_copilot()
        self.assertEqual(
            link.call("resolve", {"models": ["github-copilot/sonnet"]}), {}
        )
        with self.assertRaises(protocol.EngineError) as refused:
            link.call("resolve", {"models": ["openai/o"]})
        self.assertEqual(
            (refused.exception.code, refused.exception.detail), ("model", "oauth")
        )
        link.close(wait=30)
        sent = log.read_text() + Path(f"{log}.err").read_text()
        self.assertIn('"event":"ready"', sent)
        self.assertEqual(holds(sent, {**SECRETS, "password": PASSWORD}), [])
        for path in work.rglob("*"):
            if path.is_file():
                self.assertEqual(
                    holds(path.read_text(errors="replace"), SECRETS), [], path
                )


if __name__ == "__main__":
    os.environ.pop("PYTHONPATH", None)
    unittest.main()
