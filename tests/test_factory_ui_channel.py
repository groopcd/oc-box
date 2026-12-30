"""The channel to the Factory screens inside OpenCode, against hostile input."""

import contextlib
import io
import json
import os
import random
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_client, factory_orch_daemon, factory_terminal
from oc_box import factory_ui_channel, factory_ui_relay
from oc_box import factory_orch_protocol as protocol
from oc_box import factory_ui_gateway as gateway_module
from oc_box import oc_box as box
from oc_box import workspace_service

try:
    import test_factory_orch as coordinator_tests
    from fake_orchestrator import FakeOrchestrator, WORKSPACE
except ImportError:
    from tests import test_factory_orch as coordinator_tests
    from tests.fake_orchestrator import FakeOrchestrator, WORKSPACE


GENERATION = "a" * 32
RUN = "F-" + "0" * 16
HEAD = "b" * 40
START = {
    "request_key": "c" * 32 + "." + "d" * 32,
    "goal": "Add a flag.\nKeep the table.",
    "approval": "ask",
    "permissions": "ask",
    "max_agents": 3,
    "planner_model": "example-a/sol",
    "builder_model": "example-a/sol",
    "reviewer_model": "example-b/sonnet#high",
}
# One well-formed payload for every action the channel offers.
PAYLOADS = {
    "orch_snapshot": {},
    "orch_run": {"run_id": RUN},
    "orch_models": {},
    "orch_diff": {"run_id": RUN, "offset": 0},
    "orch_output": {"run_id": RUN, "check": "unit", "offset": 0},
    "orch_transcript": {"run_id": RUN, "agent_id": "planner", "offset": 0},
    "orch_alerts": {},
    "orch_start": START,
    "orch_approve": {"run_id": RUN, "plan_revision": 1},
    "orch_revise": {"run_id": RUN, "plan_revision": 1, "comment": "One task."},
    "orch_answer": {
        "run_id": RUN,
        "request_id": "q1",
        "answer": "once",
        "message": "",
    },
    "orch_message": {"run_id": RUN, "agent_id": "t1", "text": "Use the helper."},
    "orch_stop_agent": {"run_id": RUN, "agent_id": "t1"},
    "orch_retry_agent": {
        "run_id": RUN,
        "agent_id": "t1",
        "attempt": 2,
        "message": "",
    },
    "orch_fix": {"run_id": RUN, "head": "a" * 40, "round": 1, "message": ""},
    "orch_move": {"run_id": RUN, "head": "a" * 40, "round": 1},
    "orch_verify": {"run_id": RUN, "head": "a" * 40, "round": 1},
    "orch_stop": {"run_id": RUN},
    "orch_pause": {"run_id": RUN},
    "orch_resume": {"run_id": RUN},
    "orch_discard": {"run_id": RUN},
    "orch_delete": {"run_id": RUN},
    "orch_clear": {"run_ids": [RUN]},
}


def line(action="orch_snapshot", payload=None, generation=None, ident=1, **fields):
    request = {
        "v": 1,
        "id": ident,
        "action": action,
        "payload": PAYLOADS.get(action, {}) if payload is None else payload,
        "generation": generation,
        **fields,
    }
    return json.dumps(request).encode() + b"\n"


def written(action, **changes):
    """A well-formed request line of a write, with its payload changed."""
    return line(action, {**PAYLOADS[action], **changes}, GENERATION)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Waits:
    """Stands for the stop event; records how long refusals were held back."""

    def __init__(self):
        self.waited = []

    def wait(self, seconds):
        self.waited.append(seconds)

    def set(self):
        pass


class _GatewayCase(unittest.TestCase):
    def setUp(self):
        self.clock, self.waits, self.calls = Clock(), Waits(), []
        self.ready, self.start = Mock(return_value=True), Mock()
        self.outcome = lambda action: {"ok": True}

        def orch(workspace_id, action, payload, **options):
            self.assertEqual(workspace_id, WORKSPACE)
            self.calls.append((action, payload, options["generation"]))
            return self.outcome(action)

        patcher = patch.object(factory_client, "orch", orch)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.gateway = self.make()

    def make(self, **options):
        return gateway_module.Gateway(
            WORKSPACE,
            state_root=Path("/fixture"),
            ready=self.ready,
            start=self.start,
            clock=self.clock,
            stopped=self.waits,
            **options,
        )

    def ask(self, request):
        self.clock.now += 100  # no rate limit unless a test wants one
        reply = self.gateway.answer(request)
        self.assertTrue(reply.endswith(b"\n"))
        self.assertEqual(reply.count(b"\n"), 1)
        return json.loads(reply)

    def refused(self, request, code="invalid"):
        before = list(self.calls)
        self.assertEqual(self.ask(request)["error"], code, request[:200])
        self.assertEqual(self.calls, before)


class FramingTests(_GatewayCase):
    def test_anything_but_one_exact_envelope_closes_the_channel(self):
        good = line()
        cases = {
            "empty": b"",
            "bare newline": b"\n",
            "no newline": good[:-1],
            "too long": line(payload={"x": "y" * 16384}),
            "not utf-8": b'{"v":1,"\xff":1}\n',
            "a byte order mark": b"\xef\xbb\xbf" + good,
            "not json": b"GET / HTTP/1.1\n",
            "two documents": good[:-1] + good,
            "an array": b"[1,2,3]\n",
            "a string": b'"orch_apply"\n',
            "an extra key": line(extra=1),
            "a missing key": b'{"v":1,"id":1,"action":"orch_snapshot","payload":{}}\n',
            "a duplicate key": b'{"v":1,"v":1,"id":1,"action":"orch_snapshot",'
            b'"payload":{},"generation":null}\n',
            "a duplicate inside the payload": b'{"v":1,"id":1,"action":"orch_run",'
            b'"payload":{"run_id":"F-0000000000000000","run_id":"x"},"generation":null}\n',
            "NaN": b'{"v":1,"id":NaN,"action":"a","payload":{},"generation":null}\n',
            "Infinity": line(payload={}).replace(b"{}", b'{"x":Infinity}'),
            "a fraction": line(payload={}).replace(b"{}", b'{"offset":1.0}'),
            "an overflowing exponent": line(payload={}).replace(b"{}", b'{"x":1e999}'),
            "a huge integer": b'{"v":1,"id":' + b"9" * 8000 + b"}\n",
            "deep arrays": b"[" * 8000 + b"]" * 8000 + b"\n",
            "deep objects": b'{"v":' * 2000 + b"1" + b"}" * 2000 + b"\n",
            "version 2": line(v=2),
            "version true": line(v=True),
            "version text": line(v="1"),
            "id zero": line(ident=0),
            "id negative": line(ident=-1),
            "id true": line(ident=True),
            "id too large": line(ident=2**31),
            "id text": line(ident="1"),
            "action not text": line(action=["orch_snapshot"], payload={}),
            "payload a list": line(payload=[]),
            "generation short": line(generation="a" * 31),
            "generation upper": line(generation="A" * 32),
            "generation number": line(generation=1),
        }
        for name, request in cases.items():
            with self.subTest(name), self.assertRaises(gateway_module.Violation):
                self.gateway.answer(request)
        self.assertEqual(self.calls, [])
        self.start.assert_not_called()


class ActionTests(_GatewayCase):
    def test_every_coordinator_action_is_offered_or_left_out_on_purpose(self):
        # Pictures are saved by the host's CLI; the screens show none.
        left_out = {"orch_apply", "orch_recover", "orch_shutdown", "orch_shot"}
        offered = set(gateway_module.READS) | set(gateway_module.WRITES)
        # Fails when the protocol grows: decide whether the container may use it.
        self.assertEqual(set(protocol.ACTIONS), offered | left_out)
        self.assertFalse(offered & left_out)
        self.assertEqual(set(PAYLOADS), offered)

    def test_every_start_field_is_the_containers_or_the_hosts_on_purpose(self):
        offered = gateway_module.START_FIELDS
        # Set by the host, or an opt-in of the host's own CLI.
        kept = {"base", "source", "system_installs"}
        optional = {
            key for action, key, _ in protocol.OPTIONAL if action == "orch_start"
        }
        known = set(protocol._REQUESTS["orch_start"]) | optional
        # Fails when a start gains a field: decide whether the container may set it.
        self.assertEqual(known, offered | kept)
        self.assertFalse(offered & kept)

    def test_the_workspace_may_set_the_new_reviewer_and_planner_options_only(self):
        new = {"reviewer2_model": "x/o", "reviewer_web": True, "ask_first": True}
        self.assertEqual(
            {key for action, key, _ in protocol.OPTIONAL if action == "orch_start"}
            & gateway_module.START_FIELDS,
            set(new),
        )
        for options in (new, *({key: value} for key, value in new.items())):
            with self.subTest(options=sorted(options)):
                self.assertTrue(self.ask(written("orch_start", **options))["ok"])
                self.assertEqual(
                    self.calls[-1][1],
                    {**START, **options, "base": "HEAD", "source": "terminal"},
                )
        sent = len(self.calls)
        for options in (
            {**new, "system_installs": True},
            {**new, "source": "cli"},
            {"reviewer_web": False},
            {"required": []},
        ):
            with self.subTest(refused=sorted(options)):
                self.assertEqual(
                    self.ask(written("orch_start", **options))["error"], "invalid"
                )
        self.assertEqual(len(self.calls), sent)

    def test_the_container_cannot_say_a_write_came_over_ssh(self):
        for action in ("orch_answer", "orch_message"):
            self.refused(written(action, via="ssh"))

    def test_offered_actions_reach_the_coordinator_as_checked(self):
        for action in gateway_module.READS:
            self.assertTrue(self.ask(line(action))["ok"], action)
        for action in gateway_module.WRITES:
            self.assertTrue(self.ask(written(action))["ok"], action)
        self.assertEqual(
            [call[0] for call in self.calls],
            [*gateway_module.READS, *gateway_module.WRITES],
        )
        for action, payload, generation in self.calls:
            self.assertTrue(protocol.valid_request(action, payload), action)
        sent = {action: payload for action, payload, _ in self.calls}
        self.assertEqual(
            sent["orch_start"], {**START, "base": "HEAD", "source": "terminal"}
        )

    def test_apply_recover_shutdown_and_unknown_actions_are_refused(self):
        apply = {"run_id": RUN, "head": HEAD, "ack_flags": True, "ack_findings": True}
        for action, payload in (
            ("orch_apply", apply),
            ("orch_recover", {"run_id": RUN}),
            ("orch_shutdown", {}),
            ("ORCH_SNAPSHOT", {}),
            ("orch_snapshot ", {}),
            ("orch_apply\x00", apply),
            ("snapshot", {}),
            ("__class__", {}),
            ("", {}),
        ):
            with self.subTest(action):
                self.refused(line(action, payload, GENERATION))

    def test_payloads_carry_nothing_but_what_the_protocol_allows(self):
        for name, request in {
            "a host path": written("orch_stop", run_id="../../etc/passwd"),
            "an extra path": written("orch_stop", path="/etc/passwd"),
            "an argument list": written("orch_start", argv=["sh", "-c", "id"]),
            "a base commit": written("orch_start", base="a" * 40),
            "a base option": written("orch_start", base="--upload-pack=id"),
            "another source": written("orch_start", source="cli"),
            # Only the host's CLI may let the supervisor approve system packages.
            "supervisor installs": written("orch_start", system_installs=True),
            "supervisor installs off": written("orch_start", system_installs=False),
            "a workspace": written("orch_start", workspace_id="2" * 32),
            "an escape in the goal": written("orch_start", goal="x\x1b[2J"),
            "a hidden character": written("orch_start", goal="x\u202ey"),
            "a lone surrogate": written("orch_start", goal="x\ud800"),
            "a goal too long": written("orch_start", goal="x" * 4001),
            "a model with a space": written("orch_start", planner_model="a/b c"),
            "too many agents": written("orch_start", max_agents=99),
            "agents as a bool": written("orch_start", max_agents=True),
            "a key for another shape": written("orch_start", request_key="x"),
            "an unknown answer": written("orch_answer", answer="always"),
            "a message too long": written("orch_message", text="x" * 2001),
            "an unknown agent": written("orch_stop_agent", agent_id="root"),
            "a negative offset": line("orch_diff", {"run_id": RUN, "offset": -1}),
            "a path to delete": written("orch_delete", run_id="/etc/passwd"),
            "a delete of a list": written("orch_delete", run_id=[RUN]),
            "a forced delete": written("orch_delete", force=True),
            "a clear of everything": written("orch_clear", all=True),
            "a clear of one text": written("orch_clear", run_ids=RUN),
            "a clear of nested lists": written("orch_clear", run_ids=[[RUN]]),
            "a clear of objects": written("orch_clear", run_ids=[{"run_id": RUN}]),
            "a clear of numbers": written("orch_clear", run_ids=[1]),
            "a clear of a path": written("orch_clear", run_ids=[RUN, "../x"]),
            "a clear of nothing named": written("orch_clear", run_ids=None),
            "a clear naming one run twice": written("orch_clear", run_ids=[RUN, RUN]),
            "a clear of too many runs": written(
                "orch_clear", run_ids=[f"F-{n:016x}" for n in range(13)]
            ),
            "a delete without a generation": line("orch_delete"),
            "a clear without a generation": line("orch_clear"),
            "a missing field": line("orch_approve", {"run_id": RUN}, GENERATION),
            "a write without a generation": line("orch_stop"),
        }.items():
            with self.subTest(name):
                self.refused(request)

    def test_refusals_are_held_back_and_accepted_requests_are_not(self):
        self.ask(line())
        self.assertEqual(self.waits.waited, [])
        self.refused(line("orch_shutdown"))
        self.assertEqual(self.waits.waited, [0.2])


class ApplyTests(_GatewayCase):
    def request(self, payload=None, generation=GENERATION):
        return line("apply", payload or {"run_id": RUN, "head": HEAD}, generation)

    def test_without_a_host_screen_nothing_can_be_applied(self):
        self.refused(self.request(), "confirm-unavailable")

    def test_only_the_host_screen_decides(self):
        confirm = Mock(return_value=True)
        self.gateway = self.make(confirm_apply=confirm)
        self.assertTrue(self.ask(self.request())["ok"])
        confirm.assert_called_once_with(RUN, HEAD, GENERATION)
        for outcome in (False, None, "yes", 1):
            confirm.return_value = outcome
            self.refused(self.request(), "declined")
        confirm.side_effect = RuntimeError("/private/path secret")
        reply = self.ask(self.request())
        self.assertEqual(reply, {"v": 1, "id": 1, "ok": False, "error": "unverified"})
        self.assertEqual(self.calls, [])  # the gateway itself never applies

    def test_why_the_window_did_not_apply_is_passed_on(self):
        confirm = Mock()
        for code in gateway_module.APPLY_REFUSALS:
            self.gateway = self.make(confirm_apply=confirm)
            confirm.return_value = code
            with self.subTest(code=code):
                self.refused(self.request(), code)

    def test_the_container_cannot_acknowledge_or_name_anything_else(self):
        confirm = Mock(return_value=True)
        self.gateway = self.make(confirm_apply=confirm)
        for payload, generation in (
            ({"run_id": RUN, "head": HEAD, "ack_flags": True}, GENERATION),
            ({"run_id": RUN}, GENERATION),
            ({"run_id": RUN, "head": "HEAD"}, GENERATION),
            ({"run_id": RUN, "head": HEAD[:-1]}, GENERATION),
            ({"run_id": RUN + "\n", "head": HEAD}, GENERATION),
            ({"run_id": 1, "head": HEAD}, GENERATION),
            ({"run_id": RUN, "head": [HEAD]}, GENERATION),
            ({"run_id": RUN, "head": HEAD}, None),
        ):
            with self.subTest(payload=payload, generation=generation):
                self.refused(line("apply", payload, generation))
        confirm.assert_not_called()


class LimitTests(_GatewayCase):
    def burst(self, request, count):
        """Error codes of ``count`` requests with no time passing."""
        return [
            json.loads(self.gateway.answer(request)).get("error") for _ in range(count)
        ]

    def test_reads_writes_and_starts_are_rate_limited(self):
        for request, allowed, per_second in (
            (line(), 40, 20),
            (written("orch_stop"), 5, 1),
            (written("orch_delete"), 5, 1),
            (written("orch_clear"), 5, 1),
            (line("start", {}), 2, 0.1),
        ):
            with self.subTest(request=request[:60]):
                self.clock.now += 1000
                got = self.burst(request, allowed + 3)
                self.assertEqual(got, [None] * allowed + ["rate-limited"] * 3)
                self.clock.now += 1 / per_second + 0.001
                self.assertEqual(self.burst(request, 2), [None, "rate-limited"])

    def test_nothing_changes_once_the_window_is_closing(self):
        self.ready.return_value = False
        self.gateway = self.make(confirm_apply=Mock())
        self.refused(written("orch_stop"), "unavailable")
        self.refused(line("start", {}), "unavailable")
        self.refused(
            line("apply", {"run_id": RUN, "head": HEAD}, GENERATION), "unavailable"
        )
        self.start.assert_not_called()

    def test_polling_for_alerts_takes_nothing_and_starts_no_coordinator(self):
        self.refused(line("orch_alerts", {"run_id": RUN}))

        def gone(action):
            raise factory_client.FactoryError("unavailable")

        self.outcome = gone
        self.assertEqual(self.ask(line("orch_alerts", {}))["error"], "unavailable")
        self.start.assert_not_called()

    def test_start_takes_nothing_and_starts_only_the_coordinator(self):
        self.refused(line("start", {"path": "/tmp"}))
        self.refused(line("start", {}, GENERATION))
        self.start.assert_not_called()
        self.assertTrue(self.ask(line("start", {}))["ok"])
        self.start.assert_called_once_with()

    def test_failures_leave_only_fixed_codes(self):
        def fail(error):
            def outcome(action):
                raise error

            self.outcome = outcome
            return self.ask(line())

        self.assertEqual(
            fail(factory_client.FactoryError("plan-changed"))["error"], "plan-changed"
        )
        self.assertEqual(
            fail(factory_client.FactoryError("/root/secret"))["error"], "unverified"
        )
        for error in (OSError("/root/secret"), KeyError("secret"), RecursionError()):
            reply = fail(error)
            self.assertEqual(reply["error"], "unverified")
            self.assertNotIn("secret", json.dumps(reply))

    def test_an_unsendable_reply_becomes_an_error(self):
        for data in (
            {"text": "x" * gateway_module.REPLY_LIMIT},
            {"text": "\ud800"},
            {"value": float("nan")},
            {"value": object()},
        ):
            self.outcome = lambda action, data=data: data
            self.assertEqual(self.ask(line())["error"], "unverified")

    def test_random_damage_never_raises_or_forwards_what_is_not_offered(self):
        source = random.Random(20261223)
        seeds = [line(action) for action in gateway_module.READS]
        seeds += [written(action) for action in gateway_module.WRITES]
        seeds += [line("start", {}), line("orch_apply", {}, GENERATION)]
        offered = set(gateway_module.READS) | set(gateway_module.WRITES)
        tokens = [
            b'"',
            b"{",
            b"}",
            b"[",
            b"]",
            b",",
            b":",
            b"null",
            b"1",
            b"-1",
            b"orch_apply",
            b"orch_shutdown",
            b"../",
            b"\\u0000",
            b"\n",
            b"\xff",
        ]
        for _ in range(20000):
            request = bytearray(source.choice(seeds))
            for _ in range(source.randint(1, 4)):
                at = source.randrange(len(request))
                edit = source.randrange(4)
                if edit == 0:
                    del request[at : at + source.randint(1, 8)]
                elif edit == 1:
                    request[at:at] = source.choice(tokens)
                elif edit == 2:
                    request[at] = source.randrange(256)
                else:
                    request[at:at] = source.choice(seeds)[: source.randrange(40)]
                if not request:
                    break
            self.clock.now += 100
            try:
                reply = self.gateway.answer(bytes(request))
            except gateway_module.Violation:
                continue
            self.assertIn("ok", json.loads(reply))
        for action, payload, _ in self.calls:
            self.assertIn(action, offered)
            self.assertTrue(protocol.valid_request(action, payload))


def relay_command(directory, **constants):
    """The relay as the host sends it, with its folder moved for the test."""
    script = Path(factory_ui_relay.__file__).read_text("utf-8")
    constants = {
        "DIRECTORY": ('"/run/oc-box-factory-ui"', repr(str(directory))),
        **constants,
    }
    for name, (old, new) in constants.items():
        assert script.count(f"\n{name} = {old}\n") == 1, name
        script = script.replace(f"\n{name} = {old}\n", f"\n{name} = {new}\n")
    return [sys.executable, "-I", "-S", "-B", "-c", script]


def exchange(path, data, *, timeout=10):
    """Send ``data`` on one connection; all that comes back."""
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(timeout)
        client.connect(str(path))
        with contextlib.suppress(OSError):
            client.sendall(data)
        received = b""
        with contextlib.suppress(ConnectionResetError):
            while chunk := client.recv(65536):
                received += chunk
        return received


def wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def wait_for_relay(path):
    """Wait until the relay accepts; its socket file appears a step earlier."""

    def accepts():
        with socket.socket(socket.AF_UNIX) as client:
            try:
                client.connect(str(path))
            except (ConnectionRefusedError, FileNotFoundError):
                return False
        return True

    wait_for(accepts)


class RelayTests(unittest.TestCase):
    NAME = "e" * 32

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "ui"
        self.path = self.directory / f"{self.NAME}.sock"

    def relay(self, name=NAME, **constants):
        process = subprocess.Popen(
            relay_command(self.directory, **constants),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def stop():
            if process.poll() is None:
                process.kill()
            if process.stdin.closed:  # Python 3.10 would flush it again
                process.stdin = None
            process.communicate()

        self.addCleanup(stop)
        process.stdin.write(name.encode() + b"\n")
        process.stdin.flush()
        return process

    def answered(self, process, data, reply=b"reply\n"):
        """One client exchange, with the host's answer to whatever is forwarded."""
        result = []
        client = threading.Thread(
            target=lambda: result.append(exchange(self.path, data))
        )
        client.start()
        forwarded = process.stdout.readline()
        process.stdin.write(reply)
        process.stdin.flush()
        client.join(10)
        return forwarded, result[0]

    def test_one_private_socket_copies_one_line_each_way(self):
        process = self.relay()
        wait_for_relay(self.path)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(self.answered(process, b"one\ntwo\n"), (b"one\n", b"reply\n"))
        large = b"r" * 300_000 + b"\n"
        self.assertEqual(self.answered(process, b"three\n", large)[1], large)

    def test_unfinished_and_oversized_requests_never_reach_the_host(self):
        process = self.relay(CLIENT_SECONDS=("2.0", "0.3"))
        wait_for_relay(self.path)
        for data in (b"", b"no newline", b"x" * 100_000 + b"\n", b"y" * 16384 + b"\n"):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(10)
                client.connect(str(self.path))
                with contextlib.suppress(OSError):
                    client.sendall(data)
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
        # Too long only once its pieces are put together.
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(self.path))
            with contextlib.suppress(OSError):
                client.sendall(b"z" * 10_000)
                time.sleep(0.05)
                client.sendall(b"z" * 10_000 + b"\n")
                self.assertEqual(client.recv(1), b"")
        # A silent client is dropped, so the next one is served.
        with socket.socket(socket.AF_UNIX) as idle:
            idle.connect(str(self.path))
            self.assertEqual(self.answered(process, b"next\n")[0], b"next\n")

    def test_closing_stdin_ends_it_and_removes_the_socket(self):
        for waiting in (False, True):
            with self.subTest(client_waiting=waiting):
                process = self.relay()
                wait_for_relay(self.path)
                client = socket.socket(socket.AF_UNIX)
                self.addCleanup(client.close)
                if waiting:  # its request is with the host, unanswered
                    client.connect(str(self.path))
                    client.sendall(b"one\n")
                    self.assertEqual(process.stdout.readline(), b"one\n")
                process.stdin.close()
                self.assertEqual(process.wait(10), 0)
                self.assertFalse(self.path.exists())

    def test_it_refuses_a_bad_name_or_a_folder_that_is_a_link(self):
        for name in ("../x", "e" * 31, "E" * 32, "e" * 200, f"{'e' * 32}/../y"):
            with self.subTest(name=name[:40]):
                process = self.relay(name)
                self.assertEqual(process.wait(10), 2)
        self.assertFalse(self.directory.exists())
        (self.root / "elsewhere").mkdir()
        self.directory.symlink_to(self.root / "elsewhere")
        self.assertEqual(self.relay().wait(10), 2)
        self.assertEqual(list((self.root / "elsewhere").iterdir()), [])


class ChannelTests(_GatewayCase):
    """The host against a relay that does as it likes."""

    def channel(self, script, gateway=None):
        channel = factory_ui_channel.Channel(
            [sys.executable, "-I", "-c", script], gateway or self.real(), "f" * 32
        )
        self.addCleanup(channel.close)
        return channel

    def real(self, **options):
        return gateway_module.Gateway(
            WORKSPACE,
            state_root=Path("/fixture"),
            ready=self.ready,
            start=self.start,
            **options,
        )

    def test_a_hostile_relay_closes_the_channel_and_is_ended(self):
        # A traceback would be printed over the user's screen.
        escaped = []
        hook = patch.object(threading, "excepthook", escaped.append)
        hook.start()
        self.addCleanup(hook.stop)
        stay = "import time; time.sleep(60)"
        for name, output in {
            "an endless line": "b'x' * 200000",
            "garbage": "b'\\x00\\x01\\x02\\n'",
            "a bad envelope": "b'{}\\n'",
            "half a line, then the end": "b'{\"v\":1'",
        }.items():
            with self.subTest(name):
                ending = "" if "end" in name else stay
                channel = self.channel(
                    "import sys; sys.stdout.buffer.write("
                    f"{output}); sys.stdout.buffer.flush(); {ending}"
                )
                wait_for(
                    lambda channel=channel: (
                        channel.closed and channel.process.poll() is not None
                    )
                )
                channel._reader.join(10)
        self.assertEqual(self.calls, [])
        self.assertEqual(escaped, [])

    def test_nothing_after_a_violation_is_answered(self):
        requests = b"nonsense\n" + written("orch_stop")
        channel = self.channel(
            f"import sys, time; sys.stdout.buffer.write({requests!r}); "
            "sys.stdout.buffer.flush(); time.sleep(60)"
        )
        wait_for(lambda: channel.process.poll() is not None)
        self.assertEqual(self.calls, [])

    def test_closing_does_not_wait_for_a_relay_that_ignores_it(self):
        with patch.object(factory_ui_channel, "_CLOSE_SECONDS", 0.3):
            channel = self.channel("import time; time.sleep(60)")
            started = time.monotonic()
            channel.close()
        self.assertLess(time.monotonic() - started, 5)
        self.assertIsNotNone(channel.process.poll())

    def test_closing_does_not_wait_for_a_relay_that_reads_nothing(self):
        requests = line() * 30
        self.outcome = lambda action: {"text": "x" * 200_000}
        with patch.object(factory_ui_channel, "_CLOSE_SECONDS", 0.3):
            channel = self.channel(
                f"import sys, time; sys.stdout.buffer.write({requests!r}); "
                "sys.stdout.buffer.flush(); time.sleep(60)"
            )
            wait_for(lambda: self.calls)
            # No reply was read, so no further request is taken: what a relay
            # can make the host hold stays one reply.
            time.sleep(0.5)
            self.assertLessEqual(len(self.calls), 2)
            started = time.monotonic()
            channel.close()
        self.assertLess(time.monotonic() - started, 5)

    def test_closing_does_not_wait_for_an_unanswered_confirmation(self):
        asked, leave = threading.Event(), threading.Event()
        self.addCleanup(leave.set)

        def confirm(*_):
            asked.set()
            leave.wait(30)
            return False

        request = line("apply", {"run_id": RUN, "head": HEAD}, GENERATION)
        with patch.object(factory_ui_channel, "_CLOSE_SECONDS", 0.3):
            channel = self.channel(
                f"import sys, time; sys.stdout.buffer.write({request!r}); "
                "sys.stdout.buffer.flush(); time.sleep(60)",
                self.real(confirm_apply=confirm),
            )
            self.assertTrue(asked.wait(10))
            started = time.monotonic()
            channel.close()
        self.assertLess(time.monotonic() - started, 5)


class EndToEndTests(unittest.TestCase):
    """The real relay, gateway and coordinator socket; only Podman is left out."""

    def test_a_client_reads_and_changes_runs_but_cannot_apply(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        start = Mock()
        with FakeOrchestrator(root / "state", WORKSPACE, "ready") as fake:
            gateway = gateway_module.Gateway(
                WORKSPACE, state_root=root / "state", ready=lambda: True, start=start
            )
            name = "9" * 32
            channel = factory_ui_channel.Channel(
                relay_command(root / "ui"), gateway, name
            )
            path = root / "ui" / f"{name}.sock"
            try:
                wait_for_relay(path)

                def ask(action, payload=None, generation=None):
                    return json.loads(exchange(path, line(action, payload, generation)))

                snapshot = ask("orch_snapshot")["data"]
                self.assertEqual(snapshot["workspace_id"], WORKSPACE)
                generation, row = snapshot["generation"], snapshot["runs"][0]
                run = ask("orch_run", {"run_id": row["id"]})["data"]["run"]
                head = run["result"]["head"]
                self.assertEqual(
                    ask("apply", {"run_id": row["id"], "head": head}, generation),
                    {"v": 1, "id": 1, "ok": False, "error": "confirm-unavailable"},
                )
                applying = {
                    "run_id": row["id"],
                    "head": head,
                    "ack_flags": True,
                    "ack_findings": True,
                }
                self.assertEqual(
                    ask("orch_apply", applying, generation)["error"], "invalid"
                )
                self.assertEqual(fake.calls, [])
                stale = ask("orch_discard", {"run_id": row["id"]}, "0" * 32)
                self.assertFalse(stale["ok"])
                self.assertTrue(
                    ask("orch_discard", {"run_id": row["id"]}, generation)["ok"]
                )
                self.assertEqual([action for action, _ in fake.calls], ["orch_discard"])
                # A request no screen sends closes the channel for good.
                self.assertEqual(exchange(path, b"hello\n"), b"")
                wait_for(lambda: channel.closed and not path.exists())
            finally:
                channel.close()


class RemovalTests(coordinator_tests.OrchestratorCase):
    """Delete and clear through the gateway into the real coordinator, which is
    what keeps an unfinished, waiting or recoverable run."""

    ready = coordinator_tests.RemovingRunsTests.ready
    apply_run = coordinator_tests.RemovingRunsTests.apply_run
    discarded = coordinator_tests.RemovingRunsTests.discarded
    listed = coordinator_tests.RemovingRunsTests.listed

    def ask(self, action, payload, generation=None):
        gateway = gateway_module.Gateway(
            coordinator_tests.WORKSPACE,
            state_root=self.root / "state",
            ready=lambda: True,
            start=Mock(),
        )
        request = line(action, payload, generation or self.orchestrator.generation)
        return json.loads(gateway.answer(request))

    def test_only_finished_runs_can_be_removed_from_the_channel(self):
        ready = self.ready()
        recoverable = self.apply_run(self.ready(), "uncertain", "uncertain")
        applied = self.apply_run(self.ready(), "applied")
        failed = self.apply_run(self.ready(), "failed")
        discarded = self.discarded()
        planned = self.start(approval="ask")
        self.in_state(planned, "awaiting_plan")
        working = self.building()
        self.assertTrue(self.view(recoverable)["recoverable"])
        kept = {ready, recoverable, planned, working}
        for run_id in kept:
            reply = self.ask("orch_delete", {"run_id": run_id})
            self.assertEqual(reply["error"], "not-removable", run_id)
        self.assertEqual(self.listed(), kept | {applied, failed, discarded})
        stale = self.ask("orch_delete", {"run_id": applied}, "0" * 32)
        self.assertFalse(stale["ok"])
        self.assertIn(applied, self.listed())

        self.assertTrue(self.ask("orch_delete", {"run_id": applied})["ok"])
        named = sorted(kept | {failed, discarded})
        cleared = self.ask("orch_clear", {"run_ids": named})
        self.assertEqual(cleared["data"], {"ok": True, "removed": 2})
        self.assertEqual(self.listed(), kept)


class RealOwnerTests(unittest.TestCase):
    """The owner's own readiness check, which depends on the caller's context."""

    def test_the_owning_window_may_change_runs_until_it_closes(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        data = {"id": WORKSPACE, "container": "synthetic", "home": "/home/x"}
        connection = {"url": "u", "password": "p", "workspace": WORKSPACE}
        with patch.object(workspace_service, "socket_path", return_value=root):
            owner = workspace_service.Owner(box, root / "workspace.json", data)
        owner.ready = owner.bound = True
        owner.listener, owner.child = object(), Mock()
        owner.child.poll.return_value = None
        owner.connection = connection
        token = workspace_service.CONNECTION.set(connection)
        self.addCleanup(workspace_service.CONNECTION.reset, token)
        self.assertTrue(owner.factory_menu_ready())
        start = Mock()
        with (
            FakeOrchestrator(root / "state", WORKSPACE, "ready") as fake,
            patch.dict(os.environ, {factory_ui_channel.ENABLE: "1"}),
            patch.object(box, "state_root", return_value=root / "state"),
            patch.object(
                workspace_service,
                "history_worker_command",
                return_value=relay_command(root / "ui"),
            ),
        ):
            channel = box._factory_channel(
                root / "workspace.json",
                data,
                owner,
                SimpleNamespace(_ensure=start, confirm_apply=Mock()),
            )
            self.addCleanup(channel.close)
            path = root / "ui" / f"{channel.name}.sock"
            wait_for_relay(path)

            def ask(action, payload=None, generation=None):
                return json.loads(exchange(path, line(action, payload, generation)))

            snapshot = ask("orch_snapshot")["data"]
            generation, run_id = snapshot["generation"], snapshot["runs"][0]["id"]
            self.assertEqual(
                ask("start", {}), {"v": 1, "id": 1, "ok": True, "data": {"ok": True}}
            )
            start.assert_called_once_with()
            self.assertTrue(ask("orch_discard", {"run_id": run_id}, generation)["ok"])
            owner.closing = True
            self.assertEqual(
                ask("orch_stop", {"run_id": run_id}, generation)["error"],
                "unavailable",
            )
            self.assertEqual([action for action, _ in fake.calls], ["orch_discard"])


class MenuCloseTests(unittest.TestCase):
    """A coordinator start still running at close, as the channel may ask for."""

    def test_close_waits_for_a_start_and_asks_that_coordinator_to_exit(self):
        starting, release, asked = threading.Event(), threading.Event(), []
        self.addCleanup(release.set)

        def ensure(*_):
            starting.set()
            release.wait(30)

        def orch(workspace_id, action, payload=None, **options):
            asked.append(action)
            return {"runs": [], "generation": GENERATION}

        state = SimpleNamespace(state_root=lambda: Path("/fixture"), BoxError=OSError)
        menu = factory_terminal.OwnerMenu(
            state, Path("/fixture"), {"id": WORKSPACE}, None
        )
        with (
            patch.object(factory_orch_daemon, "running", return_value=False),
            patch.object(factory_orch_daemon, "ensure", side_effect=ensure) as ensured,
            patch.object(factory_client, "orch", orch),
        ):
            start = threading.Thread(target=menu._ensure)
            start.start()
            self.assertTrue(starting.wait(10))
            close = threading.Thread(target=menu.close)
            close.start()
            time.sleep(0.2)
            self.assertEqual(asked, [])  # it does not give up on the start
            release.set()
            close.join(10)
            start.join(10)
            self.assertEqual(asked, ["orch_snapshot", "orch_shutdown"])
            # Nothing starts one for a window that has closed.
            with self.assertRaises(factory_client.FactoryError):
                menu._ensure()
            ensured.assert_called_once()


class OwnerHookTests(unittest.TestCase):
    """Off unless asked for, and a failure never stops the launch."""

    def setUp(self):
        self.data = {"id": WORKSPACE, "container": "synthetic", "home": "/home/x"}
        self.owner = SimpleNamespace(connection={}, factory_menu_ready=lambda: True)
        self.menu = SimpleNamespace(_ensure=Mock(), confirm_apply=Mock())

    def open(self, **environment):
        output = io.StringIO()
        with (
            patch.dict(os.environ, environment),
            contextlib.redirect_stdout(output),
        ):
            if not environment:
                os.environ.pop(factory_ui_channel.ENABLE, None)
            channel = box._factory_channel(
                Path("/fixture"), self.data, self.owner, self.menu
            )
        return channel, output.getvalue()

    def test_only_unset_or_one_leaves_it_on(self):
        with patch.object(workspace_service, "history_worker_command") as command:
            for value in ("0", "false", "off", "no", "true", "", " 1", "01"):
                with self.subTest(value=value):
                    opened = self.open(**{factory_ui_channel.ENABLE: value})
                    self.assertEqual(opened, (None, ""))
        command.assert_not_called()
        with patch.object(
            workspace_service,
            "history_worker_command",
            side_effect=box.BoxError("stop here"),
        ) as command:
            self.open()
            self.open(**{factory_ui_channel.ENABLE: "1"})
        self.assertEqual(command.call_count, 2)

    def test_a_relay_that_cannot_start_is_only_reported(self):
        with patch.object(
            workspace_service,
            "history_worker_command",
            side_effect=box.BoxError("private synthetic error"),
        ):
            channel, output = self.open(**{factory_ui_channel.ENABLE: "1"})
        self.assertIsNone(channel)
        self.assertIn("channel could not start", output)
        self.assertNotIn("synthetic", output)

    def test_a_device_workspace_is_reached_through_its_bound_engine(self):
        self.data["devices"] = ["/dev/kvm"]
        bound = {"CONTAINERS_CONF": "/synthetic"}
        with (
            patch.object(
                box.runtime_safeguard, "client_engine", return_value=bound
            ) as engine,
            patch.object(
                workspace_service,
                "history_worker_command",
                side_effect=box.BoxError("stop here"),
            ) as command,
        ):
            self.open(**{factory_ui_channel.ENABLE: "1"})
        engine.assert_called_once_with(box, Path("/fixture"), self.data)
        self.assertEqual(command.call_args.kwargs, {"engine_env": bound})

    def test_the_relay_gets_no_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            self.owner.connection = {"password": "synthetic-password", "url": "u"}
            with (
                patch.object(
                    workspace_service,
                    "history_worker_command",
                    return_value=relay_command(Path(directory) / "ui"),
                ) as command,
                patch.object(box, "state_root", return_value=Path(directory)),
            ):
                channel, _ = self.open(**{factory_ui_channel.ENABLE: "1"})
            try:
                script = command.call_args.args[3]
                self.assertNotIn("synthetic-password", script)
                self.assertRegex(channel.name, "^[0-9a-f]{32}$")
            finally:
                channel.close()


if __name__ == "__main__":
    unittest.main()
