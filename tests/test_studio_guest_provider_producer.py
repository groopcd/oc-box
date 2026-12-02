"""Synthetic admission witnesses and local pipe-only children; no engine."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from studio_guest_provider_driver import ProviderReceiptError
import studio_guest_provider_producer as producer
from studio_prepared_provider_policy import fixture_content


_WORKDIR = "/tmp/oc-box-studio-guest-provider"
_SCRIPT = _WORKDIR + "/studio_fixture_provider.py"
_READY = b'{"protocol":"studio-guest-provider-v1","event":"ready","port":38971}\n'
_COMPLETE = (
    b'{"protocol":"studio-guest-provider-v1","event":"result","status":"complete",'
    b'"requests":1,"completed":1}\n'
)
_CONTROL_CHILD = (
    "control = sys.stdin.buffer.read()\n"
    "if control == b'': sys.exit(7)\n"
    "if control != b'FINISH\\n': sys.exit(8)\n"
    f"os.write(1, {_COMPLETE!r})\n"
)


class ProviderProducerTests(unittest.TestCase):
    def setUp(self):
        self.owner = GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "2026-01-02T03:04:05.000000006Z",
            "http://127.0.0.1:23456",
            40,
            "2.4.1",
        )
        self.data = Path(__file__).with_name("studio_fixture_provider.py").read_bytes()
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.observed = producer.GuestProviderObservation(
            container_id=self.owner.container_id,
            started_at=self.owner.started_at,
            status="running",
            running=True,
            paused=False,
            restarting=False,
            network_mode="none",
            publish_all=False,
            port_bindings=(),
            published_ports=(),
            credential_free=True,
            stage_path=_SCRIPT,
            stage_stamp=(1, 2, 3),
            stage_bytes=self.data,
        )
        self.deadline = monotonic() + 5
        self.current = Mock(return_value=self.owner)
        self.inspect = Mock(return_value=self.observed)
        self.verify_send = Mock(return_value=True)
        self.spawn = Mock(side_effect=AssertionError("unexpected spawn"))

    def attempt(self, **overrides):
        return producer.GuestProviderAttempt(
            **{
                "owner": self.owner,
                "source_sha256": self.sha,
                "deadline": self.deadline,
                "current_owner": self.current,
                "observe_guest": self.inspect,
                "spawn": self.spawn,
                "verify_send": self.verify_send,
                **overrides,
            }
        )

    def local_child(self, *, ready=False, bufsize=0):
        # The supplied exec plan is checked separately. This child is NOT an
        # emulated engine, staged script, HTTP listener, or native owner.
        code = "import os, sys\n"
        if ready:
            code += f"os.write(1, {_READY!r})\n"
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", code + _CONTROL_CHILD],
            env={},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=bufsize,
        )

        def cleanup():
            if child.poll() is None:
                child.kill()  # test-owned local no-engine child only
                child.wait(timeout=3)
            for stream in (child.stdin, child.stdout):
                stream.close()

        self.addCleanup(cleanup)
        return child

    def assert_reaped(self, child, status):
        self.assertEqual(child.returncode, status)
        self.assertTrue(child.stdin.closed and child.stdout.closed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(child.pid, os.WNOHANG)

    def test_exact_plan_supplies_original_child_to_driver_once(self):
        child = self.local_child(ready=True)
        self.spawn.side_effect = None
        self.spawn.return_value = child
        attempt = self.attempt()
        with attempt.bind() as driver:
            self.spawn.assert_called_once()
            (argv,) = self.spawn.call_args.args
            self.assertEqual(
                argv,
                (
                    "podman",
                    "exec",
                    "-i",
                    "--workdir",
                    _WORKDIR,
                    self.owner.container_id,
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    _SCRIPT,
                ),
            )
            pipes = self.spawn.call_args.kwargs.copy()
            self.assertLessEqual(pipes.pop("deadline"), self.deadline)
            self.assertEqual(
                pipes,
                dict(
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    close_fds=True,
                    shell=False,
                    text=False,
                ),
            )
            self.assertEqual(driver.ready(), 38971)
            self.verify_send.assert_not_called()
            driver.finish()
        self.verify_send.assert_called_once()
        owner, deadline = self.verify_send.call_args.args
        self.assertIs(owner, self.owner)
        self.assertLessEqual(deadline, self.deadline)
        self.assertTrue(attempt.cleanup_confirmed)
        self.assert_reaped(child, 0)
        with self.assertRaisesRegex(producer.ProviderAdmissionError, "admission"):
            attempt.bind()
        self.spawn.assert_called_once()
        self.assertGreaterEqual(self.inspect.call_count, 3)
        for call in self.inspect.call_args_list:
            self.assertEqual(call.args[0], self.owner.container_id)
            self.assertLessEqual(call.args[1], self.deadline)
        self.assertEqual(
            [call.args[0] for call in self.current.call_args_list],
            [
                deadline
                for call in self.inspect.call_args_list
                for deadline in (call.args[1], call.args[1])
            ],
        )

    def test_prepared_provider_requires_the_fixed_effective_policy_and_pinned_run(self):
        scope = SimpleNamespace(cwd="/synthetic/project", home="/synthetic/home")
        base = producer.prepared_supervisor._environment(scope, None)[
            "OPENCODE_CONFIG_CONTENT"
        ]
        config = fixture_content(base)
        document = json.loads(config)
        self.assertEqual(
            document["providers"]["fixture"]["settings"],
            {
                "baseURL": "http://127.0.0.1:38971/v1",
                "apiKey": "synthetic-not-a-credential",
            },
        )
        self.assertEqual(
            [row for row in document["policies"] if row["effect"] != "deny"],
            [{"action": "provider.use", "resource": "fixture", "effect": "allow"}],
        )
        self.assertEqual(document["policies"][:3], json.loads(base)["policies"])
        baseline_sha, fixture_sha = (
            hashlib.sha256(payload.encode("ascii")).hexdigest()
            for payload in (base, config)
        )
        self.assertNotEqual(baseline_sha, fixture_sha)

        for observed, admitted in (
            (None, False),
            (baseline_sha, False),
            (fixture_sha, True),
        ):
            with self.subTest(admitted=admitted):
                engine = ("/proc/1/fd/8", "--remote=false")
                state = SimpleNamespace(
                    _plan=SimpleNamespace(
                        engine_environment=(("PATH", "/usr/bin:/bin"),)
                    ),
                    _engine=Mock(return_value=engine),
                    _active=Mock(return_value=self.owner),
                )
                custody = object.__new__(producer.prepared_carrier.Custody)
                custody._held = SimpleNamespace(_owner=state, _scope=scope)
                startup = object.__new__(producer.prepared_carrier._FixtureStartup)
                startup._held, startup._stamp = custody._held, self.observed.stage_stamp
                custody._fixture = startup
                resident = producer.HeldResidentOwner(
                    SimpleNamespace(identity=self.owner), Mock(), custody, state
                )
                observe = Mock(
                    return_value=replace(self.observed, native_config_sha256=observed)
                )
                spawn = Mock(
                    side_effect=OSError()
                )  # No process or engine in this check.
                options = dict(
                    source_sha256=self.sha,
                    deadline=self.deadline,
                    observe_guest=observe,
                    spawn=spawn,
                    verify_send=self.verify_send,
                )
                with patch.object(
                    producer.HeldResidentOwner, "_control_withheld", return_value=True
                ):
                    attempt = producer.GuestProviderAttempt.for_prepared(
                        resident, **options
                    )
                    with self.assertRaises(producer.ProviderAdmissionError):
                        attempt.bind()
                    with self.assertRaises(producer.ProviderAdmissionError):
                        producer.GuestProviderAttempt.for_prepared(resident, **options)
                if admitted:
                    spawn.assert_called_once()
                    self.assertEqual(
                        spawn.call_args.args[0],
                        (
                            *engine,
                            "exec",
                            "-i",
                            "--workdir",
                            _WORKDIR,
                            self.owner.container_id,
                            "/usr/bin/env",
                            "-i",
                            "PATH=/usr/bin:/bin",
                            "/usr/bin/python3",
                            "-I",
                            "-S",
                            "-B",
                            _SCRIPT,
                        ),
                    )
                    self.assertEqual(
                        spawn.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin"}
                    )
                    self.assertEqual(spawn.call_args.kwargs["cwd"], "/")
                else:
                    spawn.assert_not_called()
                    state._engine.assert_not_called()

    def test_unreviewed_source_or_owner_arguments_never_consult_callbacks(self):
        for override in (
            {"source_sha256": hashlib.sha256(b"print('other code')").hexdigest()},
            {"source_sha256": self.sha.upper()},
            {"owner": replace(self.owner, container_id="mutable-name")},
            {"owner": replace(self.owner, version="2.4.2")},
            {"owner": replace(self.owner, generation="bad")},
            {"deadline": float("inf")},
            {"deadline": monotonic() - 1},
            {"observe_guest": None},
        ):
            with self.subTest(field=tuple(override)):
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "admission"
                ):
                    self.attempt(**override)
        self.current.assert_not_called()
        self.inspect.assert_not_called()
        self.spawn.assert_not_called()

    def test_no_spawn_on_wrong_runtime_isolation_or_stage(self):
        for invalid in (
            {"container_id": "4" * 64},
            {"started_at": self.owner.started_at.replace("006Z", "007Z")},
            {"status": "configured"},
            {"running": 1},
            {"paused": True},
            {"restarting": True},
            {"network_mode": "host"},
            {"network_mode": "none:unknown"},
            {"publish_all": True},
            {"publish_all": None},
            {"port_bindings": None},
            {"port_bindings": ("synthetic-port",)},
            {"published_ports": ("synthetic-port",)},
            {"published_ports": []},
            {"credential_free": None},
            {"credential_free": False},
            {"credential_free": 1},
            {"stage_path": _SCRIPT + ".other"},
            {"stage_stamp": (1, True, 3)},
            {"stage_bytes": self.data + b"# changed"},
            {"stage_bytes": bytearray(self.data)},
            {"stage_bytes": bytes(65537)},
        ):
            with self.subTest(field=tuple(invalid)):
                self.inspect.return_value = replace(self.observed, **invalid)
                attempt = self.attempt()
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "admission"
                ):
                    attempt.bind()
                self.assertFalse(attempt.cleanup_confirmed)
        self.spawn.assert_not_called()
        self.verify_send.assert_not_called()

    def test_copied_owner_or_loss_across_observation_consumes_attempt(self):
        for scopes in (
            [replace(self.owner)],
            [self.owner, None],
            [self.owner, replace(self.owner, native_pid=41)],
        ):
            with self.subTest(owners=len(scopes)):
                self.current.side_effect = scopes
                attempt = self.attempt()
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "admission"
                ):
                    attempt.bind()
                self.current.side_effect = None
                self.current.reset_mock()
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "admission"
                ):
                    attempt.bind()
                self.current.assert_not_called()
        self.spawn.assert_not_called()

    def test_changed_run_or_stage_after_spawn_cancels_even_with_same_bytes(self):
        for change in (
            {"started_at": self.owner.started_at.replace("006Z", "007Z")},
            {"stage_stamp": (1, 4, 3)},
        ):
            with self.subTest(field=tuple(change)):
                child = self.local_child()
                self.spawn.reset_mock(side_effect=True)
                self.spawn.return_value = child
                self.inspect.side_effect = [
                    self.observed,
                    replace(self.observed, **change),
                ]
                attempt = self.attempt()
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "admission"
                ):
                    attempt.bind()
                self.assertTrue(attempt.cleanup_confirmed)
                self.assert_reaped(child, 7)  # EOF without FINISH.
                with self.assertRaises(producer.ProviderAdmissionError):
                    attempt.bind()
                self.spawn.assert_called_once()
        self.verify_send.assert_not_called()

    def test_owner_lost_during_send_witness_never_spends_finish(self):
        child = self.local_child(ready=True)
        self.spawn.side_effect = None
        self.spawn.return_value = child

        def lose_scope(owner, deadline):
            self.assertIs(owner, self.owner)
            self.current.return_value = None
            return True

        self.verify_send.side_effect = lose_scope
        attempt = self.attempt()
        with self.assertRaisesRegex(ProviderReceiptError, "completion"):
            with attempt.bind() as driver:
                driver.ready()
                driver.finish()
        self.assertTrue(attempt.cleanup_confirmed)
        self.assert_reaped(child, 7)
        self.current.return_value = self.owner
        self.current.reset_mock()
        with self.assertRaises(producer.ProviderAdmissionError):
            attempt.bind()
        self.current.assert_not_called()
        self.spawn.assert_called_once()

    def test_late_observation_is_unusable_even_when_otherwise_valid(self):
        delta = 0

        def observe(container, deadline):
            nonlocal delta
            self.assertEqual(container, self.owner.container_id)
            self.assertLessEqual(deadline, monotonic() + 3)
            delta = deadline - monotonic() + 0.1
            return self.observed

        self.inspect.side_effect = observe
        with patch.object(producer, "monotonic", lambda: monotonic() + delta):
            with self.assertRaisesRegex(producer.ProviderAdmissionError, "admission"):
                self.attempt().bind()
        self.current.assert_called_once()
        self.spawn.assert_not_called()

    def test_late_child_is_retired_without_admitting_ready(self):
        delta = 0
        child = self.local_child()

        def spawn(argv, *, deadline, **pipes):
            nonlocal delta
            delta = deadline - monotonic() + 0.1
            return child

        self.spawn.side_effect = spawn
        with patch.object(producer, "monotonic", lambda: monotonic() + delta):
            attempt = self.attempt()
            with self.assertRaisesRegex(producer.ProviderAdmissionError, "admission"):
                attempt.bind()
        self.assertTrue(attempt.cleanup_confirmed)
        self.inspect.assert_called_once()
        self.assert_reaped(child, 7)
        self.verify_send.assert_not_called()

    def test_spawn_exception_and_nonprivate_pipes_leave_uncertainty(self):
        for buffered in (False, True):
            with self.subTest(buffered=buffered):
                self.spawn.reset_mock(side_effect=True, return_value=True)
                if buffered:
                    self.spawn.return_value = self.local_child(bufsize=-1)
                else:
                    self.spawn.side_effect = RuntimeError("private synthetic detail")
                attempt = self.attempt()
                with self.assertRaisesRegex(
                    producer.ProviderAdmissionError, "cleanup could not be verified"
                ) as error:
                    attempt.bind()
                self.assertNotIn("private synthetic detail", str(error.exception))
                self.assertFalse(attempt.cleanup_confirmed)
                with self.assertRaises(producer.ProviderAdmissionError):
                    attempt.bind()
                self.spawn.assert_called_once()
        self.verify_send.assert_not_called()
