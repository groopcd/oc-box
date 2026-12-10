"""Original owner generation and guest-only private readiness tests."""

from concurrent.futures import Future, ThreadPoolExecutor
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import history_recovery, oc_box as box
from oc_box import opencode_v2_io as worker
from oc_box import web_guest_duplex_exec as exec_bridge
from oc_box import web_guest_worker_drain as worker_drain
from oc_box import web_studio_guest_binding as binding
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_native_entry as entry
from oc_box import web_studio_guest_native_host as native_host
from oc_box import web_studio_guest_owner as guest
from oc_box import web_studio_guest_resident_carrier as resident_carrier
from oc_box import web_studio_guest_resident_producer as resident
from oc_box import workspace_control, workspace_service as service

from smoke_web_named_native import _CONTAINER, fixture_inspect


_ENDPOINT = "http://127.0.0.1:22001"
_PID = 341

# Change only local fixture inputs and the native HTTP oracle. The loader
# still calls the same supervisor and executes the sealed ELF itself.
_SUPERVISOR_FIXTURE = """
import json

root, sha256, release_fd, report_fd = sys.argv[1:]
supervisor._PREFIX = root + '/runtime'
supervisor.NATIVE = supervisor._PREFIX + '/bin/opencode'
supervisor._PARENT = root
supervisor._SYSTEM = root + '/etc'
supervisor._SHA256 = sha256

original_enter = supervisor._Profile.enter
def enter(profile):
    original_enter(profile)
    with open(root + '/fixture.py', 'rb') as fixture, open('serve', 'xb') as script:
        script.write(fixture.read())
    # Replace the source after the verified snapshot but before Popen.
    # A path reopen or following the npm alias can no longer run anything.
    os.unlink(supervisor._PREFIX + '/' + supervisor._NPM)
supervisor._Profile.enter = enter

class FixtureSupervisor(supervisor._Supervisor):
    def __init__(self, authority):
        super().__init__(authority)
        global resident
        resident = self

    def _hold(self):
        child = self.child
        peek = os.WEXITED | os.WNOHANG | os.WNOWAIT
        live = child and not child.stdin.closed and os.waitid(os.P_PID, child.pid, peek) is None
        os.write(int(report_fd), b'H' if live and self.entry else b'F')
        os.read(int(release_fd), 1)
        if child is not None:
            child.stdin.close()  # Test-only disposal after the hold assertion.
            child.wait(timeout=2)
            child.stdout.close()
        raise SystemExit(4)
supervisor._Supervisor = FixtureSupervisor

def exchange(port, authority, deadline, route, *, auth):
    if auth is None:
        return 401, {}, b''
    info = {
        'version': '2.4.1', 'pid': resident.child.pid,
        'urls': ['http://127.0.0.1:22001'],
        'hostname': 'synthetic', 'paths': {'tmp': '/synthetic'},
        'capabilities': {'persistentPty': True},
    }
    data = info if route == '/api/info' else {'status': 'completed'}
    body = json.dumps(data).encode()
    return 200, {'content-type': ['application/json'], 'content-length': [str(len(body))]}, body
sys.modules['web_native_pair']._exchange = exchange
"""

_SUPERVISOR_CHILD = """
import os
import sys

assert sys.argv == ['serve', '--stdio', '--port', '0']
assert os.readlink('/proc/self/exe') == '/memfd:oc-box-resident-native (deleted)'
assert 'FIXTURE_AMBIENT_SECRET' not in os.environ and 'PATH' not in os.environ
assert len(os.environ['OPENCODE_PASSWORD']) == 43
assert os.getcwd() == os.environ['PWD']
root = os.path.dirname(os.getcwd())
for name, path in {
    'HOME': 'home', 'XDG_CONFIG_HOME': 'config', 'XDG_DATA_HOME': 'data',
    'XDG_CACHE_HOME': 'cache', 'XDG_STATE_HOME': 'state', 'TMPDIR': 'tmp',
}.items():
    assert os.environ[name] == root + '/' + path
    assert os.stat(os.environ[name]).st_mode & 0o777 == 0o700
os.write(1, b'{"url":"http://127.0.0.1:22001"}\\n')
raise SystemExit(0 if not os.read(0, 1) else 9)
"""


def frame():
    return {
        "protocol": worker.GUEST_OWNER_PROTOCOL,
        "endpoint": {"url": _ENDPOINT, "password": "a" * 42 + "A"},
        "native": {"version": "2.4.1", "pid": _PID, "urls": [_ENDPOINT]},
    }


def wire(row=None):
    return json.dumps(frame() if row is None else row).encode("ascii") + b"\n"


class GuestWorkerTests(unittest.TestCase):
    def test_strict_reap_requires_an_exact_kernel_exit_not_an_absent_child(self):
        child = SimpleNamespace(pid=_PID, returncode=None)
        with patch.object(worker.os, "waitpid", return_value=(_PID, 7 << 8)) as wait:
            worker._wait_exact_child(child, 1)
        wait.assert_called_once_with(_PID, os.WNOHANG)
        self.assertEqual(child.returncode, 7)
        child.returncode = None
        with (
            patch.object(worker.os, "waitpid", side_effect=ChildProcessError),
            self.assertRaises(ChildProcessError),
        ):
            worker._wait_exact_child(child, 1)
        with (
            patch.object(worker.os, "waitpid", return_value=(0, 0)),
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            worker._wait_exact_child(child, 0)
        self.assertIsNone(child.returncode)

    def test_authenticated_identity_must_match_the_child_the_worker_spawned(self):
        native = {
            **frame()["native"],
            "hostname": "synthetic",
            "paths": {"tmp": "/tmp/synthetic"},
            "capabilities": {"persistentPty": True},
        }
        request = Mock(return_value=native)
        request.endpoint = frame()["endpoint"]
        request.alive = lambda: True
        request.child_pid = _PID
        self.assertEqual(worker._guest_owner_record(request, monotonic() + 2), frame())
        self.assertEqual(request.call_args.args, ("GET", "/api/info"))
        self.assertEqual(request.call_args.kwargs["max_body"], 8192)
        for change in ({"pid": _PID + 1}, {"version": "1.19.5"}):
            request.return_value = native | change
            with self.subTest(change=change), self.assertRaises(worker.FixedError):
                worker._guest_owner_record(request, monotonic() + 2)
        request.return_value = native
        for deadline, alive in ((monotonic() - 1, True), (monotonic() + 1, False)):
            request.alive = lambda: alive
            with self.assertRaises(worker.FixedError):
                worker._guest_owner_record(request, deadline)

    def test_guest_exit_zero_requires_observed_eof_and_clean_native_exit(self):
        for alive, native_exit, expected in (
            ([True, True], {"forced": False, "code": 0}, True),
            ([True, False], {"forced": False, "code": 0}, False),
            ([True, True], {"forced": True, "code": 0}, False),
            ([True, True], {"forced": False, "code": 1}, False),
            ([False], {"forced": False, "code": 0}, False),
        ):
            request = SimpleNamespace(alive=Mock(side_effect=alive))

            @contextlib.contextmanager
            def server(*args, exit_info, **kwargs):
                try:
                    yield request
                finally:
                    exit_info.update(native_exit)

            with (
                self.subTest(alive=alive, native_exit=native_exit),
                patch.object(worker, "server", server),
                patch.object(worker, "require_control_pipe", return_value=1),
                patch.object(worker, "ready_plugins"),
                patch.object(worker, "_guest_owner_record", return_value=frame()),
                patch.object(worker, "write_control_record") as write,
                patch.object(worker.select, "select", return_value=([1], [], [])),
                patch.object(worker.sys, "stdin", SimpleNamespace(fileno=lambda: 0)),
                patch.object(worker.os, "read", return_value=b""),
            ):
                args = ["guest-proof-lease", "/synthetic/opencode", "2.4.1"]
                if expected:
                    worker.main(args)
                else:
                    with self.assertRaises(worker.FixedError):
                        worker.main(args)
                write.assert_called_once_with(1, frame())

    def test_guest_frame_is_not_an_ordinary_endpoint_frame(self):
        endpoint, pid = guest._ready_frame(wire())
        self.assertEqual((endpoint, pid), (frame()["endpoint"], _PID))
        for bad in (
            wire(frame()["endpoint"]),
            wire() + b"{}\n",
            wire()[:-1],
            wire().replace(b'"pid": 341', b'"pid": 341, "pid": 341'),
            wire().replace(b'"pid": 341', b'"pid": true'),
            wire().replace(b"2.4.1", b"2.4.2"),
            wire().replace(b"127.0.0.1", b"localhost"),
        ):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                guest._ready_frame(bad)


def set_up_guest_owner(test, stack):
    root = Path(stack.enter_context(TemporaryDirectory(prefix="ocb-guest-owner-")))
    project = root / "project"
    project.mkdir(mode=0o700)
    stack.enter_context(
        patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(root / "state"),
                "XDG_RUNTIME_DIR": str(root),
                "OC_BOX_CONTAINER": "0",
            },
        )
    )
    stack.enter_context(patch.object(guest, "_regular_host", return_value=True))
    test.path, test.data = box.create_workspace(project, "tumbleweed")
    test.data.update(ready=True, opencode_version="2.4.1")
    box.atomic_json(test.path, test.data)
    test.podman = stack.enter_context(
        patch.object(box, "podman", side_effect=fixture_inspect(test.data))
    )
    test.token = workspace_control.capture(test.path)
    test.owner = service.Owner(box, test.path, test.data, guest_stop_token=test.token)


class GuestOwnerFixture:
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        set_up_guest_owner(self, stack)

    def seal(self, stack, *, endpoint=_ENDPOINT, child=None):
        stack.enter_context(box.workspace_lock(self.path))
        proof = self.owner._guest_proof = guest.GuestOwnerProof(self.owner, self.token)
        self.assertEqual(proof.pinned_data()["container"], _CONTAINER)
        with workspace_control.admission(self.path):
            proof.before_spawn()
        if child is None:
            child = Mock()
            child.poll.return_value = None
        self.owner.child = child
        ready = frame()
        ready["endpoint"]["url"] = endpoint
        ready["native"]["urls"] = [endpoint]
        self.owner.connection = proof.seal(wire(ready))
        self.owner.publish(None)
        return proof


class ResidentOwnerProducerTests(GuestOwnerFixture, unittest.TestCase):
    def supervisor_fixture(self, stack):
        proof = self.prospective_owner(stack)
        producer = resident.ResidentOwnerProducer(proof)
        candidate = resident_carrier.prepare(producer, deadline=monotonic() + 3)
        source, suffix, end = candidate.argv[-1].rpartition(
            "raise SystemExit(supervisor.run(held, deadline=monotonic() + 30))\n"
        )
        self.assertTrue(suffix and not end)
        root = self.path.parent / "supervisor-fixture"
        root.mkdir(mode=0o700)
        (root / "etc").mkdir()
        runtime = root / "runtime"
        executable = "lib/node_modules/@opencode/cli/bin/opencode.exe"
        binary = runtime / executable
        binary.parent.mkdir(parents=True)
        shutil.copyfile(sys.executable, binary)
        binary.chmod(0o700)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        (runtime / "bin").mkdir()
        (runtime / "bin/opencode").symlink_to("../" + executable)
        (root / "fixture.py").write_text(_SUPERVISOR_CHILD)

        def pipes():
            reader, writer = os.pipe()
            return (
                stack.enter_context(os.fdopen(reader, "rb", buffering=0)),
                stack.enter_context(os.fdopen(writer, "wb", buffering=0)),
            )

        release_read, release = pipes()
        report, report_write = pipes()

        def spawn(plan, deadline, register):
            self.assertEqual(candidate.engine_environment, plan.engine_environment)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
            )
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    source + _SUPERVISOR_FIXTURE + suffix,
                    str(root),
                    digest,
                    str(release_read.fileno()),
                    str(report_write.fileno()),
                ],
                env={"FIXTURE_AMBIENT_SECRET": "not-forwarded"},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                pass_fds=(release_read.fileno(), report_write.fileno()),
            )

            def cleanup_fixture():
                release.close()
                child.stdin.close()
                try:
                    child.wait(timeout=6)
                finally:
                    child.stdout.close()

            stack.callback(cleanup_fixture)
            release_read.close()
            report_write.close()
            for name in ("wait", "poll"):
                stack.enter_context(
                    patch.object(child, name, side_effect=AssertionError(name))
                )
            register(child)

        carrier = resident.ResidentCarrier(
            lambda plan, _: plan, spawn, authority_wire=True
        )
        adopted = producer.start(carrier, deadline=monotonic() + 4)
        if producer._custody is not None:
            stack.callback(os.close, producer._custody.pidfd)
        self.assertIsNotNone(adopted)
        self.assertIs(adopted.ready.identity, adopted.run._identity)
        self.assertIsNone(self.owner.child)
        return adopted, producer.retained_exec, report, proof

    def test_supervisor_executes_sealed_bytes_with_private_profile_and_retires(self):
        with contextlib.ExitStack() as stack:
            adopted, child, _, proof = self.supervisor_fixture(stack)
            ticket = adopted.run.begin_retirement(deadline=monotonic() + 3)
            checked = []

            def permit(identity, deadline):
                self.assertIs(adopted.ready.identity, identity)
                self.assertLess(monotonic(), deadline)
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).phase, fence.Phase.RETIRING
                )
                checked.append(identity)
                return ticket

            self.assertIs(
                adopted.custody.retire(
                    ticket, deadline=monotonic() + 3, authorize=permit
                ),
                native_host.Result.RECEIPT_RECORDED,
            )
            self.assertGreater(len(checked), 2)
            self.assertEqual(child.returncode, 0)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.RECEIPT
            )
            self.assertTrue(
                all(
                    call.args[-1] == _CONTAINER
                    and call.kwargs["env"] == proof._engine_env
                    for call in self.podman.call_args_list[1:]
                )
            )

    def test_supervisor_holds_live_native_when_retirement_authority_is_lost(self):
        with contextlib.ExitStack() as stack:
            adopted, child, report, _ = self.supervisor_fixture(stack)
            ticket = adopted.run.begin_retirement(deadline=monotonic() + 3)
            permit = Mock(side_effect=(ticket, None))
            self.assertIs(
                adopted.custody.retire(
                    ticket, deadline=monotonic() + 3, authorize=permit
                ),
                native_host.Result.RETAIN_ORIGINAL,
            )
            self.assertEqual(permit.call_count, 2)
            self.assertTrue(select.select([report], [], [], 13)[0])
            self.assertEqual(report.read(1), b"H")
            self.assertIsNone(
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            )
            self.assertFalse(child.stdin.closed or child.stdout.closed)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.RETIRING
            )
            self.assertIs(
                adopted.custody.retire(
                    ticket, deadline=monotonic() + 3, authorize=permit
                ),
                native_host.Result.RETAIN_ORIGINAL,
            )
            self.assertEqual(permit.call_count, 2)

    def test_fixed_resident_loader_uses_original_envelope_but_requires_authority(self):
        with contextlib.ExitStack() as stack:
            proof = self.prospective_owner(stack)
            producer = resident.ResidentOwnerProducer(proof)
            plan = resident_carrier.prepare(producer, deadline=monotonic() + 3)
            self.assertEqual(dict(plan.engine_environment), proof._engine_env)
            self.assertEqual(
                plan.argv[:-1],
                (
                    "podman",
                    "exec",
                    "-i",
                    "--workdir",
                    box.container_project(self.data),
                    _CONTAINER,
                    "/usr/bin/env",
                    "-i",
                    "PATH=/usr/bin:/bin",
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                ),
            )
            self.assertNotIn("guest-proof-lease", plan.argv[-1])
            self.assertNotIn(str(box.APP), plan.argv[-1])
            self.assertNotIn(proof._engine_env["XDG_RUNTIME_DIR"], plan.argv[-1])
            # Run only the isolated Python suffix, never Podman or a native
            # worker. Status 3 proves the fixed modules loaded but did not
            # acquire independent startup/retirement authority.
            result = subprocess.run(
                [sys.executable, *plan.argv[-5:]],
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 3)
            self.assertEqual((result.stdout, result.stderr), (b"", b""))
            with ThreadPoolExecutor(max_workers=1) as pool:
                probe = pool.submit(
                    resident_carrier.prepare, producer, deadline=monotonic() + 3
                )
                with self.assertRaises(guest.GuestOwnerError):
                    probe.result(timeout=3)
            self.assertIsNone(producer.start(plan, deadline=monotonic() + 3))
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
            )
            self.assertIsNone(producer.retained_exec)

    def prospective_owner(self, stack):
        inspect = self.podman.side_effect

        def passive(*args, **kwargs):
            result = inspect(*args, **kwargs)
            output = kwargs["stdout"]
            output.seek(0)
            (row,) = json.load(output)
            row["Config"].update(
                Entrypoint=[history_recovery.PASSIVE_ENTRYPOINT],
                Cmd=["-c", history_recovery.PASSIVE_COMMAND],
                Env=["PATH=" + history_recovery.history_reader.PATH],
            )
            row["HostConfig"]["PidMode"] = "private"
            row["Mounts"][1]["Source"] = "/synthetic-private-home"
            output.seek(0)
            output.truncate()
            output.write(json.dumps([row]).encode())
            return result

        stack.enter_context(patch.object(self.podman, "side_effect", passive))
        stack.enter_context(box.workspace_lock(self.path))
        proof = guest.GuestOwnerProof(self.owner, self.token)
        stack.enter_context(
            patch.object(proof, "current", side_effect=AssertionError("legacy poll"))
        )
        return proof

    def capture_exec(self, stack, plan, register):
        self.assertIs(fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED)
        row = frame() | {"protocol": entry.READY_PROTOCOL, "seal": plan.seal.hex()}
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import os,sys\n"
                f"os.write(1, {wire(row)!r})\n"
                "raise SystemExit(0 if not sys.stdin.buffer.read() else 9)\n",
            ],
            env={},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )

        def dispose_fixture():
            child.stdin.close()
            try:
                self.assertEqual(child.wait(timeout=3), 0)
            finally:
                child.stdout.close()

        stack.callback(dispose_fixture)
        for operation in ("poll", "wait"):
            stack.enter_context(
                patch.object(
                    child, operation, side_effect=AssertionError("legacy reap")
                )
            )
        register(child)
        return child

    def test_resident_producer_arms_passive_original_before_one_spawn_and_ready(self):
        with contextlib.ExitStack() as stack:
            proof = self.prospective_owner(stack)
            producer = resident.ResidentOwnerProducer(proof)

            def spawn(plan, deadline, register):
                self.assertEqual(plan.target.container_id, _CONTAINER)
                self.assertEqual(plan.target.started_at, proof._run[1])
                self.assertEqual(dict(plan.engine_environment), proof._engine_env)
                self.assertEqual(plan.workdir, box.container_project(self.data))
                self.assertEqual(plan.native_binary, box.CONTAINER_OPENCODE)
                self.capture_exec(stack, plan, register)

            launch = Mock(side_effect=spawn)
            carrier = resident.ResidentCarrier(lambda plan, _: plan, launch)
            adopted = producer.start(carrier, deadline=monotonic() + 3)
            self.assertIsNotNone(adopted)
            stack.callback(os.close, adopted.custody.pidfd)
            child = producer.retained_exec
            self.assertIs(adopted.run._identity, adopted.ready.identity)
            self.assertEqual(adopted.ready.identity.native_pid, _PID)
            self.assertIs(self.owner._guest_proof, proof)
            self.assertIsNone(self.owner.child)
            self.assertFalse(self.owner.ready or child.stdin.closed)
            self.assertIsNone(
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            )
            self.assertIsNone(producer.start(carrier, deadline=monotonic() + 3))
            launch.assert_called_once()
            self.assertTrue(
                all(
                    call.args[-1] == _CONTAINER
                    for call in self.podman.call_args_list[1:]
                )
            )

    def test_missing_carrier_then_unconfirmed_spawn_never_falls_back_or_discards_exec(
        self,
    ):
        with contextlib.ExitStack() as stack:
            proof = self.prospective_owner(stack)
            unavailable = resident.ResidentOwnerProducer(proof)
            self.assertIsNone(unavailable.start(None, deadline=monotonic() + 3))
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
            )
            self.assertIsNone(self.owner._guest_proof)

            def lose_confirmation(plan, deadline, register):
                self.capture_exec(stack, plan, register)
                raise OSError("synthetic unconfirmed spawn")

            producer = resident.ResidentOwnerProducer(proof)
            spawn = Mock(side_effect=lose_confirmation)
            carrier = resident.ResidentCarrier(lambda plan, _: plan, spawn)
            self.assertIsNone(producer.start(carrier, deadline=monotonic() + 3))
            child = producer.retained_exec
            self.assertIsNotNone(child)
            self.assertIsNone(self.owner.child)
            self.assertFalse(child.stdin.closed or child.stdout.closed)
            self.assertIsNone(
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            )
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
            )
            with self.assertRaises(guest.GuestOwnerError):
                proof.retire_worker(child)
            with self.assertRaises(guest.GuestOwnerError):
                proof.worker_arguments("unused", box.CONTAINER_OPENCODE)
            self.assertIsNone(producer.start(carrier, deadline=monotonic() + 3))
            spawn.assert_called_once()


class GuestOwnerTests(GuestOwnerFixture, unittest.TestCase):
    def test_registered_guest_tunnel_binds_one_providerless_exec_and_retires_it(self):
        for scenario in (
            "clean",
            "stop-intent",
            "startup-uncertain",
            "retirement-uncertain",
        ):
            with self.subTest(scenario=scenario), contextlib.ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    box, self.path, self.data, guest_stop_token=self.token
                )
                stack.enter_context(
                    patch.dict(os.environ, {"OPENCODE_PASSWORD": "no-forward-secret"})
                )
                proof = self.seal(stack)
                gateway = service.Gateway(
                    box, proof.pinned_data(), self.owner.connection
                )
                reservation = stack.enter_context(gateway._listener_preflight())
                original = binding.bind_unserved(gateway, reservation, proof)
                registry = worker_drain.AcceptedWorkers()
                left, right = socket.socketpair()
                stack.enter_context(right)
                outcome = Future()
                child = Mock()
                tunnel = Mock()
                tunnel.close.return_value = scenario != "retirement-uncertain"

                def popen(command, **options):
                    self.assertEqual(
                        command[:14],
                        [
                            "podman",
                            "exec",
                            "-i",
                            "--workdir",
                            "/",
                            _CONTAINER,
                            "/usr/bin/env",
                            "-i",
                            "PATH=/usr/bin:/bin",
                            "/usr/bin/python3",
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                        ],
                    )
                    self.assertEqual(command[-1], "22001")
                    self.assertNotIn("no-forward-secret", command[-2])
                    self.assertNotIn("OPENCODE_PASSWORD", options["env"])
                    self.assertEqual(options["env"], proof._engine_env)
                    self.assertIs(options["stdin"], subprocess.PIPE)
                    self.assertIs(options["stdout"], subprocess.PIPE)
                    self.assertEqual(options["bufsize"], 0)
                    self.assertEqual(options["cwd"], "/")
                    with self.assertRaises(workspace_control.ControlError):
                        with workspace_control.admission(self.path, timeout=0):
                            self.fail(
                                "Relay attempted to spawn without stop admission."
                            )
                    if scenario == "startup-uncertain":
                        raise OSError("private synthetic detail")
                    return child

                def run(use):
                    try:
                        relay = exec_bridge.GuestDuplexExec(original, registry, use)
                        if scenario == "stop-intent":
                            workspace_control.request_stop(self.path)
                        if scenario in ("stop-intent", "startup-uncertain"):
                            with self.assertRaisesRegex(
                                exec_bridge.GuestExecError, "^The original Studio"
                            ):
                                relay.start(deadline=monotonic() + 5)
                        else:
                            self.assertIs(relay.start(deadline=monotonic() + 5), tunnel)
                        with self.assertRaises(exec_bridge.GuestExecError):
                            relay.start(deadline=monotonic() + 5)
                        retired = relay.retire()
                        self.assertIs(relay.retire(), retired)
                        outcome.set_result(retired)
                    except BaseException as error:
                        outcome.set_exception(error)

                with (
                    patch.object(
                        exec_bridge.subprocess, "Popen", side_effect=popen
                    ) as spawn,
                    patch.object(
                        exec_bridge.web_guest_duplex_host,
                        "DuplexHost",
                        return_value=tunnel,
                    ) as supervise,
                ):
                    if not registry.dispatch(left, run):
                        left.close()
                        self.fail("Could not register the synthetic browser socket.")
                    retired = outcome.result(timeout=10)
                    self.assertEqual(retired, scenario in ("clean", "stop-intent"))
                    self.assertEqual(registry.close(timeout=3), retired)
                    self.assertEqual(spawn.call_count, int(scenario != "stop-intent"))
                    if scenario in ("clean", "retirement-uncertain"):
                        supervise.assert_called_once_with(child)
                        tunnel.close.assert_called_once()
                    else:
                        supervise.assert_not_called()
                    tunnel.abandon.assert_not_called()

    def test_exact_original_owner_pinned_and_a_stale_connection_cannot_replace_it(self):
        with box.workspace_lock(self.path):
            held = service.LIFECYCLE_LOCK.get()[1]
            fcntl.flock(held, fcntl.LOCK_UN)
            with self.assertRaises(guest.GuestOwnerError):
                guest.GuestOwnerProof(self.owner, self.token)
        self.podman.assert_not_called()
        with contextlib.ExitStack() as stack:
            proof = self.seal(stack)
            observation = proof.current()
            self.assertIsNotNone(observation)
            self.assertEqual(
                (
                    observation.container_id,
                    observation.native_pid,
                    observation.endpoint,
                ),
                (_CONTAINER, _PID, _ENDPOINT),
            )
            self.assertNotIn("password", repr(observation))
            self.assertTrue(
                all(c.args[-1] == _CONTAINER for c in self.podman.call_args_list[1:])
            )
            original = self.owner.connection
            self.owner.connection = dict(original)
            self.assertIsNone(proof.current())
            self.owner.connection = original
            self.assertIsNone(proof.current())

    def test_control_stop_and_interrupted_check_stickily_fence_owner_proof(self):
        for reason in ("stop", "interrupt"):
            with self.subTest(reason=reason), contextlib.ExitStack() as stack:
                self.token = workspace_control.capture(self.path)
                self.owner = service.Owner(
                    box, self.path, self.data, guest_stop_token=self.token
                )
                proof = self.seal(stack)
                self.assertIsNotNone(proof.current())
                if reason == "interrupt":
                    with patch.object(
                        proof, "_check_run", side_effect=KeyboardInterrupt
                    ):
                        with self.assertRaises(KeyboardInterrupt):
                            proof.current()
                else:
                    workspace_control.request_stop(self.path)
                self.assertIsNone(proof.current())

    def test_same_container_id_with_changed_start_or_lost_flock_refuses(self):
        for reason in ("restart", "unlock"):
            with self.subTest(reason=reason), contextlib.ExitStack() as stack:
                self.owner = service.Owner(
                    box, self.path, self.data, guest_stop_token=self.token
                )
                proof = self.seal(stack)
                self.assertIsNotNone(proof.current())
                if reason == "restart":
                    with patch.object(
                        guest.web_named_protocol,
                        "_running_instance",
                        return_value=(_CONTAINER, "2026-02-01T04:06:06Z"),
                    ):
                        self.assertIsNone(proof.current())
                else:
                    fcntl.flock(service.LIFECYCLE_LOCK.get()[1], fcntl.LOCK_UN)
                self.assertIsNone(proof.current())

    def test_guest_mode_never_unlinks_even_a_stale_controller(self):
        self.owner.address.write_text("synthetic-stale")
        with (
            box.workspace_lock(self.path),
            self.assertRaisesRegex(box.BoxError, "cannot replace"),
        ):
            self.owner.__enter__()
        self.assertEqual(self.owner.address.read_text(), "synthetic-stale")
        self.podman.assert_not_called()

    def test_unserved_binding_rejects_copies_foreign_reservations_and_reuse(self):
        with contextlib.ExitStack() as stack:
            proof = self.seal(stack)
            connection = self.owner.connection
            actual = service.Gateway(box, proof.pinned_data(), connection)
            copied = service.Gateway(box, proof.pinned_data(), dict(connection))
            listener = stack.enter_context(actual._listener_preflight())
            foreign = stack.enter_context(copied._listener_preflight())
            for gateway, reservation, owner in (
                (actual, foreign, proof),
                (copied, foreign, proof),
                (actual, listener, SimpleNamespace(connection=connection)),
            ):
                with self.assertRaises(binding.GuestBindingError):
                    binding.bind_unserved(gateway, reservation, owner)
            joined = binding.bind_unserved(actual, listener, proof)
            with self.assertRaises(binding.GuestBindingError):
                binding.bind_unserved(actual, listener, proof)
            self.assertIs(joined.current(), joined.native.binding)
            self.assertEqual(
                joined.native.binding.origin,
                f"http://127.0.0.1:{actual.listener.getsockname()[1]}",
            )
            with self.assertRaises(service._GatewayListenerError):
                actual._start_listener(listener)
            actual.connection = dict(connection)
            self.assertIsNone(joined.current())
            actual.connection = connection
            self.assertIsNone(joined.current())
        self.assertIsNone(joined.current())

    def test_only_one_gateway_can_claim_the_original_owner_even_after_loss(self):
        with contextlib.ExitStack() as stack:
            proof = self.seal(stack)
            candidates = [
                service.Gateway(box, proof.pinned_data(), self.owner.connection)
                for _ in range(3)
            ]
            listeners = [
                stack.enter_context(gateway._listener_preflight())
                for gateway in candidates
            ]

            def bind(index):
                try:
                    return binding.bind_unserved(
                        candidates[index], listeners[index], proof
                    )
                except binding.GuestBindingError:
                    return None

            with ThreadPoolExecutor(2) as threads:
                joined = [result for result in threads.map(bind, (0, 1)) if result]
            self.assertEqual(len(joined), 1)
            joined[0].gateway.closed.set()
            self.assertIsNone(joined[0].current())
            self.assertIsNotNone(proof.current())
            self.assertIsNone(bind(2))

    def test_host_retirement_refuses_missing_nonzero_and_unverified_worker_exit(self):
        for verdict in (
            0,
            3,
            ChildProcessError(),
            subprocess.TimeoutExpired("fixture", 10),
        ):
            with self.subTest(verdict=verdict), contextlib.ExitStack() as stack:
                self.owner = service.Owner(
                    box, self.path, self.data, guest_stop_token=self.token
                )
                self.seal(stack)
                child = self.owner.child
                child.returncode = None
                child.stdin.closed = False

                def wait(item, timeout):
                    self.assertIs(item, child)
                    self.assertEqual(timeout, 10)
                    child.stdin.close.assert_called_once_with()
                    if isinstance(verdict, Exception):
                        raise verdict
                    child.returncode = verdict

                with (
                    patch.object(worker, "_wait_exact_child", side_effect=wait),
                    patch.object(service.os, "killpg") as kill,
                ):
                    if verdict == 0:
                        self.owner.shutdown()
                    else:
                        with self.assertRaisesRegex(box.BoxError, "retirement"):
                            self.owner.shutdown()
                    kill.assert_not_called()

    def test_guest_exec_uses_isolated_bootstrap_and_ignores_ambient_engine_selectors(
        self,
    ):
        with contextlib.ExitStack() as stack:
            proof = self.seal(stack)
            stack.enter_context(patch.dict(os.environ, {"CONTAINER_HOST": "synthetic"}))
            stack.enter_context(
                patch.object(
                    box,
                    "container_env",
                    return_value={
                        "HOME": "/container/home",
                        "SYNTHETIC_TOKEN": "private-value",
                    },
                )
            )
            command = proof.worker_command("pass")
            start = command.index(_CONTAINER) + 1
            opts = ["/usr/bin/python3", "-I", "-S", "-B", "-c"]
            self.assertEqual(command[start : start + 5], opts)
            self.assertEqual(command[start + 7 : start + 12], opts)
            self.assertNotIn("CONTAINER_HOST", command.environment)
            self.assertEqual(command.environment["SYNTHETIC_TOKEN"], "private-value")
            self.assertNotIn("private-value", command)
            with patch.object(
                box, "container_env", return_value={"CONTAINER_HOST": "synthetic"}
            ):
                with self.assertRaisesRegex(box.BoxError, "Unsupported Studio owner"):
                    proof.worker_command("pass")
