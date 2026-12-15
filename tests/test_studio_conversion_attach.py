from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from oc_box import native_preflight as preflight, studio_approval as protocol
from oc_box import oc_box as box
from tools.studio_installed_fixture import conversion_attach_supervisor as supervisor
from tools.studio_installed_fixture import conversion_attach_trace as trace
from tools.studio_installed_fixture import conversion_registry_fence as registry
from tools.studio_installed_fixture import conversion_registry_guardian as guardian


@skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfds")
class KernelTraceTests(TestCase):
    def test_normal_drain_refuses_new_exec_or_fork_before_detaching_any_task(self):
        for event in (trace._EXEC, trace._FORK):
            with self.subTest(event=event), ExitStack() as files:
                tracer = trace._Trace(files, Mock(pid=11), Mock(), 0)
                tracer.tasks = {11: 11, 12: 12}
                tracer.stopped = {11}
                tracer.stop_status = {11: (trace._STOP << 16) | 0x57F}

                def observed(*args, **kwargs):
                    status = (event << 16) | 0x57F
                    tracer.stopped.add(12)
                    tracer.stop_status[12] = status
                    return 12, status

                with (
                    patch.object(trace, "_ptrace") as ptrace,
                    patch.object(tracer, "_next", side_effect=observed),
                    self.assertRaises(protocol.Unverified),
                ):
                    tracer._drain()
                ptrace.assert_called_once_with(trace._INTERRUPT, 12)
                self.assertEqual(tracer.stopped, {11, 12})

    def test_resume_esrch_allows_only_verified_exiting_non_owner_threads(self):
        import errno

        esrch = OSError(errno.ESRCH, "Studio trace operation failed")
        with ExitStack() as files:
            tracer = trace._Trace(files, Mock(pid=11), Mock(), 0)
            tracer.tasks = {11: 11, 12: 11, 20: 20, 21: 20}
            tracer.stopped = {11, 12, 20, 21}
            tracer.stop_status = {tid: 0x177F for tid in tracer.stopped}
            with (
                patch.object(trace, "_ptrace", side_effect=esrch),
                patch.object(tracer, "_confirm_exiting", return_value=True),
            ):
                # Owner process and owner threads never tolerate ESRCH.
                with self.assertRaises(ProcessLookupError):
                    tracer._resume(11, trace._CONT, 23)
                with self.assertRaises(ProcessLookupError):
                    tracer._resume(12, trace._CONT, 23)
                # Non-owner sibling thread killed by exit_group leaves tasks for _next().
                tracer._resume(21, trace._CONT, 23)
                self.assertNotIn(21, tracer.stopped)
                self.assertIn(21, tracer.tasks)
                # Detaching an already-exited non-owner task reaps and drops it.
                with patch.object(os, "waitpid", return_value=(20, 0)):
                    tracer._resume(20, trace._DETACH, 0)
                self.assertNotIn(20, tracer.stopped)
                self.assertNotIn(20, tracer.tasks)
        with ExitStack() as files:
            tracer = trace._Trace(files, Mock(pid=11), Mock(), 0)
            tracer.tasks = {11: 11, 21: 20}
            tracer.stopped = {21}
            tracer.stop_status = {21: 0x177F}
            with (
                patch.object(trace, "_ptrace", side_effect=esrch),
                patch.object(tracer, "_confirm_exiting", return_value=False),
                self.assertRaises(ProcessLookupError),
            ):
                tracer._resume(21, trace._CONT, 23)
            self.assertIn(21, tracer.stopped)

    def test_held_exec_and_exact_daemon_fork_with_one_rootless_waiter(self):
        for variant in ("direct", "reexec", "wrong", "cancel"):
            with self.subTest(variant=variant), TemporaryDirectory() as directory:
                result = subprocess.run(
                    [sys.executable, "-B", "-c", _TRACE_FIXTURE, directory, variant],
                    capture_output=True,
                    timeout=12,
                )
                if result.returncode == 77:
                    self.skipTest("PTRACE_SEIZE unavailable for a disposable child")
                self.assertEqual(result.returncode, 0, result.stderr.decode())


_TRACE_FIXTURE = r"""
from contextlib import ExitStack
import errno, os, shutil, signal, sys
from pathlib import Path
from types import SimpleNamespace
from oc_box import studio_approval as protocol
from tools.studio_installed_fixture import conversion_attach_trace as trace
from tools.studio_installed_fixture import conversion_stage_egress as egress
from tools.studio_installed_fixture import conversion_registry_fence as fence

root, variant = Path(sys.argv[1]), sys.argv[2]
attach, pasta = root / "attach", root / "pasta"
for path in (attach, pasta):
    shutil.copyfile(sys.executable, path)
    path.chmod(0o700)
marker = root / "script-started"
helper = "import os,sys; open(sys.argv[1], 'xb').close(); os.fork(); os._exit(0)"
payload = '''
import os, subprocess, sys
if sys.argv[-1] == "reexec" and "STOCK_REEXEC" not in os.environ:
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0)
    else:
        os.environ["STOCK_REEXEC"] = "1"
        os.execv(sys.executable, [sys.executable, *sys.orig_argv[1:]])
else:
    subprocess.run([sys.argv[1], "-c", sys.argv[2], sys.argv[3]], check=True)
'''
argv = [str(attach), "-c", payload, str(pasta), helper, str(marker), variant]
gate, release = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(release)
    if os.read(gate, 1) == b"G":
        args = list(argv)
        if variant == "wrong":
            args[-1] = "wrong-operands"
        subprocess = __import__("subprocess")
        subprocess.run(args, check=True)
    os._exit(0)

os.close(gate)
with ExitStack() as files:
    fd = os.pidfd_open(pid)
    files.callback(os.close, fd)
    owner = egress.HeldProcess(pid, fd)
    deadline = protocol.monotonic_ns() + 4 * protocol.SECOND
    class Wire:
        active = True
        def idle(self):
            protocol.require(self.active)
    wire = Wire()
    try:
        with trace.seize_owner(owner, wire, deadline) as tracer:
            os.write(release, b"G")
            tracer.release_owner()
            if variant == "cancel":
                wire.active = False
            leader, worker, first, status = tracer.first_pasta(
                attach_argv=tuple(map(os.fsencode, argv)),
                podman_stamp=egress._executable_stamp(attach.stat()),
                pasta_stamp=egress._executable_stamp(pasta.stat()),
            )
            assert variant in ("direct", "reexec")
            assert (leader.pid != worker.pid) == (variant == "reexec")
            assert fence._stock_exec_stop(first.pid, status)
            assert not marker.exists()
            tracer.detach_others(first)
            class DaemonObserver:
                def record_daemon_fork(self, *, wait_status):
                    child = fence._forked_pid(first.pid, wait_status)
                    assert marker.exists() and child > 1
                    return tracer.pin(child)
            tracer.daemon(DaemonObserver(), first)
            assert not tracer.tasks
    except protocol.Unverified:
        assert variant in ("wrong", "cancel")
        assert not marker.exists()
        os._exit(0)  # Exact attached tasks stay held until tracer EXITKILL.
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.ENOSYS):
            raise
        sys.exit(77)
    finally:
        os.close(release)
        os.waitpid(pid, 0)
"""


class StagePlanTests(TestCase):
    def test_guardian_startup_retains_the_exact_unnamed_pair(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            left.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            until = protocol.monotonic_ns() + protocol.SECOND
            guardian._announce(right, until)
            self.assertEqual(left.getsockname(), left.getpeername())
            self.assertEqual(left.getsockname(), "")
            packet, descriptors = registry._control_packet(
                left, registry._TIMED.size, os.getpid()
            )
            self.assertEqual(packet, registry._TIMED.pack(b"R", until))
            self.assertEqual(descriptors, [])
            self.assertEqual(right.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED), 1)

    def test_command_is_reconstructed_from_the_installed_supervised_stage(self):
        architecture = os.uname().machine
        if architecture not in preflight.STAGE_IMAGES:
            self.skipTest("audited native architecture unavailable")
        owner = Mock(pid=os.getpid())
        owner._live.return_value = Path("/proc/self")
        uid = os.getuid()
        root = Path("/tmp/oc-box-native-preflight-abcdefgh")
        scratch = root / "artifacts"
        env = {"XDG_CONFIG_HOME": str(root / "home/.config")}
        prefix = (
            f"/proc/{owner.pid}/fd/9",
            "--remote=false",
            "--root=/store/graph",
            "--runroot=/store/run",
            "--volumepath=/store/volumes",
        )
        reference = preflight.STAGE_IMAGES[architecture]
        image, ident, token = "b" * 64, "c" * 64, "d" * 32
        name = f"oc-box-native-preflight-{token}-stage"
        stage, _, _ = preflight._scripts(box, "2.4.1", preflight._STUDIO_STAGE)
        create = preflight._engine_command(
            prefix,
            env,
            preflight._Scratch._create_args(
                name,
                "stage",
                stage,
                ("2.4.1",),
                preflight._STAGE_SECONDS,
                token=token,
                artifacts=scratch,
                image=image,
            ),
        )
        attach = preflight._engine_command(prefix, env, ("start", "--attach", ident))
        request = protocol.StageRequest(
            token, ident, protocol.stage_digest(reference, image, create, attach), 1
        )
        row = {
            "Id": ident,
            "Name": name,
            "Image": image,
            "State": {"Status": "configured", "Running": False, "Pid": 0},
            "Mounts": [
                {
                    "Type": "bind",
                    "Destination": "/scratch",
                    "RW": True,
                    "Source": str(scratch),
                }
            ],
            "NetworkSettings": {"SandboxKey": ""},
            "Config": {
                "Labels": {preflight._LABEL: token, preflight._PHASE: "stage"},
                "CreateCommand": list(create),
            },
            "HostConfig": {
                "NetworkMode": "pasta",
                "PortBindings": {},
                "ReadonlyRootfs": True,
                "Privileged": False,
            },
        }
        plan = supervisor._plan(
            box, owner, uid, prefix, Path("/store/run"), request, image, "1" * 64, row
        )
        self.assertEqual(plan.attach, attach)
        self.assertEqual(plan.script_digest, sha256(stage.encode()).hexdigest())
        row["Config"]["CreateCommand"][-2] = stage.replace("withdrawn", "changed", 1)
        with self.assertRaises(protocol.Unverified):
            supervisor._plan(
                box,
                owner,
                uid,
                prefix,
                Path("/store/run"),
                request,
                image,
                "1" * 64,
                row,
            )

    def test_stage_barrier_cannot_replace_an_existing_entry(self):
        with TemporaryDirectory() as directory, ExitStack() as files:
            root = Path(directory)
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            files.callback(os.close, fd)
            marker = root / ".studio-stage-release"
            marker.symlink_to(root / "elsewhere")
            with self.assertRaises(FileExistsError):
                supervisor._release_barrier(fd)
            self.assertTrue(marker.is_symlink())
            self.assertFalse((root / "elsewhere").exists())
            marker.unlink()
            supervisor._release_barrier(fd)
            self.assertEqual(marker.read_bytes(), b"withdrawn\n")
