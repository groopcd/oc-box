"""Offline process, scope and reserved-store checks for approval deployment."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from oc_box import studio_approval as protocol
from oc_box import workspace_podman
from tools.studio_installed_fixture import (
    conversion_case_supervisor as supervisor,
    conversion_decline as donor,
    conversion_deployment as deployment,
    conversion_lifecycle_trace as trace,
    conversion_lifecycle_witness as witness,
    conversion_registry_fence as registry,
    conversion_stage_egress as egress,
)


class DeploymentTests(TestCase):
    def test_kernel_access_needs_the_current_deployment(self):
        for verifier, expected in (
            (None, False),
            (lambda: False, False),
            (lambda: True, True),
        ):
            with self.subTest(verified=expected):
                state = registry._DEPLOYMENT.set(verifier)
                try:
                    if expected:
                        registry._require_verified_supervisor(registry.FenceUnverified)
                    else:
                        with self.assertRaisesRegex(
                            registry.FenceUnverified,
                            "conversion-registry-egress-proof-unavailable",
                        ):
                            registry._require_verified_supervisor(
                                registry.FenceUnverified
                            )
                finally:
                    registry._DEPLOYMENT.reset(state)
        with self.assertRaises(registry.FenceUnverified):
            registry._require_verified_supervisor(registry.FenceUnverified)

    def test_reserved_store_checks_boot_before_every_case_user_command(self):
        with TemporaryDirectory() as directory, ExitStack() as files:
            batch = Path(directory)
            root = batch / "conversion-store"
            root.mkdir(mode=0o700)
            for relative in donor._STORE_DIRS:
                (root / relative).mkdir(parents=True, mode=0o700)
            boot = b"87f91dc0-9b35-40d0-aa7b-3d2e56d9c451\n"
            uid = os.getuid()
            paths = tuple(
                workspace_podman._pin(files, str(path), uid, owner=uid, directory=True)
                for path in (root, *(root / relative for relative in donor._STORE_DIRS))
            )
            digest = sha256(
                b"studio-conversion-store-v2\0"
                + boot
                + json.dumps(
                    [(pin.path, pin.stamp[:3]) for pin in paths], separators=(",", ":")
                ).encode("ascii")
            ).hexdigest()
            identity = supervisor.CaseIdentity(
                bytes.fromhex(boot.decode().strip().replace("-", "")),
                "a" * 64,
                "b" * 64,
                digest,
                uid,
                os.getgid(),
                "c" * 64,
            )
            binary = files.enter_context(Path("/usr/bin/true").open("rb"))
            podman = SimpleNamespace(
                fd=binary.fileno(),
                stamp=egress._executable_stamp(os.fstat(binary.fileno())),
            )
            store = deployment.Store(
                files,
                batch,
                identity,
                podman,
                "d" * 64,
                check_guest=lambda: True,
            )
            run = batch / "a"
            run.mkdir(mode=0o700)
            donor._environment(run, root)
            marker = root / donor._ENGINE_TMP / "alive"
            marker.write_bytes(boot)
            marker.chmod(0o600)
            deadline = monotonic_ns() + 2 * protocol.SECOND
            with patch.object(
                deployment.guest, "command_status", return_value=(1, b"")
            ) as execute:
                self.assertEqual(store.exists("a" * 64, deadline_ns=deadline), 1)
                (argv,) = execute.call_args.args
                self.assertEqual(argv[-4:], ("container", "exists", "--", "a" * 64))
                self.assertEqual(
                    execute.call_args.kwargs["credentials"],
                    {"user": uid, "group": os.getgid(), "extra_groups": ()},
                )
                marker.write_bytes(b"00000000-0000-0000-0000-000000000000\n")
                with self.assertRaises(ValueError):
                    store.exists("a" * 64, deadline_ns=deadline)
                self.assertEqual(execute.call_count, 1)

    def test_kernel_exec_stop_and_exit_come_from_original_direct_process(self):
        binary = Path("/usr/bin/false")
        script = (
            "import subprocess, sys\n"
            "sys.stdin.buffer.read(1)\n"
            f"subprocess.run([{str(binary)!r}, 'synthetic'])\n"
            "sys.stdin.buffer.read(1)\n"
        )
        with ExitStack() as files:
            process = files.enter_context(
                subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE)
            )
            # Close stdin before Popen's context wait on assertion failure.
            files.callback(process.stdin.close)
            fd = os.pidfd_open(process.pid)
            files.callback(os.close, fd)
            parent = egress.HeldProcess(process.pid, fd)
            deadline = monotonic_ns() + 4 * protocol.SECOND
            with trace.arm(
                parent,
                Mock(),
                deadline,
                prefix=(binary,),
                podman_stamp=egress._executable_stamp(binary.stat()),
                classify=lambda args: args == (b"synthetic",),
            ) as events:
                process.stdin.write(b"x")
                process.stdin.flush()
                event = events.hold(deadline_ns=deadline)
                self.assertIs(event.parent, parent)
                self.assertFalse(event.process._exited())
                self.assertTrue(events.verify_exec(event))
                self.assertFalse(
                    events.verify_exec(
                        witness.HeldExec(event.process, event.status, parent)
                    )
                )
                self.assertEqual(events.wait(event, deadline_ns=deadline), 1)
                self.assertTrue(event.process._exited())
                self.assertFalse(events.verify_exec(event))
            process.stdin.close()
            self.assertEqual(process.wait(timeout=2), 0)
