from contextlib import contextmanager, ExitStack
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from tools.studio_installed_fixture import conversion_stage_egress as egress


_SCRIPT = "import os; os.read(0, 1)"
_SHA = hashlib.sha256(_SCRIPT.encode()).hexdigest()
_RUNTIME = Path("/run/user/1000")
_KEY = _RUNTIME / "netns/netns-01234567-89ab-cdef-0123-456789abcdef"


def expected(pid):
    return egress.Stage(
        "a" * 64,
        pid,
        Path("/tmp/oc-box-native-preflight-cp9s_pq9"),
        _RUNTIME,
        _KEY,
        _SHA,
        Path("/usr/bin/podman"),
        Path("/usr/bin/pasta"),
    )


class ProductionOperandTests(unittest.TestCase):
    def test_explicit_and_generated_pasta_options_without_ports(self):
        attach, pasta = expected(123)._commands()
        self.assertEqual(
            attach,
            (
                b"/usr/bin/podman",
                b"--remote=false",
                b"--default-mounts-file",
                b"/tmp/oc-box-native-preflight-cp9s_pq9"
                b"/home/.config/containers/mounts.conf",
                b"start",
                b"--attach",
                b"a" * 64,
            ),
        )
        self.assertEqual(pasta.count(b"--no-map-gw"), 2)
        self.assertEqual(pasta[-2:], (b"--netns", os.fsencode(_KEY)))
        for flag in (b"-t", b"-u", b"-T", b"-U"):
            self.assertEqual(pasta[pasta.index(flag) + 1], b"none")

    @unittest.skipUnless(os.getuid() == 0, "synthetic root-owned artifact pins")
    def test_debian_order_requires_the_exact_separate_elf_pins(self):
        with TemporaryDirectory() as scratch, ExitStack() as stack:
            entries, descriptors = [], []
            for name in ("podman", "pasta"):
                path = Path(scratch) / name
                content = b"\x7fELF" + name.encode("ascii")
                path.write_bytes(content)
                path.chmod(0o500)
                entries.append((path, hashlib.sha256(content).hexdigest()))
                descriptors.append(stack.enter_context(path.open("rb")).fileno())
            stack.enter_context(
                patch.object(egress, "_DEBIAN_PROGRAMS", tuple(entries))
            )
            deadline = monotonic() + 5
            profile = egress._identify_debian_pasta(*descriptors, deadline=deadline)
            scope = replace(
                expected(123),
                podman=entries[0][0],
                pasta=entries[1][0],
                _debian_pasta=profile,
            )
            self.assertEqual(
                scope._commands()[1][-4:],
                (b"--netns", os.fsencode(_KEY), b"--map-guest-addr", b"169.254.1.2"),
            )
            profile.check(*descriptors)
            with self.assertRaises(egress.StageEgressUnverified):
                profile.check(*reversed(descriptors))
            with self.assertRaises(egress.StageEgressUnverified):
                replace(scope, _debian_pasta=True)._commands()
            path, _ = entries[1]
            path.chmod(0o700)
            path.write_bytes(b"\x7fELFpassx")
            path.chmod(0o500)
            with self.assertRaises(egress.StageEgressUnverified):
                profile.check(*descriptors)
            with self.assertRaises(egress.StageEgressUnverified):
                egress._identify_debian_pasta(*descriptors, deadline=deadline)

    def test_other_native_subcommands_or_stores_cannot_supply_input_paths(self):
        for changes in (
            {"container_id": "workspace"},
            {"sandbox_key": Path("/proc/99/ns/net")},
            {"sandbox_key": Path("/run/user/1001/netns") / _KEY.name},
            {"scratch": Path("/tmp/other-scratch")},
            {"pasta": Path("/usr/bin/slirp4netns")},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaises(egress.StageEgressUnverified),
            ):
                replace(expected(123), **changes)._commands()


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfds required"
)
class StageBindingTests(unittest.TestCase):
    @contextmanager
    def scenario(self):
        """Real process identity/reap; modeled pasta argv and namespace topology."""
        with ExitStack() as stack:
            owner_fd = os.pidfd_open(os.getpid())
            stack.callback(os.close, owner_fd)
            children, peers = [], []
            for _ in range(3):
                child = stack.enter_context(
                    subprocess.Popen(
                        ["/usr/bin/python3", "-I", "-c", _SCRIPT, "2.4.1"],
                        executable=sys.executable,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                )
                fd = os.pidfd_open(child.pid)
                stack.callback(os.close, fd)
                children.append(child)
                peers.append(egress.HeldProcess(child.pid, fd))
            attach, stage, pasta = peers
            scope = expected(stage.pid)
            basic = {
                "owner": egress.HeldProcess(os.getpid(), owner_fd),
                "attach": attach,
                "stage": stage,
                "pasta": pasta,
            }
            elf = stack.enter_context(open(sys.executable, "rb")).fileno()
            net = stack.enter_context(open("/proc/thread-self/ns/net", "rb")).fileno()
            different = stack.enter_context(
                open("/proc/thread-self/ns/user", "rb")
            ).fileno()
            basic.update(
                podman_elf=elf,
                python_elf=elf,
                pasta_elf=elf,
                upstream=net,
                browser=different,
            )
            # Model the namespace topology and stock helper operands. Read pidfd,
            # status, executable metadata and interpreter argv from procfs.
            upstream = egress._net_identity(net)
            browser = (upstream[0], -1)
            workload = (upstream[0], -2)
            namespace_results = {
                Path(f"/proc/{stage.pid}/ns/net"): workload,
                Path(f"/proc/{attach.pid}/root") / _KEY.relative_to("/"): workload,
                Path(f"/proc/{attach.pid}/ns/net"): upstream,
                Path(f"/proc/{pasta.pid}/ns/net"): upstream,
            }
            net_inode = os.fstat(net).st_ino
            stack.enter_context(
                patch.object(
                    egress,
                    "_net_identity",
                    side_effect=lambda fd: (
                        upstream if os.fstat(fd).st_ino == net_inode else browser
                    ),
                )
            )
            stack.enter_context(
                patch.object(
                    egress,
                    "_network",
                    side_effect=lambda path, **_: namespace_results[path],
                )
            )
            observed = dict(zip((attach.pid, pasta.pid), scope._commands()))
            argv = egress._argv

            def observed_argv(path):
                pid = int(path.name)
                return observed[pid] if pid in observed else argv(path)

            stack.enter_context(
                patch.object(egress, "_argv", side_effect=observed_argv)
            )
            yield scope, basic, children, observed, namespace_results

    def test_recheck_and_exact_exit_are_separate_from_policy_revocation(self):
        with self.scenario() as (scope, peers, children, _, _):
            with egress.bind_stage(scope, **peers) as binding:
                binding.recheck()
                with self.assertRaises(egress.StageEgressUnverified):
                    binding.require_stage_exit()
                for child in children:
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=3), 0)
                binding.require_stage_exit()
                with self.assertRaises(egress.StageEgressUnverified):
                    binding.recheck()
            with self.assertRaises(egress.StageEgressUnverified):
                binding.require_stage_exit()

    def test_mismatch_refuses_at_bind_and_failed_recheck_cannot_be_retried(self):
        with self.scenario() as (scope, peers, _, observed, topology):
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(replace(scope, script_sha256="b" * 64), **peers):
                    self.fail("admitted a different stage payload")
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(
                    scope, **{**peers, "upstream": peers["browser"]}
                ):
                    self.fail("admitted the browser namespace as the upstream")
            with egress.bind_stage(scope, **peers) as binding:
                old = observed[peers["pasta"].pid]
                observed[peers["pasta"].pid] = old[:-1] + (b"/wrong/netns",)
                with self.assertRaisesRegex(
                    egress.StageEgressUnverified,
                    "^conversion-stage-network-binding-unverified$",
                ):
                    binding.recheck()
                observed[peers["pasta"].pid] = old
                with self.assertRaises(egress.StageEgressUnverified):
                    binding.recheck()
            path = Path(f"/proc/{peers['pasta'].pid}/ns/net")
            topology[path] = (-1, -1)
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(scope, **peers):
                    self.fail(
                        "admitted a pasta process in the wrong upstream namespace"
                    )

    def test_different_kernel_pidfd_refuses_even_with_expected_pid(self):
        with self.scenario() as (scope, peers, _, _, _):
            swapped = replace(peers["pasta"], pidfd=peers["attach"].pidfd)
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(scope, **{**peers, "pasta": swapped}):
                    self.fail("admitted a substituted pidfd")

    def test_exact_init_and_owner_are_independently_required(self):
        with self.scenario() as (scope, peers, _, _, _):
            wrong_init = replace(scope, init_pid=peers["pasta"].pid)
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(wrong_init, **peers):
                    self.fail("admitted a different init PID from the engine")
            # All the process identities still exist, but the stage cannot be
            # the parent of the attach helper.
            wrong = {**peers, "owner": peers["stage"], "stage": peers["owner"]}
            wrong_scope = replace(scope, init_pid=wrong["stage"].pid)
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(wrong_scope, **wrong):
                    self.fail("admitted an attach outside the original owner")

    def test_namespace_descriptor_must_be_network_type(self):
        current = Path("/proc/thread-self/ns")
        self.assertEqual(
            egress._network(current / "net"), egress._network(current / "net")
        )
        with self.assertRaises(egress.StageEgressUnverified):
            egress._network(current / "user")

    def test_debian_reexec_attach_may_enter_workload_namespace_only_with_upstream_launcher(
        self,
    ):
        with self.scenario() as (scope, peers, _, observed, topology):
            attach = peers["attach"]
            attach_ns = Path(f"/proc/{attach.pid}/ns/net")
            workload = topology[Path(f"/proc/{peers['stage'].pid}/ns/net")]
            upstream = topology[attach_ns]
            browser = (upstream[0], -1)
            # Without a separate launcher (non-reexec), attach must stay upstream.
            topology[attach_ns] = workload
            with self.assertRaises(egress.StageEgressUnverified):
                with egress.bind_stage(scope, **peers):
                    self.fail("admitted non-reexec attach in workload namespace")
            # With the audited Debian launcher re-exec, launcher and pasta stay
            # strictly upstream while attach's leader thread may be in workload.
            profile = egress._DebianPastaProfile(
                (
                    egress._executable_stamp(os.fstat(peers["podman_elf"])),
                    egress._executable_stamp(os.fstat(peers["pasta_elf"])),
                )
            )
            reexec_scope = replace(scope, _debian_pasta=profile)
            reexec_attach_argv, reexec_pasta_argv = reexec_scope._commands()
            observed[peers["pasta"].pid] = reexec_pasta_argv
            launcher_proc = subprocess.Popen(
                ["/usr/bin/python3", "-I", "-c", _SCRIPT, "2.4.1"],
                executable=sys.executable,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            launcher_fd = os.pidfd_open(launcher_proc.pid)
            try:
                launcher = egress.HeldProcess(launcher_proc.pid, launcher_fd)
                observed[launcher.pid] = reexec_attach_argv
                observed[attach.pid] = reexec_attach_argv
                topology[Path(f"/proc/{launcher.pid}/ns/net")] = upstream
                reexec_peers = {**peers, "launcher_attach": launcher}
                with (
                    patch.object(egress, "_field", return_value=None),
                    egress.bind_stage(reexec_scope, **reexec_peers) as binding,
                ):
                    binding.recheck()
                # Browser or unrelated namespaces are still strictly refused.
                for bad in (browser, (-1, -1)):
                    topology[attach_ns] = bad
                    with (
                        patch.object(egress, "_field", return_value=None),
                        self.assertRaises(egress.StageEgressUnverified),
                    ):
                        with egress.bind_stage(reexec_scope, **reexec_peers):
                            self.fail("admitted attach in non-upstream/non-workload ns")
            finally:
                os.close(launcher_fd)
                launcher_proc.stdin.close()
                launcher_proc.wait(timeout=3)
