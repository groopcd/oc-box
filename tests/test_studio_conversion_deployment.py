"""Offline process, scope and reserved-store checks for approval deployment."""

from contextlib import ExitStack
import fcntl
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from oc_box import native_preflight, studio_approval as protocol
from oc_box import workspace_podman
from tools.studio_installed_fixture import (
    conversion_case_supervisor as supervisor,
    conversion_decline as donor,
    conversion_deployment as deployment,
    conversion_deployment_inputs as inputs,
    conversion_case_provision as provision,
    conversion_lifecycle_trace as trace,
    conversion_lifecycle_witness as witness,
    conversion_registry_fence as registry,
    conversion_stage_egress as egress,
)


class DeploymentTests(TestCase):
    def test_sealed_review_requires_the_current_sdk_policy_and_measured_archive(self):
        if os.getuid() != 0:
            self.skipTest("root-owned synthetic descriptors")
        with ExitStack() as files:
            package = "node_modules/@opencode/plugin"
            installed = {
                package: {
                    "version": "2.4.1",
                    "resolved": "https://registry.npmjs.org/@opencode/plugin/-/plugin-2.4.1.tgz",
                    "integrity": "sha512-" + "A" * 86 + "==",
                }
            }
            payload = io.BytesIO()
            with tarfile.open(
                fileobj=payload, mode="w", format=tarfile.USTAR_FORMAT
            ) as tar:
                for name, content in (
                    (
                        "package-lock.json",
                        {
                            "lockfileVersion": 3,
                            "packages": {
                                "": {"dependencies": {"@opencode/plugin": "2.4.1"}},
                                **installed,
                            },
                        },
                    ),
                    (
                        "node_modules/.package-lock.json",
                        {"lockfileVersion": 3, "packages": installed},
                    ),
                    (
                        package + "/package.json",
                        {"name": "@opencode/plugin", "version": "2.4.1"},
                    ),
                ):
                    raw = json.dumps(content).encode()
                    member = tarfile.TarInfo(name)
                    member.size = len(raw)
                    tar.addfile(member, io.BytesIO(raw))
            archive_bytes = payload.getvalue()
            archive = os.memfd_create(
                "test-approval-sdk", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            )
            files.callback(os.close, archive)
            os.fchmod(archive, 0o400)
            os.write(archive, archive_bytes)
            fcntl.fcntl(
                archive,
                inputs.placement._F_ADD_SEALS,
                inputs.placement._SEALS,
            )
            archive_fd = files.enter_context(
                open(f"/proc/self/fd/{archive}", "rb")
            ).fileno()
            namespaces = []
            for _ in range(5):
                fd = os.memfd_create("test-namespace", os.MFD_CLOEXEC)
                files.callback(os.close, fd)
                namespaces.append(fd)
            boot = b"b" * 16
            wanted = {
                "format": "studio-conversion-deployment-v2",
                "case": "conversion-approve",
                "account": {"name": "studio-firefox", "uid": 1234, "gid": 1235},
                "boot": boot.hex(),
                "source": "1" * 40,
                "runner": "2" * 40,
                "namespaces": [
                    [os.fstat(fd).st_dev, os.fstat(fd).st_ino] for fd in namespaces
                ],
                "link": dict(
                    approval_index=2,
                    guardian_index=3,
                    approval_mac="",
                    guardian_mac="",
                    uplink="",
                    uplink_index=4,
                    resolver="",
                ),
                "sha256": dict(
                    interpreter="a" * 64,
                    ip="b" * 64,
                    nft="c" * 64,
                    catatonit="d" * 64,
                    preflight_python="e" * 64,
                    warm_sdk=sha256(archive_bytes).hexdigest(),
                ),
                "sdk_policy_sha256": provision.sdk_policy_sha256(),
                "artifacts": {
                    "stage_reference": native_preflight.STAGE_IMAGES["x86_64"],
                    "base_image": "1" * 64,
                    "preflight_image": "2" * 64,
                    "native": "3" * 64,
                },
            }
            for mutation in (
                None,
                "sdk-policy",
                "sdk-bytes",
                "expected-digest",
                "old-format",
                "case",
                "account",
                "stage-reference",
                "namespace-alias",
                "unsealed-sdk",
                "concatenated-sdk",
            ):
                with self.subTest(mutation=mutation):
                    record = {**wanted, "sha256": dict(wanted["sha256"])}
                    if mutation == "sdk-policy":
                        record["sdk_policy_sha256"] = "0" * 64
                    elif mutation == "sdk-bytes":
                        record["sha256"]["warm_sdk"] = "0" * 64
                    elif mutation == "old-format":
                        record["format"] = "studio-conversion-deployment-v1"
                    elif mutation == "case":
                        record["case"] = "conversion-decline"
                    elif mutation == "account":
                        record["account"] = {
                            **wanted["account"],
                            "name": "studio-brave",
                        }
                    elif mutation == "stage-reference":
                        record["artifacts"] = {
                            **wanted["artifacts"],
                            "stage_reference": "node:latest",
                        }
                    candidate_fds = tuple(namespaces)
                    if mutation == "namespace-alias":
                        alias = os.dup(namespaces[-2])
                        files.callback(os.close, alias)
                        candidate_fds = (*namespaces[:-1], alias)
                    candidate_sdk = archive_fd
                    if mutation in ("unsealed-sdk", "concatenated-sdk"):
                        alternate = os.memfd_create(
                            "test-sdk-substitute", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                        )
                        files.callback(os.close, alternate)
                        os.fchmod(alternate, 0o400)
                        replacement = archive_bytes
                        if mutation == "concatenated-sdk":
                            replacement = archive_bytes + archive_bytes
                            record["sha256"]["warm_sdk"] = sha256(
                                replacement
                            ).hexdigest()
                        os.write(alternate, replacement)
                        if mutation == "concatenated-sdk":
                            fcntl.fcntl(
                                alternate,
                                inputs.placement._F_ADD_SEALS,
                                inputs.placement._SEALS,
                            )
                        candidate_sdk = files.enter_context(
                            open(f"/proc/self/fd/{alternate}", "rb")
                        ).fileno()
                    descriptor = os.memfd_create(
                        "test-approval-seal", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                    )
                    files.callback(os.close, descriptor)
                    os.fchmod(descriptor, 0o400)
                    raw = json.dumps(record).encode()
                    os.write(descriptor, raw)
                    fcntl.fcntl(
                        descriptor,
                        inputs.placement._F_ADD_SEALS,
                        inputs.placement._SEALS,
                    )
                    expected = (
                        "0" * 64
                        if mutation == "expected-digest"
                        else sha256(raw).hexdigest()
                    )
                    with (
                        patch.object(deployment.registry, "_require_guest_root"),
                        patch.object(protocol, "boot_identity", return_value=boot),
                        patch.object(inputs.ReviewedInputs, "account_current"),
                        patch.object(deployment.link.Topology, "identities"),
                        patch.object(
                            deployment.passive,
                            "_system_catatonit",
                            return_value=Path("/fixture/init"),
                        ),
                        patch.object(deployment.link, "_pin_executable") as executable,
                    ):
                        use = deployment.sealed_inputs(
                            descriptor,
                            expected_sha256=expected,
                            boot=boot,
                            source_commit=wanted["source"],
                            runner_commit=wanted["runner"],
                            namespace_fds=candidate_fds,
                            sdk_fd=candidate_sdk,
                            interpreter_sha256="a" * 64,
                            deadline_ns=monotonic_ns() + 2 * protocol.SECOND,
                        )
                        if mutation is None:
                            with use as bound:
                                self.assertEqual(
                                    bound.measurements.warm_sdk,
                                    wanted["sha256"]["warm_sdk"],
                                )
                                self.assertEqual(
                                    (bound.inputs.uid, bound.inputs.gid), (1234, 1235)
                                )
                                bound.claim(bound.deadline_ns)
                                with self.assertRaises(protocol.Unverified):
                                    bound.claim(bound.deadline_ns)
                            self.assertEqual(executable.call_count, 5)
                        else:
                            with (
                                self.assertRaises(
                                    (inputs.InputsRefused, protocol.Unverified)
                                ),
                                use,
                            ):
                                self.fail("invalid deployment was admitted")
                            executable.assert_not_called()

    def test_reviewed_artifacts_reject_substitution_and_keep_original_file_pins(self):
        with TemporaryDirectory() as directory:
            batch = Path(directory)
            root = batch / "inputs"
            root.mkdir(mode=0o700)
            native = root / "opencode"
            shutil.copyfile("/usr/bin/true", native)
            native.chmod(0o500)
            image = root / "image.archive"
            preflight = root / "preflight-image.archive"
            for path, label in (
                (image, b"base image"),
                (preflight, b"preflight image"),
            ):
                path.write_bytes(label)
                path.chmod(0o400)
            digests = tuple(
                sha256(path.read_bytes()).hexdigest()
                for path in (image, preflight, native)
            )
            reviewed = inputs.ReviewedInputs(os.getuid(), os.getgid(), digests)
            with ExitStack() as files:
                pins = reviewed.artifacts_current(
                    files, batch, monotonic_ns() + protocol.SECOND
                )
                self.assertEqual(
                    [Path(pin.path) for pin in pins], [image, preflight, native]
                )
                preflight.rename(root / "other.archive")
                preflight.write_bytes(b"unreviewed bytes")
                preflight.chmod(0o400)
                with self.assertRaises(workspace_podman.InventoryError):
                    pins[1].recheck()
            with ExitStack() as files, self.assertRaises(inputs.InputsRefused):
                reviewed.artifacts_current(
                    files, batch, monotonic_ns() + protocol.SECOND
                )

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
                    [(pin.path, pin.stamp[:2]) for pin in paths], separators=(",", ":")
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
