"""Offline and real-socket kernel-authenticated tests for studio_conversion_authority."""

from contextlib import ExitStack
import fcntl
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import native_preflight, studio_approval as protocol
from tools import run_studio_external_acceptance as runner
from tools import studio_conversion_authority as authority
from tools import studio_guest_deployment as guest
from tools.studio_installed_fixture import (
    conversion_case_provision as provision,
    conversion_deployment as deployment,
    conversion_deployment_inputs as inputs,
)


_REPO_ROOT = Path(__file__).resolve().parents[1]
_SYSTEM_PYTHON = (
    Path("/usr/bin/python3")
    if Path("/usr/bin/python3").is_file()
    else Path(sys.executable)
)


def _warm_sdk_tar_bytes():
    package = "node_modules/@opencode/plugin"
    installed = {
        package: {
            "version": "2.4.1",
            "resolved": "https://registry.npmjs.org/@opencode/plugin/-/plugin-2.4.1.tgz",
            "integrity": "sha512-" + "A" * 86 + "==",
        }
    }
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w", format=tarfile.USTAR_FORMAT) as tar:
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
            raw = json.dumps(content).encode("ascii")
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
    return payload.getvalue()


def _sample_link():
    return authority.LinkTopology(
        approval_index=2,
        guardian_index=3,
        approval_mac="02:00:00:00:00:01",
        guardian_mac="02:00:00:00:00:02",
        uplink="ens3",
        uplink_index=4,
        resolver=authority.RESOLVER,
    )


def _sample_artifacts():
    return authority.ArtifactPins(
        stage_reference=native_preflight.STAGE_IMAGES["x86_64"],
        base_image="1" * 64,
        preflight_image="2" * 64,
        native="3" * 64,
    )


def _sample_tools(warm_sdk_sha):
    return authority.ToolDigests(
        interpreter="a" * 64,
        ip="b" * 64,
        nft="c" * 64,
        catatonit="d" * 64,
        preflight_python="e" * 64,
        warm_sdk=warm_sdk_sha,
    )


def _build_oci_stage_image(path, *, layers_spec, corrupt_layer=False):
    """Build a synthetic OCI tar archive with specified tar layers."""
    blobs = []
    layer_descs = []
    diff_ids = []
    for layer_entries, use_gzip in layers_spec:
        raw_tar = io.BytesIO()
        with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.USTAR_FORMAT) as lt:
            for entry in layer_entries:
                kind = entry[0]
                if kind == "file":
                    _, name, content = entry
                    ti = tarfile.TarInfo(name)
                    ti.size = len(content)
                    lt.addfile(ti, io.BytesIO(content))
                elif kind == "symlink":
                    _, name, target = entry
                    ti = tarfile.TarInfo(name)
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = target
                    lt.addfile(ti)
                elif kind == "dir":
                    _, name = entry
                    ti = tarfile.TarInfo(name)
                    ti.type = tarfile.DIRTYPE
                    lt.addfile(ti)
        uncompressed = raw_tar.getvalue()
        diff_ids.append("sha256:" + sha256(uncompressed).hexdigest())
        blob_bytes = gzip.compress(uncompressed) if use_gzip else uncompressed
        media = (
            "application/vnd.oci.image.layer.v1.tar+gzip"
            if use_gzip
            else "application/vnd.oci.image.layer.v1.tar"
        )
        digest = sha256(blob_bytes).hexdigest()
        layer_descs.append(
            {"mediaType": media, "digest": "sha256:" + digest, "size": len(blob_bytes)}
        )
        stored = b"X" * len(blob_bytes) if corrupt_layer else blob_bytes
        blobs.append(("blobs/sha256/" + digest, stored))

    config_bytes = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        }
    ).encode("ascii")
    config_digest = sha256(config_bytes).hexdigest()
    blobs.append(("blobs/sha256/" + config_digest, config_bytes))

    manifest_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + config_digest,
                "size": len(config_bytes),
            },
            "layers": layer_descs,
        }
    ).encode("ascii")
    manifest_digest = sha256(manifest_bytes).hexdigest()
    blobs.append(("blobs/sha256/" + manifest_digest, manifest_bytes))

    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + manifest_digest,
                    "size": len(manifest_bytes),
                    "platform": {"architecture": "amd64", "os": "linux"},
                }
            ],
        }
    ).encode("ascii")

    with tarfile.open(path, "w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (
            ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
            ("index.json", index_bytes),
            *blobs,
        ):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            archive.addfile(ti, io.BytesIO(data))


class SourcePolicyAndOCITests(unittest.TestCase):
    def test_ast_derived_sdk_policy_and_stage_reference_match_candidate_modules(self):
        self.assertEqual(
            authority.sdk_policy_sha256_from_source(_REPO_ROOT),
            provision.sdk_policy_sha256(),
        )
        self.assertEqual(
            authority.stage_reference_from_source(_REPO_ROOT),
            native_preflight.STAGE_IMAGES["x86_64"],
        )

    def test_measure_preflight_python_from_oci_resolves_symlinks_and_whiteouts(self):
        elf_old = b"\x7fELF" + b"\x01" * 64
        elf_new = b"\x7fELF" + b"\x02" * 96
        with TemporaryDirectory() as tmp:
            archive = Path(tmp) / "preflight.oci"
            _build_oci_stage_image(
                archive,
                layers_spec=[
                    (
                        [
                            ("dir", "usr"),
                            ("dir", "usr/bin"),
                            ("file", "usr/bin/python3.11", elf_old),
                            ("symlink", "usr/bin/python3", "python3.11"),
                        ],
                        True,
                    ),
                    (
                        [
                            ("file", "usr/bin/.wh.python3.11", b""),
                            ("file", "usr/bin/python3.12", elf_new),
                            ("symlink", "usr/bin/python3", "/usr/bin/python3.12"),
                        ],
                        False,
                    ),
                ],
            )
            self.assertEqual(
                authority.measure_preflight_python_from_oci(archive),
                sha256(elf_new).hexdigest(),
            )

            corrupt = Path(tmp) / "corrupt.oci"
            _build_oci_stage_image(
                corrupt,
                layers_spec=[([("file", "usr/bin/python3", elf_new)], True)],
                corrupt_layer=True,
            )
            with self.assertRaises(authority.AuthorityRefused):
                authority.measure_preflight_python_from_oci(corrupt)

            non_elf = Path(tmp) / "non-elf.oci"
            _build_oci_stage_image(
                non_elf,
                layers_spec=[([("file", "usr/bin/python3", b"#!/bin/sh\n")], False)],
            )
            with self.assertRaises(authority.AuthorityRefused):
                authority.measure_preflight_python_from_oci(non_elf)

            loop = Path(tmp) / "loop.oci"
            _build_oci_stage_image(
                loop,
                layers_spec=[
                    (
                        [
                            ("symlink", "usr/bin/python3", "python3.a"),
                            ("symlink", "usr/bin/python3.a", "python3"),
                        ],
                        False,
                    )
                ],
            )
            with self.assertRaises(authority.AuthorityRefused):
                authority.measure_preflight_python_from_oci(loop)

    def test_require_root_ancestry_refuses_world_writable_tmp_and_symlinks(self):
        with TemporaryDirectory(dir="/tmp") as tmp:
            sample = Path(tmp) / "file.bin"
            sample.write_bytes(b"data")
            sample.chmod(0o400)
            with self.assertRaises(authority.AuthorityRefused):
                authority._require_root_ancestry(sample)


@unittest.skipUnless(os.getuid() == 0, "root-owned sealed memfds required")
class SealedDeploymentRecordTests(unittest.TestCase):
    def test_sealed_memfds_and_record_pass_conversion_deployment_sealed_inputs(self):
        boot_uuid = "a90945a1-cbfe-4816-b674-4442a84b3df4"
        boot_bytes = bytes.fromhex(boot_uuid.replace("-", ""))
        self.assertEqual(len(boot_bytes), 16)
        self.assertEqual(boot_bytes.hex(), boot_uuid.replace("-", ""))

        sdk_bytes = _warm_sdk_tar_bytes()
        source_commit = "1" * 40
        runner_commit = "2" * 40
        with ExitStack() as files:
            sdk_fd, warm_sdk_sha = authority.seal_memfd_bytes(
                files,
                "test-warm-sdk",
                sdk_bytes,
                readonly=True,
                max_size=authority.SDK_MAX,
            )
            self.assertEqual(warm_sdk_sha, sha256(sdk_bytes).hexdigest())
            self.assertEqual(
                fcntl.fcntl(sdk_fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY
            )
            self.assertEqual(
                fcntl.fcntl(sdk_fd, authority._F_GET_SEALS), authority.SEALS
            )
            self.assertFalse(os.get_inheritable(sdk_fd))
            with self.assertRaises(OSError):
                os.write(sdk_fd, b"x")

            ns_fds = []
            for idx in range(5):
                fd = os.memfd_create(f"test-ns-{idx}", os.MFD_CLOEXEC)
                files.callback(os.close, fd)
                ns_fds.append(fd)

            bundle = authority.build_approval_deployment(
                files,
                boot=boot_bytes,
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
                account=authority.AccountIdentity("studio-firefox", 1234, 1235),
                namespace_fds=tuple(ns_fds),
                link=_sample_link(),
                tools=_sample_tools(warm_sdk_sha),
                sdk_policy_sha256=authority.sdk_policy_sha256_from_source(_REPO_ROOT),
                artifacts=_sample_artifacts(),
                sdk_fd=sdk_fd,
                input_type=runner.ConversionApprovalInput,
            )
            approval = bundle.approval_input
            self.assertIs(type(approval), runner.ConversionApprovalInput)
            self.assertFalse(os.get_inheritable(approval.record_fd))
            self.assertEqual(
                fcntl.fcntl(approval.record_fd, authority._F_GET_SEALS), authority.SEALS
            )
            self.assertEqual(
                fcntl.fcntl(approval.record_fd, fcntl.F_GETFL) & os.O_ACCMODE,
                os.O_RDONLY,
            )

            with (
                patch.object(deployment.registry, "_require_guest_root"),
                patch.object(protocol, "boot_identity", return_value=boot_bytes),
                patch.object(inputs.ReviewedInputs, "account_current"),
                patch.object(deployment.link.Topology, "identities"),
                patch.object(
                    deployment.passive,
                    "_system_catatonit",
                    return_value=Path("/fixture/catatonit"),
                ),
                patch.object(deployment.link, "_pin_executable") as pin_exec,
            ):
                with deployment.sealed_inputs(
                    approval.record_fd,
                    expected_sha256=approval.expected_sha256,
                    boot=boot_bytes,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                    namespace_fds=approval.namespace_fds,
                    sdk_fd=approval.sdk_fd,
                    interpreter_sha256="a" * 64,
                    deadline_ns=monotonic_ns() + 5 * protocol.SECOND,
                ) as bound:
                    self.assertEqual(bound.measurements.warm_sdk, warm_sdk_sha)
                    self.assertEqual((bound.inputs.uid, bound.inputs.gid), (1234, 1235))
                    self.assertEqual(
                        bound.inputs.artifact_digests, ("1" * 64, "2" * 64, "3" * 64)
                    )
                self.assertEqual(pin_exec.call_count, 5)

    def test_seal_warm_sdk_streams_root_owned_archive_to_readonly_sealed_memfd(self):
        sdk_bytes = _warm_sdk_tar_bytes()
        with TemporaryDirectory() as tmp, ExitStack() as files:
            tar_path = Path(tmp) / "warm-sdk.tar"
            tar_path.write_bytes(sdk_bytes)
            tar_path.chmod(0o400)
            with patch.object(
                authority, "_require_root_ancestry", side_effect=lambda p, **_: Path(p)
            ):
                sdk_fd, digest = authority.seal_warm_sdk(files, tar_path)
            self.assertEqual(digest, sha256(sdk_bytes).hexdigest())
            self.assertEqual(
                fcntl.fcntl(sdk_fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY
            )
            self.assertEqual(
                fcntl.fcntl(sdk_fd, authority._F_GET_SEALS), authority.SEALS
            )
            self.assertEqual(os.pread(sdk_fd, len(sdk_bytes), 0), sdk_bytes)

    def test_validation_rejects_bad_topology_account_artifacts_and_unsealed_sdk(self):
        with self.assertRaises(authority.AuthorityRefused):
            authority.AccountIdentity("studio-brave", 1000, 1000)
        with self.assertRaises(authority.AuthorityRefused):
            authority.AccountIdentity("studio-firefox", 0, 1000)
        with self.assertRaises(authority.AuthorityRefused):
            authority.LinkTopology(
                2, 3, "02:00:00:00:00:01", "02:00:00:00:00:01", "ens3", 4
            )
        with self.assertRaises(authority.AuthorityRefused):
            authority.LinkTopology(
                2, 3, "02:00:00:00:00:01", "02:00:00:00:00:02", "ocbguard0", 4
            )
        with self.assertRaises(authority.AuthorityRefused):
            authority.LinkTopology(
                2,
                3,
                "02:00:00:00:00:01",
                "02:00:00:00:00:02",
                "ens3",
                4,
                resolver="8.8.8.8",
            )
        with self.assertRaises(authority.AuthorityRefused):
            authority.ArtifactPins(
                native_preflight.STAGE_IMAGES["x86_64"], "1" * 64, "1" * 64, "3" * 64
            )
        with ExitStack() as files:
            ns_fds = []
            for idx in range(5):
                fd = os.memfd_create(f"ns-{idx}", os.MFD_CLOEXEC)
                files.callback(os.close, fd)
                ns_fds.append(fd)
            # Aliased namespace FD
            alias = os.dup(ns_fds[0])
            files.callback(os.close, alias)
            with self.assertRaises(authority.AuthorityRefused):
                authority.build_deployment_record(
                    boot=b"a" * 16,
                    source_commit="1" * 40,
                    runner_commit="2" * 40,
                    account=authority.AccountIdentity("studio-firefox", 1000, 1000),
                    namespace_fds=(*ns_fds[:4], alias),
                    link=_sample_link(),
                    tools=_sample_tools("f" * 64),
                    sdk_policy_sha256="9" * 64,
                    artifacts=_sample_artifacts(),
                )
            # Unsealed writable SDK fd
            bad_sdk = os.memfd_create("bad-sdk", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            files.callback(os.close, bad_sdk)
            os.fchmod(bad_sdk, 0o400)
            os.write(bad_sdk, b"tar")
            with self.assertRaises(authority.AuthorityRefused):
                authority.build_approval_deployment(
                    files,
                    boot=b"a" * 16,
                    boot_uuid="61616161-6161-6161-6161-616161616161",
                    source_commit="1" * 40,
                    runner_commit="2" * 40,
                    account=authority.AccountIdentity("studio-firefox", 1000, 1000),
                    namespace_fds=tuple(ns_fds),
                    link=_sample_link(),
                    tools=_sample_tools("f" * 64),
                    sdk_policy_sha256="9" * 64,
                    artifacts=_sample_artifacts(),
                    sdk_fd=bad_sdk,
                )
        with patch.object(os, "getuid", return_value=1000):
            with ExitStack() as files, self.assertRaises(authority.AuthorityRefused):
                authority.seal_memfd_bytes(files, "nonroot", b"hello")


def _live_boot_for_test():
    uuid_str = Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()
    return bytes.fromhex(uuid_str.replace("-", "")), uuid_str


_HANDOFF_CHILD = """
import json, os, sys
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.environ["TEST_REPO"])
from tools import run_studio_external_acceptance as runner

mode = os.environ["TEST_MODE"]
boot_uuid = os.environ["TEST_BOOT_UUID"]
source_commit = os.environ["TEST_SOURCE_COMMIT"]
runner_commit = os.environ["TEST_RUNNER_COMMIT"]
raw_argv = json.loads(os.environ["TEST_ARGV"])
fd_text = os.environ["TEST_FD"]

args = SimpleNamespace(
    expect_guest_boot_id=boot_uuid,
    expect_commit=source_commit,
    expect_runner_commit=runner_commit,
    studio_conversion_approval_fd=fd_text,
)

def _test_boot_bytes(expected):
    actual = open("/proc/sys/kernel/random/boot_id", "r", encoding="ascii").read().strip()
    runner.require(expected == actual)
    return bytes.fromhex(actual.replace("-", ""))

if mode == "receive":
    with (
        patch.object(runner, "_handoff_boot_bytes", side_effect=_test_boot_bytes),
        ExitStack() as files,
    ):
        received = runner._receive_conversion_approval_handoff(
            files, fd_text, argv=raw_argv, args=args
        )
        assert type(received) is runner.ConversionApprovalInput
        assert len(received.namespace_fds) == 5
        all_fds = (received.record_fd, received.sdk_fd, *received.namespace_fds)
        assert all(not os.get_inheritable(f) for f in all_fds)
        # Handoff socket itself must already be closed.
        try:
            os.fstat(int(fd_text))
        except OSError:
            pass
        else:
            raise AssertionError("handoff socket was not closed")
        print(json.dumps({
            "ok": True,
            "expected_sha256": received.expected_sha256,
            "fd_count": len(all_fds),
        }))
elif mode == "entry":
    seen = {}
    def fake_supervise(_r, _argv, _args, *, approval_review=None):
        seen["type"] = None if approval_review is None else type(approval_review).__name__
        seen["sha"] = None if approval_review is None else approval_review.expected_sha256
        return 0
    with (
        patch.object(runner, "_handoff_boot_bytes", side_effect=_test_boot_bytes),
        patch.object(runner, "_require_guest"),
        patch.object(runner, "_guest_root_path", side_effect=lambda p, **_: p),
        patch.object(runner, "clean_git", return_value=lambda *_: b""),
        patch.object(runner, "source_file", return_value="0" * 64),
        patch.object(
            runner,
            "companion",
            return_value=(SimpleNamespace(supervise=fake_supervise), "0" * 64),
        ),
    ):
        rc = runner._guest_deployment_entry(raw_argv, args=args)
        print(json.dumps({"rc": rc, **seen}))
"""


@unittest.skipUnless(
    os.getuid() == 0 and hasattr(os, "pidfd_open"),
    "root kernel-authenticated SOCK_SEQPACKET + SCM_PIDFD handoff tests",
)
class KernelAuthenticatedHandoffTests(unittest.TestCase):
    def _build_bundle(
        self, files, *, boot_bytes, boot_uuid, source_commit, runner_commit
    ):
        sdk_bytes = _warm_sdk_tar_bytes()
        sdk_fd, warm_sdk_sha = authority.seal_memfd_bytes(
            files,
            "handoff-sdk",
            sdk_bytes,
            readonly=True,
            max_size=authority.SDK_MAX,
        )
        ns_fds = []
        for idx in range(5):
            fd = os.memfd_create(f"handoff-ns-{idx}", os.MFD_CLOEXEC)
            files.callback(os.close, fd)
            ns_fds.append(fd)
        return authority.build_approval_deployment(
            files,
            boot=boot_bytes,
            boot_uuid=boot_uuid,
            source_commit=source_commit,
            runner_commit=runner_commit,
            account=authority.AccountIdentity("studio-firefox", 1234, 1235),
            namespace_fds=tuple(ns_fds),
            link=_sample_link(),
            tools=_sample_tools(warm_sdk_sha),
            sdk_policy_sha256=authority.sdk_policy_sha256_from_source(_REPO_ROOT),
            artifacts=_sample_artifacts(),
            sdk_fd=sdk_fd,
            input_type=runner.ConversionApprovalInput,
        )

    def _run_child(
        self,
        *,
        mode,
        boot_uuid,
        source_commit,
        runner_commit,
        runner_argv,
        fd_text,
        pass_fds=(),
    ):
        env = {
            "PATH": "/usr/bin:/bin",
            "TEST_REPO": str(_REPO_ROOT),
            "TEST_MODE": mode,
            "TEST_BOOT_UUID": boot_uuid,
            "TEST_SOURCE_COMMIT": source_commit,
            "TEST_RUNNER_COMMIT": runner_commit,
            "TEST_ARGV": json.dumps(list(runner_argv)),
            "TEST_FD": fd_text,
        }
        return subprocess.run(
            [str(_SYSTEM_PYTHON), "-I", "-S", "-B", "-c", _HANDOFF_CHILD],
            env=env,
            pass_fds=pass_fds,
            close_fds=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )

    def test_real_root_authority_handoff_succeeds_in_direct_child_and_entry(self):
        boot_bytes, boot_uuid = _live_boot_for_test()
        source_commit = "a" * 40
        runner_commit = "b" * 40
        base_argv = (
            "--ordered-disposable-guest",
            "--expect-commit",
            source_commit,
            "--expect-runner-commit",
            runner_commit,
            "--expect-guest-boot-id",
            boot_uuid,
        )
        for mode in ("receive", "entry"):
            with self.subTest(mode=mode), ExitStack() as files:
                bundle = self._build_bundle(
                    files,
                    boot_bytes=boot_bytes,
                    boot_uuid=boot_uuid,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                )
                parent_sock, child_sock, runner_argv = authority.prepare_handoff_socket(
                    files,
                    bundle.approval_input,
                    boot=boot_bytes,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                    base_argv=base_argv,
                )
                handoff_fd = child_sock.fileno()
                completed = self._run_child(
                    mode=mode,
                    boot_uuid=boot_uuid,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                    runner_argv=runner_argv,
                    fd_text=str(handoff_fd),
                    pass_fds=(handoff_fd,),
                )
                self.assertEqual(
                    completed.returncode, 0, completed.stderr.decode("utf-8", "replace")
                )
                payload = json.loads(completed.stdout.decode("utf-8"))
                if mode == "receive":
                    self.assertTrue(payload["ok"])
                    self.assertEqual(
                        payload["expected_sha256"],
                        bundle.approval_input.expected_sha256,
                    )
                    self.assertEqual(payload["fd_count"], 7)
                else:
                    self.assertEqual(payload["rc"], 0)
                    self.assertEqual(payload["type"], "ConversionApprovalInput")
                    self.assertEqual(
                        payload["sha"], bundle.approval_input.expected_sha256
                    )

    def test_tampered_handoff_mutations_are_all_refused(self):
        boot_bytes, boot_uuid = _live_boot_for_test()
        source_commit = "a" * 40
        runner_commit = "b" * 40
        base_argv = (
            "--ordered-disposable-guest",
            "--expect-commit",
            source_commit,
            "--expect-runner-commit",
            runner_commit,
            "--expect-guest-boot-id",
            boot_uuid,
        )
        mutations = (
            "wrong-digest",
            "wrong-magic",
            "wrong-boot",
            "wrong-source",
            "wrong-runner",
            "wrong-argv",
            "missing-passcred",
            "missing-passpidfd",
            "surplus-packet",
            "missing-eof",
            "six-fds",
            "aliased-ns-fd",
            "unsealed-record",
            "unsealed-sdk",
            "writable-sdk",
            "wrong-socket-type",
            "non-inheritable-fd",
            "stdin-fd",
            "path-instead-of-fd",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), ExitStack() as files:
                bundle = self._build_bundle(
                    files,
                    boot_bytes=boot_bytes,
                    boot_uuid=boot_uuid,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                )
                approval = bundle.approval_input
                if mutation in ("stdin-fd", "path-instead-of-fd"):
                    fd_text = "0" if mutation == "stdin-fd" else "/etc/passwd"
                    completed = self._run_child(
                        mode="receive",
                        boot_uuid=boot_uuid,
                        source_commit=source_commit,
                        runner_commit=runner_commit,
                        runner_argv=(*base_argv, authority.HANDOFF_FLAG, fd_text),
                        fd_text=fd_text,
                        pass_fds=(),
                    )
                    self.assertNotEqual(completed.returncode, 0)
                    continue

                sock_type = (
                    socket.SOCK_STREAM
                    if mutation == "wrong-socket-type"
                    else socket.SOCK_SEQPACKET
                )
                parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, sock_type)
                files.enter_context(parent_sock)
                files.enter_context(child_sock)
                if mutation != "missing-passcred":
                    child_sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                if mutation != "missing-passpidfd":
                    child_sock.setsockopt(socket.SOL_SOCKET, authority.SO_PASSPIDFD, 1)
                handoff_fd = child_sock.fileno()
                runner_argv = (*base_argv, authority.HANDOFF_FLAG, str(handoff_fd))

                rec_fd = approval.record_fd
                sdk_fd = approval.sdk_fd
                ns_fds = list(approval.namespace_fds)
                expected_sha = approval.expected_sha256

                if mutation == "unsealed-record":
                    raw_rec = json.dumps(
                        bundle.record, sort_keys=True, separators=(",", ":")
                    ).encode("ascii")
                    rec_fd = os.memfd_create(
                        "unsealed-rec", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                    )
                    files.callback(os.close, rec_fd)
                    os.fchmod(rec_fd, 0o400)
                    os.write(rec_fd, raw_rec)
                    expected_sha = sha256(raw_rec).hexdigest()
                elif mutation == "unsealed-sdk":
                    sdk_fd = os.memfd_create(
                        "unsealed-sdk", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                    )
                    files.callback(os.close, sdk_fd)
                    os.fchmod(sdk_fd, 0o400)
                    os.write(sdk_fd, b"sdk-bytes")
                    ro = os.open(f"/proc/self/fd/{sdk_fd}", os.O_RDONLY | os.O_CLOEXEC)
                    files.callback(os.close, ro)
                    sdk_fd = ro
                elif mutation == "writable-sdk":
                    sdk_fd, _ = authority.seal_memfd_bytes(
                        files,
                        "rw-sdk",
                        _warm_sdk_tar_bytes(),
                        readonly=False,
                        max_size=authority.SDK_MAX,
                    )
                elif mutation == "aliased-ns-fd":
                    dup_fd = os.dup(ns_fds[0])
                    files.callback(os.close, dup_fd)
                    ns_fds[-1] = dup_fd

                fds = [rec_fd, sdk_fd, *ns_fds]
                if mutation == "six-fds":
                    fds = fds[:6]

                frame_sha = "0" * 64 if mutation == "wrong-digest" else expected_sha
                frame_boot = b"\xff" * 16 if mutation == "wrong-boot" else boot_bytes
                frame_src = "c" * 40 if mutation == "wrong-source" else source_commit
                frame_run = "d" * 40 if mutation == "wrong-runner" else runner_commit
                frame_argv = (
                    (*runner_argv, "--extra", "1")
                    if mutation == "wrong-argv"
                    else runner_argv
                )
                frame = authority.pack_handoff_frame(
                    expected_sha256=frame_sha,
                    boot=frame_boot,
                    source_commit=frame_src,
                    runner_commit=frame_run,
                    runner_argv=frame_argv,
                )
                if mutation == "wrong-magic":
                    frame = b"BAD2" + frame[4:]

                parent_sock.sendmsg(
                    [frame],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            struct.pack(f"={len(fds)}i", *fds),
                        )
                    ],
                )
                if mutation == "surplus-packet":
                    parent_sock.send(b"X")
                if mutation != "missing-eof":
                    parent_sock.shutdown(socket.SHUT_WR)

                pass_fds = () if mutation == "non-inheritable-fd" else (handoff_fd,)
                completed = self._run_child(
                    mode="receive",
                    boot_uuid=boot_uuid,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                    runner_argv=runner_argv,
                    fd_text=str(handoff_fd),
                    pass_fds=pass_fds,
                )
                self.assertNotEqual(
                    completed.returncode,
                    0,
                    f"mutation {mutation} was unexpectedly admitted",
                )

    def test_non_root_sender_and_non_root_receiver_are_refused(self):
        """A non-root sender (real UID 62003) and a non-root receiver are both refused."""
        boot_bytes, boot_uuid = _live_boot_for_test()
        source_commit = "a" * 40
        runner_commit = "b" * 40
        with ExitStack() as files:
            bundle = self._build_bundle(
                files,
                boot_bytes=boot_bytes,
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
            )
            parent_sock, child_sock = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET
            )
            files.enter_context(parent_sock)
            files.enter_context(child_sock)
            child_sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            child_sock.setsockopt(socket.SOL_SOCKET, authority.SO_PASSPIDFD, 1)
            handoff_fd = child_sock.fileno()
            runner_argv = (
                "--ordered-disposable-guest",
                "--expect-commit",
                source_commit,
                "--expect-runner-commit",
                runner_commit,
                "--expect-guest-boot-id",
                boot_uuid,
                authority.HANDOFF_FLAG,
                str(handoff_fd),
            )
            frame = authority.pack_handoff_frame(
                expected_sha256=bundle.approval_input.expected_sha256,
                boot=boot_bytes,
                source_commit=source_commit,
                runner_commit=runner_commit,
                runner_argv=runner_argv,
            )
            fds = (
                bundle.approval_input.record_fd,
                bundle.approval_input.sdk_fd,
                *bundle.approval_input.namespace_fds,
            )
            ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
            stop_r, stop_w = os.pipe2(os.O_CLOEXEC)
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(ready_r)
                    os.close(stop_w)
                    child_sock.close()
                    os.setgroups([])
                    os.setgid(62003)
                    os.setuid(62003)
                    parent_sock.sendmsg(
                        [frame],
                        [
                            (
                                socket.SOL_SOCKET,
                                socket.SCM_RIGHTS,
                                struct.pack("=7i", *fds),
                            )
                        ],
                    )
                    parent_sock.shutdown(socket.SHUT_WR)
                    os.write(ready_w, b"R")
                    os.close(ready_w)
                    os.read(stop_r, 1)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            os.close(ready_w)
            os.close(stop_r)
            try:
                self.assertEqual(os.read(ready_r, 1), b"R")
                os.close(ready_r)
                # Real root child tries to receive packet stamped with UID 62003!
                completed = self._run_child(
                    mode="receive",
                    boot_uuid=boot_uuid,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                    runner_argv=runner_argv,
                    fd_text=str(handoff_fd),
                    pass_fds=(handoff_fd,),
                )
                self.assertNotEqual(completed.returncode, 0)
            finally:
                os.close(stop_w)
                _, status = os.waitpid(pid, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)

        # Receiver running as non-root refuses immediately before touching any FD.
        with (
            patch.object(os, "getuid", return_value=62003),
            ExitStack() as files,
            self.assertRaises(runner.Refused),
        ):
            runner._receive_conversion_approval_handoff(
                files,
                "5",
                argv=["--ordered-disposable-guest"],
                args=SimpleNamespace(
                    expect_guest_boot_id=boot_uuid,
                    expect_commit=source_commit,
                    expect_runner_commit=runner_commit,
                ),
            )

    def test_non_parent_root_sender_is_refused_by_peercred_and_pidfd(self):
        """Even a root sibling/child sending on the socket cannot spoof PPid."""
        boot_bytes, boot_uuid = _live_boot_for_test()
        source_commit = "a" * 40
        runner_commit = "b" * 40
        with ExitStack() as files:
            bundle = self._build_bundle(
                files,
                boot_bytes=boot_bytes,
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
            )
            parent_sock, child_sock = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET
            )
            files.enter_context(parent_sock)
            files.enter_context(child_sock)
            child_sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            child_sock.setsockopt(socket.SOL_SOCKET, authority.SO_PASSPIDFD, 1)
            handoff_fd = child_sock.fileno()
            runner_argv = (
                "--ordered-disposable-guest",
                "--expect-commit",
                source_commit,
                "--expect-runner-commit",
                runner_commit,
                "--expect-guest-boot-id",
                boot_uuid,
                authority.HANDOFF_FLAG,
                str(handoff_fd),
            )
            frame = authority.pack_handoff_frame(
                expected_sha256=bundle.approval_input.expected_sha256,
                boot=boot_bytes,
                source_commit=source_commit,
                runner_commit=runner_commit,
                runner_argv=runner_argv,
            )
            fds = (
                bundle.approval_input.record_fd,
                bundle.approval_input.sdk_fd,
                *bundle.approval_input.namespace_fds,
            )
            # Have a forked child (a sibling of the eventual runner, NOT its PPid)
            # send the packet so SCM_CREDENTIALS and SCM_PIDFD identify the sibling!
            pid = os.fork()
            if pid == 0:
                try:
                    parent_sock.sendmsg(
                        [frame],
                        [
                            (
                                socket.SOL_SOCKET,
                                socket.SCM_RIGHTS,
                                struct.pack("=7i", *fds),
                            )
                        ],
                    )
                    parent_sock.shutdown(socket.SHUT_WR)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            completed = self._run_child(
                mode="receive",
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
                runner_argv=runner_argv,
                fd_text=str(handoff_fd),
                pass_fds=(handoff_fd,),
            )
            self.assertNotEqual(completed.returncode, 0)

    def test_launch_runner_preserves_isolated_minus_I_S_B_argv(self):
        boot_bytes, boot_uuid = _live_boot_for_test()
        source_commit = "a" * 40
        runner_commit = "b" * 40
        with TemporaryDirectory() as tmp, ExitStack() as files:
            out_file = Path(tmp) / "cmdline.json"
            fake_runner = Path(tmp) / "fake_runner.py"
            fake_runner.write_text(
                "import json, pathlib, sys\n"
                "raw = pathlib.Path('/proc/self/cmdline').read_bytes()\n"
                "words = [w.decode() for w in raw[:-1].split(b'\\x00')]\n"
                f"pathlib.Path({str(out_file)!r}).write_text(json.dumps(words))\n"
            )
            fake_runner.chmod(0o400)
            bundle = self._build_bundle(
                files,
                boot_bytes=boot_bytes,
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
            )
            base_argv = ("--ordered-disposable-guest", "--expect-commit", source_commit)
            with patch.object(
                authority, "_require_root_ancestry", side_effect=lambda p, **_: Path(p)
            ):
                rc = authority.launch_runner(
                    interpreter=_SYSTEM_PYTHON,
                    runner_script=fake_runner,
                    base_argv=base_argv,
                    deployment=bundle,
                    source_commit=source_commit,
                    runner_commit=runner_commit,
                )
            self.assertEqual(rc, 0)
            words = json.loads(out_file.read_text())
            self.assertEqual(words[1:5], ["-I", "-S", "-B", str(fake_runner.resolve())])
            self.assertEqual(words[5:8], list(base_argv))
            self.assertEqual(words[8], authority.HANDOFF_FLAG)
            self.assertRegex(words[9], r"^[1-9][0-9]*$")


class EntryAndParserGuardTests(unittest.TestCase):
    def test_handoff_flag_is_stripped_from_guest_and_case_runner_argv(self):
        options = {
            "--confirm-disposable-host": True,
            "--ordered-disposable-guest": True,
            "--expect-worker-sha256": "a" * 64,
            "--studio-browser-plan": "/srv/plan.json",
            "--studio-conversion-approval-fd": "7",
            "--work-dir": "/srv/work",
        }
        self.assertNotIn(
            "--studio-conversion-approval-fd",
            guest._runner_argv(options, Path("/srv/case"), guest=True),
        )
        self.assertNotIn(
            "--studio-conversion-approval-fd",
            guest._runner_argv(options, Path("/srv/case"), guest=False),
        )
        self.assertIn(
            "--expect-worker-sha256",
            guest._runner_argv(options, Path("/srv/case"), guest=True),
        )

    def test_batch_parser_rejects_handoff_flag_without_ordered_disposable_guest(self):
        base = [
            "--source",
            "/s",
            "--work-dir",
            "/w",
            "--wheel",
            "/wh",
            "--sdist",
            "/sd",
            "--opencode-v2",
            "/op",
            "--image-archive",
            "/im",
            "--test-deps-dir",
            "/td",
            "--security-dir",
            "/sec",
            "--brave",
            "/b",
            "--firefox",
            "/f",
            "--expect-commit",
            "1" * 40,
            "--expect-runner-commit",
            "2" * 40,
            "--expect-wheel-sha256",
            "a" * 64,
            "--expect-sdist-sha256",
            "b" * 64,
            "--expect-exercise-sha256",
            "c" * 64,
            "--expect-manager-oracle-sha256",
            "d" * 64,
            "--expect-image-sha256",
            "e" * 64,
            "--expect-test-deps-sha256",
            "f" * 64,
            "--expect-security-sha256",
            "1" * 64,
            "--expect-brave-sha256",
            "2" * 64,
            "--expect-firefox-sha256",
            "3" * 64,
            "--expect-channel",
            "devel",
            "--confirm-disposable-host",
            "--confirm-frozen-candidate",
            "--studio-conversion-approval-fd",
            "5",
        ]
        with (
            patch("sys.stderr", new_callable=io.StringIO),
            self.assertRaises(SystemExit) as exited,
        ):
            runner.main(base)
        self.assertEqual(exited.exception.code, 2)

    def test_guest_deployment_entry_fails_closed_when_unauthenticated_or_absent(self):
        argv = [
            "--ordered-disposable-guest",
            "--expect-runner-commit",
            "2" * 40,
            "--studio-conversion-approval-fd",
            "999",
        ]
        args = SimpleNamespace(
            studio_conversion_approval_fd="999",
            expect_guest_boot_id="00000000-0000-0000-0000-000000000000",
            expect_commit="1" * 40,
            expect_runner_commit="2" * 40,
        )
        with (
            patch.object(runner, "_require_guest"),
            patch.object(runner, "_guest_root_path", side_effect=lambda p, **_: p),
            patch.object(runner, "clean_git") as git_call,
            patch("sys.stderr", new_callable=io.StringIO) as err,
        ):
            rc = runner._guest_deployment_entry(argv, args=args)
        self.assertEqual(rc, 1)
        self.assertIn("guest-deployment-admission", err.getvalue())
        git_call.assert_not_called()

        # Without handoff flag, approval_review=None is passed to supervise.
        seen = {}

        def fake_supervise(_r, _argv, _args, *, approval_review=None):
            seen["approval_review"] = approval_review
            return 1

        no_fd_argv = ["--ordered-disposable-guest", "--expect-runner-commit", "2" * 40]
        no_fd_args = SimpleNamespace(studio_conversion_approval_fd=None)
        with (
            patch.object(runner, "_require_guest"),
            patch.object(runner, "_guest_root_path", side_effect=lambda p, **_: p),
            patch.object(runner, "clean_git", return_value=lambda *_: b""),
            patch.object(runner, "source_file", return_value="0" * 64),
            patch.object(
                runner,
                "companion",
                return_value=(SimpleNamespace(supervise=fake_supervise), "0" * 64),
            ),
        ):
            rc = runner._guest_deployment_entry(no_fd_argv, args=no_fd_args)
        self.assertEqual(rc, 1)
        self.assertIsNone(seen["approval_review"])

    def test_stage_entry_rejects_approval_handoff_flag(self):
        parent_sock, child_sock = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET
        )
        with parent_sock, child_sock:
            os.set_inheritable(child_sock.fileno(), True)
            argv = [
                "--ordered-disposable-guest",
                "--expect-runner-commit",
                "2" * 40,
                "--studio-conversion-approval-fd",
                "7",
            ]
            with (
                patch.object(runner, "_require_guest"),
                patch.object(runner, "_guest_root_path", side_effect=lambda p, **_: p),
                patch.object(runner, "clean_git") as git_call,
            ):
                rc = runner._guest_deployment_entry(
                    argv,
                    stage=[str(child_sock.fileno()), "install", "boot", "a" * 64],
                )
            self.assertEqual(rc, 1)
            git_call.assert_not_called()


class TopologyVerificationUnitTests(unittest.TestCase):
    def test_discover_uplink_validates_10_0_2_subnet_and_refuses_bad_configs(self):
        def fake_ip(_ip, *args):
            if args == ("link", "show"):
                return [{"ifname": "lo"}, {"ifname": "ens3"}]
            if args == ("-4", "address", "show", "dev", "ens3"):
                return [
                    {
                        "ifname": "ens3",
                        "addr_info": [
                            {
                                "family": "inet",
                                "scope": "global",
                                "local": "10.0.2.15",
                                "prefixlen": 24,
                            }
                        ],
                    }
                ]
            raise AssertionError(args)

        with patch.object(authority, "_ip_json", side_effect=fake_ip):
            self.assertEqual(
                authority._discover_uplink(Path("/usr/bin/ip")),
                ("ens3", "10.0.2.15/24"),
            )
            with self.assertRaises(authority.AuthorityRefused):
                authority._discover_uplink(
                    Path("/usr/bin/ip"), uplink_cidr="10.0.2.2/24"
                )
            with self.assertRaises(authority.AuthorityRefused):
                authority._discover_uplink(
                    Path("/usr/bin/ip"), uplink_cidr="10.0.2.3/24"
                )
            with self.assertRaises(authority.AuthorityRefused):
                authority._discover_uplink(
                    Path("/usr/bin/ip"), uplink_cidr="192.168.1.5/24"
                )

    def test_verify_approval_guardian_browser_reject_nftables_forwarding_and_arp_tamper(
        self,
    ):
        rules4 = [
            {"priority": n, "src": "all", "table": t, "protocol": "kernel"}
            for n, t in ((0, "local"), (32766, "main"), (32767, "default"))
        ]
        rules6 = [
            {"priority": n, "src": "all", "table": t, "protocol": "kernel"}
            for n, t in ((0, "local"), (32766, "main"))
        ]

        def fake_approval_ip(_ip, *args):
            if args == ("link", "show"):
                return [
                    {
                        "ifname": "lo",
                        "link_type": "loopback",
                        "ifindex": 1,
                        "flags": ["UP"],
                    },
                    {
                        "ifname": "ocbstage0",
                        "ifindex": 2,
                        "link_index": 3,
                        "address": "02:00:00:00:00:01",
                        "link_netnsid": 0,
                        "link_type": "ether",
                        "linkinfo": {"info_kind": "veth"},
                        "flags": ["UP", "LOWER_UP"],
                    },
                ]
            if args == ("-4", "address", "show", "dev", "ocbstage0"):
                return [
                    {
                        "ifname": "ocbstage0",
                        "addr_info": [
                            {
                                "family": "inet",
                                "local": "198.18.11.2",
                                "prefixlen": 30,
                                "scope": "global",
                                "valid_life_time": 0xFFFFFFFF,
                                "preferred_life_time": 0xFFFFFFFF,
                            }
                        ],
                    }
                ]
            if args == ("-6", "address", "show", "dev", "ocbstage0"):
                return [{"ifname": "ocbstage0", "addr_info": []}]
            if args == ("-4", "rule", "show"):
                return rules4
            if args == ("-6", "rule", "show"):
                return rules6
            if args == ("-4", "route", "show", "table", "all"):
                return [
                    {
                        "table": "local",
                        "dev": "lo",
                        "type": "local",
                        "dst": "127.0.0.1",
                    },
                    {"dst": "198.18.11.0/30", "dev": "ocbstage0", "scope": "link"},
                    {"dst": "default", "dev": "ocbstage0", "gateway": "198.18.11.1"},
                ]
            if args == ("-6", "route", "show", "table", "all"):
                return [{"table": "local", "dev": "lo", "type": "local", "dst": "::1"}]
            if args == ("-4", "neigh", "show", "dev", "ocbstage0"):
                return [
                    {
                        "dst": "198.18.11.1",
                        "lladdr": "02:00:00:00:00:02",
                        "state": ["PERMANENT"],
                    }
                ]
            raise AssertionError(args)

        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_approval_ip),
            patch.object(authority, "_netlink_get_nsid", return_value=0),
            patch.object(authority, "_run_tool", return_value=b""),
        ):
            info = authority._verify_approval_ns(
                Path("/usr/bin/ip"), Path("/usr/sbin/nft"), 9
            )
            self.assertEqual(info["approval_index"], 2)
            self.assertEqual(info["guardian_index"], 3)

        # Non-empty nftables on approval is refused.
        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_approval_ip),
            patch.object(authority, "_netlink_get_nsid", return_value=0),
            patch.object(authority, "_run_tool", return_value=b"table inet x {}\n"),
            self.assertRaises(authority.AuthorityRefused),
        ):
            authority._verify_approval_ns(Path("/usr/bin/ip"), Path("/usr/sbin/nft"), 9)

        # Guardian checks
        def fake_guardian_ip(_ip, *args):
            if args == ("link", "show"):
                return [
                    {
                        "ifname": "lo",
                        "link_type": "loopback",
                        "ifindex": 1,
                        "flags": ["UP"],
                    },
                    {
                        "ifname": "ocbguard0",
                        "ifindex": 3,
                        "link_index": 2,
                        "address": "02:00:00:00:00:02",
                        "link_netnsid": 0,
                        "link_type": "ether",
                        "linkinfo": {"info_kind": "veth"},
                        "flags": ["UP", "LOWER_UP"],
                    },
                    {"ifname": "ens3", "ifindex": 4, "flags": ["UP", "LOWER_UP"]},
                ]
            if args == ("-4", "address", "show", "dev", "ocbguard0"):
                return [
                    {
                        "ifname": "ocbguard0",
                        "addr_info": [
                            {
                                "family": "inet",
                                "local": "198.18.11.1",
                                "prefixlen": 30,
                                "scope": "global",
                                "valid_life_time": 0xFFFFFFFF,
                                "preferred_life_time": 0xFFFFFFFF,
                            }
                        ],
                    }
                ]
            if args == ("-6", "address", "show", "dev", "ocbguard0"):
                return [{"ifname": "ocbguard0", "addr_info": []}]
            if args == ("-4", "rule", "show"):
                return rules4
            if args == ("-6", "rule", "show"):
                return rules6
            if args == ("-4", "neigh", "show", "dev", "ocbguard0"):
                return [
                    {
                        "dst": "198.18.11.2",
                        "lladdr": "02:00:00:00:00:01",
                        "state": ["PERMANENT"],
                    }
                ]
            if args == ("-4", "route", "get", "198.18.11.2"):
                return [{"dev": "ocbguard0"}]
            if args == ("-4", "route", "get", "10.0.2.3"):
                return [{"dev": "ens3"}]
            if args == ("-4", "route", "show", "table", "all"):
                return [
                    {"table": "local", "dev": "lo", "type": "local"},
                    {"dst": "198.18.11.0/30", "dev": "ocbguard0", "scope": "link"},
                    {"dst": "10.0.2.0/24", "dev": "ens3", "scope": "link"},
                    {"dst": "default", "dev": "ens3", "gateway": "10.0.2.2"},
                ]
            if args == ("-6", "route", "show", "table", "all"):
                return [{"table": "local", "dev": "lo", "type": "local"}]
            raise AssertionError(args)

        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_guardian_ip),
            patch.object(authority, "_netlink_get_nsid", return_value=0),
            patch.object(authority, "_run_tool", return_value=b""),
        ):
            ginfo = authority._verify_guardian_ns(
                Path("/usr/bin/ip"), Path("/usr/sbin/nft"), 8, info
            )
            self.assertEqual(ginfo["uplink"], "ens3")
            self.assertEqual(ginfo["uplink_index"], 4)

        # Non-empty nftables on guardian is refused.
        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_guardian_ip),
            patch.object(authority, "_netlink_get_nsid", return_value=0),
            patch.object(authority, "_run_tool", return_value=b"table ip nat {}\n"),
            self.assertRaises(authority.AuthorityRefused),
        ):
            authority._verify_guardian_ns(
                Path("/usr/bin/ip"), Path("/usr/sbin/nft"), 8, info
            )

        # Browser netns checks
        def fake_browser_ip(_ip, *args):
            if args == ("link", "show"):
                return [
                    {
                        "ifname": "lo",
                        "link_type": "loopback",
                        "ifindex": 1,
                        "flags": ["UP"],
                    }
                ]
            if args in (
                ("-4", "route", "show", "table", "all"),
                ("-6", "route", "show", "table", "all"),
            ):
                return [{"table": "local", "dev": "lo", "type": "local"}]
            raise AssertionError(args)

        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_browser_ip),
            patch.object(authority, "_run_tool", return_value=b""),
        ):
            self.assertTrue(
                authority._verify_browser_ns(Path("/usr/bin/ip"), Path("/usr/sbin/nft"))
            )

        with (
            patch.object(authority, "_read_sysctl"),
            patch.object(authority, "_ip_json", side_effect=fake_browser_ip),
            patch.object(authority, "_run_tool", return_value=b"table inet x {}\n"),
            self.assertRaises(authority.AuthorityRefused),
        ):
            authority._verify_browser_ns(Path("/usr/bin/ip"), Path("/usr/sbin/nft"))

    def test_provision_topology_executes_exact_isolation_sequence_and_verifies(self):
        recorded_tools = []
        recorded_sysctls = []
        nsids = []

        def fake_run_tool(executable, args, **_kwargs):
            recorded_tools.append((Path(executable), tuple(args)))
            return b""

        def fake_ip_json(_ip, *args):
            if args == ("link", "show", "dev", authority.APPROVAL_VETH):
                return [
                    {"ifname": authority.APPROVAL_VETH, "address": "02:aa:bb:cc:dd:01"}
                ]
            if args == ("link", "show", "dev", authority.GUARDIAN_VETH):
                return [
                    {"ifname": authority.GUARDIAN_VETH, "address": "02:aa:bb:cc:dd:02"}
                ]
            raise AssertionError(args)

        def fake_holder(_net_fd, **_kwargs):
            from contextlib import nullcontext

            return nullcontext(4242)

        expected_topo = _sample_link()
        with (
            ExitStack() as files,
            patch.object(authority, "_require_root"),
            patch.object(authority, "open_initial_namespaces", return_value=(10, 11)),
            patch.object(
                authority, "_discover_uplink", return_value=("ens3", "10.0.2.15/24")
            ),
            patch.object(authority, "_create_isolated_netns", side_effect=[12, 13, 14]),
            patch.object(authority, "_held_netns_pid", side_effect=fake_holder),
            patch.object(authority, "_run_in_netns", side_effect=lambda _fd, fn: fn()),
            patch.object(authority, "_run_tool", side_effect=fake_run_tool),
            patch.object(authority, "_ip_json", side_effect=fake_ip_json),
            patch.object(
                authority,
                "_write_sysctl",
                side_effect=lambda field, val: recorded_sysctls.append((field, val)),
            ),
            patch.object(
                authority,
                "_ensure_netns_id",
                side_effect=lambda fd: nsids.append(fd) or 0,
            ),
            patch.object(
                authority, "verify_topology", return_value=expected_topo
            ) as verify,
        ):
            ns_fds, topo = authority.provision_topology(files)
        self.assertEqual(ns_fds, (10, 11, 12, 13, 14))
        self.assertEqual(topo, expected_topo)
        self.assertEqual(nsids, [13, 12])
        verify.assert_called_once_with(
            (10, 11, 12, 13, 14),
            ip_path=authority.IP_PATH,
            nft_path=authority.NFT_PATH,
        )
        ip_cmds = [args for _, args in recorded_tools]
        self.assertIn(("link", "set", "dev", "ens3", "netns", "4242"), ip_cmds)
        self.assertIn(
            (
                "link",
                "add",
                "ocbstage0",
                "type",
                "veth",
                "peer",
                "name",
                "ocbguard0",
                "netns",
                "4242",
            ),
            ip_cmds,
        )
        self.assertIn(
            ("-4", "addr", "add", "198.18.11.2/30", "dev", "ocbstage0"), ip_cmds
        )
        self.assertIn(
            ("-4", "addr", "add", "198.18.11.1/30", "dev", "ocbguard0"), ip_cmds
        )
        self.assertIn(("-4", "addr", "add", "10.0.2.15/24", "dev", "ens3"), ip_cmds)
        self.assertIn(
            ("-4", "route", "add", "default", "via", "10.0.2.2", "dev", "ens3"), ip_cmds
        )
        self.assertIn(
            (
                "-4",
                "neigh",
                "replace",
                "198.18.11.1",
                "lladdr",
                "02:aa:bb:cc:dd:02",
                "nud",
                "permanent",
                "dev",
                "ocbstage0",
            ),
            ip_cmds,
        )
        self.assertIn(
            (
                "-4",
                "neigh",
                "replace",
                "198.18.11.2",
                "lladdr",
                "02:aa:bb:cc:dd:01",
                "nud",
                "permanent",
                "dev",
                "ocbguard0",
            ),
            ip_cmds,
        )
        self.assertIn(("ipv4/ip_forward", "0\n"), recorded_sysctls)
        self.assertIn(("ipv6/conf/all/forwarding", "0\n"), recorded_sysctls)
        self.assertIn(("ipv6/conf/ocbstage0/disable_ipv6", "1\n"), recorded_sysctls)
        self.assertIn(("ipv6/conf/ocbguard0/disable_ipv6", "1\n"), recorded_sysctls)
        self.assertIn(("ipv6/conf/ens3/disable_ipv6", "1\n"), recorded_sysctls)

    def test_boot_id_checks_refuse_masked_or_mismatched_proc_mount(self):
        # Under rootless Podman (/proc/sys bind-mounted read-only / unmapped uid),
        # both read_boot_id and _handoff_boot_bytes fail closed instead of admitting.
        _, boot_uuid = _live_boot_for_test()
        if os.stat("/proc/sys/kernel/random/boot_id").st_uid != 0:
            with self.assertRaises(authority.AuthorityRefused):
                authority.read_boot_id()
            with self.assertRaises(runner.Refused):
                runner._handoff_boot_bytes(boot_uuid)
        with self.assertRaises(runner.Refused):
            runner._handoff_boot_bytes("not-a-uuid")


if __name__ == "__main__":
    unittest.main()
