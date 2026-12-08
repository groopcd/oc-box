"""Contained tests for the ordered approval callback and root loan."""

from contextlib import ExitStack, nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from oc_box import studio_approval as protocol, sync_config
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import conversion_case as case
from tools.studio_installed_fixture import conversion_case_provision as provision
from tools.studio_installed_fixture import conversion_case_supervisor as supervisor
from tools.studio_installed_fixture import conversion_owner as owner
from tools.studio_installed_fixture import conversion_lifecycle_witness as lifecycle


class ApprovalCaseTests(TestCase):
    def test_missing_root_loan_refuses_before_preparation_or_native_work(self):
        with (
            patch.object(provision, "prepare") as prepare,
            patch.object(owner, "require_native_reap_support") as kernel,
            self.assertRaisesRegex(
                case.ApprovalRefused, "^conversion-approval-supervisor-unavailable$"
            ),
        ):
            case.run(None, disk_mount=None, deadline=monotonic() + 5, context=None)
        prepare.assert_not_called()
        kernel.assert_not_called()

    def test_ordinary_completion_needs_exact_quit_and_success_from_original_child(self):
        for success, readback in (
            (
                True,
                owner.OwnerReadback(
                    True, True, False, True, 0, True, False, False, True
                ),
            ),
            (
                False,
                owner.OwnerReadback(True, True, False, True, 0, True, False, False),
            ),
            (
                False,
                owner.OwnerReadback(
                    True, True, False, True, 0, True, True, False, True
                ),
            ),
            (
                False,
                owner.OwnerReadback(
                    True, True, False, False, 0, True, False, False, True
                ),
            ),
            (
                False,
                owner.OwnerReadback(
                    True, True, False, True, 1, True, False, False, True
                ),
            ),
        ):
            with self.subTest(row=readback):
                self.assertEqual(case._ordinary(readback), success)

    def test_callback_exports_only_the_closed_approve_case(self):
        result = case.ApprovalObservation(
            "a" * 64,
            "5.4.2",
            owner.OwnerReadback(True, True, False, True, 0, True, False, False, True),
            supervisor.StagedProof(
                "b" * 64, "c" * 64, "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"
            ),
        )
        with patch.object(case, "run", return_value=result):
            raw, store, version, stock, operator = case.collect(
                SimpleNamespace(
                    profile=contract.WORKSPACE_ONLY_V2_PROFILE, receipt_sha="d" * 64
                ),
                contract,
                disk_mount=None,
                deadline=1,
                context=SimpleNamespace(store_sha256=result.store_sha256),
            )
        (row,) = json.loads(raw)["cases"]
        self.assertEqual(row["name"], "conversion-approve")
        checks, exits, count = contract.WORKSPACE_ONLY_V2_CASES[row["name"]]
        self.assertEqual(row["checks"], dict.fromkeys(checks, True))
        self.assertEqual((row["owner_exits"], row["provider_requests"]), (exits, count))
        self.assertEqual(
            (store, version, stock, operator),
            (result.store_sha256, "5.4.2", None, None),
        )

    def test_offline_sdk_refuses_links_and_path_escape_even_when_hash_matches(self):
        for name, link in (("../outside", False), ("node_modules/foreign", True)):
            with self.subTest(name=name), TemporaryDirectory() as root:
                path = Path(root)
                config = path / "opencode"
                config.mkdir()
                archive = path / "sdk"
                with tarfile.open(archive, "w:") as output:
                    entry = tarfile.TarInfo(name)
                    if link:
                        entry.type, entry.linkname = (
                            tarfile.SYMTYPE,
                            str(path / "outside"),
                        )
                    output.addfile(entry, io.BytesIO(b""))
                with archive.open("rb") as opened:
                    sdk = provision.WarmSDK(
                        opened.fileno(), hashlib.sha256(opened.read()).hexdigest()
                    )
                    with self.assertRaises(provision.ProvisionRefused):
                        provision._install_sdk(config, sdk, monotonic() + 2)
                self.assertFalse((path / "outside").exists())

    def test_warm_sdk_requires_installed_inventory_at_the_candidate_policy_floor(self):
        floors = (
            ("cross-spawn", (0, 0, 0), (6, 0, 8)),
            ("cross-spawn", (7, 0, 0), (7, 1, 1)),
            ("minimatch", (7, 0, 0), (11, 0, 10)),
        )
        for name, safe, old in (
            ("cross-spawn", "6.0.8", "6.0.7"),
            ("cross-spawn", "7.1.1", "7.1.0"),
            ("minimatch", "11.0.10", "11.0.8"),
        ):
            for locked, actual in ((safe, safe), (old, old), (safe, old)):
                with (
                    self.subTest(package=name, locked=locked, actual=actual),
                    TemporaryDirectory() as directory,
                    patch.object(sync_config, "SDK_PATCH_RANGES", floors),
                ):
                    config = Path(directory) / "config"
                    config.mkdir()
                    sdk_location = f"node_modules/{sync_config.V2_PLUGIN_PACKAGE}"
                    package = f"node_modules/{name}"
                    version = provision.workspace_setup._VERSION
                    inventory = {
                        "lockfileVersion": 3,
                        "packages": {
                            sdk_location: {
                                "version": version,
                                "resolved": f"https://registry.npmjs.org/@opencode/plugin/-/plugin-{version}.tgz",
                                "integrity": "sha512-" + "A" * 86 + "==",
                            },
                            package: {
                                "version": locked,
                                "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{locked}.tgz",
                                "integrity": "sha512-" + "A" * 86 + "==",
                            },
                        },
                    }
                    files = {
                        "package-lock.json": {
                            **inventory,
                            "packages": {
                                "": {
                                    "dependencies": {
                                        sync_config.V2_PLUGIN_PACKAGE: version
                                    }
                                },
                                **inventory["packages"],
                            },
                        },
                        "node_modules/.package-lock.json": inventory,
                        f"{sdk_location}/package.json": {
                            "name": sync_config.V2_PLUGIN_PACKAGE,
                            "version": version,
                        },
                        f"{package}/package.json": {"name": name, "version": actual},
                    }
                    archive = config.parent / "sdk.tar"
                    with tarfile.open(archive, "w") as output:
                        for filename, data in files.items():
                            raw = json.dumps(data).encode()
                            entry = tarfile.TarInfo(filename)
                            entry.size = len(raw)
                            output.addfile(entry, io.BytesIO(raw))
                    with archive.open("rb") as source:
                        sdk = provision.WarmSDK(
                            source.fileno(), hashlib.sha256(source.read()).hexdigest()
                        )
                        if locked == actual == safe:
                            provision._install_sdk(config, sdk, monotonic() + 2)
                        else:
                            with self.assertRaises(provision.ProvisionRefused):
                                provision._install_sdk(config, sdk, monotonic() + 2)


class NurseryTests(TestCase):
    def test_original_pty_consumes_positive_review_and_only_approval_endpoint(self):
        if os.getuid() != 0 or os.getgid() != 0:
            self.skipTest("contained root peer required")
        with TemporaryDirectory() as name, ExitStack() as files:
            root = Path(name).resolve()
            project, home, bin_dir = (
                root / leaf for leaf in ("project", "volume", "bin")
            )
            for path in (project, home, bin_dir):
                path.mkdir(mode=0o700)
            engine = Path(sys.executable).resolve()
            (bin_dir / "podman").symlink_to(engine)
            env = {
                "PATH": str(bin_dir),
                "OPENCODE_DISABLE_MODELS_FETCH": "1",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OC_BOX_UPDATE_CHECKED": "1",
            }
            for index, key in enumerate(owner._PRIVATE_DIRS):
                path = root / f"private-{index}"
                path.mkdir(mode=0o700)
                env[key] = str(path)
            for index, key in enumerate(owner._STORE_SELECTORS):
                path = root / f"selector-{index}"
                path.touch(mode=0o600)
                env[key] = str(path)
            target = owner.StoppedLegacy(
                ("a" * 32, str(project), "canonical", "/home/oc", "volume"),
                "b" * 64,
                "c" * 64,
                (str(project), str(project), str(home), "/home/oc"),
                (),
                "2026-01-01T00:00:01Z",
                "2026-01-01T00:00:02Z",
            )
            launcher = root / "oc-box"
            review = target._review().replace(b"\r\n", b"\n")
            launcher.write_text(
                f"#!{engine}\n"
                "import os, socket, sys\n"
                f"fd = int(os.environ[{protocol.FD_ENV!r}])\n"
                "with socket.socket(fileno=fd) as wire:\n"
                "    assert wire.family == socket.AF_UNIX\n"
                f"    os.write(1, {review!r})\n"
                "    assert sys.stdin.buffer.readline() == b'y\\n'\n"
                "    assert wire.send(b'Y') == 1\n"
            )
            launcher.chmod(0o700)
            (control, worker), (approval, loan) = supervisor._new_channels(files)
            control.close()
            worker.close()
            installed = owner.InstalledStart(root, launcher, engine, env, target, True)
            child = installed.launch(
                recheck=lambda **_: target,
                deadline=monotonic() + 3,
                approval_wire=loan,
            )
            try:
                actual = child.answer_offer(deadline=monotonic() + 2)
                self.assertTrue(actual.offer_matched and actual.answer_written)
                self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)
                self.assertEqual(approval.recv(2), b"Y")
                self.assertEqual(approval.recv(2), b"")
                self.assertEqual(loan.fileno(), -1)
            finally:
                if child.readback().exit_code is None:
                    child.interrupt()
                    child.wait(deadline=monotonic() + 2)

    def test_owned_root_scope_refuses_before_entering_or_spawning(self):
        with (
            patch.object(supervisor, "_enter_owned_scope") as enter,
            self.assertRaises(supervisor.SupervisorRefused),
        ):
            supervisor.owned_worker(
                None, Mock(), identity=None, cgroup_fd=-1, deadline_ns=0
            )
        enter.assert_not_called()

    def test_anonymous_channels_are_distinct_and_the_owner_loan_is_once(self):
        with ExitStack() as files:
            (root, worker), (approval_root, approval_worker) = supervisor._new_channels(
                files
            )
            self.assertEqual(
                len(
                    {
                        wire.fileno()
                        for wire in (root, worker, approval_root, approval_worker)
                    }
                ),
                4,
            )
            for wire in (root, approval_root):
                self.assertTrue(protocol._unnamed(wire, receive_credentials=False))
            for wire in (worker, approval_worker):
                self.assertTrue(protocol._unnamed(wire))
            nursery = object.__new__(supervisor.Nursery)
            nursery._owner = None
            nursery.approval = approval_worker
            self.assertIs(nursery.loan(), approval_worker)
            with self.assertRaises(supervisor.SupervisorRefused):
                nursery.loan()

    def test_real_direct_child_pid_and_fd_cannot_be_substituted(self):
        if not hasattr(os, "pidfd_open"):
            self.skipTest("Linux pidfd required")
        identity = supervisor.CaseIdentity(
            b"b" * 16, "1" * 64, "2" * 64, "3" * 64, os.getuid(), os.getgid(), "4" * 64
        )
        with (
            ExitStack() as files,
            subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.read()"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as process,
        ):
            fd = os.pidfd_open(os.getpid())
            files.callback(os.close, fd)
            worker = supervisor.egress.HeldProcess(os.getpid(), fd)
            try:
                pinned = supervisor._pinned_owner(files, worker, process.pid, identity)
                self.assertEqual(pinned.pid, process.pid)
                with self.assertRaises((ValueError, OSError)):
                    supervisor._pinned_owner(files, worker, os.getpid(), identity)
            finally:
                process.stdin.close()
                self.assertEqual(process.wait(timeout=2), 0)

    def test_staged_receipt_requires_matching_pair_and_increasing_generations(self):
        digest = b"d" * 32
        for expected, replacement, when in (
            (True, "d" * 64, "2026-01-01T00:00:02Z"),
            (False, "e" * 64, "2026-01-01T00:00:02Z"),
            (False, "d" * 64, "2026-01-01T00:00:00Z"),
        ):
            with self.subTest(expected=expected, replacement=replacement):
                nursery = object.__new__(supervisor.Nursery)
                nursery.digest, nursery.cutoff = digest, 1
                nursery._owner, nursery._staged, nursery._finished = (
                    object(),
                    False,
                    False,
                )
                nursery.wire = Mock()
                nursery.wire.receive.return_value = supervisor._RECEIPT.pack(
                    b"C",
                    digest,
                    bytes.fromhex("a" * 64),
                    bytes.fromhex(replacement),
                    b"2026-01-01T00:00:01Z",
                    when.encode(),
                )
                if expected:
                    proof = nursery.staged("a" * 64, "d" * 64)
                    self.assertEqual(proof.stopped, when)
                    with self.assertRaises(supervisor.SupervisorRefused):
                        nursery.staged("a" * 64, "d" * 64)
                else:
                    with self.assertRaises(supervisor.SupervisorRefused):
                        nursery.staged("a" * 64, "d" * 64)


class PassiveWitnessTests(TestCase):
    def test_only_the_exact_passive_sequence_retires_the_original(self):
        first, last = "2026-01-01T00:00:01Z", "2026-01-01T00:00:02Z"
        launched, stopped = "2026-01-01T00:00:03Z", "2026-01-01T00:00:04Z"
        source, candidate = "a" * 64, "b" * 64
        project, home = "/fixture/project", "/fixture/home"
        target = owner.StoppedLegacy(
            ("workspace", project, "canonical", "/home/oc", "volume"),
            source,
            "c" * 64,
            (project, project, home, "/home/oc"),
            (),
            first,
            last,
        )
        for refusal in (None, "wrong mount", "force", "nonzero", "no removal"):
            with self.subTest(refusal=refusal):

                def state(kind, start, finish):
                    return {
                        "Status": kind,
                        "Running": kind == "running",
                        "Paused": False,
                        "Restarting": False,
                        "Pid": 9000 if kind == "running" else 0,
                        "StartedAt": start,
                        "FinishedAt": finish,
                        "OOMKilled": False,
                        "ExitCode": 143,
                    }

                rows = {
                    source: {
                        "Id": source,
                        "Name": "parked",
                        "Image": target.image,
                        "State": state("exited", first, last),
                    },
                    candidate: {
                        "Id": candidate,
                        "Name": "staged",
                        "Image": "d" * 64,
                        "State": state("configured", first, last),
                        "HostConfig": {"Init": True, "NetworkMode": "pasta"},
                        "Config": {
                            "Labels": {"io.oc-box.managed": "true"},
                            "CreateCommand": [
                                "--network=pasta:--no-map-gw,--map-host-loopback,169.254.1.2"
                            ],
                        },
                        "Mounts": [
                            {"Source": project, "Destination": project, "RW": True},
                            {"Source": home, "Destination": "/home/oc", "RW": True},
                        ],
                    },
                }
                witness = lifecycle.Lifecycle(
                    target=target,
                    source=source,
                    candidate=candidate,
                    parked="parked",
                    inspect=lambda ident, **_: rows[ident],
                    prefix=("/verified/podman",),
                    init=Mock(
                        current=Mock(return_value=True), gone=Mock(return_value=True)
                    ),
                    deadline_ns=protocol.monotonic_ns() + protocol.SECOND,
                )
                process = Mock(
                    _live=Mock(return_value=Path("/proc/nonexistent")),
                    _exited=Mock(return_value=True),
                )
                event = lifecycle.HeldExec(process, 0, Mock(pid=123))
                with patch.object(
                    lifecycle.egress, "_read", return_value=b"PPid:\t123\n"
                ):
                    for index, command in enumerate(witness._commands):
                        actual = witness.prefix + command
                        bad_operand = (refusal, index) in (
                            ("wrong mount", 2),
                            ("force", 5),
                        )
                        if bad_operand:
                            actual += (b"--unexpected",)
                        with patch.object(
                            lifecycle.egress, "_argv", return_value=actual
                        ):
                            if bad_operand:
                                with self.assertRaises(protocol.Unverified):
                                    witness.begin(event, verify_exec=lambda _: True)
                                break
                            witness.begin(event, verify_exec=lambda _: True)
                        if index == 0:
                            rows[candidate]["State"] = state("running", launched, last)
                        if index == 3:
                            rows[candidate]["State"] = state(
                                "exited", launched, stopped
                            )
                        if index == 4:
                            rows[candidate]["Name"] = "canonical"
                        if index == 5 and refusal != "no removal":
                            rows[source] = None
                        if (refusal, index) in (("nonzero", 3), ("no removal", 5)):
                            with self.assertRaises(protocol.Unverified):
                                witness.ended(event, int(refusal == "nonzero"))
                            break
                        witness.ended(event, 0)
                if refusal is None:
                    self.assertEqual(
                        witness.proof(),
                        supervisor.StagedProof(source, candidate, launched, stopped),
                    )
                else:
                    with self.assertRaises(protocol.Unverified):
                        witness.proof()
