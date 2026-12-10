import contextlib
from copy import deepcopy
from dataclasses import replace
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    guarded_discard as discard,
    history_reader,
    history_recovery,
    native_preflight,
    native_runtime_guard as nrg,
    oc_box as box,
    runtime_safeguard as safeguard,
    runtime_slot,
    stale_cleanup,
    uninstall_plan,
    uninstall_recovery,
    uninstall_review,
    workspace_control,
    workspace_uninstall as review,
)


def _elf_bytes(payload: bytes = b"oc-box-synthetic-slot-elf") -> bytes:
    machine = {"x86_64": 62, "aarch64": 183}[os.uname().machine]
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    header[16:18] = (3).to_bytes(2, "little")  # ET_DYN
    header[18:20] = machine.to_bytes(2, "little")
    header[20:24] = (1).to_bytes(4, "little")
    return bytes(header) + payload


def _make_host_binary(directory: Path, name: str, content: bytes):
    path = directory / name
    path.write_bytes(content)
    path.chmod(0o755)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    digest = hashlib.sha256(content).hexdigest()
    return path, safeguard.HostBinary(fd, safeguard._signature(info), digest)


class _SlotFixtureEngine:
    def __init__(self, scope, container, slot_volume):
        self.binding = scope
        self.containers = {container["Id"]: container}
        self.volumes = {slot_volume["Name"]: slot_volume}
        self.namespace_calls = []

    def scope(self):
        return self.binding

    def inspect(self, kind, selectors):
        table = self.containers if kind == "container" else self.volumes
        return tuple(deepcopy(table[sel]) for sel in selectors)

    def check_namespace(self, targets):
        self.namespace_calls.append(tuple(targets))


class RuntimeSlotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="oc-box-runtime-slot-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        env = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "state"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "OC_BOX_CONTAINER": "0",
            },
        )
        env.start()
        self.addCleanup(env.stop)

        self.project = self.root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "fedora")
        self.ident = self.data["id"]
        self.slot_name = runtime_slot.slot_volume_name(self.ident)
        self.data["ready"] = True
        self.data["opencode_version"] = "2.4.0"
        self.data["slot_volume"] = self.slot_name
        box.atomic_json(self.path, self.data)

        self.container_id = "a" * 64
        self.graph = self.root / "graph"
        self.run_root = self.root / "run"
        self.vol_root = self.graph / "volumes"
        self.home_dir = self.vol_root / self.data["home_volume"]
        self.home_data = self.home_dir / "_data"
        self.slot_dir = self.vol_root / self.slot_name
        self.slot_data = self.slot_dir / "_data"
        for d in (self.run_root, self.home_data, self.slot_data):
            d.mkdir(parents=True, mode=0o700)

        self.scope = (
            (str(self.graph), discard._identity(self.graph)),
            (str(self.run_root), discard._identity(self.run_root)),
            (str(self.vol_root), discard._identity(self.vol_root)),
            ("sqlite", None, {}, "pasta", "systemd", "crun"),
        )
        self.container = {
            "Id": self.container_id,
            "Name": self.data["container"],
            "Config": {
                "Labels": {
                    box.LABEL: self.ident,
                    "io.oc-box.managed": "true",
                },
                "Entrypoint": [history_recovery.PASSIVE_ENTRYPOINT],
                "Cmd": ["-c", history_recovery.PASSIVE_COMMAND],
                "Env": ["PATH=" + history_reader.PATH],
            },
            "HostConfig": {
                "PidMode": "private",
                "RestartPolicy": {"Name": "no"},
                "Devices": [],
            },
            "State": {
                "Status": "exited",
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Dead": False,
                "Pid": 0,
                "ConmonPid": 0,
            },
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(self.project),
                    "Destination": box.container_project(self.data),
                    "RW": True,
                },
                {
                    "Type": "volume",
                    "Name": self.data["home_volume"],
                    "Source": str(self.home_data),
                    "Destination": self.data["home"],
                    "RW": True,
                },
                {
                    "Type": "volume",
                    "Name": self.slot_name,
                    "Source": str(self.slot_data),
                    "Destination": runtime_slot.SLOT_ROOT,
                    "RW": False,
                },
            ],
        }
        self.slot_vol = {
            "Name": self.slot_name,
            "Driver": "local",
            "Scope": "local",
            "Anonymous": False,
            "Options": {},
            "Labels": {
                box.LABEL: self.ident,
                runtime_slot.ROLE_LABEL: runtime_slot.SLOT_ROLE,
            },
            "Mountpoint": str(self.slot_data),
            "MountCount": 0,
            "CreatedAt": "2026-04-01T00:00:00Z",
        }
        self.engine = _SlotFixtureEngine(self.scope, self.container, self.slot_vol)
        self.bins = self.root / "bins"
        self.bins.mkdir()
        self.open_fds = []

    def tearDown(self):
        for fd in self.open_fds:
            with contextlib.suppress(OSError):
                os.close(fd)

    def make_binary(self, name="opencode-v1", payload=b"v1-payload"):
        path, binary = _make_host_binary(self.bins, name, _elf_bytes(payload))
        self.open_fds.append(binary.fd)
        return path, binary

    def make_guard(self, version, digest, *, ready=False):
        return nrg.Record(
            container=self.container_id,
            volume=self.data["home_volume"],
            version=version,
            digest=digest,
            ready=ready,
            layout=nrg.SLOT_LAYOUT,
            slot_volume=self.slot_name,
        )

    def test_slot_volume_name_validation(self):
        self.assertEqual(
            runtime_slot.slot_volume_name("a" * 32), "oc-box-slots-" + "a" * 32
        )
        for bad in ("", "A" * 32, "a" * 31, "a" * 33, "../" + "a" * 29, 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(runtime_slot.SlotError) as err:
                    runtime_slot.slot_volume_name(bad)
                self.assertEqual(err.exception.category, "invalid-workspace")

    def test_create_slot_volume_creates_and_verifies_labels(self):
        calls = []

        def fake_podman(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("volume", "exists"):
                return subprocess.CompletedProcess(args, 1, "", "")
            if args[:2] == ("volume", "create"):
                return subprocess.CompletedProcess(args, 0, self.slot_name + "\n", "")
            if args[:2] == ("volume", "inspect"):
                return subprocess.CompletedProcess(
                    args, 0, json.dumps([self.slot_vol]), ""
                )
            raise AssertionError(args)

        with patch.object(box, "podman", side_effect=fake_podman):
            created = runtime_slot.create_slot_volume(box, self.data)
        self.assertEqual(created, self.slot_name)
        self.assertEqual(calls[0], ("volume", "exists", self.slot_name))
        self.assertEqual(
            calls[1],
            (
                "volume",
                "create",
                "--label",
                f"{box.LABEL}={self.ident}",
                "--label",
                f"{runtime_slot.ROLE_LABEL}={runtime_slot.SLOT_ROLE}",
                self.slot_name,
            ),
        )
        self.assertEqual(calls[2], ("volume", "inspect", self.slot_name))

        # Refuses missing role label or non-local driver.
        for bad_vol in (
            {**self.slot_vol, "Labels": {box.LABEL: self.ident}},
            {**self.slot_vol, "Driver": "foreign"},
            {**self.slot_vol, "Options": {"type": "none"}},
        ):
            with (
                self.subTest(bad_vol=bad_vol),
                patch.object(
                    box,
                    "podman",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, "", ""),
                        subprocess.CompletedProcess([], 0, json.dumps([bad_vol]), ""),
                    ],
                ),
            ):
                with self.assertRaises(runtime_slot.SlotError) as err:
                    runtime_slot.create_slot_volume(box, self.data)
                self.assertEqual(err.exception.category, "volume-unverified")

    def test_stage_stopped_slot_enrollment_upgrade_and_readback(self):
        _, bin1 = self.make_binary("opencode-240", b"release-2.4.0")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)
        rechecks = []
        result1 = runtime_slot.stage_stopped_slot(
            box,
            self.path,
            self.data,
            bin1,
            "2.4.0",
            engine=self.engine,
            recheck_current=lambda: rechecks.append("ok") or True,
            previous_guard=None,
            new_guard=rec1,
        )
        self.assertEqual(result1, rec1)
        self.assertEqual(nrg.load(self.path), rec1)
        self.assertEqual(len(rechecks), 2)
        self.assertGreaterEqual(len(self.engine.namespace_calls), 2)

        slot_dir = self.slot_data / bin1.digest
        slot_bin = slot_dir / "opencode"
        self.assertEqual(stat.S_IMODE(slot_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(slot_bin.lstat().st_mode), 0o500)
        self.assertEqual(slot_bin.lstat().st_nlink, 1)
        self.assertEqual(hashlib.sha256(slot_bin.read_bytes()).hexdigest(), bin1.digest)
        self.assertEqual([p.name for p in self.slot_data.iterdir()], [bin1.digest])

        # Mark ready and upgrade to 2.4.1 with a second digest slot.
        ready1 = replace(rec1, ready=True)
        nrg.publish(self.path, rec1, ready1)
        _, bin2 = self.make_binary("opencode-241", b"release-2.4.1")
        rec2 = self.make_guard("2.4.1", bin2.digest, ready=False)
        result2 = runtime_slot.stage_stopped_slot(
            box,
            self.path,
            self.data,
            bin2,
            "2.4.1",
            engine=self.engine,
            recheck_current=lambda: True,
            previous_guard=ready1,
            new_guard=rec2,
        )
        self.assertEqual(result2, rec2)
        self.assertEqual(nrg.load(self.path), rec2)
        self.assertEqual(
            {p.name for p in self.slot_data.iterdir()}, {bin1.digest, bin2.digest}
        )

    def test_stage_stopped_slot_eexist_idempotent_retry_and_tamper_refusal(self):
        _, bin1 = self.make_binary("opencode-240", b"retry-exact")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)
        # Simulate crash after renameat2 but before guard.publish: pre-stage exact slot.
        target_dir = self.slot_data / bin1.digest
        target_dir.mkdir(mode=0o700)
        target_bin = target_dir / "opencode"
        target_bin.write_bytes(_elf_bytes(b"retry-exact"))
        target_bin.chmod(0o500)

        runtime_slot.stage_stopped_slot(
            box,
            self.path,
            self.data,
            bin1,
            "2.4.0",
            engine=self.engine,
            recheck_current=lambda: True,
            previous_guard=None,
            new_guard=rec1,
        )
        self.assertEqual(nrg.load(self.path), rec1)
        self.assertEqual([p.name for p in self.slot_data.iterdir()], [bin1.digest])

        # Tampered pre-existing slot on EEXIST must refuse without advancing guard.
        ready1 = replace(rec1, ready=True)
        nrg.publish(self.path, rec1, ready1)
        _, bin2 = self.make_binary("opencode-241", b"real-241")
        rec2 = self.make_guard("2.4.1", bin2.digest, ready=False)
        bad_dir = self.slot_data / bin2.digest
        bad_dir.mkdir(mode=0o700)
        bad_bin = bad_dir / "opencode"
        bad_bin.write_bytes(_elf_bytes(b"corrupted-241"))
        bad_bin.chmod(0o500)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin2,
                "2.4.1",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=ready1,
                new_guard=rec2,
            )
        self.assertEqual(err.exception.category, "readback-failed")
        self.assertEqual(nrg.load(self.path), ready1)
        # Temp stage dir must be cleaned up.
        self.assertFalse(
            any(
                p.name.startswith(".oc-box-slot-stage-")
                for p in self.slot_data.iterdir()
            )
        )

    def test_stage_stopped_slot_refusals_never_advance_guard_or_leak_stage(self):
        _, bin1 = self.make_binary("opencode-240", b"refusal-test")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)

        # 1. Container running.
        self.engine.containers[self.container_id]["State"].update(
            {"Status": "running", "Running": True, "Pid": 42}
        )
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "container-not-stopped")
        self.engine.containers[self.container_id]["State"].update(
            {"Status": "exited", "Running": False, "Pid": 0}
        )

        # 2. MountCount > 0 on slot volume.
        self.engine.volumes[self.slot_name]["MountCount"] = 1
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "container-not-stopped")
        self.engine.volumes[self.slot_name]["MountCount"] = 0

        # 3. RW slot mount refused.
        self.engine.containers[self.container_id]["Mounts"][2]["RW"] = True
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "volume-unverified")
        self.engine.containers[self.container_id]["Mounts"][2]["RW"] = False

        # 4. Pre-existing stray entry in _data refused and left untouched.
        stray = self.slot_data / ".oc-box-slot-stage-foreign"
        stray.mkdir(mode=0o700)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "stray-entries")
        self.assertTrue(stray.exists())
        stray.rmdir()

        # 5. renameat2 failure cleans only our temp stage dir and keeps guard absent.
        with patch.object(
            runtime_slot,
            "_renameat2_noreplace",
            side_effect=OSError(errno.EIO, "io failure"),
        ):
            with self.assertRaises(runtime_slot.SlotError) as err:
                runtime_slot.stage_stopped_slot(
                    box,
                    self.path,
                    self.data,
                    bin1,
                    "2.4.0",
                    engine=self.engine,
                    recheck_current=lambda: True,
                    previous_guard=None,
                    new_guard=rec1,
                )
        self.assertEqual(err.exception.category, "publish-failed")
        self.assertEqual(list(self.slot_data.iterdir()), [])
        self.assertIsNone(nrg.load(self.path))

        # 6. recheck_current returning False after staging refuses guard publish.
        calls = [0]

        def fail_second():
            calls[0] += 1
            return calls[0] == 1

        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=fail_second,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "container-changed")
        self.assertIsNone(nrg.load(self.path))

        # 7. recheck_current raising an exception prevents guard publish.
        def raise_recheck():
            raise box.BoxError("workspace changed")

        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=raise_recheck,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(err.exception.category, "container-changed")
        self.assertIsNone(nrg.load(self.path))

        # 8. Stop requested during staging refuses guard publish.
        token = workspace_control.capture(self.path)
        workspace_control.request_stop(self.path)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec1,
                stop_token=token,
            )
        self.assertEqual(err.exception.category, "stop-requested")
        self.assertIsNone(nrg.load(self.path))

    def test_verify_slot_host_rejects_bad_mode_hardlink_extra_file_and_bad_elf(self):
        content = _elf_bytes(b"verify-slot-host")
        digest = hashlib.sha256(content).hexdigest()
        slot_dir = self.slot_data / digest
        slot_dir.mkdir(mode=0o700)
        binary = slot_dir / "opencode"
        binary.write_bytes(content)
        binary.chmod(0o500)

        data_fd = os.open(
            self.slot_data, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        self.addCleanup(os.close, data_fd)
        self.assertEqual(runtime_slot.verify_slot_host(data_fd, digest), digest)

        # Wrong mode (0700 instead of 0500).
        binary.chmod(0o700)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.verify_slot_host(data_fd, digest)
        self.assertEqual(err.exception.category, "readback-failed")
        binary.chmod(0o500)

        # Extra file inside <digest>/.
        extra = slot_dir / "helper"
        extra.write_bytes(b"extra")
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.verify_slot_host(data_fd, digest)
        self.assertEqual(err.exception.category, "readback-failed")
        extra.unlink()

        # Hardlink (nlink == 2).
        link = self.root / "hardlink-copy"
        os.link(binary, link)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.verify_slot_host(data_fd, digest)
        self.assertEqual(err.exception.category, "readback-failed")
        link.unlink()

        # Stray file in _data.
        stray = self.slot_data / "not-a-slot"
        stray.write_bytes(b"stray")
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.verify_slot_host(data_fd, digest)
        self.assertEqual(err.exception.category, "readback-failed")
        stray.unlink()

        # Symlinked slot directory.
        real_slot = self.root / "real-slot"
        slot_dir.rename(real_slot)
        slot_dir.symlink_to(real_slot)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.verify_slot_host(data_fd, digest)
        self.assertEqual(err.exception.category, "readback-failed")

    def test_native_preflight_slot_requires_st_rdonly_and_binds_path_and_fd(self):
        prefix = self.root / "runtime"
        content = _elf_bytes(b"exec-slot-test")
        digest = hashlib.sha256(content).hexdigest()
        slot_dir = prefix / ".oc-box-native-slots" / digest
        slot_dir.mkdir(parents=True, mode=0o700)
        binary = slot_dir / "opencode"
        binary.write_bytes(content)
        binary.chmod(0o500)

        # On a normal writable directory (ST_RDONLY unset), both FINGERPRINT_SOURCE
        # --slot and EXEC_SOURCE --slot MUST refuse!
        fp_fail = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                native_preflight.FINGERPRINT_SOURCE,
                str(prefix),
                "--slot",
                digest,
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(fp_fail.returncode, 1)

        exec_fail = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                native_preflight.EXEC_SOURCE,
                str(prefix),
                digest,
                "--slot",
                sys.executable,
                "-c",
                "print('should-not-run')",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(exec_fail.returncode, 126)

        # With ST_RDONLY present on fstatvfs, open_slot succeeds and EXEC_SOURCE
        # --slot prepends slot dir to PATH and replaces prefix/bin/opencode with /proc/<pid>/fd/<fd>.
        ns = {"__name__": "_slot_unit_test"}
        exec(native_preflight.FINGERPRINT_SOURCE, ns)
        real_fstatvfs = os.fstatvfs

        def rdonly_fstatvfs(fd):
            st = real_fstatvfs(fd)
            return SimpleNamespace(f_flag=st.f_flag | os.ST_RDONLY)

        with patch.object(ns["os"], "fstatvfs", side_effect=rdonly_fstatvfs):
            with ns["open_slot"](str(prefix), digest) as (fd, proof):
                self.assertEqual(proof, digest)
                self.assertEqual(os.fstat(fd).st_ino, binary.lstat().st_ino)
            # Missing slot dir fails with FileNotFoundError; wrong bytes in matching dir fails with ValueError.
            with self.assertRaises(FileNotFoundError):
                with ns["open_slot"](str(prefix), "0" * 64):
                    pass
            wrong_dir = prefix / ".oc-box-native-slots" / ("1" * 64)
            wrong_dir.mkdir(mode=0o700)
            wrong_bin = wrong_dir / "opencode"
            wrong_bin.write_bytes(content)
            wrong_bin.chmod(0o500)
            with self.assertRaises(ValueError):
                with ns["open_slot"](str(prefix), "1" * 64):
                    pass
            # Group-writable fails.
            binary.chmod(0o520)
            with self.assertRaises(ValueError):
                with ns["open_slot"](str(prefix), digest):
                    pass
            binary.chmod(0o500)

            # RW file bind-mount over <digest>/opencode (file fd lacks ST_RDONLY) fails!
            bin_ino = binary.lstat().st_ino

            def rw_file_fstatvfs(fd):
                st = real_fstatvfs(fd)
                if os.fstat(fd).st_ino == bin_ino:
                    return SimpleNamespace(f_flag=st.f_flag & ~os.ST_RDONLY)
                return SimpleNamespace(f_flag=st.f_flag | os.ST_RDONLY)

            with patch.object(ns["os"], "fstatvfs", side_effect=rw_file_fstatvfs):
                with self.assertRaises(ValueError):
                    with ns["open_slot"](str(prefix), digest):
                        pass

            # Cross-device file bind-mount over <digest>/opencode fails!
            real_fstat = os.fstat

            def xdev_fstat(fd):
                info = real_fstat(fd)
                if info.st_ino == bin_ino:
                    return SimpleNamespace(
                        st_dev=info.st_dev + 999,
                        st_ino=info.st_ino,
                        st_mode=info.st_mode,
                        st_nlink=info.st_nlink,
                        st_size=info.st_size,
                        st_ctime_ns=info.st_ctime_ns,
                        st_mtime_ns=info.st_mtime_ns,
                    )
                return info

            with patch.object(ns["os"], "fstat", side_effect=xdev_fstat):
                with self.assertRaises(ValueError):
                    with ns["open_slot"](str(prefix), digest):
                        pass

        captured = {}

        def fake_execvpe(prog, argv, env):
            captured["prog"] = prog
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            raise SystemExit(0)

        exec_ns = {"__name__": "__main__"}
        with (
            patch.object(
                sys,
                "argv",
                [
                    "-c",
                    str(prefix),
                    digest,
                    "--slot",
                    "/usr/bin/python3",
                    "-c",
                    "pass",
                    str(prefix) + "/bin/opencode",
                ],
            ),
            patch.object(os, "fstatvfs", side_effect=rdonly_fstatvfs),
            patch.object(os, "execvpe", side_effect=fake_execvpe),
            self.assertRaises(SystemExit) as exited,
        ):
            exec(native_preflight.EXEC_SOURCE, exec_ns)
        self.assertEqual(exited.exception.code, 0)
        self.assertEqual(captured["prog"], "/usr/bin/python3")
        self.assertRegex(captured["argv"][-1], r"^/proc/\d+/fd/\d+$")
        self.assertTrue(captured["env"]["PATH"].startswith(str(slot_dir) + ":"))

    def test_container_create_args_legacy_unchanged_and_slot_hardened(self):
        legacy = box.container_create_args(self.data, self.project)
        self.assertEqual(legacy[0], "create")
        self.assertNotIn("--runtime", legacy)
        self.assertNotIn("--security-opt=no-new-privileges", legacy)
        self.assertNotIn("--ulimit=core=0:0", legacy)
        self.assertEqual(legacy.count("--volume"), 2)

        slotted = box.container_create_args(
            self.data,
            self.project,
            slot_volume=self.slot_name,
        )
        # Runs on stock Podman + stock crun without any custom --runtime flag.
        self.assertEqual(slotted[0], "create")
        self.assertNotIn("--runtime", slotted)
        self.assertIn("--security-opt=no-new-privileges", slotted)
        self.assertIn("--ulimit=core=0:0", slotted)
        self.assertEqual(slotted.count("--volume"), 3)
        self.assertIn(
            f"{self.slot_name}:{runtime_slot.SLOT_ROOT}:ro,Z,nocopy,nosuid,nodev",
            slotted,
        )

        with self.assertRaises(box.BoxError):
            box.container_create_args(
                self.data, self.project, slot_volume="oc-box-slots-" + "f" * 32
            )

    def test_interrupted_repair_hint_excludes_guarded_and_slot_workspaces(self):
        with patch.object(box, "_inspect_sync_container") as inspect_mock:
            # Slot workspace excluded immediately without inspecting container.
            self.assertFalse(
                box._interrupted_repair_hint_stopped(self.data, self.container)
            )
            inspect_mock.assert_not_called()

            # Legacy workspace with guard sidecar excluded immediately.
            plain_data = {k: v for k, v in self.data.items() if k != "slot_volume"}
            nrg.publish(
                self.path,
                None,
                nrg.Record(
                    self.container_id,
                    self.data["home_volume"],
                    "2.4.0",
                    "b" * 64,
                    False,
                ),
            )
            self.assertFalse(
                box._interrupted_repair_hint_stopped(plain_data, self.container)
            )
            inspect_mock.assert_not_called()

    def test_history_recovery_and_reader_propagate_slot_layout(self):
        token = workspace_control.capture(self.path)
        sig = history_recovery.passive_workspace_mounts(box, self.data, self.container)
        self.assertEqual(len(sig), 6)
        self.assertEqual(sig[4:], (str(self.slot_data), runtime_slot.SLOT_ROOT))

        # 2-mount workspace must NOT accept an unexpected 3rd mount.
        plain_data = {k: v for k, v in self.data.items() if k != "slot_volume"}
        with self.assertRaises(history_recovery.RecoveryError) as err:
            history_recovery.passive_workspace_mounts(box, plain_data, self.container)
        self.assertEqual(err.exception.reason, "mounts")

        # capture carries runtime_layout="digest-slot" and Reader passes --slot.
        digest = "d" * 64
        source = history_recovery.capture(
            box,
            self.data,
            self.container,
            token,
            runtime_digest=digest,
            runtime_layout=nrg.SLOT_LAYOUT,
        )
        self.assertIsNotNone(source)
        self.assertEqual(source.runtime_layout, nrg.SLOT_LAYOUT)

        reader = history_reader.Reader(
            box,
            {**self.data, "container": self.container_id},
            remaining=lambda: 30,
            runtime_digest=digest,
            runtime_layout=nrg.SLOT_LAYOUT,
        )
        cmd = reader._helper_command("lease", [box.CONTAINER_OPENCODE])
        self.assertIn("--slot", cmd)
        self.assertIn(digest, cmd)

    def test_uninstall_plan_and_recovery_handle_slot_volume(self):
        state_root = self.root / "uninstall-state"
        ident = "e" * 32
        ws_dir = state_root / "workspaces" / ident
        ws_dir.mkdir(parents=True, mode=0o700)
        project = self.root / "uninstall-project"
        project.mkdir()
        st = project.stat()
        slot_name = "oc-box-slots-" + ident
        record_data = {
            "version": 2,
            "id": ident,
            "project": str(project),
            "project_identity": [st.st_dev, st.st_ino],
            "container": "oc-box-" + ident,
            "home_volume": "oc-box-home-" + ident,
            "slot_volume": slot_name,
            "home": "/home/synthetic",
        }
        (ws_dir / "workspace.json").write_text(json.dumps(record_data))
        scope = review.EngineScope(
            rootless=True,
            remote=False,
            graph_root=review.StoragePath("/var/lib/podman", (10, 1, 5)),
            run_root=review.StoragePath("/run/user/1000/podman", (11, 2, 6)),
            volume_root=review.StoragePath("/var/lib/podman/volumes", (10, 3, 5)),
        )
        home_mp = review.StoragePath(
            f"/var/lib/podman/volumes/oc-box-home-{ident}/_data", (10, 4, 5)
        )
        slot_mp = review.StoragePath(
            f"/var/lib/podman/volumes/{slot_name}/_data", (10, 5, 5)
        )
        home_vol = review.VolumeInspection(
            name=f"oc-box-home-{ident}",
            workspace_label=ident,
            driver="local",
            scope="local",
            anonymous=False,
            default_options=True,
            external_storage=False,
            created_at="2026-04-01T00:00:00Z",
            mountpoint=home_mp,
            mount_count=0,
        )
        slot_vol = review.VolumeInspection(
            name=slot_name,
            workspace_label=ident,
            driver="local",
            scope="local",
            anonymous=False,
            default_options=True,
            external_storage=False,
            created_at="2026-04-01T00:00:00Z",
            mountpoint=slot_mp,
            mount_count=0,
        )
        container = review.ContainerInspection(
            name="oc-box-" + ident,
            ident="f" * 64,
            workspace_label=ident,
            managed_label="true",
            state=review.ContainerState("exited", False, False, False, 0, 0, False),
            mounts=(
                review.HostMount("bind", str(project), str(project)),
                review.HostMount(
                    "volume", home_mp.path, "/home/synthetic", home_vol.name
                ),
                review.HostMount(
                    "volume", slot_mp.path, runtime_slot.SLOT_ROOT, slot_vol.name
                ),
            ),
            dependencies=(),
            in_pod=False,
            writable_paths=(
                review.StoragePath("/var/lib/podman/overlay/layer/diff", (10, 6, 5)),
            ),
        )
        snap = review.EngineSnapshot(
            scope=scope,
            containers=(container,),
            volumes=(home_vol, slot_vol),
            labeled_networks=(),
            complete=True,
        )
        plan = review.plan_workspaces(
            str(state_root), inspect_engine=lambda _: snap, protected_paths=()
        )
        self.assertEqual(len(plan.workspaces), 1)
        self.assertEqual(plan.workspaces[0].slot_volume, slot_vol)
        items = uninstall_plan._workspace_items(plan)
        self.assertEqual(
            [item.kind for item in items], ["container", "home-volume", "slot-volume"]
        )
        rendered = uninstall_review.render(
            uninstall_review.UninstallRequest(full=True, dry_run=False), tuple(items)
        )
        self.assertIn("slot-volume:", rendered)
        _, targets = uninstall_recovery._projection(plan)
        self.assertEqual(
            [(t[1].kind, t[1].name) for t in targets],
            [
                ("container", "oc-box-" + ident),
                ("volume", "oc-box-home-" + ident),
                ("volume", slot_name),
            ],
        )

    def test_stale_cleanup_blocks_guarded_slot_volume_and_removes_unguarded_slot_volume(
        self,
    ):
        # Delete the project leaf so stale_cleanup considers it missing on same FS.
        for child in self.project.iterdir():
            child.unlink()
        self.project.rmdir()

        class _CleanupEngine:
            def __init__(self, scope, container, home_vol, slot_vol):
                self.binding = scope
                self.containers = {container["Id"]: container} if container else {}
                self.volumes = {
                    v["Name"]: v for v in (home_vol, slot_vol) if v is not None
                }
                self.removals = []

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def scope(self):
                return self.binding

            def catalog(self, kind):
                table = self.containers if kind == "container" else self.volumes
                return tuple(sorted(table))

            def inspect(self, kind, selectors):
                table = self.containers if kind == "container" else self.volumes
                return tuple(deepcopy(table[k]) for k in selectors)

            def exists(self, kind, selector, *, present):
                table = self.containers if kind == "container" else self.volumes
                actual = selector in table or (
                    kind == "container"
                    and any(r["Name"] == selector for r in table.values())
                )
                if actual != present:
                    raise discard.Refused("existence mismatch")

            def mounted(self, rows):
                return {}

            def check_namespace(self, targets):
                pass

            def labeled_networks(self, ident):
                return ()

            def remove(self, kind, selector, *, spawn_gate=None):
                self.removals.append((kind, selector))
                table = self.containers if kind == "container" else self.volumes
                row = table.pop(selector)
                path = Path(
                    row["GraphDriver"]["Data"]["UpperDir"]
                    if kind == "container"
                    else row["Mountpoint"]
                )
                path.rmdir()
                path.parent.rmdir()

        layer_dir = self.graph / "overlay" / ("b" * 64)
        upper_dir = layer_dir / "diff"
        upper_dir.mkdir(parents=True, mode=0o700)
        container = deepcopy(self.container)
        container["GraphDriver"] = {
            "Name": "overlay",
            "Data": {"UpperDir": str(upper_dir)},
        }
        container["IsInfra"] = False
        container["IsService"] = False
        container["Pod"] = ""
        container["Dependencies"] = []
        home_vol = {
            "Name": self.data["home_volume"],
            "Driver": "local",
            "Scope": "local",
            "Anonymous": False,
            "Options": {},
            "Labels": {box.LABEL: self.ident},
            "Mountpoint": str(self.home_data),
            "MountCount": 0,
            "CreatedAt": "2026-04-01T00:00:00Z",
        }
        # 1. Guarded workspace with ONLY slot_volume surviving must be refused by stale_cleanup!
        self.home_data.rmdir()
        self.home_dir.rmdir()
        slot_rec = self.make_guard("2.4.0", "d" * 64, ready=False)
        nrg.publish(self.path, None, slot_rec)
        guarded_engine = _CleanupEngine(self.scope, None, None, deepcopy(self.slot_vol))
        with (
            patch.object(discard, "_require_host"),
            patch.object(discard, "Engine", return_value=guarded_engine),
            patch.object(
                stale_cleanup.uninstall_tty, "confirm_review", return_value=True
            ),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as err_out,
        ):
            code = stale_cleanup.cleanup(box)
        self.assertEqual(code, 1)
        self.assertIn(
            "guarded or uncertain workspace still has Podman resources",
            err_out.getvalue(),
        )
        self.assertEqual(guarded_engine.removals, [])

        # 2. Unguarded stale workspace removes container -> home_volume -> slot_volume!
        self.home_data.mkdir(parents=True, mode=0o700)
        self.path.with_name("native-runtime-guard.json").unlink()
        unguarded_engine = _CleanupEngine(
            self.scope, container, home_vol, deepcopy(self.slot_vol)
        )
        with (
            patch.object(discard, "_require_host"),
            patch.object(discard, "Engine", return_value=unguarded_engine),
            patch.object(
                stale_cleanup.uninstall_tty, "confirm_review", return_value=True
            ),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = stale_cleanup.cleanup(box)
        self.assertEqual(code, 0)
        self.assertEqual(
            unguarded_engine.removals,
            [
                ("container", self.container_id),
                ("volume", self.data["home_volume"]),
                ("volume", self.slot_name),
            ],
        )

    def test_max_slots_boundary_refuses_257th_without_wedging_and_allows_idempotent_retry(
        self,
    ):
        _, existing_bin = self.make_binary("opencode-256", b"existing-256th")
        _, overflow_bin = self.make_binary("opencode-257", b"overflow-257th")
        # Populate exactly _MAX_SLOTS valid slot directories including existing_bin.
        existing_dir = self.slot_data / existing_bin.digest
        existing_dir.mkdir(mode=0o700)
        existing_file = existing_dir / "opencode"
        existing_file.write_bytes(_elf_bytes(b"existing-256th"))
        existing_file.chmod(0o500)
        for idx in range(runtime_slot._MAX_SLOTS - 1):
            filler = f"{idx:064x}"
            if filler in (existing_bin.digest, overflow_bin.digest):
                filler = f"{idx + 10000:064x}"
            (self.slot_data / filler).mkdir(mode=0o700)
        self.assertEqual(len(list(self.slot_data.iterdir())), runtime_slot._MAX_SLOTS)

        # Staging a brand-new 257th digest MUST fail before creating any stage/slot dir!
        rec_overflow = self.make_guard("2.4.1", overflow_bin.digest, ready=False)
        with self.assertRaises(runtime_slot.SlotError) as err:
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                overflow_bin,
                "2.4.1",
                engine=self.engine,
                recheck_current=lambda: True,
                previous_guard=None,
                new_guard=rec_overflow,
            )
        self.assertEqual(err.exception.category, "slot-limit")
        self.assertEqual(len(list(self.slot_data.iterdir())), runtime_slot._MAX_SLOTS)
        self.assertFalse((self.slot_data / overflow_bin.digest).exists())
        self.assertIsNone(nrg.load(self.path))

        # Idempotent retry for a digest already among the _MAX_SLOTS entries still succeeds!
        rec_existing = self.make_guard("2.4.0", existing_bin.digest, ready=False)
        result = runtime_slot.stage_stopped_slot(
            box,
            self.path,
            self.data,
            existing_bin,
            "2.4.0",
            engine=self.engine,
            recheck_current=lambda: True,
            previous_guard=None,
            new_guard=rec_existing,
        )
        self.assertEqual(result, rec_existing)
        self.assertEqual(len(list(self.slot_data.iterdir())), runtime_slot._MAX_SLOTS)

    def test_slot_mount_probe_walks_components_with_nofollow(self):
        real_parent = self.root / "real-parent"
        real_leaf = real_parent / "slots"
        real_leaf.mkdir(parents=True, mode=0o700)
        sym_parent = self.root / "sym-parent"
        sym_parent.symlink_to(real_parent)
        # An intermediate symlink must fail closed under _SLOT_MOUNT_PROBE even
        # if the leaf directory itself is real and ST_RDONLY were set.
        probe_fail = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                safeguard._SLOT_MOUNT_PROBE,
                str(sym_parent / "slots"),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(probe_fail.returncode, 0)
        # Also verify component walk passes when ST_RDONLY is present and no symlinks exist.
        real_fstatvfs = os.fstatvfs

        def rdonly_fstatvfs(fd):
            st = real_fstatvfs(fd)
            return SimpleNamespace(f_flag=st.f_flag | os.ST_RDONLY)

        with (
            patch.object(sys, "argv", ["-c", str(real_leaf)]),
            patch.object(os, "fstatvfs", side_effect=rdonly_fstatvfs),
        ):
            exec(safeguard._SLOT_MOUNT_PROBE, {"__name__": "__main__"})
        with (
            patch.object(sys, "argv", ["-c", str(sym_parent / "slots")]),
            patch.object(os, "fstatvfs", side_effect=rdonly_fstatvfs),
            self.assertRaises(OSError),
        ):
            exec(safeguard._SLOT_MOUNT_PROBE, {"__name__": "__main__"})

    def test_create_container_slot_volume_and_legacy_default(self):
        calls = []

        def fake_podman(*args, **kwargs):
            calls.append((args, kwargs))
            if "exists" in args:
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if "inspect" in args:
                vol = args[-1]
                labels = {box.LABEL: self.ident}
                if vol == self.slot_name:
                    labels[runtime_slot.ROLE_LABEL] = runtime_slot.SLOT_ROLE
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(
                        [
                            {
                                "Name": vol,
                                "Driver": "local",
                                "Scope": "local",
                                "Anonymous": False,
                                "Options": {},
                                "Labels": labels,
                                "Mountpoint": str(
                                    self.slot_data
                                    if vol == self.slot_name
                                    else self.home_data
                                ),
                            }
                        ]
                    ),
                    stderr="",
                )
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        # 1. Default 2-mount create_container leaves slot_volume absent and behavior identical.
        legacy_data = {k: v for k, v in self.data.items() if k != "slot_volume"}
        box.atomic_json(self.path, legacy_data)
        with patch.object(box, "podman", side_effect=fake_podman):
            box.create_container(self.path, legacy_data)
        self.assertNotIn("slot_volume", legacy_data)
        self.assertNotIn("slot_volume", box.read_json(self.path))
        create_call = next(
            args for args, _ in calls if "create" in args and "volume" not in args
        )
        self.assertEqual(create_call[0], "create")
        self.assertEqual(create_call.count("--volume"), 2)
        self.assertNotIn("--runtime", create_call)

        # 2. Slotted create_container creates slot volume, records data["slot_volume"],
        #    passes 3 mounts + hardening flags without custom --runtime.
        calls.clear()
        slot_data = {k: v for k, v in self.data.items() if k != "slot_volume"}
        engine_env = {"PATH": "/usr/bin"}
        with patch.object(box, "podman", side_effect=fake_podman):
            box.create_container(
                self.path,
                slot_data,
                environment=engine_env,
                slot_volume=self.slot_name,
            )
        self.assertEqual(slot_data["slot_volume"], self.slot_name)
        self.assertEqual(box.read_json(self.path)["slot_volume"], self.slot_name)
        self.assertFalse(box.read_json(self.path)["ready"])
        slot_create = next(
            args for args, _ in calls if "create" in args and "volume" not in args
        )
        self.assertEqual(slot_create[:2], ("--remote=false", "create"))
        self.assertNotIn("--runtime", slot_create)
        self.assertIn("--security-opt=no-new-privileges", slot_create)
        self.assertIn("--ulimit=core=0:0", slot_create)
        self.assertEqual(slot_create.count("--volume"), 3)
        self.assertIn(
            f"{self.slot_name}:{runtime_slot.SLOT_ROOT}:ro,Z,nocopy,nosuid,nodev",
            slot_create,
        )

        # 3. Slotted create_container refuses Alpine, custom devices, custom podman_args, and bad slot names.
        for bad_overrides, bad_slot in (
            ({"distro": "alpine"}, self.slot_name),
            ({"devices": ["/dev/kvm:rw"]}, self.slot_name),
            ({"podman_args": ["--cpus=2"]}, self.slot_name),
            ({}, "oc-box-slots-" + "f" * 32),
        ):
            bad_data = {**legacy_data, **bad_overrides}
            with (
                patch.object(box, "podman") as mocked_podman,
                self.assertRaises(box.BoxError),
            ):
                box.create_container(self.path, bad_data, slot_volume=bad_slot)
            mocked_podman.assert_not_called()

    def test_admission_begin_stages_slot_on_stock_engine_and_skips_when_ready(self):
        _, bin1 = self.make_binary("opencode-240", b"slot-begin-240")
        _, bin2 = self.make_binary("opencode-241", b"slot-begin-241")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)
        token = workspace_control.capture(self.path)
        resources = (self.container_id, ("mounts",))

        class _CtxEngine:
            def __init__(self, inner):
                self.inner = inner
                self.entered = 0

            def __enter__(self):
                self.entered += 1
                return self.inner

            def __exit__(self, *_):
                pass

        ctx_engine = _CtxEngine(self.engine)
        scope = safeguard.Admission(
            self.path,
            bin1,
            None,
            rec1,
            resources,
            token,
            True,
            engine_env={"PATH": "/usr/bin"},
        )
        # 1. Initial enrollment stages slot + publishes schema-2 guard once.
        rechecks = []
        with (
            patch.object(discard, "Engine", return_value=ctx_engine),
            patch.object(
                scope,
                "require_live",
                side_effect=lambda b, d, *, running: rechecks.append(running),
            ),
            patch.object(nrg, "publish", wraps=nrg.publish) as publish_spy,
        ):
            scope.begin(box, self.data)
        self.assertEqual(ctx_engine.entered, 1)
        self.assertEqual(publish_spy.call_count, 1)
        # 1 initial require_live + 2 rechecks inside stage_stopped_slot (outside retirement_gate).
        self.assertEqual(rechecks, [False, False, False])
        self.assertEqual(nrg.load(self.path), rec1)
        self.assertTrue((self.slot_data / bin1.digest / "opencode").is_file())

        # Mark ready and verify unchanged ready launch skips Engine & staging!
        rec1_ready = self.make_guard("2.4.0", bin1.digest, ready=True)
        nrg.publish(self.path, rec1, rec1_ready)
        ready_scope = safeguard.Admission(
            self.path,
            bin1,
            rec1_ready,
            rec1_ready,
            resources,
            token,
            False,
            engine_env={"PATH": "/usr/bin"},
        )
        with (
            patch.object(discard, "Engine") as unused_engine,
            patch.object(runtime_slot, "stage_stopped_slot") as unused_stage,
            patch.object(ready_scope, "require_live"),
        ):
            ready_scope.begin(box, self.data)
        unused_engine.assert_not_called()
        unused_stage.assert_not_called()

        # 2. Upgrade V1 -> V2 stages new digest alongside old and publishes V2 floor.
        rec2 = self.make_guard("2.4.1", bin2.digest, ready=False)
        upgrade_scope = safeguard.Admission(
            self.path,
            bin2,
            rec1_ready,
            rec2,
            resources,
            token,
            True,
            engine_env={"PATH": "/usr/bin"},
        )
        with (
            patch.object(discard, "Engine", return_value=ctx_engine),
            patch.object(upgrade_scope, "require_live"),
        ):
            upgrade_scope.begin(box, self.data)
        self.assertEqual(ctx_engine.entered, 2)
        self.assertEqual(nrg.load(self.path), rec2)
        self.assertTrue((self.slot_data / bin1.digest / "opencode").is_file())
        self.assertTrue((self.slot_data / bin2.digest / "opencode").is_file())

        # 3. Container state change caught by recheck_current fails closed before publish.
        _, bin3 = self.make_binary("opencode-242", b"slot-begin-242")
        rec2_ready = self.make_guard("2.4.1", bin2.digest, ready=True)
        nrg.publish(self.path, rec2, rec2_ready)
        rec3 = self.make_guard("2.4.2", bin3.digest, ready=False)
        failing_scope = safeguard.Admission(
            self.path,
            bin3,
            rec2_ready,
            rec3,
            resources,
            token,
            True,
            engine_env={"PATH": "/usr/bin"},
        )
        check_calls = [0]

        def fail_on_recheck(b, d, *, running):
            check_calls[0] += 1
            if check_calls[0] >= 2:
                raise box.BoxError(
                    "Workspace resources changed during guarded preparation."
                )

        with (
            patch.object(discard, "Engine", return_value=ctx_engine),
            patch.object(failing_scope, "require_live", side_effect=fail_on_recheck),
            self.assertRaisesRegex(box.BoxError, "changed during slot staging"),
        ):
            failing_scope.begin(box, self.data)
        self.assertEqual(nrg.load(self.path), rec2_ready)

    def test_stage_stopped_slot_never_runs_recheck_inside_retirement_gate(self):
        _, bin1 = self.make_binary("opencode-gate", b"slot-retirement-gate")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)
        in_gate = [False]
        gate_states = []
        orig_gate = workspace_control.retirement_gate

        @contextlib.contextmanager
        def tracked_gate(path):
            with orig_gate(path):
                in_gate[0] = True
                try:
                    yield
                finally:
                    in_gate[0] = False

        def tracked_recheck():
            gate_states.append(in_gate[0])
            return True

        with patch.object(
            workspace_control, "retirement_gate", side_effect=tracked_gate
        ):
            runtime_slot.stage_stopped_slot(
                box,
                self.path,
                self.data,
                bin1,
                "2.4.0",
                engine=self.engine,
                recheck_current=tracked_recheck,
                previous_guard=None,
                new_guard=rec1,
            )
        self.assertEqual(gate_states, [False, False])
        self.assertEqual(nrg.load(self.path), rec1)

    def test_slot_engine_sanitizes_raw_engine_exceptions(self):
        _, bin1 = self.make_binary("opencode-san", b"slot-sanitize")
        rec1 = self.make_guard("2.4.0", bin1.digest, ready=False)
        token = workspace_control.capture(self.path)
        scope = safeguard.Admission(
            self.path,
            bin1,
            None,
            rec1,
            (self.container_id, ("mounts",)),
            token,
            True,
            engine_env={"PATH": "/usr/bin"},
        )
        raw_failures = (
            OSError("secret-path:/tmp/private-token"),
            ValueError("raw-internal-parse-detail"),
            RecursionError("deep-secret"),
            KeyError("private-config-key"),
            IndexError("private-index"),
            TypeError("private-type"),
            AttributeError("private-attr"),
            subprocess.SubprocessError("raw-podman-stderr-secret"),
        )
        for failure in raw_failures:
            with (
                self.subTest(exc=type(failure).__name__),
                patch.object(discard, "Engine", side_effect=failure),
                patch.object(scope, "require_live"),
                self.assertRaises(box.BoxError) as err,
            ):
                scope.begin(box, self.data)
            self.assertEqual(str(err.exception), safeguard._SLOT_ENGINE_ERROR)
            self.assertNotIn("secret", str(err.exception))
            self.assertNotIn("private", str(err.exception))

        # Fixed guarded_discard.Refused diagnostic is preserved cleanly.
        with (
            patch.object(
                discard, "Engine", side_effect=discard.Refused("fixed-refused-reason")
            ),
            patch.object(scope, "require_live"),
            self.assertRaisesRegex(box.BoxError, "^fixed-refused-reason$"),
        ):
            scope.begin(box, self.data)

        # SlotError raised inside the body is NOT masked by slot_engine's ValueError handler!
        class _DummyEngine:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        with (
            patch.object(discard, "Engine", return_value=_DummyEngine()),
            self.assertRaises(runtime_slot.SlotError) as slot_err,
        ):
            with safeguard.slot_engine(box):
                raise runtime_slot.SlotError("slot-limit")
        self.assertEqual(slot_err.exception.category, "slot-limit")


if __name__ == "__main__":
    unittest.main()
