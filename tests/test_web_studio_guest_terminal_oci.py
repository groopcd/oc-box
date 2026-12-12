import copy
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import tempfile
from time import monotonic
import unittest
from unittest.mock import MagicMock, Mock, patch

from oc_box import web_studio_guest_terminal_oci as oci


_PROCESS = {"noNewPrivileges": False, "env": ["FIXTURE_SECRET=synthetic"]}
_PROFILE = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "defaultErrnoRet": 38,
    "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}],
}
_PROGRAM = b"".join(
    struct.pack("<HBBI", *instruction)
    for instruction in (
        (0x20, 0, 0, 4),
        (0x15, 0, 4, 0xC000003E),
        (0x20, 0, 0, 0),
        (0x15, 1, 0, 0),
        (0x06, 0, 0, 0x00050026),
        (0x06, 0, 0, 0x7FFF0000),
        (0x06, 0, 0, 0),
    )
)
_STATUS = (
    b"Threads:\t1\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
    b"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n"
    b"CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n"
    b"CapAmb:\t0000000000000000\n"
    b"Speculation_Store_Bypass:\tthread force mitigated\n"
    b"SpeculationIndirectBranch:\tconditional enabled\n"
)


@unittest.skipUnless(os.uname().machine == "x86_64", "audited Linux amd64 reader")
class OriginalOCIReadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config.json"
        self.program = self.root / "seccomp.bpf"
        self.document = {
            "process": copy.deepcopy(_PROCESS),
            "linux": {"seccomp": copy.deepcopy(_PROFILE)},
        }
        self.write_config()
        self.write_program(_PROGRAM)
        self.fd = os.open(self.root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.fd)

    def write_config(self):
        self.config.write_text(json.dumps(self.document), encoding="utf-8")
        self.config.chmod(0o700)

    def write_program(self, raw):
        self.program.write_bytes(raw)
        self.program.chmod(0o700)

    def read(self, *, measured_program=None):
        profile = self.document["linux"]["seccomp"]
        compact = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
        return oci.read_original_seccomp(
            self.fd,
            profile_sha256=sha256(compact).hexdigest(),
            filter_sha256=sha256(
                _PROGRAM if measured_program is None else measured_program
            ).hexdigest(),
        )

    def test_original_bytes_and_crun_cache_link(self):
        os.link(self.program, self.root / "possible-crun-cache-entry")
        self.assertEqual(self.read(), _PROGRAM)

    def test_independent_expected_digests_are_required(self):
        approved_profile = sha256(
            json.dumps(_PROFILE, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        approved_program = sha256(_PROGRAM).hexdigest()
        for profile, program in (
            (None, approved_program),
            (approved_profile, None),
            ("a" * 64, approved_program),
            (approved_profile, "a" * 64),
        ):
            with (
                self.subTest(profile=profile, program=program),
                self.assertRaises(oci.TerminalOCIError),
            ):
                oci.read_original_seccomp(
                    self.fd, profile_sha256=profile, filter_sha256=program
                )
        self.write_program(_PROGRAM.replace(b"\x26\x00\x05", b"\x01\x00\x05"))
        with self.assertRaises(oci.TerminalOCIError):
            self.read()

    def test_refuses_requests_outside_the_stock_policy_even_with_matching_digests(self):
        for target, key, value in (
            ("seccomp", "flags", []),
            ("seccomp", "listenerPath", "/tmp/notify"),
            ("seccomp", "architectures", ["SCMP_ARCH_X86_64"]),
            ("seccomp", "defaultErrnoRet", 1),
            ("seccomp", "syscalls", [{"action": "SCMP_ACT_NOTIFY"}]),
            ("process", "apparmorProfile", "enforcing-profile"),
            ("process", "selinuxLabel", "selinux-label"),
            ("process", "noNewPrivileges", 1),
            ("linux", "mountLabel", "selinux-mount-label"),
            ("document", "annotations", {"run.oci.seccomp_bpf_data": "raw"}),
            ("document", "hooks", {"startContainer": [{"path": "/fixture-hook"}]}),
        ):
            with self.subTest(key=key):
                self.document = {
                    "process": copy.deepcopy(_PROCESS),
                    "linux": {"seccomp": copy.deepcopy(_PROFILE)},
                }
                locations = self.document | {
                    "document": self.document,
                    "seccomp": self.document["linux"]["seccomp"],
                }
                locations[target][key] = value
                self.write_config()
                with self.assertRaises(oci.TerminalOCIError):
                    self.read()

    def test_duplicate_and_nonfinite_json_refuse_without_input_in_error(self):
        good = self.config.read_bytes()
        for raw in (
            good.replace(
                b'"defaultErrnoRet": 38',
                b'"defaultErrnoRet": 38, "defaultErrnoRet": 38',
            ),
            good.replace(b'"noNewPrivileges": false', b'"noNewPrivileges": NaN'),
        ):
            with self.subTest(raw=raw):
                self.assertNotEqual(raw, good)
                self.config.write_bytes(raw)
                with self.assertRaises(oci.TerminalOCIError) as error:
                    self.read()
                self.assertNotIn("synthetic", str(error.exception))

    def test_wrong_shapes_and_return_actions_refuse_even_with_matching_digest(self):
        notified = _PROGRAM.replace(b"\x00\x00\xff\x7f", b"\x00\x00\xc0\x7f")
        accumulator_return = (
            _PROGRAM[:8] + struct.pack("<HBBI", 0x16, 0, 0, 0) + _PROGRAM[16:]
        )
        for raw in (
            _PROGRAM[:-1],
            _PROGRAM * 1000,
            _PROGRAM[8:],
            notified,
            accumulator_return,
        ):
            with self.subTest(length=len(raw)):
                self.write_program(raw)
                with self.assertRaises(oci.TerminalOCIError):
                    self.read(measured_program=raw)

    def test_refuses_potentially_unsafe_files_and_directory(self):
        self.program.chmod(0o660)
        with self.assertRaises(oci.TerminalOCIError):
            self.read()
        self.program.unlink()
        os.mkfifo(self.program, 0o600)
        with self.assertRaises(oci.TerminalOCIError):
            self.read()
        self.program.unlink()
        self.program.symlink_to(self.config)
        with self.assertRaises(oci.TerminalOCIError):
            self.read()
        self.program.unlink()
        self.write_program(_PROGRAM)
        os.link(self.config, self.root / "unexpected-config-alias")
        with self.assertRaises(oci.TerminalOCIError):
            self.read()
        (self.root / "unexpected-config-alias").unlink()
        self.root.chmod(0o755)
        with self.assertRaises(oci.TerminalOCIError):
            self.read()

    def test_refuses_same_bytes_replaced_during_check(self):
        replace = self.root / "replacement"
        replace.write_bytes(_PROGRAM)
        replace.chmod(0o700)
        check = oci._check_filter

        def change(raw, expected):
            check(raw, expected)
            replace.rename(self.program)

        with (
            patch.object(oci, "_check_filter", side_effect=change),
            self.assertRaises(oci.TerminalOCIError),
        ):
            self.read()


class ParkedOCIReadbackTests(unittest.TestCase):
    def test_apparmor_accepts_only_unset_error_from_the_opened_exec_leaf(self):
        stream = MagicMock()
        stream.__enter__.return_value = stream
        stream.fileno.return_value = 6
        with (
            patch.object(oci.linux, "_openat2", return_value=6) as open_leaf,
            patch.object(oci.os, "fdopen", return_value=stream) as adopt,
            patch.object(oci.os, "fstat", return_value=Mock(st_mode=0o100400)),
        ):
            stream.read.side_effect = (b"unconfined\n", OSError(errno.EINVAL, "unset"))
            oci._lsm_task(5, ("capability", "apparmor"))
            open_leaf.assert_called_with(5, b"attr/apparmor/exec", oci._KERNEL_READ)
            adopt.assert_called_with(6, "rb", buffering=0)
            stream.read.side_effect = (
                b"crun (unconfined)\n",
                OSError(errno.EINVAL, "unset"),
            )
            oci._lsm_task(5, ("capability", "apparmor"))
            stream.read.side_effect = (
                b"crun (enforce)\n",
                OSError(errno.EINVAL, "unset"),
            )
            with self.assertRaises(oci.TerminalOCIError):
                oci._lsm_task(5, ("capability", "apparmor"))
            stream.read.side_effect = (b"unconfined\n", OSError(errno.EACCES, "denied"))
            with self.assertRaises(PermissionError):
                oci._lsm_task(5, ("capability", "apparmor"))
            open_leaf.side_effect = (6, OSError(errno.EINVAL, "open failed"))
            stream.read.side_effect = None
            stream.read.return_value = b"unconfined\n"
            with self.assertRaises(OSError):
                oci._lsm_task(5, ("capability", "apparmor"))

    def test_requires_one_new_filter_and_zero_of_every_capability_set(self):
        oci.verify_parked_status(_STATUS, inherited_filters=0)
        cases = [
            (_STATUS, 1),
            (_STATUS, True),
            (_STATUS.replace(b"Threads:\t1", b"Threads:\t2"), 0),
            (_STATUS.replace(b"NoNewPrivs:\t1", b"NoNewPrivs:\t0"), 0),
            (_STATUS.replace(b"Seccomp:\t2", b"Seccomp:\t0"), 0),
            (_STATUS + b"Seccomp: 2\n", 0),
            (_STATUS.replace(b"Seccomp_filters:\t1\n", b""), 0),
        ]
        for field in (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb"):
            cases.append(
                (
                    _STATUS.replace(
                        field + b":\t0000000000000000", field + b":\t0000000000000001"
                    ),
                    0,
                )
            )
        for status, inherited in cases:
            with (
                self.subTest(status=status, inherited=inherited),
                self.assertRaises(oci.TerminalOCIError),
            ):
                oci.verify_parked_status(status, inherited_filters=inherited)

    def test_placed_recheck_pins_child_status_and_label_inside_the_local_census(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        local = object.__new__(oci._LocalSibling)
        label = b"unconfined\n"
        active_lsms = ("capability", "apparmor")
        child = root / "17/task/18"
        child_status = (
            _STATUS.replace(b"Threads:\t1", b"Threads:\t2") + b"Pid:\t18\nTgid:\t17\n"
        )
        for directory, status in (
            (root / "1", _STATUS),
            (root / "17/task/17", child_status.replace(b"Pid:\t18", b"Pid:\t17")),
            (child, child_status),
        ):
            (directory / "attr/apparmor").mkdir(parents=True)
            (directory / "attr/apparmor/current").write_bytes(label)
            (directory / "attr/apparmor/exec").write_bytes(b"")
            (directory / "status").write_bytes(status)
        local._proc = os.open(root, oci._TASK_DIRECTORY)
        self.addCleanup(os.close, local._proc)
        local._task = os.open(root / "1", oci._TASK_DIRECTORY)
        self.addCleanup(os.close, local._task)
        local.census = Mock(return_value=local)
        deadline = monotonic() + 3

        def check(names=active_lsms):
            oci.verify_placed_restrictions(
                local, names, 17, speculation=(9, 3), deadline=deadline
            )

        read = oci._kernel_attr

        def apparmor(directory, name, limit, *, read_errno=None):
            value = read(directory, name, limit)
            if name == b"attr/apparmor/exec":
                self.assertEqual(read_errno, errno.EINVAL)
                if value == b"":
                    return None  # Reviewed kernel read reports unset with EINVAL.
            return value

        with (
            patch.object(oci, "_dumpable", return_value=0) as dumpable,
            patch.object(
                oci, "_self_speculation", return_value=(9, 3)
            ) as self_speculation,
            patch.object(oci, "_kernel_attr", side_effect=apparmor),
        ):
            check()
            self.assertEqual(local.census.call_count, 2)
            local.census.assert_called_with(17, deadline=deadline)
            child_label = child / "attr/apparmor/current"
            pending = child / "attr/apparmor/exec"
            child_label.write_bytes(b"changed\n")
            with self.assertRaises(oci.TerminalOCIError):
                check()
            child_label.write_bytes(label)
            pending.write_bytes(b"other (enforce)\n")
            with self.assertRaises(oci.TerminalOCIError):
                check()
            pending.unlink()
            with self.assertRaises(oci.TerminalOCIError):
                check()
            # Without AppArmor in the independently verified stack the
            # generic attr/current entry need not expose any label.
            check(("capability",))
            with self.assertRaises(oci.TerminalOCIError):
                check(("capability", "unknown"))
            pending.write_bytes(b"")
            (child / "status").write_bytes(
                child_status.replace(b"Seccomp_filters:\t1", b"Seccomp_filters:\t2")
            )
            with self.assertRaises(oci.TerminalOCIError):
                check()
            for changed in (b"thread mitigated", b"vulnerable"):
                with self.subTest(changed=changed):
                    (child / "status").write_bytes(
                        child_status.replace(b"thread force mitigated", changed)
                    )
                    with self.assertRaises(oci.TerminalOCIError):
                        check()
            (child / "status").write_bytes(
                child_status.replace(b"Tgid:\t17", b"Tgid:\t19")
            )
            with self.assertRaises(oci.TerminalOCIError):
                check()
            (child / "status").write_bytes(child_status)
            self_speculation.return_value = (5, 3)
            with self.assertRaises(oci.TerminalOCIError):
                check()
            self_speculation.return_value = (9, 3)
            dumpable.return_value = 1
            with self.assertRaises(oci.TerminalOCIError):
                check()

    def test_placed_recheck_retries_boundedly_only_on_transient_thread_churn(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        local = object.__new__(oci._LocalSibling)
        label = b"unconfined\n"
        active_lsms = ("capability", "apparmor")
        two_threads = _STATUS.replace(b"Threads:\t1", b"Threads:\t2")
        one_thread = _STATUS
        leader = root / "17/task/17"
        worker = root / "17/task/18"
        for directory, status in (
            (root / "1", _STATUS),
            (leader, two_threads + b"Pid:\t17\nTgid:\t17\n"),
            (worker, two_threads + b"Pid:\t18\nTgid:\t17\n"),
        ):
            (directory / "attr/apparmor").mkdir(parents=True)
            (directory / "attr/apparmor/current").write_bytes(label)
            (directory / "attr/apparmor/exec").write_bytes(b"")
            (directory / "status").write_bytes(status)
        local._proc = os.open(root, oci._TASK_DIRECTORY)
        self.addCleanup(os.close, local._proc)
        local._task = os.open(root / "1", oci._TASK_DIRECTORY)
        self.addCleanup(os.close, local._task)
        local.census = Mock(return_value=local)
        deadline = monotonic() + 3

        read = oci._kernel_attr

        def apparmor(directory, name, limit, *, read_errno=None):
            value = read(directory, name, limit)
            if name == b"attr/apparmor/exec" and value == b"":
                return None
            return value

        # Worker thread 18 exits mid-scan right as its status is read, leaving
        # only leader 17 with Threads: 1 on the next census.
        orig_read_status = oci._read_status
        churned = False

        def read_with_worker_exit(task):
            nonlocal churned
            raw = orig_read_status(task)
            if not churned and b"Pid:\t18\n" in raw:
                churned = True
                for item in (
                    worker / "attr/apparmor/current",
                    worker / "attr/apparmor/exec",
                    worker / "status",
                ):
                    item.unlink()
                (worker / "attr/apparmor").rmdir()
                (worker / "attr").rmdir()
                worker.rmdir()
                (leader / "status").write_bytes(one_thread + b"Pid:\t17\nTgid:\t17\n")
                raise ProcessLookupError(errno.ESRCH, "No such process")
            return raw

        with (
            patch.object(oci, "_dumpable", return_value=0),
            patch.object(oci, "_self_speculation", return_value=(9, 3)),
            patch.object(oci, "_kernel_attr", side_effect=apparmor),
            patch.object(oci, "_read_status", side_effect=read_with_worker_exit),
        ):
            oci.verify_placed_restrictions(
                local, active_lsms, 17, speculation=(9, 3), deadline=deadline
            )
            self.assertTrue(churned)

        # A missing LSM leaf on a live thread must still refuse without retrying.
        (leader / "attr/apparmor/exec").unlink()
        with (
            patch.object(oci, "_dumpable", return_value=0),
            patch.object(oci, "_self_speculation", return_value=(9, 3)),
            patch.object(oci, "_kernel_attr", side_effect=apparmor),
        ):
            with self.assertRaises(oci.TerminalOCIError):
                oci.verify_placed_restrictions(
                    local, active_lsms, 17, speculation=(9, 3), deadline=deadline
                )


if __name__ == "__main__":
    unittest.main()
