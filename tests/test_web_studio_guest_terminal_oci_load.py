from contextlib import ExitStack
import ctypes
from dataclasses import replace
import errno
import mmap
from pathlib import Path
import json
import os
import select
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_terminal_oci as oci
from oc_box import web_studio_guest_terminal_oci_load as loader


_ERROR = oci.TerminalOCIError
_OBSERVATION = loader.ObservedCrunSeccompInstall(
    container_id="a" * 64,
    boot_id=b"b" * 16,
    task_pid=123,
    task_start_ticks=456,
    crun_sha256=loader._NATIVE_DIGESTS[1],
    kernel_image_sha256=loader._KERNEL_IMAGE_SHA256,
    filter_sha256="d" * 64,
    successful=loader.CrunSeccompCall(1, 0, 0),
)
_MEASURED = loader.MeasuredCrunRuntime(
    container_id="a" * 64,
    boot_id=b"b" * 16,
    init_pid=123,
    init_start_ticks=456,
    bundle="/private/bundle",
    cgroup="/private.scope",
    profile_sha256="c" * 64,
    installed_filter=_OBSERVATION,
    native_digests=loader._NATIVE_DIGESTS,
    active_lsms=("capability",),
    privileged=False,
    runtime_overrides=(),
)

# A synthetic filter that denies one harmless syscall (getppid) on amd64.
_PROGRAM = b"".join(
    struct.pack("<HBBI", *instruction)
    for instruction in (
        (0x20, 0, 0, 4),
        (0x15, 0, 4, 0xC000003E),
        (0x20, 0, 0, 0),
        (0x15, 0, 1, 110),
        (0x06, 0, 0, 0x00050026),
        (0x06, 0, 0, 0x7FFF0000),
        (0x06, 0, 0, 0),
    )
)


class RuntimeEvidenceTests(unittest.TestCase):
    def test_measurement_is_typed_and_refuses_privileged_or_unverified_inputs(self):
        loader._validate_measurement(_MEASURED)
        for name, value in (
            ("privileged", True),
            ("privileged", 0),
            ("runtime_overrides", ("custom-policy",)),
            ("runtime_overrides", []),
            ("native_digests", ("c" * 64,) * 4),
            ("installed_filter", None),
            ("installed_filter", 4),
            ("profile_sha256", "C" * 64),
            ("boot_id", b""),
            ("init_pid", 1),
            ("init_start_ticks", True),
            ("bundle", "/../other"),
            ("cgroup", "relative"),
            ("active_lsms", ()),
            ("active_lsms", ("capability", "capability")),
            ("active_lsms", ("capability", "landlock")),
            ("active_lsms", ("capability", "selinux")),
        ):
            with self.subTest(field=name, value=value), self.assertRaises(_ERROR):
                loader._validate_measurement(replace(_MEASURED, **{name: value}))
        with self.assertRaises(_ERROR):
            loader._validate_measurement({"privileged": False})

    def test_original_syscall_observation_binds_success_flags_and_identity(self):
        def flags(observed):
            return loader._validate_measurement(
                replace(_MEASURED, installed_filter=observed)
            )

        self.assertEqual(flags(_OBSERVATION), 0)
        self.assertEqual(
            flags(replace(_OBSERVATION, successful=loader.CrunSeccompCall(1, 4, 0))), 4
        )
        self.assertEqual(
            flags(
                replace(
                    _OBSERVATION,
                    preceding_rejection=loader.CrunSeccompCall(1, 4, -errno.EINVAL),
                )
            ),
            0,
        )
        for name, value in (
            ("container_id", "e" * 64),
            ("boot_id", b"a" * 16),
            ("task_pid", 125),
            ("task_start_ticks", 457),
            ("crun_sha256", "e" * 64),
            ("kernel_image_sha256", "e" * 64),
            ("filter_sha256", "bad"),
            ("successful", loader.CrunSeccompCall(3, 0, 0)),
            ("successful", loader.CrunSeccompCall(True, 0, 0)),
            ("successful", loader.CrunSeccompCall(1, True, 0)),
            ("successful", loader.CrunSeccompCall(1, 1, 0)),
            ("successful", loader.CrunSeccompCall(1, 0, 5)),
            ("successful", loader.CrunSeccompCall(1, 4, -errno.EINVAL)),
            ("successful", None),
            ("preceding_rejection", loader.CrunSeccompCall(1, 4, -errno.EPERM)),
            ("preceding_rejection", loader.CrunSeccompCall(1, 0, -errno.EINVAL)),
            ("preceding_rejection", True),
        ):
            with self.subTest(field=name, value=value), self.assertRaises(_ERROR):
                flags(replace(_OBSERVATION, **{name: value}))
        with self.assertRaises(_ERROR):
            flags(
                replace(
                    _OBSERVATION,
                    successful=loader.CrunSeccompCall(1, 4, 0),
                    preceding_rejection=loader.CrunSeccompCall(1, 4, -errno.EINVAL),
                )
            )

    def test_speculation_requires_two_unambiguous_proc_fields_and_agreeing_getters(
        self,
    ):
        state = b"Speculation_Store_Bypass:\tthread force mitigated\nSpeculationIndirectBranch:\tconditional enabled\n"
        self.assertEqual(loader._status_speculation(state), (9, 3))
        for raw in (
            state.replace(b"thread force mitigated", b"vulnerable"),
            state.replace(b"thread force mitigated", b"unknown"),
            state.replace(b"conditional enabled", b"unsupported"),
            state + b"SpeculationIndirectBranch:\tconditional enabled\n",
            state.splitlines(keepends=True)[0],
        ):
            with self.subTest(raw=raw), self.assertRaises(_ERROR):
                loader._status_speculation(raw)
        with patch("ctypes.CDLL") as library:
            for responses in ((5, 3), (9, 5), (9, -1)):
                library.return_value.prctl.side_effect = responses
                with self.subTest(responses=responses), self.assertRaises(_ERROR):
                    loader._self_speculation(library.return_value, state)
            library.return_value.prctl.side_effect = (9, 3)
            self.assertEqual(
                loader._self_speculation(library.return_value, state), (9, 3)
            )

    def test_running_kernel_requires_exact_unique_build_id_from_sysfs(self):
        def note(name, kind, value):
            return (
                struct.pack("<III", len(name), len(value), kind)
                + name
                + bytes(-len(name) % 4)
                + value
                + bytes(-len(value) % 4)
            )

        signed = note(b"GNU\x00", 3, loader._KERNEL_BUILD_ID)
        stream = note(b"Linux\x00", 256, b"test\x00") + signed
        with (
            patch.object(
                loader,
                "_fs_type",
                return_value=loader._SYSFS,
            ),
            patch.object(loader, "_kernel_attr") as attr,
        ):
            attr.return_value = stream
            loader._check_kernel_build(42)
            for invalid in (
                stream[:-1],
                stream + signed,
                note(b"GNU\x00", 3, b"x" * 20),
                note(b"GNU\x00", 2, loader._KERNEL_BUILD_ID),
            ):
                with self.subTest(notes=invalid), self.assertRaises(_ERROR):
                    attr.return_value = invalid
                    loader._check_kernel_build(42)
        with tempfile.TemporaryDirectory() as directory, ExitStack() as files:
            path = Path(directory) / "kernel"
            path.mkdir()
            (path / "notes").write_bytes(stream)
            with self.assertRaises(_ERROR):
                loader._check_kernel_build(_open_dir(files, directory))

    def test_crun_status_binds_original_generation_bundle_and_cgroup(self):
        row = {
            "pid": _MEASURED.init_pid,
            "process-start-time": _MEASURED.init_start_ticks,
            "bundle": _MEASURED.bundle,
            "cgroup-path": _MEASURED.cgroup,
        }
        with tempfile.TemporaryDirectory() as directory, ExitStack() as files:
            fd = _open_dir(files, directory)
            status = Path(directory) / "status"
            status.write_text(json.dumps(row), encoding="utf-8")
            status.chmod(0o700)
            loader._read_crun_status(fd, _MEASURED)
            for key, value in (
                ("pid", 777),
                ("process-start-time", 789),
                ("bundle", "/private/other"),
                ("cgroup-path", "/other.scope"),
            ):
                with self.subTest(key=key), self.assertRaises(_ERROR):
                    status.write_text(json.dumps(row | {key: value}), encoding="utf-8")
                    loader._read_crun_status(fd, _MEASURED)
            status.write_text(json.dumps(row)[:-1] + ', "pid": 123}', encoding="utf-8")
            with self.assertRaises(_ERROR):
                loader._read_crun_status(fd, _MEASURED)

    def test_lsm_requires_known_stack_and_no_unproven_transition(self):
        names = ("capability", "apparmor")
        for current, pending in (
            (b"unconfined\n", b""),
            (b"profile (enforce)\n", b""),
            (b"unconfined\n", b"other (enforce)\n"),
        ):
            with self.subTest(current=current, pending=pending):
                with patch.object(
                    loader, "_kernel_attr", side_effect=(current, pending)
                ):
                    if current == b"unconfined\n" and pending == b"":
                        loader._lsm_task(42, names)
                    else:
                        with self.assertRaises(_ERROR):
                            loader._lsm_task(42, names)
        with tempfile.TemporaryDirectory() as directory, ExitStack() as files:
            # Contents resembling securityfs on an ordinary filesystem refuse.
            (Path(directory) / "lsm").write_bytes(b"capability\n")
            with self.assertRaises(_ERROR):
                loader._lsm_names(_open_dir(files, directory))

    def test_empty_chain_requires_positive_mode_and_count(self):
        loader._check_chain(b"Seccomp:\t0\nSeccomp_filters:\t0\n", 0)
        for status in (
            b"Seccomp:\t0\n",
            b"Seccomp:\t0\nSeccomp_filters:\t1\n",
            b"Seccomp:\t2\nSeccomp_filters:\t0\n",
            b"Seccomp:\t2\nSeccomp_filters:\t1\n",
        ):
            with self.subTest(status=status), self.assertRaises(_ERROR):
                loader._check_chain(status, 0)

    def test_unreadable_dumpability_or_no_new_privileges_refuses(self):
        for results in ((-1,), (0, -1)):
            with self.subTest(results=results):
                with patch("ctypes.CDLL") as library:
                    library.return_value.prctl.side_effect = results
                    with self.assertRaises(_ERROR):
                        loader._check_child_cut(library.return_value)

    def test_spec_allow_failure_is_not_retried_with_zero(self):
        status = (
            b"Seccomp:\t0\nSeccomp_filters:\t0\nThreads:\t1\nNoNewPrivs:\t1\n"
            + b"NSpid:\t"
            + str(os.getpid()).encode("ascii")
            + b"\n"
            + b"".join(field + b":\t0000000000000000\n" for field in oci._CAP_FIELDS)
            + b"Speculation_Store_Bypass:\tthread vulnerable\n"
            + b"SpeculationIndirectBranch:\tconditional enabled\n"
        )
        with (
            patch.object(loader.linux, "_procfs", return_value=True),
            patch.object(loader, "_self_task", return_value=42),
            patch.object(loader, "_status", return_value=status),
            patch("ctypes.CDLL") as library,
        ):
            libc = library.return_value
            libc.prctl.side_effect = (0, 1, 3, 3)
            libc.syscall.return_value = -1
            with self.assertRaises(_ERROR):
                loader._load_one(
                    _PROGRAM,
                    42,
                    0,
                    flags=4,
                    speculation_before=(3, 3),
                    speculation_after=(3, 3),
                )
            libc.syscall.assert_called_once()
            self.assertEqual(
                [arg.value for arg in libc.syscall.call_args.args[:3]], [317, 1, 4]
            )


def _open_dir(files, path):
    fd = os.open(path, loader._PATH_DIR)
    files.callback(os.close, fd)
    return fd


def _current_filters(task):
    count = int(
        oci._status_fields(loader._status(task), (b"Seccomp_filters",))[
            b"Seccomp_filters"
        ]
    )
    loader._check_chain(loader._status(task), count)
    return count


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def _drop_caps(libc, task):
    status = oci._status_fields(loader._status(task), oci._CAP_FIELDS)
    bounding = int(status[b"CapBnd"], 16)
    if bounding and not int(status[b"CapEff"], 16) & (1 << 8):  # CAP_SETPCAP
        return False
    for bit in range(bounding.bit_length()):
        if bounding & (1 << bit):
            assert libc.prctl(24, bit, 0, 0, 0) == 0  # PR_CAPBSET_DROP
    assert libc.prctl(47, 4, 0, 0, 0) == 0  # PR_CAP_AMBIENT_CLEAR_ALL
    assert libc.capset(ctypes.byref(_CapHeader(0x20080522, 0)), (_CapData * 2)()) == 0
    return True


def _synthetic_mac_state(task):
    # Probe the local test kernel's readable attributes. This deliberately
    # does not turn the developer container's LSM stack into trusted evidence.
    attrs = []
    for name in (b"attr/current", b"attr/exec", b"attr/apparmor/current"):
        try:
            attrs.append(loader._kernel_attr(task, name, 1024))
        except (OSError, ValueError):
            attrs.append(None)
    return tuple(attrs)


def _probe_filter(mode, flags):
    libc = ctypes.CDLL(None, use_errno=True)
    with ExitStack() as files:
        proc = _open_dir(files, "/proc")
        task = loader._self_task(files, proc)
        baseline = _current_filters(task)
        before_lsm = _synthetic_mac_state(task)
        assert libc.syscall(110) > 1
        if mode == "nnp":
            if libc.prctl(39, 0, 0, 0, 0) != 0:
                return "unsupported"
            assert libc.prctl(4, 0, 0, 0, 0) == 0
        elif mode == "dumpable":
            assert libc.prctl(4, 1, 0, 0, 0) == 0
            assert libc.prctl(38, 1, 0, 0, 0) == 0
        if mode == "caps":
            if (
                int(
                    oci._status_fields(loader._status(task), oci._CAP_FIELDS)[
                        b"CapBnd"
                    ],
                    16,
                )
                == 0
            ):
                return "unsupported"
            with unittest.TestCase().assertRaises(_ERROR):
                loader._establish_child_cut(task)
        elif not _drop_caps(libc, task):
            return "unsupported"
        elif mode not in ("nnp", "dumpable"):
            loader._establish_child_cut(task)
        program = _PROGRAM
        expected_count = baseline
        speculation_before = loader._self_speculation(libc, loader._status(task))
        speculation_after = speculation_before
        if mode == "wrong-before":
            speculation_before = (speculation_before[0], -1)
        if mode == "wrong-after":
            speculation_after = (speculation_after[0], -1)
        load_options = {
            "flags": flags,
            "speculation_before": speculation_before,
            "speculation_after": speculation_after,
        }
        if mode == "invalid":
            program = (
                _PROGRAM[:8] + struct.pack("<HBBI", 0x05, 0, 0, 100) + _PROGRAM[16:]
            )
        if mode == "wrong-chain":
            expected_count += 1
        if mode == "success":
            loader._load_one(program, proc, expected_count, **load_options)
            assert _current_filters(task) == baseline + 1
            assert libc.prctl(3, 0, 0, 0, 0) == 0
            assert libc.prctl(39, 0, 0, 0, 0) == 1
            ctypes.set_errno(0)
            assert libc.syscall(110) == -1 and ctypes.get_errno() == errno.ENOSYS
            assert _synthetic_mac_state(task) == before_lsm
            assert (
                loader._self_speculation(libc, loader._status(task))
                == speculation_after
            )
            return "installed"
        try:
            loader._load_one(program, proc, expected_count, **load_options)
        except _ERROR:
            if mode == "wrong-after":
                assert _current_filters(task) == baseline + 1
                ctypes.set_errno(0)
                assert libc.syscall(110) == -1 and ctypes.get_errno() == errno.ENOSYS
                return "installed-without-ack"
            assert _current_filters(task) == baseline
            assert libc.syscall(110) > 1
            assert _synthetic_mac_state(task) == before_lsm
            return "refused"
        raise AssertionError("a negative probe installed a filter")


def _recv(fd, size):
    assert select.select([fd], [], [], 3)[0]
    data = os.read(fd, size)
    assert len(data) == size
    return data


def _fork_parked(files, run):
    command_r, command_w = os.pipe2(os.O_CLOEXEC)
    answer_r, answer_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        os.close(command_w)
        os.close(answer_r)
        try:
            os.write(answer_w, b"P")
            run(command_r, answer_w)
            os._exit(0)
        except BaseException:
            import traceback

            traceback.print_exc()
            os._exit(1)
    os.close(command_r)
    os.close(answer_w)
    pidfd = os.pidfd_open(pid)

    def reap():
        with ExitStack() as cleanup:
            for fd in (command_w, answer_r, pidfd):
                cleanup.callback(os.close, fd)
            if not select.select([pidfd], [], [], 1)[0]:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            _, status = os.waitpid(pid, 0)
            assert status == 0

    files.callback(reap)
    assert _recv(answer_r, 1) == b"P"
    return pid, pidfd, command_w, answer_r


def _probe_selection(mode):
    libc = ctypes.CDLL(None, use_errno=True)
    assertions = unittest.TestCase()
    with ExitStack() as files:
        proc = _open_dir(files, "/proc")
        issuer = loader._self_task(files, proc)
        baseline = _current_filters(issuer)
        speculation = loader._status_speculation(loader._status(issuer))
        if mode not in ("stale", "revoked"):
            caps = oci._status_fields(loader._status(issuer), oci._CAP_FIELDS)
            if int(caps[b"CapBnd"], 16) and not int(caps[b"CapEff"], 16) & (1 << 8):
                return "unsupported"
        selection = loader._ParkedChildSelection(files, proc, issuer, os.getpid(), 1)

        def child(command, answer):
            operation = _recv(command, 1)
            with assertions.assertRaises(PermissionError):
                os.pwrite(selection._record, b"f", 0)
            with assertions.assertRaises(PermissionError):
                mmap.mmap(selection._record, 17, access=mmap.ACCESS_WRITE)
            assert not os.fstat(selection._record).st_mode & 0o111
            with ExitStack() as pins:
                task = loader._self_task(pins, proc)
                if operation == b"R":
                    with assertions.assertRaises(_ERROR):
                        selection.spend(task)
                    os.write(answer, b"R")
                    return
                pid, start = selection.spend(task)
                with assertions.assertRaises(_ERROR):
                    selection.spend(task)
                assert _drop_caps(libc, task)
                loader._establish_child_cut(task)
                if operation == b"I":
                    loader._load_one(
                        _PROGRAM,
                        proc,
                        baseline,
                        flags=4,
                        speculation_before=speculation,
                        speculation_after=speculation,
                    )
                ack = selection.acknowledge(
                    task, pid, start, speculation_after=speculation
                )
                os.write(
                    answer,
                    struct.pack(">QQ16s", ack.pid, ack.start_ticks, ack.scope_nonce),
                )
                assert _recv(command, 1) == b"X"

        pid, pidfd, command, answer = _fork_parked(files, child)
        start = loader._task_start(loader._task_at(files, proc, pid), pid)
        if mode == "stale":
            with assertions.assertRaises(_ERROR):
                selection.select(pidfd, start + 1, baseline)
            with assertions.assertRaises(_ERROR):
                selection.select(pidfd, start, baseline)
            os.write(command, b"R")
            assert _recv(answer, 1) == b"R"
            return "refused"
        selection.select(pidfd, start, baseline)
        other_pid, other_pidfd, other_command, other_answer = _fork_parked(files, child)
        other_start = loader._task_start(
            loader._task_at(files, proc, other_pid), other_pid
        )
        with assertions.assertRaises(_ERROR):
            selection.select(other_pidfd, other_start, baseline)
        os.write(other_command, b"R")
        assert _recv(other_answer, 1) == b"R"
        if mode == "revoked":
            selection.revoke()
            os.write(command, b"R")
            assert _recv(answer, 1) == b"R"
            return "refused"
        os.write(command, b"N" if mode == "no-install" else b"I")
        ack = loader.ParkedOCIInstallAck(*struct.unpack(">QQ16s", _recv(answer, 32)))
        confirm_options = {
            "inherited_filters": baseline,
            "active_lsms": ("capability",),
            "speculation_after": (speculation[0], -1)
            if mode == "wrong-speculation"
            else speculation,
        }
        if mode == "acknowledge":
            selection.confirm(ack, **confirm_options)
        else:
            candidate = None if mode == "missing-ack" else ack
            if mode == "wrong-ack":
                candidate = replace(ack, scope_nonce=bytes(16))
            with assertions.assertRaises(_ERROR):
                selection.confirm(candidate, **confirm_options)
        with assertions.assertRaises(_ERROR):
            selection.confirm(ack, **confirm_options)
        os.write(command, b"X")
        return "confirmed" if mode == "acknowledge" else "refused"


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "x86_64", "Linux amd64 seccomp"
)
class ContainedOCIProcessTests(unittest.TestCase):
    def _probe(self, *argv):
        result = subprocess.run(
            [sys.executable, "-B", __file__, "--probe", *map(str, argv)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        result = result.stdout.strip().decode("ascii")
        if result == "unsupported":
            self.skipTest(
                "this test process cannot change its inherited capability state"
            )
        return result

    def test_kernel_installs_one_filter_with_no_privileges_and_stable_mac_state(self):
        for flags in (0, 4):
            with self.subTest(flags=flags):
                self.assertEqual(self._probe("filter", "success", flags), "installed")

    def test_kernel_call_refuses_invalid_filter_and_wrong_chain(self):
        for mode in ("invalid", "wrong-chain", "wrong-before"):
            with self.subTest(mode=mode):
                self.assertEqual(self._probe("filter", mode, 4), "refused")

    def test_kernel_load_refuses_mismatched_post_state_without_retrying(self):
        self.assertEqual(
            self._probe("filter", "wrong-after", 4), "installed-without-ack"
        )

    def test_kernel_call_refuses_missing_cut_or_retained_capabilities(self):
        for mode in ("nnp", "dumpable", "caps"):
            with self.subTest(mode=mode):
                self.assertEqual(self._probe("filter", mode, 0), "refused")

    def test_only_preselected_child_can_install_and_acknowledge_once(self):
        self.assertEqual(self._probe("selection", "acknowledge"), "confirmed")

    def test_issuer_requires_correlated_ack_and_independent_filter_readback(self):
        for mode in ("missing-ack", "wrong-ack", "no-install", "wrong-speculation"):
            with self.subTest(mode=mode):
                self.assertEqual(self._probe("selection", mode), "refused")

    def test_stale_generation_and_revocation_refuse_selection(self):
        for mode in ("stale", "revoked"):
            with self.subTest(mode=mode):
                self.assertEqual(self._probe("selection", mode), "refused")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--probe":
        if sys.argv[2] == "filter":
            print(_probe_filter(sys.argv[3], int(sys.argv[4])))
        else:
            print(_probe_selection(sys.argv[3]))
    else:
        unittest.main()
