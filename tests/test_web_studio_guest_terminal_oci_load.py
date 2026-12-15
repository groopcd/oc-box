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
import socket
import struct
import subprocess
import sys
import tempfile
from time import monotonic
from types import SimpleNamespace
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


def _require_pidfs_messages(test):
    if not hasattr(os, "pidfd_open"):
        test.skipTest("Linux pidfds unavailable")
    with ExitStack() as files:
        endpoint = files.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        )
        try:
            endpoint.setsockopt(socket.SOL_SOCKET, loader._SO_PASSPIDFD, 1)
            fd = os.pidfd_open(os.getpid())
        except OSError as error:
            if error.errno in (errno.ENOPROTOOPT, errno.ENOSYS, errno.EOPNOTSUPP):
                test.skipTest("Linux per-message pidfds unavailable")
            raise
        files.callback(os.close, fd)
        if loader._fs_type(fd) != loader._PIDFS:
            test.skipTest("Linux pidfs identity unavailable")


class RuntimeEvidenceTests(unittest.TestCase):
    def test_sigint_after_recvmsg_closes_every_received_descriptor_first(self):
        _require_pidfs_messages(self)
        with ExitStack() as held:
            tx, rx = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            held.enter_context(tx)
            held.enter_context(rx)
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            rx.setsockopt(socket.SOL_SOCKET, loader._SO_PASSPIDFD, 1)
            watch = os.pidfd_open(os.getpid())
            held.callback(os.close, watch)
            frame = bytes(loader._INSTALL_FRAME.size)
            rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", watch))
            self.assertEqual(tx.sendmsg([frame], [rights]), len(frame))
            received_fds = []

            class InterruptOnReceive:
                fileno = staticmethod(rx.fileno)

                def recvmsg(self, *args):
                    packet = rx.recvmsg(*args)
                    for level, kind, data in packet[1]:
                        if level == socket.SOL_SOCKET and kind in (
                            loader._SCM_PIDFD,
                            socket.SCM_RIGHTS,
                        ):
                            received_fds.extend(
                                fd for (fd,) in struct.iter_unpack("=i", data)
                            )
                    signal.raise_signal(signal.SIGINT)
                    return packet

            sender = loader._CREDENTIALS.pack(os.getpid(), os.getuid(), os.getgid())
            previous = signal.signal(signal.SIGINT, signal.default_int_handler)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    loader._receive_install_frame(
                        InterruptOnReceive(),
                        frame,
                        watch,
                        loader._pidfd_stamp(watch),
                        sender,
                        monotonic() + 3,
                    )
            finally:
                signal.signal(signal.SIGINT, previous)
            self.assertEqual(len(received_fds), 2)
            for fd in received_fds:
                with self.assertRaises(OSError) as closed:
                    os.fstat(fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)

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
            ("active_lsms", ("capability", "smack")),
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
        self.assertEqual(loader.oci._status_speculation(state), (9, 3))
        for raw in (
            state.replace(b"thread force mitigated", b"vulnerable"),
            state.replace(b"thread force mitigated", b"unknown"),
            state.replace(b"conditional enabled", b"unsupported"),
            state + b"SpeculationIndirectBranch:\tconditional enabled\n",
            state.splitlines(keepends=True)[0],
        ):
            with self.subTest(raw=raw), self.assertRaises(_ERROR):
                loader.oci._status_speculation(raw)
        with patch("ctypes.CDLL") as library:
            for responses in ((5, 3), (9, 5), (9, -1)):
                library.return_value.prctl.side_effect = responses
                with self.subTest(responses=responses), self.assertRaises(_ERROR):
                    loader.oci._self_speculation(library.return_value, state)
            library.return_value.prctl.side_effect = (9, 3)
            self.assertEqual(
                loader.oci._self_speculation(library.return_value, state), (9, 3)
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
            patch.object(oci, "_kernel_attr") as attr,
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
            (b"unconfined\n", None),
            (b"unconfined\n", b""),
            (b"profile (enforce)\n", b""),
            (b"unconfined\n", b"other (enforce)\n"),
        ):
            with self.subTest(current=current, pending=pending):
                with patch.object(oci, "_kernel_attr", side_effect=(current, pending)):
                    if current == b"unconfined\n" and pending is None:
                        oci._lsm_task(42, names)
                    else:
                        with self.assertRaises(_ERROR):
                            oci._lsm_task(42, names)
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
            attrs.append(oci._kernel_attr(task, name, 1024))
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
        try:
            speculation_before = loader.oci._self_speculation(
                libc, loader._status(task)
            )
        except _ERROR:
            return "unsupported-speculation"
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
                loader.oci._self_speculation(libc, loader._status(task))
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


def _fork_parked(files, run, *, stop=True):
    command_r, command_w = os.pipe2(os.O_CLOEXEC)
    answer_r, answer_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        os.close(command_w)
        os.close(answer_r)
        try:
            os.write(answer_w, b"P")
            if stop:
                os.kill(os.getpid(), signal.SIGSTOP)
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
                    signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                if not select.select([pidfd], [], [], 1)[0]:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            _, status = os.waitpid(pid, 0)
            assert status == 0

    files.callback(reap)
    assert _recv(answer_r, 1) == b"P"
    if stop:
        deadline = monotonic() + 3
        flags = os.WSTOPPED | os.WNOHANG | os.WNOWAIT
        while not (witness := os.waitid(os.P_PIDFD, pidfd, flags)):
            assert monotonic() < deadline
            select.select([], [], [], 0.01)
        assert (witness.si_pid, witness.si_code, witness.si_status) == (
            pid,
            os.CLD_STOPPED,
            signal.SIGSTOP,
        )
    return pid, pidfd, command_w, answer_r


def _probe_selection(mode):
    libc = ctypes.CDLL(None, use_errno=True)
    assertions = unittest.TestCase()
    with ExitStack() as files:
        # Some test containers shadow /proc/sys. Keep the transport's boot
        # comparison active against a fixed synthetic accessor, without
        # relaxing the production procfs read or the wire comparison.
        files.enter_context(patch.object(loader, "_boot", return_value=b"B" * 16))
        proc = _open_dir(files, "/proc")
        issuer = loader._self_task(files, proc)
        baseline = _current_filters(issuer)
        if mode not in ("stale", "revoked", "not-stopped"):
            caps = oci._status_fields(loader._status(issuer), oci._CAP_FIELDS)
            if int(caps[b"CapBnd"], 16) and not int(caps[b"CapEff"], 16) & (1 << 8):
                return "unsupported"
            try:
                speculation = loader.oci._status_speculation(loader._status(issuer))
            except _ERROR:
                return "unsupported-speculation"
        else:
            speculation = None
        selection = loader._ParkedChildSelection(files, proc, issuer, os.getpid(), 1)
        scope = object.__new__(loader._OriginalRuntimeScope)
        scope._selection, scope._issuer = selection, issuer
        scope._proc, scope._measured = proc, _MEASURED
        scope._program, scope._live, scope._deadline = _PROGRAM, True, monotonic() + 12
        scope._speculation_before = scope._speculation_after = speculation
        scope._install_flags = 4
        scope._check_runtime = lambda task, deadline: loader._budget(deadline)
        scope._read_program = lambda: _PROGRAM
        cutoff = monotonic() + 8

        def child_exchange(task, pid, start):
            selection.exchange_installation(
                task,
                pid,
                start,
                speculation_after=speculation,
                deadline=monotonic() + 5,
            )

        def child(command, answer):
            operation = _recv(command, 1)
            if operation == b"Q":
                return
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
                if mode == "acknowledge":
                    assert _drop_caps(libc, task)
                    install = loader._load_one
                    with patch.object(
                        loader,
                        "_load_one",
                        side_effect=lambda program, proc, _, **options: install(
                            program, proc, baseline, **options
                        ),
                    ):
                        assert scope.install(deadline=monotonic() + 5) is None
                        with assertions.assertRaises(_ERROR):
                            scope.install(deadline=monotonic() + 5)
                    assert selection._child_wire.fileno() == -1
                    os.write(answer, b"A")
                    assert _recv(command, 1) == b"X"
                    return
                pid, start = selection.spend(task)
                with assertions.assertRaises(_ERROR):
                    selection.spend(task)
                assert _drop_caps(libc, task)
                loader._establish_child_cut(task)
                if mode != "no-install":
                    loader._load_one(
                        _PROGRAM,
                        proc,
                        baseline,
                        flags=4,
                        speculation_before=speculation,
                        speculation_after=speculation,
                    )
                if mode in (
                    "wrong-boot",
                    "wrong-stamp",
                    "wrong-phase",
                    "wrong-slot",
                    "duplicate",
                    "rights",
                ):
                    wire = selection._child_wire
                    phase = (
                        loader._CONFIRMED
                        if mode == "wrong-phase"
                        else loader._INSTALLED
                    )
                    frame = selection._frame(
                        phase, pid, start + (mode == "wrong-stamp")
                    )
                    if mode in ("wrong-boot", "wrong-slot"):
                        offset = 4 if mode == "wrong-boot" else 20
                        frame = (
                            frame[:offset]
                            + bytes([frame[offset] ^ 1])
                            + frame[offset + 1 :]
                        )
                    if mode == "duplicate":
                        assert wire.send(frame) == len(frame)
                    if mode == "rights":
                        rights = (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            struct.pack("=i", answer),
                        )
                        assert wire.sendmsg([frame], [rights]) == len(frame)
                        wire.shutdown(socket.SHUT_WR)
                    else:
                        loader._send_install_frame(
                            wire, frame, selection._issuer_pidfd, monotonic() + 5
                        )
                    assert select.select([wire], [], [], 5)[0]
                    assert wire.recv(1) == b""
                    os.write(answer, b"R")
                else:
                    with assertions.assertRaises(_ERROR):
                        child_exchange(task, pid, start)
                    with assertions.assertRaises(_ERROR):
                        child_exchange(task, pid, start)
                    os.write(answer, b"R")
                assert _recv(command, 1) == b"X"

        pid, pidfd, command, answer = _fork_parked(
            files, child, stop=mode != "not-stopped"
        )
        start = loader._task_start(loader._task_at(files, proc, pid), pid)
        if mode in ("stale", "not-stopped"):
            with assertions.assertRaises(_ERROR):
                selection.select(
                    pidfd, start + (mode == "stale"), baseline, deadline=cutoff
                )
            with assertions.assertRaises(_ERROR):
                selection.select(pidfd, start, baseline, deadline=cutoff)
            os.write(command, b"R")
            if mode == "stale":
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            assert _recv(answer, 1) == b"R"
            return "refused"
        if mode == "wrong-peer":

            def impostor(command, answer):
                assert _recv(command, 1) == b"I"
                selection._issuer_wire.close()
                loader._send_install_frame(
                    selection._child_wire,
                    selection._frame(loader._INSTALLED, pid, start),
                    selection._issuer_pidfd,
                    cutoff,
                )
                os.write(answer, b"S")
                assert _recv(command, 1) == b"X"

            _, wrong_fd, wrong_command, wrong_answer = _fork_parked(files, impostor)
            selection.select(pidfd, start, baseline, deadline=cutoff)
            os.write(wrong_command, b"I")
            signal.pidfd_send_signal(wrong_fd, signal.SIGCONT)
            assert _recv(wrong_answer, 1) == b"S"
            with (
                assertions.assertRaises(_ERROR),
                patch.object(oci, "verify_parked_status") as readback,
            ):
                scope.confirm_installation(deadline=cutoff)
            readback.assert_not_called()
            os.write(wrong_command, b"X")
            os.write(command, b"Q")
            signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            return "refused"
        other_pid, other_pidfd, other_command, other_answer = _fork_parked(files, child)
        selection.select(pidfd, start, baseline, deadline=cutoff)
        other_start = loader._task_start(
            loader._task_at(files, proc, other_pid), other_pid
        )
        with assertions.assertRaises(_ERROR):
            selection.select(other_pidfd, other_start, baseline, deadline=cutoff)
        os.write(other_command, b"R")
        signal.pidfd_send_signal(other_pidfd, signal.SIGCONT)
        assert _recv(other_answer, 1) == b"R"
        if mode == "revoked":
            selection.revoke()
            os.write(command, b"R")
            signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            assert _recv(answer, 1) == b"R"
            return "refused"
        if mode == "timeout":
            scope._deadline = monotonic() + 0.15
            with assertions.assertRaises(_ERROR):
                scope.confirm_installation(deadline=cutoff)
            assert monotonic() < cutoff - 1
            os.write(command, b"Q")
            signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            return "refused"
        if mode == "wrong-reply":
            os.write(command, b"I")
            signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            watch, task, _, _, stamp = selection._selected
            sender = selection._sender(task, pid, start, pid, watch, stamp)
            frame = selection._frame(loader._INSTALLED, pid, start)
            loader._receive_install_frame(
                selection._issuer_wire, frame, watch, stamp, sender, cutoff
            )
            # Even an exact issuer may not replay the child's phase as a reply.
            loader._send_install_frame(selection._issuer_wire, frame, watch, cutoff)
            assert _recv(answer, 1) == b"R"
            os.write(command, b"X")
            return "refused"
        # The synthetic worker can start with a container-imposed filter;
        # only adjust the count oracle, never the production scope's floor.
        verify = oci.verify_parked_status
        scope._speculation_after = (
            (speculation[0], -1) if mode == "wrong-speculation" else speculation
        )
        os.write(command, b"I")
        signal.pidfd_send_signal(pidfd, signal.SIGCONT)
        with patch.object(
            oci,
            "verify_parked_status",
            side_effect=lambda status, **_: verify(status, inherited_filters=baseline),
        ):
            if mode == "acknowledge":
                assert scope.confirm_installation(deadline=monotonic() + 5) is None
            elif mode == "interrupted-reply":
                wire = selection._issuer_wire
                confirmed = selection._frame(loader._CONFIRMED, pid, start)

                def interrupt_after_enqueue(frame, flags):
                    sent = wire.send(frame, flags)
                    if frame == confirmed:
                        raise KeyboardInterrupt
                    return sent

                with (
                    patch.object(
                        selection,
                        "_issuer_wire",
                        SimpleNamespace(
                            fileno=wire.fileno,
                            recvmsg=wire.recvmsg,
                            send=interrupt_after_enqueue,
                            shutdown=wire.shutdown,
                            close=wire.close,
                        ),
                    ),
                    assertions.assertRaises(KeyboardInterrupt),
                ):
                    scope.confirm_installation(deadline=monotonic() + 5)
                assert (
                    os.pread(selection._record, 1, loader._CHILD_RECORD.size)
                    == loader._WITHDRAWN
                )
            elif mode == "uncommitted-reply":
                with patch.object(
                    selection,
                    "finish_confirmation",
                    lambda *, deadline: selection._issuer_wire.close(),
                ):
                    scope.confirm_installation(deadline=monotonic() + 5)
                assert (
                    os.pread(selection._record, 1, loader._CHILD_RECORD.size)
                    == loader._PUBLISHED
                )
            else:
                with assertions.assertRaises(_ERROR):
                    scope.confirm_installation(deadline=monotonic() + 5)
        with assertions.assertRaises(_ERROR):
            scope.confirm_installation(deadline=monotonic() + 5)
        assert _recv(answer, 1) == (b"A" if mode == "acknowledge" else b"R")
        os.write(command, b"X")
        return "confirmed" if mode == "acknowledge" else "refused"


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "x86_64", "Linux amd64 seccomp"
)
class ContainedOCIProcessTests(unittest.TestCase):
    def _probe(self, *argv):
        if argv[0] == "selection":
            _require_pidfs_messages(self)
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
        if result == "unsupported-speculation":
            self.skipTest(
                "this host kernel reports ambiguous or unsupported speculation status"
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

    def test_interrupted_reply_cannot_be_confirmed_by_queued_oci2_and_close(self):
        self.assertEqual(self._probe("selection", "interrupted-reply"), "refused")

    def test_queued_reply_and_eof_do_not_substitute_for_issuer_commit(self):
        self.assertEqual(self._probe("selection", "uncommitted-reply"), "refused")

    def test_issuer_requires_correlated_ack_and_independent_filter_readback(self):
        for mode in (
            "wrong-boot",
            "wrong-stamp",
            "wrong-phase",
            "wrong-slot",
            "duplicate",
            "rights",
            "wrong-peer",
            "wrong-reply",
            "timeout",
            "no-install",
            "wrong-speculation",
        ):
            with self.subTest(mode=mode):
                self.assertEqual(self._probe("selection", mode), "refused")

    def test_stale_generation_and_revocation_refuse_selection(self):
        for mode in ("stale", "revoked", "not-stopped"):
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
