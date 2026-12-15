"""Unit and local Linux ptrace tests for creation-time crun seccomp tracing."""

from contextlib import ExitStack
import ctypes
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import signal
import struct
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_studio_guest_crun_trace as trace
from oc_box import web_studio_guest_terminal_oci_load as loader


def _sample_record(**overrides):
    row = {
        "container_id": "a" * 64,
        "boot_id": "b" * 32,
        "init_pid": 4321,
        "init_start_ticks": 98765,
        "bundle": "/run/user/1000/containers/overlay-containers/"
        + "a" * 64
        + "/userdata",
        "cgroup": "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-"
        + "a" * 64
        + ".scope",
        "profile_sha256": "c" * 64,
        "filter_sha256": "d" * 64,
        "kernel_image_sha256": loader._KERNEL_IMAGE_SHA256,
        "successful": [1, 4, 0],
        "preceding_rejection": None,
        "native_digests": list(loader._NATIVE_DIGESTS),
        "active_lsms": ["capability", "yama", "apparmor"],
        "crun_reexec_route": "readonly_bind",
    }
    row.update(overrides)
    return row


class CrunTraceUnitTests(unittest.TestCase):
    def test_private_vma_check_accepts_private_anon_and_refuses_shared_or_writable_file(
        self,
    ):
        raw_maps = (
            b"555555600000-555555621000 rw-p 00000000 00:00 0                          [heap]\n"
            b"7f0000100000-7f0000104000 r--p 00000000 fd:01 12345                      /usr/bin/crun\n"
            b"7f0000200000-7f0000204000 rw-s 00000000 00:01 99999                      /dev/shm/shared\n"
            b"7f0000300000-7f0000304000 rw-p 00000000 fd:01 55555                      /tmp/writable-file\n"
            b"7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]\n"
        )
        rows = trace._parse_maps(raw_maps)
        trace._verify_private_range(rows, 0x555555601000, 9320)
        trace._verify_private_range(rows, 0x7F0000100000, 16)
        trace._verify_private_range(rows, 0x7FFD00010000, 16)
        for bad_addr, bad_len, expected in (
            (0x7F0000200000, 16, "filter_memory_not_private"),
            (0x7F0000300000, 16, "filter_memory_writable_file_map"),
            (0x555555620FF8, 32, "filter_memory_unmapped"),
            (0x100, 16, "invalid_filter_pointer"),
        ):
            with self.subTest(addr=hex(bad_addr)):
                with self.assertRaises(trace.CrunTraceError) as err:
                    trace._verify_private_range(rows, bad_addr, bad_len)
                self.assertEqual(err.exception.reason, expected)

    def test_expected_host_root_uid_handles_mapped_and_unmapped_rootless_namespaces(
        self,
    ):
        with patch.object(
            trace, "_proc_bytes", side_effect=[b"         0          0 4294967295\n"]
        ):
            self.assertEqual(trace._expected_host_root_uid(), 0)
        with patch.object(
            trace,
            "_proc_bytes",
            side_effect=[
                b"         0       1000          1\n         1     100000      65536\n",
                b"65534\n",
            ],
        ):
            self.assertEqual(trace._expected_host_root_uid(), 65534)

    def test_parse_measurement_validates_direct_and_fallback_install_calls(self):
        direct = json.dumps(_sample_record()).encode("ascii")
        measured = trace.parse_measurement(direct, expected_container_id="a" * 64)
        self.assertIsInstance(measured, loader.MeasuredCrunRuntime)
        self.assertEqual(
            measured.installed_filter.successful, loader.CrunSeccompCall(1, 4, 0)
        )
        self.assertIsNone(measured.installed_filter.preceding_rejection)

        fallback = json.dumps(
            _sample_record(
                successful=[1, 0, 0],
                preceding_rejection=[1, 4, -errno.EINVAL],
                crun_reexec_route="sealed_memfd",
            )
        ).encode("ascii")
        measured_fb = trace.parse_measurement(fallback, expected_container_id="a" * 64)
        self.assertEqual(
            measured_fb.installed_filter.successful, loader.CrunSeccompCall(1, 0, 0)
        )
        self.assertEqual(
            measured_fb.installed_filter.preceding_rejection,
            loader.CrunSeccompCall(1, 4, -errno.EINVAL),
        )

    def test_parse_measurement_refuses_tampered_fields_or_wrong_container(self):
        base = _sample_record()
        for label, bad in (
            ("wrong_cid", base | {"container_id": "f" * 64}),
            ("bad_route", base | {"crun_reexec_route": "ambient"}),
            ("bad_flags", base | {"successful": [1, 2, 0]}),
            ("bad_kernel", base | {"kernel_image_sha256": "0" * 64}),
            ("bad_digest", base | {"native_digests": ["0" * 64] * 4}),
            ("extra_key", base | {"extra": True}),
            ("bad_lsm", base | {"active_lsms": ["capability", "selinux"]}),
        ):
            with self.subTest(label=label):
                raw = json.dumps(bad).encode("ascii")
                with self.assertRaises(trace.CrunTraceError):
                    trace.parse_measurement(raw, expected_container_id="a" * 64)

    def test_extract_filter_calls_enforces_writer_exclusion_and_fallback_order(self):
        obs = trace._Observer("a" * 64, "/usr/bin/podman", deadline=monotonic() + 5)
        obs.filters = [
            {
                "operation": 1,
                "flags": 4,
                "matching_return_zero": False,
                "kernel_is_error": True,
                "raw_return": -errno.EINVAL,
                "filter_sha256": "d" * 64,
                "writer_excluded": True,
            },
            {
                "operation": 1,
                "flags": 0,
                "matching_return_zero": True,
                "kernel_is_error": False,
                "raw_return": 0,
                "filter_sha256": "d" * 64,
                "writer_excluded": True,
            },
        ]
        sha, ok, prior = trace._extract_filter_calls(obs, {"filter_rows": [0, 1]})
        self.assertEqual(sha, "d" * 64)
        self.assertEqual(ok, (1, 0, 0))
        self.assertEqual(prior, (1, 4, -errno.EINVAL))

        obs.filters[1]["writer_excluded"] = False
        with self.assertRaises(trace.CrunTraceError):
            trace._extract_filter_calls(obs, {"filter_rows": [0, 1]})

    def test_real_linux_ptrace_reads_private_vma_and_rejects_shared_vma(self):
        lib = trace._libc()
        obs = trace._Observer("a" * 64, "/usr/bin/podman", deadline=monotonic() + 5)
        # Allocate one private buffer and one shared mmap in a forked child,
        # stop it, seize with ptrace, and verify our live VMA + PEEKDATA check.
        r_pipe, w_pipe = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            os.close(r_pipe)
            priv = ctypes.create_string_buffer(b"STUDIO_PRIV_TEST")
            shared = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED | mmap.MAP_ANONYMOUS)
            shared[:16] = b"STUDIO_SHRD_TEST"
            shared_addr = ctypes.addressof(ctypes.c_char.from_buffer(shared))
            priv_addr = ctypes.addressof(priv)
            os.write(w_pipe, f"{priv_addr} {shared_addr}\n".encode("ascii"))
            os.close(w_pipe)
            os.kill(os.getpid(), signal.SIGSTOP)
            os._exit(0)
        os.close(w_pipe)
        try:
            line = os.read(r_pipe, 128).decode("ascii").strip()
            priv_addr, shared_addr = (int(x) for x in line.split())
            _, status = os.waitpid(pid, os.WUNTRACED)
            self.assertTrue(os.WIFSTOPPED(status))
            try:
                trace._ptrace(lib, trace._SEIZE, pid, 0, 0)
            except trace.CrunTraceError:
                self.skipTest("ptrace unavailable in this environment")
            try:
                rows = trace._parse_maps(
                    trace._proc_bytes(f"/proc/{pid}/maps", trace._MAX_MAPS_BYTES)
                )
                trace._verify_private_range(rows, priv_addr, 16)
                self.assertEqual(obs._peek(pid, priv_addr, 16), b"STUDIO_PRIV_TEST")
                with self.assertRaises(trace.CrunTraceError) as err:
                    trace._verify_private_range(rows, shared_addr, 16)
                self.assertEqual(err.exception.reason, "filter_memory_not_private")
            finally:
                trace._ptrace(lib, trace._DETACH, pid, 0, 0)
        finally:
            os.close(r_pipe)
            os.kill(pid, signal.SIGCONT)
            os.waitpid(pid, 0)

    def test_trace_passive_start_invokes_pinned_engine_unshare_and_validates(self):
        with ExitStack() as stack:
            raw_json = json.dumps(_sample_record()).encode("ascii") + b"\n"
            box = SimpleNamespace(
                run=Mock(return_value=SimpleNamespace(returncode=0, stdout=raw_json))
            )
            with patch.object(os, "readlink", return_value="/usr/bin/podman"):
                measured = trace.trace_passive_start(
                    box,
                    exact_prefix=(f"/proc/{os.getpid()}/fd/9", "--remote=false"),
                    env={"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": "/run/user/1000"},
                    container_id="a" * 64,
                    crun_root="/run/user/1000/crun",
                    deadline=monotonic() + 10,
                )
            self.assertEqual(measured.container_id, "a" * 64)
            argv = box.run.call_args.args[0]
            self.assertEqual(
                argv[:4],
                [
                    f"/proc/{os.getpid()}/fd/9",
                    "--remote=false",
                    "unshare",
                    trace.sys.executable,
                ],
            )
            self.assertEqual(argv[4:7], ["-I", "-S", "-B"])


if __name__ == "__main__":
    unittest.main()
