"""Real sd-bus messages against a private synthetic Mutter peer."""

import os
from pathlib import Path
import resource
import selectors
import shlex
import shutil
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
import unittest

from tools.studio_installed_fixture import original_live_capture as live


_ROOT = Path(__file__).resolve().parents[1]
_FIXTURE = _ROOT / "tools" / "studio_installed_fixture"
_FULL = ("CreateSession", "RecordArea", "Start", "Stop")


def _terminate(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate(timeout=3)


def _line(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=3):
            raise AssertionError("private D-Bus fixture timed out")
        return process.stdout.readline().decode("ascii").rstrip("\n")


def _no_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class MutterRecordAreaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which("cc")
        pkg_config = shutil.which("pkg-config")
        daemon = shutil.which("dbus-daemon")
        if not (cc and pkg_config and daemon):
            raise unittest.SkipTest("needs cc, pkg-config and dbus-daemon")
        flags = subprocess.run(
            [pkg_config, "--cflags", "--libs", "libsystemd"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if flags.returncode:
            raise unittest.SkipTest("needs libsystemd development headers")

        temp_dir = TemporaryDirectory(prefix="studio-record-area-")
        cls.addClassCleanup(temp_dir.cleanup)
        temp = temp_dir.name
        cls.helper = str(Path(temp) / "peer")
        cls.snapshot_helper = Path(temp) / "snapshot"
        subprocess.run(
            [
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{_FIXTURE}",
                str(_ROOT / "tests" / "studio_mutter_record_area_peer.c"),
                str(_FIXTURE / "mutter_record_area.c"),
                *shlex.split(flags.stdout),
                "-o",
                cls.helper,
            ],
            check=True,
            timeout=30,
        )
        subprocess.run(
            [
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{_FIXTURE}",
                str(_ROOT / "tests" / "studio_area_snapshot_peer.c"),
                str(_FIXTURE / "studio_area_snapshot.c"),
                *shlex.split(flags.stdout),
                "-o",
                str(cls.snapshot_helper),
            ],
            check=True,
            timeout=30,
        )
        config = Path(temp) / "bus.conf"
        config.write_text(
            f"<busconfig><type>session</type><listen>unix:path={temp}/bus</listen>"
            '<auth>EXTERNAL</auth><apparmor mode="disabled"/>'
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*"/><allow receive_sender="*"/>'
            "</policy></busconfig>",
            encoding="ascii",
        )
        bus = subprocess.Popen(
            [daemon, "--nofork", f"--config-file={config}", "--print-address=1"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            bufsize=0,
        )
        cls.addClassCleanup(_terminate, bus)
        cls.address = _line(bus)
        if not cls.address.startswith(f"unix:path={temp}/bus,"):
            raise AssertionError("private D-Bus fixture did not start")

    def test_exact_calls_same_sender_and_readback(self):
        self._case("exact", ("Get", *_FULL, *_FULL, "disconnected"))

    def test_frame_loan_requires_mutter_and_pipewire_retirement(self):
        subprocess.run(
            [self.snapshot_helper], check=True, timeout=5, preexec_fn=_no_core
        )

    def test_worker_fd_requires_strict_eof_and_exact_zero_exit(self):
        helper = self.snapshot_helper.parent / "frame-peer"
        subprocess.run(
            [
                "cc",
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-x",
                "c",
                "-",
                "-o",
                str(helper),
            ],
            input=r"""
                #define _GNU_SOURCE
                #include <stdint.h>
                #include <string.h>
                #include <sys/mman.h>
                #include <sys/socket.h>
                #include <unistd.h>

                int main(void) {
                    char mode;
                    if (recv(0, &mode, 1, 0) != 1) return 3;
                    int fd = memfd_create("synthetic-frame", MFD_CLOEXEC);
                    if (fd < 0 || write(fd, "crop", 4) != 4) return 3;
                    uint32_t body[] = {2, 42};
                    struct iovec iov = {body, sizeof(body)};
                    union {
                        struct cmsghdr aligned;
                        unsigned char bytes[CMSG_SPACE(sizeof(fd))];
                    } control = {0};
                    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
                    struct cmsghdr *right = CMSG_FIRSTHDR(&msg);
                    right->cmsg_level = SOL_SOCKET;
                    right->cmsg_type = SCM_RIGHTS;
                    right->cmsg_len = CMSG_LEN(sizeof(fd));
                    memcpy(CMSG_DATA(right), &fd, sizeof(fd));
                    if (sendmsg(0, &msg, 0) != sizeof(body)) return 3;
                    if (mode == 'e' && send(0, "", 0, 0) != 0) return 3;
                    return mode == 'x' ? 1 : 0;
                }
            """,
            text=True,
            check=True,
            timeout=15,
        )
        with helper.open("rb") as binary:
            serial, fd = live._run_worker(
                binary.fileno(),
                b"p",
                (binary.fileno(),),
                kind=2,
                deadline=monotonic() + 2,
            )
            try:
                self.assertEqual(serial, 42)
                self.assertFalse(os.get_inheritable(fd))
                self.assertEqual(os.pread(fd, 4, 0), b"crop")
            finally:
                os.close(fd)
            for byte in (b"e", b"x"):
                with (
                    self.subTest(byte=byte),
                    self.assertRaises(live.area.AreaUnverified),
                ):
                    live._run_worker(
                        binary.fileno(),
                        byte,
                        (binary.fileno(),),
                        kind=2,
                        deadline=monotonic() + 2,
                    )

    def test_worker_probe_is_read_only_and_checks_exact_stage_and_bus_owner(self):
        flags = subprocess.run(
            ["pkg-config", "--cflags", "--libs", "libsystemd", "libpipewire-0.3"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if flags.returncode:
            self.skipTest("needs PipeWire and SPA development headers")
        helper = self.snapshot_helper.parent / "original-worker"
        subprocess.run(
            [
                "cc",
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                *(
                    str(_FIXTURE / name)
                    for name in (
                        "original_area_worker.c",
                        "studio_area_snapshot.c",
                        "mutter_record_area.c",
                        "pipewire_area_consumer.c",
                    )
                ),
                *shlex.split(flags.stdout),
                "-o",
                str(helper),
            ],
            check=True,
            timeout=30,
        )
        for case, pid_offset, width, allowed in (
            ("stage-exact", 0, 1280, True),
            ("stage-exact", 0, 1024, False),
            ("stage-exact", 1, 1280, False),
            ("stage-scaled", 0, 1280, False),
            ("stage-rebound", 0, 1280, False),
        ):
            with self.subTest(case=case, pid_offset=pid_offset, width=width):
                peer = subprocess.Popen(
                    [self.helper, "peer", self.address, case],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    bufsize=0,
                    preexec_fn=_no_core,
                )
                try:
                    self.assertTrue(_line(peer).startswith(":"))
                    pidfd = os.pidfd_open(peer.pid)
                    try:
                        with (
                            helper.open("rb") as binary,
                            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bus,
                        ):
                            bus.settimeout(2)
                            path = self.address.split(",", 1)[0].removeprefix(
                                "unix:path="
                            )
                            bus.connect(path)
                            now = monotonic()
                            packet = live._REQUEST.pack(
                                int((now + 2) * 1e6),
                                int((now + 2.5) * 1e6),
                                width,
                                800,
                                0,
                                0,
                                0,
                                0,
                                0,
                                peer.pid + pid_offset,
                                os.getuid(),
                                os.getgid(),
                            )

                            def probe():
                                return live._run_worker(
                                    binary.fileno(),
                                    packet,
                                    (bus.fileno(), pidfd),
                                    kind=1,
                                    deadline=now + 3,
                                )

                            if allowed:
                                self.assertEqual(probe(), (42, None))
                                self.assertEqual(_line(peer), "GetCurrentState")
                            else:
                                with self.assertRaises(live.area.AreaUnverified):
                                    probe()
                    finally:
                        os.close(pidfd)
                finally:
                    _terminate(peer)

    def test_checked_owner_and_version_before_creation(self):
        self._case("owner", ())
        for case in ("version", "version-type"):
            with self.subTest(case=case):
                self._case(case, ("Get", "disconnected"))

    def test_start_refusals_and_partial_cleanup(self):
        cases = {
            "create-path": _FULL[:1],
            "create-timeout": _FULL[:1],
            "record-path": (*_FULL[:2], "Stop"),
            "record-error": (*_FULL[:2], "Stop"),
            "early-node": _FULL,
            "early-close": _FULL[:3],
            "wrong-sender": _FULL,
            "wrong-path": _FULL,
            "broadcast": _FULL,
            "node-type": _FULL,
            "node-zero": _FULL,
            "duplicate": _FULL,
            "start-error": _FULL,
            "replaced": _FULL,
        }
        for case, calls in cases.items():
            with self.subTest(case=case):
                self._case(case, ("Get", *calls, "disconnected"))

    def test_stop_ack_and_only_exact_positive_close(self):
        for case in (
            "no-close",
            "close-sender",
            "close-path",
            "close-type",
            "stop-reply",
        ):
            with self.subTest(case=case):
                self._case(case, ("Get", *_FULL, "disconnected"))

    def _case(self, case, expected):
        peer = subprocess.Popen(
            [self.helper, "peer", self.address, case],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            bufsize=0,
            preexec_fn=_no_core,
        )
        try:
            owner, intruder = _line(peer).split()
            self.assertTrue(owner.startswith(":"))
            client = subprocess.run(
                [
                    self.helper,
                    "client",
                    self.address,
                    case,
                    intruder if case == "owner" else owner,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4,
                preexec_fn=_no_core,
            )
            self.assertEqual(client.returncode, 0, client.stderr)
            self.assertEqual(client.stdout, "")
            self.assertEqual(tuple(_line(peer) for _ in expected), expected)
            self.assertIsNone(peer.poll())
            with selectors.DefaultSelector() as selector:
                selector.register(peer.stdout, selectors.EVENT_READ)
                self.assertFalse(selector.select(timeout=0))
        finally:
            _terminate(peer)
