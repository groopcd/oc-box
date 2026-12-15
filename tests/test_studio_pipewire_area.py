"""Native consumer checks against isolated PipeWire and synthetic pixels."""

import os
from pathlib import Path
import resource
import shlex
import shutil
import signal
import stat
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest


_ROOT = Path(__file__).resolve().parents[1]
_FIXTURE = _ROOT / "tools" / "studio_installed_fixture"
_SERVER = """
context.properties = { core.daemon = true core.name = studio-area-test }
context.spa-libs = { support.* = support/libspa-support }
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-access args = { access.legacy = true } }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-adapter }
]
"""
_CLIENT = """
context.spa-libs = { support.* = support/libspa-support }
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-adapter }
]
"""


def _stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _no_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class PipeWireAreaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which("cc")
        pkg_config = shutil.which("pkg-config")
        pipewire = shutil.which("pipewire")
        if not (cc and pkg_config and pipewire):
            raise unittest.SkipTest("needs cc, pkg-config and PipeWire")
        flags = subprocess.run(
            [pkg_config, "--cflags", "--libs", "libpipewire-0.3"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if flags.returncode:
            raise unittest.SkipTest("needs PipeWire and SPA development headers")
        temp_dir = TemporaryDirectory(prefix="studio-pipewire-")
        cls.addClassCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        cls.helper = root / "peer"
        subprocess.run(
            [
                cc,
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{_FIXTURE}",
                str(_ROOT / "tests" / "studio_pipewire_area_peer.c"),
                str(_FIXTURE / "pipewire_area_consumer.c"),
                *shlex.split(flags.stdout),
                "-o",
                str(cls.helper),
            ],
            check=True,
            timeout=30,
        )
        (root / "pipewire.conf").write_text(_SERVER, encoding="ascii")
        (root / "client.conf").write_text(_CLIENT, encoding="ascii")
        cls.env = {
            name: os.environ[name]
            for name in ("LD_LIBRARY_PATH", "PIPEWIRE_MODULE_DIR", "SPA_PLUGIN_DIR")
            if name in os.environ
        }
        cls.env.update(
            HOME=str(root),
            XDG_RUNTIME_DIR=str(root),
            PIPEWIRE_CONFIG_DIR=str(root),
            PIPEWIRE_RUNTIME_DIR=str(root),
            PIPEWIRE_DEBUG="0",
        )
        cls.socket = root / "studio-area-test"
        daemon = subprocess.Popen(
            [pipewire],
            env=cls.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=_no_core,
        )
        cls.addClassCleanup(_stop, daemon)
        until = monotonic() + 3
        while monotonic() < until and daemon.poll() is None:
            if cls.socket.exists() and stat.S_ISSOCK(cls.socket.stat().st_mode):
                return
            sleep(0.01)
        raise AssertionError("private synthetic PipeWire did not start")

    def test_capture_and_separate_retirement(self):
        for case in ("exact", "single", "linger"):
            with self.subTest(case=case):
                self._case(case)

    def test_refusals(self):
        for case in (
            "credential",
            "stale",
            "linked",
            "transient-link",
            "size",
            "modifier",
            "stride",
            "short",
            "unsealed",
        ):
            with self.subTest(case=case):
                self._case(case)

    def _case(self, case):
        with subprocess.Popen(
            [str(self.helper), str(self.socket), case],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_no_core,
        ) as process:
            try:
                out, err = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=2)
                raise
        self.assertEqual(process.returncode, 0, err.decode(errors="replace"))
        self.assertEqual(out, b"")
