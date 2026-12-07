from contextlib import contextmanager, ExitStack
from hashlib import sha256
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from tools.studio_installed_fixture import stock_browser, stock_window


_OWNED_POPEN = subprocess.Popen
_MANAGER = "http://manager." + "a" * 32 + ".localhost:8080/studio"
_PYTHON = Path(sys.executable).resolve()
_EXIT = (
    "import os, signal, sys\n"
    "os.read(0, 1)\n"
    "code = int(sys.argv[1])\n"
    "if code < 0: os.kill(os.getpid(), -code)\n"
    "os._exit(code)\n"
)
_EXEC = "import os,sys; os.read(0,1); os.execv(sys.argv[1], sys.argv[1:])"


def _deadline():
    return monotonic() + 3


def _desktop(**changes):
    runtime = f"/run/user/{os.getuid()}"
    return {
        "XDG_RUNTIME_DIR": runtime,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        "WAYLAND_DISPLAY": "wayland-0",
        "XDG_SESSION_TYPE": "wayland",
        "XDG_CURRENT_DESKTOP": "GNOME",
        **changes,
    }


class StockBrowserSelectionTests(unittest.TestCase):
    def test_only_direct_brave_and_exact_debian_firefox_launcher_are_selectable(self):
        firefox, binary = stock_window._DEBIAN_FIREFOX_LAUNCH
        for browser, path, digest in (
            ("brave", stock_browser._BRAVE_ELF.with_name("brave-browser"), "1" * 64),
            ("brave", stock_browser._BRAVE_ELF, "not-a-digest"),
            ("firefox", binary[0], binary[1]),
            ("firefox", firefox[0], "1" * 64),
            ("chromium", stock_browser._BRAVE_ELF, "1" * 64),
        ):
            with (
                self.subTest(browser=browser, path=path),
                self.assertRaisesRegex(
                    stock_browser.BrowserUnverified,
                    "stock-browser-selection-unverified",
                ),
            ):
                stock_browser.StockBrowser(
                    browser, path, executable_sha256=digest, home=Path("/"), desktop={}
                )

    def test_environment_refuses_urls_profile_overrides_and_remote_selectors(self):
        with TemporaryDirectory() as work:
            for changes in (
                {"DISPLAY": "remote.example:0"},
                {"WAYLAND_DISPLAY": _MANAGER},
                {"DBUS_SESSION_BUS_ADDRESS": "tcp:host=localhost,port=42"},
                {"XAUTHORITY": "/tmp/other-seat"},
                {"XDG_CURRENT_DESKTOP": _MANAGER},
                {"XDG_CONFIG_HOME": "/tmp/another-profile"},
                {"LD_PRELOAD": "/tmp/library.so"},
                {"INVITATION": _MANAGER + "#token"},
            ):
                with (
                    self.subTest(changes=changes),
                    self.assertRaisesRegex(
                        stock_browser.BrowserUnverified,
                        "stock-browser-environment-unverified",
                    ),
                ):
                    stock_browser._environment(
                        Path(work).resolve(), _desktop(**changes)
                    )

    def test_preflight_checks_both_exact_launch_paths_and_firefox_runtime_bytes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            brave, launcher, runtime = (
                root / name for name in ("brave", "firefox", "firefox-bin")
            )
            for path in (brave, launcher, runtime):
                path.write_bytes(b"\x7fELF" + path.name.encode("ascii"))
                path.chmod(0o755)

            def review(path):
                return path, sha256(path.read_bytes()).hexdigest()

            inputs = {"brave": review(brave), "firefox": review(launcher)}
            with (
                patch.object(stock_browser, "_BRAVE_ELF", brave),
                patch.object(
                    stock_window,
                    "_DEBIAN_FIREFOX_LAUNCH",
                    (review(launcher), review(runtime)),
                ),
                patch.object(stock_window, "_safe_system_file"),
            ):
                stock_browser.verify_reviewed_inputs(inputs, deadline=_deadline())
                for other in (
                    {"brave": review(launcher), "firefox": review(launcher)},
                    {"brave": review(brave), "firefox": review(runtime)},
                    {"brave": review(brave), "firefox": (launcher, "a" * 64)},
                ):
                    with (
                        self.subTest(other=other),
                        self.assertRaisesRegex(
                            stock_browser.BrowserUnverified, "selection-unverified"
                        ),
                    ):
                        stock_browser.verify_reviewed_inputs(
                            other, deadline=_deadline()
                        )
                runtime.write_bytes(b"\x7fELFdifferent")
                with self.assertRaisesRegex(
                    stock_browser.BrowserUnverified, "file-unverified"
                ):
                    stock_browser.verify_reviewed_inputs(inputs, deadline=_deadline())


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Linux pidfd wait required",
)
class StockBrowserCustodyTests(unittest.TestCase):
    @contextmanager
    def synthetic(
        self, browser_name="brave", *, code=0, wrong_image=False, digest=None
    ):
        """Check production launch requests against inert ELF stand-ins.

        The test substitutes only the child command and streams. The kernel
        supplies the real executable identities, never-reused pidfd, and wait
        status; no desktop, browser package or listener is opened.
        """
        with TemporaryDirectory() as work, ExitStack() as stack:
            home = Path(work).resolve()
            entry = home / "entry"
            binary = home / "binary" if browser_name == "firefox" else entry
            for path in {entry, binary}:
                shutil.copyfile(_PYTHON, path)
                path.chmod(0o700)
            actual_sha = sha256(entry.read_bytes()).hexdigest()
            stack.enter_context(patch.object(stock_browser, "_driver_process"))
            stack.enter_context(patch.object(stock_browser, "_BRAVE_ELF", entry))
            stack.enter_context(patch.object(stock_window, "_safe_system_file"))
            stack.enter_context(
                patch.object(
                    stock_window,
                    "_DEBIAN_FIREFOX_LAUNCH",
                    ((entry, actual_sha), (binary, actual_sha)),
                )
            )
            stack.enter_context(
                patch.object(stock_window, "_LAUNCH_BYTES", entry.stat().st_size)
            )
            browser = stock_browser.StockBrowser(
                browser_name,
                entry,
                executable_sha256=actual_sha if digest is None else digest,
                home=home,
                desktop=_desktop(),
            )
            processes = []

            def launch(argv, **kwargs):
                self.assertEqual(argv, [str(entry)])
                self.assertEqual(kwargs["cwd"], home)
                self.assertEqual(
                    kwargs["env"],
                    stock_browser._environment(home, _desktop()),
                )
                self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
                self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                self.assertTrue(kwargs["close_fds"])
                self.assertNotIn("pass_fds", kwargs)
                child = [
                    str(_PYTHON if wrong_image else binary),
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _EXIT,
                    str(code),
                ]
                if browser_name == "firefox":
                    child = [str(entry), "-I", "-S", "-B", "-c", _EXEC, *child]
                kwargs["stdin"] = subprocess.PIPE
                process = _OWNED_POPEN(child, **kwargs)
                processes.append(process)
                return process

            spawn = stack.enter_context(
                patch.object(stock_browser.subprocess, "Popen", side_effect=launch)
            )
            try:
                yield browser, spawn, processes, entry, binary
            finally:
                # Only test-owned stand-ins; the production component never
                # directs a process to exit and never discards unresolved custody.
                for process in processes:
                    process.stdin.close()
                    if process.returncode is None:
                        process.wait(timeout=3)
                if browser._pidfd is not None:
                    os.close(browser._pidfd)
                browser._files.close()

    def release(self, process):
        process.stdin.write(b"x")
        process.stdin.flush()

    def kernel_peek(self, pidfd):
        return os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_original_popen_handoff_and_reap_for_both_stock_shapes(self):
        for browser_name in ("brave", "firefox"):
            with (
                self.subTest(browser=browser_name),
                self.synthetic(browser_name) as (
                    browser,
                    spawn,
                    processes,
                    entry,
                    binary,
                ),
            ):
                if browser_name == "firefox":
                    # The child cannot exec the runtime until the custody code
                    # has seen the pending launcher at least once.
                    def exec_after_peek(delay):
                        if launcher_peeks:
                            sleep(delay)
                        else:
                            launcher_peeks.append(processes[0].pid)
                            self.assertEqual(
                                (
                                    Path("/proc") / str(processes[0].pid) / "exe"
                                ).resolve(),
                                entry,
                            )
                            self.release(processes[0])

                    launcher_peeks = []
                    with patch.object(
                        stock_browser, "sleep", side_effect=exec_after_peek
                    ):
                        browser.start(deadline=_deadline())
                    self.assertEqual(launcher_peeks, [processes[0].pid])
                else:
                    browser.start(deadline=_deadline())
                spawn.assert_called_once()
                (process,) = processes
                marker = object()

                @contextmanager
                def bind(name, child, runtime, *, expected_url):
                    self.assertIs(child, process)
                    self.assertEqual(
                        (name, runtime, expected_url), (browser_name, binary, _MANAGER)
                    )
                    self.assertIsNone(self.kernel_peek(browser._pidfd))
                    self.assertIsNone(child.returncode)
                    yield marker

                with patch.object(stock_window, "bind_window", side_effect=bind):
                    with browser.bind_window(expected_url=_MANAGER) as binding:
                        self.assertIs(binding, marker)
                        self.assertEqual(browser.check_current(), process.pid)
                        with self.assertRaises(stock_browser.BrowserUnverified):
                            browser.arm_close(deadline=_deadline())
                        with self.assertRaises(stock_browser.BrowserUnverified):
                            browser.observe_exit(deadline=_deadline())

                pidfd = os.dup(browser._pidfd)
                try:
                    browser.arm_close(deadline=_deadline())
                    self.release(process)
                    self.assertEqual(
                        browser.observe_exit(deadline=_deadline()),
                        stock_browser.BrowserExit(0, True),
                    )
                    self.assertEqual(process.returncode, 0)
                    with self.assertRaises(ChildProcessError):
                        self.kernel_peek(pidfd)
                    self.assertIsNone(browser._pidfd)
                    for _, fd, _ in browser._pins:
                        with self.assertRaises(OSError):
                            os.fstat(fd)
                finally:
                    os.close(pidfd)

    def test_wrong_elf_and_wrong_digest_do_not_authorize_binding(self):
        with self.synthetic(digest="0" * 64) as (browser, spawn, _, _, _):
            with self.assertRaisesRegex(
                stock_browser.BrowserUnverified, "stock-browser-file-unverified"
            ):
                browser.start(deadline=_deadline())
            spawn.assert_not_called()
        with self.synthetic(wrong_image=True) as (browser, _, processes, _, _):
            with self.assertRaisesRegex(
                stock_browser.BrowserUnverified, "stock-browser-child-unverified"
            ):
                browser.start(deadline=_deadline())
            with self.assertRaises(stock_browser.BrowserUnverified):
                browser.arm_close(deadline=_deadline())
            self.release(processes[0])
            self.assertEqual(
                browser.observe_exit(deadline=_deadline()),
                stock_browser.BrowserExit(0, False),
            )

    def test_existing_tab_uses_owned_child_and_never_falls_back_after_refusal(self):
        with self.synthetic() as (browser, _, processes, _, binary):
            browser.start(deadline=_deadline())
            (process,) = processes
            expires = _deadline()

            def refuse(name, child, runtime, *, expected_url, deadline):
                self.assertIs(child, process)
                self.assertEqual(
                    (name, runtime, expected_url, deadline),
                    ("brave", binary, _MANAGER, expires),
                )
                self.assertIsNone(self.kernel_peek(browser._pidfd))
                raise stock_window.WindowUnverified("synthetic tab refusal")

            with patch.object(
                stock_window, "bind_existing_tab", side_effect=refuse
            ) as bind:
                with self.assertRaises(stock_window.WindowUnverified):
                    with browser.bind_existing_tab(
                        expected_url=_MANAGER, deadline=expires
                    ):
                        self.fail("Refused tab was handed off")
                with self.assertRaises(stock_browser.BrowserUnverified):
                    with browser.bind_existing_tab(
                        expected_url=_MANAGER, deadline=expires
                    ):
                        self.fail("Uncertain tab was retried")
                bind.assert_called_once()
            with self.assertRaises(stock_browser.BrowserUnverified):
                with browser.bind_window(expected_url=_MANAGER):
                    self.fail("Post-navigation fallback bypassed the tab refusal")

            browser.arm_close(deadline=_deadline())
            self.release(process)
            self.assertEqual(
                browser.observe_exit(deadline=_deadline()),
                stock_browser.BrowserExit(0, True),
            )

    def test_file_changes_keep_exact_reap_but_preclude_ordinary_exit(self):
        with self.synthetic() as (browser, _, processes, entry, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            info = entry.stat()
            os.utime(entry, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000))
            with self.assertRaisesRegex(
                stock_browser.BrowserUnverified, "stock-browser-files-changed"
            ):
                browser.check_current()
            self.release(processes[0])
            self.assertEqual(
                browser.observe_exit(deadline=_deadline()),
                stock_browser.BrowserExit(0, False),
            )

    def test_cleanup_only_reap_does_not_count_an_armed_normal_exit(self):
        with self.synthetic() as (browser, _, processes, _, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            self.release(processes[0])
            self.assertEqual(
                browser.observe_exit(deadline=_deadline(), cleanup_only=True),
                stock_browser.BrowserExit(0, False),
            )

    def test_interrupt_closing_reaped_pidfd_cannot_certify_browser_cleanup(self):
        with self.synthetic() as (browser, _, processes, _, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            self.release(processes[0])
            pidfd, close = browser._pidfd, os.close

            def interrupted(fd):
                if fd == pidfd:
                    raise KeyboardInterrupt
                close(fd)

            with (
                patch.object(os, "close", side_effect=interrupted),
                self.assertRaises(stock_browser.BrowserUnverified),
            ):
                browser.observe_exit(deadline=_deadline())
            self.assertEqual(processes[0].returncode, 0)
            self.assertTrue(browser._exit_cleanup_failed)
            self.assertEqual(browser._pidfd, pidfd)

    def test_signals_nonzero_and_unarmed_zero_are_only_reap_evidence(self):
        for code in (0, 13, -signal.SIGTERM):
            with (
                self.subTest(code=code),
                self.synthetic(code=code) as (browser, _, processes, _, _),
            ):
                browser.start(deadline=_deadline())
                if code:
                    browser.arm_close(deadline=_deadline())
                self.release(processes[0])
                self.assertEqual(
                    browser.observe_exit(deadline=_deadline()),
                    stock_browser.BrowserExit(code, False),
                )

    def test_timeout_keeps_custody_and_late_wait_cannot_restore_ordinary_exit(self):
        with self.synthetic() as (browser, _, processes, _, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            with self.assertRaisesRegex(
                stock_browser.BrowserUnverified, "stock-browser-exit-timeout"
            ):
                browser.observe_exit(deadline=monotonic() + 0.02)
            self.assertIsNone(self.kernel_peek(browser._pidfd))
            self.assertIsNone(processes[0].returncode)
            with self.assertRaises(stock_browser.BrowserUnverified):
                browser.arm_close(deadline=_deadline())
            self.release(processes[0])
            self.assertEqual(
                browser.observe_exit(deadline=_deadline()),
                stock_browser.BrowserExit(0, False),
            )
            with self.assertRaises(stock_browser.BrowserUnverified):
                browser.start(deadline=_deadline())

    def test_external_reap_cannot_be_mistaken_for_exit_zero(self):
        with self.synthetic() as (browser, _, processes, _, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            self.release(processes[0])
            deadline = _deadline()
            while monotonic() < deadline:
                status = os.waitid(os.P_PIDFD, browser._pidfd, os.WEXITED | os.WNOHANG)
                if status is not None:
                    break
                sleep(0.01)
            else:
                self.fail("Synthetic child exit unobserved")
            self.assertEqual(status.si_status, 0)
            self.assertIsNone(processes[0].returncode)
            with self.assertRaisesRegex(
                stock_browser.BrowserUnverified, "stock-browser-reap-unverified"
            ):
                browser.observe_exit(deadline=_deadline())
            self.assertIsNone(processes[0].returncode)

    def test_expired_close_window_does_not_certify_an_exact_late_reap(self):
        with self.synthetic() as (browser, _, processes, _, _):
            browser.start(deadline=_deadline())
            browser.arm_close(deadline=_deadline())
            # No real timeout or GUI is needed to exercise the boundary.
            with patch.object(
                stock_browser, "monotonic", side_effect=lambda: monotonic() + 10
            ):
                self.release(processes[0])
                self.assertEqual(
                    browser.observe_exit(deadline=monotonic() + 13),
                    stock_browser.BrowserExit(0, False),
                )
