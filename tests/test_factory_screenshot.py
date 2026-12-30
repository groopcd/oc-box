"""Screenshot checks: their arguments, the untrusted report and what is kept of it.

The driver with a real browser inside the sandbox is covered in
``test_factory_orch_stages``.
"""

import base64
import contextlib
import io
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import tracemalloc
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import factory_cli, factory_engine, factory_engine_stages, file_preview_png
from oc_box import factory_orch_protocol as protocol
from oc_box import factory_orch_stages as stages
from oc_box import factory_screenshot as screenshot

SERVER = ["--", "python3", "-m", "http.server", "8000"]
URL = "http://127.0.0.1:8000/"


def png(width=200, height=200):
    def chunk(kind, body):
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body))
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    rows = (b"\0" + b"\x20" * 3 * width) * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"tEXt", b"Comment\0private")
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def browser_here(sockets, search=screenshot._SEARCH):
    """Whether there is a Chromium to test with: found by name and read, never run,
    so that collecting tests starts no browser. Ubuntu's package only says to
    install a snap."""
    for name in screenshot.BROWSERS:
        path = shutil.which(name, path=search)
        if path and screenshot.usable(path, sockets):
            with contextlib.suppress(OSError), open(path, "rb") as handle:
                head = handle.read(4096)
                if not (head.startswith(b"#!") and b"snap install" in head):
                    return True
    return False


def canonical():
    """A picture as the sandbox hands it on."""
    return file_preview_png.normalize(png())[0]


def costly_png(side=2048):
    """A few KiB that take seconds of Python to read: every row asks for the
    slowest filter."""

    def chunk(kind, body):
        crc = zlib.crc32(kind + body)
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    header = struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0)
    rows = (b"\x04" + bytes(4 * side)) * side
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows, 9))
        + chunk(b"IEND", b"")
    )


def report(shots=None, **changes):
    """The driver's output: a line for each picture, then the report."""
    if shots is None:
        shots = [{"size": "200x200", "png": base64.b64encode(png()).decode()}]
    value = {
        "oc_box_screenshot": 1,
        "passed": True,
        "lines": ["HTTP 200"],
        "sizes": [s["size"] if isinstance(s, dict) else s for s in shots],
        **changes,
    }
    pictures = [s.get("png", "!") for s in shots if isinstance(s, dict)]
    return b"noise\n" + "\n".join([*pictures, json.dumps(value)]).encode() + b"\n"


class ArgumentTests(unittest.TestCase):
    def test_the_page_sizes_wait_and_limit_are_read(self):
        url, host, port, sizes, selector, timeout, command = screenshot.parse(
            [URL, *SERVER]
        )
        self.assertEqual((url, host, port), (URL, "127.0.0.1", 8000))
        self.assertEqual(sizes, ((1280, 800), (390, 844)))
        self.assertEqual((selector, timeout), (None, screenshot.TIMEOUT))
        self.assertEqual(command, SERVER[1:])
        parsed = screenshot.parse(
            ["http://localhost:81/a?b=1", "--size=640x480", "--size=640x480"]
            + ["--wait=#app > p[x='1=2']", "--timeout=30", "--", "serve"]
        )
        self.assertEqual(parsed[3:6], (((640, 480),), "#app > p[x='1=2']", 30))

    def test_only_this_checks_own_loopback_pages_and_bounded_values(self):
        for args in (
            [URL],  # no server command
            [URL, "--"],
            [URL, "--", "A=1", "serve"],
            ["--", "serve"],
            ["https://127.0.0.1:8000/", *SERVER],
            ["http://example.com:80/", *SERVER],
            ["http://127.0.0.1.example.com:80/", *SERVER],
            ["http://127.0.0.1:8000@example.com/", *SERVER],
            ["http://127.0.0.1/", *SERVER],
            ["http://127.0.0.1:65536/", *SERVER],
            ["file:///etc/passwd", *SERVER],
            [URL, "--size=100x500", *SERVER],
            [URL, "--size=4096x4096", *SERVER],
            [URL, "--size=640x480", "--size=641x480", "--size=642x480"]
            + ["--size=643x480", *SERVER],
            [URL, "--timeout=601", *SERVER],
            [URL, "--timeout=x", *SERVER],
            [URL, "--wait=", *SERVER],
            [URL, "--proxy-server=example.com", *SERVER],
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                screenshot.parse(args)

    def test_a_refused_argument_is_reported_without_starting_anything(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = screenshot.main(["http://example.com/", "--", "no"])
        passed, lines, shots = screenshot.read_report(output.getvalue().encode())
        self.assertEqual((status, passed, shots), (1, False, []))
        self.assertIn("loopback", lines[0])


class ProbeTests(unittest.TestCase):
    def test_the_probe_says_whether_a_browser_starts_under_this_filter(self):
        for browser, sockets, status in (
            ("/usr/bin/chromium", True, 0),
            ("/usr/bin/chromium", False, 1),
            ("/usr/bin/headless_shell", False, 0),
            (None, True, 1),
        ):
            started = []

            def start(path, *args):
                started.append(path)
                return SimpleNamespace(pid=0)

            def which(name, b=browser, **_):
                return b if b and b.endswith(f"/{name}") else None

            done = SimpleNamespace(returncode=0)
            with (
                self.subTest(browser=browser, sockets=sockets),
                patch.object(screenshot.shutil, "which", which),
                patch.object(screenshot.subprocess, "run", lambda *a, **k: done),
                patch.object(screenshot, "_unix_sockets", lambda s=sockets: s),
                patch.object(screenshot, "_Browser", start),
                patch.object(screenshot, "_draws_text", lambda browser: True),
                patch.object(screenshot, "_end", lambda group: None),
            ):
                self.assertEqual(screenshot.main([screenshot.PROBE]), status)
                # One that would crash is not started at all.
                self.assertEqual(started, [] if status else [browser])

    def test_the_browser_writes_in_its_profile_whatever_home_is(self):
        with (
            tempfile.TemporaryDirectory() as profile,
            patch.dict(os.environ, {"HOME": "/nonexistent"}),
            patch.object(screenshot.os, "posix_spawn", return_value=1) as spawned,
        ):
            browser = screenshot._Browser("/usr/bin/chromium", profile, 0)
            os.close(browser.reading)
            os.close(browser.writing)
            environment = spawned.call_args.args[2]
            for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
                self.assertEqual(os.path.dirname(environment[name]), profile)

    def test_a_check_without_a_browser_says_so_and_starts_nothing(self):
        output = io.StringIO()
        with (
            patch.object(screenshot, "find_browser", lambda *a: None),
            patch.object(screenshot, "installed", lambda: False),
            patch.object(screenshot, "_start_server", None),
            contextlib.redirect_stdout(output),
        ):
            status = screenshot.main([URL, *SERVER])
        passed, lines, _ = screenshot.read_report(output.getvalue().encode())
        self.assertEqual((status, passed), (1, False))
        self.assertEqual(lines, [screenshot.NO_BROWSER[:300]])


class UntrustedSizeTests(unittest.TestCase):
    """What leaves the sandbox costs the engine and the coordinator little memory
    and time, whatever the page or its server made of it."""

    def test_a_huge_last_line_is_refused_without_being_built(self):
        output = b"[" + b"{}," * 700_000 + b"{}]\n"
        tracemalloc.start()
        try:
            self.assertIsNone(screenshot.read_report(output))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 3 * len(output))

    def test_the_driver_keeps_pictures_canonical_and_reads_them_itself(self):
        class Silent:
            def __init__(self, path, profile, deadline):
                self.pid = 0

            def call(self, *args):
                return {}

        taken = base64.b64encode(costly_png(64)).decode()

        def capture(browser, url, width, height, selector, found):
            found.shots.append(("200x200", taken))

        with open(file_preview_png.__file__, encoding="utf-8") as handle:
            source = handle.read()
        for normalizer, kept in (([screenshot.NORMALIZER, source], 2), ([], 0)):
            output = io.StringIO()
            with (
                self.subTest(kept=kept),
                patch.object(screenshot, "find_browser", lambda *a: "/x/chromium"),
                patch.object(screenshot, "_Browser", Silent),
                patch.object(screenshot, "_draws_text", lambda browser: True),
                patch.object(screenshot, "_start_server", lambda *a: Silent(0, 0, 0)),
                patch.object(screenshot, "_capture", capture),
                patch.object(screenshot, "_end", lambda group: None),
                contextlib.redirect_stdout(output),
            ):
                screenshot.main([*normalizer, URL, *SERVER])
                read = screenshot.read_report(output.getvalue().encode())
                self.assertEqual(len(read[2]), kept)
                for _, picture in read[2]:
                    file_preview_png.validate_canonical(picture)

    def test_the_engine_spends_no_time_reading_a_costly_picture(self):
        picture = costly_png()
        self.assertLess(len(picture), 32 * 1024)
        shot = {"size": "2048x2048", "png": base64.b64encode(picture).decode()}
        agent = SimpleNamespace(
            run_step=lambda argv, **options: (0, report(shots=[shot] * 3), False)
        )
        argv = [screenshot.NAME, URL, *SERVER]
        started = time.process_time()
        reply = factory_engine_stages._screenshot_check(
            None, agent, {"side": "base", "argv": argv}
        )
        self.assertLess(time.process_time() - started, 1.5)
        self.assertEqual(reply["output"].count("could not be kept"), 3)

    def test_the_coordinator_spends_no_time_reading_one_either(self):
        data = base64.b64encode(costly_png()).decode()
        page = {"size": "2048x2048", "data": data, "next": None}
        ctx = SimpleNamespace(engine=lambda *args, **options: page)
        started = time.process_time()
        shots = stages._screenshots(ctx, [screenshot.NAME, URL, *SERVER], {"shots": 3})
        self.assertLess(time.process_time() - started, 1.5)
        self.assertEqual(shots, [])


class BrowserHereTests(unittest.TestCase):
    def test_what_tests_need_is_read_and_never_run(self):
        with tempfile.TemporaryDirectory() as folder:

            def program(name, body):
                path = Path(folder, name)
                path.write_text(f"#!/bin/sh\ntouch {folder}/ran\n{body}\n")
                path.chmod(0o755)

            self.assertFalse(browser_here(True, folder))
            program("chromium-browser", "echo snap install chromium")
            self.assertFalse(browser_here(True, folder))
            program("chromium", "exec /usr/lib/chromium/chromium")
            self.assertTrue(browser_here(True, folder))
            self.assertFalse(browser_here(False, folder))
            program("headless_shell", "exec /opt/headless_shell")
            self.assertTrue(browser_here(False, folder))
            self.assertFalse(Path(folder, "ran").exists())


class ReportTests(unittest.TestCase):
    def test_the_last_line_is_the_report(self):
        passed, lines, shots = screenshot.read_report(report())
        self.assertEqual((passed, lines), (True, ["HTTP 200"]))
        self.assertEqual(shots, [("200x200", png())])

    def test_anything_else_is_no_report(self):
        shot = {"size": "200x200", "png": ""}
        for output in (
            b"",
            b"passed",
            report() + b"more",
            report(extra=1),
            report(passed=1),
            report(lines="x"),
            report(lines=["x" * 301]),
            report(lines=["x"] * 61),
            report(shots=[shot] * 4),
            report(shots=[{**shot, "size": "../x"}]),
            report(shots=[{**shot, "png": "not base64!"}]),
            report(shots=[{"size": "200x200"}]),
            report(shots=["x"]),
            b"[" * 100000,
        ):
            with self.subTest(output=output[-80:]):
                self.assertIsNone(screenshot.read_report(output))


class BrowserTests(unittest.TestCase):
    def test_a_headless_shell_comes_first_and_a_stub_does_not_count(self):
        with tempfile.TemporaryDirectory() as folder:

            def program(name, status):
                path = Path(folder, name)
                path.write_text(f"#!/bin/sh\nexit {status}\n")
                path.chmod(0o755)
                return str(path)

            def find(sockets=True):
                return screenshot.find_browser(folder, sockets, folder)

            self.assertIsNone(find())
            program("chromium-browser", 1)  # as Ubuntu's snap stub
            self.assertIsNone(find())
            full = program("chromium", 0)
            self.assertEqual(find(), full)
            self.assertIsNone(find(sockets=False))
            shell = program("chromium-headless-shell", 0)
            self.assertEqual(find(), shell)
            self.assertEqual(find(sockets=False), shell)
        # Full Chromium needs a Unix socket, which older kernels' sandboxes deny.
        for browser, sockets, usable in (
            (shell, False, True),
            (full, False, False),
            (full, True, True),
            (None, True, False),
        ):
            self.assertIs(screenshot.usable(browser, sockets), usable)


class DiscoveryTests(unittest.TestCase):
    """Finding a browser runs it: none that would crash, and never with the
    user's folders."""

    def discover(self, *, sockets):
        ran = []

        def run(argv, **options):
            ran.append((argv, options.get("env")))
            return SimpleNamespace(returncode=1)  # the check ends after discovery

        def which(name, **_):
            return "/usr/bin/chromium" if name == "chromium" else None

        output = io.StringIO()
        with (
            patch.object(screenshot.subprocess, "run", run),
            patch.object(screenshot.shutil, "which", which),
            patch.object(screenshot, "_unix_sockets", lambda: sockets),
            patch.object(screenshot, "_Browser", None),
            patch.dict(os.environ, {"HOME": "/nonexistent"}),
            contextlib.redirect_stdout(output),
        ):
            screenshot.main([URL, *SERVER])
        return ran, screenshot.read_report(output.getvalue().encode())[1]

    def test_a_browser_that_would_crash_is_not_run_even_for_its_version(self):
        ran, lines = self.discover(sockets=False)
        self.assertEqual(ran, [])
        self.assertEqual(lines, [screenshot.NEEDS_SOCKETS])

    def test_the_version_is_asked_with_folders_of_its_own(self):
        ((argv, environment),), lines = self.discover(sockets=True)
        self.assertEqual(argv, ["/usr/bin/chromium", "--version"])
        self.assertEqual(lines, [screenshot.NO_BROWSER])
        folders = [
            (environment or {}).get(name, "")
            for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
        ]
        own = os.path.dirname(folders[0])
        self.assertIn("oc-box-screenshot-", own)
        self.assertEqual([os.path.dirname(folder) for folder in folders], [own] * 3)


class OutsideTheSandboxTests(unittest.TestCase):
    """A workspace's browser is only ever run inside the offline agent sandbox."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = temporary.name
        self.ran = []
        run = subprocess.run

        def watched(argv, *args, **options):
            if "chrom" in str(argv[0]):
                self.ran.append(argv)
                return SimpleNamespace(returncode=0)
            return run(argv, *args, **options)

        for patcher in (
            patch.object(screenshot.subprocess, "run", watched),
            patch.object(
                screenshot.shutil, "which", lambda name, **_: f"/usr/bin/{name}"
            ),
            patch.dict(os.environ, {"HOME": self.home}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_starting_an_engine_runs_no_browser(self):
        engine = factory_engine.Engine(io.BytesIO())
        engine.op_init(
            {"mode": "run", "run_id": "F-" + "1" * 16, "project": self.home}
        )
        self.assertEqual(self.ran, [])

    def test_a_screenshot_check_leaves_the_browser_to_the_sandbox(self):
        stepped = []

        def run_step(argv, **options):
            stepped.append(argv)
            return 0, report(shots=[]), False

        key = self.home, "base"
        check = [screenshot.NAME, URL, *SERVER]
        agent = SimpleNamespace(run_step=run_step)
        engine = SimpleNamespace(run_dir=self.home, shots={})
        with patch.dict(factory_engine_stages._CHECK_COPIES, {key: agent}):
            reply = factory_engine_stages.HANDLERS["stage-check"](
                engine, {"side": "base", "argv": check}
            )
        self.assertEqual((reply["state"], len(stepped)), ("passed", 1))
        # The driver is given the check's arguments and no program to run.
        self.assertEqual(stepped[0][-len(check) + 1 :], check[1:])
        self.assertNotIn("/usr/bin/chrom", " ".join(stepped[0][5:]))
        self.assertEqual(self.ran, [])

    def browser_usable(self, status=0, create=lambda base: None):
        """What ``stage-browser`` answers, and what was done to the copy."""
        done = []

        def run_step(argv, **options):
            done.append(("step", argv[-1], options.get("system", False)))
            return status, b"", False

        agent = SimpleNamespace(
            create=create,
            run_step=run_step,
            cleanup=lambda keep_result: done.append(("cleanup", keep_result)),
        )
        engine = SimpleNamespace(new_agent=lambda name: agent)
        handler = factory_engine_stages.HANDLERS["stage-browser"]
        return handler(engine, {"base": "a" * 40}), done

    def test_whether_it_starts_is_asked_in_a_copy_that_is_thrown_away(self):
        # With the environment a check has: without a home, Chromium stops.
        probe = [("step", screenshot.PROBE, False), ("cleanup", False)]
        self.assertEqual(self.browser_usable(), ({"usable": True}, probe))
        self.assertEqual(self.browser_usable(1), ({"usable": False}, probe))
        self.assertEqual(self.browser_usable(None), ({"usable": False}, probe))

        def refused(base):
            raise factory_engine_stages.factory_sandbox.Refused("setup")

        reply, done = self.browser_usable(create=refused)
        self.assertEqual((reply, done), ({"error": "sandbox"}, [("cleanup", False)]))
        self.assertEqual(self.ran, [])

    def test_without_a_program_of_that_name_no_copy_is_made(self):
        with patch.object(screenshot.shutil, "which", lambda name, **_: None):
            handler = factory_engine_stages.HANDLERS["stage-browser"]
            reply = handler(None, {"base": "a" * 40})
        self.assertEqual(reply, {"usable": False})


class OutputFolderTests(unittest.TestCase):
    """Saved pictures land in the folder named, never behind a link."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(os.path.realpath(temporary.name))
        self.elsewhere = self.root / "elsewhere"
        self.elsewhere.mkdir()

    def save(self, folder):
        def ask(name, payload):
            data = base64.b64encode(canonical()).decode()
            return {"size": "200x200", "count": 2, "data": data, "next": None}

        box = SimpleNamespace(BoxError=ValueError)
        selected = {"run_id": "F-" + "1" * 16, "check": "Page"}
        with contextlib.redirect_stdout(io.StringIO()):
            factory_cli._save_screenshots(box, ask, selected, folder)

    def test_a_link_as_the_folder_or_on_its_way_is_refused(self):
        (self.root / "link").symlink_to(self.elsewhere)
        for folder in (self.root / "link", self.root / "link" / "new"):
            with self.subTest(folder=folder.name):
                with self.assertRaisesRegex(ValueError, "symbolic link"):
                    self.save(folder)
                self.assertEqual(list(self.elsewhere.iterdir()), [])

    def test_a_folder_swapped_for_a_link_while_writing_gets_nothing_outside(self):
        folder, moved = self.root / "shots", self.root / "moved"
        opened = os.open

        def swapping(path, flags, *args, **options):
            if str(path).endswith(".png") and not moved.exists():
                folder.rename(moved)
                folder.symlink_to(self.elsewhere)
            return opened(path, flags, *args, **options)

        with patch.object(factory_cli.os, "open", swapping):
            self.save(folder)
        self.assertEqual(list(self.elsewhere.iterdir()), [])
        self.assertEqual(len(list(moved.iterdir())), 2)


class SystemLinkTests(unittest.TestCase):
    """A home reached through the system's own link, as on Fedora Atomic."""

    setUp = OutputFolderTests.setUp
    save = OutputFolderTests.save

    def home(self):
        """``home -> var/home`` below the test's folder."""
        real = self.root / "var" / "home" / "u"
        real.mkdir(parents=True)
        (self.root / "home").symlink_to("var/home")
        return real

    @contextlib.contextmanager
    def machine(self, home, *, writable=(), users=()):
        """Everything is root's and writable by root alone, as on an installed
        system, apart from the ``writable`` folders and the ``users``' links."""

        def identity(info):
            return info.st_dev, info.st_ino

        loose = {identity(os.lstat(path)) for path in writable}
        theirs = {identity(os.lstat(path)) for path in users}
        with (
            patch.dict(os.environ, {"HOME": str(home)}),
            patch.object(
                factory_cli,
                "_only_root_writes",
                lambda info: identity(info) not in loose,
            ),
            patch.object(
                factory_cli, "_is_roots", lambda info: identity(info) not in theirs
            ),
        ):
            yield

    def test_the_systems_link_above_the_home_is_followed(self):
        real = self.home()
        linked = self.root / "home" / "u"
        # Whichever way the home is named, and the folder written.
        for number, (home, folder) in enumerate(
            (home, folder) for home in (linked, real) for folder in (linked, real)
        ):
            with self.subTest(number), self.machine(home):
                self.save(folder / f"shots{number}")
                saved = list((real / f"shots{number}").iterdir())
                self.assertEqual(len(saved), 2)

    def test_a_home_that_is_itself_the_systems_link_is_followed(self):
        real = self.root / "disk" / "u"
        real.mkdir(parents=True)
        named = self.root / "home" / "u"
        named.parent.mkdir()
        named.symlink_to(real)
        with self.machine(named):
            self.save(named / "shots")
        self.assertEqual(len(list((real / "shots").iterdir())), 2)

    def test_every_link_anyone_else_could_make_is_still_refused(self):
        real = self.home()
        (real / "project").mkdir()
        (real / "project" / "out").symlink_to(self.elsewhere)
        (self.root / "alias").symlink_to(self.elsewhere)
        linked = self.root / "home" / "u"
        theirs = [self.root / "home"]
        for name, folder, options in (
            # Above the home, but not the system's.
            ("the user's own", linked / "shots", {"users": theirs}),
            # Below the home nothing is followed, whoever made it.
            ("below the home", linked / "project" / "out", {}),
            ("on the way below", linked / "project" / "out" / "new", {}),
            # Not on the way to the home.
            ("beside the way", self.root / "alias" / "shots", {}),
        ):
            with self.subTest(name), self.machine(linked, **options):
                with self.assertRaisesRegex(ValueError, "symbolic link"):
                    self.save(folder)
        self.assertEqual(list(self.elsewhere.iterdir()), [])
        self.assertFalse((real / "shots").exists())

    def test_a_folder_others_can_write_anywhere_above_a_link_refuses_it(self):
        real = self.home()
        # loose/sys/home -> loose/sys/alias -> var/home
        nested = self.root / "loose" / "sys"
        nested.mkdir(parents=True)
        (nested / "home").symlink_to("../../var/home")
        (self.root / "loose" / "alias").symlink_to("../var/home")
        (self.root / "chained").symlink_to("loose/alias")
        for name, link, writable in (
            ("its own folder", nested / "home", nested),
            ("a folder further up", nested / "home", self.root / "loose"),
            ("the top one", self.root / "home", self.root),
            ("a link it leads through", self.root / "chained", self.root / "loose"),
        ):
            named = link / "u"
            with self.subTest(name), self.machine(named, writable=[writable]):
                with self.assertRaisesRegex(ValueError, "symbolic link"):
                    self.save(named / "shots")
        self.assertFalse((real / "shots").exists())
        # The same links are followed where no one else can write above them.
        for link in (nested / "home", self.root / "chained"):
            with self.subTest(link=link.name), self.machine(link / "u"):
                self.assertEqual(
                    factory_cli._system_link_target(link), self.root / "var" / "home"
                )

    def test_the_link_read_is_the_one_that_was_checked(self):
        self.home()
        folder = self.root / "sys"
        folder.mkdir()
        (folder / "home").symlink_to("../var/home")
        read = os.readlink

        def swapping(path, **options):
            folder.rename(self.root / "moved")
            folder.mkdir()
            (folder / "home").symlink_to(self.elsewhere)
            return read(path, **options)

        with (
            self.machine(self.root),
            patch.object(factory_cli.os, "readlink", swapping),
        ):
            found = factory_cli._system_link_target(folder / "home")
        self.assertEqual(found, self.root / "var" / "home")

    def test_on_this_system_a_link_below_an_open_folder_is_refused(self):
        self.home()
        self.root.chmod(0o777)  # as any user could leave it, or as /tmp is
        self.assertIsNone(factory_cli._system_link_target(self.root / "home"))

    def test_only_what_root_alone_can_change_counts(self):
        for owner, mode, links, folders in (
            (0, 0o755, True, True),
            (0, 0o555, True, True),
            (1000, 0o755, False, False),
            (0, 0o775, True, False),
            (0, 0o757, True, False),
            (0, 0o1777, True, False),
        ):
            info = SimpleNamespace(st_uid=owner, st_mode=0o040000 | mode)
            with self.subTest(owner=owner, mode=oct(mode)):
                self.assertIs(factory_cli._is_roots(info), links)
                self.assertIs(factory_cli._only_root_writes(info), folders)


class Page:
    """A browser that reports ``events`` while the page loads."""

    def __init__(self, events):
        self.events, self.deadline = events, float("inf")
        self.handle = lambda method, params: None

    def call(self, method, params=None, session=None):
        if method == "Page.navigate":
            return {"frameId": "main", "loaderId": "this"}
        if method == "Runtime.evaluate":
            return {"result": {"value": True}}
        return {"targetId": "main", "sessionId": "s", "data": ""}

    def send(self, *args, **options):
        pass

    def pump(self, until, deadline):
        events, self.events = self.events, []
        for event in events:
            self.handle(*event)
        return until()


def answered(status=200, loader="this", frame="main"):
    params = {"type": "Document", "frameId": frame, "requestId": loader}
    params |= {"loaderId": loader, "response": {"status": status}}
    return ("Network.responseReceived", params)


def loaded(loader="this"):
    params = {"name": "load", "frameId": "main", "loaderId": loader}
    return [("Page.lifecycleEvent", params), ("Page.loadEventFired", {})]


class MainDocumentTests(unittest.TestCase):
    def capture(self, *events):
        found = screenshot._Report()
        with patch.object(screenshot, "_SETTLE", 0):
            screenshot._capture(Page(list(events)), URL, 640, 480, None, found)
        return found.passed, found.lines

    def test_a_page_passes_with_its_own_answer_and_load(self):
        passed, lines = self.capture(answered(), *loaded())
        self.assertTrue(passed, lines)

    def test_anything_less_fails(self):
        for name, events in {
            "no answer": loaded(),
            "no load": [answered()],
            "a frame's answer": [answered(frame="child", loader="x"), *loaded()],
            "another document's answer": [answered(loader="other"), *loaded()],
            "another document's load": [answered(), *loaded("other")],
            "status 0": [answered(0), *loaded()],
            "status 404": [answered(404), *loaded()],
        }.items():
            with self.subTest(name):
                self.assertFalse(self.capture(*events)[0])


class BrowserLogTests(unittest.TestCase):
    def test_only_the_end_of_the_browsers_log_is_read(self):
        class Silent:
            def __init__(self, path, profile, deadline):
                self.pid, self.log = 0, os.path.join(profile, "browser.log")
                with open(self.log, "wb") as handle:
                    handle.truncate(64 * 1024 * 1024)
                    handle.seek(0, os.SEEK_END)
                    handle.write(b"\nlast words\n")

            def call(self, *args):
                raise screenshot._Failed("no answer")

        output = io.StringIO()
        shell = "/usr/bin/headless_shell"
        with (
            patch.object(screenshot, "find_browser", lambda *a: shell),
            patch.object(screenshot, "_Browser", Silent),
            patch.object(
                screenshot, "_start_server", lambda *a: SimpleNamespace(pid=0)
            ),
            patch.object(screenshot, "_end", lambda group: None),
            contextlib.redirect_stdout(output),
        ):
            tracemalloc.start()
            try:
                screenshot.main([URL, *SERVER])
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertIn("last words", output.getvalue())
        self.assertLess(peak, 8 * 1024 * 1024)


class TextTests(unittest.TestCase):
    """A picture without words shows nothing: two words must look different."""

    def drive(self, *pictures, argv=(URL, *SERVER)):
        served, shown = [], list(pictures)

        class Pictures:
            def __init__(self, path, profile, deadline):
                self.pid = 0

            def call(self, method, params=None, session=None):
                data = shown.pop(0) if method == "Page.captureScreenshot" else ""
                return {"targetId": "t", "sessionId": "s", "data": data}

        def serve(*args):
            served.append(args)
            return SimpleNamespace(pid=0)

        output = io.StringIO()
        shell = "/usr/bin/headless_shell"
        with (
            patch.object(screenshot, "find_browser", lambda *a: shell),
            patch.object(screenshot, "_Browser", Pictures),
            patch.object(screenshot, "_start_server", serve),
            patch.object(screenshot, "_capture", lambda *a: None),
            patch.object(screenshot, "_end", lambda group: None),
            contextlib.redirect_stdout(output),
        ):
            status = screenshot.main(list(argv))
        return status, output.getvalue().encode(), served

    def test_words_that_look_alike_fail_before_the_projects_code_runs(self):
        # Blank with no font at all, the same boxes with none for the letters.
        status, output, served = self.drive("same", "same")
        self.assertEqual(
            screenshot.read_report(output), (False, [screenshot.NO_TEXT], [])
        )
        self.assertEqual((status, served), (1, []))

    def test_words_that_can_be_read_let_the_check_go_on(self):
        status, _, served = self.drive("AAAA", "oooo")
        self.assertEqual((status, len(served)), (0, 1))

    def test_the_probe_answers_the_same_way(self):
        probe = [screenshot.PROBE]
        self.assertEqual(self.drive("same", "same", argv=probe)[0], 1)
        self.assertEqual(self.drive("AAAA", "oooo", argv=probe)[0], 0)


class FetchTests(unittest.TestCase):
    """The coordinator takes the engine's pictures on no trust."""

    argv = [screenshot.NAME, URL, *SERVER]

    def fetch(self, page, count=1, argv=None):
        asked = []

        def engine(operation, args, timeout):
            asked.append(args)
            return page(args)

        ctx = SimpleNamespace(engine=engine)
        shots = stages._screenshots(ctx, argv or self.argv, {"shots": count})
        return shots, asked

    def pages(self, data, size="200x200", step=None):
        text = base64.b64encode(data).decode()
        step = step or len(text) // 3 + 1

        def page(args):
            after = args["offset"] + step
            return {
                "size": size,
                "data": text[args["offset"] : after],
                "next": after if after < len(text) else None,
            }

        return page

    def test_pages_are_joined_and_only_a_canonical_picture_is_kept(self):
        shots, asked = self.fetch(self.pages(canonical()), count=99)
        self.assertEqual(shots, [("200x200", canonical())] * protocol.SHOTS)
        self.assertEqual({args["number"] for args in asked}, {0, 1, 2})
        # One with metadata, or anything else to decode, is not the sandbox's.
        self.assertEqual(self.fetch(self.pages(png()))[0], [])

    def test_bad_replies_are_dropped(self):
        endless = {"size": "200x200", "data": "AAAA", "next": 1}
        for page in (
            self.pages(b"<svg/>"),
            self.pages(canonical(), size="200x200; rm"),
            self.pages(png(5000, 1), step=10**6),
            lambda args: {"error": "artifact"},
            lambda args: endless,
            lambda args: {"size": "200x200", "data": 1, "next": None},
            lambda args: [],
        ):
            self.assertEqual(self.fetch(page)[0], [])

    def test_only_a_screenshot_check_has_pictures(self):
        shots, asked = self.fetch(self.pages(canonical()), argv=["make", "test"])
        self.assertEqual((shots, asked), ([], []))


if __name__ == "__main__":
    unittest.main()
