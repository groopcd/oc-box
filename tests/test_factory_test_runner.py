from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import factory_test_runner as runner, native_preflight


IMAGE = "sha256:" + "a" * 64
IDENT = "b" * 64
SOURCE = b"synthetic-private-input\n"


def archive(*entries, format=tarfile.USTAR_FORMAT):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=format) as tar:
        for name, kind, body in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "elsewhere"
            else:
                member.size = len(body)
            tar.addfile(member, io.BytesIO(body))
    return raw.getvalue()


ARCHIVE = archive(("src/example.py", tarfile.REGTYPE, SOURCE))


def framed(data):
    return len(data).to_bytes(4, "big") + data


def guest_command(work, *, overrides=None, system_packages=None):
    work = Path(work)
    (work / "cgroup").mkdir()
    fixtures = {
        "proc-cgroup": b"0::/\n",
        "cgroup/cpu.max": b"100000 100000\n",
        "cgroup/memory.max": b"268435456\n",
        "cgroup/memory.swap.max": b"0\n",
        "cgroup/pids.max": b"64\n",
    }
    fixtures.update(overrides or {})
    for path, content in fixtures.items():
        if content is not None:
            (work / path).write_bytes(content)
    setup = ""
    if "cgroup/cgroup.procs" not in fixtures:
        procs = work / "cgroup/cgroup.procs"
        setup += (
            "import os\nfrom pathlib import Path\n"
            f"Path({str(procs)!r}).write_text(str(os.getpid()) + '\\n')\n"
        )
    if system_packages is not None:
        setup += (
            f"import site\nsite.getsitepackages = lambda: [{str(system_packages)!r}]\n"
        )
    script = runner._HELPER
    for production, fixture in (
        ("/proc/self/cgroup", "proc-cgroup"),
        ("/sys/fs/cgroup", "cgroup"),
        ("/tmp/project", "project"),
        ("/tmp/home", "home"),
    ):
        script = script.replace(repr(production), repr(str(work / fixture)))
    return sys.executable, "-I", "-S", "-B", "-c", setup + script


class Engine:
    def __init__(self):
        self.calls = []
        self.name = None
        self.labels = {}
        self.created = False
        self.running = False
        self.started = False
        self.info = b'true\nfalse\nv2\n["cpu","pids","memory"]\n'
        self.image = IMAGE[7:]
        self.layout = []
        self.host = {
            "Binds": [],
            "VolumesFrom": None,
            "Devices": [],
            "GroupAdd": [],
            "CapAdd": [],
            "ReadonlyRootfs": True,
            "Privileged": False,
            "AutoRemove": False,
            "PublishAllPorts": False,
            "RestartPolicy": {"Name": "no"},
            "Tmpfs": {"/tmp": "rw,nodev,nosuid,noexec,mode=1777,size=32m,rprivate"},
            "PidMode": "private",
            "UTSMode": "private",
            "UsernsMode": "private",
            "CgroupMode": "private",
            "IpcMode": "none",
            "Cgroups": "default",
            "SecurityOpt": ["no-new-privileges"],
            "Memory": 268435456,
            "MemorySwap": 268435456,
            "PidsLimit": 64,
            "CpuPeriod": 100000,
            "CpuQuota": 100000,
            "LogConfig": {"Type": "none"},
        }
        self.client_exit = 80
        self.exit_code = 80
        self.oom = False
        self.incomplete_create = False
        self.rm_error = False
        self.retain = False
        self.create_args = None
        self.env = None

    def control(self, executable, env, args, **kwargs):
        self.calls.append(args[:2])
        self.env = env
        assert executable == "/usr/bin/podman"
        assert str(Path(env["HOME"]) / ".config") == env["XDG_CONFIG_HOME"]
        assert Path(env["CONTAINERS_CONF"]).is_file()
        assert (
            Path(env["XDG_CONFIG_HOME"]) / "containers/mounts.conf"
        ).read_bytes() == b""
        if args[0] == "info":
            return 0, self.info
        if args[:2] == ("image", "inspect"):
            assert args[-1] == IMAGE[7:]
            return 0, f"{IMAGE}\nlinux\namd64\n".encode("ascii")
        if args[:2] == ("container", "exists"):
            return (0 if self.created and args[-1] in (self.name, IDENT) else 1), b""
        if args[0] == "create":
            assert not self.created
            self.created = True
            self.name = args[2]
            self.create_args = args
            self.labels = dict(
                args[i + 1].split("=", 1)
                for i, arg in enumerate(args)
                if arg == "--label"
            )
            if self.incomplete_create:
                raise native_preflight._CommandTimeout()
            return 0, (IDENT + "\n").encode("ascii")
        if args[:2] == ("container", "inspect"):
            assert self.created and args[-1] in (self.name, IDENT)
            if args[3].startswith("{{json .ID}}"):
                status = (
                    "running"
                    if self.running
                    else "exited"
                    if self.started
                    else "configured"
                )
                state = dict(
                    Status=status,
                    Running=self.running,
                    Pid=123 if self.running else 0,
                    ExitCode=self.exit_code,
                    OOMKilled=self.oom,
                )
                fields = [
                    IDENT,
                    self.name,
                    self.labels,
                    state,
                    self.image,
                    self.layout,
                    {},
                    "none",
                ]
            else:
                fields = [
                    "/usr/bin/env",
                    list(runner._ARGS),
                    "",
                    None,
                    self.host,
                    None,
                    None,
                    "65534:65534",
                    "/tmp",
                    False,
                    True,
                    None,
                    "ignore",
                    65,
                    True,
                    True,
                ]
            return 0, "".join(json.dumps(field) + "\n" for field in fields).encode(
                "ascii"
            )
        if args[0] == "stop":
            assert self.created and self.running and args[-1] == IDENT
            self.running = False
            return 0, b""
        if args[0] == "rm":
            assert self.created and not self.running and args[-1] == IDENT
            if self.rm_error:
                return 125, b"private engine error"
            self.created = self.retain
            return 0, b""
        raise AssertionError(args[:2])

    def start(self, scratch, ident, data, stop, cancelled):
        self.calls.append(("start", ident))
        assert self.calls[-3:-1] == [("container", "inspect")] * 2
        assert self.created and ident == IDENT and data == ARCHIVE
        self.started = True
        return self.client_exit, getattr(
            self, "receipt", runner._RECEIPTS.get(self.client_exit, b"")
        )


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.object(runner.os, "getuid", return_value=1000))
        patches.enter_context(
            patch.object(
                runner.os, "uname", return_value=SimpleNamespace(machine="x86_64")
            )
        )
        patches.enter_context(
            patch.object(
                runner.pwd,
                "getpwuid",
                return_value=SimpleNamespace(pw_dir="/home/tester"),
            )
        )

    def run_engine(
        self, engine, *, image=IMAGE, data=ARCHIVE, stop=None, cancelled=lambda: False
    ):
        with (
            patch.object(native_preflight, "_invoke", side_effect=engine.control),
            patch.object(runner, "_start", side_effect=engine.start),
        ):
            return runner.run_tests(image, data, stop or Event(), cancelled)

    def test_exact_passing_and_failing_results_use_the_same_verified_teardown(self):
        for outcome, code in ((True, 80), (False, 81)):
            with self.subTest(outcome=outcome):
                engine = Engine()
                engine.client_exit = engine.exit_code = code
                with patch.dict(
                    os.environ,
                    {
                        "CONTAINER_HOST": "synthetic",
                        "XDG_CONFIG_HOME": "/unexpected/config",
                        "XDG_DATA_HOME": "/unexpected/data",
                        "API_TOKEN": "synthetic",
                    },
                ):
                    self.assertIs(self.run_engine(engine), outcome)
                self.assertFalse(engine.created)
                self.assertEqual(
                    engine.calls[-3:],
                    [("rm", IDENT), ("container", "exists"), ("container", "exists")],
                )
                self.assertNotIn("CONTAINER_HOST", engine.env)
                self.assertNotIn("API_TOKEN", engine.env)
                self.assertEqual(
                    engine.env["XDG_DATA_HOME"], "/home/tester/.local/share"
                )
                self.assertFalse(Path(engine.env["HOME"]).exists())
                for flag in (
                    "--pull=never",
                    "--network=none",
                    "--image-volume=ignore",
                    "--cap-drop=ALL",
                    "--read-only",
                    "--read-only-tmpfs=false",
                    "--log-driver=none",
                    "--unsetenv-all",
                    "--no-healthcheck",
                ):
                    self.assertIn(flag, engine.create_args)
                self.assertNotIn("--volume", engine.create_args)
                self.assertNotIn(SOURCE.decode(), " ".join(engine.create_args))

    def test_invalid_input_and_preexisting_cancellation_do_not_contact_podman(self):
        for image, data, cancelled, category in (
            ("python:latest", ARCHIVE, False, "image"),
            (IMAGE.upper(), ARCHIVE, False, "image"),
            (IMAGE, ARCHIVE + b"x", False, "archive"),
            (IMAGE, bytes(8 * 1024 * 1024 + 512), False, "archive"),
            (IMAGE, ARCHIVE, True, "cancelled"),
        ):
            with (
                self.subTest(category=category),
                self.assertRaises(runner.TestRunnerError) as caught,
            ):
                engine = Engine()
                self.run_engine(
                    engine, image=image, data=data, cancelled=lambda: cancelled
                )
            self.assertEqual(
                (caught.exception.category, caught.exception.uncertain),
                (category, False),
            )
            self.assertEqual(engine.calls, [])

    def test_unverified_backend_or_layout_never_starts(self):
        for attr, value in (
            ("info", b'true\ntrue\nv2\n["cpu","pids","memory"]\n'),
            ("info", b'true\nfalse\nv2\n["memory"]\n'),
            ("layout", [{"Type": "bind", "Destination": "/run/podman"}]),
        ):
            engine = Engine()
            setattr(engine, attr, value)
            with (
                self.subTest(attr=attr, value=value),
                self.assertRaises(runner.TestRunnerError),
            ):
                self.run_engine(engine)
            self.assertFalse(engine.started)
            self.assertFalse(engine.created)
        for option, value in (
            ("PidMode", "host"),
            ("Init", True),
            ("SecurityOpt", []),
            ("MemorySwap", -1),
            ("ReadonlyRootfs", False),
            ("Tmpfs", {}),
        ):
            engine = Engine()
            engine.host[option] = value
            with (
                self.subTest(option=option),
                self.assertRaises(runner.TestRunnerError) as caught,
            ):
                self.run_engine(engine)
            self.assertEqual(caught.exception.category, "layout")
            self.assertFalse(engine.started)
            self.assertFalse(engine.created)

    def test_mismatched_identity_disallows_start_and_removal(self):
        engine = Engine()
        engine.image = "c" * 64
        with self.assertRaises(runner.TestRunnerError) as caught:
            self.run_engine(engine)
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain), ("cleanup", True)
        )
        self.assertFalse(engine.started)
        self.assertTrue(engine.created)
        self.assertNotIn(("rm", IDENT), engine.calls)

    def test_unconfirmed_create_is_never_retried_and_only_owned_object_is_cleaned(self):
        engine = Engine()
        engine.incomplete_create = True
        with self.assertRaises(runner.TestRunnerError) as caught:
            self.run_engine(engine)
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain), ("create", True)
        )
        self.assertEqual(sum(call[0] == "create" for call in engine.calls), 1)
        self.assertFalse(engine.started)
        self.assertFalse(engine.created)

    def test_unreaped_workload_client_is_never_raced_by_cleanup(self):
        engine = Engine()
        with (
            patch.object(engine, "start", side_effect=native_preflight._Unreaped()),
            self.assertRaises(runner.TestRunnerError) as caught,
        ):
            self.run_engine(engine)
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain), ("cleanup", True)
        )
        self.assertNotIn(("rm", IDENT), engine.calls)
        self.assertNotIn(("stop", "--time=3"), engine.calls)

    def test_verified_invalid_archive_is_a_fixed_error_after_cleanup(self):
        engine = Engine()
        engine.exit_code = engine.client_exit = 82
        with self.assertRaises(runner.TestRunnerError) as caught:
            self.run_engine(engine)
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain), ("archive", False)
        )
        self.assertFalse(engine.created)

    def test_limit_rejection_requires_exact_exit_receipt_and_cleanup(self):
        receipt = b"factory-unittest:bad-limits\n"
        for state_code, output, remove_error, expected in (
            (83, receipt, False, ("layout", False)),
            (83, b"", False, ("outcome", True)),
            (83, receipt[:-1], False, ("outcome", True)),
            (83, receipt + b"x", False, ("outcome", True)),
            (83, runner._RECEIPTS[80], False, ("outcome", True)),
            (80, receipt, False, ("outcome", True)),
            (83, receipt, True, ("cleanup", True)),
        ):
            engine = Engine()
            engine.client_exit = 83
            engine.exit_code = state_code
            engine.receipt = output
            engine.rm_error = remove_error
            with (
                self.subTest(
                    state_code=state_code, output=output, remove_error=remove_error
                ),
                self.assertRaises(runner.TestRunnerError) as caught,
            ):
                self.run_engine(engine)
            self.assertEqual(
                (caught.exception.category, caught.exception.uncertain), expected
            )
            self.assertTrue(engine.started)
            self.assertEqual(engine.calls.count(("rm", IDENT)), 1)
            self.assertEqual(engine.created, remove_error)
            if not remove_error:
                self.assertEqual(engine.calls[-2:], [("container", "exists")] * 2)

    def test_unverified_exit_or_cleanup_never_returns_a_test_result(self):
        for attr, value, category in (
            ("client_exit", 125, "outcome"),
            ("exit_code", 0, "outcome"),
            ("receipt", b"", "outcome"),
            ("oom", True, "outcome"),
            ("rm_error", True, "cleanup"),
            ("retain", True, "cleanup"),
        ):
            engine = Engine()
            setattr(engine, attr, value)
            with (
                self.subTest(attr=attr),
                self.assertRaises(runner.TestRunnerError) as caught,
            ):
                self.run_engine(engine)
            self.assertEqual(
                (caught.exception.category, caught.exception.uncertain),
                (category, True),
            )
            self.assertNotIn("private engine error", str(caught.exception))
            self.assertEqual(engine.calls.count(("rm", IDENT)), 1)

    def test_cancelled_running_container_is_inspected_stopped_and_removed(self):
        engine = Engine()
        stop = Event()

        def cancellation(*args):
            engine.running = True
            engine.started = True
            stop.set()
            runner._check_cancel(stop, lambda: False)

        with (
            patch.object(engine, "start", side_effect=cancellation),
            self.assertRaises(runner.TestRunnerError) as caught,
        ):
            self.run_engine(engine, stop=stop)
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain),
            ("cancelled", False),
        )
        self.assertIn(("stop", "--time=3"), engine.calls)
        self.assertFalse(engine.created)


class TransportTests(unittest.TestCase):
    def test_large_archive_uses_stdin_and_only_a_bounded_receipt_is_read(self):
        archive = b"x" * (2 * 1024 * 1024)
        client = r"""
import sys
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(b'factory-unittest:passed\n')
print('synthetic ignored error', file=sys.stderr)
raise SystemExit(80 if int.from_bytes(data[:4], 'big') == len(data[4:]) == 2097152
                 and data[4:] == b'x' * 2097152 else 1)
"""
        with patch.object(
            native_preflight,
            "_engine_command",
            return_value=(sys.executable, "-I", "-c", client),
        ) as command:
            self.assertEqual(
                runner._start(
                    SimpleNamespace(podman="podman", env={}),
                    IDENT,
                    archive,
                    Event(),
                    lambda: False,
                ),
                (80, runner._RECEIPTS[80]),
            )
        self.assertEqual(
            command.call_args.args[-1],
            (
                "start",
                "--attach",
                "--interactive",
                "--detach-keys=",
                "--sig-proxy=false",
                IDENT,
            ),
        )

    def test_guest_limit_rejection_does_not_need_complete_archive_transport(self):
        data = archive(
            ("tests/test_rejected.py", tarfile.REGTYPE, b"import os\nos._exit(80)\n"),
            ("padding", tarfile.REGTYPE, bytes(2 * 1024 * 1024)),
        )
        with tempfile.TemporaryDirectory() as work:
            command = guest_command(work, overrides={"cgroup/pids.max": b"max\n"})
            with patch.object(
                native_preflight, "_engine_command", return_value=command
            ):
                self.assertEqual(
                    runner._start(
                        SimpleNamespace(podman="podman", env={}),
                        IDENT,
                        data,
                        Event(),
                        lambda: False,
                    ),
                    (83, b"factory-unittest:bad-limits\n"),
                )
            self.assertFalse((Path(work) / "project").exists())

    def test_test_completion_receipt_requires_complete_archive_transport(self):
        data = bytes(2 * 1024 * 1024)
        client = r"""
import sys
sys.stdout.buffer.write(b'factory-unittest:passed\n')
sys.exit(80)
"""
        with (
            patch.object(
                native_preflight,
                "_engine_command",
                return_value=(sys.executable, "-I", "-c", client),
            ),
            self.assertRaises(runner.TestRunnerError) as caught,
        ):
            runner._start(
                SimpleNamespace(podman="podman", env={}),
                IDENT,
                data,
                Event(),
                lambda: False,
            )
        self.assertEqual(
            (caught.exception.category, caught.exception.uncertain), ("outcome", True)
        )

    def test_cancellation_and_timeout_reap_blocked_stdin_client(self):
        for cancel in (True, False):
            child = []
            spawn = subprocess.Popen

            def remember(*args, **kwargs):
                child.append(spawn(*args, **kwargs))
                return child[-1]

            command = (sys.executable, "-I", "-c", "import time; time.sleep(20)")
            with (
                self.subTest(cancel=cancel),
                patch.object(native_preflight, "_engine_command", return_value=command),
                patch.object(runner, "_CLIENT_SECONDS", 1 if cancel else 0.1),
                patch.object(subprocess, "Popen", side_effect=remember),
                self.assertRaises(runner.TestRunnerError) as caught,
            ):
                runner._start(
                    SimpleNamespace(podman="podman", env={}),
                    IDENT,
                    ARCHIVE,
                    Event(),
                    lambda: cancel,
                )
            self.assertEqual(
                caught.exception.category, "cancelled" if cancel else "outcome"
            )
            self.assertEqual(len(child), 1)
            self.assertIsNotNone(child[0].poll())
            self.assertTrue(child[0].stdin.closed)


class GuestHelperTests(unittest.TestCase):
    def test_unverified_guest_limits_exit_before_reading_or_extracting_project(self):
        cases = (
            ("proc-cgroup", b"0::/other\n"),
            ("cgroup/cgroup.procs", b"0\n"),
            ("cgroup/cpu.max", b"max 100000\n"),
            ("cgroup/cpu.max", b"100000 50000\n"),
            ("cgroup/memory.max", b"max\n"),
            ("cgroup/memory.swap.max", b"max\n"),
            ("cgroup/memory.swap.max", None),
            ("cgroup/pids.max", b"65\n"),
        )
        for path, content in cases:
            with (
                self.subTest(path=path, content=content),
                tempfile.TemporaryDirectory() as work,
            ):
                command = guest_command(work, overrides={path: content})
                # Leave stdin open and empty; reaching extraction would block.
                with subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ) as child:
                    try:
                        code = child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        raise
                    self.assertEqual(code, 83)
                    self.assertEqual(
                        child.stdout.read(), b"factory-unittest:bad-limits\n"
                    )
                    self.assertEqual(child.stderr.read(), b"")
                self.assertFalse((Path(work) / "project").exists())

    def test_early_exit_with_passing_exit_code_has_no_completion_receipt(self):
        data = archive(
            ("tests/test_early.py", tarfile.REGTYPE, b"import os\nos._exit(80)\n")
        )
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(
                guest_command(work),
                input=framed(data),
                capture_output=True,
                timeout=5,
            )
        self.assertEqual(result.returncode, runner._PASS)
        self.assertEqual(result.stdout, b"")

    def test_extract_never_follows_archive_paths_links_or_extended_headers(self):
        helper = {"__name__": "factory_helper_test"}
        exec(runner._HELPER, helper)
        cases = (
            archive(("/escape", tarfile.REGTYPE, SOURCE)),
            archive(("../escape", tarfile.REGTYPE, SOURCE)),
            archive(("x/./escape", tarfile.REGTYPE, SOURCE)),
            archive(("x//escape", tarfile.REGTYPE, SOURCE)),
            archive(("x\\escape", tarfile.REGTYPE, SOURCE)),
            archive(("x", tarfile.SYMTYPE, b""), ("x/escape", tarfile.REGTYPE, SOURCE)),
            archive(("x", tarfile.LNKTYPE, b"")),
            archive(("x", tarfile.DIRTYPE, b"")),
            archive(("x.pyc", tarfile.REGTYPE, SOURCE)),
            archive(("x/__pycache__/cached", tarfile.REGTYPE, SOURCE)),
            archive(("x", tarfile.REGTYPE, SOURCE), ("x", tarfile.REGTYPE, SOURCE)),
            archive(("x" * 120, tarfile.REGTYPE, SOURCE), format=tarfile.PAX_FORMAT),
            ARCHIVE[:-512] + b"x" * 512,
            ARCHIVE[:1024],
        )
        for index, data in enumerate(cases):
            with self.subTest(case=index), tempfile.TemporaryDirectory() as work:
                root = Path(work) / "project"
                root.mkdir()
                with self.assertRaises((ValueError, OSError, tarfile.TarError)):
                    helper["extract"](io.BytesIO(framed(data)), root)
                self.assertEqual(list(Path(work).iterdir()), [root])

    def test_fixed_suite_imports_project_and_src_and_requires_tests(self):
        test = b"""import unittest
from project_module import expected
from src_module import actual
from image_dependency import constant

class SyntheticTests(unittest.TestCase):
    def test_contents(self):
        self.assertEqual((expected, actual), (constant, constant))
"""
        for source, status in (
            (test, 80),
            (b"", 81),
            (test.replace(b"(expected, actual)", b"(expected, 9)"), 81),
            (
                test.replace(
                    b"class SyntheticTests",
                    b"@unittest.skip('fixture')\nclass SyntheticTests",
                ),
                81,
            ),
            (
                test.replace(
                    b"        self.assertEqual",
                    b"        with self.subTest('skipped'):\n            self.skipTest('fixture')\n        with self.subTest('passing'):\n            self.assertEqual",
                ),
                80,
            ),
        ):
            data = archive(
                ("project_module.py", tarfile.REGTYPE, b"expected = 7"),
                ("src/src_module.py", tarfile.REGTYPE, b"actual = 7"),
                ("tests/test_synthetic.py", tarfile.REGTYPE, source),
            )
            with self.subTest(status=status), tempfile.TemporaryDirectory() as work:
                system_packages = Path(work) / "image-packages"
                system_packages.mkdir()
                (system_packages / "image_dependency.py").write_text("constant = 7")
                (system_packages / "unwanted.pth").write_text(
                    "import sys; sys.exit(91)"
                )
                result = subprocess.run(
                    guest_command(work, system_packages=system_packages),
                    input=framed(data),
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stdout, runner._RECEIPTS[status])
                self.assertEqual(result.stderr, b"")
