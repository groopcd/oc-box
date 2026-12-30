"""Reinstalling the V2 plugin dependencies never costs a working install."""

import contextlib
import errno
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from oc_box import lifecycle_output, oc_box as box, sync_config as sync

VERSION = "2.5.1"
SDK = "node_modules/@opencode/plugin"
TAR = SDK + "/node_modules/tar"
# The floors 2.0.285 had, and the tar release that satisfies today's.
EARLIER_FLOORS = {"tar": (8, 1, 6), "minimatch": (11, 0, 10)}
EARLIER = tuple(
    (name, affected, EARLIER_FLOORS.get(name, fixed))
    for name, affected, fixed in sync.SDK_PATCH_RANGES
)
(NEW_TAR,) = (
    ".".join(map(str, fixed))
    for name, _, fixed in sync.SDK_PATCH_RANGES
    if name == "tar"
)
OLD_TAR = "8.1.6"


def earlier_release():
    return mock.patch.object(sync, "SDK_PATCH_RANGES", EARLIER)


def payload(entries):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as output:
        for name, text in entries.items():
            data = text.encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            output.addfile(member, io.BytesIO(data))
    return result.getvalue()


ARCHIVE = payload({"opencode.json": "{}", "package.json": '{"dependencies":{}}'})


def npm_install(config, tar):
    """What npm leaves behind: a lock, an inventory and the packages."""
    shutil.rmtree(config / "node_modules", ignore_errors=True)
    packages = {SDK: {"version": VERSION}, TAR: {"version": tar}}
    for location, item in packages.items():
        (config / location).mkdir(parents=True, exist_ok=True)
        (config / location / "package.json").write_text(json.dumps(item))
    lock = json.dumps({"lockfileVersion": 3, "packages": packages})
    (config / "package-lock.json").write_text(lock)
    (config / "node_modules/.package-lock.json").write_text(lock)
    (config / "node_modules" / tar).touch()


class Crash(BaseException):
    pass


@contextlib.contextmanager
def crash_at(step):
    """Stop before the numbered change to the file system."""
    count = [0]

    def guarded(real):
        def call(*args, **kwargs):
            count[0] += 1
            if count[0] == step:
                raise Crash
            return real(*args, **kwargs)

        return call

    patches = [
        (Path, "rename", guarded(Path.rename)),
        (Path, "unlink", guarded(Path.unlink)),
        (Path, "mkdir", guarded(Path.mkdir)),
        (sync, "write_cache_state", guarded(sync.write_cache_state)),
        (sync.shutil, "copy2", guarded(shutil.copy2)),
        (sync.shutil, "rmtree", guarded(shutil.rmtree)),
    ]
    with contextlib.ExitStack() as stack:
        for target, name, replacement in patches:
            # A plain function, so that Path methods still receive the path.
            stack.enter_context(
                mock.patch.object(
                    target,
                    name,
                    lambda *a, _call=replacement, **k: _call(*a, **k),
                )
            )
        yield


class Workspace:
    def __init__(self, test, standalone):
        temporary = tempfile.TemporaryDirectory()
        test.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.standalone = standalone
        self.config = self.home / ".config/opencode"
        self.previous = self.config / sync.PREVIOUS_SDK
        self.state = self.config.parent / sync.SDK_STATE_NAME

    def sync(self):
        return sync.sync_config(self.home, ARCHIVE, VERSION, standalone=self.standalone)

    def install_earlier(self):
        with earlier_release():
            self.sync()
            npm_install(self.config, OLD_TAR)
            assert sync.mark_sdk_installed(self.home, VERSION)
        return self.installed()

    def installed(self):
        files = ("package.json", "package-lock.json")
        return (
            [(self.config / name).read_text() for name in files],
            self.state.read_text(),
            sorted(path.name for path in (self.config / "node_modules").iterdir()),
        )

    def leftovers(self):
        return sorted(p.name for p in self.config.glob(sync.PREVIOUS_SDK + "*"))


class ReinstallTests(unittest.TestCase):
    def each_mode(self):
        for standalone in (False, True):
            with self.subTest(standalone=standalone):
                yield Workspace(self, standalone)

    def test_npm_works_in_place_with_the_old_modules_out_of_its_way(self):
        for space in self.each_mode():
            space.install_earlier()

            self.assertFalse(space.sync())

            self.assertFalse((space.config / "node_modules").exists())
            self.assertTrue((space.previous / "node_modules" / OLD_TAR).exists())
            self.assertFalse((space.config / "package-lock.json").exists())
            manifest = (space.config / "package.json").read_text()
            self.assertIn(f"tar@>=0.0.0 <={NEW_TAR}", manifest)

    def test_failed_install_is_restored_and_an_earlier_release_reuses_it(self):
        for space in self.each_mode():
            before = space.install_earlier()
            space.sync()
            npm_install(space.config, OLD_TAR)  # refused: too old for this release
            self.assertFalse(sync.mark_sdk_installed(space.home, VERSION))

            sync.restore_previous_sdk(space.config)

            self.assertEqual(space.installed(), before)
            self.assertEqual(space.leftovers(), [])
            with earlier_release():
                self.assertTrue(space.sync())
            self.assertEqual(space.installed(), before)

    def test_restored_old_install_is_still_not_accepted_by_this_release(self):
        for space in self.each_mode():
            space.install_earlier()
            space.sync()
            sync.restore_previous_sdk(space.config)

            self.assertFalse(sync.sdk_modules_match(space.config, VERSION))
            self.assertFalse(space.sync())

    def test_checked_install_replaces_the_old_one_and_is_reused(self):
        for space in self.each_mode():
            space.install_earlier()
            space.sync()
            npm_install(space.config, NEW_TAR)

            self.assertTrue(sync.mark_sdk_installed(space.home, VERSION))

            self.assertEqual(space.leftovers(), [])
            self.assertTrue(space.sync())
            self.assertTrue((space.config / "node_modules" / NEW_TAR).exists())

    def assert_nothing_lost(self, space, before):
        """The next start has the checked new set, or can still give back the old."""
        if space.sync():
            self.assertTrue(sync.sdk_modules_match(space.config, VERSION))
            self.assertEqual(space.leftovers(), [])
            return True
        sync.restore_previous_sdk(space.config)
        self.assertEqual(space.installed(), before)
        self.assertEqual(space.leftovers(), [])
        return False

    def test_marked_install_wins_if_the_old_one_was_not_dropped_yet(self):
        for space in self.each_mode():
            space.install_earlier()
            space.sync()
            npm_install(space.config, NEW_TAR)
            with (
                mock.patch.object(sync, "discard_previous_sdk", side_effect=Crash),
                self.assertRaises(Crash),
            ):
                sync.mark_sdk_installed(space.home, VERSION)

            self.assertTrue(space.sync())

            self.assertEqual(space.leftovers(), [])
            self.assertTrue((space.config / "node_modules" / NEW_TAR).exists())

    def test_finished_but_unmarked_install_is_not_accepted(self):
        # npm ends after writing its inventory, for one with a failed postinstall.
        for space in self.each_mode():
            space.install_earlier()
            space.sync()
            npm_install(space.config, NEW_TAR)

            self.assertFalse(space.sync())

            self.assertTrue((space.previous / "node_modules" / OLD_TAR).exists())

    def test_a_start_killed_at_any_step_keeps_a_complete_install(self):
        def install(space):
            space.sync()
            npm_install(space.config, NEW_TAR)
            sync.mark_sdk_installed(space.home, VERSION)

        def fail(space):
            space.sync()
            npm_install(space.config, NEW_TAR)  # complete, but npm reported failure
            sync.restore_previous_sdk(space.config)

        def recover(space):
            space.sync()
            npm_install(space.config, NEW_TAR)
            sync.recover_previous_sdk(space.config)

        for standalone in (False, True):
            for story in (install, fail, recover):
                outcomes = set()
                for step in range(1, 200):
                    space = Workspace(self, standalone)
                    before = space.install_earlier()
                    try:
                        with crash_at(step):
                            story(space)
                        break
                    except Crash:
                        pass
                    with self.subTest(
                        standalone=standalone, story=story.__name__, step=step
                    ):
                        outcomes.add(self.assert_nothing_lost(space, before))
                else:
                    self.fail("The start never ran to completion.")
                # Only an install that was marked is ever taken as the new one.
                self.assertEqual(
                    outcomes, {False, True} if story is install else {False}
                )

    def test_modules_that_cannot_be_renamed_are_left_to_npm_as_before(self):
        rename = Path.rename

        def busy(source, target):
            if source.name == "node_modules" and sync.PREVIOUS_SDK in str(target):
                raise OSError(errno.EBUSY, "mount point")
            return rename(source, target)

        for space in self.each_mode():
            space.install_earlier()

            with mock.patch.object(Path, "rename", busy):
                self.assertFalse(space.sync())

            self.assertEqual(space.leftovers(), [])
            # As released: a standalone sync keeps them, a mirrored one does not.
            self.assertEqual(
                (space.config / "node_modules" / OLD_TAR).exists(), space.standalone
            )

        space = Workspace(self, True)
        space.install_earlier()
        (space.config / "node_modules").rename(space.home / "elsewhere")
        (space.config / "node_modules").symlink_to(space.home / "elsewhere")
        space.sync()
        self.assertEqual(space.leftovers(), [])
        self.assertTrue((space.home / "elsewhere" / OLD_TAR).exists())

    def test_folder_without_a_saved_state_is_not_restored_from(self):
        space = Workspace(self, True)
        before = space.install_earlier()
        (space.previous / "node_modules").mkdir(parents=True)

        sync.restore_previous_sdk(space.config)
        sync.recover_previous_sdk(space.config)

        self.assertEqual(space.installed(), before)

    def test_restore_first_stops_an_npm_left_running(self):
        space = Workspace(self, True)
        space.install_earlier()
        space.sync()
        sleep = [sys.executable, "-c", "import time; time.sleep(60)"]
        name, value = sync.INSTALL_MARKER.split("=")
        abandoned = subprocess.Popen(sleep, env={**os.environ, name: value})
        other = subprocess.Popen(sleep)
        try:
            sync.restore_previous_sdk(space.config)

            self.assertEqual(abandoned.wait(timeout=5), -9)
            self.assertIsNone(other.poll())
        finally:
            for process in (abandoned, other):
                process.kill()
                process.wait()


class NestedJsonTests(unittest.TestCase):
    def test_deeply_nested_files_are_ignored_instead_of_crashing_the_start(self):
        for depth in (100, 200_000):
            nested = "[" * depth + "]" * depth
            text = '{"dependencies":{},"overrides":' + nested + "}"
            for name in (
                "package.json",
                "package-lock.json",
                "node_modules/.package-lock.json",
                f"{SDK}/package.json",
                f"../{sync.SDK_STATE_NAME}",
                sync.SYNC_STAMP_NAME,
                f"{sync.PREVIOUS_SDK}/{sync.SDK_STATE_NAME}",
            ):
                for standalone in (False, True):
                    with self.subTest(depth=depth, name=name, standalone=standalone):
                        space = Workspace(self, standalone)
                        space.install_earlier()
                        target = space.config / name
                        target.parent.mkdir(exist_ok=True)
                        target.write_text(text)

                        space.sync()

    def test_read_json_refuses_nesting_past_the_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "value.json"
            for depth, accepted in ((64, True), (66, False), (200_000, False)):
                with self.subTest(depth=depth):
                    path.write_text("[" * depth + "]" * depth)
                    self.assertEqual(sync.read_json(path) is not None, accepted)


class RegistryCheckTests(unittest.TestCase):
    def check(self, script, timeout=60):
        # The fake answers "npm config list" with no settings unless told to.
        if "sys.argv" not in script:
            script = f"if sys.argv[1] == 'config': print('{{}}'); sys.exit()\n{script}"
        with tempfile.TemporaryDirectory() as name:
            npm = Path(name) / "npm"
            npm.write_text(f"#!{sys.executable}\nimport sys, time\n{script}\n")
            npm.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": name}):
                return sync.check_registry(name, timeout=timeout)

    def test_only_a_host_that_cannot_be_reached_counts_as_down(self):
        def failing(prefix, code):
            return (
                f"sys.stderr.write('{prefix} code {code}\\n"
                "npm error request to https://user:secret@npm.example failed\\n');"
                "sys.exit(1)"
            )

        down, silent = sync.REGISTRY_DOWN, sync.REGISTRY_SILENT
        for script, expected in (
            ("pass", 0),
            (failing("npm error", "ECONNREFUSED"), down),
            (failing("npm ERR!", "EAI_AGAIN"), down),
            (failing("npm error", "ENOTFOUND"), down),
            (failing("npm error", "ENETUNREACH"), down),
            (failing("npm error", "FETCH_ERROR"), silent),
            (failing("npm error", "ECONNRESET"), silent),
            (failing("npm ERR!", "ERR_SOCKET_TIMEOUT"), silent),
            (failing("npm error", "E404"), 0),
            (failing("npm error", "E401"), 0),
            (failing("npm error", "ENOTCACHED"), 0),
            (failing("npm error", "SELF_SIGNED_CERT_IN_CHAIN"), 0),
            ("sys.exit(1)", 0),
        ):
            out, errors = io.StringIO(), io.StringIO()
            with (
                self.subTest(script=script),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(errors),
            ):
                self.assertEqual(self.check(script), expected)
                self.assertEqual(out.getvalue() + errors.getvalue(), "")

    def test_an_unreachable_default_leaves_npm_alone_beside_another_registry(self):
        script = (
            "if sys.argv[1] == 'ping':\n"
            "    sys.stderr.write('npm error code ENOTFOUND\\n'); sys.exit(1)\n"
            'print(\'{"@scope:registry": "https://npm.example/"}\')'
        )
        self.assertEqual(self.check(script), sync.REGISTRY_SILENT)

    def test_a_check_without_reply_is_given_up_with_its_child_processes(self):
        child = (
            "import subprocess; subprocess.Popen([sys.executable, '-c', "
            "'import time; time.sleep(30)']); time.sleep(30)"
        )
        self.assertEqual(self.check(child, timeout=1), sync.REGISTRY_SILENT)


class LauncherInstallTests(unittest.TestCase):
    FAILED = "Installing OpenCode plugin dependencies failed (exit 1)."

    def prepare(self, registry=0, failure=None):
        def run(command, **_options):
            if failure and "npm" in command:
                raise failure
            code = registry if "check-registry" in command else 0
            output = "[]" if "export" in command else ""
            return subprocess.CompletedProcess(command, code, output, "")

        with (
            tempfile.TemporaryDirectory() as name,
            lifecycle_output.invocation("start", Path(name)),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            mock.patch.dict(os.environ, {"OPENCODE_AUTH_CONTENT": ""}),
            mock.patch.object(lifecycle_output, "record"),
            mock.patch.object(box, "ensure_opencode_version"),
            mock.patch.object(box, "config_archive", return_value=b"archive"),
            mock.patch.object(box, "private_host_env", return_value={}),
            mock.patch.object(box, "host_command", side_effect=lambda _, *a: a),
            mock.patch.object(
                box,
                "exec_command",
                side_effect=lambda _data, command: box.ContainerCommand(command, {}),
            ),
            mock.patch.object(box, "run", side_effect=run) as execute,
            mock.patch.object(
                box.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 0, b"Plugin dependencies will be resolved.", b""
                ),
            ),
        ):
            self.calls = execute.call_args_list
            box.prepare_runtime(
                Path(name) / "workspace.json", {"home": "/root"}, VERSION
            )

    def commands(self):
        return [list(call.args[0]) for call in self.calls]

    def npm(self):
        return [command for command in self.commands() if "npm" in command]

    def restored(self):
        return any(command[-1] == "restore-sdk" for command in self.commands())

    def test_install_runs_in_the_config_folder_and_nothing_is_restored(self):
        for registry in (0, sync.REGISTRY_DOWN, sync.REGISTRY_SILENT):
            with self.subTest(registry=registry):
                self.prepare(registry=registry)
                self.assertFalse(self.restored())
                self.assertEqual(len(self.npm()), 2)
                for command in self.npm():
                    self.assertEqual(command[:2], ["env", sync.INSTALL_MARKER])
                    self.assertIn("/root/.config/opencode", command)
                    # Cache first and shorter waits, for a lost host only.
                    for option in (
                        "--prefer-offline",
                        "--fetch-retry-maxtimeout=10000",
                    ):
                        self.assertEqual(
                            option in command, registry == sync.REGISTRY_DOWN
                        )
                    self.assertFalse({"--offline", "--fetch-retries=0"} & set(command))

    def test_failure_restores_and_names_the_network_if_the_check_got_no_reply(self):
        for registry, network in (
            (0, False),
            (sync.REGISTRY_DOWN, True),
            (sync.REGISTRY_SILENT, True),
        ):
            with self.subTest(registry=registry):
                with self.assertRaises(box.BoxError) as raised:
                    self.prepare(registry, box.BoxError(self.FAILED))
                self.assertTrue(self.restored())
                message = str(raised.exception)
                self.assertTrue(message.startswith(self.FAILED))
                self.assertEqual("network access" in message, network)
                self.assertEqual(
                    "Conversations and files are not affected" in message, network
                )

    def test_interrupted_install_restores_and_stays_an_interruption(self):
        with self.assertRaises(KeyboardInterrupt):
            self.prepare(sync.REGISTRY_DOWN, KeyboardInterrupt())
        self.assertTrue(self.restored())


if __name__ == "__main__":
    unittest.main()
