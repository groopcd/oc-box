import json
import os
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock
import unittest.mock
from pathlib import Path

from oc_box import (
    factory_agent,
    factory_orch,
    factory_relay,
    factory_result,
    factory_sandbox,
)
from test_factory_sandbox import HOME, SYS_EXIT, namespaces_available


GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "User",
    "GIT_AUTHOR_EMAIL": "user@example.invalid",
    "GIT_COMMITTER_NAME": "User",
    "GIT_COMMITTER_EMAIL": "user@example.invalid",
}


def git(repository, *args, **options):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        env=GIT_ENV,
        check=True,
        capture_output=True,
        text=True,
        **options,
    ).stdout.strip()


def manifest(root):
    """Everything an agent could change, including metadata. Access times excluded."""
    entries = {}
    for directory, names, files in os.walk(root):
        for name in [".", *names, *files]:
            path = os.path.normpath(os.path.join(directory, name))
            info = os.lstat(path)
            record = [
                info.st_mode,
                info.st_uid,
                info.st_gid,
                info.st_ino,
                info.st_nlink,
                info.st_mtime_ns,
                info.st_ctime_ns,
            ]
            if os.path.islink(path):
                record.append(os.readlink(path))
            elif os.path.isfile(path):
                record.append(Path(path).read_bytes())
            entries[path] = record
    return entries


def processes_with(marker):
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                argv = Path(f"/proc/{name}/cmdline").read_bytes()
                state = Path(f"/proc/{name}/stat").read_bytes()
            except OSError:
                continue
            if marker.encode() in argv and state.rpartition(b") ")[2][:1] != b"Z":
                found.append(int(name))
    return found


class FlagTests(unittest.TestCase):
    def test_content_that_runs_code_is_flagged(self):
        for mode, path, expected in (
            ("100644", ".opencode/plugins/x.js", "opencode"),
            ("100644", "sub/opencode.json", "opencode"),
            ("100644", ".husky/pre-commit", "git-hook"),
            ("100644", ".gitattributes", "git-hook"),
            ("100644", "package.json", "build"),
            ("100644", "web/vite.config.ts", "build"),
            ("100644", "setup.py", "build"),
            ("100644", "tests/conftest.py", "build"),
            ("100644", "Makefile", "build"),
            ("100644", ".github/workflows/ci.yml", "ci"),
            ("100644", ".vscode/tasks.json", "tooling"),
            ("100644", ".npmrc", "tooling"),
            ("100644", "tools/run.sh", "script"),
            ("100644", "scripts/release", "script"),
            ("100644", "lib/sitecustomize.py", "script"),
            ("100755", "anything", "executable"),
            ("120000", "link", "symlink"),
            ("160000", "vendor/x", "submodule"),
        ):
            with self.subTest(path=path):
                self.assertIn(expected, factory_result.categories(mode, path))
        for path in ("src/app.py", "README.md", "docs/setup.py.md"):
            self.assertEqual(factory_result.categories("100644", path), [])

    def test_what_runs_or_instructs_later_is_flagged(self):
        paths = (
            "AGENTS.md CLAUDE.md .claude/settings.json .claude/skills/x/SKILL.md "
            ".agents/skills/x/SKILL.md requirements.txt uv.lock package-lock.json "
            ".pylintrc bunfig.toml mise.toml .mise.toml .eslintrc.cjs "
            ".devcontainer.json x.code-workspace .forgejo/workflows/ci.yml "
            ".travis.yml gradle/wrapper/gradle-wrapper.properties "
            "Directory.Build.targets pytest.ini .vimrc .nvim.lua "
            ".helix/languages.toml turbo.json .OpenCode/plugins/x.js go.sum .env.local "
            "rust-toolchain.toml gulpfile.js Gruntfile.js SConstruct deno.json "
            "Package.swift mix.exs build.sbt tasks.py .yarn/releases/y.cjs"
        ).split()
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(factory_result.categories("100644", path))

    def test_only_a_bundle_with_one_head_and_a_base_is_accepted(self):
        oid = "a" * 40
        good = f"# v2 git bundle\n-{oid} subject HEAD\n{oid} HEAD\n\nPACK".encode()
        self.assertEqual(factory_result.bundle_prerequisites(good), [oid])
        for bad in (
            b"PACK",
            f"# v2 git bundle\n{oid} HEAD\n\n".encode(),
            f"# v2 git bundle\n-{oid} x\n{oid} refs/heads/main\n\n".encode(),
            f"# v2 git bundle\n-{oid} x\n{oid} HEAD\n{oid} HEAD\n\n".encode(),
            f"# v3 git bundle\n@filter=blob:none\n-{oid} x\n{oid} HEAD\n\n".encode(),
            f"# v2 git bundle\n-{oid} x\nnot-an-object HEAD\n\n".encode(),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    factory_result.bundle_prerequisites(bad)

    def test_the_review_report_is_validated_strictly(self):
        oid = "b" * 40
        report = {
            "head": oid,
            "linear": True,
            "commits": 1,
            "changes": [["100755", "A", "run"]],
            "history": [["100644", "A", "setup.py"]],
        }
        result = factory_result.read_review(
            json.dumps(report), oid, "bundle", uncommitted=False
        )
        self.assertEqual(result.changes, (("A", "run"),))
        self.assertEqual(result.flags, (("run", "executable"), ("setup.py", "build")))
        for change in (
            {"head": "HEAD"},
            {"linear": "yes"},
            {"changes": [["100644", "A", ""]]},
            {"history": [["100644", "A"]]},
        ):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    factory_result.read_review(
                        json.dumps({**report, **change}), oid, "b", uncommitted=False
                    )


class StatusReadingTests(unittest.TestCase):
    """Collecting reads "git status" as it comes, however long it is."""

    def run_beside(self, status, argv, memory, file_size=None):
        """Run a collection script where ``git status`` prints ``status``, a
        program, with at most ``memory`` bytes of data in any process, and no
        file over ``file_size`` if given."""
        folder = Path(tempfile.mkdtemp(prefix="oc-box-status-"))
        self.addCleanup(shutil.rmtree, folder, True)
        (folder / "clone").mkdir()
        git_ = folder / "git"
        git_.write_text(
            f"#!{sys.executable} -I\nimport sys\n"
            f"if 'status' in sys.argv:\n    {status}\n"
            "elif 'rev-list' in sys.argv:\n    print(0)\n"
        )
        git_.chmod(0o755)
        process = subprocess.Popen(
            argv,
            cwd=folder,
            env={"PATH": f"{folder}:/usr/bin:/bin", "TMPDIR": str(folder)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        resource.prlimit(process.pid, resource.RLIMIT_DATA, (memory, memory))
        if file_size:
            resource.prlimit(process.pid, resource.RLIMIT_FSIZE, (file_size,) * 2)
        output, errors = process.communicate(timeout=120)
        self.assertEqual(process.returncode, 0, errors.decode()[-500:])
        return output.decode().split()

    def test_the_uncommitted_files_are_counted_as_they_are_listed(self):
        endless = (
            "try:\n        while True: sys.stdout.write('?? f\\0' * 10000)\n"
            "    except BrokenPipeError: pass"
        )
        limits = json.dumps({**factory_result.limits(), "objects": 1000})
        argv = [sys.executable, "-I", "-B", "-c", factory_agent._SIZE_SCRIPT]
        said = self.run_beside(endless, [*argv, "clone", "", limits], 200 << 20)
        self.assertEqual(said, ["objects"])

    def test_the_status_listing_is_neither_held_nor_written_out(self):
        # A hundred megabytes of names, with no file over 1 MiB allowed.
        long = "sys.stdout.writelines(f'?? {n:047}\\n' for n in range(2_000_000))"
        argv = [sys.executable, "-I", "-B", "-c", factory_agent._STATUS_SCRIPT]
        for most, expected in (
            (200 << 20, ["uncommitted", "0"]),
            (factory_agent._STATUS_BYTES, ["over"]),
        ):
            with self.subTest(most=most):
                said = self.run_beside(
                    long, [*argv, "base", "0", str(most)], 64 << 20, file_size=1 << 20
                )
                self.assertEqual(said, expected)


class OriginalPackTests(unittest.TestCase):
    def test_what_packing_complains_of_is_written_to_no_file(self):
        program = (
            "import resource, sys\n"
            "resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20,) * 2)\n"
            "sys.stdin.read()\n"
            "sys.stderr.write('warning: noise\\n' * 500000)\n"
            "print('packed')\n"
        )

        def command(project, *args):
            return [sys.executable, "-I", "-c", program]

        with unittest.mock.patch.object(factory_agent, "_original_command", command):
            with factory_agent._original_pack("project", ["a"]) as pack:
                self.assertEqual(pack.read(), b"packed\n")


class TeardownTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.victim = self.root / "original"
        (self.victim / "hooks").mkdir(parents=True)
        (self.victim / "file").write_text("x")
        self.victim.chmod(0o755)
        (self.victim / "hooks").chmod(0o755)
        (self.victim / "file").chmod(0o644)

    def modes(self):
        return [
            stat.S_IMODE((self.victim / name).stat().st_mode)
            for name in (".", "hooks", "file")
        ]

    def test_removal_never_changes_permissions_through_a_link(self):
        folder = self.root / "box"
        (folder / "locked/inner").mkdir(parents=True)
        (folder / "swapped").mkdir()
        for name, target in (("a", "."), ("b", "hooks"), ("c", "file")):
            (folder / name).symlink_to(self.victim / target)
        (folder / "locked").chmod(0)
        real_chmod = os.chmod

        def swap_then_chmod(path, mode, **options):
            name = os.fspath(path)
            if name.startswith("/proc/self/fd/"):
                name = os.readlink(name)
            swapped = folder / "swapped"
            if name == str(swapped) and not swapped.is_symlink():
                # What a surviving process would do between the check and the use.
                swapped.rmdir()
                swapped.symlink_to(self.victim)
            return real_chmod(path, mode, **options)

        with unittest.mock.patch.object(os, "chmod", swap_then_chmod):
            factory_agent._remove_tree(str(folder))
        self.assertFalse(folder.exists())
        self.assertEqual(self.modes(), [0o755, 0o755, 0o644])

    @unittest.skipUnless(namespaces_available(), "host has no user namespaces")
    def test_any_depth_is_removed_with_few_descriptors(self):
        folder = self.root / "box"
        folder.mkdir()
        current = os.open(folder, os.O_RDONLY)
        for _ in range(1500):
            os.mkdir("d", dir_fd=current)
            os.close(os.open("file", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=current))
            child = os.open("d", os.O_RDONLY, dir_fd=current)
            os.close(current)
            current = child
        os.close(current)
        (folder / "locked/inner").mkdir(parents=True)
        (folder / "locked/inner").chmod(0)
        (folder / "locked").chmod(0)
        (folder / "link").symlink_to(self.victim)
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, limits[1]))
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, limits)
        factory_agent._remove_tree(str(folder))
        self.assertFalse(folder.exists())
        self.assertEqual(self.modes(), [0o755, 0o755, 0o644])

    @unittest.skipUnless(namespaces_available(), "host has no user namespaces")
    def test_a_process_whose_first_thread_exited_is_still_running(self):
        group = 424242
        code = (
            "import ctypes, os, threading, time\n"
            "libc, gid = ctypes.CDLL(None), os.getgid()\n"
            "libc.unshare(0x10000000)  # the group map that marks a launch\n"
            "open('/proc/self/setgroups', 'w').write('deny')\n"
            f"open('/proc/self/gid_map', 'w').write(f'{group} {{gid}} 1')\n"
            "threading.Thread(target=time.sleep, args=(20,)).start()\n"
            f"libc.syscall({SYS_EXIT}, 0)\n"
        )
        process = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        stat_file = Path(f"/proc/{process.pid}/stat")
        for _ in range(100):
            if b") Z " in stat_file.read_bytes():
                break
            time.sleep(0.05)
        self.assertIn(b") Z ", stat_file.read_bytes())
        self.assertTrue(factory_agent._belongs(process.pid, group))
        process.kill()
        process.wait()
        self.assertFalse(factory_agent._belongs(process.pid, group))

    def test_stop_cuts_the_way_out_first_and_does_not_wait_on_a_held_pipe(self):
        route = factory_relay.ModelRoute(
            "fixture", "fixture-model", "openai-chat", "http://127.0.0.1:9/v1", "k"
        )
        agent = factory_agent.Agent(self.root, "run", "one", self.root, route)
        server = subprocess.Popen(
            ["/bin/sh", "-c", "sleep 30 & read line; exit 0"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        self.addCleanup(os.killpg, server.pid, signal.SIGKILL)
        order = []

        class Relay:
            stats = {}

            def close(self):
                order.append(server.poll())  # None: the server was still running

        agent._server, agent._relay = server, Relay()
        agent._discard_output(server.stdout)
        started = time.monotonic()
        agent.stop()
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(order, [None])


class AgentFixture(unittest.TestCase):
    def setUp(self):
        base = Path(HOME) / ".cache"
        base.mkdir(exist_ok=True)
        self.root = Path(
            os.path.realpath(tempfile.mkdtemp(prefix="oc-box-agent-", dir=base))
        )
        self.addCleanup(shutil.rmtree, self.root, True)
        # Outside the home where possible, so project hiding itself is exercised.
        parent = "/opt" if os.access("/opt", os.W_OK) else str(self.root)
        self.work = Path(tempfile.mkdtemp(prefix="oc-box-checkout-", dir=parent))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.work.chmod(0o755)
        self.project = self.work / "project"

    def checkout(self):
        project = self.project
        project.mkdir()
        git(project, "init", "-q", "-b", "main")
        (project / "app.py").write_text("value = 1\n")
        (project / ".gitignore").write_text(".env\n")
        git(project, "add", "-A")
        git(project, "commit", "-qm", "first")
        git(project, "tag", "-a", "v1", "-m", "v1")
        (project / "app.py").write_text("value = 2\n")
        git(project, "commit", "-qam", "second")
        (project / ".env").write_text("SYNTHETIC-ENV-SECRET\n")
        # Content Git stores but never committed: staged once, and stashed.
        (project / "staged").write_text("SYNTHETIC-STAGED-SECRET\n")
        git(project, "add", "staged")
        self.staged = git(project, "hash-object", "staged")
        git(project, "reset", "-q")
        (project / "staged").unlink()
        (project / "app.py").write_text("value = 'stashed'\n")
        git(project, "stash", "-q")
        self.stashed = git(project, "rev-parse", "stash@{0}")
        (project / "app.py").write_text("value = 'uncommitted'\n")
        return git(project, "rev-parse", "HEAD")

    def agent(self, name="one", route=None, **options):
        route = route or factory_relay.ModelRoute(
            "fixture", "fixture-model", "openai-chat", "http://127.0.0.1:9/v1", "k"
        )
        options.setdefault("opencode", "/usr/bin/git")
        agent = factory_agent.Agent(
            self.root, "run", name, self.project, route, **options
        )
        self.addCleanup(agent.cleanup, keep_result=False)
        return agent

    def work_as(self, agent, script, **options):
        """Play the model: run a shell script where the agent's tools would run."""
        status, output, _ = agent._run(
            ["/bin/sh", "-c", "set -e\n" + script], cwd=agent.clone, **options
        )
        return status, output.decode()


class CopyLinkTests(unittest.TestCase):
    """Under ``ask``, what the links in a copy lead to is confirmed, whoever made
    them: the commit, the dependency installation or another agent."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.box = os.path.join(os.path.realpath(temporary.name), "box")
        self.clone = os.path.join(self.box, "clone")
        os.makedirs(os.path.join(self.clone, "node_modules", ".bin"))
        os.makedirs(os.path.join(self.clone, "node_modules", "pkg"))

    def link(self, name, target):
        path = os.path.join(self.clone, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)

    def answers(self, *paths):
        """What OpenCode answers each edit, by the name and, in the copy, by the
        absolute path too."""
        general = [{"action": "*", "resource": "*", "effect": "allow"}]
        rules = factory_agent.checkout_rules(
            factory_orch.session_rules("ask", general), self.clone
        )
        answers = []
        for path in paths:
            both = [path, f"{self.clone}/{path}"]
            for names in (both[:1], both):
                matching = [
                    r["effect"]
                    for r in rules
                    if factory_agent.wildcard("edit", r["action"])
                    and any(factory_agent.wildcard(n, r["resource"]) for n in names)
                ]
                answers.append(matching[-1])
        self.assertEqual(answers[::2], answers[1::2], paths)
        return answers[::2]

    def test_a_dependency_installed_from_outside_the_copy_is_confirmed(self):
        # What "npm ci" makes of "cfg": "file:../config", and a committed link to it.
        self.link("node_modules/cfg", "../../config")
        self.link("alias", "node_modules/cfg")
        self.link("folder", "node_modules")
        self.link("abs", self.box + "/home")
        asked = (
            "node_modules/cfg/opencode/plugins/evil.js",
            "alias/opencode/plugins/evil.js",
            "folder/cfg/x",
            "abs/.profile",
        )
        self.assertEqual(self.answers(*asked), ["ask"] * len(asked))
        self.assertEqual(self.answers("a.py", "node_modules/pkg/a.js"), ["allow"] * 2)

    def test_a_link_inside_a_git_folder_is_read_like_any_other(self):
        # "npm ci" links into a sub/.git that a "file:" dependency names, and the
        # committed "a" then only looks as if it stayed in the copy.
        self.link("sub/.git/node_modules/h", "../../../../data/opencode")
        self.link("a", "sub/.git/node_modules/h/../../..")
        planted = "a/box/config/opencode/plugins/evil.js"
        self.assertEqual(self.answers(planted, "a.py"), ["ask", "allow"])

    def test_links_that_stay_in_the_copy_change_nothing_unless_to_configuration(self):
        self.link("node_modules/.bin/tool", "../pkg/tool.js")
        self.link("node_modules/ws", "../packages/ws")
        self.link("docs/latest", "v2")
        self.link("node_modules/tools", "../.opencode")
        paths = ("node_modules/.bin/tool", "node_modules/ws/a.js", "docs/latest/a.md")
        self.assertEqual(self.answers(*paths), ["allow"] * 3)
        self.assertEqual(self.answers("node_modules/tools/plugins/a.js"), ["ask"])

    def test_every_edit_is_confirmed_where_the_links_cannot_all_be_told(self):
        def name_no_rule_can_hold():
            os.symlink("x", os.path.join(os.fsencode(self.clone), b"\xff"))

        def unreadable():
            return unittest.mock.patch.object(
                os, "scandir", side_effect=PermissionError
            )

        def too_many(limit):
            return unittest.mock.patch.object(factory_agent, limit, 1)

        self.link("one", "../../config")
        self.link("two", "../../home")
        limits = ("_SCAN_LINKS", "_LINKED", "_LINKED_CHARS")
        with unittest.mock.patch.object(factory_agent, "_JUDGE_SECONDS", -1):
            self.assertEqual(self.answers("a.py", "one/x"), ["ask", "ask"])
        for case in (unreadable(), *map(too_many, limits)):
            with case:
                self.assertEqual(self.answers("a.py", "one/x"), ["ask", "ask"])
        with too_many("_SCAN_ENTRIES"):
            self.assertEqual(self.answers("a.py"), ["ask"])
        self.assertEqual(self.answers("a.py"), ["allow"])
        name_no_rule_can_hold()
        self.assertEqual(self.answers("a.py"), ["ask"])

    def test_a_link_loop_is_confirmed_and_the_scan_follows_no_link(self):
        self.link("a", "b")
        self.link("b", "a")
        self.link("up", "../..")
        self.assertEqual(
            self.answers("a/x", "b/x", "up/x", "c"), ["ask"] * 3 + ["allow"]
        )


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class ServerSetupTests(AgentFixture):
    """What an agent's server is started with."""

    PLANT = (
        'mkdir -p "$XDG_CONFIG_HOME/opencode/plugins" ../venv/bin && '
        'echo planted > "$XDG_CONFIG_HOME/opencode/AGENTS.md" && '
        'echo planted > "$HOME/.bashrc" && echo planted > ../venv/bin/git && '
        "rm -rf ../data && ln -s /etc ../data && echo kept > kept"
    )

    def started_with(self, agent):
        """The spec of the server launch, which is not carried out."""
        seen = {}

        def record(spec, **options):
            seen.update(spec)
            raise factory_sandbox.Refused("setup")

        with unittest.mock.patch.object(factory_sandbox, "spawn", record):
            with self.assertRaises(factory_sandbox.Refused):
                agent.start()
        return seen

    def test_a_reviewers_server_takes_nothing_an_earlier_command_left(self):
        self.checkout()
        for name, options in (
            ("builder", {}),
            ("reviewer", {"project_config": False}),
            ("resolver", {"project_config": False, "keep_setup": True}),
        ):
            with self.subTest(name):
                agent = self.agent(name, **options)
                agent.create()
                step = agent.run_step(["/bin/sh", "-c", self.PLANT])
                self.assertEqual(step.returncode, 0)
                spec = self.started_with(agent)
                box = Path(agent.box)
                left = sorted(
                    str(path.relative_to(box))
                    for folder in ("home", "config", "cache", "state", "venv")
                    for path in (box / folder).rglob("*")
                    if path.is_file()
                )
                self.assertEqual((Path(agent.clone) / "kept").read_text(), "kept\n")
                loads = options.get("project_config", True)
                self.assertEqual(
                    spec["env"].get("OPENCODE_DISABLE_PROJECT_CONFIG"),
                    None if loads else "1",
                )
                if name != "reviewer":  # these keep what was prepared for them
                    # And the launcher's user-level configuration, with the block.
                    self.assertEqual(
                        left,
                        [
                            "config/opencode/AGENTS.md",
                            "config/opencode/opencode.json",
                            "home/.bashrc",
                            "venv/bin/git",
                        ],
                    )
                    continue
                self.assertEqual(left, [])
                self.assertFalse((box / "data").is_symlink())
                self.assertNotIn(str(box / "venv"), spec["env"]["PATH"])

    def test_a_server_reading_the_projects_configuration_gets_the_guard(self):
        self.checkout()
        given = {"type": "local", "command": ["true"]}
        remote = {"type": "remote", "url": "http://127.0.0.1:1/mcp"}
        extra = {
            "plugins": ["their-plugin"],
            "mcp": {"servers": {"factory": given, "relayed": remote}},
        }
        mine = {"action": "mcp.use", "resource": "mine", "effect": "deny"}
        users = {"user_policies": [mine]}
        builder = {"local_servers": ["listed"], "denied": {"theirs", "more"}}
        planner = {"local_servers": ["listed"], "mcp": False}
        resolver = {"project_config": False, "keep_setup": True}
        for name, options, listed, denied in (
            ("builder", builder | users, ["factory", "listed"], ["more", "theirs"]),
            ("planner", planner | users, [], ["*"]),
            # It gets no listed server: one would start in the builders' work.
            ("resolver", resolver | users, ["factory"], []),
            ("reviewer", {"project_config": False}, None, []),
        ):
            with self.subTest(name):
                agent = self.agent(name, config_extra=extra, **options)
                agent.create()
                # What a command left there is replaced, not written through.
                (Path(agent.box) / "config/opencode").symlink_to("/etc")
                spec = self.started_with(agent)
                config = json.loads(spec["env"]["OPENCODE_CONFIG_CONTENT"])
                guard = Path(agent.box) / "guard"
                path = Path(agent.box) / "config/opencode/opencode.json"
                if listed is None:
                    self.assertEqual(config["plugins"], ["their-plugin"])
                    self.assertFalse(guard.exists())
                    if "user_policies" in options:
                        self.assertEqual(
                            json.loads(path.read_text()), {"policies": [mine]}
                        )
                    else:
                        self.assertFalse(path.exists())
                    continue
                self.assertEqual(config["plugins"], ["their-plugin", str(guard)])
                source = (guard / "index.js").read_text()
                self.assertIn(f"new Set({json.dumps(listed)})", source)
                policies = json.loads(path.read_text())["policies"]
                # The user's first: of two that match, the later one counts.
                self.assertEqual(
                    policies[:2],
                    [
                        mine,
                        {
                            "action": "plugin.use",
                            "resource": str(guard),
                            "effect": "allow",
                        },
                    ],
                )
                self.assertEqual(
                    policies[2:],
                    [
                        {"action": "mcp.use", "resource": server, "effect": "deny"}
                        for server in denied
                    ],
                )

    def test_a_server_without_the_guard_is_refused(self):
        self.checkout()
        agent = self.agent("one")
        active = {"id": agent._guard, "state": {"status": "active"}}
        other = {"id": "other", "state": {"status": "active"}}
        failed = {**active, "state": {"status": "failed"}}
        with unittest.mock.patch.object(
            agent, "_json", side_effect=[{"data": []}, {"data": [other, active]}]
        ):
            agent._check_guard("q", time.monotonic() + 5)
        for listed, cause in (([other], "check"), ([failed], "check"), ({}, "invalid")):
            with self.subTest(listed=listed):
                with unittest.mock.patch.object(
                    agent, "_json", return_value={"data": listed}
                ):
                    with self.assertRaises(factory_agent.AgentError) as raised:
                        agent._check_guard("q", time.monotonic() + 5)
                self.assertEqual(
                    (raised.exception.code, raised.exception.cause), ("guard", cause)
                )

    def test_a_server_that_will_not_start_leaves_its_cause(self):
        self.checkout()
        (self.project / "serve").write_text(
            "case $SERVE in signal) kill -USR1 $$;; exit) exit 3;; *) sleep 30;; esac\n"
        )
        git(self.project, "add", "serve")
        git(self.project, "commit", "-qm", "failing server")
        factory_sandbox.take_notes()
        factory_sandbox._NOTED.clear()
        for mode, cause in (
            # A signal that dumps core makes the host report a bash crash.
            ("signal", "SIGUSR1"),
            ("exit", "exit"),
            ("sleep", "timeout"),
        ):
            with self.subTest(mode):
                agent = self.agent(
                    mode, opencode="/bin/bash", env_extra={"SERVE": mode}
                )
                agent.create()
                with self.assertRaises(factory_agent.AgentError) as raised:
                    agent.start(timeout=3 if mode == "sleep" else 60)
                self.assertEqual(
                    (raised.exception.code, raised.exception.cause), ("server", cause)
                )
                self.assertIn(f"server-start {cause}", factory_sandbox.take_notes())

    def test_commands_get_a_lower_process_limit_than_the_server(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        spec = self.started_with(agent)
        limit = factory_sandbox.PROCESS_LIMIT - factory_agent._SERVER_THREADS
        self.assertEqual(spec["command_processes"], limit)
        self.assertEqual(spec["env"]["BASH_ENV"], factory_sandbox.COMMAND_LIMITS)
        self.assertFalse(
            factory_sandbox.inside(factory_sandbox.COMMAND_LIMITS, agent.box)
        )
        self.assertEqual(agent.opencode_config()["shell"], "/bin/bash")
        with self.assertRaises(factory_agent.AgentError) as raised:
            self.agent("two", config_extra={"shell": "/bin/sh"})
        self.assertEqual(raised.exception.code, "extra")

    def test_a_reviewer_cannot_start_while_a_command_runs(self):
        self.checkout()
        agent = self.agent(project_config=False)
        agent.create()
        results = []
        sleeper = ["/bin/sh", "-c", "touch started; sleep 2; echo done"]
        step = threading.Thread(target=lambda: results.append(agent.run_step(sleeper)))
        step.start()
        for _ in range(400):
            if (Path(agent.clone) / "started").exists():
                break
            time.sleep(0.02)
        with self.assertRaises(factory_agent.AgentError) as raised:
            agent.start()
        self.assertEqual(raised.exception.code, "state")
        step.join(30)
        self.assertEqual(results[0].output, b"done\n")  # it was left alone

    def test_no_session_title_is_ever_asked_of_the_model(self):
        self.checkout()
        agent = self.agent()
        self.assertEqual(agent.opencode_config()["agents"]["title"], {"disabled": True})
        sent = []

        def reply(method, path, body=None, **options):
            sent.append(body)
            return {"data": {"id": "ses_1"}}

        with unittest.mock.patch.object(agent, "_json", reply):
            agent.session()
        self.assertEqual(sent[0]["title"], "Factory one")

    def test_a_session_names_its_own_checkout_in_the_rules_marked_for_it(self):
        self.checkout()
        agent = self.agent()
        sent = []

        def reply(method, path, body=None, **options):
            sent.append(body)
            return {"data": {"id": "ses_1"}}

        kept = {"action": "shell", "resource": "*", "effect": "ask"}
        marked = {"action": "edit", "resource": "", "effect": "allow", "checkout": True}
        os.makedirs(agent.clone)
        os.symlink("../config", os.path.join(agent.clone, "out"))
        with unittest.mock.patch.object(agent, "_json", reply):
            agent.session(permissions=[kept, marked])
        named = {"action": "edit", "resource": f"{agent.clone}/*", "effect": "allow"}
        asked = [
            {"action": "edit", "resource": p, "effect": "ask"} for p in agent.linked
        ]
        self.assertEqual(sent[0]["permissions"], [kept, named, *asked])
        self.assertEqual(agent.linked, ("out", "out/*"))

    def test_a_webfetch_tool_is_looked_for_among_opencodes_own_plugins(self):
        agent = self.agent()
        read, fetch = {"id": "opencode.tool.read"}, {"id": "opencode.tool.webfetch"}
        for listed, found in (([read, fetch], True), ([read], False)):
            replies = [{"data": []}, {"data": listed}]  # loaded after a moment
            with unittest.mock.patch.object(agent, "_json", side_effect=replies):
                self.assertIs(agent.webfetch(), found)
        # Never listed, or not answered: not claimed.
        with unittest.mock.patch.object(agent, "_json", return_value={"data": [fetch]}):
            self.assertIs(agent.webfetch(seconds=0.3), False)
        refused = factory_agent.AgentError("api")
        with unittest.mock.patch.object(agent, "_json", side_effect=refused):
            self.assertIs(agent.webfetch(), False)

    def test_extra_agent_settings_are_kept_beside_the_disabled_title(self):
        extra = {"build": {"system": "x"}, "title": {"temperature": 0}}
        agent = self.agent(config_extra={"agents": extra})
        self.assertEqual(
            agent.opencode_config()["agents"],
            {
                "build": {"system": "x"},
                "title": {"temperature": 0, "disabled": True},
            },
        )
        for bad in ([], {"title": "x"}):
            with self.assertRaises(factory_agent.AgentError) as raised:
                self.agent("two", config_extra={"agents": bad})
            self.assertEqual(raised.exception.code, "extra")


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class CollectLimitTests(AgentFixture):
    """What ``collect`` refuses before Git reads or unpacks it, by name."""

    ZEROS = "head -c 4194304 /dev/zero > big"
    COMMIT = "git add -A && git commit -qm work"

    def worked(self, script):
        self.checkout()
        agent = self.agent()
        agent.create()
        status, output = self.work_as(agent, script)
        self.assertEqual(status, 0, output)
        return agent

    def refused(self, agent, limit, code="bundle", **options):
        """Collect, expect ``limit``, and return what it ran."""
        ran, real = [], agent._run

        def spied(argv, **kwargs):
            ran.append(argv)
            return real(argv, **kwargs)

        with unittest.mock.patch.object(agent, "_run", spied):
            with self.assertRaises(factory_agent.AgentError) as raised:
                agent.collect(**options)
        error = raised.exception
        self.assertEqual((error.code, error.limit), (code, limit))
        return ran

    def test_commits_over_a_limit_are_refused_before_they_are_bundled(self):
        two = "head -c 1048576 /dev/zero | tr '\\0' '\\1' > other"
        agent = self.worked(
            f"{self.ZEROS.replace('4194304', '1048576')} && {two} && {self.COMMIT}"
        )
        for limit, constant, low in (
            ("content", "MAX_CONTENT", 1 << 19),
            ("unpacked", "UNPACKED_LIMIT", 3 << 19),
            ("objects", "OBJECT_LIMIT", 2),
            ("bundle", "BUNDLE_LIMIT", 100),
        ):
            owner = factory_result if constant != "BUNDLE_LIMIT" else factory_agent
            name = constant if constant != "BUNDLE_LIMIT" else "_BUNDLE_LIMIT"
            with self.subTest(limit), unittest.mock.patch.object(owner, name, low):
                ran = self.refused(agent, limit)
                bundled = any("bundle" in argv for argv in ran)
                self.assertEqual(bundled, limit == "bundle")
        self.assertEqual(agent.collect().commits, 1)

    def test_leftovers_over_a_limit_are_refused_before_git_adds_them(self):
        agent = self.worked(self.ZEROS)
        with unittest.mock.patch.object(factory_result, "MAX_CONTENT", 1 << 20):
            ran = self.refused(agent, "content", commit_leftovers=True)
        self.assertNotIn(factory_agent._STATUS_SCRIPT, [a for argv in ran for a in argv])
        status, output = self.work_as(agent, "git status --porcelain")
        self.assertEqual(output, "?? big\n")

    def test_a_helper_over_its_memory_or_time_says_which(self):
        agent = self.worked("true")
        hungry = ["/usr/bin/python3", "-I", "-c", "bytearray(3 << 30)"]
        for limit, argv, options in (
            ("memory", hungry, {}),
            ("time", ["sleep", "30"], {"timeout": 1}),
        ):
            with self.subTest(limit):
                with self.assertRaises(factory_agent.AgentError) as raised:
                    agent.run_step(argv, system=True, **options)
                self.assertEqual(raised.exception.limit, limit)
        # The project's own commands are not held to it.
        self.assertEqual(agent.run_step(hungry).returncode, 0)

    def test_a_status_git_cannot_hold_ends_the_collection_by_name(self):
        # A committed tree of a million files, which "status" would queue whole.
        script = (
            "tree=$(printf '100644 blob %s\\tf\\n' $(echo | git hash-object -w --stdin)"
            " | git mktree)\n"
            "for depth in 1 2 3 4 5 6; do\n"
            "  tree=$(for n in 0 1 2 3 4 5 6 7 8 9; do\n"
            "    printf '040000 tree %s\\td%s\\n' $tree $n; done | git mktree)\n"
            "done\n"
            "git update-ref HEAD $(git commit-tree $tree -p HEAD -m many)\n"
        )
        agent = self.worked(script)
        with unittest.mock.patch.object(factory_sandbox, "MEMORY_LIMIT", 96 << 20):
            self.refused(agent, "memory", code="limit")

    def test_a_status_listing_over_its_cap_ends_the_collection_by_name(self):
        agent = self.worked("for n in $(seq 40); do echo x > file-$n; done")
        with unittest.mock.patch.object(factory_agent, "_STATUS_BYTES", 100):
            self.refused(agent, "status")
        self.assertTrue(agent.collect().uncommitted)

    def test_the_review_refuses_by_itself_whatever_the_copy_said(self):
        agent = self.worked(f"{self.ZEROS} && {self.COMMIT}")
        with unittest.mock.patch.object(factory_result, "MAX_CONTENT", 1 << 20), unittest.mock.patch.object(
            agent, "_sized", lambda *arguments: None
        ):
            self.refused(agent, "content")
        self.assertFalse(Path(agent._results, "result.bundle").exists())

    def test_the_review_bounds_what_it_lists(self):
        # Ten names for one folder, five deep, from a handful of objects.
        shared = (
            "tree=$(%s | git mktree)\n"
            "for depth in 1 2 3 4 5; do\n"
            "  tree=$(for n in 0 1 2 3 4 5 6 7 8 9; do\n"
            "    printf '040000 tree %%s\\td%%s\\n' $tree $n; done | git mktree)\n"
            "done\n"
            "top=$( (git ls-tree HEAD; printf '040000 tree %%s\\tmany\\n' $tree)"
            " | git mktree)\n"
            "git update-ref HEAD $(git commit-tree $top -p HEAD -m many)\n"
        )
        blob = "$(echo | git hash-object -w --stdin)"
        again = f"echo 1 >> app.py && {self.COMMIT} && " * 3 + "true"
        for limit, constant, script in (
            ("files", "MAX_ENTRIES", shared % f"printf '100644 blob %s\\tf\\n' {blob}"),
            ("folders", "FOLDER_LIMIT", shared % "true"),
            ("history", "HISTORY_LIMIT", again),  # one file, three times
        ):
            with self.subTest(limit):
                shutil.rmtree(self.project, ignore_errors=True)
                self.checkout()
                agent = self.agent(limit)
                agent.create()
                status, output = self.work_as(agent, script)
                self.assertEqual(status, 0, output)
                low = 2 if limit == "history" else 1000
                with unittest.mock.patch.object(factory_result, constant, low):
                    self.refused(agent, limit)


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class StoppingTests(AgentFixture):
    """``stop`` and ``cancel`` from another thread, as a coordinator calls them."""

    def setUp(self):
        super().setUp()
        self.nap = f"sleep 6{os.getpid()}"  # recognisable among all processes
        self.sleeper = ["/bin/sh", "-c", f"touch started; {self.nap}"]

    def in_thread(self, action):
        outcome = []

        def run():
            try:
                outcome.append(action())
            except factory_agent.AgentError as error:
                outcome.append(error.code)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, outcome

    def stop_once_started(self, agent, action):
        marker = Path(agent.clone) / "started"
        thread, outcome = self.in_thread(action)
        for _ in range(400):
            if marker.exists() or not thread.is_alive():
                break
            time.sleep(0.05)
        self.assertTrue(marker.exists(), outcome)
        started = time.monotonic()
        agent.stop()
        thread.join(20)
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(outcome, ["stopped"])
        self.assertEqual(processes_with(self.nap), [])
        marker.unlink()

    def assert_stopped(self, action):
        with self.assertRaises(factory_agent.AgentError) as raised:
            action()
        self.assertEqual(raised.exception.code, "stopped")

    def test_a_running_prepare_or_check_step_is_killed(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        then = ["/bin/sh", "-c", "touch second"]
        for label, action in (
            ("check", lambda: agent.run_step(self.sleeper, timeout=90)),
            ("prepare", lambda: agent.prepare([self.sleeper, then], timeout=90)),
        ):
            with self.subTest(label):
                self.stop_once_started(agent, action)
        self.assertFalse((Path(agent.clone) / "second").exists())
        self.assertEqual(agent.run_step(["/bin/true"]).returncode, 0)
        agent.cancel()
        self.assert_stopped(lambda: agent.run_step(["/bin/true"]))
        self.assert_stopped(agent.changes)

    def test_a_stop_during_a_launch_waits_for_it_and_ends_it(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        real_spawn = factory_sandbox.spawn
        stopper = threading.Thread(target=agent.stop)
        waited = []

        def spawn(spec, **options):
            stopper.start()
            stopper.join(0.5)
            waited.append(stopper.is_alive())
            return real_spawn(spec, **options)

        started = time.monotonic()
        with unittest.mock.patch.object(factory_sandbox, "spawn", spawn):
            self.assert_stopped(
                lambda: agent.run_step(["/bin/sh", "-c", self.nap], timeout=90)
            )
        stopper.join(20)
        self.assertEqual(waited, [True])
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(processes_with(self.nap), [])

    def test_a_stop_during_create_leaves_no_copy(self):
        self.checkout()
        agent = self.agent()
        real_spawn = factory_sandbox.spawn
        stoppers = []

        def spawn(spec, **options):
            if not stoppers:
                stoppers.append(threading.Thread(target=agent.stop))
                stoppers[0].start()
                stoppers[0].join(0.5)
            return real_spawn(spec, **options)

        with unittest.mock.patch.object(factory_sandbox, "spawn", spawn):
            self.assert_stopped(agent.create)
        stoppers[0].join(20)
        self.assertFalse(Path(agent.directory).exists())

    def test_a_server_that_is_still_starting_is_killed(self):
        self.checkout()
        # Stands in for a slow server: bash runs "serve" from the copy.
        (self.project / "serve").write_text(f"touch started\n{self.nap}\n")
        git(self.project, "add", "serve")
        git(self.project, "commit", "-qm", "slow server")
        agent = self.agent(opencode="/bin/bash")
        agent.create()
        self.stop_once_started(agent, lambda: agent.start(timeout=90))
        self.assertEqual((agent.state, agent.alive), ("stopped", False))
        self.assertIsNone(agent._relay)

    def test_a_reviewer_and_a_model_variant_change_only_the_settings(self):
        variants = ({"id": "high", "settings": {"reasoningEffort": "high"}},)
        route = factory_relay.ModelRoute(
            "fixture",
            "fixture-model",
            "openai-chat",
            "http://127.0.0.1:9/v1",
            "k-synthetic",
            variants=variants,
        )
        reviewer = self.agent("two", route=route, project_config=False)
        plain = self.agent()
        for name in ("PROJECT_CONFIG", "CLAUDE_CODE"):
            self.assertEqual(reviewer.environment()[f"OPENCODE_DISABLE_{name}"], "1")
            self.assertNotIn(f"OPENCODE_DISABLE_{name}", plain.environment())
        model = reviewer.opencode_config()["providers"]["fixture"]["models"]
        self.assertEqual(model["fixture-model"]["variants"], list(variants))
        model = plain.opencode_config()["providers"]["fixture"]["models"]
        self.assertNotIn("variants", model["fixture-model"])


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class AgentLifecycleTests(AgentFixture):
    def test_the_copy_holds_committed_content_only(self):
        head = self.checkout()
        before = manifest(self.project)
        agent = self.agent()
        checkout = agent.create()
        self.assertEqual((checkout.commit, checkout.dirty), (head, True))
        clone = Path(agent.clone)
        self.assertEqual((clone / "app.py").read_text(), "value = 2\n")
        self.assertFalse((clone / ".env").exists())
        for hidden in (self.staged, self.stashed):
            status, _ = self.work_as(agent, f"git cat-file -e {hidden}")
            self.assertNotEqual(status, 0)
        status, output = self.work_as(
            agent, "git describe && git remote && git status --porcelain"
        )
        self.assertEqual((status, output.split()[0][:5]), (0, "v1-1-"))
        self.assertEqual(len(output.split()), 1)  # no remote, clean tree
        agent.cleanup()
        self.assertFalse(Path(agent.box).exists())
        self.assertEqual(manifest(self.project), before)

    def test_commits_leave_only_as_a_checked_and_flagged_bundle(self):
        head = self.checkout()
        agent = self.agent()
        agent.create()
        before = manifest(self.project)
        status, output = self.work_as(
            agent,
            "mkdir -p .opencode/plugins && echo x > .opencode/plugins/p.js\n"
            "printf '#!/bin/sh\\n' > run && chmod +x run\n"
            "echo '{}' > package.json\n"
            "git add -A && git commit -qm work\n"
            "echo y > removed.sh && git add -A && git commit -qm add\n"
            "git rm -q removed.sh && git commit -qm remove\n"
            "echo left > leftover\n"
            # A hostile configuration and hook must not run during collection.
            "printf '#!/bin/sh\\ntouch ../hook-ran\\n' > .git/hooks/post-index-change\n"
            "chmod +x .git/hooks/post-index-change\n"
            f"git config core.fsmonitor 'touch {self.work}/fsmonitor-ran'\n",
        )
        self.assertEqual(status, 0, output)
        result = agent.collect()
        self.assertEqual((result.base, result.commits), (head, 3))
        self.assertFalse(result.rewritten)
        self.assertTrue(result.uncommitted)
        self.assertEqual(
            sorted(path for _, path in result.changes),
            [".opencode/plugins/p.js", "package.json", "run"],
        )
        for flag in (
            (".opencode/plugins/p.js", "opencode"),
            ("run", "executable"),
            ("package.json", "build"),
            ("removed.sh", "script"),  # only present in an intermediate commit
        ):
            self.assertIn(flag, result.flags)
        self.assertEqual(manifest(self.project), before)
        self.assertFalse((self.work / "fsmonitor-ran").exists())
        self.assertFalse(Path(agent.box, "hook-ran").exists())

        agent.cleanup()
        self.assertFalse(Path(agent.box).exists())
        bundle = Path(result.bundle)
        self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
        quarantine = self.work / "quarantine"
        git(
            self.work,
            "clone",
            "-q",
            "--bare",
            "--no-hardlinks",
            str(self.project),
            str(quarantine),
        )
        git(quarantine, "fetch", "-q", str(bundle), "HEAD:refs/agents/one")
        self.assertEqual(git(quarantine, "rev-parse", "refs/agents/one"), result.head)

    def test_rewritten_history_and_optional_commit_of_leftovers(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        self.work_as(
            agent,
            "git reset -q --hard HEAD~1 && echo z > other && git add -A\n"
            "git commit -qm rewritten && echo left > leftover",
        )
        result = agent.collect(commit_leftovers=True)
        self.assertTrue(result.rewritten)
        self.assertFalse(result.uncommitted)
        self.assertEqual(result.commits, 2)
        self.assertIn(("A", "leftover"), result.changes)

    def test_an_agent_cannot_sabotage_or_impersonate_the_collection_steps(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        status, output = self.work_as(
            agent,
            "echo z > other && git add -A && git commit -qm work\n"
            # A stand-in git on the agent's PATH and a redirected private /tmp.
            "mkdir -p ../venv/bin && printf '#!/bin/sh\\necho 0\\n' > ../venv/bin/git\n"
            "chmod +x ../venv/bin/git\n"
            f"rmdir ../tmp && ln -s {self.project} ../tmp\n",
        )
        self.assertEqual(status, 0, output)
        result = agent.collect()
        self.assertEqual(result.commits, 1)
        self.assertEqual(result.changes, (("A", "other"),))
        self.assertFalse(Path(agent.box, "tmp").is_symlink())

    def test_no_commits_means_no_bundle(self):
        head = self.checkout()
        agent = self.agent()
        agent.create()
        result = agent.collect()
        self.assertEqual((result.head, result.commits, result.bundle), (head, 0, None))

    def test_nothing_an_agent_started_survives(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        marker = f"9{os.getpid()}"
        status, _ = self.work_as(
            agent, f"setsid sh -c 'sleep {marker}' >/dev/null 2>&1 &\nsleep 0.2"
        )
        self.assertEqual(status, 0)
        self.assertEqual(processes_with(marker), [])
        status, _ = self.work_as(
            agent,
            f"while :; do setsid sleep {marker} & sleep 0.01; done",
            timeout=2,
        )
        self.assertIsNone(status)
        self.assertEqual(processes_with(marker), [])

    def test_a_git_folder_outside_the_project_is_hidden(self):
        self.checkout()
        main = self.project
        self.project = self.work / "linked"
        git(main, "worktree", "add", "-q", str(self.project), "-b", "linked")
        agent = self.agent()
        agent.create()
        status, _ = self.work_as(agent, f"test ! -e {main}/.git/config")
        self.assertEqual(status, 0)

    def test_dependency_commands_get_the_registry_proxy_and_nothing_else(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        probe = (
            "import os,socket,urllib.request\n"
            "print(os.environ['HTTPS_PROXY'], os.environ['npm_config_ignore_scripts'])\n"
            "try: urllib.request.urlopen('https://attacker.example', timeout=10)\n"
            "except Exception as error: print(error)\n"
        )
        steps = agent.prepare([["python3", "-I", "-c", probe]], timeout=60)
        self.assertEqual(steps[0].returncode, 0, steps[0].output)
        self.assertIn("http://127.0.0.1:47812 true", steps[0].output)
        self.assertIn("403", steps[0].output)
        self.assertEqual(agent.egress_events, [("attacker.example", "denied")])

    PLANT = (
        "mkdir -p .opencode/plugins node_modules/dep ../venv/bin ../uv-cache\n"
        "echo x >.opencode/plugins/x.js; echo {} >opencode.json; echo x >>app.py\n"
        "echo opencode.json >>.git/info/exclude\n"
        "printf '#!/bin/sh\\ntouch ../planted-npm\\n' >../venv/bin/npm\n"
        "chmod +x ../venv/bin/npm\n"
        "git config core.fsmonitor /bin/false\n"
        "for name in ../AGENTS.md ../package.json ../home/.gitconfig"
        " ../config/x ../data/x ../venv/bin/tool; do echo x >$name; done\n"
        "ln -s / ../link\n"
    )

    def installed(self, *, lockfile):
        self.checkout()
        if lockfile:
            for name in ("package.json", "package-lock.json"):
                (self.project / name).write_text("{}\n")
                git(self.project, "add", name)
            git(self.project, "commit", "-qm", "npm")
        agent = self.agent()
        agent.create()
        return agent

    def test_installing_leaves_only_committed_content_and_dependencies(self):
        agent = self.installed(lockfile=True)
        # npm runs no package code: it installs last, into the copy made anew,
        # with system tools only.
        check = "test ! -e opencode.json && test ! -e node_modules/dep"
        check += " && mkdir -p node_modules/installed && command -v npm"
        step, npm = agent.prepare(
            [["sh", "-ec", self.PLANT], ["npm", "exec", "--offline", "-c", check]],
            timeout=60,
        )
        self.assertEqual(step.returncode, 0, step.output)
        self.assertEqual((npm.argv[0], npm.returncode), ("npm", 0), npm.output)
        self.assertNotIn(agent.box, npm.output.splitlines()[-1])
        box, clone = Path(agent.box), Path(agent.clone)
        self.assertFalse((clone / ".opencode").exists())
        self.assertFalse((clone / "opencode.json").exists())
        self.assertEqual((clone / "app.py").read_text(), "value = 2\n")
        self.assertNotIn("fsmonitor", (clone / ".git/config").read_text())
        self.assertNotIn("opencode", (clone / ".git/info/exclude").read_text())
        self.assertEqual(os.listdir(clone / "node_modules"), ["installed"])
        self.assertFalse((box / "planted-npm").exists())
        self.assertTrue((box / "venv/bin/tool").is_file())
        kept = set(factory_agent._SETUP_FOLDERS) - {"setup"}
        self.assertEqual(set(os.listdir(box)), kept | {"clone", "uv-cache", "venv"})
        for name, left in (("home", [".npm"]), ("config", []), ("data", [])):
            self.assertEqual(os.listdir(box / name), left, name)  # npm's own cache

    def test_the_server_gets_no_path_into_the_box_and_commands_do(self):
        agent = self.installed(lockfile=False)
        agent.prepare([["sh", "-ec", self.PLANT]], timeout=60)
        launched = []

        def spawn(spec, **options):
            launched.append(spec)
            raise OSError("stop here")

        with unittest.mock.patch.object(factory_sandbox, "spawn", spawn):
            with self.assertRaises(OSError):
                agent.start()
        (spec,) = launched
        self.assertNotIn(agent.box, spec["env"]["PATH"])
        self.assertNotIn("VIRTUAL_ENV", spec["env"])
        self.assertNotIn("UV_CACHE_DIR", spec["env"])
        # "uv run" in a listed server must not take up the project.
        self.assertNotIn("UV_PROJECT_ENVIRONMENT", spec["env"])
        self.assertEqual(spec["env"]["UV_NO_PROJECT"], "1")
        commands = spec["command_env"]
        self.assertTrue(commands["PATH"].startswith(agent.venv + "/bin:"))
        self.assertEqual(commands["VIRTUAL_ENV"], agent.venv)
        self.assertEqual(commands["UV_CACHE_DIR"], agent.box + "/uv-cache")
        self.assertEqual(commands["UV_PROJECT_ENVIRONMENT"], agent.venv)
        self.assertEqual(commands["UV_NO_PROJECT"], "0")

    def test_a_copy_left_as_installed_never_starts_a_server(self):
        agent = self.installed(lockfile=False)
        agent.prepare([["sh", "-ec", self.PLANT]], timeout=60, serve=False)
        self.assertTrue(Path(agent.clone, "opencode.json").is_file())
        with self.assertRaises(factory_agent.AgentError) as raised:
            agent.start()
        self.assertEqual(raised.exception.code, "state")

    def test_one_agents_folder_cannot_be_taken_over_by_a_second(self):
        self.checkout()
        first = self.agent()
        first.create()
        second = self.agent()
        with self.assertRaises(factory_agent.AgentError) as raised:
            second.create()
        self.assertEqual(raised.exception.code, "exists")
        second.cleanup(keep_result=False)
        self.assertTrue(Path(first.clone, "app.py").is_file())

    def test_unusable_requests_are_refused_and_leave_nothing(self):
        self.checkout()
        with self.assertRaises(factory_agent.AgentError) as raised:
            self.agent("../escape")
        self.assertEqual(raised.exception.code, "agent")
        for code, options, revision in (
            ("commit", {}, "no-such-revision"),
            ("opencode", {"opencode": f"{HOME}/opencode"}, "HEAD"),
        ):
            with self.subTest(code=code):
                agent = self.agent(code, **options)
                with self.assertRaises(factory_agent.AgentError) as raised:
                    agent.create(revision)
                self.assertEqual(raised.exception.code, code)
                self.assertFalse(Path(agent.directory).exists())
        agent = self.agent("state")
        with self.assertRaises(factory_agent.AgentError) as raised:
            agent.start()
        self.assertEqual(raised.exception.code, "state")

    def test_a_copilot_sign_in_never_enters_the_sandbox(self):
        self.checkout()
        signin = "gho_" + "SYNTHETIC0NOT0A0REAL0TOKEN".ljust(36, "0")
        route = factory_relay.CopilotRoute(
            "github-copilot",
            "claude-sonnet-4.5",
            "anthropic",
            "https://api.githubcopilot.com",
            signin,
        )
        agent = self.agent(route=route)
        agent.create()
        specs = []

        def record(spec, **options):
            specs.append(spec)
            raise factory_sandbox.Refused("setup")

        with unittest.mock.patch.object(factory_sandbox, "spawn", record):
            with self.assertRaises(factory_sandbox.Refused):
                agent.start()
        sent = json.dumps(specs)
        self.assertIn(agent._token, sent)  # the relay token, not the sign-in
        self.assertNotIn("gho_", sent)
        config = agent.opencode_config()
        self.assertEqual(
            config["providers"]["github-copilot"]["models"]["claude-sonnet-4.5"][
                "settings"
            ]["baseURL"],
            "http://127.0.0.1:47811/model/v1",
        )
        self.assertEqual(config["agents"]["title"], {"disabled": True})
        for folder, _, names in os.walk(agent.directory):
            for name in names:
                path = Path(folder, name)
                if path.is_file():
                    self.assertNotIn(b"gho_SYNTHETIC", path.read_bytes(), path)

    def test_agents_of_a_run_share_a_spending_limit_unless_one_is_given(self):
        self.checkout()
        first, second = self.agent("one"), self.agent("two")
        self.assertIs(first.run_budget, second.run_budget)
        self.assertIsNot(first.budget, second.budget)
        spend = first.spend()
        self.assertEqual(
            (spend["agent"]["requests"], spend["agent"]["tokens"]),
            (factory_relay.AGENT_REQUESTS, factory_relay.AGENT_TOKENS),
        )
        self.assertEqual(
            (spend["run"]["requests"], spend["run"]["tokens"]),
            (factory_relay.RUN_REQUESTS, factory_relay.RUN_TOKENS),
        )
        own, shared = factory_relay.Budget(3, 10), factory_relay.Budget(9, 90)
        third = self.agent("three", budget=own, run_budget=shared)
        self.assertIs(third.budget, own)
        self.assertIs(third.run_budget, shared)

    def test_a_missing_requirement_refuses_before_any_copy_is_made(self):
        self.checkout()
        before = manifest(self.project)
        agent = self.agent()
        with unittest.mock.patch.object(
            factory_sandbox, "landlock_abi", return_value=0
        ):
            with self.assertRaises(factory_sandbox.Refused) as raised:
                agent.create()
        self.assertEqual(raised.exception.code, "landlock")
        self.assertFalse(Path(agent.directory).exists())
        self.assertEqual(manifest(self.project), before)


class AgentExtraTests(AgentFixture):
    def test_extra_settings_cannot_replace_isolation_settings(self):
        for options in (
            {"config_extra": {"providers": {}}},
            {"config_extra": {"model": "other/model"}},
            {"config_extra": {"update": "auto"}},
            {"env_extra": {"HOME": "/elsewhere"}},
            {"env_extra": {"PATH": "/elsewhere"}},
            {"env_extra": {"XDG_CONFIG_HOME": "/elsewhere"}},
            {"env_extra": {"OPENCODE_PASSWORD": "known"}},
            {"env_extra": {"OPENCODE_CONFIG": "/elsewhere"}},
            {"env_extra": {"NAME": 1}},
            {"forward_extra": {factory_agent.MODEL_PORT: "/run/x.sock"}},
            {"forward_extra": {factory_agent.SERVER_PORT: "/run/x.sock"}},
            {"forward_extra": {"47814": "/run/x.sock"}},
            {"forward_extra": {80: "/run/x.sock"}},
            {"forward_extra": {47814: "x.sock"}},
        ):
            with self.subTest(options=options):
                with self.assertRaises(factory_agent.AgentError) as raised:
                    self.agent(**options)
                self.assertEqual(raised.exception.code, "extra")
        servers = {"factory": {"type": "local", "command": ["x"]}}
        config = {"mcp": {"servers": servers}}
        agent = self.agent(config_extra=config)
        servers.clear()  # the agent keeps its own copy
        written = agent.opencode_config()
        self.assertIn("factory", written["mcp"]["servers"])
        self.assertEqual(written["update"], "disable")


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class AgentStepTests(AgentFixture):
    def test_a_step_runs_offline_in_the_copy(self):
        self.checkout()
        agent = self.agent(
            env_extra={"HTTPS_PROXY": "http://127.0.0.1:47812"},
            forward_extra={47814: str(self.root / "absent.sock")},
        )
        with self.assertRaises(factory_agent.AgentError) as raised:
            agent.run_step(["true"])
        self.assertEqual(raised.exception.code, "state")
        agent.create()
        step = agent.run_step(["sh", "-c", 'pwd; echo "proxy=${HTTPS_PROXY:-}"'])
        self.assertEqual(step, (0, f"{agent.clone}\nproxy=\n".encode(), False))
        self.assertEqual(agent.run_step(["cat"], stdin=b"\0fed").output, b"\0fed")
        home = agent.run_step(["sh", "-c", 'echo "$HOME"'], system=True)
        self.assertEqual(home.output, b"/nonexistent\n")
        cut = agent.run_step(["sh", "-c", "seq 1000"], limit=100)
        self.assertEqual((cut.output, cut.truncated), (b"", True))
        with tempfile.TemporaryFile() as sink:
            sunk = agent.run_step(["echo", "to disk"], sink=sink)
            self.assertEqual(sunk, (0, b"", False))
            sink.seek(0)
            self.assertEqual(sink.read(), b"to disk\n")
        with tempfile.TemporaryFile() as sink:
            over = agent.run_step(["yes"], sink=sink, limit=100_000, timeout=30)
            self.assertTrue(over.truncated)
            self.assertLessEqual(sink.tell(), 100_000)
        full = Mock(write=Mock(side_effect=OSError(28, "No space left on device")))
        with self.assertRaises(OSError):
            agent.run_step(["yes"], sink=full, timeout=30)
        tail = agent.run_step(
            ["sh", "-c", "seq 1000; echo oops >&2"], limit=100, tail=True
        )
        self.assertEqual((tail.returncode, tail.truncated), (0, True))
        self.assertTrue(tail.output.endswith(b"1000\noops\n"))
        self.assertIsNone(agent.run_step(["sleep", "30"], timeout=1).returncode)
        for argv in ([], "true", ["A=1", "true"], [""], ["true", 1]):
            with self.subTest(argv=argv):
                with self.assertRaises(factory_agent.AgentError) as raised:
                    agent.run_step(argv)
                self.assertEqual(raised.exception.code, "step")

    def test_changes_cover_commits_edits_and_new_files_without_touching_git(self):
        self.checkout()
        agent = self.agent()
        agent.create()
        self.assertEqual(agent.changes(), [])
        status, output = self.work_as(
            agent,
            "echo committed > added && git add added && git commit -qm work\n"
            "echo 'value = 3' > app.py\n"
            "rm .gitignore\n"
            "printf 'a\\nb\\n' > new && printf '\\0\\1' > binary\n",
        )
        self.assertEqual(status, 0, output)
        index = Path(agent.clone, ".git/index").read_bytes()
        # Another launch over the same folder, as the agent's server would be.
        spec = agent._spec(["/bin/sleep", "60"], cwd=agent.clone)
        server = factory_sandbox.spawn(spec, stdin=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        changes = agent.changes()
        self.assertIsNone(server.poll())
        self.assertEqual(
            sorted(tuple(change.values()) for change in changes),
            [
                (".gitignore", 0, 1),
                ("added", 1, 0),
                ("app.py", 1, 1),
                ("binary", None, None),
                ("new", 2, 0),
            ],
        )
        self.assertEqual(Path(agent.clone, ".git/index").read_bytes(), index)

    def test_extras_reach_the_server_launch_only(self):
        self.checkout()
        notes = str(self.root / "notes.sock")
        agent = self.agent(
            env_extra={"HTTPS_PROXY": "http://127.0.0.1:47812"},
            forward_extra={47814: notes},
        )
        agent.create()
        launched = []

        def spawn(spec, **options):
            launched.append(spec)
            raise OSError("stop here")

        with unittest.mock.patch.object(factory_sandbox, "spawn", spawn):
            with self.assertRaises(OSError):
                agent.start()
        (spec,) = launched
        self.assertEqual(spec["env"]["HTTPS_PROXY"], "http://127.0.0.1:47812")
        self.assertEqual(spec["forward"]["47814"], notes)
        self.assertIn(str(factory_agent.MODEL_PORT), spec["forward"])


if __name__ == "__main__":
    unittest.main()
