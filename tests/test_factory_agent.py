import json
import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from oc_box import factory_agent, factory_relay, factory_result, factory_sandbox
from test_factory_sandbox import HOME, namespaces_available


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
        self.assertEqual(
            config["agents"]["title"]["model"], "github-copilot/claude-sonnet-4.5"
        )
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


if __name__ == "__main__":
    unittest.main()
