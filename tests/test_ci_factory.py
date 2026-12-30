"""CI runs every Factory smoke, always for a release, and elsewhere when it can matter."""

import ast
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "ci_factory_changes", APP / "tools/ci_factory_changes.py"
)
changes = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(changes)

CI = (APP / ".github/workflows/ci.yml").read_text()


def job(name, text=CI):
    found = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)", text)
    assert found, name
    return found[1]


def folded(text, key, indent):
    """The value of a ``key: >-`` block at ``indent`` spaces, on one line."""
    pattern = rf"(?m)^{' ' * indent}{key}: >-\n((?:{' ' * (indent + 2)}.*\n)+)"
    return " ".join(re.search(pattern, text)[1].split())


def evaluate(expression, context, cancelled=False):
    """A GitHub expression made of the few things these workflows use."""
    text = expression.replace("&&", " and ").replace("||", " or ")
    text = re.sub(r"!(?!=)", " not ", text)
    for key in sorted(context, key=len, reverse=True):
        text = text.replace(key, repr(context[key]))
    functions = {"startsWith": str.startswith, "cancelled": lambda: cancelled}
    return eval(text.strip(), {"__builtins__": {}}, functions)


def github(event, ref="refs/heads/devel", run_id=7):
    return {"github.event_name": event, "github.ref": ref, "github.run_id": run_id}


def legs():
    """``[{suite, ..., smokes: [command, ...]}, ...]`` of the factory matrix."""
    block = job("factory").split("        include:\n")[1].split("    steps:\n")[0]
    found = []
    for entry in re.split(r"(?m)^          - ", block)[1:]:
        head, commands = entry.split("smokes: |\n")
        leg = dict(
            line.strip().split(": ", 1) for line in head.splitlines() if line.strip()
        )
        leg["smokes"] = [line.strip() for line in commands.splitlines() if line.strip()]
        found.append(leg)
    return found


def smoke_runs():
    """``(script, arguments)`` of every command of every leg."""
    for leg in legs():
        for command in leg["smokes"]:
            found = re.search(r"tests/(smoke_factory_\w+\.py)(.*)$", command)
            yield found[1], found[2].split()


class ConcurrencyTests(unittest.TestCase):
    def test_only_a_newer_push_to_a_working_branch_cancels_a_run(self):
        for name, prefix in (("ci.yml", "ci-"), ("distros.yml", "distros-")):
            text = (APP / ".github/workflows" / name).read_text()
            block = text.split("\nconcurrency:\n")[1].split("\n\n")[0] + "\n"
            group = folded(block, "group", 2)
            cancel = folded(block, "cancel-in-progress", 2)
            self.assertTrue(group.startswith(prefix + "${{ "))

            def decide(context):
                inner = group[len(prefix) + 3 : -2]
                return (
                    f"{prefix}{evaluate(inner, context)}",
                    bool(evaluate(cancel[3:-2], context)),
                )

            for ref in ("refs/heads/fix/a", "refs/heads/feature/b"):
                with self.subTest(workflow=name, ref=ref):
                    self.assertEqual(decide(github("push", ref)), (prefix + ref, True))
            # Publishing calls these workflows with its own event.
            for event, ref in (
                ("push", "refs/heads/devel"),
                ("push", "refs/heads/master"),
                ("release", "refs/tags/v1.0.0"),
                ("workflow_dispatch", "refs/heads/devel"),
                ("workflow_dispatch", "refs/heads/fix/a"),
                ("pull_request", "refs/pull/1/merge"),
                ("schedule", "refs/heads/devel"),
            ):
                with self.subTest(workflow=name, event=event, ref=ref):
                    self.assertEqual(decide(github(event, ref)), (prefix + "7", False))


class FactoryJobTests(unittest.TestCase):
    def steps(self):
        """The factory job's steps, and the condition of each (None for none)."""
        block = job("factory").split("    steps:\n", 1)[1]
        found = []
        for step in re.split(r"(?m)^(?=      - )", block):
            if not step.strip().startswith("- "):
                continue
            one = re.search(r"(?m)^(?:      - |        )if: (?!>-)(.+)$", step)
            if "if: >-\n" in step:
                found.append((step, folded(step, "if", 8)))
            else:
                found.append((step, one[1] if one else None))
        return found

    def test_changes_are_judged_only_for_pushes_to_working_branches(self):
        step, condition = next(s for s in self.steps() if "id: changes\n" in s[0])
        self.assertIn("        run: python3 -B tools/ci_factory_changes.py\n", step)
        # A detection that breaks leaves no answer, which means run.
        self.assertIn("        continue-on-error: true\n", step)
        for event, ref, expected in (
            ("push", "refs/heads/fix/a", True),
            ("push", "refs/heads/feature/b", True),
            ("push", "refs/heads/devel", False),
            ("push", "refs/heads/master", False),
            ("release", "refs/tags/v1.0.0", False),
            ("workflow_dispatch", "refs/heads/fix/a", False),
            ("pull_request", "refs/pull/1/merge", False),
            ("schedule", "refs/heads/devel", False),
        ):
            with self.subTest(event=event, ref=ref):
                self.assertEqual(
                    bool(evaluate(condition, github(event, ref))), expected
                )

    def test_the_smokes_are_left_out_only_on_a_certain_no(self):
        steps = self.steps()
        first = next(i for i, (step, _) in enumerate(steps) if "id: changes\n" in step)
        self.assertEqual(first, 1)  # only the checkout comes before it
        work = [s for s in steps[first + 1 :] if "::notice::" not in s[0]]
        self.assertEqual(len(work), 5)
        for step, condition in work:
            for answer, expected in (("", True), ("true", True), ("false", False)):
                with self.subTest(step=step.splitlines()[0], answer=answer):
                    context = {
                        "steps.changes.outputs.run": answer,
                        "matrix.browser": True,
                    }
                    self.assertEqual(bool(evaluate(condition, context)), expected)

    def test_publishing_runs_every_job_of_this_workflow(self):
        # tools/check_prior_validation.py reuses a validation only when every
        # nested job succeeded, so one skipped by condition would end all reuse.
        self.assertNotRegex(CI, r"(?m)^    (if|needs):")

    def test_every_smoke_screen_size_and_half_still_runs(self):
        present = {path.name for path in (APP / "tests").glob("smoke_factory_*.py")}
        runs = list(smoke_runs())
        self.assertEqual({script for script, _ in runs}, present)

        def arguments(script):
            return sorted(args for name, args in runs if name == script)

        screens = ast.parse((APP / "tests/smoke_factory_screens.py").read_text())
        sizes = next(
            ast.literal_eval(node.value)
            for node in screens.body
            if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "SIZES"
        )
        self.assertEqual(
            arguments("smoke_factory_actions.py"),
            sorted(["--size", f"{columns}x{rows}"] for columns, rows in sizes),
        )
        self.assertEqual(
            arguments("smoke_factory_orch.py"), [["--part", "1"], ["--part", "2"]]
        )
        for script in present - {
            "smoke_factory_actions.py",
            "smoke_factory_orch.py",
            "smoke_factory_tui_v2.py",
        }:
            with self.subTest(script=script):
                self.assertEqual(arguments(script), [[]])

    def test_the_two_halves_hold_every_orchestrator_scenario(self):
        tree = ast.parse((APP / "tests/smoke_factory_orch.py").read_text())
        functions = {
            node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
        }

        def called(node):
            return {
                call.func.id
                for call in ast.walk(node)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            }

        halves = {}
        for node in ast.walk(functions["main"]):
            if isinstance(node, ast.If):
                found = re.fullmatch(
                    r"args\.part in \(None, ([12])\)", ast.unparse(node.test)
                )
                if found:
                    halves[found[1]] = set().union(*map(called, node.body))
        self.assertEqual(set(halves), {"1", "2"})
        reached, waiting = set(), list(halves["1"] | halves["2"])
        while waiting:
            name = waiting.pop()
            if name in functions and name not in reached:
                reached.add(name)
                waiting.extend(called(functions[name]))
        scenarios = {name for name in functions if name.startswith("drive")}
        self.assertEqual(scenarios - reached, set())

    def test_the_screenshot_checks_are_required_where_they_run(self):
        required = [leg for leg in legs() if "required" in leg]
        self.assertEqual([leg["browser"] for leg in required], ["true"])
        label = required[0]["required"]
        self.assertEqual(
            required[0]["smokes"], ["python3 -B tests/smoke_factory_orch.py --part 1"]
        )
        self.assertIn(f'"{label}"', (APP / "tests/smoke_factory_orch.py").read_text())


class ChangeDetectionTests(unittest.TestCase):
    """The tool as ci.yml runs it, against real repositories."""

    FILES = (
        "src/oc_box/factory_agent.py",
        "src/oc_box/agent_skill.md",
        "src/oc_box/oc_box.py",
        "tests/smoke_factory_orch.py",
        "tests/test_factory_screenshot.py",
        "tests/test_launch.py",
        "tools/run_smokes.py",
        "tools/build_docs.py",
        ".github/workflows/ci.yml",
        ".github/workflows/publish.yml",
        "docs/cli.md",
        "website/src/page.md",
        "README.md",
        "pyproject.toml",
    )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "a",
            "GIT_AUTHOR_EMAIL": "a@example.invalid",
            "GIT_COMMITTER_NAME": "a",
            "GIT_COMMITTER_EMAIL": "a@example.invalid",
        }
        self.git("init", "-q", "-b", "devel")
        self.commit(*self.FILES)
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")
        self.commit("src/oc_box/oc_box.py")  # devel is ahead of master
        self.git("update-ref", "refs/remotes/origin/devel", "HEAD")
        self.git("checkout", "-q", "-b", "fix/thing")

    def git(self, *arguments):
        subprocess.run(
            ["git", "-C", str(self.root), *arguments],
            env=self.env,
            check=True,
            capture_output=True,
            timeout=30,
        )

    def commit(self, *paths):
        for name in paths:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a") as handle:
                handle.write("line\n")
        self.git("add", *paths)
        self.git("commit", "-qm", "change")

    def decide(self):
        output = self.root / "github-output"
        output.write_text("")
        done = subprocess.run(
            [sys.executable, "-B", str(APP / "tools/ci_factory_changes.py")],
            cwd=self.root,
            env={**self.env, "GITHUB_OUTPUT": str(output)},
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertRegex(done.stdout, r"\AFactory smokes: (run|skip), ")
        return output.read_text()

    def test_what_can_affect_the_smokes_runs_them(self):
        for name in (
            "src/oc_box/factory_agent.py",
            "src/oc_box/agent_skill.md",
            "src/oc_box/oc_box.py",
            "tests/smoke_factory_orch.py",
            "tests/test_factory_screenshot.py",
            "tools/run_smokes.py",
            ".github/workflows/ci.yml",
            "pyproject.toml",
            "something/new",
        ):
            with self.subTest(name=name):
                self.git("checkout", "-q", "-B", "fix/thing", "origin/devel")
                self.commit(name, "docs/cli.md")
                self.assertEqual(self.decide(), "run=true\n")

    def test_what_cannot_affect_them_leaves_them_out(self):
        self.commit(
            "docs/cli.md",
            "website/src/page.md",
            "README.md",
            "tests/test_launch.py",
            "tools/build_docs.py",
            ".github/workflows/publish.yml",
        )
        self.assertEqual(self.decide(), "run=false\n")

    def test_an_earlier_commit_of_the_branch_still_counts(self):
        # The run for that push may have been cancelled by this one.
        self.commit("src/oc_box/factory_agent.py")
        self.commit("docs/cli.md")
        self.assertEqual(self.decide(), "run=true\n")

    def test_a_file_moved_out_of_the_sources_counts(self):
        self.git("mv", "src/oc_box/oc_box.py", "docs/oc_box.py")
        self.git("commit", "-qm", "move")
        self.assertEqual(self.decide(), "run=true\n")

    def test_a_branch_of_master_is_compared_with_master(self):
        self.git("checkout", "-q", "-B", "fix/stable", "origin/master")
        self.commit("docs/cli.md")
        self.assertEqual(self.decide(), "run=false\n")

    def test_any_doubt_runs_them(self):
        self.assertEqual(self.decide(), "run=true\n")  # nothing to compare
        self.commit("docs/cli.md")
        for ref in ("devel", "master"):
            self.git("update-ref", "-d", f"refs/remotes/origin/{ref}")
        self.assertEqual(self.decide(), "run=true\n")  # nothing to compare with
        with tempfile.TemporaryDirectory() as elsewhere:
            self.root = Path(elsewhere)
            self.env["GIT_CEILING_DIRECTORIES"] = str(self.root.parent)
            self.assertEqual(self.decide(), "run=true\n")  # Git fails

    def test_nothing_the_smokes_import_is_passed_over(self):
        modules = {p.stem: p for p in (APP / "src/oc_box").glob("*.py")}
        modules.update({p.stem: p for p in (APP / "tests").glob("*.py")})
        seen, waiting = set(), list((APP / "tests").glob("smoke_factory_*.py"))
        while waiting:
            path = waiting.pop()
            if path in seen:
                continue
            seen.add(path)
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or "", *(a.name for a in node.names)]
                else:
                    continue
                for name in names:
                    for part in name.split("."):
                        if part in modules:
                            waiting.append(modules[part])
        passed_over = sorted(
            str(path.relative_to(APP))
            for path in seen
            if not changes.matters(path.relative_to(APP).as_posix())
        )
        self.assertEqual(passed_over, [])


if __name__ == "__main__":
    unittest.main()
