"""Offline root-side browser handoff checks; no device or desktop activity."""

from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import run_studio_external_acceptance as runner
from tools import exercise_studio_installed_podman as exercise
from tools import studio_browser_supervision as supervision
from tools import studio_guest_deployment as deployment
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import operator_coordination as operator


class FixtureManifestTests(unittest.TestCase):
    def test_real_indexed_manifest_passes_all_three_checks_and_staged_drift_refuses(
        self,
    ):
        source = Path(runner.__file__).parents[1]
        safe = ["-c", f"safe.directory={source}"]
        try:
            tree = (
                subprocess.check_output(
                    ["git", *safe, "write-tree"],
                    cwd=source,
                    stderr=subprocess.DEVNULL,
                )
                .decode()
                .strip()
            )
        except subprocess.CalledProcessError:
            tree = (
                subprocess.check_output(
                    ["git", *safe, "rev-parse", "HEAD^{tree}"], cwd=source
                )
                .decode()
                .strip()
            )

        def git(*argv):
            # Only this offline test substitutes the exact staged tree for HEAD.
            actual = [
                tree + arg[4:] if arg == "HEAD" or arg.startswith("HEAD:") else arg
                for arg in argv
            ]
            return subprocess.check_output(["git", *safe, *actual], cwd=source)

        tracked = git(
            "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", runner._FIXTURES
        ).split(b"\0")[:-1]
        expected = {Path(os.fsdecode(path)).name: os.fsdecode(path) for path in tracked}
        current = runner.fixture_sources(git)
        self.assertEqual(current, expected)
        self.assertEqual(len(current), len(tracked))
        self.assertLessEqual(len(current), runner._FIXTURE_LIMIT)
        self.assertIn("browser_case.py", current)
        self.assertIn("browser_repeat.py", current)
        issued = deployment._exercise_file_pins(runner, git, source)[
            "exercise_fixtures_sha256"
        ]
        self.assertEqual(current.keys(), issued.keys())
        with TemporaryDirectory() as temp:
            args = SimpleNamespace(source=source, fixture_dir=Path(temp) / "fixtures")
            pinned = runner.fixture_inputs(git, source, args.fixture_dir)
            self.assertEqual(issued, pinned)
            exercise.pinned_fixture_inputs(args, runner, issued, git)
            unknown = args.fixture_dir / "unreviewed.py"
            unknown.write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                exercise.pinned_fixture_inputs(args, runner, issued, git)
            unknown.unlink()
            with self.assertRaises(ValueError):
                exercise.pinned_fixture_inputs(
                    args, runner, {**issued, "browser_case.py": "0" * 64}, git
                )
        original = git("ls-tree", "-r", "-z", "HEAD", "--", runner._FIXTURES)
        padding = {
            f"synthetic-boundary-{index}.py": f"{runner._FIXTURES}/synthetic-boundary-{index}.py"
            for index in range(runner._FIXTURE_LIMIT - len(current) + 1)
        }
        self.assertTrue(current.keys().isdisjoint(padding))

        def entry(path):
            return f"100644 blob {'a' * 40}\t{path}\0".encode()

        over_limit = padding.popitem()[1]
        at_limit = original + b"".join(map(entry, padding.values()))
        self.assertEqual(
            runner.fixture_sources(lambda *_: at_limit), {**current, **padding}
        )
        with self.assertRaises(runner.Refused):
            runner.fixture_sources(lambda *_: at_limit + entry(over_limit))

    def test_malformed_tree_refuses_before_copying_any_file(self):
        def entry(mode, path):
            return f"{mode} blob {'a' * 40}\t{runner._FIXTURES}/{path}\0".encode()

        regular = entry("100644", "valid.py")
        for tree in (
            b"",
            regular + regular,
            entry("120000", "symlink.py"),
            entry("100644", "nested/one.py"),
            entry("100644", runner._PROVIDER_DONORS[0]),
            regular[:-1],
        ):
            with self.subTest(tree=tree), self.assertRaises(runner.Refused):
                runner.fixture_sources(lambda *_: tree)


class SupervisorTests(unittest.TestCase):
    def test_root_schedule_uses_fixed_role_order_and_existing_object_pin(self):
        expected = operator.PrimaryPlan(
            "a" * 64, "b" * 64, tuple((n, n + 2) for n in range(12))
        )
        plan = {
            "format": "oc-box-studio-primary-plan-v1",
            "conmon_sha256": expected.conmon_sha256,
            "crun_sha256": expected.crun_sha256,
        }
        for browser in runner._BROWSERS:
            plan[browser] = {
                step: list(expected.point(step))
                for step in reversed(operator.PrimaryPlan._POINTS)
            }
        repeat = operator.RepeatPlan("a" * 64, "b" * 64, expected.points)
        plan["brave_repeat"] = {
            step: list(repeat.point(step)) for step in reversed(repeat._POINTS)
        }
        modules = SimpleNamespace(
            operator_coordination=operator,
            _xorg_click_kernel=SimpleNamespace(_OBJECT_SHA256="c" * 64),
        )
        object_path = Path("/fixture/reviewed-object")
        with (
            patch.object(runner, "_guest_root_path", return_value=object_path),
            patch.object(runner, "system_elf") as verify,
            patch.object(
                runner, "read_pin", return_value=("c" * 64, b"fixture-object")
            ) as read,
        ):
            plans, object_bytes = supervision.review(runner, modules, plan, object_path)
            self.assertEqual(
                plans,
                {**dict.fromkeys(runner._BROWSERS, expected), "brave_repeat": repeat},
            )
            self.assertEqual(object_bytes, b"fixture-object")
            self.assertEqual(verify.call_count, 2)
            read.assert_called_once_with(
                object_path, maximum=128 * 1024, expected="c" * 64, read=True
            )
            for plan_type in (operator.ManagerPrimaryPlan, operator.StoragePrimaryPlan):
                selected = {
                    step: [i, i + 1] for i, step in enumerate(plan_type._POINTS)
                }
                scheduled, _ = supervision.review(
                    runner,
                    modules,
                    {**plan, "brave": selected},
                    object_path,
                )
                self.assertIs(type(scheduled["brave"]), plan_type)
                self.assertEqual(scheduled["firefox"], expected)
                self.assertEqual(scheduled["brave_repeat"], repeat)
                with self.assertRaises(runner.Refused):
                    supervision.review(
                        runner,
                        modules,
                        {**plan, "brave_repeat": selected},
                        object_path,
                    )
            with self.assertRaises(runner.Refused):
                supervision.review(
                    runner,
                    modules,
                    {**plan, "brave": {**plan["brave"], "storage-refresh": [1, 2]}},
                    object_path,
                )
            keys = (*operator.ManagerPrimaryPlan._POINTS, *operator._MANAGER_OPTIONAL)
            reviewed = {
                role: [index, index + 1] for index, role in enumerate(reversed(keys))
            }
            v2_plan = {**plan, "format": "oc-box-studio-primary-plan-v2"}
            with self.assertRaises(runner.Refused):
                supervision.review(
                    runner, modules, {**plan, "firefox": reviewed}, object_path
                )
            v2, _ = supervision.review(
                runner,
                modules,
                {**v2_plan, "firefox": reviewed},
                object_path,
            )
            self.assertIs(type(v2["firefox"]), operator.ManagerPrimaryPlanV2)
            self.assertEqual(v2["firefox"].manager_roles, operator._MANAGER_PANEL_ORDER)
            self.assertEqual(v2["brave_repeat"], repeat)
            for missing in ("sessions-refresh", "sessions-favorite", "storage-refresh"):
                with self.subTest(missing=missing), self.assertRaises(ValueError):
                    supervision.review(
                        runner,
                        modules,
                        {
                            **v2_plan,
                            "firefox": {
                                role: point
                                for role, point in reviewed.items()
                                if role != missing
                            },
                        },
                        object_path,
                    )
            with self.assertRaises(runner.Refused):
                supervision.review(
                    runner,
                    modules,
                    {**v2_plan, "brave_repeat": reviewed},
                    object_path,
                )
            with self.assertRaises(runner.Refused):
                supervision.review(
                    runner, modules, {**plan, "arbitrary": "input"}, object_path
                )
            with self.assertRaises(runner.Refused):
                supervision.review(
                    runner,
                    modules,
                    {**plan, "firefox": {**plan["firefox"], "another-role": [1, 2]}},
                    object_path,
                )
        self.assertEqual(
            [role for role, _ in plans["brave"].actions()],
            list(operator._PRIMARY_ACTIONS.values()),
        )
        self.assertEqual(
            [role for role, _ in plans["brave_repeat"].actions()].count("repeat"), 1
        )

    def test_repeat_rejects_live_and_zombie_children_and_accepts_exact_reaps(self):
        with subprocess.Popen(["/usr/bin/cat"], stdin=subprocess.PIPE) as child:
            fd = os.pidfd_open(child.pid)
            try:
                with self.assertRaises(runner.Refused):
                    supervision._require_reaped(runner, fd)
                child.stdin.close()
                os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOWAIT)
                with self.assertRaises(runner.Refused):
                    supervision._require_reaped(runner, fd)
                self.assertEqual(child.wait(timeout=3), 0)
                supervision._require_reaped(runner, fd)
            finally:
                os.close(fd)

    def test_repeat_pins_exact_registration_and_requires_unlocked_original(self):
        import fcntl
        import json
        from contextlib import ExitStack

        workspace = operator.RepeatWorkspace("a" * 32, "b" * 64, "c" * 64)
        with TemporaryDirectory() as directory, ExitStack() as files:
            batch = Path(directory)
            base = batch / "send-workspace"
            project = base / "project"
            registry = base / "registry/workspaces" / workspace.workspace_id
            project.mkdir(parents=True, mode=0o700)
            registry.mkdir(parents=True, mode=0o700)
            path = registry / "workspace.json"
            path.write_text(
                json.dumps(
                    {
                        "id": workspace.workspace_id,
                        "container": "oc-box-" + workspace.workspace_id,
                        "home_volume": "oc-box-home-" + workspace.workspace_id,
                        "project": str(project),
                        "ready": True,
                        "opencode_version": "2.4.1",
                    }
                )
            )
            path.chmod(0o600)
            lock = registry / "lock"
            lock.touch(mode=0o600)
            binding = supervision._RegisteredWorkspace(
                runner,
                contract,
                files,
                batch,
                SimpleNamespace(uid=os.getuid()),
                workspace,
                "d" * 64,
            )
            with lock.open("rb") as owner:
                fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError), binding.stopped_lock():
                    self.fail("loan before the primary released its lifecycle lock")
            with binding.stopped_lock():
                pass
            other = path.with_name("replacement")
            other.write_bytes(path.read_bytes())
            other.chmod(0o600)
            other.replace(path)
            with self.assertRaises(runner.Refused), binding.stopped_lock():
                self.fail("loan after registration replacement")

    def test_loan_gate_checks_both_reaps_before_stopped_engine(self):
        from contextlib import contextmanager
        from time import monotonic
        from unittest.mock import Mock, call

        events = Mock()
        registration = events.registration

        @contextmanager
        def lock():
            events.lock()
            try:
                yield
            finally:
                events.unlock()

        registration.stopped_lock.side_effect = lock
        deadline = monotonic() + 5
        with patch.object(supervision, "_require_reaped", events.reap):
            with supervision._stopped_repeat(
                runner, registration, 7, 9, deadline=deadline, current=events.current
            ):
                events.release()
            self.assertEqual(
                events.mock_calls,
                [
                    call.reap(runner, 7),
                    call.reap(runner, 9),
                    call.registration.stopped_lock(),
                    call.lock(),
                    call.current(),
                    call.registration.verify_stopped(deadline=deadline),
                    call.current(),
                    call.release(),
                    call.unlock(),
                ],
            )
            events.reset_mock()
            registration.verify_stopped.side_effect = runner.Refused
            with self.assertRaises(runner.Refused):
                with supervision._stopped_repeat(
                    runner,
                    registration,
                    7,
                    9,
                    deadline=deadline,
                    current=events.current,
                ):
                    events.release()
            events.release.assert_not_called()
            events.unlock.assert_called_once()

    def test_root_module_loader_needs_only_the_pinned_candidate_files(self):
        source = Path(runner.__file__).parents[1]
        names = (*runner._CAPTURE_IMPORTS, *runner._BROWSER_IMPORTS)
        pins = {
            name + ".py": sha256(
                (source / runner._FIXTURES / (name + ".py")).read_bytes()
            ).hexdigest()
            for name in names
        }

        def git(command, member):
            self.assertEqual(command, "show")
            return (source / member.removeprefix("HEAD:")).read_bytes()

        with (
            patch.object(runner, "clean_git", return_value=git),
            patch.object(runner, "_guest_root_path", side_effect=lambda path: path),
        ):
            with runner._capture_modules(
                source, "a" * 40, pins, browser=True
            ) as modules:
                self.assertTrue(callable(modules.operator_coordination.OperatorCase))
                self.assertTrue(callable(modules.xorg_click_broker.RootActionBroker))
            forged = pins | {"operator_coordination.py": "0" * 64}
            with self.assertRaises(runner.Refused):
                with runner._capture_modules(source, "a" * 40, forged, browser=True):
                    self.fail("wrong root fixture bytes were imported")

    def test_ordered_root_only_options_are_not_forwarded_to_case_accounts(self):
        options = {
            "--studio-browser-plan": "/fixture/plan",
            "--expect-studio-browser-plan-sha256": "a" * 64,
            "--studio-xorg-object": "/fixture/object",
            "--work-dir": "/fixture/work",
        }
        for stage in (False, True):
            self.assertEqual(
                deployment._runner_argv(options, Path("/fixture/account"), guest=stage),
                ("--work-dir", "/fixture/account"),
            )

    def test_root_process_binding_refuses_missing_aliased_and_wrong_supervisor_slots(
        self,
    ):
        if os.getpid() < 2:
            self.skipTest("the root monitor is not PID 1")
        prefix = ("/usr/bin/python3", "-I", "-S", "-B", "/fixture/exercise.py")
        base = ("brave", *("pin" for _ in range(10)), "--", "--")
        root = str(os.getpid())
        capture = (runner._ORIGINAL_CAPTURE_SLOT, "11", root)
        actor = (runner._XORG_ACTOR_SLOT, "12", root)
        operator = (runner._OPERATOR_SLOT, "13", root)
        original = (*prefix, "10", *base, *capture, *actor, *operator)
        supervision._check_child_tail(runner, original, prefix, base)
        for command in (
            original[:-3],
            (*original[:-2], "10", root),
            (*original[:-1], str(os.getpid() + 1)),
            (*prefix, "10", *base, *capture, *operator, *actor),
        ):
            with self.subTest(command=command), self.assertRaises(runner.Refused):
                supervision._check_child_tail(runner, command, prefix, base)
