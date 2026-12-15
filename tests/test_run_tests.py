"""Unit tests for the parallel/shardable stdlib test runner (tools/run_tests.py)."""

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "run_tests_tool", REPO_ROOT / "tools" / "run_tests.py"
)
assert SPEC is not None and SPEC.loader is not None
run_tests = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_tests)


class ParallelTestRunnerTests(unittest.TestCase):
    def test_discovery_matches_repo_tests_and_shards_partition_without_drops_or_dupes(
        self,
    ):
        discovered = run_tests.discover_modules(REPO_ROOT / "tests")
        names = [name for name, _ in discovered]
        self.assertGreater(len(names), 100)
        self.assertIn("test_run_tests", names)
        self.assertEqual(len(names), len(set(names)))

        # Every test_tui_* module is ranked ahead of non-TUI modules (LPT order).
        ordered = run_tests.order_and_shard(discovered, 1, 1)
        self.assertEqual(set(ordered), set(names))
        tui_indices = [i for i, m in enumerate(ordered) if m.startswith("test_tui_")]
        non_tui_indices = [
            i for i, m in enumerate(ordered) if not m.startswith("test_tui_")
        ]
        self.assertTrue(tui_indices and non_tui_indices)
        self.assertLess(max(tui_indices), min(non_tui_indices))

        # Partition across 2, 3, and 4 shards covers every module exactly once and
        # balances TUI modules evenly across shards.
        for total in (2, 3, 4):
            shards = [
                run_tests.order_and_shard(discovered, idx, total)
                for idx in range(1, total + 1)
            ]
            combined = [m for shard in shards for m in shard]
            self.assertEqual(len(combined), len(names))
            self.assertEqual(set(combined), set(names))
            tui_counts = [
                sum(1 for m in shard if m.startswith("test_tui_")) for shard in shards
            ]
            self.assertLessEqual(max(tui_counts) - min(tui_counts), 1)

    def test_executes_passing_and_failing_synthetic_modules_with_strict_accounting(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-runner-test-") as tmp:
            root = Path(tmp)
            (root / "test_ok_one.py").write_text(
                "import os, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_a(self):\n"
                "        self.assertTrue(os.path.isdir(os.environ['TMPDIR']))\n"
                "    def test_b(self):\n"
                "        self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            (root / "test_ok_two.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    @unittest.skip('demo')\n"
                "    def test_skip(self): pass\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(["-s", str(root), "--workers", "2"])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Ran 3 tests across 2 modules (skipped=1)", out.getvalue())

            # Adding a failing module fails the run and emits safe GitHub annotations
            # without duplicating the method name or leaking failure bodies.
            (root / "test_bad.py").write_text(
                "import unittest\n"
                "class BadCase(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('secret-body-must-not-appear-in-annotation')\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    ["-s", str(root), "--workers", "2", "--github-annotations"]
                )
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error title=Python regression::FAIL: test_bad.BadCase.test_boom\n",
                out.getvalue(),
            )
            self.assertNotIn("test_boom.test_boom", out.getvalue())
            self.assertNotIn(
                "secret-body-must-not-appear-in-annotation", out.getvalue()
            )

    def test_strict_failure_modes_short_tmpdir_af_unix_and_argument_validation(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-runner-neg-") as tmp:
            root = Path(tmp)
            # 1. Premature os._exit(0) after printing a fake stdout summary must fail.
            (root / "test_fake_exit.py").write_text(
                "import os, sys, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_bail(self):\n"
                "        print('Ran 1 test in 0.001s\\n\\nOK', flush=True)\n"
                "        os._exit(0)\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    [
                        "-s",
                        str(root),
                        "-p",
                        "test_fake_exit.py",
                        "--workers",
                        "1",
                        "--github-annotations",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error title=Python regression::MODULE_FAILURE: test_fake_exit (exit=0)",
                out.getvalue(),
            )

            # 2. A module with 0 tests must fail closed even if Python exits 0,
            # while a module whose test class skips via setUpClass (0 ran, >=1 skipped) passes.
            (root / "test_zero.py").write_text("import unittest\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    ["-s", str(root), "-p", "test_zero.py", "--workers", "1"]
                )
            self.assertEqual(rc, 1)

            (root / "test_class_skip.py").write_text(
                "import unittest\n"
                "class SkippedClass(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls):\n"
                "        raise unittest.SkipTest('optional host dep unavailable')\n"
                "    def test_unused(self):\n"
                "        pass\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    ["-s", str(root), "-p", "test_class_skip.py", "--workers", "1"]
                )
            self.assertEqual(rc, 0, out.getvalue() + err.getvalue())

            # 3. Syntax/import failure emits safe identifier-only annotation without leaking code.
            (root / "test_syntax.py").write_text(
                "def broken(:\n    'PRIVATE_SENTINEL'\n", encoding="utf-8"
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    [
                        "-s",
                        str(root),
                        "-p",
                        "test_syntax.py",
                        "--workers",
                        "1",
                        "--github-annotations",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("::error title=Python regression::", out.getvalue())
            self.assertNotIn("PRIVATE_SENTINEL", out.getvalue())

            # 4. Child TMPDIR stays short enough for 81-byte AF_UNIX socket suffixes.
            (root / "test_unix_sock.py").write_text(
                "import os, socket, unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_bind_long_suffix(self):\n"
                "        base = Path(os.environ['TMPDIR']) / 'interactive-unit-12345678' / 'runtime' / 'oc-box-live-1000'\n"
                "        base.mkdir(parents=True, exist_ok=True)\n"
                "        sock_path = str(base / ('a' * 24 + '.sock'))\n"
                "        self.assertLess(len(os.fsencode(sock_path)), 108)\n"
                "        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:\n"
                "            s.bind(sock_path)\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_tests.main(
                    ["-s", str(root), "-p", "test_unix_sock.py", "--workers", "1"]
                )
            self.assertEqual(rc, 0, err.getvalue())

        # 5. Invalid --shard and --workers arguments are rejected.
        for bad_argv in (
            ["--shard", "0/2"],
            ["--shard", "3/2"],
            ["--shard", "bad"],
            ["--workers", "0"],
            ["--workers", "abc"],
        ):
            with self.subTest(bad_argv=bad_argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        run_tests.main(bad_argv)
                self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
