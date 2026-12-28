"""Unit tests for the parallel native smoke runner (tools/run_smokes.py)."""

import contextlib
import errno
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "run_smokes_tool", REPO_ROOT / "tools" / "run_smokes.py"
)
assert SPEC is not None and SPEC.loader is not None
run_smokes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_smokes)


class ParallelSmokeRunnerTests(unittest.TestCase):
    def test_parse_commands_expands_env_and_fails_closed_on_unset_vars(self):
        text = """
        # comment line
        python3 -B tests/smoke_v2.py --opencode "$BIN_DIR/opencode"
        "${PY_BIN}" -B tests/smoke_file_preview_v2.py --hook-state missing
        """
        cmds = run_smokes.parse_commands(
            text, env={"BIN_DIR": "/opt/bin", "PY_BIN": "/usr/bin/python3"}
        )
        self.assertEqual(
            cmds,
            [
                [
                    "python3",
                    "-B",
                    "tests/smoke_v2.py",
                    "--opencode",
                    "/opt/bin/opencode",
                ],
                [
                    "/usr/bin/python3",
                    "-B",
                    "tests/smoke_file_preview_v2.py",
                    "--hook-state",
                    "missing",
                ],
            ],
        )
        self.assertEqual(run_smokes.label_for_command(cmds[0]), "smoke_v2.py")
        self.assertEqual(
            run_smokes.label_for_command(cmds[1]),
            "smoke_file_preview_v2.py --hook-state missing",
        )

        with self.assertRaises(ValueError):
            run_smokes.parse_commands('python3 "$UNSET_VAR/script.py"', env={})

        # Label sanitization blocks workflow-command injection (newlines / ::).
        unsafe_label = run_smokes.label_for_command(
            ["python3", "bad\n::error::inject.py"]
        )
        self.assertNotIn("\n", unsafe_label)
        self.assertNotIn("::", unsafe_label)
        self.assertRegex(unsafe_label, r"^[A-Za-z0-9._-]+$")

    def test_executes_parallel_smokes_with_isolated_short_tmpdir_and_safe_annotations(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-smoke-runner-") as tmp:
            root = Path(tmp)
            ok_one = root / "smoke_ok_one.py"
            ok_one.write_text(
                "import os, socket\n"
                "from pathlib import Path\n"
                "base = Path(os.environ['TMPDIR']) / 'interactive-unit-12345678' / 'runtime' / 'oc-box-live-1000'\n"
                "base.mkdir(parents=True, exist_ok=True)\n"
                "sock_path = str(base / ('a' * 24 + '.sock'))\n"
                "assert len(os.fsencode(sock_path)) < 108\n"
                "with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:\n"
                "    s.bind(sock_path)\n"
                "print('PASS: ok_one')\n",
                encoding="utf-8",
            )
            ok_two = root / "smoke_ok_two.py"
            ok_two.write_text("print('PASS: ok_two')\n", encoding="utf-8")
            bad = root / "smoke_bad.py"
            bad.write_text(
                "import sys\n"
                "sys.stderr.write('SECRET_TOKEN_MUST_NOT_LEAK\\n')\n"
                "raise SystemExit(3)\n",
                encoding="utf-8",
            )

            cmd_file = root / "cmds.txt"
            cmd_file.write_text(
                f'"{sys.executable}" -B "{ok_one}"\n"{sys.executable}" -B "{ok_two}"\n',
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_smokes.main(["--file", str(cmd_file), "--workers", "2"])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn(
                "PASS: all 2 native smoke command(s) succeeded", out.getvalue()
            )

            cmd_file.write_text(
                f'"{sys.executable}" -B "{ok_one}"\n'
                f'"{sys.executable}" -B "{bad}" --foreground\n',
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_smokes.main(
                    ["--file", str(cmd_file), "--workers", "2", "--github-annotations"]
                )
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error title=Native integration failed::smoke_bad.py --foreground (exit=3)\n",
                out.getvalue(),
            )
            self.assertNotIn("SECRET_TOKEN_MUST_NOT_LEAK", out.getvalue())
            self.assertIn("SECRET_TOKEN_MUST_NOT_LEAK", err.getvalue())

            empty_file = root / "empty.txt"
            empty_file.write_text("# only comments\n\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_smokes.main(["--file", str(empty_file)])
            self.assertEqual(rc, 1)

    def test_only_a_command_that_met_an_unpublished_npm_version_runs_again(self):
        script = (
            "import pathlib, sys\n"
            "count = pathlib.Path(sys.argv[1])\n"
            "run = int(count.read_text()) + 1 if count.exists() else 1\n"
            "count.write_text(str(run))\n"
            "print(sys.argv[2])\n"
            "sys.exit(0 if run > int(sys.argv[3]) else 1)\n"
        )
        lagging = "npm error code ETARGET"
        missing = (
            "npm error 404 Not Found - GET "
            "https://registry.npmjs.org/@example/pkg/-/pkg-1.0.0.tgz"
        )
        with tempfile.TemporaryDirectory() as directory:
            count = Path(directory) / "count"

            def run(message, failures):
                count.unlink(missing_ok=True)
                argv = [sys.executable, "-c", script, str(count), message]
                with patch.object(run_smokes, "_NPM_RETRY_DELAYS", (0, 0)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        result = run_smokes.run_command(
                            1,
                            [*argv, str(failures)],
                            cwd=REPO_ROOT,
                            base_env=dict(os.environ),
                        )
                return result["ok"], int(count.read_text())

            self.assertEqual(run(lagging, 1), (True, 2))
            self.assertEqual(run(missing, 2), (True, 3))
            self.assertEqual(run(lagging, 9), (False, 3))
            self.assertEqual(run("AssertionError: history lost", 1), (False, 1))

    def test_cleanup_tempdir_retries_enotempty_and_cli_rejects_bad_workers(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-smoke-cleanup-") as parent:
            victim = Path(parent) / "cmd_tmp"
            victim.mkdir()
            (victim / "file").write_text("x", encoding="utf-8")
            real_rmtree = run_smokes.shutil.rmtree
            calls = {"n": 0}

            def flaky_rmtree(path, *args, **kwargs):
                calls["n"] += 1
                if calls["n"] < 3:
                    raise OSError(errno.ENOTEMPTY, "Directory not empty")
                return real_rmtree(path, *args, **kwargs)

            with patch.object(run_smokes.shutil, "rmtree", side_effect=flaky_rmtree):
                run_smokes._cleanup_tempdir(str(victim), attempts=5, base_delay=0.001)
            self.assertEqual(calls["n"], 3)
            self.assertFalse(victim.exists())

            # Read-only nested directory is cleaned without leaking.
            ro_root = Path(parent) / "ro_tmp"
            ro_sub = ro_root / "locked"
            ro_sub.mkdir(parents=True)
            (ro_sub / "item").write_text("x", encoding="utf-8")
            ro_sub.chmod(0o500)
            run_smokes._cleanup_tempdir(str(ro_root), attempts=2, base_delay=0.001)
            self.assertFalse(ro_root.exists())

        for bad_argv in (["--workers", "0"], ["--workers", "abc"]):
            with self.subTest(bad_argv=bad_argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        run_smokes.main(bad_argv)
                self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
