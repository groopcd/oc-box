import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

APP = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "check_release_review", APP / "tools/check_release_review.py"
)
review = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(review)


class ReleaseReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git("init", "-q")
        self.write("src/tool.py", "1\n")
        self.write("docs/cli.md", "manual\n")
        self.write("README.md", "readme\n")
        (self.root / "tools").mkdir()
        self.commit()

    def git(self, *arguments):
        subprocess.run(
            [
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *arguments,
            ],
            check=True,
            capture_output=True,
        )

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")

    def run_tool(self, *arguments):
        errors = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(errors):
                code = review.main(["--root", str(self.root), *arguments])
        return code, errors.getvalue()

    def test_release_is_blocked_until_the_committed_review_covers_it(self):
        self.assertEqual(self.run_tool()[0], 1)
        self.run_tool("--record")
        # A record only in the working tree does not release anything.
        self.assertEqual(self.run_tool()[0], 1)
        self.commit()
        self.assertEqual(self.run_tool(), (0, ""))

    def test_any_later_change_to_code_or_documents_blocks_again(self):
        self.run_tool("--record")
        self.commit()
        for name in ("src/tool.py", "docs/cli.md", "README.md", "install.sh"):
            with self.subTest(name=name):
                self.write(name, f"changed {name}\n")
                self.commit()
                code, errors = self.run_tool()
                self.assertEqual(code, 1)
                self.assertIn(name, errors)
                self.run_tool("--record")
                self.commit()
                self.assertEqual(self.run_tool()[0], 0)

    def test_a_review_cannot_cover_uncommitted_work(self):
        self.write("src/tool.py", "2\n")
        with self.assertRaises(SystemExit):
            self.run_tool("--record")

    def test_publishing_runs_the_check(self):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        step = workflow.split("Require a current skill and documentation review")[1]
        step = step.split("\n      - ")[0]
        self.assertIn("if: github.event_name == 'release' || inputs.publish", step)
        self.assertIn("run: python3 tools/check_release_review.py", step)
        resolve = workflow.split("\n  candidate_resolve:")[1]
        self.assertIn(
            "Require a current skill and documentation review",
            resolve.split("\n  publication_status:")[0],
        )


if __name__ == "__main__":
    unittest.main()
