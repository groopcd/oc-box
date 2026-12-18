import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import check_upstream_opencode as upstream


class UpstreamDiscoveryTests(unittest.TestCase):
    def test_selects_each_unchecked_release_and_retries_only_after_cooldown(self):
        published = {
            "2.6.1": "2026-12-17",
            "2.6.4": "2026-12-18",
            "2.6.5": "2026-12-19",
            "2.6.6": "2026-12-20",
            "2.4.99": "2026-12-21",
        }
        history = {"2.6.4": (100, False, False, "1/1")}
        self.assertEqual(
            upstream.select_versions(published, history, "", 100),
            ["2.6.5", "2.6.6", "2.4.99"],
        )
        history["2.6.5"] = (100, True, True, "1/1")
        self.assertEqual(
            upstream.select_versions(published, history, "", 100 + 6 * 3600),
            ["2.6.6", "2.4.99", "2.6.4"],
        )
        self.assertEqual(upstream.control_version("2.6.6", published, history), "2.6.5")
        self.assertEqual(upstream.control_version("2.6.4", published, history), "2.6.1")
        self.assertEqual(
            upstream.select_versions(published, history, "2.6.1", 100), ["2.6.1"]
        )
        with self.assertRaises(ValueError):
            upstream.select_versions(published, history, "latest", 100)

    def test_only_a_repeated_failure_with_passing_control_is_confirmed(self):
        source, candidate, control = Path("devel"), Path("candidate"), Path("control")
        outcomes = {
            "startup": iter([True]),
            "history": iter([False, False, True]),
            "tabs": iter([False, True]),
            "studio": iter([False, False, False]),
        }
        with patch.object(
            upstream, "run_check", side_effect=lambda _, key, __: next(outcomes[key])
        ) as check:
            self.assertEqual(
                upstream.compare(source, candidate, lambda: control),
                {"regression": ["history"], "uncertain": ["tabs", "studio"]},
            )
        self.assertEqual(
            [call.args for call in check.call_args_list if call.args[-1] == control],
            [(source, "history", control), (source, "studio", control)],
        )


class UpstreamReportingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact = self.root / "upstream-2.6.4" / "result.json"
        self.artifact.parent.mkdir()
        self.summary = self.root / "summary"
        self.output = self.root / "output"
        self.sources = {"tag": "v2.0.94", "stable": "a" * 40, "devel": "b" * 40}
        environment = patch.dict(
            os.environ,
            {
                "MATRIX": json.dumps(
                    {"include": [{"version": "2.6.4", "control": "2.6.1"}]}
                ),
                "SOURCES": json.dumps(self.sources),
                "GITHUB_RUN_ID": "100",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_REPOSITORY": "example/oc-box",
                "GITHUB_STEP_SUMMARY": str(self.summary),
                "GITHUB_OUTPUT": str(self.output),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)

    def verdict(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def write_results(self, *, stable=(), devel=(), sources=None):
        self.artifact.write_text(
            json.dumps(
                {
                    "version": "2.6.4",
                    "control": "2.6.1",
                    "sources": self.sources if sources is None else sources,
                    "results": {
                        "stable": {
                            "regression": list(stable),
                            "uncertain": [],
                            "audit": False,
                        },
                        "devel": {
                            "regression": list(devel),
                            "uncertain": [],
                            "audit": True,
                        },
                    },
                }
            )
        )

    def test_manual_run_reports_audit_pending_without_repository_writes(self):
        self.write_results()
        with patch.object(upstream, "Repository") as repository:
            self.assertEqual(upstream.report(self.root, record=False), 0)
        repository.assert_not_called()
        self.assertIn(
            "Automatic tab resume: release audit pending.", self.summary.read_text()
        )
        self.assertEqual(self.verdict(), {"verdict": "passed", "details": ""})

    def test_missing_or_unrecognized_results_do_not_open_regression_issues(self):
        for invalid in (None, "unapproved output", "stale source"):
            with (
                self.subTest(invalid=invalid),
                patch.object(upstream, "Repository") as cls,
            ):
                if invalid == "stale source":
                    self.write_results(
                        devel=("studio",), sources={**self.sources, "devel": "c" * 40}
                    )
                elif invalid:
                    self.write_results(devel=(invalid,))
                repo = cls.return_value
                repo.issues.return_value = {upstream.TRACKER: 5}
                repo.history.return_value = {}
                self.assertEqual(upstream.report(self.root, record=True), 0)
                self.assertEqual(
                    [call.args for call in repo.post.call_args_list],
                    [("issues/5/comments",)],
                )
                note = repo.post.call_args.kwargs["body"]
                self.assertIn("inconclusive", note)
                self.assertNotIn("unapproved output", note)
                self.assertEqual(self.verdict()["verdict"], "failed")
                self.assertIn(
                    "OpenCode 2.6.4 on published stable v2.0.94:",
                    self.verdict()["details"],
                )
                self.assertIn("(inconclusive)", self.verdict()["details"])

    def test_confirmed_regression_gets_one_issue_and_a_result_comment(self):
        self.write_results(stable=("studio",), devel=("studio",))
        marker = "<!-- oc-box upstream OpenCode regression: 2.6.4 -->"
        with patch.object(upstream, "Repository") as cls:
            repo = cls.return_value
            repo.issues.return_value = {upstream.TRACKER: 5}
            repo.history.return_value = {}
            self.assertEqual(upstream.report(self.root, record=True), 0)
            self.assertEqual(
                self.verdict(),
                {
                    "verdict": "failed",
                    "details": "OpenCode 2.6.4 on published stable v2.0.94: studio (regression). "
                    "OpenCode 2.6.4 on devel: studio (regression).",
                },
            )
            issue, receipt = repo.post.call_args_list
            self.assertTrue(issue.kwargs["body"].startswith(marker))
            self.assertIn("targeting `devel`", issue.kwargs["body"])
            self.assertEqual(receipt.args, ("issues/5/comments",))

            repo.post.reset_mock()
            repo.issues.return_value[marker] = 6
            self.assertEqual(upstream.report(self.root, record=True), 0)
            self.assertEqual(
                [call.args for call in repo.post.call_args_list],
                [("issues/5/comments",)],
            )

    def test_api_error_fails_reporting_without_emitting_a_verdict(self):
        self.write_results()
        with (
            patch.object(upstream, "Repository") as cls,
            patch("sys.stderr", new_callable=io.StringIO) as stderr,
        ):
            repo = cls.return_value
            repo.issues.return_value = {}
            repo.history.return_value = {}
            repo.post.side_effect = OSError("private service diagnostic")
            self.assertEqual(
                upstream.main(["report", "--record", "--out", str(self.root)]), 1
            )
            self.assertEqual(
                stderr.getvalue(), "OpenCode compatibility report could not complete.\n"
            )
        self.assertFalse(self.output.exists())
