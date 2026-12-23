import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import check_upstream_opencode as upstream


class UpstreamWorkflowTests(unittest.TestCase):
    def test_no_job_writes_issues_and_only_scheduled_runs_keep_results(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github/workflows/upstream-opencode.yml"
        ).read_text()
        sections = re.split(
            r"^  ([a-z_]+):\n", workflow.split("\njobs:\n", 1)[1], flags=re.M
        )
        jobs = dict(zip(sections[1::2], sections[2::2]))
        report, record, verdict = (
            jobs[name] for name in ("report", "record", "verdict")
        )

        for path, event in ((report, "workflow_dispatch"), (record, "schedule")):
            with self.subTest(event=event):
                self.assertIn("    needs: [discover, compatibility]\n", path)
                self.assertIn(
                    "    if: >-\n"
                    f"      !cancelled() && github.event_name == '{event}' &&\n"
                    "      needs.discover.outputs.has_versions == 'true'\n",
                    path,
                )
        self.assertIn("    permissions:\n      contents: read\n    outputs:\n", report)
        self.assertNotIn("GH_TOKEN:", report)
        self.assertIn("check_upstream_opencode.py report --out", report)
        self.assertNotIn("issues: write", workflow)
        self.assertIn("    permissions:\n      contents: read\n    outputs:\n", record)
        self.assertNotIn("GH_TOKEN:", record)
        self.assertIn("report --history upstream-history.json --out", record)
        self.assertIn("actions/cache/save@", record)
        self.assertEqual(workflow.count("actions/cache/save@"), 1)
        for job in (jobs["discover"], record):
            self.assertIn("actions/cache/restore@", job)
            self.assertIn("restore-keys: upstream-history-\n", job)
        self.assertIn("--history upstream-history.json", jobs["discover"])

        self.assertIn("    needs: [report, record]\n", verdict)
        self.assertIn(
            "!cancelled() && (needs.report.result == 'success' || needs.record.result == 'success')",
            verdict,
        )
        for output in ("verdict", "details"):
            self.assertIn(
                f"needs.report.outputs.{output} || needs.record.outputs.{output}",
                verdict,
            )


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

    def recorded(self):
        return upstream.load_history(self.root / "history.json")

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

    def test_manual_run_reports_audit_pending_without_keeping_results(self):
        self.write_results()
        with patch.object(upstream, "Repository") as repository:
            self.assertEqual(upstream.report(self.root), 0)
        repository.assert_not_called()
        self.assertFalse((self.root / "history.json").exists())
        self.assertIn(
            "Automatic tab resume: release audit pending.", self.summary.read_text()
        )
        self.assertEqual(self.verdict(), {"verdict": "passed", "details": ""})

    def test_missing_or_unrecognized_results_are_kept_as_inconclusive(self):
        history = self.root / "history.json"
        for invalid in (None, "unapproved output", "stale source"):
            with self.subTest(invalid=invalid):
                history.unlink(missing_ok=True)
                if invalid == "stale source":
                    self.write_results(
                        devel=("studio",), sources={**self.sources, "devel": "c" * 40}
                    )
                elif invalid:
                    self.write_results(devel=(invalid,))
                self.assertEqual(
                    upstream.report(self.root, history_path=history), 0
                )
                self.assertEqual(self.recorded()["2.6.4"][1:], (False, False, "100/1"))
                self.assertIn("inconclusive", self.summary.read_text())
                self.assertNotIn("unapproved output", self.summary.read_text())
                self.assertNotIn("unapproved output", history.read_text())
                self.assertEqual(self.verdict()["verdict"], "failed")
                self.assertIn(
                    "OpenCode 2.6.4 on published stable v2.0.94:",
                    self.verdict()["details"],
                )
                self.assertIn("(inconclusive)", self.verdict()["details"])

    def test_confirmed_regression_is_kept_and_explained_in_the_run_summary(self):
        self.write_results(stable=("studio",), devel=("studio",))
        history = self.root / "history.json"
        history.write_text(json.dumps({"2.6.3": [1, True, True, "9/1"]}))
        with patch.object(upstream, "Repository") as repository:
            self.assertEqual(upstream.report(self.root, history_path=history), 0)
        repository.assert_not_called()
        self.assertEqual(
            self.verdict(),
            {
                "verdict": "failed",
                "details": "OpenCode 2.6.4 on published stable v2.0.94: studio (regression). "
                "OpenCode 2.6.4 on devel: studio (regression).",
            },
        )
        self.assertIn("Reproduce the pinned failure on `devel`", self.summary.read_text())
        kept = self.recorded()
        self.assertEqual(kept["2.6.3"], (1, True, True, "9/1"))
        self.assertEqual(kept["2.6.4"][1:], (False, True, "100/1"))

        os.environ["GITHUB_RUN_ID"] = "101"
        self.assertEqual(upstream.report(self.root, history_path=history), 0)
        self.assertEqual(self.recorded(), kept)

    def test_cached_results_override_the_old_tracker_issue(self):
        history = self.root / "history.json"
        history.write_text(json.dumps({"2.6.4": [5, True, True, "2/1"]}))
        timestamps = {"2.6.4": "2026-01-01"}
        with (
            patch.object(upstream, "Repository") as cls,
            patch.object(
                upstream,
                "request",
                return_value={"time": timestamps, "versions": timestamps},
            ),
        ):
            repo = cls.return_value
            repo.history.return_value = {"2.6.4": (1, False, False, "1/1")}
            upstream.discover("", history)
        self.assertEqual(
            self.output.read_text().splitlines()[-1], "has_versions=false"
        )

    def test_invalid_kept_history_fails_without_a_verdict(self):
        self.write_results()
        history = self.root / "history.json"
        history.write_text(json.dumps({"2.6.4": [1, True, True, "not a run"]}))
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(
                upstream.main(
                    ["report", "--history", str(history), "--out", str(self.root)]
                ),
                1,
            )
        self.assertEqual(
            stderr.getvalue(), "OpenCode compatibility report could not complete.\n"
        )
        self.assertFalse(self.output.exists())
