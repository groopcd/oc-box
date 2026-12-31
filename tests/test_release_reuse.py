"""A publish run may reuse validation only of the same commit, and only when sure.

The verifier runs against a synthetic Actions API (and a fake gh); the job
conditions of publish.yml are evaluated offline. Nothing contacts GitHub.
"""

import copy
import importlib.util
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from test_release_announcement_workflows import APP, condition, evaluate, job


def _load(name):
    spec = importlib.util.spec_from_file_location(name, APP / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reuse = _load("check_prior_validation")

COMMIT = "a" * 40
NOW = datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)
PUBLISH_RUN = 999
NESTED = (
    "source / test (3.10, 1)",
    "source / opencode-v2-runtime-upgrade",
    "distros / packages (arch)",
    "codeql / codeql (python)",
    "codeql / evaluate (python)",
)


def stamp(age):
    return (NOW - age).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(identifier=1, age=timedelta(hours=1), **changes):
    return {
        "id": identifier,
        "repository": {"full_name": "groopcd/oc-box"},
        "head_repository": {"full_name": "groopcd/oc-box"},
        "path": ".github/workflows/publish.yml",
        "head_sha": COMMIT,
        "head_branch": "integrate/example",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "run_attempt": 1,
        "created_at": stamp(age),
        "run_started_at": stamp(age),
        "updated_at": stamp(age - timedelta(minutes=20)),
        **changes,
    }


def done(name, conclusion="success"):
    status = "completed" if conclusion else "in_progress"
    return {"name": name, "status": status, "conclusion": conclusion}


def full_jobs():
    return [done("candidate_resolve"), done("build"), done("publish", "skipped")] + [
        done(name) for name in NESTED
    ]


def reused_jobs():
    return [done("candidate_resolve"), done("build"), done("publish")] + [
        done(name, "skipped") for name in ("source", "distros", "codeql")
    ]


def api(runs, jobs):
    def fetch(path):
        if "/actions/workflows/publish.yml/runs?" in path:
            assert f"head_sha={COMMIT}" in path
            return {"total_count": len(runs), "workflow_runs": runs}
        identifier = int(re.search(r"/actions/runs/(\d+)/jobs\?filter=latest", path)[1])
        return {"total_count": len(jobs[identifier]), "jobs": jobs[identifier]}

    return fetch


def find(runs, jobs, current=PUBLISH_RUN):
    found = reuse.find_validation(api(runs, jobs), COMMIT, current, NOW)
    return None if found is None else found["id"]


class PriorValidationTests(unittest.TestCase):
    def test_a_recent_full_run_of_the_commit_is_reused_from_any_branch(self):
        for age in (timedelta(), timedelta(hours=6)):
            with self.subTest(age=age):
                self.assertEqual(find([run(age=age)], {1: full_jobs()}), 1)
        self.assertEqual(find([run(head_branch="devel")], {1: full_jobs()}), 1)

    def test_any_mismatch_of_the_run_runs_everything(self):
        fork = {"full_name": "someone/oc-box"}
        cases = {
            "another repository": {"repository": fork},
            "a fork's head": {"head_repository": fork},
            "another workflow": {"path": ".github/workflows/ci.yml"},
            "another commit": {"head_sha": "b" * 40},
            "pull request": {"event": "pull_request"},
            "release event": {"event": "release"},
            "push": {"event": "push"},
            "unfinished": {"status": "in_progress", "conclusion": None},
            "failed": {"conclusion": "failure"},
            "cancelled": {"conclusion": "cancelled"},
            "stale": {"created_at": stamp(timedelta(hours=6, seconds=1))},
            "from the future": {"created_at": stamp(-timedelta(hours=1))},
        }
        for name, changes in cases.items():
            with self.subTest(name):
                self.assertIsNone(find([run(**changes)], {1: full_jobs()}))

    def test_a_rerun_cannot_make_an_old_run_recent(self):
        old = run(
            age=timedelta(days=2),
            run_attempt=2,
            run_started_at=stamp(timedelta(minutes=5)),
            updated_at=stamp(timedelta()),
        )
        self.assertIsNone(find([old], {1: full_jobs()}))

    def test_partial_success_runs_everything(self):
        for name in NESTED:
            for conclusion in ("failure", "cancelled", "skipped", "timed_out", None):
                jobs = [j for j in full_jobs() if j["name"] != name]
                jobs.append(done(name, conclusion))
                with self.subTest(name=name, conclusion=conclusion):
                    self.assertIsNone(find([run()], {1: jobs}))
        for group in reuse.GROUPS:
            missing = [j for j in full_jobs() if not j["name"].startswith(group)]
            for extra in ([], [done(group, "skipped")], [done(group)]):
                with self.subTest(group=group, extra=extra):
                    self.assertIsNone(find([run()], {1: missing + extra}))

    def test_a_run_that_reused_is_not_evidence(self):
        second = run(2, age=timedelta(minutes=10))
        self.assertIsNone(find([second], {2: reused_jobs()}))
        # A retry still finds the run that did the work, aged from that run.
        jobs = {1: full_jobs(), 2: reused_jobs()}
        self.assertEqual(find([second, run()], jobs), 1)
        self.assertIsNone(find([second, run(age=timedelta(hours=7))], jobs))

    def test_the_newest_verdict_on_the_commit_decides(self):
        newer = run(2, age=timedelta(minutes=10), conclusion="failure")
        failed = [done("source / test (3.10, 1)", "failure")]
        self.assertIsNone(find([run(), newer], {1: full_jobs(), 2: failed}))
        running = run(2, age=timedelta(), status="in_progress", conclusion=None)
        unfinished = [done("distros / packages (arch)", None)]
        self.assertIsNone(find([run(), running], {1: full_jobs(), 2: unfinished}))
        # A run that stopped before validation says nothing about it.
        stopped = [done("candidate_resolve", "failure")] + [
            done(name, "skipped") for name in reuse.GROUPS
        ]
        self.assertEqual(find([run(), newer], {1: full_jobs(), 2: stopped}), 1)

    def test_no_reuse_while_another_run_of_the_commit_is_unfinished(self):
        early = [done("candidate_resolve", None)]
        jobs = {1: full_jobs(), 2: early, 3: []}
        for status in ("queued", "pending", "requested", "waiting", "in_progress"):
            for age in (timedelta(), timedelta(hours=2)):
                other = run(2, age=age, status=status, conclusion=None)
                with self.subTest(status=status, age=age):
                    self.assertIsNone(find([run(), other], jobs))
        queued = run(3, age=timedelta(), status="queued", conclusion=None)
        self.assertIsNone(find([queued, run()], jobs))
        # The publish run that is asking is unfinished too, and does not count.
        own = run(PUBLISH_RUN, age=timedelta(), status="in_progress", conclusion=None)
        self.assertEqual(find([own, run()], {1: full_jobs()}), 1)

    def test_an_older_run_that_was_rerun_and_failed_beats_an_earlier_pass(self):
        rerun = run(
            2,
            age=timedelta(hours=3),
            run_attempt=2,
            run_started_at=stamp(timedelta(minutes=10)),
            conclusion="failure",
        )
        jobs = {1: full_jobs(), 2: [done("source / test (3.10, 1)", "failure")]}
        self.assertIsNone(find([run(), rerun], jobs))
        self.assertIsNone(find([rerun, run()], jobs))

    def test_the_publish_run_itself_is_never_evidence(self):
        self.assertIsNone(find([run(PUBLISH_RUN)], {PUBLISH_RUN: full_jobs()}))
        self.assertIsNone(find([], {}))

    def test_incomplete_or_unexpected_answers_are_errors(self):
        good = api([run()], {1: full_jobs()})

        def truncated(marker):
            def fetch(path):
                page = copy.deepcopy(good(path))
                if marker in path:
                    page["total_count"] += 1
                return page

            return fetch

        for marker in ("/runs?", "/jobs?"):
            with self.subTest(marker), self.assertRaises(ValueError):
                reuse.find_validation(truncated(marker), COMMIT, PUBLISH_RUN, NOW)
        for commit in ("", "A" * 40, "a" * 39, COMMIT + "\n"):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                reuse.find_validation(good, commit, PUBLISH_RUN, NOW)
        for broken in ({"head_repository": None}, {"created_at": "yesterday"}):
            with self.subTest(broken), self.assertRaises((TypeError, ValueError)):
                find([run(**broken)], {1: full_jobs()})

    def test_the_script_fails_closed_without_printing_api_output(self):
        started = datetime.now(timezone.utc).replace(microsecond=0)
        now = started.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires = int((started + timedelta(hours=6)).timestamp())
        runs = {"total_count": 1, "workflow_runs": [run(created_at=now)]}
        jobs = {"total_count": len(full_jobs()), "jobs": full_jobs()}
        answers = f"""#!{sys.executable}
import sys
assert sys.argv[1:4] == ["api", "--hostname", "github.com"]
print({json.dumps(json.dumps(jobs))} if "/jobs?" in sys.argv[4]
      else {json.dumps(json.dumps(runs))})
"""
        refused = "reused=false\n"
        cases = {
            "good": (answers, "1", f"reused=true\nexpires={expires}\n"),
            # "Re-run all jobs" after a failed first attempt must not pass it by.
            "rerun": (answers, "2", refused),
            "unknown attempt": (answers, None, refused),
            "api error": (
                "#!/bin/sh\necho private-detail >&2\nexit 1\n",
                "1",
                refused,
            ),
            "not json": ("#!/bin/sh\necho private-detail\n", "1", refused),
            "no gh": (None, "1", refused),
        }
        for name, (script, attempt, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                if script is not None:
                    (root / "gh").write_text(script)
                    (root / "gh").chmod(0o700)
                output, summary = root / "output", root / "summary"
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(APP / "tools/check_prior_validation.py"),
                    ],
                    env={
                        "PATH": directory,
                        "CANDIDATE": COMMIT,
                        "GITHUB_RUN_ID": str(PUBLISH_RUN),
                        **({"GITHUB_RUN_ATTEMPT": attempt} if attempt else {}),
                        "GITHUB_OUTPUT": str(output),
                        "GITHUB_STEP_SUMMARY": str(summary),
                    },
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text(), expected)
                said = result.stdout + result.stderr + summary.read_text()
                self.assertNotIn("private-detail", said)

    def test_a_missing_environment_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            environment = {
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary"),
            }
            with mock.patch.dict(os.environ, environment, clear=True):
                with mock.patch("builtins.print"):
                    reuse.main()
            self.assertEqual(output.read_text(), "reused=false\n")


class ReuseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflows = APP / ".github/workflows"
        cls.publisher = (workflows / "publish.yml").read_text()
        cls.ci = (workflows / "ci.yml").read_text()

    def context(self, **changes):
        return {
            "always()": True,
            "cancelled()": False,
            "github.repository": "groopcd/oc-box",
            "github.event_name": "workflow_dispatch",
            "github.event.release.tag_name": "",
            "github.event.release.body": "",
            "github.event.release.draft": "",
            "inputs.publish": True,
            "inputs.release_tag": "v2.1.1.dev0",
            "inputs.run_linkedin": False,
            "inputs.skip_linkedin": False,
            "vars.LINKEDIN_ANNOUNCEMENTS": "false",
            "needs.candidate.result": "success",
            "needs.candidate.outputs.route": "legacy",
            "needs.candidate.outputs.already_published": "false",
            "needs.candidate.outputs.release_draft": "true",
            "needs.candidate.outputs.release_skip_linkedin": "false",
            "needs.candidate.outputs.reused": "false",
            "needs.build.outputs.publish_validated": "true",
            "needs.publish.result": "success",
            "needs.github_release.result": "success",
            **changes,
        }

    def allows(self, name, **changes):
        return bool(
            evaluate(condition(job(self.publisher, name)), self.context(**changes))
        )

    def test_only_an_explicit_reuse_skips_validation_and_it_keeps_the_audit(self):
        for reused, skipped in (("true", True), ("false", False), ("", False)):
            changes = {"needs.candidate.outputs.reused": reused}
            with self.subTest(reused=reused):
                for name in ("source", "distros", "codeql"):
                    self.assertEqual(self.allows(name, **changes), not skipped)
                self.assertEqual(self.allows("sdk_audit", **changes), skipped)
                self.assertTrue(self.allows("build", **changes))

    def test_publication_accepts_skipped_validation_only_when_reused(self):
        names = ("source", "distros", "codeql", "sdk_audit", "build")
        results = ("success", "failure", "skipped", "cancelled")
        full = ("success", "success", "success", "skipped", "success")
        earlier = ("skipped", "skipped", "skipped", "success", "success")
        release = condition(job(self.publisher, "github_release"))
        publish = condition(job(self.publisher, "publish"))
        for reused in ("true", "false", ""):
            for combination in itertools.product(results, repeat=len(names)):
                context = self.context(
                    **{"needs.candidate.outputs.reused": reused},
                    **{f"needs.{n}.result": r for n, r in zip(names, combination)},
                )
                if reused == "true":
                    expected = combination == earlier
                else:
                    # The audit job's result is irrelevant: source runs it.
                    expected = combination[:3] + combination[4:] == full[:3] + full[4:]
                with self.subTest(reused=reused, results=combination):
                    self.assertEqual(bool(evaluate(release, context)), expected)
                    self.assertEqual(bool(evaluate(publish, context)), expected)

    def simulate(self, *, failing=(), found="false", **inputs):
        """The publish.yml jobs that start, as GitHub Actions would decide.

        A condition without a status function implies success(), which is false
        when any job up the whole needs chain did not succeed, skipped ones too.
        """
        jobs = self.publisher.split("\njobs:\n", 1)[1]
        published = inputs.get("needs.candidate.outputs.already_published", "false")
        route = inputs.get("needs.candidate.outputs.route", "legacy")
        relayed = re.search(
            r"^      reused: \$\{\{ (.+) \}\}$",
            job(self.publisher, "candidate"),
            re.M,
        )[1]
        outputs = {
            "candidate_resolve": {"route": route},
            "prior_validation": {"reused": found},
            "candidate": {
                "route": route,
                "already_published": published,
                "release_draft": inputs.get(
                    "needs.candidate.outputs.release_draft", "true"
                ),
                "release_skip_linkedin": "false",
            },
            "build": {"publish_validated": "true"},
        }
        results, ancestors = {}, {}
        for name in re.findall(r"^  ([A-Za-z_]+):\n", jobs, re.MULTILINE):
            block = job(self.publisher, name)
            needs = re.search(r"^    needs: \[?([^\]\n]*)\]?$", block, re.MULTILINE)
            needs = needs[1].split(", ") if needs else []
            # Declared after everything it needs, so one pass is enough.
            ancestors[name] = set(needs).union(*(ancestors[n] for n in needs))
            if re.search(r"^    if: >-$", block, re.MULTILINE):
                when = condition(block)
            else:
                when = re.search(r"^    if: (.+)$", block, re.MULTILINE)
                when = when[1].strip("${} ") if when else "always()"
            succeeded = all(results[n] == "success" for n in ancestors[name])
            context = self.context(**inputs, **{"success()": succeeded})
            for need in needs:
                context[f"needs.{need}.result"] = results[need]
                for key, value in outputs.get(need, {}).items():
                    ran = results[need] == "success"
                    context[f"needs.{need}.outputs.{key}"] = value if ran else ""
            runs = bool(evaluate(when, context))
            if not re.search(r"(always|success|failure|cancelled)\(\)", when):
                runs = runs and succeeded
            results[name] = "skipped"
            if runs:
                results[name] = "failure" if name in failing else "success"
            if name == "candidate":
                looked = results["prior_validation"]
                reused = evaluate(
                    relayed,
                    {
                        "needs.prior_validation.result": looked,
                        "needs.prior_validation.outputs.reused": (
                            found if looked == "success" else ""
                        ),
                    },
                )
                outputs["candidate"]["reused"] = "true" if reused else "false"
        return {name for name, result in results.items() if result != "skipped"}

    def test_the_whole_job_graph_with_transitive_skips(self):
        start = {"candidate_resolve", "candidate"}
        ask = {"publication_status", "prior_validation"}
        full = {"source", "distros", "codeql"}
        upload = {"build", "publish"}
        release = {"github_release", "changelog"}
        published_retry = {"needs.candidate.outputs.release_draft": "false"}
        on_pypi = {"needs.candidate.outputs.already_published": "true"}
        preview = {
            "inputs.publish": False,
            "needs.candidate.outputs.route": "preflight",
            "needs.candidate.outputs.release_draft": "",
        }
        for requested in (False, True):
            social = {"linkedin"} if requested else set()
            linkedin = {"inputs.run_linkedin": requested}
            for name, changes, found, expected in (
                ("preview", preview, "false", start | full | {"build"}),
                (
                    "full publication",
                    {},
                    "false",
                    start | ask | full | upload | release | social,
                ),
                (
                    "reused publication",
                    {},
                    "true",
                    start | ask | {"sdk_audit"} | upload | release | social,
                ),
                (
                    "retry of a GitHub release",
                    published_retry,
                    "false",
                    start | ask | full | upload | social,
                ),
                (
                    "reused retry",
                    published_retry,
                    "true",
                    start | ask | {"sdk_audit"} | upload | social,
                ),
                ("already on PyPI", on_pypi, "false", start | ask),
            ):
                with self.subTest(name, linkedin=requested):
                    self.assertEqual(
                        self.simulate(found=found, **changes, **linkedin), expected
                    )
        # A release event never looks for an earlier run and has no inputs.
        event = {"github.event_name": "release", "inputs.publish": ""}
        self.assertEqual(
            self.simulate(found="true", **event, **published_retry),
            start | {"publication_status"} | full | upload,
        )
        # A Studio publication never looks either, and a held one does nothing.
        studio = {"needs.candidate.outputs.route": "studio", **published_retry}
        self.assertEqual(
            self.simulate(found="true", **studio),
            start | {"publication_status"} | full | upload,
        )
        held = {"needs.candidate.outputs.route": "hold", **event}
        self.assertEqual(self.simulate(found="true", **held), start)

    def test_a_failed_job_still_stops_everything_that_depends_on_it(self):
        requested = {"inputs.run_linkedin": True}
        for found, gates in (
            ("false", ("source", "distros", "codeql", "build")),
            ("true", ("sdk_audit", "build")),
        ):
            for failed in (*gates, "github_release", "publish"):
                ran = self.simulate(found=found, failing={failed}, **requested)
                with self.subTest(found=found, failed=failed):
                    self.assertNotIn("linkedin", ran)
                    if failed != "publish":
                        self.assertNotIn("publish", ran)
                    if failed in gates:
                        self.assertNotIn("github_release", ran)
                        self.assertNotIn("changelog", ran)
        self.assertNotIn(
            "linkedin",
            self.simulate(found="true", **requested, **{"cancelled()": True}),
        )

    def test_only_the_lookup_reads_actions_and_only_when_publishing(self):
        lookup = job(self.publisher, "prior_validation")
        self.assertIn(
            "    permissions:\n      actions: read\n      contents: read\n    outputs:",
            lookup,
        )
        self.assertEqual(self.publisher.count("actions: read"), 1)
        self.assertIn("run: python3 tools/check_prior_validation.py", lookup)
        for event, route, expected in (
            ("workflow_dispatch", "legacy", True),
            ("workflow_dispatch", "preflight", False),
            ("workflow_dispatch", "studio", False),
            ("workflow_dispatch", "hold", False),
            ("release", "legacy", False),
        ):
            changes = {
                "github.event_name": event,
                "needs.candidate_resolve.outputs.route": route,
            }
            with self.subTest(event=event, route=route):
                self.assertEqual(self.allows("prior_validation", **changes), expected)
        output = re.search(
            r"^      reused: \$\{\{ (.+) \}\}$", job(self.publisher, "candidate"), re.M
        )[1]
        for result, found in itertools.product(
            ("success", "failure", "skipped", "cancelled"), ("true", "false", "")
        ):
            context = {
                "needs.prior_validation.result": result,
                "needs.prior_validation.outputs.reused": found,
            }
            with self.subTest(result=result, found=found):
                self.assertEqual(
                    evaluate(output, context), result == "success" and found == "true"
                )

    def test_an_expired_reuse_cannot_publish_on_a_later_rerun(self):
        relay = job(self.publisher, "candidate")
        self.assertIn(
            "      reuse_expires: ${{ needs.prior_validation.outputs.expires }}\n",
            relay,
        )
        now = int(datetime.now(timezone.utc).timestamp())
        guards = []
        for name in ("github_release", "publish"):
            # It is the first step, ahead of every release or upload action.
            steps = job(self.publisher, name).split("\n    steps:\n", 1)[1]
            first = steps.split("\n      - ", 1)[0]
            self.assertTrue(
                first.startswith(
                    "      - name: Refuse a reused validation that has expired\n"
                )
            )
            self.assertIn("if: needs.candidate.outputs.reused == 'true'\n", first)
            self.assertIn(
                "EXPIRES: ${{ needs.candidate.outputs.reuse_expires }}\n", first
            )
            guards.append(textwrap.dedent(first.split("run: |\n", 1)[1]))
        self.assertEqual(guards[0], guards[1])
        for value, allowed in (
            (str(now + 3600), True),
            (str(now - 1), False),
            ("", False),
            ("0", False),
            ("soon", False),
            (f"{now + 3600}\n", False),
            ("a[$(echo 1)]", False),
        ):
            with self.subTest(expires=value):
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", guards[0]],
                    env={"PATH": os.defpath, "EXPIRES": value},
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode == 0, allowed)

    def test_the_verifier_matches_the_jobs_it_vouches_for(self):
        for group, called in zip(reuse.GROUPS, ("ci", "distros", "security-codeql")):
            block = job(self.publisher, group)
            self.assertIn(f"    uses: ./.github/workflows/{called}.yml\n", block)
            # The API names nested jobs "<caller> / <job>"; a name: would change it.
            self.assertNotRegex(block, r"(?m)^    name:")

    def test_every_audit_in_a_skippable_job_runs_again(self):
        def command(source, name):
            step = source.split(f"\n  {name}:\n", 1)[1]
            step = step.split("require a clean plugin SDK audit\n", 1)[1]
            indented = itertools.takewhile(
                lambda line: line.startswith(" " * 8), step.splitlines()
            )
            return list(indented)

        self.assertEqual(
            command(self.publisher, "sdk_audit"),
            command(self.ci, "opencode-v2-runtime-upgrade"),
        )
        # An audit added to a skippable workflow must be repeated here too.
        smokes = set(re.findall(r"tests/(smoke_\w+\.py)", self.ci))
        auditing = {
            name
            for name in smokes
            if re.search(r'"audit",|pip_audit', (APP / "tests" / name).read_text())
        }
        self.assertEqual(auditing, {"smoke_runtime_upgrade_v2.py"})
        for name in ("ci.yml", "distros.yml", "security-codeql.yml"):
            with self.subTest(name):
                text = (APP / ".github/workflows" / name).read_text()
                self.assertNotRegex(text, r"npm audit\b|pip[-_]audit|audit_release")


if __name__ == "__main__":
    unittest.main()
