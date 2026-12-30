#!/usr/bin/env python3
"""Decide whether a publish run may reuse an earlier validation of its commit.

The publish workflow may skip its source, distro and CodeQL jobs only when the
most recently started run that really ran them for this exact commit passed all
of them, recently, and no other run for the commit is unfinished. A rerun of the
publish workflow never reuses. Everything else, including any API error or an
unexpected answer, leaves reused=false so every job runs.

A reused result also reports when it expires, so a later rerun of the publish
run cannot keep using it.
"""

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone

REPOSITORY = "groopcd/oc-box"
WORKFLOW = ".github/workflows/publish.yml"
# The publish.yml jobs that call the reusable validation workflows.
GROUPS = ("source", "distros", "codeql")
MAX_AGE = timedelta(hours=6)
CLOCK_SKEW = timedelta(minutes=5)


def api(path):
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", path],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(result.stdout)


def listing(fetch, path, key):
    """One complete page; a longer or inconsistent answer is ambiguous."""
    page = fetch(path)
    items = page[key]
    if not isinstance(items, list) or page["total_count"] != len(items):
        raise ValueError("Incomplete listing")
    return items


def timestamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def validation_jobs(jobs):
    return [job for job in jobs if job["name"].split(" / ", 1)[0] in GROUPS]


def acceptable(run, jobs, commit, now):
    # A rerun keeps created_at, so it cannot make old results look recent.
    age = now - timestamp(run["created_at"])
    if not (
        run["repository"]["full_name"] == REPOSITORY
        and run["head_repository"]["full_name"] == REPOSITORY
        and run["path"] == WORKFLOW
        and run["head_sha"] == commit
        and run["event"] == "workflow_dispatch"
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and -CLOCK_SKEW <= age <= MAX_AGE
    ):
        return False
    members = validation_jobs(jobs)
    ran = {job["name"].split(" / ", 1)[0] for job in members if " / " in job["name"]}
    return ran == set(GROUPS) and all(
        job["status"] == "completed" and job["conclusion"] == "success"
        for job in members
    )


def find_validation(fetch, commit, current_run, now):
    """Return the run whose validation may be reused, or None."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid candidate commit")
    runs = listing(
        fetch,
        f"repos/{REPOSITORY}/actions/workflows/publish.yml/runs"
        f"?head_sha={commit}&per_page=100",
        "workflow_runs",
    )
    others = [run for run in runs if run["id"] != current_run]
    # A queued or early run has no validation jobs to judge yet.
    if any(run["status"] != "completed" for run in others):
        return None
    # By latest attempt: a rerun of an older run is a newer verdict.
    for run in sorted(
        others,
        key=lambda run: (timestamp(run["run_started_at"]), run["id"]),
        reverse=True,
    ):
        if type(run["id"]) is not int or run["id"] <= 0:
            raise ValueError("Invalid run ID")
        jobs = listing(
            fetch,
            f"repos/{REPOSITORY}/actions/runs/{run['id']}/jobs"
            "?filter=latest&per_page=100",
            "jobs",
        )
        if all(job["conclusion"] == "skipped" for job in validation_jobs(jobs)):
            # It reused an earlier validation or stopped before this one, so it
            # is neither evidence nor a verdict.
            continue
        # The latest verdict decides: never look past a failed one.
        return run if acceptable(run, jobs, commit, now) else None
    return None


def main():
    evidence = None
    try:
        # "Re-run all jobs" must not let an older pass replace the validation
        # this run's first attempt did, which may have failed.
        if os.environ["GITHUB_RUN_ATTEMPT"] == "1":
            evidence = find_validation(
                api,
                os.environ["CANDIDATE"],
                int(os.environ["GITHUB_RUN_ID"]),
                datetime.now(timezone.utc),
            )
        if evidence is None:
            message = "No reusable validation for this run; all jobs run."
        else:
            expires = int((timestamp(evidence["created_at"]) + MAX_AGE).timestamp())
            message = (
                "Source, distro and CodeQL jobs are reused from "
                f"https://github.com/{REPOSITORY}/actions/runs/{evidence['id']}."
            )
    except Exception:  # Fail closed, without printing raw API output.
        evidence = None
        message = "Earlier runs could not be checked; all jobs run."
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        if evidence is None:
            output.write("reused=false\n")
        else:
            output.write(f"reused=true\nexpires={expires}\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(message + "\n")
    print(message)


if __name__ == "__main__":
    main()
