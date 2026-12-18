"""Detect, compare and report exact public OpenCode V2 compatibility checks."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from functools import cache
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REGISTRY = "https://registry.npmjs.org"
PACKAGE = "@opencode/cli"
FIRST_RELEASE = "2.6.4"
INITIAL_CONTROL = "2.6.1"
CHANNELS = ("stable", "devel")
BOT = "github-actions[bot]"
TRACKER = "<!-- oc-box upstream OpenCode checks -->"
RESULT = "<!-- oc-box upstream OpenCode result: "
CHECKS = {
    "startup": ("smoke_v2.py", "--v2-only"),
    "history": ("smoke_session_sync_v2.py",),
    "tabs": ("smoke_native_tabs_canary.py", "--probe"),
    "studio": ("smoke_web_studio_live_browser.py", "--browser", "chromium"),
}


def stable_version(value):
    return isinstance(value, str) and bool(
        re.fullmatch(r"2\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})", value)
    )


def request(url, *, token=None, data=None):
    headers = {
        "User-Agent": "oc-box-upstream-compatibility",
        "Accept": "application/json",
    }
    req = Request(url, headers=headers)
    if token:
        # Do not forward the repository token across an HTTP redirect.
        req.add_unredirected_header("Authorization", "Bearer " + token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
        req.data = json.dumps(data).encode()
    with urlopen(req, timeout=30) as reply:
        return json.loads(reply.read(32 * 1024 * 1024))


class Repository:
    def __init__(self):
        self.name = os.environ["GITHUB_REPOSITORY"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.name):
            raise ValueError("Invalid repository name.")
        self.token = os.environ["GH_TOKEN"]

    def get(self, path, **params):
        query = "?" + urlencode(params) if params else ""
        return request(
            f"https://api.github.com/repos/{self.name}/{path}{query}", token=self.token
        )

    def post(self, path, **data):
        return request(
            f"https://api.github.com/repos/{self.name}/{path}",
            token=self.token,
            data=data,
        )

    def pages(self, path, **params):
        for page in range(1, 1001):
            rows = self.get(path, **params, per_page=100, page=page)
            if not isinstance(rows, list):
                raise TypeError("Unexpected GitHub list response.")
            yield from rows
            if len(rows) < 100:
                return
        raise ValueError("GitHub list exceeded its page limit.")

    def issues(self):
        return {
            issue["body"].splitlines()[0]: issue["number"]
            for issue in self.pages("issues", creator=BOT, state="all")
            if "pull_request" not in issue
            and issue["user"]["login"] == BOT
            and issue.get("body")
        }

    def history(self, issue):
        history = {}
        if issue:
            for comment in self.pages(f"issues/{issue}/comments"):
                first = comment["body"].split("\n", 1)[0]
                if comment["user"]["login"] == BOT and first.startswith(RESULT):
                    version, timestamp, passed, complete, run = json.loads(
                        first[len(RESULT) : -4]
                    )
                    if not (
                        stable_version(version)
                        and type(timestamp) is int
                        and type(passed) is bool
                        and type(complete) is bool
                        and re.fullmatch(r"[0-9]+/[0-9]+", run)
                    ):
                        raise ValueError("Invalid recorded result.")
                    history[version] = (timestamp, passed, complete, run)
        return history


def select_versions(timestamps, history, requested, now):
    if requested:
        if not stable_version(requested) or requested not in timestamps:
            raise ValueError("Select an exact published OpenCode 2.x version.")
        return [requested]
    first = timestamps[FIRST_RELEASE]
    published = sorted(
        (stamp, version) for version, stamp in timestamps.items() if stamp >= first
    )
    new = [version for _, version in published if version not in history]
    retry = [
        version
        for _, version in published
        if version in history
        and not history[version][2]
        and now - history[version][0] >= 6 * 3600
    ]
    return (new + retry)[:3]


def control_version(version, timestamps, history):
    passed = [
        (timestamps[prior], prior)
        for prior, (_, ok, _, _) in history.items()
        if ok and prior in timestamps and timestamps[prior] < timestamps[version]
    ]
    if passed:
        return max(passed)[1]
    return FIRST_RELEASE if version == INITIAL_CONTROL else INITIAL_CONTROL


def discover(requested):
    repo = Repository()
    index = request(f"{REGISTRY}/@opencode%2fcli")
    timestamps = {
        version: stamp
        for version, stamp in index["time"].items()
        if stable_version(version) and version in index["versions"]
    }
    history = repo.history(repo.issues().get(TRACKER)) if not requested else {}
    versions = select_versions(timestamps, history, requested, time.time())
    matrix = [
        {"version": version, "control": control_version(version, timestamps, history)}
        for version in versions
    ]
    sources = {}
    if matrix:
        release = repo.get("releases/latest")
        tag = release["tag_name"]
        if not (
            tag.startswith("v") and stable_version(tag[1:]) and release["immutable"]
        ):
            raise ValueError("No immutable stable oc-box release found.")
        sources = {
            "stable": repo.get(f"commits/{tag}")["sha"],
            "devel": repo.get("commits/devel")["sha"],
        }
        if not all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in sources.values()):
            raise ValueError("Invalid oc-box source commit.")
        sources["tag"] = tag
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        print(f"matrix={json.dumps({'include': matrix})}", file=output)
        print(f"sources={json.dumps(sources)}", file=output)
        print(f"has_versions={str(bool(matrix)).lower()}", file=output)
    print(f"Selected {len(matrix)} published OpenCode release(s).")


def install(version, root):
    dest = root / version
    binary = dest / "node_modules/@opencode/cli-linux-x64/bin/opencode"
    if not binary.is_file():
        proc = subprocess.run(
            [
                "npm",
                "install",
                "--prefix",
                str(dest),
                "--registry",
                REGISTRY,
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                f"{PACKAGE}@{version}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=180,
            check=False,
        )
        if proc.returncode or not binary.is_file():
            raise ValueError("Exact OpenCode package installation failed.")
        for package in (PACKAGE, "@opencode/cli-linux-x64"):
            manifest = dest / "node_modules" / package / "package.json"
            if json.loads(manifest.read_text())["version"] != version:
                raise ValueError("Installed OpenCode version mismatch.")
    return binary


def run_check(source, key, binary):
    script, *flags = CHECKS[key]
    with tempfile.TemporaryDirectory(prefix="ocs.", dir="/tmp") as root:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": root,
            "TMPDIR": root,
            "LANG": "C.UTF-8",
        }
        if key == "studio":
            env["PLAYWRIGHT_BROWSERS_PATH"] = os.environ["PLAYWRIGHT_BROWSERS_PATH"]
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                f"tests/{script}",
                *flags,
                "--opencode",
                str(binary),
            ],
            cwd=source,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=240,
            check=False,
        )
    return proc.returncode == 0


def audit_status(source, version):
    code = (
        "import sys; sys.path.insert(0, 'src'); "
        "from oc_box.native_tabs import AUTO_RESUME_RELEASES; "
        "sys.exit(0 if sys.argv[1] in AUTO_RESUME_RELEASES else 3)"
    )
    proc = subprocess.run(
        [sys.executable, "-IB", "-c", code, version],
        cwd=source,
        timeout=15,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if proc.returncode not in (0, 3):
        raise ValueError("Automatic tab resume audit state unavailable.")
    return proc.returncode == 0


def compare(source, binary, get_control):
    regression, uncertain = [], []
    for key in CHECKS:
        try:
            if run_check(source, key, binary):
                print(f"{source.name}/{key}: passed", flush=True)
                continue
            if not run_check(source, key, binary):
                control = get_control()
                if control is not None and run_check(source, key, control):
                    regression.append(key)
                    print(
                        f"{source.name}/{key}: reproduced against passing control",
                        flush=True,
                    )
                    continue
        except (OSError, KeyError, subprocess.TimeoutExpired):
            pass
        uncertain.append(key)
        print(f"{source.name}/{key}: inconclusive", flush=True)
    return {"regression": regression, "uncertain": uncertain}


def test_version(version, control, checkout, out):
    if (
        not all(stable_version(item) for item in (version, control))
        or version == control
    ):
        raise ValueError("Invalid OpenCode comparison versions.")
    sources = json.loads(os.environ["SOURCES"])
    results = {}
    with tempfile.TemporaryDirectory(
        prefix="ocbox-native.", dir=os.environ.get("RUNNER_TEMP")
    ) as root:
        binaries = Path(root)
        binary = install(version, binaries)

        @cache
        def get_control():
            try:
                return install(control, binaries)
            except (OSError, KeyError, ValueError, subprocess.TimeoutExpired):
                print("OpenCode control could not be installed.", flush=True)
                return None

        for channel in CHANNELS:
            source = checkout / channel
            shutil.copyfile(
                Path(__file__).resolve().parents[1] / "tests/smoke_native_tabs_v2.py",
                source / "tests/smoke_native_tabs_canary.py",
            )
            result = compare(source, binary, get_control)
            result["audit"] = audit_status(source, version)
            results[channel] = result
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(
        json.dumps(
            {
                "version": version,
                "control": control,
                "sources": sources,
                "results": results,
            }
        )
    )


def read_result(out, version, control, sources):
    path = out / f"upstream-{version}" / "result.json"
    try:
        with path.open() as stream:
            record = json.loads(stream.read(4096))
        if (record["version"], record["control"], record["sources"]) != (
            version,
            control,
            sources,
        ):
            raise ValueError("Test source or version mismatch.")
        results = record["results"]
        for channel in CHANNELS:
            outcome = results[channel]
            fields = (outcome["regression"], outcome["uncertain"])
            if not all(
                type(keys) is list and all(key in CHECKS for key in keys)
                for keys in fields
            ):
                raise ValueError("Invalid check names.")
            regression, uncertain = fields
            names = regression + uncertain
            if len(set(names)) != len(names) or type(outcome["audit"]) is not bool:
                raise ValueError("Invalid check results.")
        return {channel: results[channel] for channel in CHANNELS}
    except (OSError, KeyError, TypeError, ValueError):
        return {
            channel: {"regression": [], "uncertain": list(CHECKS), "audit": None}
            for channel in CHANNELS
        }


def describe(results, sources):
    lines = []
    for channel in CHANNELS:
        label = (
            f"Published stable `{sources['tag']}`"
            if channel == "stable"
            else "Development `devel`"
        )
        outcome = results[channel]
        lines.append(f"- {label} (`{sources[channel]}`)")
        for key in CHECKS:
            status = (
                "regression"
                if key in outcome["regression"]
                else "inconclusive"
                if key in outcome["uncertain"]
                else "passed"
            )
            lines.append(f"  - {key}: {status}")
        if outcome["audit"] is False:
            lines.append("  - Automatic tab resume: release audit pending.")
    return "\n".join(lines)


def next_action(results):
    if results["devel"]["regression"]:
        return (
            "Assign this issue to Copilot if enabled, targeting `devel`. Reproduce the pinned failure "
            "and add regression coverage before proposing a fix. Keep release audit gates intact."
        )
    if set(results["stable"]["regression"]) & set(results["devel"]["uncertain"]):
        return "Retry the inconclusive `devel` checks before assigning a fix."
    return "The affected checks passed on `devel`. Review the existing fix for stable."


def verdict_messages(version, results, sources):
    messages = []
    for channel, outcome in results.items():
        label = f"published stable {sources['tag']}" if channel == "stable" else "devel"
        for field, status in (
            ("regression", "regression"),
            ("uncertain", "inconclusive"),
        ):
            if outcome[field]:
                checks = ", ".join(outcome[field])
                messages.append(f"OpenCode {version} on {label}: {checks} ({status}).")
    return messages


def report(out, *, record):
    matrix = json.loads(os.environ["MATRIX"])["include"]
    sources = json.loads(os.environ["SOURCES"])
    repo = Repository() if record else None
    issues = repo.issues() if repo else {}
    tracker = issues.get(TRACKER)
    history = repo.history(tracker) if repo else {}
    run = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    run_id = f"{run}/{attempt}"
    link = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run}/attempts/{attempt}"
    messages = []
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
        for entry in matrix:
            version, control = entry["version"], entry["control"]
            results = read_result(out, version, control, sources)
            detail = describe(results, sources)
            heading = f"OpenCode `{version}` (control `{control}`)"
            print(f"### {heading}\n\n{detail}\n", file=summary)
            complete = not any(result["uncertain"] for result in results.values())
            regression = any(result["regression"] for result in results.values())
            messages.extend(verdict_messages(version, results, sources))
            previous = history.get(version)
            if not repo or (previous and (previous[2] or previous[3] == run_id)):
                continue
            marker = f"<!-- oc-box upstream OpenCode regression: {version} -->"
            if regression and marker not in issues:
                repo.post(
                    "issues",
                    title=f"OpenCode {version} compatibility regression",
                    body=f"{marker}\n\n{heading}\n\n{detail}\n\n[Workflow and reproduction inputs]({link}). "
                    f"Use **Run workflow** with `{version}` for a report-only retry.\n\n{next_action(results)}",
                )
            if not tracker:
                tracker = repo.post(
                    "issues",
                    title="OpenCode compatibility check history",
                    body=f"{TRACKER}\n\nAutomated results for new stable OpenCode 2.x versions. "
                    "Keep this issue and its result comments for deduplication and retry history.",
                )["number"]
            receipt = json.dumps(
                [
                    version,
                    int(time.time()),
                    complete and not regression,
                    complete,
                    run_id,
                ]
            )
            repo.post(
                f"issues/{tracker}/comments",
                body=f"{RESULT}{receipt} -->\n\n{heading}\n\n{detail}\n\n[Workflow run]({link})",
            )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        print(f"verdict={'failed' if messages else 'passed'}", file=output)
        print(f"details={' '.join(messages)}", file=output)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    detector = commands.add_parser("discover")
    detector.add_argument("--version", default="")
    tester = commands.add_parser("test")
    tester.add_argument("version")
    tester.add_argument("control")
    tester.add_argument("checkout", type=Path)
    reporter = commands.add_parser("report")
    reporter.add_argument("--record", action="store_true")
    for command in (tester, reporter):
        command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "discover":
            discover(args.version)
        elif args.command == "test":
            test_version(args.version, args.control, args.checkout.resolve(), args.out)
        else:
            return report(args.out, record=args.record)
    except (KeyError, OSError, TypeError, ValueError, subprocess.TimeoutExpired):
        print(
            f"OpenCode compatibility {args.command} could not complete.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
