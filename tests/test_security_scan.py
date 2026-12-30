"""Offline fixtures for the scanner report and release-gate contracts."""

from contextlib import redirect_stdout
from datetime import date, datetime, timedelta
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools import check_security_scan as scan


COMMIT = "0123456789abcdef" * 2 + "01234567"
PRIVATE = "SYNTHETIC-PRIVATE <details>::warning::"
RULE = "py/" + PRIVATE
RULE_GUID = "aeadd3dd-5741-4479-a5f3-5ac6a5e92cd0"


def sarif(rules=(), results=(), **run_fields):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": list(rules)}},
                "results": list(results),
                **run_fields,
            }
        ],
    }


def finding(**overrides):
    return {
        "ruleId": RULE,
        "message": {"text": PRIVATE},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": PRIVATE}}}],
        **overrides,
    }


def rule(**properties):
    return {"id": RULE, "guid": RULE_GUID, "properties": properties}


def pip_audit(*vulns):
    return {
        "dependencies": [{"name": PRIVATE, "version": "1.0", "vulns": list(vulns)}],
        "fixes": [],
    }


class CodeQLParserTests(unittest.TestCase):
    def test_security_severity_is_from_rule_only(self):
        cases = (
            ({}, "unknown"),
            ({"security-severity": "not-a-score"}, "unknown"),
            ({"security-severity": True}, "unknown"),
            ({"security-severity": None}, "unknown"),
            ({"security-severity": "NaN"}, "unknown"),
            ({"security-severity": -1}, "unknown"),
            ({"security-severity": 10.1}, "unknown"),
            ({"security-severity": 0}, "lower"),
            ({"security-severity": "6.99999999999999999999"}, "lower"),
            ({"security-severity": "7.0"}, "high"),
            ({"security-severity": "7e0"}, "high"),
            ({"security-severity": 10}, "high"),
        )
        for properties, bucket in cases:
            with self.subTest(properties=properties):
                report = sarif(
                    [rule(**properties)],
                    [finding(level="note", properties={"security-severity": 1})],
                )
                self.assertEqual(
                    scan.parse_codeql(report), ({bucket: 1}, {"Unmapped": 1})
                )

    def test_extension_reference_and_multiple_cwe_associations(self):
        extension = {
            "name": "codeql/python-queries",
            "rules": [
                rule(
                    **{
                        "security-severity": "8.0",
                        "tags": [
                            "security",
                            "external/cwe/cwe-079",
                            "external/cwe/cwe-22",
                            "external/cwe/cwe-022",
                            "external/cwe/cwe-1024",
                        ],
                    }
                )
            ],
        }
        report = sarif(
            [rule(**{"security-severity": 0})],
            [
                finding(
                    ruleIndex=-1,
                    rule={
                        "id": RULE,
                        "guid": RULE_GUID,
                        "index": 0,
                        "toolComponent": {"index": 0, "name": "codeql/python-queries"},
                    },
                )
            ],
        )
        report["runs"][0]["tool"]["extensions"] = [extension]
        self.assertEqual(
            scan.parse_codeql(report),
            (
                {"high": 1},
                {"A01:2025 Broken Access Control": 1, "A05:2025 Injection": 1},
            ),
        )
        # A driver index may disambiguate; just an ID cannot when both have it.
        report["runs"][0]["results"] = [finding(ruleIndex=0)]
        self.assertEqual(scan.parse_codeql(report)[0], {"lower": 1})
        report["runs"][0]["results"] = [finding()]
        with self.assertRaisesRegex(scan.InvalidReport, "ambiguous"):
            scan.parse_codeql(report)
        # Unique ID lookup also works with no redundant component metadata.
        report["runs"][0]["tool"]["driver"]["rules"] = []
        self.assertEqual(scan.parse_codeql(report)[0], {"high": 1})

    def test_malformed_or_conflicting_rule_references_refuse(self):
        cases = (
            finding(ruleId=None),
            finding(ruleId="missing"),
            finding(rule={"id": "other"}),
            finding(ruleIndex=1),
            finding(ruleIndex=True),
            finding(ruleIndex=0, rule={"index": 1}),
            finding(rule={"guid": "other"}),
            finding(rule={"toolComponent": {"index": 0}}),
            finding(message={}),
        )
        for result in cases:
            with self.subTest(result=result):
                with self.assertRaises(scan.InvalidReport):
                    scan.parse_codeql(sarif([rule()], [result]))
        with self.assertRaisesRegex(scan.InvalidReport, "Ambiguous"):
            scan.parse_codeql(sarif([rule(), rule()], []))

    def test_empty_success_distinguished_from_absent_results_or_failed_run(self):
        self.assertEqual(scan.parse_codeql(sarif()), ({}, {}))
        self.assertEqual(
            scan.parse_codeql(
                sarif(invocations=[{"executionSuccessful": True}]),
            ),
            ({}, {}),
        )
        missing_results = sarif()
        del missing_results["runs"][0]["results"]
        for report in (
            {},
            {"version": "2.1.0", "runs": []},
            missing_results,
            sarif(results=[None]),
            sarif(invocations=[{"executionSuccessful": False}]),
            sarif(invocations=[{}]),
            sarif(
                invocations=[
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "error", "message": {"text": PRIVATE}},
                        ],
                    }
                ]
            ),
        ):
            with self.subTest(report=report):
                with self.assertRaises(scan.InvalidReport):
                    scan.parse_codeql(report)


class PythonParserTests(unittest.TestCase):
    def test_counts_and_agreement(self):
        self.assertEqual(scan.parse_python(pip_audit(), 0), (1, 0))
        self.assertEqual(
            scan.parse_python(pip_audit({"id": PRIVATE}, {"id": "SYNTH-2"}), 1), (1, 2)
        )
        for report, status in (
            (pip_audit(), 1),
            (pip_audit({"id": PRIVATE}), 0),
            (pip_audit(), -9),
            (pip_audit(), 2),
            (pip_audit(), None),
            (pip_audit(), False),
        ):
            with self.subTest(status=status, report=report):
                with self.assertRaises(scan.InvalidReport):
                    scan.parse_python(report, status)

    def test_bad_backend_shape_skipped_rows_and_remediation_refuse(self):
        cases = (
            {},
            [],
            {"dependencies": [], "fixes": []},
            {"dependencies": [{"name": PRIVATE, "skip_reason": PRIVATE}]},
            {
                "dependencies": [
                    {"name": PRIVATE, "version": "1", "vulns": [], "error": PRIVATE}
                ]
            },
            {"dependencies": [{"name": PRIVATE, "version": "1"}]},
            {"dependencies": [{"name": PRIVATE, "version": "1", "vulns": [{}]}]},
            {"dependencies": [], "error": PRIVATE},
            {"dependencies": [], "fixes": [{"name": PRIVATE}]},
        )
        for report in cases:
            with self.subTest(report=report):
                with self.assertRaises(scan.InvalidReport):
                    scan.parse_python(report, 0)


class CheckerCLITests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write_report(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def run_checker(self, kind, path, *options):
        output = StringIO()
        with redirect_stdout(output):
            status = scan.main([kind, str(path), "--commit", COMMIT, *options])
        text = output.getvalue()
        self.assertIn(COMMIT, text)
        self.assertNotIn(PRIVATE, text)
        self.assertNotIn(str(self.root), text)
        return status, text

    def test_gate_does_not_exempt_suppressed_findings(self):
        path = self.write_report(
            PRIVATE + ".sarif",
            sarif(
                [rule(**{"security-severity": 7})],
                [
                    finding(
                        suppressions=[
                            {
                                "kind": "inSource",
                                "status": "accepted",
                                "justification": PRIVATE,
                            }
                        ]
                    )
                ],
            ),
        )
        report_status, report = self.run_checker("codeql", path)
        gate_status, gate = self.run_checker("codeql", path, "--gate")
        self.assertEqual((report_status, gate_status), (0, 1))
        self.assertIn("not enforced", report)
        self.assertIn("Blocked by policy", gate)
        self.assertIn("Unmapped: 1", gate)

    def test_lower_and_unknown_codeql_gate_outcomes(self):
        for properties, expected in (({"security-severity": 6.9}, 0), ({}, 1)):
            with self.subTest(properties=properties):
                path = self.write_report(
                    "input.sarif", sarif([rule(**properties)], [finding()])
                )
                self.assertEqual(
                    self.run_checker("codeql", path, "--gate")[0], expected
                )
        path.write_text(
            json.dumps(sarif([rule()], [finding()])).replace(
                '"properties": {}',
                '"properties": {"security-severity": 10.0000000000000000001}',
                1,
            ),
            encoding="utf-8",
        )
        status, summary = self.run_checker("codeql", path, "--gate")
        self.assertEqual(status, 1)
        self.assertIn("unknown: 1", summary)

    def test_requires_one_regular_sarif(self):
        path = self.write_report("clean.sarif", sarif())
        self.assertEqual(self.run_checker("codeql", path, "--gate")[0], 0)
        alias = self.root / "alias.sarif"
        alias.symlink_to(path)
        self.assertEqual(self.run_checker("codeql", alias)[0], 2)
        self.assertEqual(self.run_checker("codeql", self.root)[0], 2)

    def test_input_errors_fail_even_report_only_without_leaking_data(self):
        path = self.root / (PRIVATE + ".sarif")
        cases = (
            b'{"version":',
            b'{"runs": [], "runs": []}',
            b'{"runs": NaN}',
            b"\xff",
        )
        for data in cases:
            with self.subTest(data=data):
                path.write_bytes(data)
                status, text = self.run_checker("codeql", path)
                self.assertEqual(status, 2)
                self.assertIn("Invalid scanner evidence", text)
        path.unlink()
        self.assertEqual(self.run_checker("codeql", path)[0], 2)

    def test_python_gate_blocks_all_advisories_and_requires_status(self):
        path = self.write_report(
            "audit.json", pip_audit({"id": PRIVATE, "fix_versions": []})
        )
        status, summary = self.run_checker(
            "python", path, "--scanner-exit", "1", "--gate"
        )
        self.assertEqual(status, 1)
        self.assertIn("A03:2025 Software Supply Chain Failures", summary)
        self.assertIn("unresolved advisory rows: 1", summary)
        self.assertEqual(self.run_checker("python", path, "--scanner-exit", "1")[0], 0)
        for options in ((), ("--scanner-exit", "0"), ("--scanner-exit", "2")):
            self.assertEqual(self.run_checker("python", path, *options)[0], 2)

    def test_public_python_ids_are_usable_without_echoing_raw_fields(self):
        report = pip_audit({"id": "CVE-2026-12345", "description": PRIVATE})
        report["dependencies"][0]["name"] = "example-package"
        path = self.write_report("audit.json", report)
        status, summary = self.run_checker("python", path, "--scanner-exit", "1")
        self.assertEqual(status, 0)
        self.assertIn("`example-package`: `CVE-2026-12345`", summary)

    def test_invalid_cli_identity_or_exit_does_not_echo_arguments(self):
        for option in ("--commit", "--scanner-exit"):
            with self.subTest(option=option):
                args = ["--commit", COMMIT] if option != "--commit" else []
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        scan.__file__,
                        "python",
                        PRIVATE,
                        *args,
                        option,
                        PRIVATE,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, "")
                self.assertNotIn(PRIVATE, completed.stderr)

    def test_artwork_acceptance_is_exact_and_expires(self):
        def status(*advisories, name="pillow", version="13.0.0", on=date(2027, 1, 15)):
            report = pip_audit(*advisories)
            report["dependencies"][0].update(name=name, version=version)
            path = self.write_report("audit.json", report)
            with patch.object(scan, "_today", return_value=on):
                return self.run_checker(
                    "python",
                    path,
                    "--scanner-exit",
                    "1",
                    "--gate",
                    "--accept-profile",
                    "release-artwork",
                )

        known = {
            "id": "CVE-2026-137940",
            "aliases": ["GHSA-rr9w-vmjp-9cg9"],
            "fix_versions": [],
        }
        code, summary = status(known)
        self.assertEqual(code, 0)
        self.assertIn("Accepted until 2027-01-15", summary)
        merged = {
            "id": "PYSEC-2026-1",
            "aliases": [known["id"], *known["aliases"]],
            "fix_versions": [],
        }
        other = {"id": "CVE-2026-12345", "aliases": [], "fix_versions": []}
        refusals = {
            "other-package": status(known, name="other"),
            "other-version": status(known, version="13.0.1"),
            "other-advisory": status(other),
            "merged-record": status(merged),
            "extra-alias": status({**known, "aliases": ["GHSA-2222-3333-4444"]}),
            "additional-advisory": status(known, other),
            "fix-listed": status({**known, "fix_versions": ["13.1.0"]}),
            "fix-unknown": status({"id": known["id"]}),
            "bad-aliases": status({**known, "aliases": [{}]}),
            "expired": status(known, on=date(2027, 1, 16)),
        }
        for name, (code, summary) in refusals.items():
            with self.subTest(refused=name):
                self.assertEqual(code, 1)
                self.assertIn("Blocked by policy", summary)

    def test_acceptance_is_opt_in_and_python_only(self):
        report = pip_audit({"id": "CVE-2026-137940", "fix_versions": []})
        report["dependencies"][0].update(name="pillow", version="13.0.0")
        path = self.write_report("audit.json", report)
        status, _ = self.run_checker("python", path, "--scanner-exit", "1", "--gate")
        self.assertEqual(status, 1)
        status, summary = self.run_checker(
            "codeql", path, "--accept-profile", "release-artwork"
        )
        self.assertEqual(status, 2)
        self.assertIn("Invalid scanner evidence", summary)


TODAY = date(2030, 1, 10)
NOTHING = {"ids": [], "until": None}
GHSA = "GHSA-2222-3333-4444"
OTHER_GHSA = "GHSA-5555-6666-7777"


def acceptance(**changes):
    return {
        "ecosystem": "python",
        "package": "synthpkg",
        "version": "1.0",
        "ids": frozenset(("CVE-2030-1000",)),
        "approved": date(2030, 1, 5),
        "until": date(2030, 1, 18),
        "reason": "Synthetic: the flaw is not reachable.",
        **changes,
    }


def release_list(*entries):
    return patch.dict(scan.ACCEPTED_ADVISORIES, {"release": entries})


MALFORMED = {
    "missing-key": {k: v for k, v in acceptance().items() if k != "approved"},
    "extra-key": acceptance(note="x"),
    "not-an-entry": "CVE-2030-1000",
    "ecosystem": acceptance(ecosystem="pypi"),
    "package": acceptance(package=""),
    "version": acceptance(version=None),
    "ids-text": acceptance(ids="CVE-2030-1000"),
    "ids-empty": acceptance(ids=frozenset()),
    "ids-characters": acceptance(ids=frozenset("CVE")),
    # Both ends count: this is a fifteenth day.
    "window-too-long": acceptance(until=date(2030, 1, 19)),
    "until-before-approval": acceptance(until=date(2030, 1, 4)),
    "approved-in-the-future": acceptance(approved=date(2030, 1, 11)),
    "datetime": acceptance(approved=datetime(2030, 1, 5)),
    "date-text": acceptance(until="2030-01-19"),
    "no-reason": acceptance(reason="  "),
    "multiline-reason": acceptance(reason="a\n::warning::b"),
}


class ReleaseAcceptanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for replaced in (
            patch.object(scan, "_today", return_value=TODAY),
            patch.object(scan, "urlopen", PublicData().urlopen),
        ):
            replaced.start()
            self.addCleanup(replaced.stop)

    def run_checker(self, kind, value, *options):
        path = self.root / "input.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            status = scan.main([kind, str(path), "--commit", COMMIT, *options])
        return status, output.getvalue()

    def gate(self, *vulns, name="synthpkg", version="1.0", profile=True):
        report = {"dependencies": [{"name": name, "version": version, "vulns": []}]}
        report["dependencies"][0]["vulns"] = list(vulns)
        options = ["--gate", "--scanner-exit", str(int(bool(vulns)))]
        if profile:
            options += ["--accept-profile", "release"]
        return self.run_checker("python", report, *options)

    def test_empty_list_behaves_like_no_list(self):
        for vulns in ((), ({"id": "CVE-2030-1000", "fix_versions": []},)):
            with self.subTest(vulns=vulns), release_list():
                self.assertEqual(self.gate(*vulns), self.gate(*vulns, profile=False))
        with release_list():
            self.assertEqual(
                self.gate({"id": "CVE-2030-1000", "fix_versions": []})[0], 1
            )
            self.assertEqual(scan.required_advisories(), NOTHING)

    def test_python_acceptance_applies_and_is_printed(self):
        advisory = {"id": "CVE-2030-1000", "fix_versions": []}
        for entry in (acceptance(), acceptance(until=TODAY)):
            with self.subTest(until=entry["until"]), release_list(entry):
                status, summary = self.gate(advisory)
                self.assertEqual(status, 0, summary)
                self.assertIn(
                    f"Accepted until {entry['until']} (reviewed; no fixed release "
                    "listed): `synthpkg` 1.0 `CVE-2030-1000`.",
                    summary,
                )
                self.assertIn(f"Approved 2030-01-05: {entry['reason']}", summary)
                self.assertEqual(self.gate(advisory, profile=False)[0], 1)

    def test_python_acceptance_is_exact(self):
        advisory = {"id": "CVE-2030-1000", "fix_versions": []}
        cases = {
            "package": ({}, {"name": "other"}),
            "version": ({}, {"version": "1.1"}),
            "identifier": ({"ids": frozenset(("CVE-2030-2000",))}, {}),
            "ecosystem": ({"ecosystem": "npm"}, {}),
            "expired": ({"until": TODAY - timedelta(days=1)}, {}),
        }
        for label, (entry, row) in cases.items():
            with self.subTest(label), release_list(acceptance(**entry)):
                self.assertEqual(self.gate(advisory, **row)[0], 1)
        for label, vulns in {
            "fix-listed": [{**advisory, "fix_versions": ["1.1"]}],
            "fix-unknown": [{"id": advisory["id"]}],
            "unlisted-alias": [{**advisory, "aliases": [GHSA]}],
            "second-advisory": [advisory, {"id": GHSA, "fix_versions": []}],
        }.items():
            with self.subTest(label), release_list(acceptance()):
                status, summary = self.gate(*vulns)
                self.assertEqual(status, 1)
                self.assertIn("Blocked by policy", summary)

    def test_one_malformed_entry_refuses_the_gate_and_publication(self):
        for label, entry in MALFORMED.items():
            with self.subTest(label), release_list(acceptance(), entry):
                for status, summary in (
                    self.gate(),
                    self.gate({"id": "CVE-2030-1000", "fix_versions": []}),
                ):
                    self.assertEqual(status, 2, summary)
                    self.assertIn("Malformed release advisory acceptance", summary)
                with self.assertRaises(scan.InvalidReport):
                    scan.required_advisories()
        for container in (acceptance(), [acceptance()]):
            with patch.dict(scan.ACCEPTED_ADVISORIES, {"release": container}):
                self.assertEqual(self.gate()[0], 2)

    def test_release_and_artwork_lists_stay_separate(self):
        pillow = {
            "id": "CVE-2026-137940",
            "aliases": ["GHSA-rr9w-vmjp-9cg9"],
            "fix_versions": [],
        }
        # The artwork entry accepts this row, but not for a release.
        with (
            patch.object(scan, "_today", return_value=date(2026, 12, 30)),
            release_list(),
        ):
            row = {"name": "pillow", "version": "13.0.0"}
            self.assertEqual(self.gate(pillow, **row)[0], 1)
        report = pip_audit({"id": "CVE-2030-1000", "fix_versions": []})
        report["dependencies"][0]["name"] = "synthpkg"
        artwork = ("--scanner-exit", "1", "--gate", "--accept-profile")
        with release_list(acceptance()):
            status, _ = self.run_checker("python", report, *artwork, "release-artwork")
            self.assertEqual(status, 1)

    def test_every_unexpired_identifier_and_the_earliest_end_are_required(self):
        with release_list(
            acceptance(ids=frozenset(("CVE-2030-1000", GHSA))),
            acceptance(
                ecosystem="npm",
                ids=frozenset((OTHER_GHSA,)),
                until=date(2030, 1, 12),
            ),
            acceptance(until=TODAY - timedelta(days=1), ids=frozenset(("CVE-2030-9",))),
        ):
            self.assertEqual(
                scan.required_advisories(),
                {"ids": ["CVE-2030-1000", GHSA, OTHER_GHSA], "until": "2030-01-12"},
            )


def osv_record(identifier, *aliases, events=(), kind="ECOSYSTEM", **affected):
    return {
        "id": identifier,
        "aliases": list(aliases),
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "SynthPkg"},
                "ranges": [{"type": kind, "events": [{"introduced": "0"}, *events]}],
                **affected,
            }
        ],
    }


class PublicData:
    """PyPI and OSV as the checker reads them: synthpkg 1.0 has no fix."""

    def __init__(self):
        self.pages = [[osv_record("CVE-2030-1000", GHSA)]]
        self.reported = [{"id": "CVE-2030-1000", "aliases": [GHSA], "fixed_in": []}]
        self.releases = {"0.9": [{}], "1.0": [{}]}

    @property
    def records(self):
        return self.pages[0]

    def urlopen(self, request, timeout):
        if request.full_url == scan.OSV_QUERY:
            page = int(json.loads(request.data).get("page_token", 0))
            value = {"vulns": self.pages[min(page, len(self.pages) - 1)]}
            if page + 1 < len(self.pages):
                value["next_page_token"] = str(page + 1)
        elif request.full_url.endswith("/synthpkg/1.0/json"):
            value = {"vulnerabilities": self.reported}
        else:
            value = {"releases": self.releases}
        return BytesIO(json.dumps(value).encode())


class PythonFixEvidenceTests(unittest.TestCase):
    """pip-audit's empty fix_versions is never enough on its own."""

    def judge(self, change=lambda data: None, urlopen=None):
        data = PublicData()
        change(data)
        entry = acceptance(ids=frozenset(("CVE-2030-1000", GHSA)))
        rows = [{"id": "CVE-2030-1000", "aliases": [GHSA], "fix_versions": []}]
        report = {
            "dependencies": [{"name": "synthpkg", "version": "1.0", "vulns": rows}]
        }
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "audit.json"
            path.write_text(json.dumps(report))
            output = StringIO()
            with (
                release_list(entry),
                patch.object(scan, "_today", return_value=TODAY),
                patch.object(scan, "urlopen", urlopen or data.urlopen),
                redirect_stdout(output),
            ):
                status = scan.main(
                    ["python", str(path), "--commit", COMMIT, "--gate"]
                    + ["--scanner-exit", "1", "--accept-profile", "release"]
                )
        return status, output.getvalue()

    def test_an_advisory_with_no_fix_anywhere_is_accepted(self):
        def newer_but_affected(data):
            data.releases.update({"1.1": [{}], "2.0rc1": [{}]})

        def fix_of_another_advisory(data):
            data.records.append(osv_record(OTHER_GHSA, events=[{"fixed": "0.5"}]))

        def newer_without_files(data):
            data.pages = [[osv_record(GHSA, events=[{"last_affected": "1.0"}])]]
            data.releases["1.1"] = []

        def older_than_the_flaw(data):
            data.pages = [[osv_record(GHSA)]]
            events = data.records[0]["affected"][0]["ranges"][0]["events"]
            events[0]["introduced"] = "1.0"

        def harmless_fields(data):
            record = osv_record(
                GHSA,
                database_specific={"source": "https://example.invalid"},
                ecosystem_specific={"imports": [], "severity": "LOW"},
            )
            record["database_specific"] = {"cwe_ids": [], "github_reviewed": True}
            record["affected"][0]["ranges"].append(
                {"type": "GIT", "repo": "x", "events": [{"introduced": "a"}]}
            )
            data.pages = [[record]]

        def listed_versions(data):
            record = osv_record(GHSA, versions=["0.9", "1.0"])
            record["affected"][0]["ranges"] = []
            data.pages = [[record]]

        for change in (
            lambda data: None,
            newer_but_affected,
            fix_of_another_advisory,
            newer_without_files,
            older_than_the_flaw,
            listed_versions,
            harmless_fields,
        ):
            with self.subTest(change=change.__name__):
                status, summary = self.judge(change)
                self.assertEqual(status, 0, summary)
                self.assertIn("Accepted until 2030-01-18", summary)

    def test_any_sign_of_a_fix_or_doubt_blocks(self):
        def records(*values):
            return lambda data: setattr(data, "pages", [list(values)])

        def published(version, *values):
            def change(data):
                data.releases[version] = [{}]
                if values:
                    data.pages = [list(values)]

            return change

        last = osv_record("CVE-2030-1000", GHSA, events=[{"last_affected": "1.0"}])
        fixed = osv_record(GHSA, "CVE-2030-1000", events=[{"fixed": "2.0"}])
        listed_only = osv_record(GHSA, versions=["1.0"])
        listed_only["affected"][0]["ranges"] = []
        late = osv_record(GHSA)
        late["affected"][0]["ranges"][0]["events"][0]["introduced"] = "2.0"
        elsewhere = osv_record(GHSA)
        elsewhere["affected"][0]["package"]["name"] = "other"
        # plane 0.2.0: "< 0.2.1" with no patched release leaves the range open.
        below = {"last_known_affected_version_range": "< 1.1"}
        open_but_bounded = osv_record(GHSA, database_specific=below)
        bounded_elsewhere = osv_record(GHSA)
        bounded_elsewhere["affected"].append(
            {"package": {"ecosystem": "npm"}, "database_specific": below}
        )
        unknown_detail = osv_record(GHSA)
        unknown_detail["database_specific"] = {"unaffected_from": "1.1"}
        unknown_range_field = osv_record(GHSA)
        unknown_range_field["affected"][0]["ranges"][0]["database_specific"] = {}
        commits = {"fixed_range": "a:b"}

        def with_commits(event):
            record = osv_record(GHSA)
            record["affected"][0]["ranges"].append(
                {"type": "GIT", "events": [{"introduced": "0"}, event]}
            )
            return record

        cases = {
            "bound-outside-the-range": published("1.1", open_but_bounded),
            "bound-with-nothing-newer": records(open_but_bounded),
            "bound-on-another-package": records(bounded_elsewhere),
            "record-detail": records(unknown_detail),
            "affected-field": records(osv_record(GHSA, severity=[])),
            "database-detail": records(osv_record(GHSA, database_specific=commits)),
            "ecosystem-detail": records(osv_record(GHSA, ecosystem_specific=commits)),
            "range-field": records(unknown_range_field),
            "commit-bound": records(with_commits({"last_affected": "a"})),
            "no-releases": lambda data: data.releases.clear(),
            "installed-release-missing": lambda data: data.releases.pop("1.0"),
            "installed-release-empty": lambda data: data.releases.update({"1.0": []}),
            # nltk 2.0.1: the merged record drops the fix its alias lists.
            "alias-lists-a-fix": published("2.0", last, fixed),
            "fix-not-yet-published": records(fixed),
            "pypi-lists-a-fix": lambda data: data.reported.append(
                {"id": GHSA, "aliases": [], "fixed_in": ["2.0"]}
            ),
            "chain-of-aliases": records(
                osv_record(GHSA, "CVE-2030-7777"),
                osv_record("CVE-2030-7777", events=[{"fixed": "2.0"}]),
            ),
            "fix-on-a-later-page": lambda data: data.pages.append([fixed]),
            "fix-commit": records(with_commits({"fixed": "a"})),
            "last-affected-only": published("1.1", last),
            "newer-pre-release": published("1.1rc1", last),
            "one-record-disagrees": published("1.1", osv_record(GHSA), last),
            "listed-versions-only": published("2.0", listed_only),
            "installed-not-listed": records(late),
            "other-project": records(elsewhere),
            "unknown-advisory": records(),
            "range-type": records(osv_record(GHSA, kind="SEMVER")),
            "range-event": records(osv_record(GHSA, events=[{"limit": "2.0"}])),
            "version": published("banana"),
            "answer": lambda data: setattr(data, "releases", None),
            "endless-pages": lambda data: data.pages.extend([[]] * 30),
        }
        for label, change in cases.items():
            with self.subTest(label):
                status, summary = self.judge(change)
                self.assertEqual(status, 1, summary)
                self.assertIn("Not accepted: `synthpkg` 1.0 `CVE-2030-1000`.", summary)
        for error in (OSError("private"), ValueError("private")):
            status, summary = self.judge(urlopen=Mock(side_effect=error))
            self.assertEqual(status, 1, summary)
            self.assertNotIn("private", summary)

    def test_python_version_order(self):
        ordered = (
            "1.0.dev0",
            "1.0a1.dev1",
            "1.0a1",
            "1.0b2",
            "1.0rc1",
            "1.0",
            "1.0+local",
            "1.0.post1.dev1",
            "1.0.post1",
            "1.2",
            "1.10",
            "2!0.1",
        )
        keys = [scan._pep440(version) for version in ordered]
        self.assertEqual(keys, sorted(set(keys)))
        for one, other in (
            ("1.0", "1.0.0"),
            ("1.0-1", "1.0.post1"),
            ("1.0ALPHA1", "1.0a1"),
            ("v1.0", "1.0"),
        ):
            self.assertEqual(scan._pep440(one), scan._pep440(other))
        for text in ("", "1.x", "2004d", None):
            with self.subTest(refused=text), self.assertRaises(scan.InvalidReport):
                scan._pep440(text)


class CommittedAcceptanceTests(unittest.TestCase):
    def test_committed_release_entries_are_well_formed(self):
        scan._release_acceptances()


def npm_advisory(package, identifier=GHSA, affected=">=2.0.0 <=2.1.0"):
    return {
        "source": 1,
        "name": package,
        "dependency": package,
        "url": f"https://github.com/advisories/{identifier}",
        "range": affected,
    }


def npm_finding(name, *via, nodes=None, fixable=False):
    return {
        "name": name,
        "via": list(via),
        "nodes": nodes or [f"node_modules/{name}"],
        "fixAvailable": fixable,
    }


def npm_report(*findings):
    return {
        "auditReportVersion": 2,
        "vulnerabilities": {item["name"]: item for item in findings},
        "metadata": {"vulnerabilities": {"total": len(findings)}},
    }


def npm_record(affected=">=2.0.0 <=2.1.0", identifier=GHSA):
    return {
        "url": f"https://github.com/advisories/{identifier}",
        "vulnerable_versions": affected,
    }


class NpmScenario:
    """bad 2.0.0 is flawed up to the newest release; parent depends on it."""

    def __init__(self):
        self.report = npm_report(
            npm_finding("bad", npm_advisory("bad")), npm_finding("parent", "bad")
        )
        self.locked = {
            "node_modules/bad": {"version": "2.0.0"},
            "node_modules/parent": {"version": "1.0.0"},
        }
        self.published = ["1.0.0", "2.0.0", "2.1.0"]
        self.records = [npm_record()]
        self.entries = [
            acceptance(
                ecosystem="npm",
                package="bad",
                version="2.0.0",
                ids=frozenset((GHSA,)),
            )
        ]

    def judge(self):
        with release_list(*self.entries):
            return scan.accepted_npm_advisories(
                self.report,
                self.locked,
                lambda name: self.published,
                lambda name, versions: self.records,
            )


class NpmAcceptanceTests(unittest.TestCase):
    def setUp(self):
        today = patch.object(scan, "_today", return_value=TODAY)
        today.start()
        self.addCleanup(today.stop)

    def refused(self, change):
        scenario = NpmScenario()
        change(scenario)
        with self.assertRaises(scan.InvalidReport):
            scenario.judge()

    def test_unfixed_advisory_is_accepted_and_printed(self):
        lines = NpmScenario().judge()
        self.assertEqual(
            lines[0],
            "- Accepted until 2030-01-18 (reviewed; no fixed release published): "
            f"`bad` 2.0.0 `{GHSA}`.",
        )
        self.assertIn("Approved 2030-01-05", lines[1])
        # npm's own opinion is not evidence.
        scenario = NpmScenario()
        scenario.report["vulnerabilities"]["bad"]["fixAvailable"] = True
        self.assertTrue(scenario.judge())
        # Every range of the advisory counts, not only the reported one.
        scenario = NpmScenario()
        scenario.report["vulnerabilities"]["bad"]["via"] = [
            npm_advisory("bad", affected="=2.0.0")
        ]
        scenario.records = [npm_record("=2.0.0"), npm_record("=2.1.0")]
        self.assertTrue(scenario.judge())

    def test_any_published_fix_blocks(self):
        def backport(s):
            s.published += ["1.5.0", "1.5.1"]
            s.records.append(npm_record(">=1.5.0 <1.5.1"))

        for label, change in {
            "newer": lambda s: s.published.append("2.1.1"),
            "major": lambda s: s.published.append("3.0.0"),
            "pre-release": lambda s: s.published.append("3.0.0-rc.1"),
            "older-line-backport": backport,
        }.items():
            with self.subTest(label):
                self.refused(change)

    def test_match_is_exact_and_current(self):
        def entry(**changes):
            return lambda s: s.entries[0].update(changes)

        def second_copy(s):
            location = "node_modules/parent/node_modules/bad"
            s.report["vulnerabilities"]["bad"]["nodes"].append(location)
            s.locked[location] = {"version": "2.1.0"}

        for label, change in {
            "package": entry(package="other"),
            "version": entry(version="2.1.0"),
            "identifier": entry(ids=frozenset((OTHER_GHSA,))),
            "ecosystem": entry(ecosystem="python"),
            "expired": entry(until=TODAY - timedelta(days=1)),
            "too-long": entry(until=date(2030, 1, 19)),
            "empty-list": lambda s: s.entries.clear(),
            "second-version": second_copy,
        }.items():
            with self.subTest(label):
                self.refused(change)
        scenario = NpmScenario()
        second_copy(scenario)
        scenario.entries.append({**scenario.entries[0], "version": "2.1.0"})
        self.assertEqual(len(scenario.judge()), 4)
        # npm repeats an advisory once per affected range.
        scenario.report["vulnerabilities"]["bad"]["via"].append(
            npm_advisory("bad", affected="=2.1.0")
        )
        self.assertEqual(len(scenario.judge()), 4)

    def test_every_other_advisory_still_blocks(self):
        def add(*findings):
            def change(s):
                s.report = npm_report(*s.report["vulnerabilities"].values(), *findings)

            return change

        def same_package(s):
            s.report["vulnerabilities"]["bad"]["via"].append(
                npm_advisory("bad", OTHER_GHSA)
            )
            s.records.append(npm_record(identifier=OTHER_GHSA))

        for label, change in {
            "other-package": add(
                npm_finding("worse", npm_advisory("worse", OTHER_GHSA))
            ),
            "same-package": same_package,
            "unexplained-cycle": add(npm_finding("a", "b"), npm_finding("b", "a")),
            "dangling": add(npm_finding("a", "gone")),
        }.items():
            with self.subTest(label):
                self.refused(change)

    def test_doubtful_evidence_blocks(self):
        def report(key, value):
            return lambda s: s.report.__setitem__(key, value)

        def advisory(**changes):
            return lambda s: s.report["vulnerabilities"]["bad"]["via"][0].update(
                changes
            )

        def lookup_failure(s):
            class Failing(list):
                def __iter__(self):
                    raise scan.InvalidReport("Cannot look up the public npm registry.")

            s.published = Failing()

        for label, change in {
            "report-version": report("auditReportVersion", 3),
            "count": report("metadata", {"vulnerabilities": {"total": 3}}),
            "no-findings": report("vulnerabilities", {}),
            "error-report": lambda s: setattr(s, "report", {"error": {}}),
            "no-identifier": advisory(url="https://example.invalid/1"),
            "missing-url": advisory(url=None),
            "other-dependency": advisory(dependency="alias"),
            "range-syntax": advisory(range="^2.0.0"),
            "registry-range": lambda s: s.records.append(npm_record("2.x")),
            "range-disagrees": lambda s: (
                advisory(range="=1.0.0")(s),
                s.records.__setitem__(0, npm_record("=1.0.0")),
            ),
            "unlisted-advisory": lambda s: s.records.clear(),
            "version-syntax": lambda s: s.published.append("2.2"),
            "unpublished-install": lambda s: s.published.remove("2.0.0"),
            "not-in-lockfile": lambda s: s.locked.pop("node_modules/bad"),
            "lockfile-alias": lambda s: s.locked["node_modules/bad"].update(
                name="else"
            ),
            "lookup-failure": lookup_failure,
        }.items():
            with self.subTest(label):
                self.refused(change)

    def test_range_syntax(self):
        for text, version, expected in (
            ("*", "0.0.1-alpha", True),
            ("<=2.88.2", "2.88.2", True),
            (">=1.0.0 <1.2.6", "1.2.6", False),
            ("=3.0.0", "3.0.0+build.1", True),
            ("<1.0.0", "1.0.0-rc.1", True),
            (">=1.0.0", "1.0.0-rc.1", False),
            (">1.0.0-alpha.9", "1.0.0-alpha.10", True),
            (">1.0.0-alpha", "1.0.0-alpha.1", True),
            (">1.0.0-1", "1.0.0-a", True),
        ):
            with self.subTest(range=text, version=version):
                within = scan._npm_range(text)
                self.assertEqual(within(scan._semver(version)), expected)
        for text in (
            "",
            " ",
            None,
            "^1.0.0",
            "~1.0.0",
            "1.x",
            ">=1.0 <2.0.0",
            "1.0.0 - 2.0.0",
            "<1.0.0 || >=2.0.0",
            "1.0.0",
            ">= 1.0.0",
        ):
            with self.subTest(refused=text), self.assertRaises(scan.InvalidReport):
                scan._npm_range(text)


class NpmAuditGateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lockfile = Path(temp.name) / "package-lock.json"
        self.scenario = NpmScenario()
        self.lockfile.write_text(json.dumps({"packages": self.scenario.locked}))
        today = patch.object(scan, "_today", return_value=TODAY)
        today.start()
        self.addCleanup(today.stop)
        self.calls = []
        self.lookups = []

    def gate(self, *outcomes, entries=None, published=None):
        """Run the gate over scripted (exit status, stdout) npm audit runs."""
        outcomes = list(outcomes)
        self.errors = []

        def audit(*arguments, **options):
            self.calls.append(arguments)
            status, output = outcomes.pop(0)
            if status:
                error = subprocess.CalledProcessError(status, "npm", output=output)
                self.errors.append(error)
                raise error

        def lookup(name):
            self.lookups.append(name)
            return (published or (lambda _name: self.scenario.published))(name)

        entries = self.scenario.entries if entries is None else entries
        output = StringIO()
        with release_list(*entries), redirect_stdout(output):
            scan.gate_npm_audit(
                audit,
                self.lockfile,
                lookup,
                lambda name, versions: self.scenario.records,
            )
        return output.getvalue()

    def findings(self):
        return 1, json.dumps(self.scenario.report).encode()

    def test_clean_audit_is_run_once(self):
        self.assertEqual(self.gate((0, b"")), "")
        self.assertEqual(self.calls, [()])

    def test_wholly_accepted_findings_pass_and_are_printed(self):
        output = self.gate((1, None), self.findings())
        self.assertEqual(self.calls, [(), ("--json",)])
        self.assertIn(f"`bad` 2.0.0 `{GHSA}`", output)

    def test_without_an_acceptance_the_first_failure_stands(self):
        for entries in ([], [acceptance()]):
            with self.subTest(entries=entries):
                self.calls.clear()
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    self.gate((1, None), entries=entries)
                self.assertIs(raised.exception, self.errors[0])
                self.assertEqual((self.calls, self.lookups), ([()], []))

    def test_every_doubt_keeps_the_audit_failed(self):
        def failing(_name):
            raise scan.InvalidReport("Cannot look up the public npm registry.")

        cases = {
            "audit-did-not-run": {"outcomes": [(2, None)]},
            "signal": {"outcomes": [(-9, None)]},
            "second-run-clean": {"outcomes": [(1, None), (0, b"")]},
            "second-run-error": {"outcomes": [(1, None), (2, b"{}")]},
            "not-json": {"outcomes": [(1, None), (1, b"npm error")]},
            "lookup": {"outcomes": [(1, None), self.findings()], "published": failing},
            "malformed": {"outcomes": [(1, None)], "entries": [MALFORMED["extra-key"]]},
        }
        for label, case in cases.items():
            with self.subTest(label):
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    self.gate(*case.pop("outcomes"), **case)
                self.assertIs(raised.exception, self.errors[0])

    def test_registry_lookups(self):
        requests = []

        def answer(value):
            def urlopen(request, timeout):
                requests.append((request.full_url, request.data))
                return BytesIO(json.dumps(value).encode())

            return patch.object(scan, "urlopen", urlopen)

        with answer({"name": "@scope/pkg", "versions": {"1.0.0": {}}}):
            self.assertEqual(scan.npm_published("@scope/pkg"), ["1.0.0"])
            with self.assertRaises(scan.InvalidReport):
                scan.npm_published("other")
        with answer({"bad": [npm_record()]}):
            self.assertEqual(scan.npm_advisories("bad", ["1.0.0"]), [npm_record()])
        self.assertEqual(requests[0], ("https://registry.npmjs.org/@scope%2Fpkg", None))
        self.assertEqual(
            requests[-1],
            (
                "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
                b'{"bad": ["1.0.0"]}',
            ),
        )
        with patch.object(scan, "urlopen", side_effect=OSError("private")):
            for lookup in (
                lambda: scan.npm_published("bad"),
                lambda: scan.npm_advisories("bad", []),
            ):
                with self.assertRaises(scan.InvalidReport):
                    lookup()


if __name__ == "__main__":
    unittest.main()
