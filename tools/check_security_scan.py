"""Check private scanner reports and print a redacted GitHub Markdown summary."""

import argparse
from collections import Counter
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from http.client import HTTPException
import json
import operator
from pathlib import Path
import re
import stat
import subprocess
from urllib.parse import quote
from urllib.request import Request, urlopen


MAX_REPORT_BYTES = 64 * 1024 * 1024
# Deliberately partial; categories are sorted and only these labels may print.
OWASP_CWES = {
    "A01:2025 Broken Access Control": {22, 284, 285, 352, 862, 863},
    "A04:2025 Cryptographic Failures": {326, 327, 328, 330},
    "A05:2025 Injection": {78, 79, 89, 94},
    "A07:2025 Authentication Failures": {287, 306},
    "A08:2025 Software or Data Integrity Failures": {502},
}
PYTHON_OWASP = "A03:2025 Software Supply Chain Failures"
# Reviewed, expiring risk acceptances. Only a caller that names a profile uses
# one, and none applies to a row for which the scanner lists a fixed release.
# Kept here rather than under docs/ so that announcement-only changes do not
# redeploy the website.
ACCEPTED_ADVISORIES = {
    # The Python package gate, the plugin SDK audit and publication. Only the
    # maintainer approves an entry; agents ask and never add one. See
    # docs/release-security.md#accepting-an-advisory-with-no-fix.
    "release": (),
    "release-artwork": (
        # Maintainer-approved 2026-12-22. The crash needs ImageMath division or
        # modulo on a crafted image. Card rendering draws new images and never
        # loads ImageMath, and the artwork job refuses a renderer mentioning it.
        {
            "package": "pillow",
            "version": "13.0.0",
            "ids": frozenset(("CVE-2026-137940", "GHSA-rr9w-vmjp-9cg9")),
            "until": date(2027, 1, 15),
        },
    ),
}
ACCEPTANCE_DAYS = 14
RELEASE_ACCEPTANCE_KEYS = frozenset(
    ("ecosystem", "package", "version", "ids", "approved", "until", "reason")
)
NPM_REGISTRY = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
OSV_QUERY = "https://api.osv.dev/v1/query"
_PEP440 = re.compile(
    r"v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?:[-_.]?(?P<pre>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_number>[0-9]*))?"
    r"(?:-(?P<bare_post>[0-9]+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_number>[0-9]*))?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_number>[0-9]*))?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.IGNORECASE | re.ASCII,
)
_GHSA = r"GHSA-(?:[23456789cfghjmpqrvwx]{4}-){2}[23456789cfghjmpqrvwx]{4}"
_SEMVER = re.compile(
    r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
)
# The fields of an OSV record that are known not to bound its affected range.
# Any other might, as GitHub's last_known_affected_version_range does.
_OSV_RECORD_DETAILS = frozenset(
    ("cwe_ids", "github_reviewed", "github_reviewed_at", "nvd_published_at", "severity")
)
_OSV_AFFECTED = frozenset(
    ("package", "ranges", "versions", "database_specific", "ecosystem_specific")
)
_OSV_RANGE = frozenset(("type", "events", "repo"))
_COMPARISONS = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "=": operator.eq,
}


class InvalidReport(ValueError):
    """A fixed, safe diagnostic; never include an input value."""


def _need(condition, message="Unexpected report structure."):
    if not condition:
        raise InvalidReport(message)


def _object(value):
    _need(isinstance(value, dict))
    return value


def _array(value):
    _need(isinstance(value, list))
    return value


def _text(value):
    _need(isinstance(value, str) and bool(value.strip()))
    return value


def _index(value):
    _need(type(value) is int and value >= -1)
    return value


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "Duplicate JSON keys.")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise InvalidReport("Invalid JSON number.")


def _parse_report(data):
    try:
        _need(len(data) <= MAX_REPORT_BYTES, "Report exceeds the size limit.")
        return _object(
            json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_json_object,
                parse_constant=_invalid_constant,
                parse_float=Decimal,
            )
        )
    except InvalidReport:
        raise
    except (ValueError, RecursionError, InvalidOperation):
        raise InvalidReport("Cannot read a complete UTF-8 JSON report.") from None


def _read_report(path):
    try:
        _need(stat.S_ISREG(path.lstat().st_mode), "Expected a regular report file.")
        with path.open("rb") as report:
            data = report.read(MAX_REPORT_BYTES + 1)
    except OSError:
        raise InvalidReport("Cannot read a complete UTF-8 JSON report.") from None
    return _parse_report(data)


def _severity(properties):
    score = properties.get("security-severity")
    if isinstance(score, str):
        if not re.fullmatch(
            r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", score
        ):
            return None
    elif type(score) not in (int, float, Decimal):
        return None
    try:
        score = Decimal(str(score)) if isinstance(score, float) else Decimal(score)
    except InvalidOperation:
        return None
    if not score.is_finite() or not 0 <= score <= 10:
        return None
    return score


def _associations(properties):
    tags = _array(properties.get("tags", []))
    cwes = set()
    for tag in tags:
        match = re.fullmatch(
            r"external/cwe/cwe-([0-9]{1,4})", _text(tag), re.I | re.ASCII
        )
        if match:
            cwes.add(int(match[1]))
    return {name for name, selected in OWASP_CWES.items() if cwes & selected}


def _component_rules(component):
    rules = {}
    for index, rule in enumerate(_array(component.get("rules", []))):
        rule = _object(rule)
        rule_id = _text(rule.get("id"))
        _need(rule_id not in rules, "Ambiguous CodeQL rule identity.")
        properties = _object(rule.get("properties", {}))
        rules[rule_id] = (
            index,
            _text(rule["guid"]) if "guid" in rule else None,
            _severity(properties),
            _associations(properties),
        )
    return rules


def _resolve_rule(result, components, rules):
    reference = _object(result.get("rule", {}))
    identities = {
        _text(obj[key])
        for obj, key in ((result, "ruleId"), (reference, "id"))
        if key in obj
    }
    _need(len(identities) == 1, "Missing or conflicting CodeQL rule identity.")
    rule_id = identities.pop()
    indices = {
        _index(obj[key])
        for obj, key in ((result, "ruleIndex"), (reference, "index"))
        if key in obj
    } - {-1}
    _need(len(indices) <= 1, "Conflicting CodeQL rule index.")
    index = next(iter(indices), None)
    matches = [i for i, component in enumerate(rules) if rule_id in component]
    if "toolComponent" in reference:
        component = _object(reference["toolComponent"])
        extension_index = _index(component.get("index", -1))
        keys = [key for key in ("name", "guid") if key in component]
        for key in keys:
            _text(component[key])
        _need(extension_index != -1 or keys, "Missing CodeQL rule component identity.")
        matches = [
            i
            for i in matches
            if (extension_index == -1 or extension_index == i - 1)
            and all(component[key] == components[i].get(key) for key in keys)
        ]
    elif index is not None and 0 in matches and rules[0][rule_id][0] == index:
        # A SARIF index without a component reference defaults to the driver.
        matches = [0]
    _need(len(matches) == 1, "Unresolved or ambiguous CodeQL rule identity.")
    ordinal, guid, score, associations = rules[matches[0]][rule_id]
    _need(index is None or index == ordinal, "CodeQL rule index does not match its ID.")
    if "guid" in reference:
        _need(
            _text(reference["guid"]) == guid, "CodeQL rule GUID does not match its ID."
        )
    return score, associations


def parse_codeql(report):
    """Count SARIF findings by gate severity and selected CWE associations."""
    report = _object(report)
    runs = _array(report.get("runs"))
    _need(
        report.get("version") == "2.1.0" and runs, "Expected a CodeQL SARIF 2.1.0 run."
    )
    severities, associations = Counter(), Counter()
    for run in runs:
        run = _object(run)
        tool = _object(run.get("tool"))
        driver = _object(tool.get("driver"))
        _need(driver.get("name") == "CodeQL", "Unexpected SARIF scanner.")
        components = [driver] + [
            _object(item) for item in _array(tool.get("extensions", []))
        ]
        rules = [_component_rules(component) for component in components]
        for invocation in _array(run.get("invocations", [])):
            invocation = _object(invocation)
            _need(
                invocation.get("executionSuccessful") is True,
                "CodeQL reported an unsuccessful invocation.",
            )
            for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                for notification in _array(invocation.get(key, [])):
                    _need(
                        _object(notification).get("level") != "error",
                        "CodeQL reported an invocation error.",
                    )
        for result in _array(run.get("results")):
            result = _object(result)
            message = _object(result.get("message"))
            _need(
                any(
                    isinstance(message.get(key), str) and message[key].strip()
                    for key in ("text", "markdown", "id")
                )
            )
            score, categories = _resolve_rule(result, components, rules)
            # Suppressions and baselines are not release-policy exceptions.
            bucket = "unknown" if score is None else "high" if score >= 7 else "lower"
            severities[bucket] += 1
            associations.update(categories or {"Unmapped"})
    return severities, associations


def parse_python(report, scanner_exit):
    """Count dependencies and unresolved advisory rows from pip-audit JSON."""
    _need(
        type(scanner_exit) is int and scanner_exit in (0, 1),
        "Missing or unsupported pip-audit exit status.",
    )
    report = _object(report)
    _need(
        report.keys() <= {"dependencies", "fixes"} and report.get("fixes", []) == [],
        "Unexpected pip-audit report metadata or remediation results.",
    )
    dependencies = _array(report.get("dependencies"))
    _need(dependencies, "pip-audit reported no dependencies for the installed scope.")
    advisories = 0
    for dependency in dependencies:
        dependency = _object(dependency)
        _need(
            "skip_reason" not in dependency,
            "pip-audit skipped at least one dependency.",
        )
        _need(set(dependency) == {"name", "version", "vulns"})
        _text(dependency.get("name"))
        _text(dependency.get("version"))
        for advisory in _array(dependency.get("vulns")):
            _text(_object(advisory).get("id"))
            advisories += 1
    _need(
        bool(advisories) == bool(scanner_exit),
        "pip-audit exit status disagrees with its findings.",
    )
    return len(dependencies), advisories


def _python_advisory_ids(report):
    """List only normalized package names and well-known public advisory IDs."""
    visible = set()
    for dependency in report["dependencies"]:
        package = dependency["name"].lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,99}", package):
            continue
        for advisory in dependency["vulns"]:
            identifier = advisory["id"]
            if re.fullmatch(
                r"(?:CVE-[0-9]{4}-[0-9]{4,12}|PYSEC-[0-9]{4}-[0-9]{1,12}|"
                r"GHSA-(?:[23456789cfghjmpqrvwx]{4}-){2}[23456789cfghjmpqrvwx]{4})",
                identifier,
            ):
                visible.add((package, identifier))
    return sorted(visible)


def _today():
    return datetime.now(timezone.utc).date()


def _release_acceptances():
    """The unexpired "release" entries; one malformed entry refuses them all."""
    today = _today()
    entries = ACCEPTED_ADVISORIES["release"]
    current = []
    malformed = "Malformed release advisory acceptance."
    _need(isinstance(entries, tuple), malformed)
    for entry in entries:
        _need(
            isinstance(entry, dict) and entry.keys() == RELEASE_ACCEPTANCE_KEYS,
            malformed,
        )
        ids, reason = entry["ids"], entry["reason"]
        approved, until = entry["approved"], entry["until"]
        _need(
            entry["ecosystem"] in ("python", "npm")
            and all(
                isinstance(entry[key], str) and re.fullmatch(r"\S+", entry[key])
                for key in ("package", "version")
            )
            and isinstance(ids, (set, frozenset))
            and bool(ids)
            and all(
                isinstance(item, str)
                and re.fullmatch(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+", item)
                for item in ids
            )
            and type(approved) is date
            and type(until) is date
            and approved <= today
            # Both ends count, so 14 days are 13 apart.
            and 0 <= (until - approved).days < ACCEPTANCE_DAYS
            and isinstance(reason, str)
            and bool(reason.strip())
            and reason.isprintable(),
            malformed,
        )
        if today <= until:
            current.append(entry)
    return current


def required_advisories():
    """What release notes must name, and the last day that answer holds."""
    entries = _release_acceptances()
    until = min((entry["until"] for entry in entries), default=None)
    return {
        "ids": sorted({i for entry in entries for i in entry["ids"]}),
        "until": until and until.isoformat(),
    }


def _acceptance_lines(entry, identifier, basis):
    lines = [
        f"- Accepted until {entry['until']} (reviewed; {basis}): "
        f"`{entry['package']}` {entry['version']} `{identifier}`."
    ]
    if "reason" in entry:
        lines.append(f"  - Approved {entry['approved']}: {entry['reason']}")
    return lines


def _accepted_advisories(report, profile):
    """Rows covered by an unexpired acceptance for which no fix is listed."""
    today = _today()
    entries = ACCEPTED_ADVISORIES[profile]
    if profile == "release":
        entries = [e for e in _release_acceptances() if e["ecosystem"] == "python"]
    accepted = []
    for dependency in report["dependencies"]:
        for advisory in dependency["vulns"]:
            aliases = advisory.get("aliases", [])
            if advisory.get("fix_versions") != [] or not (
                isinstance(aliases, list)
                and all(isinstance(alias, str) for alias in aliases)
            ):
                continue
            names = {advisory["id"], *aliases}
            for entry in entries:
                if (
                    dependency["name"].lower() == entry["package"]
                    and dependency["version"] == entry["version"]
                    # pip-audit merges records sharing an ID and keeps one fix
                    # list, so any unknown ID on the row must refuse.
                    and names <= entry["ids"]
                    and today <= entry["until"]
                ):
                    refusal = None
                    if profile == "release":
                        try:
                            _require_no_python_fix(
                                entry["package"], entry["version"], names
                            )
                        except InvalidReport as exc:
                            refusal = str(exc)
                    accepted.append((entry, advisory["id"], refusal))
                    break
    return accepted


def _semver(text):
    """A sort key in npm's order, pre-releases included."""
    match = _SEMVER.fullmatch(text) if isinstance(text, str) else None
    _need(match, "Unreadable npm version.")
    core = tuple(int(part) for part in match.group(1, 2, 3))
    if match[4] is None:
        return (*core, 1, ())
    parts = match[4].split(".")
    return (
        *core,
        0,
        tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in parts),
    )


def _npm_range(text):
    """One advisory range as a predicate; syntax not listed here refuses."""
    _need(isinstance(text, str) and bool(text.strip()), "Unreadable npm range.")
    bounds = []
    for part in [] if text == "*" else text.split():
        match = re.fullmatch(r"(<=|>=|<|>|=)(.+)", part)
        _need(match, "Unreadable npm range.")
        bounds.append((_COMPARISONS[match[1]], _semver(match[2])))
    return lambda key: all(compare(key, bound) for compare, bound in bounds)


def _fetch_json(url, body=None, accept="application/json"):
    headers = {"Accept": accept}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        request = Request(url, data=body, headers=headers)
        with urlopen(request, timeout=30) as response:
            data = response.read(MAX_REPORT_BYTES + 1)
    except (OSError, ValueError, HTTPException):
        raise InvalidReport("Cannot look up public package data.") from None
    return _parse_report(data)


def _pep440(text):
    """A sort key in PyPI's version order."""
    match = _PEP440.fullmatch(text) if isinstance(text, str) else None
    _need(match, "Unreadable Python version.")
    release = [int(part) for part in match["release"].split(".")]
    while len(release) > 1 and not release[-1]:
        release.pop()
    post = match["bare_post"] or match["post"]
    if match["pre"]:
        rank = {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(match["pre"].lower(), 2)
        pre = (1, rank, int(match["pre_number"] or 0))
    else:
        pre = (0,) if match["dev"] and not post else (2,)
    local = re.split(r"[-_.]", match["local"].lower()) if match["local"] else []
    return (
        int(match["epoch"] or 0),
        tuple(release),
        pre,
        (int(match["bare_post"] or match["post_number"] or 0),) if post else (),
        (0, int(match["dev_number"] or 0)) if match["dev"] else (1,),
        tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in local),
    )


def _project(name):
    return re.sub(r"[-_.]+", "-", _text(name)).lower()


def _record_ids(record):
    return {_text(record.get("id")), *map(_text, _array(record.get("aliases", [])))}


def _osv_records(name):
    """Every OSV record for a PyPI project."""
    records, query = [], {"package": {"name": name, "ecosystem": "PyPI"}}
    for _page in range(20):
        answer = _fetch_json(OSV_QUERY, json.dumps(query).encode())
        records += map(_object, _array(answer.get("vulns", [])))
        if "next_page_token" not in answer:
            return records
        query["page_token"] = _text(answer["next_page_token"])
    raise InvalidReport("OSV returned too many pages.")


def _osv_coverage(record, name):
    """The releases one OSV record calls affected, as a predicate; a fix refuses.

    Returns None for a record that does not list the project.
    """
    bounded = "An OSV record may bound the affected range."
    details = _object(record.get("database_specific", {}))
    _need(details.keys() <= _OSV_RECORD_DETAILS, bounded)
    covers, listed, spans = False, set(), []
    for affected in _array(record.get("affected")):
        specific = _object(_object(affected).get("database_specific", {}))
        # GitHub leaves the range open and says "below X" here when it lists no
        # patched release, on whichever package of the record.
        _need("last_known_affected_version_range" not in specific, bounded)
        package = _object(affected.get("package", {}))
        if package:
            if package.get("ecosystem") != "PyPI":
                continue
            if _project(package.get("name")) != name:
                continue
            covers = True
        extra = _object(affected.get("ecosystem_specific", {}))
        _need(
            affected.keys() <= _OSV_AFFECTED
            and specific.keys() <= {"source"}
            and extra.keys() <= {"imports", "severity"},
            bounded,
        )
        listed.update(map(_text, _array(affected.get("versions", []))))
        for item in _array(affected.get("ranges", [])):
            kind = _object(item).get("type")
            _need(
                kind in ("ECOSYSTEM", "GIT") and item.keys() <= _OSV_RANGE,
                "Unreadable OSV range.",
            )
            events = []
            for event in _array(item.get("events")):
                _need(len(_object(event)) == 1, "Unreadable OSV range.")
                ((edge, version),) = event.items()
                _need(edge != "fixed", "OSV lists a fix.")
                if kind == "GIT":
                    _need(edge == "introduced", "Unreadable OSV range.")
                else:
                    _need(edge in ("introduced", "last_affected"), "Unreadable range.")
                    first = edge == "introduced" and version == "0"
                    events.append((() if first else _pep440(version), edge))
            spans.append(sorted(events))

    def affects(version):
        if version in listed:
            return True
        key = _pep440(version)
        for events in spans:
            inside = False
            for bound, edge in events:
                if edge == "introduced" and key >= bound:
                    inside = True
                elif edge == "last_affected" and key > bound:
                    inside = False
            if inside:
                return True
        return False

    return affects if covers else None


def _require_no_python_fix(package, installed, identifiers):
    """Refuse unless PyPI and OSV show no release that fixes the advisory.

    pip-audit's ``fix_versions`` is not enough: merging aliases, it can keep a
    record without them.
    """
    name = _project(package)
    project = f"{PYPI}/{quote(name, safe='')}"
    records = _osv_records(name)
    release = _fetch_json(f"{project}/{quote(installed, safe='')}/json")
    reported = [_object(r) for r in _array(release.get("vulnerabilities"))]
    linked = set(identifiers)
    groups = [_record_ids(r) for r in [*records, *reported]]
    while more := set().union(*(g for g in groups if g & linked)) - linked:
        linked |= more
    _need(
        all(r.get("fixed_in") == [] for r in reported if _record_ids(r) & linked),
        "PyPI lists a fixed release.",
    )
    coverage = [_osv_coverage(r, name) for r in records if _record_ids(r) & linked]
    coverage = [affects for affects in coverage if affects]
    _need(
        coverage and all(affects(installed) for affects in coverage),
        "OSV does not list the installed release as affected.",
    )
    current = _pep440(installed)
    releases = _object(_fetch_json(f"{project}/json").get("releases"))
    _need(releases.get(installed), "PyPI does not list the installed release.")
    for version, files in releases.items():
        if _array(files) and not all(affects(version) for affects in coverage):
            _need(
                _pep440(version) < current,
                "A newer release is outside the affected versions.",
            )


def npm_published(name):
    """Every version of a package in the public npm registry."""
    document = _fetch_json(
        f"{NPM_REGISTRY}/{quote(name, safe='@')}",
        accept="application/vnd.npm.install-v1+json",
    )
    _need(document.get("name") == name)
    return list(_object(document.get("versions")))


def npm_advisories(name, versions):
    """Every advisory range touching any of these versions of a package."""
    body = json.dumps({name: versions}).encode()
    answer = _fetch_json(f"{NPM_REGISTRY}/-/npm/v1/security/advisories/bulk", body)
    return _array(answer.get(name, []))


def _installed_versions(name, finding, locked):
    versions = set()
    nodes = _array(finding.get("nodes"))
    _need(nodes)
    for location in nodes:
        record = _object(locked.get(_text(location)))
        _need(
            (record.get("name") or location.rsplit("node_modules/", 1)[-1]) == name,
            "npm audit and the lockfile disagree about a package.",
        )
        versions.add(_text(record.get("version")))
    return versions


def accepted_npm_advisories(report, locked, published, advisories):
    """Acceptances covering every advisory of an ``npm audit --json`` report.

    Raises unless each one is accepted and its package has no fixed version.
    npm's ``fixAvailable`` is not used as evidence either way.
    """
    entries = [e for e in _release_acceptances() if e["ecosystem"] == "npm"]
    found = _object(report.get("vulnerabilities"))
    counts = _object(_object(report.get("metadata")).get("vulnerabilities"))
    _need(
        report.get("auditReportVersion") == 2
        and bool(found)
        and counts.get("total") == len(found),
        "Unexpected npm audit report.",
    )
    direct, through = {}, {}
    for name, finding in found.items():
        _need(_object(finding).get("name") == name)
        via = _array(finding.get("via"))
        through[name] = {item for item in via if isinstance(item, str)}
        _need(through[name] <= found.keys())
        direct[name] = [_object(item) for item in via if not isinstance(item, str)]
    # Every finding must lead to an advisory, not only to another package.
    explained = {name for name in found if direct[name]}
    while more := {n for n in found if through[n] & explained} - explained:
        explained |= more
    _need(explained == found.keys(), "npm audit omitted an advisory.")

    lines = []
    for name, items in direct.items():
        if not items:
            continue
        identified = {}
        for item in items:
            _need(item.get("name") == name and item.get("dependency") == name)
            url = item.get("url")
            match = isinstance(url, str) and re.fullmatch(
                rf"https://github\.com/advisories/({_GHSA})", url
            )
            _need(match, "npm advisory without a GHSA identifier.")
            _need(
                any(e["package"] == name and match[1] in e["ids"] for e in entries),
                "An npm advisory is not accepted.",
            )
            identified.setdefault((match[1], url), []).append(item.get("range"))
        installed = _installed_versions(name, found[name], locked)
        releases = {version: _semver(version) for version in published(name)}
        _need(
            installed <= releases.keys(),
            "An installed version is not in the npm registry.",
        )
        records = [_object(r) for r in advisories(name, sorted(releases))]
        covered = set()
        for (identifier, url), reported in identified.items():
            listed = [
                r.get("vulnerable_versions") for r in records if r.get("url") == url
            ]
            _need(listed, "The npm registry does not list an advisory.")
            ranges = [_npm_range(text) for text in [*reported, *listed]]
            vulnerable = {
                version
                for version, key in releases.items()
                if any(within(key) for within in ranges)
            }
            affected = sorted(installed & vulnerable)
            _need(affected, "npm audit and the advisory range disagree.")
            # Newer than an affected release and outside every range is a fix,
            # backports included; releases older than the flaw are not.
            oldest = min(releases[version] for version in vulnerable)
            _need(
                all(releases[v] < oldest for v in releases.keys() - vulnerable),
                "A fixed version is published for an npm advisory.",
            )
            for version in affected:
                entry = next(
                    (
                        e
                        for e in entries
                        if e["package"] == name
                        and e["version"] == version
                        and identifier in e["ids"]
                    ),
                    None,
                )
                _need(entry, "An npm advisory is not accepted for this version.")
                lines += _acceptance_lines(
                    entry, identifier, "no fixed release published"
                )
            covered.update(affected)
        _need(
            through[name] or covered == installed,
            "npm audit and the advisory range disagree.",
        )
    return lines


def gate_npm_audit(audit, lockfile, published=npm_published, advisories=npm_advisories):
    """Run a strict ``npm audit``; pass its findings only when all are accepted.

    ``audit(*arguments, **options)`` runs it, raising CalledProcessError when
    it fails.
    """
    try:
        audit()
        return
    except subprocess.CalledProcessError as blocked:
        try:
            entries = _release_acceptances()
            if blocked.returncode != 1 or not any(
                e["ecosystem"] == "npm" for e in entries
            ):
                raise
            try:
                audit("--json", stdout=subprocess.PIPE)
            except subprocess.CalledProcessError as again:
                _need(again.returncode == 1, "npm audit did not complete.")
                report = _parse_report(again.stdout)
            else:
                raise blocked
            locked = _object(_read_report(lockfile).get("packages"))
            lines = accepted_npm_advisories(report, locked, published, advisories)
        except InvalidReport as refusal:
            print(f"Plugin SDK audit blocked: {refusal}", flush=True)
            raise blocked from None
    print("Plugin SDK audit: every advisory is accepted.", *lines, sep="\n", flush=True)


def _summarize_codeql(path):
    details = [
        "- Scope: CodeQL static source analysis of supplied SARIF only; "
        "not runtime or dependency coverage."
    ]
    _need(path.suffix == ".sarif", "Expected one SARIF file.")
    total, mapped = parse_codeql(_read_report(path))
    details.extend(
        [
            f"- Findings: {sum(total.values())}; security severity ≥7: {total['high']}; "
            f"below 7: {total['lower']}; unknown: {total['unknown']}.",
            "- Gate policy: severity ≥7 or unknown blocks; suppressions do not exempt findings.",
            "- OWASP Top 10 (2025): selected CWE-tag associations (counts can overlap).",
        ]
    )
    details.extend(f"  - {label}: {mapped[label]}." for label in sorted(mapped))
    if not mapped:
        details.append("  - No findings to map.")
    return total["high"] + total["unknown"], details


class _Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid security scan checker arguments. See --help.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("kind", choices=("codeql", "python"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--gate", action="store_true", help="block on policy findings")
    parser.add_argument(
        "--scanner-exit", type=int, help="required for Python (pip-audit status)"
    )
    parser.add_argument("--commit", required=True, help="full 40-hex scanned commit ID")
    parser.add_argument(
        "--accept-profile",
        choices=tuple(ACCEPTED_ADVISORIES),
        help="apply a reviewed, expiring Python advisory acceptance",
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-fA-F0-9]{40}", args.commit):
        parser.error("invalid commit")

    mode = "Release gate" if args.gate else "Report only"
    scanner = "CodeQL" if args.kind == "codeql" else "pip-audit"
    print(
        f"### Security scan: {scanner}\n\n- Commit: `{args.commit}`.\n- Mode: {mode}."
    )
    try:
        if args.kind == "codeql":
            _need(
                args.scanner_exit is None, "Scanner exit status is only for pip-audit."
            )
            _need(
                args.accept_profile is None,
                "Advisory acceptance is only for pip-audit.",
            )
            blockers, details = _summarize_codeql(args.path)
        else:
            report = _read_report(args.path)
            dependencies, blockers = parse_python(report, args.scanner_exit)
            details = [
                "- Scope: installed Python distributions in the audited environment; "
                "not source analysis or all possible dependency versions.",
                f"- Dependency rows: {dependencies}; unresolved advisory rows: {blockers}.",
                "- Gate policy: any unresolved advisory blocks; "
                "pip-audit does not supply a reliable severity for this gate.",
                f"- OWASP Top 10 (2025) scope association: {PYTHON_OWASP}.",
            ]
            identifiers = _python_advisory_ids(report)
            if identifiers:
                details.append("- Public advisory IDs (first 50):")
                details.extend(
                    f"  - `{package}`: `{identifier}`"
                    for package, identifier in identifiers[:50]
                )
            if args.accept_profile:
                for entry, identifier, refusal in _accepted_advisories(
                    report, args.accept_profile
                ):
                    if refusal:
                        details.append(
                            f"- Not accepted: `{entry['package']}` {entry['version']} "
                            f"`{identifier}`. {refusal}"
                        )
                        continue
                    blockers -= 1
                    details += _acceptance_lines(
                        entry, identifier, "no fixed release listed"
                    )
    except (InvalidReport, OSError) as exc:
        reason = (
            str(exc)
            if isinstance(exc, InvalidReport)
            else "Cannot open scanner evidence."
        )
        print(f"- Status: **Invalid scanner evidence.** {reason}")
        return 2
    print(*details, sep="\n")
    print(
        "- Counts are limited scanner observations, not OWASP compliance or security assurance."
    )
    if blockers:
        decision = (
            "Blocked by policy"
            if args.gate
            else "Policy findings reported; not enforced"
        )
        print(f"- Status: **{decision}.**")
        return 1 if args.gate else 0
    print("- Status: **No policy blockers.**")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
