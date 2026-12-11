#!/usr/bin/env python3
"""Check completeness of one private Studio browser operator record; run nothing."""

import argparse
import json
import os
from pathlib import Path
import re
import stat


BASE = "c17edf4503e7646b9a9a0f6b557179ab97ac1b58"
_SESSION_BACKUP_CHECKS = (
    "session-backup-reviewed-handoff",
    "session-backup-checked-tree",
    "session-backup-drain-and-finalization",
    "session-backup-host-only-input",
    "session-backup-verified-writer-result",
    "session-backup-original-tab-result",
    "session-backup-result-receiver-retirement",
)
CHECKS = (
    "one-use-same-tab",
    "signed-document",
    "positive-host-approval",
    "chat-to-original",
    "original-to-chat",
    "same-root-separate-drafts",
    "status-refresh",
    "settings-reviewed-save",
    "sessions-recent",
    "sessions-complete-browse",
    "sessions-archive-unarchive",
    "sessions-safe-tree-delete",
    "terminal-attach-input",
    "terminal-dock-drag",
    "terminal-dock-keyboard",
    "terminal-explicit-popout",
    "terminal-blocked-popup-dock",
    "terminal-browser-close-redock",
    "terminal-same-controller",
    "terminal-exact-detach-reattach",
    "logs-sources-filter",
    "logs-follow-pause",
    "storage-inventory-measure",
    "storage-removal",
    "archive-inspection",
    "archive-host-only-input",
    "backup-reviewed-handoff",
    "backup-drain-and-finalization",
    "backup-verified-writer-result",
    "backup-original-tab-result",
    "backup-result-receiver-retirement",
    "restore-reviewed-handoff",
    "restore-drain-and-finalization",
    "restore-verified-writer-result",
    "restore-original-tab-result",
    "restore-result-receiver-retirement",
    *_SESSION_BACKUP_CHECKS,
)
BASE_BLOCKERS = {
    **{
        key: "no live paired terminal route"
        for key in CHECKS
        if key.startswith("terminal-")
    },
    "terminal-exact-detach-reattach": "no exact native attachment retirement evidence",
    "sessions-complete-browse": "recent slice only, no complete browsing",
    "sessions-safe-tree-delete": "safe tree deletion is unserved",
    "logs-follow-pause": "snapshot refresh and cancellation only",
    "storage-removal": "review only, no verified removal executor",
    "backup-original-tab-result": "no post-release result receiver",
    "backup-result-receiver-retirement": "no post-release result receiver",
    "restore-original-tab-result": "no post-release result receiver",
    "restore-result-receiver-retirement": "no post-release result receiver",
    **dict.fromkeys(_SESSION_BACKUP_CHECKS, "no reviewed session backup writer"),
}
OUTCOMES = ("VERIFIED", "BLOCKED", "FAILED", "NOT_RUN")
_BINDING = {
    "source": r"[0-9a-f]{40}",
    "launcher_sha256": r"[0-9a-f]{64}",
    "native_sha256": r"[0-9a-f]{64}",
    "browser": r"Brave|Firefox",
    "browser_version": r"[0-9][A-Za-z0-9.()+ -]{0,47}",
    "workspace_id": r"[0-9a-f]{32}",
    "container_id": r"[0-9a-f]{64}",
    "selected_root": r"ses[A-Za-z0-9_-]{1,125}",
}
_LIMIT = 8192


def _object(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise ValueError()
        row[key] = value
    return row


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or not 0 < info.st_size <= _LIMIT
        ):
            raise ValueError()
        data = stream.read(_LIMIT + 1)
    if len(data) != info.st_size:
        raise ValueError()
    return json.loads(data, object_pairs_hook=_object)


def _binding(value):
    if type(value) is not dict or value.keys() != _BINDING.keys():
        raise ValueError()
    for key, pattern in _BINDING.items():
        if type(value[key]) is not str or re.fullmatch(pattern, value[key]) is None:
            raise ValueError()
    return value


def gaps(fixture, observation):
    """Return fixed diagnostics; never render input identities or raw evidence."""
    expected = _binding(fixture)
    if (
        type(observation) is not dict
        or observation.keys() != {"binding", "checks"}
        or _binding(observation["binding"]) != expected
    ):
        raise ValueError()
    checks = observation["checks"]
    if (
        type(checks) is not dict
        or checks.keys() != set(CHECKS)
        or any(
            type(value) is not str or value not in OUTCOMES for value in checks.values()
        )
    ):
        raise ValueError()
    missing = []
    for name in CHECKS:
        state = checks[name]
        if expected["source"] == BASE and name in BASE_BLOCKERS:
            prefix = "CONTRADICTS_SOURCE" if state == "VERIFIED" else state
            missing.append(f"{name}: {prefix}; {BASE_BLOCKERS[name]}")
        elif state != "VERIFIED":
            missing.append(f"{name}: {state}")
    for action in ("backup", "restore", "session-backup"):
        writer = f"{action}-verified-writer-result"
        tab_result = f"{action}-original-tab-result"
        prerequisites = (
            "archive-host-only-input",
            f"{action}-reviewed-handoff",
            f"{action}-drain-and-finalization",
        )
        writer_gap = "missing verified handoff, finalization or host-only input"
        if action == "session-backup":
            prerequisites += (
                "session-backup-checked-tree",
                "session-backup-host-only-input",
            )
            writer_gap = (
                "missing verified handoff, tree check, finalization or host-only input"
            )
        writer_evidence = all(checks[name] == "VERIFIED" for name in prerequisites)
        if checks[writer] == "VERIFIED" and not writer_evidence:
            missing.append(f"{writer}: {writer_gap}")
        if checks[tab_result] == "VERIFIED" and (
            not writer_evidence
            or checks[writer] != "VERIFIED"
            or any(
                checks[dependency] != "VERIFIED"
                for dependency in (
                    "one-use-same-tab",
                    "signed-document",
                )
            )
        ):
            missing.append(
                f"{tab_result}: missing original document or verified post-release writer"
            )
    return missing


WORKSPACE_ONLY_PROFILE = "studio-workspace-only-v1"
WORKSPACE_ONLY_V2_PROFILE = "studio-workspace-only-v2"
WORKSPACE_ONLY_V2_BRAVE_PROFILE = "studio-workspace-only-v2-brave"
_WORKSPACE_ONLY_SCOPE = {
    **_BINDING,
    "project_sha256": r"[0-9a-f]{64}",
    "home_sha256": r"[0-9a-f]{64}",
}
_WORKSPACE_ONLY_REPLACEMENTS = {
    # These are positive no-effect trials on the same live fixture. A missing
    # control alone does not establish that the resources or attachment survived.
    # Compare complete selected-tree/sentinel readbacks, terminal controller
    # and attachment identity, and exact container/home and Storage controls.
    "sessions-safe-tree-delete": (
        "sessions-reviewed-tree-inspection",
        "sessions-tree-delete-no-effect",
    ),
    "terminal-exact-detach-reattach": ("terminal-live-detach-reattach-no-effect",),
    "storage-removal": ("storage-removal-no-effect",),
}
_WORKSPACE_ARCHIVE_WRITERS = {
    "backup": (),
    "restore": (),
    "session-backup": ("session-backup-checked-tree", "session-backup-host-only-input"),
}
_WORKSPACE_ONLY_WRITERS = {
    **_WORKSPACE_ARCHIVE_WRITERS,
    "session-restore": (
        "session-restore-original-stopped-before-write",
        "session-restore-checked-fresh-tree-before-reopen",
        "session-restore-fresh-ids-and-privileges-cleared",
        "session-restore-host-only-input",
    ),
}
_WORKSPACE_ONLY_COMMON_CHECKS = tuple(
    row for key in CHECKS for row in _WORKSPACE_ONLY_REPLACEMENTS.get(key, (key,))
)
WORKSPACE_ONLY_CHECKS = (
    *_WORKSPACE_ONLY_COMMON_CHECKS,
    "session-restore-reviewed-handoff",
    "session-restore-drain-and-finalization",
    *_WORKSPACE_ONLY_WRITERS["session-restore"],
    "session-restore-verified-writer-result",
    "session-restore-original-tab-result",
    "session-restore-result-receiver-retirement",
    *(f"{action}-writer-cleanup" for action in _WORKSPACE_ONLY_WRITERS),
)
_WORKSPACE_ONLY_V2_WRITERS = {
    **_WORKSPACE_ARCHIVE_WRITERS,
    "restore": ("restore-fresh-destination", "restore-recovered-workspace-history"),
}
WORKSPACE_ONLY_V2_CHECKS = (
    *_WORKSPACE_ONLY_COMMON_CHECKS,
    "terminal-first-native-creation-reviewed",
    *_WORKSPACE_ONLY_V2_WRITERS["restore"],
    "session-merge-route-not-offered",
    "session-merge-capability-not-offered",
    *(f"{action}-writer-cleanup" for action in _WORKSPACE_ONLY_V2_WRITERS),
)


def workspace_only_gaps(fixture, observation):
    """Check the explicitly scoped browser rows; the batch verifies lifecycle."""
    return _workspace_only_gaps(
        fixture,
        observation,
        WORKSPACE_ONLY_PROFILE,
        WORKSPACE_ONLY_CHECKS,
        _WORKSPACE_ONLY_WRITERS,
    )


def workspace_only_v2_gaps(fixture, observation):
    """Check the reduced browser scope; the batch verifies refused merge trials."""
    return _workspace_only_gaps(
        fixture,
        observation,
        WORKSPACE_ONLY_V2_PROFILE,
        WORKSPACE_ONLY_V2_CHECKS,
        _WORKSPACE_ONLY_V2_WRITERS,
    )


def workspace_only_v2_brave_gaps(fixture, observation):
    """Check the Brave-only v2 prerelease browser scope."""
    return _workspace_only_gaps(
        fixture,
        observation,
        WORKSPACE_ONLY_V2_BRAVE_PROFILE,
        WORKSPACE_ONLY_V2_CHECKS,
        _WORKSPACE_ONLY_V2_WRITERS,
    )


def _workspace_only_gaps(fixture, observation, profile, expected_checks, writers):
    if (
        type(fixture) is not dict
        or fixture.keys() != _WORKSPACE_ONLY_SCOPE.keys()
        or any(
            type(fixture[key]) is not str or re.fullmatch(pattern, fixture[key]) is None
            for key, pattern in _WORKSPACE_ONLY_SCOPE.items()
        )
        or type(observation) is not dict
        or observation.keys() != {"profile", "binding", "checks"}
        or observation["profile"] != profile
        or type(observation["binding"]) is not dict
        or observation["binding"] != fixture
    ):
        raise ValueError()
    checks = observation["checks"]
    if (
        type(checks) is not dict
        or checks.keys() != set(expected_checks)
        or any(
            type(value) is not str or value not in OUTCOMES for value in checks.values()
        )
    ):
        raise ValueError()
    missing = []
    for key in expected_checks:
        state = checks[key]
        if fixture["source"] == BASE and key in BASE_BLOCKERS:
            prefix = "CONTRADICTS_SOURCE" if state == "VERIFIED" else state
            missing.append(f"{key}: {prefix}; {BASE_BLOCKERS[key]}")
        elif state != "VERIFIED":
            missing.append(f"{key}: {state}")
    for action, extra in writers.items():
        writer = f"{action}-verified-writer-result"
        tab_result = f"{action}-original-tab-result"
        prerequisites = (
            "archive-host-only-input",
            f"{action}-reviewed-handoff",
            f"{action}-drain-and-finalization",
            *extra,
        )
        writer_verified = all(checks[key] == "VERIFIED" for key in prerequisites)
        if checks[writer] == "VERIFIED" and not writer_verified:
            missing.append(f"{writer}: missing verified writer prerequisites")
        if checks[tab_result] == "VERIFIED" and (
            not writer_verified
            or any(
                checks[key] != "VERIFIED"
                for key in (
                    writer,
                    "one-use-same-tab",
                    "signed-document",
                    "positive-host-approval",
                )
            )
        ):
            missing.append(
                f"{tab_result}: missing original document or verified post-release writer"
            )
    return missing


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--template", action="store_true", help="print a blank record")
    parser.add_argument("--fixture", type=Path, help="reviewed Phase 5 binding")
    parser.add_argument("--observation", type=Path, help="separate operator record")
    args = parser.parse_args(argv)
    if args.template and args.fixture is None and args.observation is None:
        print(
            json.dumps(
                {
                    "binding": dict.fromkeys(_BINDING, ""),
                    "checks": dict.fromkeys(CHECKS, "NOT_RUN"),
                },
                indent=2,
            )
        )
        return 0
    if args.template or args.fixture is None or args.observation is None:
        parser.error("use --template alone or supply --fixture and --observation")
    try:
        missing = gaps(_read(args.fixture), _read(args.observation))
    except (OSError, ValueError, RecursionError):
        print("INCOMPLETE: invalid operator record or mismatched fixture binding.")
        return 2
    if missing:
        for reason in missing:
            print(f"INCOMPLETE {reason}")
        return 1
    print(
        "REVIEW READY: complete operator record; independent evidence review required."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
