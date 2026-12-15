"""Closed observations for the installed Studio batch; no runtime imports."""

import hashlib
import json
import re


LIVE_FORMAT = "oc-box-installed-studio-observations-v5"
LIVE_REPORT = "live-observations.json"
FINAL_FORMAT = "oc-box-installed-studio-external-result-v5"
WORKSPACE_ONLY_PROFILE = "studio-workspace-only-v1"
WORKSPACE_ONLY_HANDOFF_FORMAT = "oc-box-installed-studio-workspace-only-handoff-v1"
WORKSPACE_ONLY_LIVE_FORMAT = "oc-box-installed-studio-workspace-only-observations-v1"
WORKSPACE_ONLY_FINAL_FORMAT = (
    "oc-box-installed-studio-workspace-only-external-result-v1"
)
WORKSPACE_ONLY_V2_PROFILE = "studio-workspace-only-v2"
WORKSPACE_ONLY_V2_BRAVE_PROFILE = "studio-workspace-only-v2-brave"
WORKSPACE_ONLY_V2_PROFILES = (
    WORKSPACE_ONLY_V2_PROFILE,
    WORKSPACE_ONLY_V2_BRAVE_PROFILE,
)
WORKSPACE_ONLY_V2_HANDOFF_FORMAT = "oc-box-installed-studio-workspace-only-handoff-v2"
WORKSPACE_ONLY_V2_LIVE_FORMAT = "oc-box-installed-studio-workspace-only-observations-v2"
WORKSPACE_ONLY_V2_FINAL_FORMAT = (
    "oc-box-installed-studio-workspace-only-external-result-v2"
)
WORKSPACE_ONLY_FORMATS = {
    WORKSPACE_ONLY_PROFILE: {
        "handoff": WORKSPACE_ONLY_HANDOFF_FORMAT,
        "observations": WORKSPACE_ONLY_LIVE_FORMAT,
        "result": WORKSPACE_ONLY_FINAL_FORMAT,
    },
    WORKSPACE_ONLY_V2_PROFILE: {
        "handoff": WORKSPACE_ONLY_V2_HANDOFF_FORMAT,
        "observations": WORKSPACE_ONLY_V2_LIVE_FORMAT,
        "result": WORKSPACE_ONLY_V2_FINAL_FORMAT,
    },
    WORKSPACE_ONLY_V2_BRAVE_PROFILE: {
        "handoff": WORKSPACE_ONLY_V2_HANDOFF_FORMAT,
        "observations": WORKSPACE_ONLY_V2_LIVE_FORMAT,
        "result": WORKSPACE_ONLY_V2_FINAL_FORMAT,
    },
}
SHA = re.compile(r"[a-f0-9]{64}")
_PODMAN_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
_BROWSER_CONTROL = "stock-graphical-trusted-input"
_OBSERVATION_FIELDS = {
    "format",
    "admission_sha256",
    "browser_control",
    "podman_version",
    "cases",
}
_WORKER_ADMISSION_MAX = 128 * 1024
_WORKER_OBSERVATION_MAX = 64 * 1024
_WORKER_COMMON_PINS = (
    "exercise_sha256",
    "wheel_sha256",
    "sdist_sha256",
    "native_sha256",
    "podman_executable_sha256",
    "image_archive_sha256",
    "preflight_image_archive_sha256",
)
_CASE_FIELDS = {"name", "store_sha256", "checks", "owner_exits", "provider_requests"}
_BROWSER_CASE_FIELDS = _CASE_FIELDS | {"manager", "send_attempts"}

_STORE = (
    "private_empty_local_rootless_overlay_and_boot",
    "offline_image_binding",
)
_CLEAN = (
    "exact_processes_reaped",
    "final_workspace_lock_released",
    "private_store_custody_confirmed",
)
_BROWSER = (
    _STORE
    + (
        "original_resident_and_selected_native_root",
        "terminal_counted_host_lease_release_and_native_attachment_retirement",
        "storage_exact_home_absent_without_replacement_and_controls_unchanged",
        "storage_project_and_host_archive_preserved",
        "browser_revocation_and_exact_relay_worker_drain",
        "host_archive_matching_primary_turns_and_provenance",
        "original_container_stopped",
    )
    + _CLEAN
)
_REPEAT = (
    "repeat_same_resources_new_owner",
    "repeat_changed_host_archive_same_origin",
    "repeat_prior_and_new_turns_retained",
    "repeat_final_drained_reaped_stopped_and_unlocked",
)
_BROWSER_EXITS = dict.fromkeys(
    ("primary", "backup", "restore", "session_backup", "storage"), 0
)
_PRIMARY_SENDS = {"primary": "chat", "primary_original_open_code": "original_open_code"}
_SEND_ROLES = {"brave": {**_PRIMARY_SENDS, "repeat": "chat"}, "firefox": _PRIMARY_SENDS}
_ORIGINAL_SEND_SLOTS = frozenset(
    (browser, "primary_original_open_code") for browser in _SEND_ROLES
)
OPERATOR_ORIGINAL_POLICY = "allow_operator_original_send"
_SEND_VIEWS = ("chat", "original_open_code")
_SEND_FALLBACK_REASONS = (
    "delivery-protocol-unsupported",
    "delivery-witness-unavailable",
)
_SEND_CHECKS = {
    "pre_send_inbox_claim_and_history_unchanged",
    "explicit_origin_send",
    "native_assistant_completed",
    "native_inbox_empty",
    "provider_receipt_and_exact_reap",
}
_TURN_TEXT = {"prompt_sha256", "reply_sha256"}
CASES = {
    "brave": (
        _BROWSER + _REPEAT,
        {**_BROWSER_EXITS, "repeat": 0},
        len(_SEND_ROLES["brave"]),
    ),
    "firefox": (_BROWSER, _BROWSER_EXITS, len(_SEND_ROLES["firefox"])),
    "conversion-decline": (
        _STORE
        + (
            "actual_installed_conversion_offer_and_decline",
            "exact_declining_owner_ordinary_exit_observed",
            "legacy_original_stopped_and_unchanged",
            "project_home_os_and_history_unchanged",
            "no_replacement_or_retirement",
        )
        + _CLEAN,
        {"owner": None},  # Require a measured ordinary exit, not a particular code.
        0,
    ),
    "conversion-approve": (
        _STORE
        + (
            "actual_installed_conversion_offer_and_approval",
            "original_parked_during_passive_start_and_both_mount_checks",
            "approved_init_graceful_stop",
            "retired_exact_original_after_mount_and_stop_checks",
            "canonical_replacement_same_project_home_os_and_history",
            "original_foreground_owner_reached_verified_resident",
            "verified_replacement_shutdown",
        )
        + _CLEAN,
        {"owner": 0},
        0,
    ),
}

_WORKSPACE_ONLY_BROWSER = (
    _STORE
    + (
        "original_resident_and_selected_native_root",
        "studio_no_host_history_import_or_publication",
        "terminal_same_native_attachment_through_view_moves",
        "browser_revocation_and_exact_relay_worker_drain",
        "terminal_counted_host_lease_release_at_owner_stop",
        "original_native_reaped_and_same_container_stopped",
    )
    + _CLEAN
)
_WORKSPACE_ONLY_REPEAT = (
    "repeat_same_resources_new_owner",
    "repeat_final_drained_reaped_stopped_and_unlocked",
)
_WORKSPACE_ONLY_EXITS = dict.fromkeys(
    ("primary", "backup", "restore", "session_backup", "session_restore"), 0
)


def _workspace_only_cases(browser_checks, exits):
    return {
        "brave": (
            browser_checks + _WORKSPACE_ONLY_REPEAT,
            {**exits, "repeat": 0},
            len(_SEND_ROLES["brave"]),
        ),
        "firefox": (browser_checks, exits, len(_SEND_ROLES["firefox"])),
        "conversion-decline": CASES["conversion-decline"],
        "conversion-approve": CASES["conversion-approve"],
    }


WORKSPACE_ONLY_CASES = _workspace_only_cases(
    _WORKSPACE_ONLY_BROWSER, _WORKSPACE_ONLY_EXITS
)
WORKSPACE_ONLY_V2_CASES = {
    **_workspace_only_cases(
        _WORKSPACE_ONLY_BROWSER
        + (
            "studio_no_host_history_mirror_access",
            "browser_case_loopback_only",
            "terminal_original_shell_exit_and_reap",
            "terminal_original_daemon_reaped_after_owner_eof",
            "original_container_stopped_without_force",
            "durable_workspace_release_verified",
        ),
        dict.fromkeys(("primary", "backup", "restore", "session_backup"), 0),
    ),
    "conversion-decline": (
        CASES["conversion-decline"][0] + ("conversion_decline_no_external_egress",),
        *CASES["conversion-decline"][1:],
    ),
    "conversion-approve": (
        CASES["conversion-approve"][0]
        + (
            "conversion_preflight_official_registry_only",
            "conversion_egress_revoked_after_preflight",
        ),
        *CASES["conversion-approve"][1:],
    ),
}
WORKSPACE_ONLY_V2_BRAVE_CASES = {
    name: row for name, row in WORKSPACE_ONLY_V2_CASES.items() if name != "firefox"
}
_CASES_BY_PROFILE = {
    None: CASES,
    WORKSPACE_ONLY_PROFILE: WORKSPACE_ONLY_CASES,
    WORKSPACE_ONLY_V2_PROFILE: WORKSPACE_ONLY_V2_CASES,
    WORKSPACE_ONLY_V2_BRAVE_PROFILE: WORKSPACE_ONLY_V2_BRAVE_CASES,
}
_WORKSPACE_ONLY_BROWSER_CASE_FIELDS = _BROWSER_CASE_FIELDS | {
    "history",
    "session_restore",
}
_WORKSPACE_ONLY_V2_BROWSER_CASE_FIELDS = _BROWSER_CASE_FIELDS | {
    "history",
    "deferred_session_merge",
}


def profile_browsers(profile=None):
    """Return the exact ordered browser set admitted by this profile."""
    if profile == WORKSPACE_ONLY_V2_BRAVE_PROFILE:
        return ("brave",)
    return tuple(_WORKSPACE_ONLY_BROWSERS)


def _case_fields(name, profile):
    if name not in _SEND_ROLES:
        return _CASE_FIELDS
    if profile in WORKSPACE_ONLY_V2_PROFILES:
        repeat = {"repeat_owner"} if name == "brave" else set()
        return _WORKSPACE_ONLY_V2_BROWSER_CASE_FIELDS | repeat
    if profile == WORKSPACE_ONLY_PROFILE:
        return _WORKSPACE_ONLY_BROWSER_CASE_FIELDS
    return _BROWSER_CASE_FIELDS


_HANDOFF_HASHES = {
    "exercise_sha256",
    "manager_oracle_sha256",
    "wheel_sha256",
    "sdist_sha256",
    "launcher_sha256",
    "retained_wrapper_sha256",
    "image_archive_sha256",
    "native_sha256",
    "podman_executable_sha256",
    "test_deps_sha256",
    "security_sha256",
}
_HANDOFF_PIN_TABLES = {
    "exercise_fixtures_sha256",
    "exercise_provider_donors_sha256",
    "installation_package_sha256",
    "installation_data_sha256",
}
HANDOFF_FIELDS = (
    _HANDOFF_HASHES
    | _HANDOFF_PIN_TABLES
    | {
        "format",
        "scope",
        "external_acceptance_established",
        "source",
        "runner",
        "browser_order",
        "browsers",
    }
)
WORKSPACE_ONLY_HANDOFF_FIELDS = HANDOFF_FIELDS | {"profile"}
VIEWPORT_DEPENDENCIES = ("pyte", "wcwidth")
VIEWPORT_DEPENDENCY_PINS = "installation_dependencies_sha256"
PREFLIGHT_IMAGE_PIN = "preflight_image_archive_sha256"
_VIEWPORT_PYTHON_MEMBER = re.compile(
    r"(?:[a-zA-Z_][a-zA-Z_0-9]*/)+[a-zA-Z_][a-zA-Z_0-9]*\.py"
)
_WORKSPACE_ONLY_BROWSERS = {
    "brave": r"Brave Browser [0-9]+(?:\.[0-9]+){1,4}(?: Chromium: [0-9]+(?:\.[0-9]+){1,4})?(?: unknown)?",
    "firefox": r"Mozilla Firefox [0-9]+(?:\.[0-9]+){1,4}(?:esr)?",
}

_FINAL_FIELDS = {
    "format",
    "verdict",
    "external_acceptance_established",
    "source",
    "runner",
    "checks",
    "artifacts",
    "security",
    "admission_sha256",
    "exercise_exit",
    "exercise_cancelled",
    "observations",
}
_FINAL_RUNNER_PINS = {
    "tools/run_studio_external_acceptance.py",
    "tools/preflight_web_studio_guest_podman.py",
    "tools/test_session_sync_podman.py",
    "tools/studio_external_acceptance_contract.py",
    "tools/check_security_scan.py",
}
_FINAL_PASS_CHECKS = {
    "source_channel_identity",
    "build_only_wheel_and_sdist",
    "security_evidence_policy",
    "wheel_matches_source_and_noneditable_install",
    "manuals_and_completion",
    "native-studio-resident",
    "native-studio-transcript",
    "native-studio-history",
    "native-stopped-history",
}
_FINAL_SECURITY_REPORTS = {
    "actions.sarif",
    "javascript.sarif",
    "python.sarif",
    "pip-audit.json",
}


def require(condition):
    if not condition:
        raise ValueError("Invalid Studio acceptance evidence.")


def load_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result

    def invalid(_value):
        require(False)

    return json.loads(
        data, object_pairs_hook=unique, parse_constant=invalid, parse_float=invalid
    )


def _sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def _digests(value, keys):
    require(
        type(value) is dict
        and value.keys() == keys
        and all(_sha(item) for item in value.values())
    )


def _requests(value):
    return value is None or (type(value) is int and 0 <= value <= 100)


def _require_workspace_only_source(source):
    require(
        type(source) is dict
        and source.keys() == {"commit", "version", "release_channel", "dirty"}
        and type(commit := source["commit"]) is str
        and re.fullmatch(r"[a-f0-9]{40}", commit)
        and source["dirty"] is False
        and source["release_channel"] in ("stable", "devel")
        and type(source["version"]) is str
    )
    suffix = r"\.dev0" if source["release_channel"] == "devel" else ""
    require(
        re.fullmatch(
            rf"[0-9]+\.[0-9]+\.[0-9]+{suffix}\+g{commit[:7]}", source["version"]
        )
    )


def require_workspace_only_handoff(receipt, *, profile=WORKSPACE_ONLY_PROFILE):
    """Validate the selected closed admission shape; callers verify every pin."""
    require(type(profile) is str and profile in WORKSPACE_ONLY_FORMATS)
    is_v2 = profile in WORKSPACE_ONLY_V2_PROFILES
    expected_browsers = profile_browsers(profile)
    fields = WORKSPACE_ONLY_HANDOFF_FIELDS
    if is_v2:
        fields = fields | {VIEWPORT_DEPENDENCY_PINS, PREFLIGHT_IMAGE_PIN}
        if type(receipt) is dict and OPERATOR_ORIGINAL_POLICY in receipt:
            require(type(receipt[OPERATOR_ORIGINAL_POLICY]) is bool)
            fields = fields | {OPERATOR_ORIGINAL_POLICY}
    require(
        type(receipt) is dict
        and receipt.keys() == fields
        and receipt["format"] == WORKSPACE_ONLY_FORMATS[profile]["handoff"]
        and receipt["profile"] == profile
        and receipt["scope"] == "admission-only"
        and receipt["external_acceptance_established"] is False
        and receipt["browser_order"] == list(expected_browsers)
        and all(_sha(receipt[key]) for key in _HANDOFF_HASHES)
    )
    _require_workspace_only_source(receipt["source"])
    runner = receipt["runner"]
    require(
        type(runner) is dict
        and runner.keys() == {"commit", "sha256"}
        and type(runner["commit"]) is str
        and re.fullmatch(r"[a-f0-9]{40}", runner["commit"])
    )
    _digests(runner["sha256"], _FINAL_RUNNER_PINS)
    # These are manifest maps; their actual key sets and contents are
    # independently compared to the frozen Git and installed-file inventories.
    for key in _HANDOFF_PIN_TABLES:
        pins = receipt[key]
        require(type(pins) is dict and all(_sha(digest) for digest in pins.values()))
    if is_v2:
        pins = receipt[VIEWPORT_DEPENDENCY_PINS]
        require(
            _sha(receipt[PREFLIGHT_IMAGE_PIN])
            and receipt[PREFLIGHT_IMAGE_PIN] != receipt["image_archive_sha256"]
            and type(pins) is dict
            and len(pins) <= 256
            and all(f"{name}/__init__.py" in pins for name in VIEWPORT_DEPENDENCIES)
            and all(
                len(name) <= 200
                and _VIEWPORT_PYTHON_MEMBER.fullmatch(name)
                and name.split("/", 1)[0] in VIEWPORT_DEPENDENCIES
                and _sha(digest)
                for name, digest in pins.items()
            )
        )
    browsers = receipt["browsers"]
    require(type(browsers) is dict and browsers.keys() == set(expected_browsers))
    for name in expected_browsers:
        pattern = _WORKSPACE_ONLY_BROWSERS[name]
        browser = browsers[name]
        require(
            type(browser) is dict
            and browser.keys() == {"version", "executable_sha256"}
            and _sha(browser["executable_sha256"])
            and type(browser["version"]) is str
            and re.fullmatch(pattern, browser["version"])
        )


def operator_send_digest(
    admission_sha256, browser, role, store_sha256, root_sha256, attempt
):
    """Bind the runner-side receipt to one origin, owner/tab, root and Send.

    The producer must use its live witnesses, never a record read back from
    the report or supplied by the operator. This digest is binding, not
    authentication; it is passed separately through the trusted runner.
    """
    payload = json.dumps(
        [admission_sha256, browser, role, store_sha256, root_sha256, attempt],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(
        b"oc-box/installed-studio/operator-send/v2\0" + payload.encode("ascii")
    ).hexdigest()


def _send_provenance(gesture, explicit, verify_operator):
    if gesture is None:
        require(explicit is not True)
        return None, False
    require(type(gesture) is dict)
    source = gesture.get("source")
    keys = {"source", "owner_tab_sha256", "target_sha256"}
    require(
        _sha(gesture.get("owner_tab_sha256")) and _sha(gesture.get("target_sha256"))
    )
    if source == "unattended-stock":
        require(gesture.keys() == keys)
        return {"source": source}, True
    require(
        source == "operator-observed"
        and gesture.keys() == keys | {"fallback_reason"}
        and gesture["fallback_reason"] in _SEND_FALLBACK_REASONS
    )
    verified = verify_operator()
    return {
        "source": source,
        "fallback_reason": gesture["fallback_reason"],
        "fixture_receipt_matches": verified,
    }, verified is True


def _send_attempts(attempts, roles, root_sha, seen_sends, verify_operator):
    """Compare native and independently observed views without retaining digests."""
    require(type(attempts) is dict and attempts.keys() == set(roles))
    seen_messages, seen_prompts, seen_providers, seen_controls = seen_sends
    summary = {}
    primary_tab = None
    complete = prior_native_verified = True
    for role, origin in roles.items():
        entry = attempts[role]
        if entry is None:
            summary[role] = None
            complete = prior_native_verified = False
            continue
        require(
            type(entry) is dict
            and entry.keys()
            == {
                "checks",
                "origin_view",
                "gesture",
                "expected",
                "queue_id_sha256",
                "native",
                "views",
                "provider_requests",
                "provider_receipt_sha256",
            }
            and entry["origin_view"] == origin
        )
        checks, expected, queue, native, views, requests, provider = (
            entry["checks"],
            entry["expected"],
            entry["queue_id_sha256"],
            entry["native"],
            entry["views"],
            entry["provider_requests"],
            entry["provider_receipt_sha256"],
        )
        require(
            type(checks) is dict
            and checks.keys() == _SEND_CHECKS
            and all(value is None or type(value) is bool for value in checks.values())
            and (queue is None or _sha(queue))
            and type(views) is dict
            and views.keys() == set(_SEND_VIEWS)
            and _requests(requests)
            and (provider is None or _sha(provider))
        )
        if expected is not None:
            _digests(expected, _TURN_TEXT)
        if native is not None:
            _digests(
                native,
                _TURN_TEXT | {"root_sha256", "user_id_sha256", "assistant_id_sha256"},
            )
        prompt = expected["prompt_sha256"] if expected is not None else None
        ids = {queue} if queue is not None else set()
        if native is not None:
            ids.update((native["user_id_sha256"], native["assistant_id_sha256"]))
        reused = bool(ids & seen_messages) or prompt in seen_prompts
        seen_messages.update(ids)
        if prompt is not None:
            seen_prompts.add(prompt)
        expected_view = (
            None
            if expected is None or root_sha is None
            else {**expected, "root_sha256": root_sha}
        )
        native_turn = checks["native_assistant_completed"]
        if reused:
            native_turn = False
        elif native_turn is not False:
            if expected_view is None or native is None or queue is None:
                native_turn = None
            elif (
                queue != native["user_id_sha256"]
                or queue == native["assistant_id_sha256"]
                or any(native[key] != value for key, value in expected_view.items())
            ):
                native_turn = False
            elif not prior_native_verified:
                # The next attempt must be a fresh delta on a verified prefix.
                native_turn = None
        prior_native_verified = native_turn is True
        gesture = entry["gesture"]
        provenance, gesture_verified = _send_provenance(
            gesture,
            checks["explicit_origin_send"],
            lambda: verify_operator(role, entry),
        )
        expected_render = (
            None
            if expected_view is None or gesture is None
            else {**expected_view, "owner_tab_sha256": gesture["owner_tab_sha256"]}
        )
        observed_views = {}
        for view in _SEND_VIEWS:
            observed = views[view]
            if observed is not None and observed is not False:
                _digests(observed, _TURN_TEXT | {"root_sha256", "owner_tab_sha256"})
            if observed is False or (
                observed is not None
                and expected_render is not None
                and observed != expected_render
            ):
                observed_views[view] = False
            elif observed is None or native_turn is not True or expected_render is None:
                observed_views[view] = None
            else:
                observed_views[view] = True
        scope_matches = None
        if gesture is not None:
            tab, control = gesture["owner_tab_sha256"], gesture["target_sha256"]
            if role == "primary":
                primary_tab = tab
                scope_matches = True
            elif primary_tab is not None:
                scope_matches = (
                    tab != primary_tab if role == "repeat" else tab == primary_tab
                )
            if control in seen_controls:
                scope_matches = False
            seen_controls.add(control)
        provider_fresh = None
        if provider is not None:
            provider_fresh = provider not in seen_providers
            seen_providers.add(provider)
        summary[role] = {
            "checks": checks,
            "origin_view": origin,
            "origin_binding_matches": scope_matches,
            "gesture": provenance,
            "native_turn_matches": native_turn,
            "views": observed_views,
            "provider_requests": requests,
            "provider_receipt_fresh": provider_fresh,
        }
        complete = (
            complete
            and all(checks.values())
            and gesture_verified
            and scope_matches is True
            and native_turn is True
            and all(observed_views.values())
            and requests == 1
            and provider_fresh is True
        )
    return summary, complete


def _exits_match(exits, expected):
    return exits.keys() == expected.keys() and all(
        exits[role] >= 0 if code is None else exits[role] == code
        for role, code in expected.items()
    )


_NATIVE_TURN_FIELDS = _TURN_TEXT | {
    "root_sha256",
    "user_id_sha256",
    "assistant_id_sha256",
}
_WORKSPACE_SCOPE_FIELDS = {
    "workspace_id",
    "container_id",
    "project_sha256",
    "home_sha256",
}
_PRIMARY_HISTORY = {"primary_stopped_turns_sha256"}
_REPEAT_HISTORY = {"repeat_before_send_turns_sha256", "repeat_stopped_turns_sha256"}
# Receipt digests are computed from the actual shutdown receipt for the
# session_restore owner and its checked consumption in that separate role.
# The two history digests cover the preexisting sessions only; the two tree
# digests independently cover the reviewed fresh IDs and the exact native delta.
_SESSION_RESTORE_FIELDS = {
    "original_stop_receipt_sha256",
    "restore_admitted_stop_receipt_sha256",
    "stopped_before_scope_sha256",
    "stopped_after_scope_sha256",
    "existing_history_before_sha256",
    "existing_history_after_sha256",
    "reviewed_tree_sha256",
    "restored_tree_sha256",
}
_SESSION_RESTORE_SUMMARY = {
    "admitted_after_verified_original_stop",
    "stopped_workspace_scope_matches",
    "existing_history_unchanged",
    "fresh_tree_matches_review",
}
_MERGE_REFUSALS = {
    "stale_proposal_refused_before_dispatch",
    "forged_proposal_refused_before_dispatch",
}
_MERGE_SNAPSHOT_FIELDS = {
    "scope_sha256",
    "workspace_state_sha256",
    "host_mirror_sha256",
}
_MERGE_SNAPSHOTS = ("before", "after_stale", "after_forged")
_DEFERRED_MERGE_SUMMARY = _MERGE_REFUSALS | {
    "original_scope_unchanged",
    "original_workspace_state_unchanged",
    "host_mirror_unchanged",
}
_REPEAT_OWNER_FIELDS = {
    "primary_reaped_owner_sha256",
    "repeat_started_owner_sha256",
    "repeat_reaped_owner_sha256",
    "repeat_scope_sha256",
    "primary_stop_receipt_sha256",
    "repeat_verified_prior_stop_receipt_sha256",
}
_REPEAT_OWNER_SUMMARY = {
    "fresh_owner",
    "same_workspace_scope",
    "admitted_after_verified_original_stop",
    "repeat_owner_reaped",
}


def _workspace_only_digest(domain, value):
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(
        f"oc-box/installed-studio/workspace-only/{domain}/v1\0{encoded}".encode("ascii")
    ).hexdigest()


def workspace_only_turns_digest(turns):
    """Hash the ordered native turn projections from independent readback."""
    require(type(turns) in (tuple, list) and 2 <= len(turns) <= 3)
    for turn in turns:
        _digests(turn, _NATIVE_TURN_FIELDS)
    return _workspace_only_digest("native-turns", turns)


def workspace_only_scope_digest(binding):
    """Bind the exact registration, project, container and private home."""
    require(type(binding) is dict and _WORKSPACE_SCOPE_FIELDS <= binding.keys())
    scope = {key: binding[key] for key in _WORKSPACE_SCOPE_FIELDS}
    require(
        type(scope["workspace_id"]) is str
        and re.fullmatch(r"[a-f0-9]{32}", scope["workspace_id"])
        and all(_sha(scope[key]) for key in _WORKSPACE_SCOPE_FIELDS - {"workspace_id"})
    )
    return _workspace_only_digest("scope", scope)


def _optional_digests(row, keys):
    require(
        type(row) is dict
        and row.keys() == keys
        and all(value is None or _sha(value) for value in row.values())
    )


def _same_digest(expected, *observed):
    if expected is None:
        return None
    if any(value is not None and value != expected for value in observed):
        return False
    return True if None not in observed else None


def _history_summary(history, owner_roles, attempts, sends):
    if history is None:
        return None
    repeat = "repeat" in owner_roles
    history_keys = _PRIMARY_HISTORY | (_REPEAT_HISTORY if repeat else set())
    require(type(history) is dict and history.keys() == history_keys | {"host_mirror"})
    _optional_digests({key: history[key] for key in history_keys}, history_keys)
    # Each role rechecks the external mirror independently, including any
    # native companions and launcher archive/provenance data. The final
    # result retains the comparisons, never the mirror or transcript digests.
    mirrors = history["host_mirror"]
    _optional_digests(mirrors, {"before", *owner_roles})
    row = {
        "host_mirror_unchanged": _same_digest(
            mirrors["before"], *(mirrors[role] for role in owner_roles)
        )
    }

    def checked_turns(roles):
        if all(
            sends[role] is not None and sends[role]["native_turn_matches"] is True
            for role in roles
        ):
            return workspace_only_turns_digest(
                [attempts[role]["native"] for role in roles]
            )
        return None

    primary = checked_turns(_PRIMARY_SENDS)
    row["primary_stopped_turns_match"] = _same_digest(
        primary, history["primary_stopped_turns_sha256"]
    )
    if repeat:
        row["repeat_before_send_turns_match"] = _same_digest(
            primary, history["repeat_before_send_turns_sha256"]
        )
        row["repeat_stopped_turns_match"] = _same_digest(
            checked_turns(_SEND_ROLES["brave"]), history["repeat_stopped_turns_sha256"]
        )
    return row


def _session_restore_summary(raw, scope):
    if raw is None:
        return None
    _optional_digests(raw, _SESSION_RESTORE_FIELDS)
    return {
        "admitted_after_verified_original_stop": _same_digest(
            raw["original_stop_receipt_sha256"],
            raw["restore_admitted_stop_receipt_sha256"],
        ),
        "stopped_workspace_scope_matches": _same_digest(
            scope, raw["stopped_before_scope_sha256"], raw["stopped_after_scope_sha256"]
        ),
        "existing_history_unchanged": _same_digest(
            raw["existing_history_before_sha256"], raw["existing_history_after_sha256"]
        ),
        "fresh_tree_matches_review": _same_digest(
            raw["reviewed_tree_sha256"], raw["restored_tree_sha256"]
        ),
    }


def _deferred_merge_summary(raw, scope, mirror):
    if raw is None:
        return None
    require(type(raw) is dict and raw.keys() == _MERGE_REFUSALS | set(_MERGE_SNAPSHOTS))
    require(all(raw[key] is None or type(raw[key]) is bool for key in _MERGE_REFUSALS))
    snapshots = [raw[key] for key in _MERGE_SNAPSHOTS]
    for snapshot in snapshots:
        _optional_digests(snapshot, _MERGE_SNAPSHOT_FIELDS)
    # Each refusal is observed at admission. Independently sample the original
    # project/home/native history state and external mirror before either trial
    # and after each trial, so the second cannot mask a change from the first.
    return {
        **{key: raw[key] for key in _MERGE_REFUSALS},
        "original_scope_unchanged": _same_digest(
            scope, *(snapshot["scope_sha256"] for snapshot in snapshots)
        ),
        "original_workspace_state_unchanged": _same_digest(
            *(snapshot["workspace_state_sha256"] for snapshot in snapshots)
        ),
        "host_mirror_unchanged": _same_digest(
            mirror, *(snapshot["host_mirror_sha256"] for snapshot in snapshots)
        ),
    }


def _repeat_owner_summary(raw, scope):
    if raw is None:
        return None
    _optional_digests(raw, _REPEAT_OWNER_FIELDS)
    # The driver measures exact foreground process/owner generation identity;
    # a different browser tab alone is not evidence that an owner changed.
    primary = raw["primary_reaped_owner_sha256"]
    repeat = raw["repeat_started_owner_sha256"]
    return {
        "fresh_owner": None if None in (primary, repeat) else primary != repeat,
        "same_workspace_scope": _same_digest(scope, raw["repeat_scope_sha256"]),
        "admitted_after_verified_original_stop": _same_digest(
            raw["primary_stop_receipt_sha256"],
            raw["repeat_verified_prior_stop_receipt_sha256"],
        ),
        "repeat_owner_reaped": _same_digest(repeat, raw["repeat_reaped_owner_sha256"]),
    }


def workspace_only_oracle(oracle, profile):
    """Select the candidate-pinned oracle only for the tracked evidence profile."""
    if profile == WORKSPACE_ONLY_PROFILE:
        require(getattr(oracle, "WORKSPACE_ONLY_PROFILE", None) == profile)
        gap_check = getattr(oracle, "workspace_only_gaps", None)
        checks = getattr(oracle, "WORKSPACE_ONLY_CHECKS", None)
    elif profile == WORKSPACE_ONLY_V2_BRAVE_PROFILE:
        require(getattr(oracle, "WORKSPACE_ONLY_V2_BRAVE_PROFILE", None) == profile)
        gap_check = getattr(oracle, "workspace_only_v2_brave_gaps", None)
        checks = getattr(oracle, "WORKSPACE_ONLY_V2_CHECKS", None)
    else:
        require(
            profile == WORKSPACE_ONLY_V2_PROFILE
            and getattr(oracle, "WORKSPACE_ONLY_V2_PROFILE", None) == profile
        )
        gap_check = getattr(oracle, "workspace_only_v2_gaps", None)
        checks = getattr(oracle, "WORKSPACE_ONLY_V2_CHECKS", None)
    require(callable(gap_check) and type(checks) is tuple and bool(checks))
    return gap_check, checks


def observations(
    data, admission, admission_sha256, oracle, *, operator_send_receipts=None
):
    """Validate a prefix of actual cases. Only a complete, verified prefix passes.

    A partial final case is allowed for diagnosis, never to continue or pass.
    Optional receipts are the pinned runner's separate in-memory input, scoped
    by (browser, role); they are never loaded from the observation JSON.
    No strings from subprocess streams, paths, IDs or provider data are retained.
    """
    require(
        "profile" not in admission
        and admission.get("format")
        not in tuple(formats["handoff"] for formats in WORKSPACE_ONLY_FORMATS.values())
    )
    opt_in = admission.get("allow_operator_send_fallback", False)
    require(type(opt_in) is bool)
    allowed = (
        {(browser, role) for browser, roles in _SEND_ROLES.items() for role in roles}
        if opt_in
        else ()
    )
    receipts = _operator_receipts(operator_send_receipts, allowed)
    return _observations(data, admission, admission_sha256, oracle, receipts, allowed)


def _operator_receipts(receipts, allowed):
    if receipts is None:
        return {}
    require(
        allowed
        and type(receipts) is dict
        and receipts.keys() <= allowed
        and all(_sha(item) for item in receipts.values())
        and len(set(receipts.values())) == len(receipts)
    )
    return receipts.copy()


def workspace_only_observations(
    data,
    admission,
    admission_sha256,
    oracle,
    *,
    profile=WORKSPACE_ONLY_PROFILE,
    operator_send_receipts=None,
):
    """Validate v2 Original gesture receipts supplied by a separate live witness."""
    require_workspace_only_handoff(admission, profile=profile)
    require(_sha(admission_sha256))
    allowed = (
        frozenset(
            (name, "primary_original_open_code") for name in profile_browsers(profile)
        )
        if profile in WORKSPACE_ONLY_V2_PROFILES
        and admission.get(OPERATOR_ORIGINAL_POLICY) is True
        else ()
    )
    receipts = _operator_receipts(operator_send_receipts, allowed)
    return _observations(
        data, admission, admission_sha256, oracle, receipts, allowed, profile=profile
    )


def workspace_only_v2_worker_observations(
    coordinator,
    oracle,
    *,
    coordination,
    batch_admission=None,
):
    """Adjudicate the private snapshots retained by the pinned live coordinator."""
    require(type(coordinator) is coordination.OrderedCaseWorkers)
    inputs, snapshots = coordinator.completed_batch()
    return _worker_observations(inputs, snapshots, oracle, batch_admission, final=True)


def require_workspace_only_v2_worker_prefix(
    coordinator, oracle, *, coordination, batch_admission
):
    """Require all nested and cross-case evidence so far before the next launch."""
    require(type(coordinator) is coordination.OrderedCaseWorkers)
    inputs, snapshots = coordinator.observed_prefix()
    _worker_observations(inputs, snapshots, oracle, batch_admission, final=False)


def _worker_observations(inputs, snapshots, oracle, batch_admission, *, final):
    if batch_admission is not None:
        profile = batch_admission.get("profile")
    elif snapshots:
        first_receipt, first_handoff, _ = snapshots[0]
        first_admission = _worker_snapshot(
            first_handoff, first_receipt.admission_sha256, _WORKER_ADMISSION_MAX
        )
        profile = first_admission.get("profile")
    else:
        profile = WORKSPACE_ONLY_V2_PROFILE
    require(profile in WORKSPACE_ONLY_V2_PROFILES)
    original_slots = frozenset(
        (name, "primary_original_open_code") for name in profile_browsers(profile)
    )
    common_admission = (
        None
        if batch_admission is None
        else {
            key: value
            for key, value in batch_admission.items()
            if key != "launcher_sha256"
        }
    )
    cases = []
    operator_receipts = {}
    for receipt, handoff, data in snapshots:
        admission = _worker_snapshot(
            handoff, receipt.admission_sha256, _WORKER_ADMISSION_MAX
        )
        require_workspace_only_handoff(admission, profile=profile)
        require(
            admission["launcher_sha256"] == receipt.launcher_sha256
            and admission["source"]["commit"] == inputs.source_commit
            and admission["runner"]["commit"] == inputs.runner_commit
            and all(
                admission[key] == getattr(inputs, key) for key in _WORKER_COMMON_PINS
            )
        )
        # The old joint envelope used one admission. Only the exact installed
        # launcher pin may vary in the per-account deployments.
        common = {
            key: value for key, value in admission.items() if key != "launcher_sha256"
        }
        require(common_admission is None or common == common_admission)
        common_admission = common
        report = _worker_snapshot(
            data, receipt.observation_sha256, _WORKER_OBSERVATION_MAX
        )
        _require_observation_envelope(report, receipt.admission_sha256, profile)
        require(
            report["podman_version"] == receipt.podman_version
            and len(report["cases"]) == 1
        )
        (case,) = report["cases"]
        require(
            type(case) is dict
            and case.get("name") == receipt.name
            and case.get("store_sha256") == receipt.store_sha256
        )
        allowed = (
            original_slots if admission.get(OPERATOR_ORIGINAL_POLICY) is True else ()
        )
        if (operator := receipt.operator_original_receipt_sha256) is not None:
            slot = (receipt.name, "primary_original_open_code")
            require(slot in allowed)
            operator_receipts[slot] = operator
        cases.append((case, admission, receipt.admission_sha256, allowed))
    operator_receipts = _operator_receipts(operator_receipts or None, original_slots)
    sanitized, complete = _case_observations(
        cases,
        oracle,
        operator_receipts,
        profile,
        expected_count=None if final else len(snapshots),
    )
    require(complete)
    return tuple((row[0], case) for row, case in zip(snapshots, sanitized, strict=True))


def workspace_only_v2_worker_summary(
    coordinator, admission, admission_sha256, oracle, *, coordination
):
    """Build the public-shape summary from the live, verified coordinator.

    The enclosing runner binds its own admission digest and independently
    rechecks source, install and other release inputs before writing a final
    result. The private worker receipts and raw snapshots stay in the runner.
    """
    require(_sha(admission_sha256))
    profile = admission.get("profile") if type(admission) is dict else None
    require(profile in WORKSPACE_ONLY_V2_PROFILES)
    require_workspace_only_handoff(admission, profile=profile)
    pairs = workspace_only_v2_worker_observations(
        coordinator,
        oracle,
        coordination=coordination,
        batch_admission=admission,
    )
    return {
        "format": WORKSPACE_ONLY_FORMATS[profile]["observations"],
        "profile": profile,
        "admission_sha256": admission_sha256,
        "browser_control": _BROWSER_CONTROL,
        "podman_version": pairs[0][0].podman_version,
        "cases": [case for _, case in pairs],
    }


def _worker_snapshot(data, expected, limit):
    require(
        type(data) is bytes
        and 0 < len(data) <= limit
        and hashlib.sha256(data).hexdigest() == expected
    )
    try:
        return load_json(data)
    except (ValueError, RecursionError):
        raise ValueError("Invalid Studio acceptance evidence.") from None


def _require_observation_envelope(report, admission_sha256, profile):
    expected_cases = _CASES_BY_PROFILE[profile]
    live_format = (
        WORKSPACE_ONLY_FORMATS[profile]["observations"] if profile else LIVE_FORMAT
    )
    profile_fields = {"profile": profile} if profile else {}
    require(
        type(report) is dict
        and report.keys() == _OBSERVATION_FIELDS | profile_fields.keys()
        and all(report[key] == value for key, value in profile_fields.items())
        and report["format"] == live_format
        and report["admission_sha256"] == admission_sha256
        and report["browser_control"] == _BROWSER_CONTROL
    )
    version = report["podman_version"]
    cases = report["cases"]
    require(
        (version is None and not cases)
        or (type(version) is str and _PODMAN_VERSION.fullmatch(version))
    )
    require(type(cases) is list and len(cases) <= len(expected_cases))


def _observations(
    data,
    admission,
    admission_sha256,
    oracle,
    receipts,
    allowed,
    *,
    profile=None,
):
    report = load_json(data)
    _require_observation_envelope(report, admission_sha256, profile)
    cases = ((case, admission, admission_sha256, allowed) for case in report["cases"])
    sanitized, complete = _case_observations(cases, oracle, receipts, profile)
    return {**report, "cases": sanitized}, complete


def _case_observations(cases, oracle, receipts, profile, *, expected_count=None):
    expected_cases = _CASES_BY_PROFILE[profile]
    if expected_count is None:
        expected_count = len(expected_cases)
    gap_check = workspace_only_oracle(oracle, profile)[0] if profile else None
    complete = True
    stores = set()
    bindings = {"workspace_id": set(), "container_id": set()}
    seen_sends = (set(), set(), set(), set())
    sanitized = []
    for (name, (expected_checks, expected_exits, expected_requests)), (
        case,
        admission,
        admission_sha256,
        allowed,
    ) in zip(expected_cases.items(), cases):
        browser = name in _SEND_ROLES
        require(
            complete
            and type(case) is dict
            and case.keys() == _case_fields(name, profile)
            and case["name"] == name
        )
        store, checks, exits, requests = (
            case["store_sha256"],
            case["checks"],
            case["owner_exits"],
            case["provider_requests"],
        )
        require(
            (store is None or _sha(store))
            and store not in stores
            and type(checks) is dict
            and checks.keys() == set(expected_checks)
            and all(value is None or type(value) is bool for value in checks.values())
            and type(exits) is dict
            and exits.keys() <= expected_exits.keys()
            and all(
                type(value) is int and -64 <= value <= 255 for value in exits.values()
            )
            and _requests(requests)
        )
        if store is not None:
            stores.add(store)
        row = {key: case[key] for key in _CASE_FIELDS}
        manager_verified = sends_verified = not browser
        workspace_verified = True
        if browser:
            row["manager"] = None
            root_sha = scope = None
            manager = case["manager"]
            if manager is not None:
                require(
                    type(manager) is dict
                    and manager.keys() == {"fixture", "observation"}
                )
                fixture, observation = manager["fixture"], manager["observation"]
                # The candidate-tracked donor owns the full browser matrix,
                # including unsupported/refused rows and baseline refusals.
                gaps = (oracle.gaps if gap_check is None else gap_check)(
                    fixture, observation
                )
                version = admission["browsers"][name]["version"].split()[2]
                require(
                    fixture["source"] == admission["source"]["commit"]
                    and fixture["launcher_sha256"] == admission["launcher_sha256"]
                    and fixture["native_sha256"] == admission["native_sha256"]
                    and fixture["browser"] == name.capitalize()
                    and fixture["browser_version"] == version
                )
                for key, used in bindings.items():
                    require(fixture[key] not in used)
                    used.add(fixture[key])
                # Never republish synthetic workspace/container/root IDs.
                row["manager"] = observation["checks"]
                manager_verified = not gaps
                root_sha = hashlib.sha256(
                    fixture["selected_root"].encode("ascii")
                ).hexdigest()
                if profile:
                    scope = workspace_only_scope_digest(fixture)

            def verify_operator(role, attempt):
                require((name, role) in allowed)
                receipt = receipts.pop((name, role), None)
                if receipt is None or store is None or root_sha is None:
                    return None
                return receipt == operator_send_digest(
                    admission_sha256, name, role, store, root_sha, attempt
                )

            row["send_attempts"], sends_verified = _send_attempts(
                case["send_attempts"],
                _SEND_ROLES[name],
                root_sha,
                seen_sends,
                verify_operator,
            )
            if profile:
                row["history"] = _history_summary(
                    case["history"],
                    expected_exits,
                    case["send_attempts"],
                    row["send_attempts"],
                )
                proofs = ["history"]
                if profile in WORKSPACE_ONLY_V2_PROFILES:
                    history = case["history"]
                    mirror = (
                        history["host_mirror"]["before"]
                        if history is not None
                        else None
                    )
                    row["deferred_session_merge"] = _deferred_merge_summary(
                        case["deferred_session_merge"], scope, mirror
                    )
                    proofs.append("deferred_session_merge")
                    if "repeat" in expected_exits:
                        row["repeat_owner"] = _repeat_owner_summary(
                            case["repeat_owner"], scope
                        )
                        proofs.append("repeat_owner")
                else:
                    row["session_restore"] = _session_restore_summary(
                        case["session_restore"], scope
                    )
                    proofs.append("session_restore")
                workspace_verified = all(
                    row[key] is not None and all(row[key].values()) for key in proofs
                )
        complete = (
            store is not None
            and all(checks.values())
            and _exits_match(exits, expected_exits)
            and requests == expected_requests
            and manager_verified
            and sends_verified
            and workspace_verified
        )
        sanitized.append(row)
    require(not receipts)
    return sanitized, complete and len(sanitized) == expected_count


def _checks_match(row, keys, expected):
    return (
        type(row) is dict
        and row.keys() == set(keys)
        and all(
            type(value) is type(expected) and value == expected
            for value in row.values()
        )
    )


def _require_pass_sends(attempts, roles, *, profile=None):
    markers = (
        "origin_binding_matches",
        "native_turn_matches",
        "provider_receipt_fresh",
    )
    require(type(attempts) is dict and attempts.keys() == roles.keys())
    for role, origin in roles.items():
        attempt = attempts[role]
        gesture = attempt.get("gesture") if type(attempt) is dict else None
        operator_original = (
            profile in WORKSPACE_ONLY_V2_PROFILES
            and role == "primary_original_open_code"
            and type(gesture) is dict
            and gesture.keys()
            == {"source", "fallback_reason", "fixture_receipt_matches"}
            and gesture["source"] == "operator-observed"
            and gesture["fallback_reason"] in _SEND_FALLBACK_REASONS
            and gesture["fixture_receipt_matches"] is True
        )
        require(
            type(attempt) is dict
            and attempt.keys()
            == {
                "checks",
                "origin_view",
                "gesture",
                "views",
                "provider_requests",
                *markers,
            }
            and attempt["origin_view"] == origin
            # V2 intake verifies the explicit opt-in and its separate live
            # receipt before retaining this positive sanitized marker.
            and (gesture == {"source": "unattended-stock"} or operator_original)
            and _checks_match(attempt["checks"], _SEND_CHECKS, True)
            and _checks_match(attempt["views"], _SEND_VIEWS, True)
            and type(attempt["provider_requests"]) is int
            and attempt["provider_requests"] == 1
            and all(attempt[key] is True for key in markers)
        )


def _require_pass_observations(
    summary, admission_sha256, manager_checks, *, profile=None
):
    expected_cases = _CASES_BY_PROFILE[profile]
    live_format = (
        WORKSPACE_ONLY_FORMATS[profile]["observations"] if profile else LIVE_FORMAT
    )
    profile_fields = {"profile": profile} if profile else {}
    require(
        type(summary) is dict
        and summary.keys() == _OBSERVATION_FIELDS | profile_fields.keys()
        and all(summary[key] == value for key, value in profile_fields.items())
        and summary["format"] == live_format
        and summary["admission_sha256"] == admission_sha256
        and summary["browser_control"] == _BROWSER_CONTROL
        and type(summary["podman_version"]) is str
        and _PODMAN_VERSION.fullmatch(summary["podman_version"])
        and type(cases := summary["cases"]) is list
        and len(cases) == len(expected_cases)
    )
    stores = set()
    for (name, (checks, exits, requests)), case in zip(
        expected_cases.items(), cases, strict=True
    ):
        roles = _SEND_ROLES.get(name)
        require(
            type(case) is dict
            and case.keys() == _case_fields(name, profile)
            and case["name"] == name
            and _sha(store := case["store_sha256"])
            and store not in stores
            and _checks_match(case["checks"], checks, True)
            and type(actual_exits := case["owner_exits"]) is dict
            and all(
                type(code) is int and 0 <= code <= 255 for code in actual_exits.values()
            )
            and _exits_match(actual_exits, exits)
            and type(case["provider_requests"]) is int
            and case["provider_requests"] == requests
        )
        stores.add(store)
        if roles:
            require(_checks_match(case["manager"], manager_checks, "VERIFIED"))
            _require_pass_sends(case["send_attempts"], roles, profile=profile)
            if profile:
                history_checks = {
                    "primary_stopped_turns_match",
                    "host_mirror_unchanged",
                }
                if "repeat" in roles:
                    history_checks.update(
                        ("repeat_before_send_turns_match", "repeat_stopped_turns_match")
                    )
                require(_checks_match(case["history"], history_checks, True))
                if profile in WORKSPACE_ONLY_V2_PROFILES:
                    require(
                        _checks_match(
                            case["deferred_session_merge"],
                            _DEFERRED_MERGE_SUMMARY,
                            True,
                        )
                    )
                    if "repeat" in roles:
                        require(
                            _checks_match(
                                case["repeat_owner"], _REPEAT_OWNER_SUMMARY, True
                            )
                        )
                else:
                    require(
                        _checks_match(
                            case["session_restore"], _SESSION_RESTORE_SUMMARY, True
                        )
                    )


def require_pass_result(report, expected_runner, manager_checks):
    """Validate the sanitized v5 summary, without re-adjudicating live evidence."""
    _require_pass_result(report, expected_runner, manager_checks)


def require_workspace_only_pass_result(
    report, expected_runner, manager_checks, *, profile=WORKSPACE_ONLY_PROFILE
):
    """Validate a reviewed sanitized summary for this explicit profile only."""
    require(
        type(expected_runner) is str and re.fullmatch(r"[a-f0-9]{40}", expected_runner)
    )
    require(type(profile) is str and profile in WORKSPACE_ONLY_FORMATS)
    _require_pass_result(report, expected_runner, manager_checks, profile=profile)
    source = report["source"]
    _require_workspace_only_source(source)
    artifacts = report["artifacts"]
    require(
        type(artifacts) is dict
        and artifacts.keys()
        == {"commit", "release_channel", "wheel_sha256", "sdist_sha256"}
        and artifacts["commit"] == source["commit"]
        and artifacts["release_channel"] == source["release_channel"]
        and _sha(artifacts["wheel_sha256"])
        and _sha(artifacts["sdist_sha256"])
    )


def _require_pass_result(report, expected_runner, manager_checks, *, profile=None):
    final_format = (
        WORKSPACE_ONLY_FORMATS[profile]["result"] if profile else FINAL_FORMAT
    )
    profile_fields = {"profile": profile} if profile else {}
    require(
        type(report) is dict
        and report.keys() == _FINAL_FIELDS | profile_fields.keys()
        and all(report[key] == value for key, value in profile_fields.items())
        and report["format"] == final_format
        and report["verdict"] == "PASS"
        and report["external_acceptance_established"] is True
        and type(report["exercise_exit"]) is int
        and report["exercise_exit"] == 0
        and report["exercise_cancelled"] is False
        and _sha(admission := report["admission_sha256"])
    )
    runner, checks, security = report["runner"], report["checks"], report["security"]
    require(
        type(runner) is dict
        and runner.keys() == {"commit", "sha256"}
        and runner["commit"] == expected_runner
    )
    _digests(runner["sha256"], _FINAL_RUNNER_PINS)
    require(
        type(checks) is dict
        and checks.keys() == _FINAL_PASS_CHECKS | {"source_regressions"}
        and all(checks[name] == "passed" for name in _FINAL_PASS_CHECKS)
        and type(counts := checks["source_regressions"]) is dict
        and counts.keys() == {"ran", "skipped"}
        and all(type(count) is int for count in counts.values())
        and 0 <= counts["skipped"] < counts["ran"] <= 100_000
    )
    require(
        type(security) is dict
        and security.keys() == {"manifest_sha256", "policy"}
        and _sha(security["manifest_sha256"])
        and _checks_match(security["policy"], _FINAL_SECURITY_REPORTS, "passed")
    )
    _require_pass_observations(
        report["observations"], admission, manager_checks, profile=profile
    )
