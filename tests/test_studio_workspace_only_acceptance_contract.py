"""Pure evidence-shape tests; do not make or retain any live observations."""

import copy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_studio_external_acceptance_contract import _ADMISSION, report, sha

from tools import check_studio_manager_browser_acceptance as oracle
from tools import exercise_studio_installed_podman as exercise
from tools import run_studio_external_acceptance as runner
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import case_worker_coordination as workers


_PROFILE = contract.WORKSPACE_ONLY_PROFILE
_V2_PROFILE = contract.WORKSPACE_ONLY_V2_PROFILE
_V2_BRAVE_PROFILE = contract.WORKSPACE_ONLY_V2_BRAVE_PROFILE
_ADMISSION_SHA = sha("synthetic admission")
_RUNNER = "b" * 40


def admission(profile=_PROFILE):
    active_browsers = contract.profile_browsers(profile)
    source = {
        **_ADMISSION["source"],
        "version": "1.9.123.dev0+g2222222",
        "release_channel": "devel",
        "dirty": False,
    }
    receipt = {
        "format": contract.WORKSPACE_ONLY_FORMATS[profile]["handoff"],
        "profile": profile,
        "scope": "admission-only",
        "external_acceptance_established": False,
        "source": source,
        "runner": {
            "commit": _RUNNER,
            "sha256": {key: sha(key) for key in contract._FINAL_RUNNER_PINS},
        },
        **{key: sha(key) for key in contract._HANDOFF_HASHES},
        **{key: {"synthetic": sha(key)} for key in contract._HANDOFF_PIN_TABLES},
        "browser_order": list(active_browsers),
        "browsers": {
            key: {**_ADMISSION["browsers"][key], "executable_sha256": sha(key)}
            for key in active_browsers
        },
    }
    if profile in contract.WORKSPACE_ONLY_V2_PROFILES:
        receipt[contract.VIEWPORT_DEPENDENCY_PINS] = {
            f"{name}/__init__.py": sha(name) for name in contract.VIEWPORT_DEPENDENCIES
        }
        receipt[contract.PREFLIGHT_IMAGE_PIN] = sha("synthetic preflight image")
    return receipt


def synthetic_records(handoff):
    profile = handoff["profile"]
    is_v2 = profile in contract.WORKSPACE_ONLY_V2_PROFILES
    cases = contract._CASES_BY_PROFILE[profile]
    manager_checks = (
        oracle.WORKSPACE_ONLY_V2_CHECKS if is_v2 else oracle.WORKSPACE_ONLY_CHECKS
    )
    evidence = report()
    evidence["cases"] = [case for case in evidence["cases"] if case["name"] in cases]
    evidence.update(
        format=contract.WORKSPACE_ONLY_FORMATS[profile]["observations"],
        profile=profile,
        admission_sha256=_ADMISSION_SHA,
    )
    for (name, (checks, exits, _)), case in zip(
        cases.items(), evidence["cases"], strict=True
    ):
        case["checks"] = dict.fromkeys(checks, True)
        if "manager" not in case:
            continue
        case["owner_exits"] = exits.copy()
        fixture = case["manager"]["fixture"]
        fixture.update(
            project_sha256=sha(f"{name} project"),
            home_sha256=sha(f"{name} home"),
            launcher_sha256=handoff["launcher_sha256"],
            native_sha256=handoff["native_sha256"],
        )
        case["manager"]["observation"] = {
            "profile": profile,
            "binding": fixture.copy(),
            "checks": dict.fromkeys(manager_checks, "VERIFIED"),
        }
        turns = [send["native"] for send in case["send_attempts"].values()]
        primary = contract.workspace_only_turns_digest(turns[:2])
        case["history"] = {
            "primary_stopped_turns_sha256": primary,
            "host_mirror": dict.fromkeys(("before", *exits), sha(f"{name} mirror")),
        }
        if name == "brave":
            case["history"].update(
                repeat_before_send_turns_sha256=primary,
                repeat_stopped_turns_sha256=contract.workspace_only_turns_digest(turns),
            )
        scope = contract.workspace_only_scope_digest(fixture)
        if is_v2:
            snapshot = {
                "scope_sha256": scope,
                "workspace_state_sha256": sha(f"{name} workspace state"),
                "host_mirror_sha256": case["history"]["host_mirror"]["before"],
            }
            case["deferred_session_merge"] = {
                "stale_proposal_refused_before_dispatch": True,
                "forged_proposal_refused_before_dispatch": True,
                **{
                    key: snapshot.copy()
                    for key in ("before", "after_stale", "after_forged")
                },
            }
            if name == "brave":
                case["repeat_owner"] = {
                    "primary_reaped_owner_sha256": sha("primary owner"),
                    "repeat_started_owner_sha256": sha("repeat owner"),
                    "repeat_reaped_owner_sha256": sha("repeat owner"),
                    "repeat_scope_sha256": scope,
                    "primary_stop_receipt_sha256": sha("primary exact stop"),
                    "repeat_verified_prior_stop_receipt_sha256": sha(
                        "primary exact stop"
                    ),
                }
            continue
        case["session_restore"] = {
            "original_stop_receipt_sha256": sha(f"{name} stop receipt"),
            "restore_admitted_stop_receipt_sha256": sha(f"{name} stop receipt"),
            "stopped_before_scope_sha256": scope,
            "stopped_after_scope_sha256": scope,
            "existing_history_before_sha256": sha(f"{name} retained history"),
            "existing_history_after_sha256": sha(f"{name} retained history"),
            "reviewed_tree_sha256": sha(f"{name} reviewed fresh tree"),
            "restored_tree_sha256": sha(f"{name} reviewed fresh tree"),
        }
    return evidence


class WorkspaceOnlyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.admission = admission()
        self.evidence = synthetic_records(self.admission)

    def validate(self, evidence):
        return contract.workspace_only_observations(
            json.dumps(evidence).encode(), self.admission, _ADMISSION_SHA, oracle
        )

    def test_dependency_pins_are_required_and_closed_only_for_v2(self):
        key = contract.VIEWPORT_DEPENDENCY_PINS
        revised = admission(_V2_PROFILE)
        contract.require_workspace_only_handoff(revised, profile=_V2_PROFILE)
        for pins in (
            {},
            {**revised[key], "textual/__init__.py": sha("outside closure")},
        ):
            with self.assertRaises(ValueError):
                contract.require_workspace_only_handoff(
                    {**revised, key: pins}, profile=_V2_PROFILE
                )
        del revised[key]
        with self.assertRaises(ValueError):
            contract.require_workspace_only_handoff(revised, profile=_V2_PROFILE)
        with self.assertRaises(ValueError):
            contract.require_workspace_only_handoff(
                {**self.admission, key: {}}, profile=_PROFILE
            )

    def test_preflight_archive_pin_is_distinct_and_required_only_for_v2(self):
        key = contract.PREFLIGHT_IMAGE_PIN
        revised = admission(_V2_PROFILE)
        contract.require_workspace_only_handoff(revised, profile=_V2_PROFILE)
        for invalid in (
            {name: value for name, value in revised.items() if name != key},
            {**revised, key: "missing"},
            {**revised, key: revised["image_archive_sha256"]},
        ):
            with self.assertRaises(ValueError):
                contract.require_workspace_only_handoff(invalid, profile=_V2_PROFILE)
        with self.assertRaises(ValueError):
            contract.require_workspace_only_handoff(
                {**self.admission, key: revised[key]}, profile=_PROFILE
            )

    def test_tracked_profile_selects_the_only_admissible_handoff(self):
        legacy = self.admission.copy()
        del legacy["profile"]
        legacy["format"] = runner._FORMAT
        handoffs = {
            None: legacy,
            _PROFILE: self.admission,
            _V2_PROFILE: admission(_V2_PROFILE),
        }
        hashes = {
            "--expect-" + name: self.admission[key]
            for name, key in (
                ("exercise-sha256", "exercise_sha256"),
                ("manager-oracle-sha256", "manager_oracle_sha256"),
                ("image-sha256", "image_archive_sha256"),
                ("wheel-sha256", "wheel_sha256"),
                ("sdist-sha256", "sdist_sha256"),
                ("test-deps-sha256", "test_deps_sha256"),
                ("security-sha256", "security_sha256"),
            )
        }
        hashes["--expect-runner-commit"] = _RUNNER
        pins = self.admission["runner"]["sha256"]
        batch = Path("/example/batch")
        args = SimpleNamespace(
            admission=object(), batch=batch, preflight_image_archive=None
        )

        def tracked(
            marker, *, select=runner.source_profile, entry=b"100644 blob synthetic\n"
        ):
            output = {
                "ls-tree": entry,
                "cat-file": f"{len(marker)}\n".encode("ascii"),
                "show": marker,
            }
            return select(lambda command, *_: output[command], contract)

        with patch.object(exercise, "private"):
            for expected, marker in (
                (None, "studio-v1"),
                (_PROFILE, _PROFILE),
                (_V2_PROFILE, _V2_PROFILE),
            ):
                selected = tracked((marker + "\n").encode("ascii"))
                self.assertEqual(selected, expected)
                options = hashes.copy()
                args.preflight_image_archive = None
                if expected == _V2_PROFILE:
                    options["--preflight-image-archive"] = "/example/node-stage.tar"
                    options["--expect-preflight-image-sha256"] = handoffs[expected][
                        contract.PREFLIGHT_IMAGE_PIN
                    ]
                    args.preflight_image_archive = (
                        batch / "inputs/preflight-image.archive"
                    )
                for actual, receipt in handoffs.items():
                    # Preserve the expected runner/exercise pins in every variant.
                    with patch.object(
                        runner, "checked_json", return_value=(_ADMISSION_SHA, receipt)
                    ):
                        if actual != selected:
                            with self.assertRaises(ValueError):
                                exercise.admission(
                                    args,
                                    runner,
                                    contract,
                                    options,
                                    pins,
                                    profile=selected,
                                )
                        else:
                            self.assertEqual(
                                exercise.admission(
                                    args,
                                    runner,
                                    contract,
                                    options,
                                    pins,
                                    profile=selected,
                                ),
                                (_ADMISSION_SHA, receipt),
                            )
                            if selected == _V2_PROFILE:
                                option = "--allow-operator-original-send"
                                with patch.object(
                                    runner,
                                    "checked_json",
                                    return_value=(
                                        _ADMISSION_SHA,
                                        {
                                            **receipt,
                                            contract.OPERATOR_ORIGINAL_POLICY: True,
                                        },
                                    ),
                                ):
                                    with self.assertRaises(ValueError):
                                        exercise.admission(
                                            args,
                                            runner,
                                            contract,
                                            options,
                                            pins,
                                            profile=selected,
                                        )
                                    exercise.admission(
                                        args,
                                        runner,
                                        contract,
                                        {**options, option: True},
                                        pins,
                                        profile=selected,
                                    )
                                with self.assertRaises(ValueError):
                                    exercise.admission(
                                        args,
                                        runner,
                                        contract,
                                        {**options, option: True},
                                        pins,
                                        profile=selected,
                                    )
                                bad_options = {
                                    **options,
                                    "--expect-preflight-image-sha256": sha(
                                        "different archive"
                                    ),
                                }
                                with self.assertRaises(ValueError):
                                    exercise.admission(
                                        args,
                                        runner,
                                        contract,
                                        bad_options,
                                        pins,
                                        profile=selected,
                                    )
                                with (
                                    patch.object(
                                        args,
                                        "preflight_image_archive",
                                        batch / "inputs/image.archive",
                                    ),
                                    self.assertRaises(ValueError),
                                ):
                                    exercise.admission(
                                        args,
                                        runner,
                                        contract,
                                        options,
                                        pins,
                                        profile=selected,
                                    )
        self.assertIsNone(tracked(b"ignored", entry=b""))
        for marker in (b"studio-v2\n", _V2_PROFILE.encode("ascii"), b""):
            with self.subTest(marker=marker), self.assertRaises(runner.Refused):
                tracked(marker)
        self.assertTrue(
            tracked(
                (_PROFILE + "\n").encode("ascii"), select=runner.source_workspace_only
            )
        )
        self.assertFalse(tracked(b"studio-v1\n", select=runner.source_workspace_only))
        with self.assertRaises(runner.Refused):
            tracked(
                (_V2_PROFILE + "\n").encode("ascii"),
                select=runner.source_workspace_only,
            )

    def test_exact_order_requests_and_sanitized_subproofs(self):
        result, complete = self.validate(self.evidence)
        self.assertTrue(complete)
        self.assertEqual(
            [row["name"] for row in result["cases"]],
            ["brave", "firefox", "conversion-decline", "conversion-approve"],
        )
        self.assertEqual(
            [row["provider_requests"] for row in result["cases"]], [3, 2, 0, 0]
        )
        for raw, sanitized in zip(self.evidence["cases"][:2], result["cases"][:2]):
            self.assertTrue(all(sanitized["history"].values()))
            self.assertTrue(all(sanitized["session_restore"].values()))
            text = json.dumps(sanitized)
            for witness in (
                raw["session_restore"]["original_stop_receipt_sha256"],
                raw["history"]["host_mirror"]["before"],
                raw["history"]["primary_stopped_turns_sha256"],
                raw["manager"]["fixture"]["selected_root"],
            ):
                self.assertNotIn(witness, text)
        for omitted in range(len(self.evidence["cases"])):
            self.assertFalse(
                self.validate(
                    {**self.evidence, "cases": self.evidence["cases"][:omitted]}
                )[1]
            )
        self.evidence["cases"].reverse()
        with self.assertRaises(ValueError):
            self.validate(self.evidence)

    def test_host_mirror_and_independent_native_readbacks_are_required(self):
        for field in (
            "primary_stopped_turns_sha256",
            "repeat_before_send_turns_sha256",
            "repeat_stopped_turns_sha256",
        ):
            for value in (None, sha("different native history")):
                with self.subTest(field=field, value=value):
                    variant = copy.deepcopy(self.evidence)
                    variant["cases"][0]["history"][field] = value
                    incomplete = {**variant, "cases": variant["cases"][:1]}
                    self.assertFalse(self.validate(incomplete)[1])
                    with self.assertRaises(ValueError):
                        self.validate(variant)
        brave = self.evidence["cases"][0]
        brave["history"]["repeat_stopped_turns_sha256"] = brave["history"][
            "primary_stopped_turns_sha256"
        ]
        incomplete = {**self.evidence, "cases": [brave]}
        row = self.validate(incomplete)[0]["cases"][0]
        self.assertIs(row["history"]["repeat_stopped_turns_match"], False)
        brave["history"]["host_mirror"]["session_restore"] = sha("changed host mirror")
        row = self.validate(incomplete)[0]["cases"][0]
        self.assertIs(row["history"]["host_mirror_unchanged"], False)

    def test_stop_first_restore_cannot_be_substituted(self):
        for key in (
            "restore_admitted_stop_receipt_sha256",
            "stopped_before_scope_sha256",
            "stopped_after_scope_sha256",
            "existing_history_after_sha256",
            "restored_tree_sha256",
        ):
            with self.subTest(key=key):
                variant = copy.deepcopy(self.evidence)
                case = variant["cases"][0]
                case["session_restore"][key] = sha("wrong restore observation")
                self.assertFalse(self.validate({**variant, "cases": [case]})[1])
                with self.assertRaises(ValueError):
                    self.validate(variant)
        first = self.evidence["cases"][0]
        first["owner_exits"].pop("session_restore")
        self.assertEqual(first["owner_exits"]["restore"], 0)
        self.assertFalse(self.validate({**self.evidence, "cases": [first]})[1])

    def test_deferred_no_effect_and_distinct_archive_proofs(self):
        first = self.evidence["cases"][0]
        manager = first["manager"]
        checks = manager["observation"]["checks"]
        for check in (
            "terminal-live-detach-reattach-no-effect",
            "sessions-tree-delete-no-effect",
            "storage-removal-no-effect",
            "session-restore-original-stopped-before-write",
            "session-restore-checked-fresh-tree-before-reopen",
            "session-restore-fresh-ids-and-privileges-cleared",
            "session-restore-verified-writer-result",
            "session-restore-original-tab-result",
            "session-restore-result-receiver-retirement",
            "session-restore-writer-cleanup",
        ):
            with self.subTest(check=check):
                checks[check] = "NOT_RUN"
                self.assertFalse(self.validate({**self.evidence, "cases": [first]})[1])
                with self.assertRaises(ValueError):
                    self.validate(self.evidence)
                del checks[check]
                with self.assertRaises(ValueError):
                    oracle.workspace_only_gaps(
                        manager["fixture"], manager["observation"]
                    )
                checks[check] = "VERIFIED"
        for legacy in (
            "terminal-exact-detach-reattach",
            "sessions-safe-tree-delete",
            "storage-removal",
        ):
            with self.subTest(legacy=legacy):
                checks[legacy] = "VERIFIED"
                with self.assertRaises(ValueError):
                    oracle.workspace_only_gaps(
                        manager["fixture"], manager["observation"]
                    )
                del checks[legacy]

    def test_legacy_and_new_handoffs_and_observations_cannot_mix(self):
        existing = report()
        with self.assertRaises(ValueError):
            self.validate(existing)
        with self.assertRaises(ValueError):
            contract.workspace_only_observations(
                json.dumps(self.evidence).encode(), _ADMISSION, _ADMISSION_SHA, oracle
            )
        with self.assertRaises(ValueError):
            contract.observations(
                json.dumps(existing).encode(), self.admission, _ADMISSION_SHA, oracle
            )
        manager = self.evidence["cases"][0]["manager"]
        with self.assertRaises(ValueError):
            oracle.gaps(manager["fixture"], manager["observation"])
        for key in ("profile", "format", "scope", "external_acceptance_established"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                contract.require_workspace_only_handoff({**self.admission, key: None})
        with self.assertRaises(ValueError):
            contract.require_workspace_only_handoff(
                {**self.admission, "allow_operator_send_fallback": True}
            )
        variant = copy.deepcopy(self.evidence)
        variant["cases"][0]["send_attempts"]["primary"]["gesture"].update(
            source="operator-observed",
            fallback_reason="delivery-protocol-unsupported",
        )
        with self.assertRaises(ValueError):
            self.validate(variant)
        self.evidence["admission_sha256"] = sha("stale admission")
        with self.assertRaises(ValueError):
            self.validate(self.evidence)

    def test_final_summary_has_no_legacy_publication_authority(self):
        summary, _ = self.validate(self.evidence)
        result = {
            "format": contract.WORKSPACE_ONLY_FINAL_FORMAT,
            "profile": _PROFILE,
            "verdict": "PASS",
            "external_acceptance_established": True,
            "exercise_exit": 0,
            "exercise_cancelled": False,
            "admission_sha256": _ADMISSION_SHA,
            "source": self.admission["source"],
            "runner": self.admission["runner"],
            "artifacts": {
                key: self.admission["source"][key]
                for key in ("commit", "release_channel")
            }
            | {key: self.admission[key] for key in ("wheel_sha256", "sdist_sha256")},
            "checks": dict.fromkeys(contract._FINAL_PASS_CHECKS, "passed")
            | {"source_regressions": {"ran": 20, "skipped": 1}},
            "security": {
                "manifest_sha256": self.admission["security_sha256"],
                "policy": dict.fromkeys(contract._FINAL_SECURITY_REPORTS, "passed"),
            },
            "observations": summary,
        }

        def verify(candidate):
            contract.require_workspace_only_pass_result(
                candidate, _RUNNER, oracle.WORKSPACE_ONLY_CHECKS
            )

        verify(result)
        with self.assertRaises(ValueError):
            contract.require_pass_result(result, _RUNNER, oracle.CHECKS)
        with self.assertRaises(ValueError):
            verify({**result, "format": contract.FINAL_FORMAT})
        with self.assertRaises(ValueError):
            verify(
                {**result, "observations": {**summary, "format": contract.LIVE_FORMAT}}
            )
        result["artifacts"]["release_channel"] = "stable"
        with self.assertRaises(ValueError):
            verify(result)
        result["artifacts"]["release_channel"] = "devel"
        summary["cases"][0]["session_restore"]["fresh_tree_matches_review"] = 1
        with self.assertRaises(ValueError):
            verify(result)


class OrderedWorkerObservationsTests(unittest.TestCase):
    def setUp(self):
        self.admission = admission(_V2_PROFILE)
        self.record = synthetic_records(self.admission)
        self.admissions = []
        self.reports = []
        self.stores = {}
        self.launchers = {}
        for case in copy.deepcopy(self.record["cases"]):
            name = case["name"]
            launcher = self.launchers[name] = sha(f"{name} installed launcher")
            self.stores[name] = case["store_sha256"]
            self.admissions.append({**self.admission, "launcher_sha256": launcher})
            if "manager" in case:
                manager = case["manager"]
                manager["fixture"]["launcher_sha256"] = launcher
                manager["observation"]["binding"]["launcher_sha256"] = launcher
            self.reports.append({**self.record, "cases": [case]})

    def coordinator(
        self,
        *,
        count=4,
        operator=None,
        input_changes=None,
        digest_only=False,
        approval_fault=None,
    ):
        inputs = workers.BatchInputs(
            source_commit=self.admission["source"]["commit"],
            runner_commit=_RUNNER,
            worker_sha256=sha("worker"),
            **{
                key: self.admission[key]
                for key in (
                    "exercise_sha256",
                    "wheel_sha256",
                    "sdist_sha256",
                    "native_sha256",
                    "podman_executable_sha256",
                    "image_archive_sha256",
                    "preflight_image_archive_sha256",
                )
            },
        )
        if input_changes is not None:
            inputs = replace(inputs, **input_changes)
        boot = workers._read_boot_id()
        plan = []
        snapshots = []
        results = []
        for index, (name, handoff, report) in enumerate(
            zip(self.stores, self.admissions, self.reports, strict=True)
        ):
            account = 61001 + index % 2
            handoff_bytes = json.dumps(handoff).encode()
            handoff_sha = sha256(handoff_bytes).hexdigest()
            data = json.dumps({**report, "admission_sha256": handoff_sha}).encode()
            snapshots.append((handoff_bytes, data))
            plan.append(
                workers.CaseBinding(
                    name,
                    account,
                    account,
                    handoff_sha,
                    self.launchers[name],
                    None if digest_only else self.stores[name],
                )
            )
            stock = workers._StockIdentity(
                boot, tuple((1, index * 6 + inode) for inode in range(1, 7))
            )
            results.append(
                workers._Observation(
                    sha256(data).hexdigest(),
                    self.stores[name],
                    self.record["podman_version"],
                    0,
                    0,
                    False,
                    stock,
                    None
                    if operator is None
                    else operator(handoff_sha, report["cases"][0]),
                )
            )
        coordinator = workers.OrderedCaseWorkers(
            inputs, tuple(plan), boot=boot, deadline=monotonic() + 10
        )
        replies = (
            results
            if digest_only
            else [
                (result, data)
                for result, (_, data) in zip(results, snapshots, strict=True)
            ]
        )
        with patch.object(workers, "_exchange", side_effect=replies):
            for result, case, (handoff, _) in zip(
                results[:count], plan[:count], snapshots[:count], strict=True
            ):
                if digest_only:
                    coordinator.accept_next(None)
                else:

                    def accept(**extra):
                        return coordinator.accept_next(
                            None,
                            snapshot_required=True,
                            expected_stock=result.stock,
                            expected_store_sha256=result.store_sha256,
                            admission_bytes=handoff,
                            **extra,
                        )

                    if case.name != "conversion-approve":
                        accept()
                        continue

                    class Completed:
                        def __init__(self, ordered_result, cutoff_ns):
                            self.ordered_result = ordered_result
                            self.cutoff_ns = cutoff_ns

                    def dispatch(receive):
                        cutoff = monotonic_ns() + 1_000_000_000
                        staged = receive(None, cutoff)
                        self.assertEqual(len(coordinator._receipts), 3)
                        with self.assertRaises(workers.CaseWorkerRefused):
                            coordinator.observed_prefix()
                        with self.assertRaises(workers.CaseWorkerRefused):
                            coordinator.accept_next(None)
                        if approval_fault == "provisional":
                            return staged
                        if approval_fault == "cutoff":
                            return Completed(staged, cutoff + 1)
                        return Completed(staged, cutoff)

                    if approval_fault == "expired":
                        with patch.object(
                            workers, "monotonic_ns", side_effect=(0, 2**63)
                        ):
                            accept(
                                approval_dispatch=dispatch,
                                approval_completion=Completed,
                            )
                    else:
                        accept(
                            approval_dispatch=dispatch, approval_completion=Completed
                        )
        return (coordinator,)

    def test_provisional_approval_cannot_publish_a_prefix(self):
        for fault in ("provisional", "cutoff", "expired"):
            with (
                self.subTest(fault=fault),
                self.assertRaises(workers.CaseWorkerRefused),
            ):
                self.coordinator(approval_fault=fault)

    def intake(self, coordinator):
        return contract.workspace_only_v2_worker_observations(
            coordinator, oracle, coordination=workers
        )

    def test_completed_coordinator_binds_and_adjudicates_exact_case_bytes(self):
        (coordinator,) = self.coordinator()
        pairs = self.intake(coordinator)
        expected, complete = contract.workspace_only_observations(
            json.dumps(self.record).encode(),
            self.admission,
            _ADMISSION_SHA,
            oracle,
            profile=_V2_PROFILE,
        )
        self.assertTrue(complete)
        self.assertEqual(
            pairs, tuple(zip(coordinator.complete_receipts(), expected["cases"]))
        )
        self.assertEqual(
            contract.workspace_only_v2_worker_summary(
                coordinator,
                self.admission,
                _ADMISSION_SHA,
                oracle,
                coordination=workers,
            ),
            expected,
        )
        with self.assertRaises(ValueError):
            contract.workspace_only_v2_worker_summary(
                coordinator,
                {**self.admission, contract.OPERATOR_ORIGINAL_POLICY: True},
                _ADMISSION_SHA,
                oracle,
                coordination=workers,
            )
        with self.assertRaises(ValueError):
            self.intake(coordinator.complete_receipts())
        with self.assertRaises(workers.CaseWorkerRefused):
            self.intake(*self.coordinator(count=3))
        with self.assertRaises(workers.CaseWorkerRefused):
            self.intake(*self.coordinator(digest_only=True))

    def test_dispatch_requires_current_case_custody_before_advancing(self):
        def verify(count):
            contract.require_workspace_only_v2_worker_prefix(
                *self.coordinator(count=count),
                oracle,
                coordination=workers,
                batch_admission=self.admission,
            )

        verify(1)
        report = self.reports[0]
        case = report["cases"][0]
        for subject, key, change in (
            (case["checks"], "private_store_custody_confirmed", False),
            (case["send_attempts"]["primary"]["views"], "chat", None),
            (case, "manager", None),
            (case, "repeat_owner", None),
            (case, "deferred_session_merge", None),
            (case, "name", "firefox"),
        ):
            with self.subTest(key=key):
                original = subject[key]
                subject[key] = change
                with self.assertRaises(ValueError):
                    verify(1)
                subject[key] = original
        report["verdict"] = "PASS"
        with self.assertRaises(ValueError):
            verify(1)

    def test_ordinary_invocation_cannot_enter_privileged_guest_dispatch(self):
        with (
            patch.object(runner, "_require_guest") as guest,
            self.assertRaises(runner.Refused),
        ):
            runner._run_workspace_only_v2_cases(
                (None, None, None, None), self.admission, monotonic() + 1
            )
        guest.assert_not_called()

    def test_approval_record_must_match_the_reserved_account_and_artifacts(self):
        keys = (
            "image_archive_sha256",
            "preflight_image_archive_sha256",
            "native_sha256",
        )
        reviewed = SimpleNamespace(
            uid=1001,
            gid=1001,
            artifact_digests=tuple(self.admission[key] for key in keys),
        )
        bound = SimpleNamespace(inputs=reviewed)
        case = SimpleNamespace(name="conversion-approve", uid=1001, gid=1001)
        runner._approval_matches_case(bound, case, self.admission)
        for key in keys:
            with self.subTest(key=key), self.assertRaises(runner.Refused):
                runner._approval_matches_case(
                    bound, case, {**self.admission, key: "0" * 64}
                )
        for key, value in (
            ("name", "conversion-decline"),
            ("uid", 1002),
            ("gid", 1002),
        ):
            with self.subTest(key=key), self.assertRaises(runner.Refused):
                runner._approval_matches_case(
                    bound, SimpleNamespace(**{**vars(case), key: value}), self.admission
                )

    def test_digest_match_does_not_replace_case_or_admission_bindings(self):
        case = self.reports[1]["cases"][0]
        for row, key, wrong in (
            (case, "name", "brave"),
            (case, "store_sha256", sha("different store")),
            (self.reports[1], "podman_version", "6.2.0"),
            (self.admissions[1], "launcher_sha256", self.launchers["brave"]),
            (self.admissions[1], "wheel_sha256", sha("different wheel")),
        ):
            original = row[key]
            with self.subTest(key=key):
                row[key] = wrong
                with self.assertRaises(ValueError):
                    self.intake(*self.coordinator())
                row[key] = original

    def test_matching_case_admissions_cannot_replace_common_dispatch_pins(self):
        for changes in (
            {"source_commit": "e" * 40},
            {"runner_commit": "e" * 40},
            {"native_sha256": sha("different installed native")},
            {
                "preflight_image_archive_sha256": sha(
                    "different approved preflight image"
                )
            },
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.intake(*self.coordinator(input_changes=changes))

    def test_cross_worker_reuse_is_refused_even_when_bound_to_receipts(self):
        brave, firefox = (row["cases"][0] for row in self.reports[:2])
        first, second = (row["send_attempts"]["primary"] for row in (brave, firefox))
        for key in ("provider_receipt_sha256", "target_sha256"):
            first_row, second_row = (
                (first["gesture"], second["gesture"])
                if key == "target_sha256"
                else (first, second)
            )
            original = second_row[key]
            with self.subTest(key=key):
                second_row[key] = first_row[key]
                with self.assertRaises(ValueError):
                    self.intake(*self.coordinator())
                with self.assertRaises(ValueError):
                    contract.require_workspace_only_v2_worker_prefix(
                        *self.coordinator(count=2),
                        oracle,
                        coordination=workers,
                        batch_admission=self.admission,
                    )
                second_row[key] = original
        second["native"]["assistant_id_sha256"] = first["native"]["assistant_id_sha256"]
        firefox["history"]["primary_stopped_turns_sha256"] = (
            contract.workspace_only_turns_digest(
                [attempt["native"] for attempt in firefox["send_attempts"].values()]
            )
        )
        with self.assertRaises(ValueError):
            self.intake(*self.coordinator())

    def test_operator_gesture_cannot_be_vouched_for_by_the_observation_digest(self):
        for handoff in self.admissions:
            handoff["allow_operator_original_send"] = True
        original = self.reports[0]["cases"][0]["send_attempts"][
            "primary_original_open_code"
        ]
        original["gesture"].update(
            source="operator-observed", fallback_reason="delivery-witness-unavailable"
        )
        with self.assertRaises(ValueError):
            self.intake(*self.coordinator())

    def test_authenticated_operator_receipt_cannot_replace_visible_original_roles(self):
        role = "primary_original_open_code"
        case = self.reports[0]["cases"][0]
        attempt = case["send_attempts"][role]
        attempt["gesture"].update(
            source="operator-observed", fallback_reason="delivery-witness-unavailable"
        )

        def proof(handoff_sha, row):
            if row["name"] == "brave":
                return contract.operator_send_digest(
                    handoff_sha,
                    row["name"],
                    role,
                    row["store_sha256"],
                    sha(row["manager"]["fixture"]["selected_root"]),
                    attempt,
                )
            return None

        with self.assertRaises(ValueError):
            self.intake(*self.coordinator(operator=proof))
        for handoff in self.admissions:
            handoff["allow_operator_original_send"] = True
        with self.assertRaises(ValueError):
            self.intake(*self.coordinator(operator=lambda sha_, _: sha_))
        (_, row), *_ = self.intake(*self.coordinator(operator=proof))
        self.assertTrue(
            row["send_attempts"][role]["gesture"]["fixture_receipt_matches"]
        )
        attempt["views"]["original_open_code"] = None
        with self.assertRaises(ValueError):
            self.intake(*self.coordinator(operator=proof))


class RevisedWorkspaceOnlyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.handoff = admission(_V2_PROFILE)
        self.evidence = synthetic_records(self.handoff)

    def validate(self, record, *, handoff=None, manager_oracle=oracle, receipts=None):
        return contract.workspace_only_observations(
            json.dumps(record).encode(),
            self.handoff if handoff is None else handoff,
            _ADMISSION_SHA,
            manager_oracle,
            profile=_V2_PROFILE,
            operator_send_receipts=receipts,
        )

    def test_retained_cases_roles_and_sanitized_evidence(self):
        summary, complete = self.validate(self.evidence)
        self.assertTrue(complete)
        self.assertEqual(
            [row["name"] for row in summary["cases"]],
            ["brave", "firefox", "conversion-decline", "conversion-approve"],
        )
        self.assertEqual(
            [row["provider_requests"] for row in summary["cases"]], [3, 2, 0, 0]
        )
        for raw, row in zip(
            self.evidence["cases"][:2], summary["cases"][:2], strict=True
        ):
            self.assertEqual(
                row["owner_exits"].keys(),
                {"primary", "backup", "restore", "session_backup"}
                | ({"repeat"} if row["name"] == "brave" else set()),
            )
            self.assertTrue(all(row["deferred_session_merge"].values()))
            self.assertNotIn("session_restore", row)
            self.assertNotIn(
                raw["deferred_session_merge"]["before"]["workspace_state_sha256"],
                json.dumps(row),
            )
        self.assertTrue(all(summary["cases"][0]["repeat_owner"].values()))
        self.assertNotIn(sha("repeat owner"), json.dumps(summary))
        self.assertNotIn("repeat_owner", summary["cases"][1])

    def test_brave_only_v2_profile_accepts_three_ordered_cases_and_stays_distinct(self):
        handoff = admission(_V2_BRAVE_PROFILE)
        evidence = synthetic_records(handoff)
        summary, complete = contract.workspace_only_observations(
            json.dumps(evidence).encode(),
            handoff,
            _ADMISSION_SHA,
            oracle,
            profile=_V2_BRAVE_PROFILE,
        )
        self.assertTrue(complete)
        self.assertEqual(handoff["browser_order"], ["brave"])
        self.assertEqual(set(handoff["browsers"]), {"brave"})
        self.assertEqual(
            [row["name"] for row in summary["cases"]],
            ["brave", "conversion-decline", "conversion-approve"],
        )
        self.assertEqual(
            [row["provider_requests"] for row in summary["cases"]], [3, 0, 0]
        )
        with self.assertRaises(ValueError):
            contract.workspace_only_observations(
                json.dumps(evidence).encode(),
                handoff,
                _ADMISSION_SHA,
                oracle,
                profile=_V2_PROFILE,
            )

    def test_operator_receipt_is_read_only_evidence_for_the_original_gesture(self):
        role = "primary_original_open_code"
        case = self.evidence["cases"][0]
        attempt = case["send_attempts"][role]
        attempt["gesture"].update(
            source="operator-observed", fallback_reason="delivery-witness-unavailable"
        )
        opt_in = {**self.handoff, "allow_operator_original_send": True}

        def receipt():
            return {
                ("brave", role): contract.operator_send_digest(
                    _ADMISSION_SHA,
                    "brave",
                    role,
                    case["store_sha256"],
                    sha(case["manager"]["fixture"]["selected_root"]),
                    attempt,
                )
            }

        with self.assertRaises(ValueError):
            self.validate(self.evidence, receipts=receipt())
        prefix = {**self.evidence, "cases": self.evidence["cases"][:1]}
        observed, passes = self.validate(prefix, handoff=opt_in)
        self.assertFalse(passes)
        self.assertIsNone(
            observed["cases"][0]["send_attempts"][role]["gesture"][
                "fixture_receipt_matches"
            ]
        )
        proved = receipt()
        observed, passes = self.validate(self.evidence, handoff=opt_in, receipts=proved)
        self.assertTrue(passes)
        self.assertNotIn(proved["brave", role], json.dumps(observed))
        # Final published-shape validation must make the same distinction:
        # only verified v2 Original gestures get the narrow exception.
        attempts = observed["cases"][0]["send_attempts"]
        roles = contract._SEND_ROLES["brave"]
        contract._require_pass_sends(attempts, roles, profile=_V2_PROFILE)
        with self.assertRaises(ValueError):
            contract._require_pass_sends(attempts, roles, profile=_PROFILE)
        for change in ("missing-receipt", "missing-visible-original", "chat"):
            variant = copy.deepcopy(attempts)
            if change == "missing-receipt":
                variant[role]["gesture"]["fixture_receipt_matches"] = None
            elif change == "missing-visible-original":
                variant[role]["views"]["original_open_code"] = False
            else:
                variant["primary"]["gesture"] = variant[role]["gesture"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                contract._require_pass_sends(variant, roles, profile=_V2_PROFILE)
        with self.assertRaises(ValueError):
            self.validate(
                self.evidence,
                handoff=opt_in,
                receipts={("brave", "primary"): proved["brave", role]},
            )
        attempt["views"]["original_open_code"] = None
        observed, passes = self.validate(prefix, handoff=opt_in, receipts=receipt())
        self.assertFalse(passes)
        self.assertTrue(
            observed["cases"][0]["send_attempts"][role]["gesture"][
                "fixture_receipt_matches"
            ]
        )

    def test_first_native_terminal_review_is_required(self):
        checks = self.evidence["cases"][0]["manager"]["observation"]["checks"]
        del checks["terminal-first-native-creation-reviewed"]
        with self.assertRaises(ValueError):
            self.validate(self.evidence)

    def test_network_boundary_requires_positive_evidence_in_each_case(self):
        for index, name, check in (
            (0, "brave", "browser_case_loopback_only"),
            (1, "firefox", "browser_case_loopback_only"),
            (2, "conversion-decline", "conversion_decline_no_external_egress"),
            (3, "conversion-approve", "conversion_preflight_official_registry_only"),
            (3, "conversion-approve", "conversion_egress_revoked_after_preflight"),
        ):
            with self.subTest(case=name, check=check):
                partial = copy.deepcopy(self.evidence)
                partial["cases"] = partial["cases"][: index + 1]
                case = partial["cases"][-1]
                self.assertEqual(case["name"], name)
                del case["checks"][check]
                with self.assertRaises(ValueError):
                    self.validate(partial)
                case["checks"][check] = False
                _, complete = self.validate(partial)
                self.assertFalse(complete)
                if index + 1 < len(self.evidence["cases"]):
                    partial["cases"].extend(self.evidence["cases"][index + 1 :])
                    with self.assertRaises(ValueError):
                        self.validate(partial)

    def test_terminal_exit_no_force_stop_and_durable_release_are_distinct(self):
        for index in (0, 1):
            for check in (
                "terminal_original_shell_exit_and_reap",
                "terminal_original_daemon_reaped_after_owner_eof",
                "original_container_stopped_without_force",
                "durable_workspace_release_verified",
            ):
                with self.subTest(case=index, check=check):
                    partial = copy.deepcopy(self.evidence)
                    partial["cases"] = partial["cases"][: index + 1]
                    checks = partial["cases"][-1]["checks"]
                    del checks[check]
                    with self.assertRaises(ValueError):
                        self.validate(partial)
                    checks[check] = None
                    self.assertFalse(self.validate(partial)[1])

    def test_merge_requires_no_route_capability_and_both_preserving_refusals(self):
        for path, replacement in (
            (
                ("manager", "observation", "checks", "session-merge-route-not-offered"),
                "FAILED",
            ),
            (
                (
                    "manager",
                    "observation",
                    "checks",
                    "session-merge-capability-not-offered",
                ),
                "NOT_RUN",
            ),
            (
                ("manager", "observation", "checks", "restore-fresh-destination"),
                "FAILED",
            ),
            (
                (
                    "manager",
                    "observation",
                    "checks",
                    "restore-recovered-workspace-history",
                ),
                "NOT_RUN",
            ),
            (("checks", "studio_no_host_history_mirror_access"), False),
            (
                ("deferred_session_merge", "stale_proposal_refused_before_dispatch"),
                False,
            ),
            (
                ("deferred_session_merge", "forged_proposal_refused_before_dispatch"),
                None,
            ),
            (
                ("deferred_session_merge", "after_stale", "workspace_state_sha256"),
                sha("temporary mutation"),
            ),
            (
                ("deferred_session_merge", "after_forged", "scope_sha256"),
                sha("different workspace"),
            ),
            (
                ("deferred_session_merge", "after_forged", "host_mirror_sha256"),
                sha("different mirror"),
            ),
            (("history", "host_mirror", "before"), sha("unrelated mirror")),
        ):
            with self.subTest(path=path):
                variant = copy.deepcopy(self.evidence)
                target = variant["cases"][0]
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = replacement
                self.assertFalse(
                    self.validate({**variant, "cases": variant["cases"][:1]})[1]
                )
                with self.assertRaises(ValueError):
                    self.validate(variant)

    def test_brave_requires_independently_reaped_later_owner_of_same_workspace(self):
        row = self.evidence["cases"][0]
        proof = row["repeat_owner"]
        same_owner = proof["primary_reaped_owner_sha256"]
        for check, evidence in (
            (
                "fresh_owner",
                {
                    "repeat_started_owner_sha256": same_owner,
                    "repeat_reaped_owner_sha256": same_owner,
                },
            ),
            ("repeat_owner_reaped", {"repeat_reaped_owner_sha256": None}),
            (
                "same_workspace_scope",
                {"repeat_scope_sha256": sha("replacement workspace")},
            ),
            (
                "admitted_after_verified_original_stop",
                {"repeat_verified_prior_stop_receipt_sha256": sha("stale stop")},
            ),
        ):
            with self.subTest(check=check):
                case = {**row, "repeat_owner": {**proof, **evidence}}
                result, complete = self.validate({**self.evidence, "cases": [case]})
                self.assertFalse(complete)
                self.assertEqual(
                    [
                        key
                        for key, value in result["cases"][0]["repeat_owner"].items()
                        if value is not True
                    ],
                    [check],
                )

    def test_profiles_cannot_relabel_or_reuse_an_old_oracle(self):
        older_handoff = admission()
        older = synthetic_records(older_handoff)
        with self.assertRaises(ValueError):
            self.validate(self.evidence, handoff=older_handoff)
        with self.assertRaises(ValueError):
            self.validate(
                {**older, "profile": _V2_PROFILE, "format": self.evidence["format"]}
            )
        v1_oracle = SimpleNamespace(
            WORKSPACE_ONLY_PROFILE=_PROFILE,
            WORKSPACE_ONLY_CHECKS=oracle.WORKSPACE_ONLY_CHECKS,
            workspace_only_gaps=oracle.workspace_only_gaps,
        )
        with self.assertRaises(ValueError):
            self.validate(self.evidence, manager_oracle=v1_oracle)
        first = self.evidence["cases"][0]
        first["owner_exits"]["session_restore"] = 0
        with self.assertRaises(ValueError):
            self.validate(self.evidence)
        del first["owner_exits"]["session_restore"]
        first["deferred_session_merge"]["stale_proposal_refused_before_dispatch"] = 1
        with self.assertRaises(ValueError):
            self.validate(self.evidence)

    def test_unavailable_exercise_records_only_closed_empty_refusal(self):
        batch = Path("/synthetic-private-batch")
        reports = {}
        handoff = SimpleNamespace(
            args=SimpleNamespace(admission=batch / "admission.json", batch=batch),
            runner=SimpleNamespace(
                _ADMISSION_MAX=runner._ADMISSION_MAX,
                read_pin=lambda *_args, **_kwargs: None,
                new_json=lambda path, value: reports.update({path.name: value}),
            ),
            profile=_V2_PROFILE,
            parent=100,
            mount="synthetic mount",
        )
        with self.assertRaises(exercise.LiveDriversUnavailable):
            exercise.require_live_drivers(handoff)
        with (
            patch.object(exercise.os, "getppid", return_value=handoff.parent),
            patch.object(exercise.os.path, "lexists", return_value=False),
            patch.object(exercise, "disk_mount", return_value=handoff.mount),
        ):
            exercise.report_refusal(handoff, contract, _ADMISSION_SHA)
        self.assertEqual(
            set(reports), {contract.LIVE_REPORT, "exercise-incomplete.json"}
        )
        refusal = reports["exercise-incomplete.json"]
        self.assertEqual(refusal["profile"], _V2_PROFILE)
        self.assertIn("session-merge-no-effect-trials-unavailable", refusal["blockers"])
        self.assertNotIn(
            "stopped-session-restore-writer-unavailable", refusal["blockers"]
        )
        observations = reports[contract.LIVE_REPORT]
        self.assertEqual(observations["cases"], [])
        self.assertEqual(self.validate(observations), (observations, False))


if __name__ == "__main__":
    unittest.main()
