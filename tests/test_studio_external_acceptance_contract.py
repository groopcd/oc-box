"""Fixture-only tests of the external batch boundary; no candidate execution."""

import copy
import hashlib
import json
import signal
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import check_security_scan as scanner
from tools import run_studio_external_acceptance as runner
from tools import studio_external_acceptance_contract as contract


_RECEIPT_SHA = "1" * 64
_ADMISSION = {
    "source": {"commit": "2" * 40},
    "launcher_sha256": "3" * 64,
    "native_sha256": "4" * 64,
    "browsers": {
        "brave": {"version": "Brave Browser 1.2.3 Chromium: 148.0.0.1"},
        "firefox": {"version": "Mozilla Firefox 140.6.1esr"},
    },
}


def oracle_gaps(fixture, observation):
    # This stub only tests composition and vetoes. The candidate-tracked
    # donor owns the full browser key set and its parser tests.
    if observation["binding"] != fixture:
        raise ValueError()
    return [key for key, value in observation["checks"].items() if value != "VERIFIED"]


def sha(marker):
    return hashlib.sha256(marker.encode("ascii")).hexdigest()


def send_attempt(fixture, role, origin):
    marker = fixture["browser"] + "-" + role
    owner_role = "repeat" if role == "repeat" else "primary"
    tab_digest = sha(f"{fixture['browser']}-{owner_role}-owner-tab")
    expected = {
        "prompt_sha256": sha("synthetic-prompt-" + marker),
        "reply_sha256": sha("synthetic-provider-reply"),
    }
    transcript = {**expected, "root_sha256": sha(fixture["selected_root"])}
    queue = sha("msg_queued_" + marker)
    return {
        "checks": dict.fromkeys(contract._SEND_CHECKS, True),
        "origin_view": origin,
        "gesture": {
            "source": "unattended-stock",
            "owner_tab_sha256": tab_digest,
            "target_sha256": sha("synthetic-control-" + marker),
        },
        "expected": expected,
        "queue_id_sha256": queue,
        "native": {
            **transcript,
            "user_id_sha256": queue,
            "assistant_id_sha256": sha("msg_answer_" + marker),
        },
        "views": {
            view: {**transcript, "owner_tab_sha256": tab_digest}
            for view in contract._SEND_VIEWS
        },
        "provider_requests": 1,
        "provider_receipt_sha256": sha("synthetic-provider-attempt-" + marker),
    }


def report():
    cases = []
    for index, (name, (checks, exits, requests)) in enumerate(
        contract.CASES.items(), 1
    ):
        case = {
            "name": name,
            "store_sha256": f"{index:064x}",
            "checks": dict.fromkeys(checks, True),
            "owner_exits": {
                role: 0 if code is None else code for role, code in exits.items()
            },
            "provider_requests": requests,
        }
        if name in _ADMISSION["browsers"]:
            fixture = {
                "source": _ADMISSION["source"]["commit"],
                "launcher_sha256": _ADMISSION["launcher_sha256"],
                "native_sha256": _ADMISSION["native_sha256"],
                "browser": name.capitalize(),
                "browser_version": _ADMISSION["browsers"][name]["version"].split()[2],
                "workspace_id": f"{index:032x}",
                "container_id": f"{256 + index:064x}",
                "selected_root": "sesSynthetic",
            }
            case["manager"] = {
                "fixture": fixture,
                "observation": {
                    "binding": dict(fixture),
                    "checks": dict.fromkeys(
                        (
                            "terminal-exact-detach-reattach",
                            "sessions-complete-browse",
                            "sessions-safe-tree-delete",
                            "logs-follow-pause",
                            "storage-removal",
                        ),
                        "VERIFIED",
                    ),
                },
            }
            case["send_attempts"] = {
                role: send_attempt(fixture, role, origin)
                for role, origin in contract._SEND_ROLES[name].items()
            }
        cases.append(case)
    return {
        "format": contract.LIVE_FORMAT,
        "admission_sha256": _RECEIPT_SHA,
        "browser_control": "stock-graphical-trusted-input",
        "podman_version": "5.4.2",
        "cases": cases,
    }


class ObservationTests(unittest.TestCase):
    def validate(self, evidence, *, admission=_ADMISSION, receipts=None):
        return contract.observations(
            json.dumps(evidence).encode(),
            admission,
            _RECEIPT_SHA,
            SimpleNamespace(gaps=oracle_gaps),
            operator_send_receipts=receipts,
        )

    def operator_attempt(self, evidence, browser, role):
        case = next(row for row in evidence["cases"] if row["name"] == browser)
        attempt = case["send_attempts"][role]
        attempt["gesture"].update(
            source="operator-observed", fallback_reason="delivery-protocol-unsupported"
        )
        # Model the separate runner-side receipt in a contract case. The live
        # runner must never derive this from the exercise's report.
        sealed = contract.operator_send_digest(
            _RECEIPT_SHA,
            browser,
            role,
            case["store_sha256"],
            sha(case["manager"]["fixture"]["selected_root"]),
            attempt,
        )
        return attempt, sealed

    def test_operator_send_is_opt_in_and_cannot_self_attest(self):
        for browser, roles in contract._SEND_ROLES.items():
            for role in roles:
                with self.subTest(browser=browser, role=role):
                    evidence = report()
                    case_index = list(contract.CASES).index(browser)
                    evidence["cases"] = evidence["cases"][: case_index + 1]
                    attempt, sealed = self.operator_attempt(evidence, browser, role)
                    with self.assertRaises(ValueError):
                        self.validate(evidence)
                    with self.assertRaises(ValueError):
                        self.validate(evidence, receipts={(browser, role): sealed})
                    opt_in = {**_ADMISSION, "allow_operator_send_fallback": True}
                    result, passed = self.validate(evidence, admission=opt_in)
                    self.assertFalse(passed)
                    row = result["cases"][-1]["send_attempts"][role]
                    self.assertIsNone(row["gesture"]["fixture_receipt_matches"])
                    attempt["gesture"]["receipt"] = sealed
                    with self.assertRaises(ValueError):
                        self.validate(evidence, admission=opt_in)

    def test_runner_receipts_are_bound_per_send_and_sanitized(self):
        evidence = report()
        opt_in = {**_ADMISSION, "allow_operator_send_fallback": True}
        receipts, attempts = {}, {}
        for browser, roles in contract._SEND_ROLES.items():
            for role in roles:
                attempts[browser, role], receipts[browser, role] = (
                    self.operator_attempt(evidence, browser, role)
                )
        result, passed = self.validate(evidence, admission=opt_in, receipts=receipts)
        self.assertTrue(passed)
        for case in result["cases"][:2]:
            for role, attempt in case["send_attempts"].items():
                slot = (case["name"], role)
                self.assertEqual(
                    attempt["gesture"],
                    {
                        "source": "operator-observed",
                        "fallback_reason": "delivery-protocol-unsupported",
                        "fixture_receipt_matches": True,
                    },
                )
                self.assertNotIn(receipts[slot], json.dumps(result))
                self.assertNotIn(
                    attempts[slot]["gesture"]["target_sha256"], json.dumps(result)
                )
                self.assertNotIn(
                    attempts[slot]["gesture"]["owner_tab_sha256"], json.dumps(result)
                )
                self.assertNotIn(
                    attempts[slot]["provider_receipt_sha256"], json.dumps(result)
                )
        slot = ("firefox", "primary")
        for field in (
            "queue-id",
            "tab-owner",
            "target",
            "chat",
            "original",
            "reported-click",
            "provider",
        ):
            with self.subTest(field=field):
                altered = copy.deepcopy(evidence)
                altered["cases"] = altered["cases"][:2]
                send = altered["cases"][1]["send_attempts"]["primary"]
                if field == "queue-id":
                    send["queue_id_sha256"] = sha("other queue")
                elif field == "tab-owner":
                    send["gesture"]["owner_tab_sha256"] = sha("other tab")
                elif field == "target":
                    send["gesture"]["target_sha256"] = sha("other target")
                elif field == "reported-click":
                    send["checks"]["explicit_origin_send"] = False
                elif field == "provider":
                    send["provider_receipt_sha256"] = sha("other request")
                else:
                    view = "chat" if field == "chat" else "original_open_code"
                    send["views"][view]["reply_sha256"] = sha("other reply")
                partial, passed = self.validate(
                    altered, admission=opt_in, receipts=receipts
                )
                self.assertFalse(passed)
                gesture = partial["cases"][1]["send_attempts"][slot[1]]["gesture"]
                self.assertIs(gesture["fixture_receipt_matches"], False)

    def test_operator_receipt_cannot_replace_a_required_observation(self):
        opt_in = {**_ADMISSION, "allow_operator_send_fallback": True}
        for field in ("views", "native", "queue_id_sha256", "provider_receipt_sha256"):
            with self.subTest(field=field):
                evidence = report()
                case = evidence["cases"][0]
                attempt, _ = self.operator_attempt(evidence, "brave", "primary")
                if field == "views":
                    attempt[field]["original_open_code"] = None
                else:
                    attempt[field] = None
                sealed = contract.operator_send_digest(
                    _RECEIPT_SHA,
                    "brave",
                    "primary",
                    case["store_sha256"],
                    sha(case["manager"]["fixture"]["selected_root"]),
                    attempt,
                )
                receipts = {("brave", "primary"): sealed}
                with self.assertRaises(ValueError):
                    self.validate(evidence, admission=opt_in, receipts=receipts)
                evidence["cases"] = [case]
                result, passed = self.validate(
                    evidence, admission=opt_in, receipts=receipts
                )
                self.assertFalse(passed)
                summary = result["cases"][0]["send_attempts"]["primary"]
                self.assertIs(summary["gesture"]["fixture_receipt_matches"], True)
                if field == "provider_receipt_sha256":
                    self.assertIsNone(summary["provider_receipt_fresh"])
                else:
                    self.assertIsNone(summary["views"]["original_open_code"])

    def test_operator_receipt_cannot_move_between_composers(self):
        evidence = report()
        evidence["cases"] = evidence["cases"][:1]
        _, chat = self.operator_attempt(evidence, "brave", "primary")
        _, original = self.operator_attempt(
            evidence, "brave", "primary_original_open_code"
        )
        result, passed = self.validate(
            evidence,
            admission={**_ADMISSION, "allow_operator_send_fallback": True},
            receipts={
                ("brave", "primary"): original,
                ("brave", "primary_original_open_code"): chat,
            },
        )
        self.assertFalse(passed)
        sends = result["cases"][0]["send_attempts"]
        for role in ("primary", "primary_original_open_code"):
            self.assertIs(sends[role]["gesture"]["fixture_receipt_matches"], False)

    def test_operator_opt_in_and_fallback_reason_are_closed(self):
        evidence = report()
        attempt, _ = self.operator_attempt(evidence, "brave", "primary")
        for value in (1, "true", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.validate(
                    evidence,
                    admission={**_ADMISSION, "allow_operator_send_fallback": value},
                )
        attempt["gesture"]["fallback_reason"] = "send-result-uncertain"
        with self.assertRaises(ValueError):
            self.validate(
                evidence, admission={**_ADMISSION, "allow_operator_send_fallback": True}
            )

    def test_operator_evidence_never_authorizes_other_rows(self):
        evidence = report()
        _, sealed = self.operator_attempt(evidence, "brave", "primary")
        opt_in = {**_ADMISSION, "allow_operator_send_fallback": True}
        receipts = {("brave", "primary"): sealed}
        evidence["cases"][-1]["checks"]["verified_replacement_shutdown"] = None
        self.assertFalse(
            self.validate(evidence, admission=opt_in, receipts=receipts)[1]
        )
        first = evidence["cases"][0]
        first["manager"]["observation"]["checks"]["storage-removal"] = "BLOCKED"
        with self.assertRaises(ValueError):
            self.validate(evidence, admission=opt_in, receipts=receipts)
        with self.assertRaises(ValueError):
            self.validate(report(), admission=opt_in, receipts=receipts)

    def test_both_pinned_browsers_and_live_cases_are_required(self):
        evidence = report()
        result, passed = self.validate(evidence)
        self.assertTrue(passed)
        self.assertEqual(
            list(contract.CASES), [case["name"] for case in result["cases"]]
        )
        self.assertNotIn("sesSynthetic", json.dumps(result))
        self.assertNotIn("container_id", json.dumps(result))
        self.assertEqual(
            [case["provider_requests"] for case in result["cases"]], [3, 2, 0, 0]
        )
        for count in range(len(evidence["cases"])):
            self.assertFalse(
                self.validate({**evidence, "cases": evidence["cases"][:count]})[1]
            )

    def test_donor_blockers_do_not_become_a_successful_batch(self):
        evidence = report()
        checks = evidence["cases"][0]["manager"]["observation"]["checks"]
        for name in checks:
            with self.subTest(name=name):
                checks[name] = "BLOCKED"
                with self.assertRaises(ValueError):
                    self.validate(evidence)
                result, passed = self.validate(
                    {**evidence, "cases": evidence["cases"][:1]}
                )
                self.assertFalse(passed)
                self.assertEqual(result["cases"][0]["manager"][name], "BLOCKED")
                checks[name] = "VERIFIED"

    def test_exact_terminal_home_and_repeat_omissions_prevent_progress(self):
        initial = report()
        names = (
            "terminal_counted_host_lease_release_and_native_attachment_retirement",
            "storage_exact_home_absent_without_replacement_and_controls_unchanged",
            "repeat_changed_host_archive_same_origin",
        )
        for name in names:
            with self.subTest(name=name):
                altered = copy.deepcopy(initial)
                altered["cases"][0]["checks"][name] = None
                with self.assertRaises(ValueError):
                    self.validate(altered)  # Cannot start the next case.
                altered["cases"] = altered["cases"][:1]
                self.assertFalse(self.validate(altered)[1])

    def test_completed_native_turn_does_not_fill_an_unobserved_browser_view(self):
        for role in contract._SEND_ROLES["brave"]:
            for view in ("chat", "original_open_code"):
                with self.subTest(role=role, view=view):
                    evidence = report()
                    first = evidence["cases"][0]
                    first["send_attempts"][role]["views"][view] = None
                    with self.assertRaises(ValueError):
                        self.validate(evidence)  # Cannot cross into the Firefox case.
                    evidence["cases"] = [first]
                    result, passed = self.validate(evidence)
                    summary = result["cases"][0]["send_attempts"][role]
                    self.assertFalse(passed)
                    self.assertIs(summary["native_turn_matches"], True)
                    self.assertIsNone(summary["views"][view])

    def test_view_matches_exact_root_and_both_rendered_rows(self):
        for field in (
            "root_sha256",
            "owner_tab_sha256",
            "prompt_sha256",
            "reply_sha256",
        ):
            with self.subTest(field=field):
                evidence = report()
                evidence["cases"] = evidence["cases"][:1]
                attempt = evidence["cases"][0]["send_attempts"]["repeat"]
                attempt["views"]["original_open_code"][field] = sha("wrong")
                result, passed = self.validate(evidence)
                self.assertFalse(passed)
                summary = result["cases"][0]["send_attempts"]["repeat"]
                self.assertIs(summary["native_turn_matches"], True)
                self.assertEqual(
                    summary["views"], {"chat": True, "original_open_code": False}
                )
                self.assertNotIn(
                    attempt["native"]["assistant_id_sha256"], json.dumps(result)
                )
                self.assertNotIn(
                    attempt["expected"]["prompt_sha256"], json.dumps(result)
                )

    def test_confirmed_queue_and_new_native_turn_are_distinct_requirements(self):
        for change in (
            lambda attempt: attempt.update(queue_id_sha256=None),
            lambda attempt: attempt.update(queue_id_sha256=sha("msg_wrong")),
            lambda attempt: attempt["checks"].update(native_assistant_completed=None),
            lambda attempt: attempt["checks"].update(native_inbox_empty=False),
            lambda attempt: attempt["native"].update(
                reply_sha256=sha("wrong-native-text")
            ),
        ):
            with self.subTest(change=change):
                evidence = report()
                evidence["cases"] = evidence["cases"][:1]
                change(evidence["cases"][0]["send_attempts"]["primary"])
                self.assertFalse(self.validate(evidence)[1])

    def test_repeated_id_or_prompt_and_aggregate_provider_count_cannot_pass(self):
        for change in ("queue", "assistant", "prompt", "provider"):
            with self.subTest(change=change):
                evidence = report()
                evidence["cases"] = evidence["cases"][:1]
                sends = evidence["cases"][0]["send_attempts"]
                primary, repeat = sends["primary"], sends["repeat"]
                if change == "queue":
                    repeat["queue_id_sha256"] = repeat["native"]["user_id_sha256"] = (
                        primary["queue_id_sha256"]
                    )
                elif change == "assistant":
                    repeat["native"]["assistant_id_sha256"] = primary["native"][
                        "assistant_id_sha256"
                    ]
                elif change == "prompt":
                    for row in (
                        repeat["expected"],
                        repeat["native"],
                        *repeat["views"].values(),
                    ):
                        row["prompt_sha256"] = primary["expected"]["prompt_sha256"]
                else:
                    primary["provider_requests"], repeat["provider_requests"] = 2, 0
                self.assertFalse(self.validate(evidence)[1])

    def test_both_primary_origins_are_required_despite_successful_cross_view_rendering(
        self,
    ):
        for index in (0, 1):
            with self.subTest(browser=index):
                evidence = report()
                case = evidence["cases"][index]
                sends = case["send_attempts"]
                original_role = "primary_original_open_code"
                original = sends[original_role]
                sends[original_role] = {**original, "origin_view": "chat"}
                with self.assertRaises(ValueError):
                    self.validate(evidence)
                sends[original_role] = None
                with self.assertRaises(ValueError):
                    self.validate(evidence)  # Cannot cross into a later case.
                evidence["cases"] = evidence["cases"][: index + 1]
                result, passed = self.validate(evidence)
                self.assertFalse(passed)
                measured = result["cases"][-1]["send_attempts"]
                self.assertEqual(
                    measured["primary"]["views"],
                    dict.fromkeys(contract._SEND_VIEWS, True),
                )
                self.assertIsNone(measured[original_role])

    def test_chat_turn_cannot_be_relabelled_as_an_original_send(self):
        evidence = report()
        first = evidence["cases"][0]
        sends = first["send_attempts"]
        original = sends["primary_original_open_code"]
        relabelled = copy.deepcopy(sends["primary"])
        for field in ("origin_view", "gesture", "provider_receipt_sha256"):
            relabelled[field] = original[field]
        sends["primary_original_open_code"] = relabelled
        with self.assertRaises(ValueError):
            self.validate(evidence)
        evidence["cases"] = [first]
        result, passed = self.validate(evidence)
        self.assertFalse(passed)
        summary = result["cases"][0]["send_attempts"]["primary_original_open_code"]
        self.assertIs(summary["origin_binding_matches"], True)
        self.assertIs(summary["provider_receipt_fresh"], True)
        self.assertIs(summary["native_turn_matches"], False)

    def test_origin_requires_exact_primary_owner_tab_and_fresh_provider(self):
        for role, field, replacement in (
            ("primary_original_open_code", "owner_tab_sha256", sha("other tab")),
            ("primary_original_open_code", "target_sha256", None),
            ("repeat", "owner_tab_sha256", None),
            ("primary_original_open_code", "provider_receipt_sha256", None),
        ):
            with self.subTest(role=role, field=field):
                evidence = report()
                first = evidence["cases"][0]
                primary, attempt = (
                    first["send_attempts"][name] for name in ("primary", role)
                )
                if field == "provider_receipt_sha256":
                    attempt[field] = primary[field]
                    check = "provider_receipt_fresh"
                else:
                    attempt["gesture"][field] = replacement or primary["gesture"][field]
                    check = "origin_binding_matches"
                with self.assertRaises(ValueError):
                    self.validate(evidence)
                evidence["cases"] = [first]
                result, passed = self.validate(evidence)
                self.assertFalse(passed)
                self.assertIs(result["cases"][0]["send_attempts"][role][check], False)

    def test_unmeasured_send_and_unsupported_shapes_are_not_acceptance(self):
        evidence = report()
        evidence["cases"] = evidence["cases"][:2]
        firefox = evidence["cases"][1]
        measured = firefox["send_attempts"]["primary"]
        firefox["send_attempts"]["primary"] = None
        result, passed = self.validate(evidence)
        self.assertFalse(passed)
        self.assertIsNone(result["cases"][1]["send_attempts"]["primary"])
        firefox["send_attempts"]["primary"] = measured
        measured["views"]["original_open_code"] = True  # Not an observed turn.
        with self.assertRaises(ValueError):
            self.validate(evidence)

    def test_repeat_without_observed_primary_is_not_proven_fresh(self):
        evidence = report()
        evidence["cases"] = evidence["cases"][:1]
        evidence["cases"][0]["send_attempts"]["primary"] = None
        result, passed = self.validate(evidence)
        self.assertFalse(passed)
        repeat = result["cases"][0]["send_attempts"]["repeat"]
        self.assertIsNone(repeat["native_turn_matches"])
        self.assertEqual(repeat["views"], dict.fromkeys(contract._SEND_VIEWS))

    def test_decline_records_ordinary_exit_without_requiring_any_one_code(self):
        for code in (0, 1, 23):
            with self.subTest(code=code):
                evidence = report()
                evidence["cases"][2]["owner_exits"]["owner"] = code
                result, passed = self.validate(evidence)
                self.assertTrue(passed)
                self.assertEqual(result["cases"][2]["owner_exits"], {"owner": code})

    def test_decline_cannot_use_signal_or_missing_exit_to_pass(self):
        for exits, exact_exit in (
            ({}, True),
            ({"owner": -2}, True),
            ({"owner": 0}, None),
        ):
            with self.subTest(exits=exits, exact_exit=exact_exit):
                evidence = report()
                evidence["cases"] = evidence["cases"][:3]
                decline = evidence["cases"][2]
                decline["owner_exits"] = exits
                decline["checks"]["exact_declining_owner_ordinary_exit_observed"] = (
                    exact_exit
                )
                self.assertFalse(self.validate(evidence)[1])

    def test_refuses_stale_public_binding_even_if_both_reports_agree(self):
        for name in (
            "source",
            "launcher_sha256",
            "native_sha256",
            "browser",
            "browser_version",
        ):
            with self.subTest(name=name):
                evidence = report()
                manager = evidence["cases"][0]["manager"]
                manager["fixture"][name] = "wrong"
                manager["observation"]["binding"][name] = "wrong"
                with self.assertRaises(ValueError):
                    self.validate(evidence)

    def test_refuses_duplicate_store_and_native_container(self):
        for key in ("store_sha256", "container_id"):
            with self.subTest(key=key):
                evidence = report()
                first, second = evidence["cases"][:2]
                if key == "store_sha256":
                    second[key] = first[key]
                else:
                    value = first["manager"]["fixture"][key]
                    second["manager"]["fixture"][key] = value
                    second["manager"]["observation"]["binding"][key] = value
                with self.assertRaises(ValueError):
                    self.validate(evidence)

    def test_zero_exit_is_not_positive_native_evidence(self):
        evidence = report()
        evidence["cases"][-1]["checks"]["approved_init_graceful_stop"] = False
        self.assertFalse(self.validate(evidence)[1])
        evidence["cases"][-1]["checks"]["approved_init_graceful_stop"] = True
        evidence["cases"][-1]["owner_exits"]["owner"] = False  # bool != measured int 0.
        with self.assertRaises(ValueError):
            self.validate(evidence)

    def test_browser_case_cannot_advance_without_the_session_backup_exit(self):
        for code in (None, 1):
            with self.subTest(code=code):
                evidence = report()
                exits = evidence["cases"][0]["owner_exits"]
                if code is None:
                    del exits["session_backup"]
                else:
                    exits["session_backup"] = code
                with self.assertRaises(ValueError):
                    self.validate(evidence)

    def test_refuses_duplicate_json_and_raw_fields(self):
        with self.assertRaises(ValueError):
            contract.load_json('{"format":"old","format":"forged"}')
        evidence = report()
        evidence["cases"][0]["pairing_link"] = "synthetic example link"
        with self.assertRaises(ValueError):
            self.validate(evidence)


class SupervisorTests(unittest.TestCase):
    def test_timeout_requests_one_interrupt_and_never_kills(self):
        timeout = subprocess.TimeoutExpired("synthetic-exercise", 1)
        with patch.object(runner.subprocess, "Popen") as spawn:
            child = spawn.return_value
            child.wait.side_effect = [timeout, timeout]
            self.assertEqual(
                runner.exercise_once("/python", ["fixture.py"], {}, Path("/sandbox")),
                (None, True),
            )
        child.send_signal.assert_called_once_with(signal.SIGINT)
        child.kill.assert_not_called()
        child.terminate.assert_not_called()

    def test_cleanup_exit_after_interrupt_cannot_look_normal(self):
        with patch.object(runner.subprocess, "Popen") as spawn:
            child = spawn.return_value
            child.wait.side_effect = [KeyboardInterrupt(), 0]
            self.assertEqual(
                runner.exercise_once("/python", ["fixture.py"], {}, Path("/sandbox")),
                (0, True),
            )
        child.send_signal.assert_called_once_with(signal.SIGINT)


class SecurityEvidenceTests(unittest.TestCase):
    def test_exact_package_channel_scope_and_real_policy(self):
        scope = {
            "commit": "f" * 40,
            "release_channel": "devel",
            "wheel_sha256": "a" * 64,
            "sdist_sha256": "b" * 64,
        }
        inputs = {
            name: {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "CodeQL", "version": str(index)}},
                        "invocations": [{"executionSuccessful": True}],
                        "results": [],
                    }
                ],
            }
            for index, name in enumerate(runner._SCANS[:-1])
        }
        inputs["pip-audit.json"] = {
            "dependencies": [
                {
                    "name": "synthetic",
                    "version": "1.2.3",
                    "vulns": [{"id": "CVE-2000-0000"}],
                }
            ],
        }
        with TemporaryDirectory() as root:
            root = Path(root)
            sha = {}
            for name, value in inputs.items():
                data = json.dumps(value).encode()
                (root / name).write_bytes(data)
                sha[name] = hashlib.sha256(data).hexdigest()
            doc = {
                "format": "oc-box-studio-security-inputs-v1",
                "candidate": scope,
                "reports": sha,
                "pip_audit_exit": 1,
            }
            raw = json.dumps(doc).encode()
            (root / "security.json").write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            result = runner.security_checks(
                contract, scanner, root, pin, scope, root / "copy"
            )
            self.assertEqual(result["policy"]["pip-audit.json"], "blocked")
            self.assertEqual(result["policy"]["actions.sarif"], "passed")
            for mismatch in ({"release_channel": "stable"}, {"wheel_sha256": "c" * 64}):
                with self.assertRaises(runner.Refused):
                    runner.security_checks(
                        contract,
                        scanner,
                        root,
                        pin,
                        {**scope, **mismatch},
                        root / "bad",
                    )
            audit_path = root / "pip-audit.json"
            audited = {"pyte": "0.8.2", "wcwidth": "0.2.13"}
            audit_bytes = json.dumps(
                {
                    "dependencies": [
                        {"name": name, "version": version, "vulns": []}
                        for name, version in audited.items()
                    ]
                }
            ).encode()
            audit_path.write_bytes(audit_bytes)
            sha[audit_path.name] = hashlib.sha256(audit_bytes).hexdigest()
            doc["pip_audit_exit"] = 0
            raw = json.dumps(doc).encode()
            (root / "security.json").write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            result = runner.security_checks(
                contract,
                scanner,
                root,
                pin,
                scope,
                root / "audited",
                viewport_versions=audited,
            )
            self.assertEqual(result["policy"]["pip-audit.json"], "passed")
            with self.assertRaises(runner.Refused):
                runner.security_checks(
                    contract,
                    scanner,
                    root,
                    pin,
                    scope,
                    root / "unaudited",
                    viewport_versions={**audited, "wcwidth": "0.9.4"},
                )


if __name__ == "__main__":
    unittest.main()
