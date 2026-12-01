import contextlib
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest


_SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "tools"
    / "check_studio_manager_browser_acceptance.py"
)
_SPEC = spec_from_file_location("studio_manager_browser_acceptance", _SCRIPT)
oracle = module_from_spec(_SPEC)
_SPEC.loader.exec_module(oracle)


class StudioManagerBrowserOracleTest(unittest.TestCase):
    def setUp(self):
        self.fixture = {
            "source": "a" * 40,
            "launcher_sha256": "b" * 64,
            "native_sha256": "c" * 64,
            "browser": "Firefox",
            "browser_version": "159.0",
            "workspace_id": "d" * 32,
            "container_id": "e" * 64,
            "selected_root": "sesSynthetic",
        }
        self.observation = {
            "binding": self.fixture.copy(),
            "checks": dict.fromkeys(oracle.CHECKS, "VERIFIED"),
        }

    def run_cli(self, *args):
        with contextlib.redirect_stdout(StringIO()) as output:
            code = oracle.main(list(args))
        return code, output.getvalue()

    def test_pinned_source_cannot_claim_unavailable_workflows(self):
        self.fixture["source"] = self.observation["binding"]["source"] = oracle.BASE
        self.observation["checks"]["storage-removal"] = "BLOCKED"
        result = oracle.gaps(self.fixture, self.observation)
        for key in (
            "sessions-complete-browse",
            "sessions-safe-tree-delete",
            "terminal-dock-drag",
            "terminal-dock-keyboard",
            "terminal-explicit-popout",
            "terminal-blocked-popup-dock",
            "terminal-browser-close-redock",
            "terminal-same-controller",
            "terminal-exact-detach-reattach",
            "logs-follow-pause",
            "backup-original-tab-result",
            "backup-result-receiver-retirement",
            "restore-original-tab-result",
            "restore-result-receiver-retirement",
            *oracle._SESSION_BACKUP_CHECKS,
        ):
            with self.subTest(key=key):
                self.assertTrue(
                    any(row.startswith(f"{key}: CONTRADICTS_SOURCE") for row in result)
                )
        self.assertIn(
            "storage-removal: BLOCKED; review only, no verified removal executor",
            result,
        )

    def test_mandatory_evidence_cannot_be_replaced_by_a_subflow(self):
        for key in (
            "positive-host-approval",
            "chat-to-original",
            "original-to-chat",
            "backup-original-tab-result",
            "backup-result-receiver-retirement",
            "restore-original-tab-result",
            "restore-result-receiver-retirement",
            "session-backup-original-tab-result",
            "session-backup-result-receiver-retirement",
        ):
            with self.subTest(key=key):
                self.observation["checks"][key] = "NOT_RUN"
                self.assertEqual(
                    oracle.gaps(self.fixture, self.observation), [f"{key}: NOT_RUN"]
                )
                del self.observation["checks"][key]
                with self.assertRaises(ValueError):
                    oracle.gaps(self.fixture, self.observation)
                self.observation["checks"][key] = "VERIFIED"

    def test_writer_cannot_be_verified_before_original_finalization(self):
        self.observation["checks"]["backup-drain-and-finalization"] = "BLOCKED"
        self.assertEqual(
            oracle.gaps(self.fixture, self.observation),
            [
                "backup-drain-and-finalization: BLOCKED",
                "backup-verified-writer-result: missing verified handoff, finalization or host-only input",
                "backup-original-tab-result: missing original document or verified post-release writer",
            ],
        )

    def test_workspace_archive_evidence_cannot_substitute_for_session_backup(self):
        for key in (
            "session-backup-reviewed-handoff",
            "session-backup-checked-tree",
            "session-backup-drain-and-finalization",
            "session-backup-host-only-input",
        ):
            with self.subTest(key=key):
                self.observation["checks"][key] = "BLOCKED"
                self.assertEqual(
                    oracle.gaps(self.fixture, self.observation),
                    [
                        f"{key}: BLOCKED",
                        "session-backup-verified-writer-result: missing verified handoff, tree check, finalization or host-only input",
                        "session-backup-original-tab-result: missing original document or verified post-release writer",
                    ],
                )
                self.observation["checks"][key] = "VERIFIED"

    def test_observations_cannot_change_fixture_bindings(self):
        for key, substitution in (
            ("source", "0" * 40),
            ("launcher_sha256", "0" * 64),
            ("native_sha256", "0" * 64),
            ("browser", "Brave"),
            ("browser_version", "158.0"),
            ("workspace_id", "0" * 32),
            ("container_id", "0" * 64),
            ("selected_root", "sesAnother"),
        ):
            with self.subTest(key=key):
                self.observation["binding"][key] = substitution
                with self.assertRaises(ValueError):
                    oracle.gaps(self.fixture, self.observation)
                self.observation["binding"][key] = self.fixture[key]

    def test_blank_template_and_fixed_cli_results(self):
        code, blank = self.run_cli("--template")
        self.assertEqual(code, 0)
        self.assertEqual(set(json.loads(blank)["checks"].values()), {"NOT_RUN"})
        with tempfile.TemporaryDirectory() as root:
            fixture, evidence = (Path(root) / name for name in ("fixture", "evidence"))
            for path, obj in ((fixture, self.fixture), (evidence, self.observation)):
                with os.fdopen(
                    os.open(path, os.O_CREAT | os.O_WRONLY, 0o600), "w"
                ) as stream:
                    json.dump(obj, stream)
            args = ("--fixture", str(fixture), "--observation", str(evidence))
            code, result = self.run_cli(*args)
            self.assertEqual(code, 0)
            self.assertTrue(result.startswith("REVIEW READY:"))
            self.assertNotIn("PASS", result)
            self.observation["checks"]["backup-verified-writer-result"] = "BLOCKED"
            self.observation["checks"]["backup-original-tab-result"] = "NOT_RUN"
            evidence.write_text(json.dumps(self.observation))
            self.assertEqual(
                self.run_cli(*args),
                (
                    1,
                    "INCOMPLETE backup-verified-writer-result: BLOCKED\n"
                    "INCOMPLETE backup-original-tab-result: NOT_RUN\n",
                ),
            )
            # Duplicate keys and unstructured fields are not evidence.
            evidence.write_text('{"binding":"private","binding":"private"}')
            self.assertEqual(
                self.run_cli(*args),
                (
                    2,
                    "INCOMPLETE: invalid operator record or mismatched fixture binding.\n",
                ),
            )


if __name__ == "__main__":
    unittest.main()
