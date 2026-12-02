"""Normalized external evidence only; no launcher, engine or fault execution."""

from contextlib import redirect_stdout
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


_PATH = Path(__file__).resolve().parents[1] / "tools/check_studio_shutdown_fixture.py"
_SPEC = spec_from_file_location("studio_shutdown_review", _PATH)
oracle = module_from_spec(_SPEC)
_SPEC.loader.exec_module(oracle)


def records():
    fixture = {
        "format": "oc-box-studio-shutdown-review-v2",
        "identity": {
            "source": "4ee390b8cda721167d8eeec596df0b58e715c39d",
            "launcher_sha256": "a" * 64,
            "native_sha256": oracle.NATIVE,
            "observer_sha256": "b" * 64,
        },
        "runs": {},
    }
    observation = deepcopy(fixture)
    for i, case in enumerate(("clean", "interrupted", "final-fsync"), start=1):
        clean, interrupted = case == "clean", case == "interrupted"
        target = {
            "workspace": f"{i:032x}",
            "container": f"{i:064x}",
            "owner": f"{i + 3:032x}",
            "started_at": "2026-01-02T03:04:05.000000006Z",
        }
        pin = {
            "engine_sha256": "b" * 64,
            "store_sha256": f"{i + 3:064x}",
        }
        init = {"init_sha256": f"{i + 15:064x}"}
        engine = {**target, **pin, **init}
        slot = {
            "registry": [1, i + 10],
            "slot": [1, i + 20],
            "armed_sha256": "c" * 64,
            "stop_marker_sha256": "d" * 64,
        }
        native = {"exec_sha256": f"{i + 25:064x}", "child_sha256": f"{i + 30:064x}"}
        foreground = {"foreground_sha256": f"{i + 10:064x}"}
        preserved = {"resources_sha256": "9" * 64}
        run = {**engine, **slot, **native, **foreground, **preserved}
        fixture["runs"][case] = run
        checkpoint = {"checkpoint_sha256": "8" * 64, "archives_sha256": "7" * 64}
        stopped = {
            **engine,
            "finished_at": "2026-01-02T03:04:05.000000007Z",
            "status": "exited",
            "running": False,
            "paused": False,
            "restarting": False,
            "pid": 0,
            "oom_killed": False,
            "original_init_exited": True,
        }
        pending = [1, i + 30]
        term_trace = {
            **engine,
            **foreground,
            "term_process_sha256": f"{i + 20:064x}",
        }
        term_effect = {**term_trace, "effect": "container-kill-TERM"}
        events = {
            "drain": {
                **target,
                **foreground,
                "controller_absent": True,
                "original_workers_drained": True,
            },
            "archive": checkpoint,
            "reap": {
                **target,
                **foreground,
                **native,
                "controller_absent": True,
                "exact_receipt": True,
                "strict_eof": True,
                "child_exit": 0,
                "exec_exit": 0,
            },
            "term": {**term_effect, "exit": None if interrupted else 0},
        }
        if interrupted:
            events["interrupt"] = {
                **term_trace,
                "signal": "SIGINT",
                "recipient": "original-foreground",
                "boundary": "inside-original-term-spawn",
            }
        else:
            events["stopped"] = stopped
            events["move"] = {
                **target,
                **slot,
                "checkpoint_sha256": checkpoint["checkpoint_sha256"],
                "pending": pending,
                "active_absent": True,
            }
            events["final-fsync"] = {
                "registry": slot["registry"],
                "slot": slot["slot"],
                "pending": pending,
                "outcome": "synced" if clean else "EIO",
            }
            if clean:
                events["unblock"] = {"registry": slot["registry"], "pending": pending}
        events["result"] = {
            **target,
            **slot,
            **checkpoint,
            **foreground,
            **init,
            **preserved,
            "controller_absent": True,
            "slot_location": "active-receipt" if interrupted else "finished",
            "finished_absent": interrupted,
            "pending": None if clean or interrupted else pending,
            "result": "complete" if clean else "stop-unverified",
            "exit": 0 if clean else 1,
            "scope": "released" if clean else "retained",
            "route": "unobstructed" if clean else "fenced",
            "release_verdict": "verified" if clean else "unconfirmed",
            "complete_effect_trace": True,
            "shutdown_attempts": 1,
            "init_term_deliveries": 1,
            "effects": [term_effect],
        }
        if interrupted:
            events["result"].update(result="interrupted", exit=130, stopped=None)
        observation["runs"][case] = {
            "binding": deepcopy(run),
            "events": [
                {"stage": kind, "evidence": deepcopy(evidence)}
                for kind, evidence in events.items()
            ],
        }
    return fixture, observation


def row(observation, case, stage):
    return next(
        event["evidence"]
        for event in observation["runs"][case]["events"]
        if event["stage"] == stage
    )


class StudioShutdownOracleTests(unittest.TestCase):
    def test_complete_records_preserve_distinct_stop_and_release(self):
        fixture, observation = records()
        self.assertEqual(
            oracle.review(fixture, observation),
            {
                "clean": (True, None),
                "interrupted": (False, None),
                "final-fsync": (True, None),
            },
        )
        clean = observation["runs"]["clean"]
        clean["events"] = clean["events"][:5]
        observation["runs"]["final-fsync"] = None
        self.assertEqual(
            oracle.review(fixture, observation),
            {
                "clean": (True, "move"),
                "interrupted": (False, None),
                "final-fsync": (False, "drain"),
            },
        )
        fixture["runs"]["final-fsync"] = None
        self.assertEqual(
            oracle.review(fixture, observation)["final-fsync"],
            (False, "reviewed original binding"),
        )

    def test_stop_after_interruption_needs_independent_original_inspection(self):
        fixture, observation = records()
        stopped = row(observation, "clean", "stopped").copy()
        result = row(observation, "interrupted", "result")
        result["stopped"] = stopped
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)
        run = fixture["runs"]["interrupted"]
        keys = (*oracle.TARGET, *oracle.ENGINE, "init_sha256")
        stopped.update({key: run[key] for key in keys})
        self.assertEqual(
            oracle.review(fixture, observation)["interrupted"], (True, None)
        )
        self.assertEqual(result["scope"], "retained")
        self.assertEqual(result["release_verdict"], "unconfirmed")

    def test_provenance_and_critical_observations_cannot_be_substituted(self):
        for case, stage, field, bad in (
            ("clean", "reap", "controller_absent", False),
            ("clean", "reap", "exec_sha256", "0" * 64),
            ("clean", "reap", "strict_eof", False),
            ("clean", "term", "engine_sha256", "0" * 64),
            ("clean", "stopped", "store_sha256", "0" * 64),
            ("clean", "stopped", "pid", False),
            ("clean", "stopped", "finished_at", "2026-01-02T03:04:05.000000006Z"),
            ("clean", "move", "slot", [1, 999]),
            ("clean", "result", "archives_sha256", "0" * 64),
            ("clean", "result", "effects", ["container-kill-TERM", "container-stop"]),
            ("clean", "result", "complete_effect_trace", False),
            ("interrupted", "term", "exit", 0),
            ("interrupted", "interrupt", "boundary", "after-term"),
            ("interrupted", "interrupt", "term_process_sha256", "0" * 64),
            ("interrupted", "result", "foreground_sha256", "0" * 64),
            ("interrupted", "result", "exit", 1),
            ("interrupted", "result", "release_verdict", "verified"),
            ("interrupted", "result", "finished_absent", False),
            ("interrupted", "result", "shutdown_attempts", 2),
            ("interrupted", "result", "init_term_deliveries", 0),
            ("final-fsync", "final-fsync", "outcome", "synced"),
            ("final-fsync", "result", "pending", None),
        ):
            with self.subTest(case=case, stage=stage, field=field):
                fixture, observation = records()
                row(observation, case, stage)[field] = bad
                with self.assertRaises(ValueError):
                    oracle.review(fixture, observation)

    def test_pinned_source_schema_and_independent_observer_must_match(self):
        for stale in (
            "f4a0fd5bc7da2ae6f0c799c70b24c0d043341b19",
            "80d543a2afd7184fc25db85c977a65ceff133c4e",
        ):
            with self.subTest(stale=stale):
                fixture, observation = records()
                for report in (fixture, observation):
                    report["identity"]["source"] = stale
                with self.assertRaises(ValueError):
                    oracle.review(fixture, observation)
        fixture, observation = records()
        observation["identity"]["observer_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)
        fixture, observation = records()
        for report in (fixture, observation):
            report["format"] = "oc-box-studio-shutdown-review-v1"
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)

    def test_interrupted_effect_trace_rejects_duplicate_or_other_term_process(self):
        fixture, observation = records()
        effects = row(observation, "interrupted", "result")["effects"]
        effects[0]["term_process_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)
        fixture, observation = records()
        effects = row(observation, "interrupted", "result")["effects"]
        effects.append(deepcopy(effects[0]))
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)

    def test_fault_trial_cannot_reuse_clean_run_and_reap_cannot_follow_term(self):
        fixture, observation = records()
        substitute = fixture["runs"]["clean"]
        fixture["runs"]["interrupted"] = substitute
        observation["runs"]["interrupted"]["binding"] = deepcopy(substitute)
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)
        fixture, observation = records()
        events = observation["runs"]["clean"]["events"]
        events[2], events[3] = events[3], events[2]
        with self.assertRaises(ValueError):
            oracle.review(fixture, observation)

    def test_read_only_checker_reports_fixed_diagnostics_and_refuses_unsafe_record(
        self,
    ):
        fixture, observation = records()
        with TemporaryDirectory() as temporary:
            fixture_file = Path(temporary) / "fixture.json"
            observed_file = Path(temporary) / "observed.json"

            def save(path, record):
                with os.fdopen(
                    os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
                ) as stream:
                    json.dump(record, stream, indent=2)

            def run(observed=observed_file):
                with redirect_stdout(output := StringIO()):
                    code = oracle.main(
                        [
                            "--fixture",
                            str(fixture_file),
                            "--observation",
                            str(observed),
                        ]
                    )
                return code, output.getvalue()

            save(fixture_file, fixture)
            save(observed_file, observation)
            code, output = run()
            self.assertEqual(code, 0)
            self.assertIn("interrupted: exit 130; stop unverified", output)
            self.assertIn("REVIEW READY", output)
            self.assertIn("not host acceptance", output)
            self.assertNotIn(str(fixture_file), output)
            observed_file.chmod(0o644)
            self.assertEqual(run()[0], 2)
            linked = observed_file.with_name("linked.json")
            linked.symlink_to(fixture_file)
            self.assertEqual(run(linked)[0], 2)
