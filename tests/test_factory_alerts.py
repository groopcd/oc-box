"""Factory alerts: which changes raise one, what leaves the host, and when not."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import unquote_to_bytes

from oc_box import (
    factory_alerts,
    factory_orch,
    factory_orch_host,
    factory_orch_protocol as protocol,
    workspace_preferences,
)
from test_factory_orch import HEAD, WORKSPACE, OrchestratorCase
from test_factory_screens import node


WAITING, READY, FAILED, UNCERTAIN = factory_alerts.KINDS


def key(state, *waiting):
    return state, frozenset(waiting)


class EventTests(unittest.TestCase):
    def test_what_a_change_raises(self):
        for before, after, kinds in (
            (key("planning"), key("awaiting_plan"), [WAITING]),
            (key("awaiting_plan"), key("preparing"), []),
            (key("verifying"), key("ready"), [READY]),
            (key("building"), key("failed"), [FAILED]),
            (key("applying"), key("uncertain"), [UNCERTAIN]),
            # An apply or recovery that left the result was the user's own act.
            (key("applying"), key("ready"), []),
            (key("applying"), key("applied"), []),
            (key("building"), key("stopped"), []),
            (key("ready"), key("discarded"), []),
            (key("ready"), key("ready"), []),
            (key("building"), key("building", "q1"), [WAITING]),
            (key("building", "q1"), key("building", "q1"), []),
            (key("building", "q1"), key("building"), []),
            (key("building", "q1"), key("building", "q1", "q2"), [WAITING]),
            (key("building"), key("building", ("t1", 1)), [WAITING]),
            (key("building", ("t1", 1)), key("building", ("t1", 2)), [WAITING]),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(factory_alerts.events(before, after), kinds)

    def test_every_kind_has_one_fixed_sentence(self):
        self.assertEqual(tuple(factory_alerts.TEXT), factory_alerts.KINDS)
        self.assertEqual(factory_alerts.KINDS, protocol.ALERT_KINDS)


class NotifierTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.runtime = temporary.name
        self.calls = []

    def spawn(self, argv, **options):
        self.calls.append((argv, options))

    def send(self, environ, trusted=True, spawn=None):
        with patch.object(factory_alerts, "_trusted", return_value=trusted):
            factory_alerts.notify(READY, environ=environ, run=spawn or self.spawn)

    def test_argv_and_environment_are_fixed(self):
        self.send(
            {
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/7/bus",
                "XDG_RUNTIME_DIR": "/run/user/7",
                "LANG": "de_DE.UTF-8",
                "LC_MESSAGES": "C",
                "PATH": "/tmp/evil",
                "DISPLAY": ":0",
                "LD_PRELOAD": "/tmp/evil.so",
                "OPENAI_API_KEY": "SECRET",
            }
        )
        ((argv, options),) = self.calls
        self.assertEqual(
            argv,
            [
                "/usr/bin/notify-send",
                "--app-name=oc-box",
                "oc-box Factory",
                "A run is ready to apply.",
            ],
        )
        self.assertEqual(
            options["env"],
            {
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/7/bus",
                "XDG_RUNTIME_DIR": "/run/user/7",
                "LANG": "de_DE.UTF-8",
                "LC_MESSAGES": "C",
            },
        )
        self.assertEqual(options["timeout"], 5)
        for stream in ("stdin", "stdout", "stderr"):
            self.assertIs(options[stream], subprocess.DEVNULL)
        self.assertNotIn("shell", options)

    def test_only_a_unix_bus_that_exists(self):
        runtime = {"XDG_RUNTIME_DIR": self.runtime}
        for address in (
            "autolaunch:",
            "tcp:host=example.org,port=1",
            "unix:path=/a;tcp:host=b,port=1",
            "",
            ";",
        ):
            with self.subTest(address=address):
                environ = {**runtime, "DBUS_SESSION_BUS_ADDRESS": address}
                self.assertIsNone(factory_alerts.environment(environ))
                self.send(environ)
        self.assertEqual(self.calls, [])
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(os.path.join(self.runtime, "bus"))
            environ = {**runtime, "DBUS_SESSION_BUS_ADDRESS": "autolaunch:"}
            self.assertEqual(
                factory_alerts.environment(environ)["DBUS_SESSION_BUS_ADDRESS"],
                f"unix:path={self.runtime}/bus",
            )
        self.assertIsNone(factory_alerts.environment({"XDG_RUNTIME_DIR": "relative"}))

    def test_a_runtime_folder_name_cannot_add_an_address(self):
        # Every character D-Bus reads as a separator, and some it wants escaped.
        for name in ("a;tcp:host=b,port=1", "x,guid=0", "~ %41", "\u00fc\n*"):
            with self.subTest(name=name):
                runtime = os.path.join(self.runtime, name)
                os.mkdir(runtime)
                with socket.socket(socket.AF_UNIX) as server:
                    server.bind(os.path.join(runtime, "bus"))
                    env = factory_alerts.environment({"XDG_RUNTIME_DIR": runtime})
                address = env["DBUS_SESSION_BUS_ADDRESS"]
                self.assertRegex(
                    address, r"\Aunix:path=(?:[-0-9A-Za-z_/.]|%[0-9a-f]{2})+\Z"
                )
                self.assertEqual(
                    unquote_to_bytes(address.removeprefix("unix:path=")),
                    os.fsencode(os.path.join(runtime, "bus")),
                )
                self.assertEqual(env["XDG_RUNTIME_DIR"], runtime)

    def test_an_untrusted_program_is_not_run(self):
        program = Path(self.runtime, "notify-send")
        program.write_text("#!/bin/sh\n")
        program.chmod(0o777)  # anyone could have written it
        self.assertFalse(factory_alerts._trusted(str(program)))
        self.assertFalse(factory_alerts._trusted(str(program) + "-missing"))
        environ = {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/a"}
        self.send(environ, trusted=False)
        self.assertEqual(self.calls, [])

    def test_a_failure_is_silent(self):
        environ = {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/a"}
        for error in (OSError("gone"), subprocess.TimeoutExpired("notify-send", 5)):

            def fail(argv, error=error, **options):
                raise error

            self.send(environ, spawn=fail)


class AlertsTests(unittest.TestCase):
    def setUp(self):
        self.now, self.on, self.sent = 1000.0, True, []
        self.alerts = factory_alerts.Alerts(
            lambda: self.on, send=self.sent.append, clock=lambda: self.now
        )

    def delivered(self, *kinds):
        self.alerts.note(list(kinds))
        self.alerts.close()  # waits for what is queued
        self.alerts._thread = None

    def test_one_of_a_kind_in_ten_seconds_and_thirty_an_hour(self):
        self.delivered(READY, READY, FAILED)
        self.assertEqual(self.sent, [READY, FAILED])
        self.now += 9
        self.delivered(READY)
        self.assertEqual(len(self.sent), 2)
        self.now += 1
        self.delivered(READY)
        self.assertEqual(self.sent[2:], [READY])
        for _ in range(60):
            self.now += 10
            self.delivered(READY)
        self.assertEqual(len(self.sent), 30)
        self.now += 3600
        self.delivered(READY)
        self.assertEqual(len(self.sent), 31)
        # The counts a window polls are not limited: it shows one per increase.
        self.assertEqual(self.alerts.counts()[READY], 65)

    def test_off_sends_nothing_and_answers_no_counts(self):
        self.on = False
        self.delivered(WAITING)
        self.assertEqual(self.sent, [])
        self.assertIsNone(self.alerts.counts())
        self.on = True
        self.assertEqual(self.alerts.counts()[WAITING], 1)

    def test_a_preference_that_cannot_be_read_is_off(self):
        def fail():
            raise OSError("unreadable")

        alerts = factory_alerts.Alerts(fail, send=self.sent.append)
        alerts.note([READY])
        alerts.close()
        self.assertEqual((self.sent, alerts.counts()), ([], None))

    def test_noting_never_waits_for_a_send(self):
        release = threading.Event()
        self.addCleanup(release.set)
        alerts = factory_alerts.Alerts(lambda: True, send=lambda kind: release.wait(10))
        alerts.note([READY])
        alerts.note([FAILED])
        self.assertEqual(alerts.counts()[FAILED], 1)


class SavedChoiceTests(unittest.TestCase):
    def test_on_by_default_and_read_each_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary, WORKSPACE)
            directory.mkdir(mode=0o700)
            path = directory / "workspace.json"
            path.write_text(json.dumps({"id": WORKSPACE}))
            path.chmod(0o600)
            host = factory_orch_host.WorkspaceHost(None, path, {"id": WORKSPACE})
            self.assertTrue(host.alerts_enabled())
            with patch.dict(os.environ):
                os.environ.pop("OC_BOX_CONTAINER", None)
                workspace_preferences.set_preferences(
                    path, WORKSPACE, factory_alerts=False
                )
            self.assertFalse(host.alerts_enabled())
            (directory / workspace_preferences.FILE_NAME).write_text("{")
            self.assertFalse(host.alerts_enabled())


class CoordinatorAlertTests(OrchestratorCase):
    def alerts(self):
        self.sent, self.on = [], True
        self.current = factory_alerts.Alerts(lambda: self.on, send=self.sent.append)
        return self.current

    def counts(self):
        return self.call("orch_alerts")["counts"]

    def raised(self):
        return {kind: count for kind, count in self.counts().items() if count}

    def apply_run(self, run_id):
        self.call(
            "orch_apply",
            run_id=run_id,
            write_set=self.write_set(run_id),
            head=HEAD,
            ack_flags=False,
            ack_findings=False,
        )

    def test_a_plan_to_approve_then_a_result(self):
        run_id = self.start(approval="ask")
        self.in_state(run_id, "awaiting_plan")
        self.until(lambda: self.raised() == {WAITING: 1})
        self.call("orch_approve", run_id=run_id, plan_revision=1)
        self.in_state(run_id, "ready")
        self.until(lambda: self.raised() == {WAITING: 1, READY: 1})
        self.apply_run(run_id)
        self.in_state(run_id, "applied")
        self.assertEqual(self.raised(), {WAITING: 1, READY: 1})
        self.until(lambda: self.sent == [WAITING, READY])

    def test_each_new_question_once(self):
        run_id = self.building()
        self.request("per_1", "echo SECRET-COMMAND-WORDS")
        self.until(lambda: self.raised() == {WAITING: 1})
        self.request("per_1", "echo SECRET-COMMAND-WORDS")  # reported again
        (asked,) = self.view(run_id)["requests"]
        self.call(
            "orch_answer",
            run_id=run_id,
            request_id=asked["id"],
            answer="deny",
            message="",
        )
        self.assertEqual(self.raised(), {WAITING: 1})
        self.request("per_2", "echo two")
        self.until(lambda: self.raised() == {WAITING: 2})

    def test_stopping_and_discarding_say_nothing(self):
        run_id = self.building()
        self.call("orch_stop", run_id=run_id)
        self.in_state(run_id, "stopped")
        self.engines.hold.clear()
        ready = self.start()
        self.in_state(ready, "ready")
        self.call("orch_discard", run_id=ready)
        self.assertEqual(self.raised(), {READY: 1})

    def test_a_failed_run_but_not_one_that_oc_box_stop_ended(self):
        def fail(link, args):
            raise factory_orch_host.EngineFailure("engine", False)

        self.engines.override["rules"] = fail
        self.in_state(self.start(), "failed")
        self.until(lambda: self.raised() == {FAILED: 1})
        self.engines.override.clear()
        run_id = self.building()
        self.host.stop_token = "stopped-by-oc-box"
        # It has lost its container and leaves, so ask it directly.
        self.until(lambda: self.orchestrator.runs[run_id].state == "failed")
        self.assertEqual(self.current.counts()[FAILED], 1)

    def test_an_unfinished_apply_and_not_what_the_user_does_after(self):
        run_id = self.start()
        self.in_state(run_id, "ready")
        self.outcomes = [("uncertain", "uncertain")]
        self.apply_run(run_id)
        self.in_state(run_id, "uncertain")
        self.until(lambda: self.raised() == {READY: 1, UNCERTAIN: 1})
        self.engines.override["stage-recover"] = lambda link, args: {
            "state": "restored",
            "kept": [],
            "saved": [],
        }
        self.call("orch_recover", run_id=run_id)
        self.in_state(run_id, "ready")
        self.assertEqual(self.raised(), {READY: 1, UNCERTAIN: 1})

    def test_runs_restored_after_a_restart_say_nothing(self):
        ready = self.start()
        self.in_state(ready, "ready")
        busy = self.building()
        self.request("per_1", "echo hello")
        self.until(lambda: self.raised() == {WAITING: 1, READY: 1})
        first = self.sent
        self.shut_down()  # closing ends its runs, which raises nothing
        self.assertEqual(first, [READY, WAITING])
        self.engines.override["stage-describe"] = lambda link, args: {"error": "engine"}
        self.start_coordinator()
        self.assertEqual(self.view(busy)["state"], "failed")
        self.assertEqual(self.view(ready)["state"], "ready")
        self.assertEqual(self.raised(), {})
        self.assertEqual(self.sent, [])

    def test_a_restored_run_that_does_not_read_back_says_nothing(self):
        ready = self.start()
        self.in_state(ready, "ready")
        self.shut_down()
        self.engines.override["stage-describe"] = lambda link, args: {
            "error": "artifact"
        }
        self.start_coordinator()
        self.in_state(ready, "failed")
        self.assertEqual((self.raised(), self.sent), ({}, []))

    def test_an_apply_that_ends_unfinished_as_it_closes_still_alerts(self):
        run_id = self.start()
        self.in_state(run_id, "ready")
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def apply(ctx):
            entered.set()
            release.wait(10)
            return protocol.Outcome("uncertain", "uncertain")

        with patch.object(factory_orch.factory_orch_stages, "run_apply", apply):
            self.apply_run(run_id)
            self.assertTrue(entered.wait(10))
            closer = threading.Thread(target=self.orchestrator.close, daemon=True)
            closer.start()
            self.until(lambda: self.orchestrator.closing)
            release.set()
            closer.join(20)
        self.assertEqual(self.sent, [READY, UNCERTAIN])

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_the_screens_read_the_real_replies_across_a_restart(self):
        self.in_state(self.start(), "ready")
        self.until(lambda: self.raised() == {READY: 1})
        first = self.call("orch_alerts")
        self.shut_down()
        self.engines.override["stage-describe"] = lambda link, args: {
            "error": "engine"
        }
        self.start_coordinator()
        self.in_state(self.start(), "ready")
        self.until(lambda: self.raised() == {READY: 1})
        second = self.call("orch_alerts")
        # The later coordinator's one result is new, though the count is the same.
        texts = node(
            "const seen = rules.newAlerts(undefined, { ok: true, data: input[0] }).seen\n"
            "const next = rules.newAlerts(seen, { ok: true, data: input[1] })\n"
            "console.log(JSON.stringify(next.texts))",
            [first, second],
        )
        self.assertEqual(texts, [factory_alerts.TEXT[READY]])

    def test_off_applies_at_once(self):
        self.on = False
        run_id = self.start()
        self.in_state(run_id, "ready")
        self.assertIsNone(self.counts())
        self.assertEqual(self.sent, [])

    def test_polling_for_alerts_does_not_keep_it_running(self):
        self.orchestrator._touched -= 1000
        before = self.orchestrator._touched
        self.counts()
        self.assertEqual(self.orchestrator._touched, before)
        self.assertFalse(self.orchestrator.asked_within(500))
        self.call("orch_snapshot")
        self.assertTrue(self.orchestrator.asked_within(500))

    def test_nothing_of_a_run_is_in_an_alert(self):
        self.engines.plan = {**self.engines.plan, "summary": "EVIL-SUMMARY"}
        run_id = self.start(approval="ask", goal="EVIL-GOAL; rm -rf /")
        self.in_state(run_id, "awaiting_plan")
        self.until(lambda: self.sent == [WAITING])
        reply = json.dumps(self.counts())
        self.assertNotIn("EVIL", reply)
        self.assertNotIn(run_id, reply)


if __name__ == "__main__":
    unittest.main()
