import contextlib
import io
import termios
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import oc_box as box
from oc_box import workspace_service as service


def job(kind="shell", status="running"):
    return {"id": "job_" + kind, "kind": kind, "status": status}


BUSY = ({"ses_one": {"type": "running"}}, [job("shell"), job("subagent")])
IDLE = ({}, [])


class Terminal(io.StringIO):
    def isatty(self):
        return True

    def fileno(self):
        return 0


class QuitAskTests(unittest.TestCase):
    def run_offer(
        self,
        states,
        *,
        answer="",
        typed=(),
        terminal=True,
        interrupted=lambda: False,
    ):
        """Drive the question against successive server states (last one repeats)."""
        states = list(states)
        self.queries = 0
        self.prompts = []
        self.options = []
        typed = list(typed)
        stdin = Terminal() if terminal else io.StringIO()
        stdout = Terminal() if terminal else io.StringIO()
        stdin.readline = lambda: typed.pop(0)

        def api(_box, _data, _connection, _method, route, **options):
            self.options.append(options)
            state = states[0]
            if route.endswith("/job") and len(states) > 1:
                states.pop(0)
            if route.endswith("/active"):
                self.queries += 1
            if isinstance(state, Exception):
                if len(states) > 1:
                    states.pop(0)
                raise state
            return {"data": state[0 if route.endswith("/active") else 1]}

        def ask(*prompt):
            self.prompts.append(prompt)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with (
            patch.object(service, "api", side_effect=api),
            patch.object(service.sys, "stdin", stdin),
            patch.object(service.sys, "stdout", stdout),
            patch.object(
                service.select,
                "select",
                side_effect=lambda *_: ([stdin] if typed else [], [], []),
            ),
            patch.object(termios, "tcflush"),
            patch("builtins.input", side_effect=ask),
        ):
            service.offer_to_wait(box, {}, {}, interrupted=interrupted, interval=0)
        return stdout.getvalue()

    def test_idle_or_unreadable_server_asks_nothing(self):
        for state in (IDLE, box.BoxError("private"), ({}, [job(status="completed")])):
            with self.subTest(state=state):
                self.assertEqual(self.run_offer([state]), "")
                self.assertEqual(self.prompts, [])

    def test_stop_answers_return_without_waiting(self):
        for answer in ("s", " Stop ", EOFError(), KeyboardInterrupt()):
            with self.subTest(answer=answer):
                output = self.run_offer([BUSY], answer=answer)
                self.assertIn(
                    "Still running: 1 conversation turn, 1 background command, "
                    "1 background subagent.",
                    output,
                )
                self.assertEqual(self.queries, 1)

    def test_no_query_reads_what_the_user_is_typing(self):
        self.run_offer([BUSY, IDLE, IDLE])
        self.assertTrue(self.options)
        self.assertTrue(all(options.get("no_stdin") for options in self.options))

    def test_the_prompt_is_written_to_stdout(self):
        output = self.run_offer([BUSY], answer="s")
        self.assertIn("Wait or stop? [Enter/s]", output)
        self.assertEqual(self.prompts, [()])

    def test_a_running_subagent_is_not_also_counted_as_a_turn(self):
        child = dict(job("subagent"), childSessionID="ses_child")
        active = {"ses_one": {"type": "running"}, "ses_child": {"type": "running"}}
        output = self.run_offer([(active, [child])], answer="s")
        self.assertIn(
            "Still running: 1 conversation turn, 1 background subagent.", output
        )

    def test_wait_is_the_default_and_needs_two_quiet_checks(self):
        only_job = ({}, [job()])
        output = self.run_offer([BUSY, only_job, IDLE, only_job, IDLE, IDLE, BUSY])
        self.assertEqual(self.queries, 6)
        self.assertIn("Still running: 1 background command.", output)

    def test_stop_can_be_typed_while_waiting(self):
        self.run_offer([BUSY], typed=["later\n", "s\n"])
        self.assertEqual(self.queries, 1)

    def test_workspace_stop_or_lost_server_ends_the_wait(self):
        calls = iter((False, False, True))
        self.run_offer([BUSY], interrupted=lambda: next(calls))
        self.assertEqual(self.queries, 3)

    def test_failed_queries_do_not_stop_work_until_they_persist(self):
        failed = box.BoxError("private")
        self.run_offer([BUSY, failed, BUSY, IDLE, IDLE])
        self.assertEqual(self.queries, 5)
        output = self.run_offer([BUSY, failed])
        self.assertEqual(self.queries, 11)
        self.assertIn("can no longer be checked", output)
        self.assertNotIn("private", output)

    def test_undelivered_finished_jobs_are_awaited_but_not_forever(self):
        self.run_offer([BUSY, ({}, [job(status="completed")])])
        self.assertEqual(self.queries, 16)
        self.queries = 0
        self.run_offer([BUSY, ({}, [job(status="cancelled")])])
        self.assertEqual(self.queries, 3)

    def test_without_a_terminal_it_says_so_and_does_not_ask(self):
        output = self.run_offer([BUSY], terminal=False)
        self.assertIn("No terminal to ask on; stopping 1 conversation turn", output)
        self.assertEqual(self.prompts, [])

    def test_terminal_failure_falls_back_to_the_ordinary_stop(self):
        with patch.object(termios, "tcflush", side_effect=termios.error):
            stdin, stdout = Terminal(), Terminal()
            with (
                patch.object(
                    service,
                    "api",
                    side_effect=lambda *a, **_: {
                        "data": BUSY[0 if a[4].endswith("/active") else 1]
                    },
                ),
                patch.object(service.sys, "stdin", stdin),
                patch.object(service.sys, "stdout", stdout),
            ):
                service.offer_to_wait(box, {}, {}, interrupted=lambda: False)


class QuitOrderTests(unittest.TestCase):
    def test_the_question_precedes_every_stop_step(self):
        for label, stop_token, expected in (
            ("owner", None, ["wait_clients", "ask", "cancel", "settle", "sync"]),
            ("studio stop", "named", ["wait_clients", "cancel", "settle", "sync"]),
        ):
            with self.subTest(label):
                events = []
                record = lambda name, value=None, events=events: (
                    lambda *_a, **_k: events.append(name) or value
                )
                owner = SimpleNamespace(
                    connection={"url": "http://127.0.0.1:1", "password": "synthetic"},
                    publish=lambda _sid: None,
                    wait_clients=record("wait_clients"),
                    clients=0,
                    closing=True,
                    ready=True,
                    child=None,
                    _named_stop_token=stop_token,
                    _guest_stop_token=None,
                )
                data = {
                    "home": "/home/example",
                    "project": "/work/demo",
                    "id": "0" * 32,
                    "distro": "opensuse",
                    "container": "oc-box-synthetic",
                    "opencode_version": "2.6.7",
                }
                with (
                    patch.object(service, "Owner", SimpleNamespace),
                    patch.object(box.workspace_control, "observe", return_value=None),
                    patch.object(
                        box, "refresh_sessions", return_value={"last": "ses_demo"}
                    ),
                    patch.object(service, "client_command", return_value=["tui"]),
                    patch.object(box, "run_native_tui", return_value=0),
                    patch.object(service, "offer_to_wait", side_effect=record("ask")),
                    patch.object(
                        service,
                        "cancel_background_jobs_on_exit",
                        side_effect=record("cancel", 0),
                    ),
                    patch.object(service, "wait_history", side_effect=record("settle")),
                    patch.object(box, "sync_sessions", side_effect=record("sync")),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    box.launch_client(
                        Path("/nonexistent/workspace.json"),
                        data,
                        box.parser().parse_args(["start", "--resume"]),
                        "2.6.7",
                        None,
                        owner,
                    )
                self.assertEqual(events, expected)


if __name__ == "__main__":
    unittest.main()
