"""Multi-session discovery, archive isolation and source-deletion regressions."""

import argparse
import contextlib
import copy
import errno
import hashlib
from http.client import RemoteDisconnected
import io
import itertools
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from oc_box import (
    activity_log,
    history_overlap_writer,
    history_sync_engine,
    history_sync_reporting,
    host_archive_service,
    lifecycle_output,
    live_history_sync,
    oc_box as box,
    opencode_v2_io as v2,
    workspace_service,
)


class SessionSyncTests(unittest.TestCase):
    def test_startup_warning_only_reports_a_host_registration_for_v2(self):
        state = self.root / "host-warning-state"
        state.mkdir(mode=0o700)
        native = state / "opencode"
        native.mkdir(mode=0o700)
        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": str(state)}),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            patch.object(lifecycle_output, "record") as record,
        ):
            history_sync_reporting.warn_host_service("2.5.1")
            self.assertEqual(stderr.getvalue(), "")
            # A dangling registration proves the check does not need its body.
            (native / "service-demo.json").symlink_to(native / "missing")
            history_sync_reporting.warn_host_service("1.2.0")
            self.assertEqual(stderr.getvalue(), "")
            history_sync_reporting.warn_host_service("2.5.1")
        self.assertIn("Background history sync may defer", stderr.getvalue())
        record.assert_called_once_with(
            "lifecycle.notice", level="warn", reason="host-service-state"
        )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-session-sync-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root / "project"
        self.project.mkdir()
        environment = patch.dict(
            os.environ, {"OC_BOX_STATE_HOME": str(self.root / "state")}
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data["opencode_version"] = "2.2.6"
        box.atomic_json(self.path, self.data)

    def session(self, ident, updated=1, parent=None, *, directory=None, project=None):
        info = {
            "id": ident,
            "location": {"directory": directory or str(self.project)},
            "time": {"created": 1, "updated": updated},
            "title": ident,
        }
        if parent:
            info["parentID"] = parent
        if project:
            info["projectID"] = project
        return info

    def result(self, value):
        return subprocess.CompletedProcess([], 0, json.dumps(value), "")

    def test_audited_history_each_host_action_uses_a_fresh_pinned_service(self):
        pinned = SimpleNamespace(command=lambda _box: "/proc/123/fd/9")
        reader = SimpleNamespace(audited_host=pinned, remaining=lambda: 100)
        env = {"XDG_DATA_HOME": "/example/data"}
        active = []
        retired = []

        @contextlib.contextmanager
        def lease(host, environment, cwd, *, gate, deadline, version="2.4.3"):
            self.assertIs(host, pinned)
            self.assertEqual(environment, env)
            self.assertEqual(cwd, self.path.parent / "controller")
            self.assertIs(gate, box.history_recovery.admit)
            self.assertLessEqual(deadline - box.time.monotonic(), 60)
            self.assertEqual(version, current_release)
            self.assertEqual(active, [])
            endpoint = {
                "url": f"http://127.0.0.1:{12345 + len(retired)}",
                "password": f"synthetic-token-{len(retired)}",
            }
            active.append(endpoint)
            try:
                yield endpoint
            finally:
                retired.append(active.pop())

        def run(command, **options):
            self.assertEqual(len(active), 1)
            self.assertEqual(command[0], "/proc/123/fd/9")
            self.assertEqual(command[-2:], ["--server", active[0]["url"]])
            self.assertNotIn("--standalone", command)
            self.assertNotIn(active[0]["password"], command)
            self.assertEqual(
                options["env"], {**env, "OPENCODE_PASSWORD": active[0]["password"]}
            )
            self.assertTrue(options["private"])
            self.assertIs(options["stdin"], subprocess.DEVNULL)
            return subprocess.CompletedProcess(command, 0, "", "")

        for current_release in ("2.4.3", "2.5.0"):
            with self.subTest(release=current_release):
                retired.clear()
                data = {**self.data, "opencode_version": current_release}
                token = box.history_reader.CURRENT.set(reader)
                try:
                    with (
                        patch.object(
                            history_overlap_writer, "pinned_archive_service", lease
                        ),
                        patch.object(
                            box, "private_host_env", return_value=env
                        ) as preflight,
                        patch.object(box, "run", side_effect=run),
                    ):
                        for arguments in (
                            ("api", "get", "/api/session?parentID=ses_example&limit=1"),
                            ("session", "delete", "ses_example"),
                            ("import", str(self.root / "archive.json")),
                            ("export", "ses_example"),
                        ):
                            box._run_host_archive(self.path, data, *arguments)
                        self.assertEqual(preflight.call_count, 4)
                        self.assertEqual(len(retired), 4)
                        self.assertEqual(active, [])
                        with self.assertRaisesRegex(box.BoxError, "requires a bound"):
                            box.host_command(data, "export", "ses_example")
                finally:
                    box.history_reader.CURRENT.reset(token)

    def test_audited_destination_refusal_precedes_private_archive_replacement(self):
        reader = SimpleNamespace(audited_host=object())
        token = box.history_reader.CURRENT.set(reader)
        try:
            with (
                patch.object(
                    box.history_reader,
                    "export_pass",
                    return_value=contextlib.nullcontext(),
                ),
                patch.object(
                    box, "refresh_sessions", return_value={"sessions": ["ses_example"]}
                ),
                patch.object(
                    box,
                    "export_container_session",
                    return_value={
                        "info": self.session("ses_example"),
                        "messages": [],
                    },
                ),
                patch.object(
                    box,
                    "private_host_env",
                    side_effect=box.BoxError("destination refused"),
                ),
                self.assertRaisesRegex(box.BoxError, "destination refused"),
            ):
                box.sync_sessions(self.path, self.data, announce=False)
            self.assertEqual(list((self.path.parent / "history").iterdir()), [])
            self.assertFalse(box.session_file(self.path).exists())
        finally:
            box.history_reader.CURRENT.reset(token)

    def test_audited_matching_checkpoint_needs_native_readback(self):
        ident = "ses_example"
        data = {**self.data, "opencode_version": "2.4.3"}
        exported = {"info": self.session(ident), "messages": []}
        archived = box.archive_session(exported, data)
        target = self.path.parent / "history" / (archived["info"]["id"] + ".json")
        digest = box.atomic_json(target, archived, checksum=True)
        state = {
            "sessions": [ident],
            "synced": {ident: digest},
            "host_sessions": {ident: archived["info"]["id"]},
        }
        box.atomic_json(box.session_file(self.path), state)
        checkpoint = box.session_file(self.path).read_bytes()
        original = target.read_bytes()
        reader = SimpleNamespace(audited_host=object())
        token = box.history_reader.CURRENT.set(reader)
        try:
            for missing in (False, True):
                with self.subTest(missing=missing):
                    report = box.history_recovery.Report()
                    outcome = (
                        self.assertRaisesRegex(box.BoxError, "native archive missing")
                        if missing
                        else contextlib.nullcontext()
                    )
                    report_token = box.history_recovery.REPORT.set(report)
                    try:
                        with (
                            patch.object(box.history_reader, "export_pass"),
                            patch.object(box, "refresh_sessions", return_value=state),
                            patch.object(
                                box, "export_container_session", return_value=exported
                            ),
                            patch.object(box, "_run_host_archive") as native,
                            patch.object(box, "verify_host_archive") as readback,
                            outcome,
                        ):
                            if missing:
                                readback.side_effect = box.BoxError(
                                    "native archive missing"
                                )
                            box.sync_sessions(self.path, data, announce=False)
                        readback.assert_called_once_with(self.path, data, archived)
                        native.assert_not_called()
                    finally:
                        box.history_recovery.REPORT.reset(report_token)
                    self.assertEqual(report.unchanged_sessions, 0 if missing else 1)
                    self.assertEqual(
                        box.session_file(self.path).read_bytes(), checkpoint
                    )
                    self.assertEqual(target.read_bytes(), original)
        finally:
            box.history_reader.CURRENT.reset(token)

    def test_archive_checksum_preserves_json_bytes_and_rejects_an_unsafe_copy(self):
        private = self.root / "archive.json"
        value = {"text": "línea 🧪\r\n", "parts": [{"ok": True, "count": 1}]}
        expected = (json.dumps(value, indent=2) + "\n").encode()
        checksum = hashlib.sha256(expected).hexdigest()
        with patch.object(box.os, "fsync", wraps=os.fsync) as sync:
            self.assertEqual(
                box.atomic_json(private, value, durable=True, checksum=True), checksum
            )
        self.assertEqual(sync.call_count, 2)
        self.assertEqual(private.read_bytes(), expected)
        self.assertTrue(
            box._archive_matches_checkpoint(private, checksum, len(expected))
        )
        alias = self.root / "alias.json"
        alias.symlink_to(private)
        self.assertFalse(
            box._archive_matches_checkpoint(alias, checksum, len(expected))
        )
        self.assertFalse(
            box._archive_matches_checkpoint(private, "0" * 64, len(expected))
        )

    def test_history_archive_reuses_byte_identical_copies_and_bounds_buffering(self):
        private = self.root / "archive.json"
        original = {"text": "línea \\ 🧪\n", "messages": [{"text": "." * 70000}]}
        changed = {**original, "extra": ["other", True, None, 1.5]}
        expected = (json.dumps(original, indent=2) + "\n").encode()
        next_expected = (json.dumps(changed, indent=2) + "\n").encode()
        checksum = hashlib.sha256(expected).hexdigest()
        next_checksum = hashlib.sha256(next_expected).hexdigest()
        for cap, changed_encodings in ((1024 * 1024, 1), (1024, 1)):
            with (
                self.subTest(cap=cap),
                patch.object(box, "_HISTORY_ARCHIVE_BUFFER", cap),
                patch.object(
                    box, "_json_byte_chunks", wraps=box._json_byte_chunks
                ) as encode,
            ):
                box.atomic_json(private, original, checksum=True)
                previous_inode = private.stat().st_ino
                encode.reset_mock()
                self.assertEqual(
                    box._write_history_archive(private, original, checksum), checksum
                )
                self.assertEqual(private.stat().st_ino, previous_inode)
                self.assertEqual(encode.call_count, 1)
                self.assertEqual(private.read_bytes(), expected)
                self.assertEqual(list(self.root.glob("*.tmp")), [])

                encode.reset_mock()
                self.assertEqual(
                    box._write_history_archive(private, changed, checksum),
                    next_checksum,
                )
                self.assertEqual(encode.call_count, changed_encodings)
                self.assertEqual(private.read_bytes(), next_expected)
                self.assertEqual(list(self.root.glob("*.tmp")), [])

                # Even same-size corruption needs repair; the previously
                # verified host checkpoint is still the freshly computed hash.
                private.write_bytes(b"!" + next_expected[1:])
                self.assertEqual(
                    box._write_history_archive(private, changed, next_checksum),
                    next_checksum,
                )
                self.assertEqual(private.read_bytes(), next_expected)
                self.assertEqual(list(self.root.glob("*.tmp")), [])

                # Failed before_replace cleans up any oversized staging file.
                with self.assertRaises(RuntimeError):
                    box._write_history_archive(
                        private,
                        original,
                        next_checksum,
                        before_replace=lambda: (_ for _ in ()).throw(
                            RuntimeError("stop")
                        ),
                    )
                self.assertEqual(private.read_bytes(), next_expected)
                self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_json_byte_chunks_fast_archive_path_matches_json_dumps_byte_for_byte(self):
        cases = [
            {"info": {"id": "ses_1", "nested": {}}, "messages": []},
            {
                "info": {"id": "ses_2", "title": 'línea \\ 🧪\n"quoted"'},
                "messages": [
                    {"id": "msg_1", "type": "user", "text": "hello\nworld"},
                    {
                        "id": "msg_2",
                        "type": "assistant",
                        "content": [
                            {"type": "text", "text": "line1\nline2"},
                            {
                                "empty_dict": {},
                                "empty_list": [],
                                "vals": [True, False, None, 1.5],
                            },
                        ],
                    },
                ],
            },
            {
                "info": {"id": "ses_3"},
                "messages": [{"id": "msg_1", "text": "x" * 70000}],
                "oc_box_interrupted": {"assistant": 2},
            },
            {
                "info": {"id": "ses_3b", "meta": "m" * 600000},
                "messages": [{"id": f"msg_{i}", "text": "a" * 180000} for i in range(4)]
                + [{"id": "msg_huge", "text": "z" * 600000}],
            },
            {
                "messages": [{"a": 1}, {"b": [2, 3]}],
                "info": {"id": "ses_4"},
            },
            {"non_archive": [1, 2, 3]},
        ]
        for idx, sample in enumerate(cases):
            with self.subTest(case=idx):
                expected = (json.dumps(sample, indent=2) + "\n").encode("utf-8")
                actual = b"".join(box._json_byte_chunks(sample))
                self.assertEqual(actual, expected)

    def test_sync_archive_fast_copy_preserves_native_payload_and_bytes(self):
        ident = "ses_root"
        source = {
            "info": {
                **self.session(ident, parent="ses_parent"),
                "permissions": [{"action": "*"}],
                "metadata": {
                    "oc-box.archive": {"unknown": "keep"},
                    "nested": {"x": [1]},
                },
                "fork": {
                    "sessionID": "ses_parent",
                    "boundary": {"type": "through", "messageID": "msg_first"},
                },
            },
            "messages": [
                {"id": "msg_first", "type": "user", "text": "👋"},
                {
                    "id": "msg_compact",
                    "type": "compaction",
                    "metadata": {"keepID": "msg_first", "keep": ["text"]},
                },
            ],
            "ocBoxInterrupted": {"assistant": 1},
        }
        before = copy.deepcopy(source)
        expected = box.archive_session(before, self.data)
        observed = box.archive_session(source, self.data, copy_payload=False)
        self.assertEqual(source, before)
        self.assertEqual(json.dumps(observed, indent=2), json.dumps(expected, indent=2))
        self.assertIsNot(observed["info"]["metadata"], source["info"]["metadata"])
        self.assertIsNot(
            observed["messages"][1]["metadata"], source["messages"][1]["metadata"]
        )

    def test_sync_archive_fast_copy_preserves_v1_payload_and_bytes(self):
        source = {
            "info": {
                "id": "ses_parent",
                "directory": str(self.project),
                "parentID": "ses_other",
                "permission": {"edit": "allow"},
                "title": "Original",
            },
            "messages": [
                {
                    "info": {
                        "id": "msg_first",
                        "sessionID": "ses_parent",
                        "role": "user",
                    },
                    "parts": [
                        {
                            "id": "prt_first",
                            "sessionID": "ses_parent",
                            "messageID": "msg_first",
                            "type": "text",
                            "text": "é 🧪",
                        }
                    ],
                }
            ],
        }
        before = copy.deepcopy(source)
        expected = box.archive_session(before, self.data)
        observed = box.archive_session(source, self.data, copy_payload=False)
        self.assertEqual(source, before)
        self.assertEqual(json.dumps(observed, indent=2), json.dumps(expected, indent=2))
        observed["messages"][0]["parts"][0]["text"] = "different"
        self.assertEqual(source, before)

    def test_quiet_source_refusal_reports_only_validated_reason(self):
        for reason in ("queued-work", "private-unknown-value"):
            error = box.BoxError("private-native-error")
            error.history_source_category = reason
            report = box.history_recovery.Report(manual=True, reason="sync-failed")
            with (
                lifecycle_output.invocation("sync", self.root / "state"),
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                box._report_history_result(report, recovered=False, error=error)
            self.assertNotIn("private-", errors.getvalue())
            if reason == "queued-work":
                self.assertIn("(queued-work)", errors.getvalue())
                self.assertIn("standalone export was not retried", errors.getvalue())
            else:
                self.assertIn("verification did not finish", errors.getvalue())

    def test_manual_source_state_refusal_requires_inspection_in_both_output_modes(self):
        release = "2.4.2"
        data = {**self.data, "ready": True, "opencode_version": release}
        binding = SimpleNamespace(
            container="a" * 64, start_requested=True, start_verified=True
        )
        args = SimpleNamespace(
            command="sync", _opencode_release=release, import_session=None
        )
        for reason in (
            "project-state",
            "migration-state",
            "push-state",
            "workspace-state",
        ):
            for verbose in (False, True):
                error = workspace_service.HistorySource(box, data).fail(reason)
                with (
                    self.subTest(reason=reason, diagnostic=verbose),
                    lifecycle_output.invocation(
                        "sync", self.root / "state", verbose=verbose
                    ),
                    contextlib.redirect_stderr(io.StringIO()) as stderr,
                    patch.dict(
                        os.environ,
                        {"OC_BOX_STATE_HOME": str(self.root / "state")},
                        clear=True,
                    ),
                    patch.object(box, "check_private_output"),
                    patch.object(
                        box, "loading_stage", return_value=contextlib.nullcontext()
                    ),
                    patch.object(
                        box, "_capture_quiet_sync_binding", return_value=binding
                    ),
                    patch.object(box, "start_container"),
                    patch.object(box, "prepare_runtime"),
                    patch.object(box, "_verify_quiet_sync_source"),
                    patch.object(box, "_stop_quiet_sync_source") as stop,
                    patch.object(
                        workspace_service, "history_source", side_effect=error
                    ),
                    patch.object(box, "sync_sessions") as sync,
                    self.assertRaises(box.BoxError) as raised,
                ):
                    box.launch_environment(self.path, data, args)
                stop.assert_called_once_with({**data, "container": binding.container})
                sync.assert_not_called()
                self.assertIs(raised.exception, error)
                self.assertTrue(error.history_outcome_reported)
                (line,) = stderr.getvalue().splitlines()
                self.assertIn(f"private history source refused ({reason})", line)
                self.assertIn("Inspect the native state before retrying.", line)
                self.assertNotIn("'oc-box sync", line)

    def test_only_an_unclosed_wait_helper_is_reported_as_a_sync_that_did_not_run(self):
        new = (
            "History not synced: oc-box could not confirm that the read-only helper "
            "waiting for OpenCode closed cleanly. The sync at exit did not run, so "
            "it wrote nothing to the host. Container data retained. "
            "Run 'oc-box sync'."
        )
        old = (
            "History sync cleanup could not be verified. Container data retained. "
            "Inspect the workspace on the host "
        )
        retry, no_retry = "before retrying with 'oc-box sync'.", "before any retry."
        # A workspace stop ends the server with a signal status.
        cases = {
            "workspace-stopped": ({"server": 137}, new),
            "slow-exit": ({}, new),
            "interrupted": ({"interrupted": True}, new),
            "background-helper-killed-too": (
                {"server": 137, "background": {"write_clean": True}},
                new,
            ),
            "other-cleanup": ({"helper": False}, old + retry),
            "server-not-reaped": ({"server": None}, old + retry),
            "clients-left": ({"clients": 1}, old + retry),
            "stop-failed": ({"stop_fails": True}, old + retry),
            "stop-failed-after-interrupt": (
                {"interrupted": True, "stop_fails": True},
                old + retry,
            ),
            "lease-close-failed": ({"close_fails": True}, old + retry),
            "background-write-unverified": (
                {"background": {"write_clean": False}},
                old + retry,
            ),
            "background-still-running": (
                {"background": {"write_clean": True}, "alive": True},
                old + retry,
            ),
            "recovery-cleanup-failed": ({"recovery": True}, old + no_retry),
        }
        for name, (case, expected) in cases.items():
            release = "2.3.0" if case.get("recovery") else "2.2.6"
            args = SimpleNamespace(
                command="start",
                import_session=None,
                _opencode_release=release,
                resume=True,
                new=False,
                model=None,
            )
            server = case.get("server", 0)

            class Owner:
                def __init__(self, *_args, **_kwargs):
                    self.connection = {"url": "http://127.0.0.1:7777"}
                    self.ready, self._guest_stop_token = True, None
                    self._named_stop_token = None
                    self.clients = case.get("clients", 0)
                    self.child = SimpleNamespace(returncode=server, poll=lambda: server)
                    self.publish = self.wait_clients = Mock()

                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    if case.get("close_fails"):
                        raise box.BoxError("private-lease-error")

            def wait(*_args, **_kwargs):
                error = (
                    KeyboardInterrupt()
                    if case.get("interrupted")
                    else box.HistoryWaitTimeout("private", recovery_eligible=True)
                )
                error.history_source_cleanup_failed = True
                if case.get("helper", True):
                    error.history_wait_helper_unconfirmed = True
                raise error

            def recover(*_args, **_kwargs):
                box.history_recovery.REPORT.get().reason = "cleanup-unverified"
                return False

            background = case.get("background")
            live_sync = Mock(touched_sessions=None, host_uncertain_sessions=None)
            live_sync.is_alive.return_value = case.get("alive", False)
            live_sync.stop.return_value = {**(background or {}), "clean_stop": False}
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.ExitStack() as fixture:
                for mock in (
                    lifecycle_output.invocation("start", self.root / "state"),
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                    patch.dict(
                        os.environ, {"XDG_STATE_HOME": str(self.root / "host-state")}
                    ),
                    patch.object(
                        box, "loading_stage", return_value=contextlib.nullcontext()
                    ),
                    patch.object(box, "check_private_output"),
                    patch.object(box, "start_container"),
                    patch.object(box, "prepare_runtime"),
                    patch.object(box, "run_native_tui", return_value=0),
                    patch.object(box, "list_container_sessions", return_value=[]),
                    patch.object(
                        box,
                        "stop_container",
                        side_effect=box.BoxError("private-stop-error")
                        if case.get("stop_fails")
                        else None,
                    ),
                    patch.object(
                        box,
                        "effective_live_history_sync",
                        return_value=background is not None,
                    ),
                    patch.object(workspace_service, "Owner", Owner),
                    patch.object(workspace_service, "client_command", return_value=[]),
                    patch.object(
                        workspace_service,
                        "api",
                        return_value={"data": {"id": "ses_new"}},
                    ),
                    patch.object(
                        workspace_service, "live_worker_eligible", return_value=True
                    ),
                    patch.object(workspace_service, "wait_history", side_effect=wait),
                    patch.object(
                        host_archive_service, "_can_pin_child", return_value=True
                    ),
                    patch.object(
                        live_history_sync,
                        "LiveBackgroundSync",
                        return_value=live_sync,
                    ),
                    patch.object(
                        box.history_recovery,
                        "capture",
                        return_value=SimpleNamespace(container_id="a" * 64)
                        if case.get("recovery")
                        else None,
                    ),
                    patch.object(box.history_recovery, "recover", side_effect=recover),
                ):
                    fixture.enter_context(mock)
                journal = fixture.enter_context(
                    patch.object(lifecycle_output, "record")
                )
                raised = (
                    box.BoxError
                    if case.get("stop_fails") or case.get("close_fails")
                    else KeyboardInterrupt
                    if case.get("interrupted")
                    else None
                )
                with self.subTest(name):
                    if raised:
                        with self.assertRaises(raised):
                            box.launch_environment(self.path, self.data, args)
                    else:
                        self.assertEqual(
                            box.launch_environment(self.path, self.data, args), 1
                        )
                    said = [
                        line
                        for line in stderr.getvalue().splitlines()
                        if line.startswith("History ")
                    ]
                    self.assertEqual(said, [expected])
                    (result,) = [
                        call.kwargs
                        for call in journal.call_args_list
                        if call.args == ("history.result",)
                    ]
                    self.assertEqual(
                        (result["level"], result["reason"], result["outcome"]),
                        ("error", "cleanup-unverified", "failure"),
                    )

    def test_concise_outcome_waits_for_native_verification_source_and_final_stop(self):
        cases = {
            "live": ("start", "History synced.", None),
            "live-omissions": (
                "start",
                "History synced. Unfinished work from an interrupted run was left out; it stays in the workspace.",
                None,
            ),
            "manual-omissions": (
                "sync",
                "History synced. Unfinished work from an interrupted run was left out; it stays in the workspace.",
                None,
            ),
            "empty": ("sync", "No history to sync.", None),
            "partial": (
                "sync",
                "History partially synced: some sessions were still unsettled.",
                box.HistoryPending,
            ),
            "unsettled": (
                "sync",
                "History not synced: some sessions were still unsettled.",
                box.HistoryPending,
            ),
            "pending-stop": (
                "sync",
                "History sync cleanup could not be verified.",
                box.BoxError,
            ),
            "unverified": (
                "sync",
                "History not synced: verification did not finish.",
                box.BoxError,
            ),
            "source-close": (
                "sync",
                "History sync cleanup could not be verified.",
                box.BoxError,
            ),
            "owner-close": (
                "start",
                "History sync cleanup could not be verified.",
                box.BoxError,
            ),
            "owner-exit": (
                "start",
                "History sync cleanup could not be verified.",
                None,
            ),
            "final-stop": (
                "start",
                "History sync cleanup could not be verified.",
                box.BoxError,
            ),
            "interrupt": (
                "start",
                "History not synced: the operation was interrupted.",
                KeyboardInterrupt,
            ),
        }
        matrix = [(case, False) for case in cases] + [
            (case, True)
            for case in (
                "live-omissions",
                "partial",
                "unsettled",
                "pending-stop",
                "owner-close",
                "owner-exit",
                "final-stop",
            )
        ]
        legacy_success = "Session history synced to your normal host OpenCode database."
        for case, verbose in matrix:
            command, message, error = cases[case]
            with self.subTest(case=case, diagnostic=verbose):
                events, host = [], {}
                args = SimpleNamespace(
                    command=command,
                    import_session=None,
                    _opencode_release="2.2.6",
                    resume=True,
                    new=False,
                    model=None,
                )
                good = self.session(f"ses_good_{case.replace('-', '_')}_{int(verbose)}")
                omitted = case.endswith("-omissions")
                pending = self.session("ses_pending_private")
                infos = [] if case == "empty" else [good]
                if case in ("partial", "pending-stop"):
                    infos.insert(0, pending)
                elif case == "unsettled":
                    infos = [pending]
                owner = SimpleNamespace(
                    connection={"url": "http://127.0.0.1:7777"},
                    publish=Mock(),
                    wait_clients=Mock(),
                    clients=0,
                    child=SimpleNamespace(returncode=7 if case == "owner-exit" else 0),
                )

                @contextlib.contextmanager
                def source(*_args, **_kwargs):
                    token = workspace_service.CONNECTION.set(owner.connection)
                    try:
                        yield owner
                    finally:
                        workspace_service.CONNECTION.reset(token)
                        events.append("lease closed")
                        if case in ("source-close", "owner-close"):
                            raise box.BoxError("private-lease-error")

                def export(_data, ident):
                    if ident == pending["id"]:
                        error = box.HistoryPending("private-pending-error")
                        error.history_pending_reason = "assistant-tail"
                        raise error
                    result = {"info": copy.deepcopy(good), "messages": []}
                    if omitted:
                        result[v2.INTERRUPTED] = {"assistant": 2}
                    return result

                def host_run(argv, **_kwargs):
                    if "import" in argv:
                        archived = box.read_json(Path(argv[-2]))
                        archived["info"]["location"] = {
                            "directory": str(self.path.parent / "controller")
                        }
                        host[archived["info"]["id"]] = archived
                        events.append("imported")
                    elif "export" in argv:
                        archived = copy.deepcopy(host[argv[-2]])
                        if case == "unverified":
                            archived["info"]["title"] = "private-verification-mismatch"
                        events.append("host export checked")
                        return self.result(archived)
                    elif "api" in argv:
                        # No such conversation, so a mismatch is reported as it is.
                        missing = self.result({"_tag": "SessionNotFoundError"})
                        missing.returncode = 1
                        return missing
                    else:
                        self.fail("Unexpected native command.")
                    return self.result(None)

                def stop(_data):
                    events.append("final stop")
                    self.assertIsNone(workspace_service.live_connection())
                    self.assertFalse(stdout.getvalue().startswith("History synced."))
                    self.assertNotIn(legacy_success, stdout.getvalue())
                    self.assertNotIn("Pending reasons:", stderr.getvalue())
                    if not verbose:
                        self.assertEqual(stderr.getvalue(), "")
                    if case in ("final-stop", "pending-stop"):
                        raise box.BoxError("private-stop-error")

                def record(event, **details):
                    if event == "history.result":
                        events.append(event)
                        self.assertEqual(events[-2], "final stop")

                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.ExitStack() as fixture:
                    fixture.enter_context(
                        lifecycle_output.invocation(
                            command, self.root / "state", verbose=verbose
                        )
                    )
                    fixture.enter_context(contextlib.redirect_stdout(stdout))
                    fixture.enter_context(contextlib.redirect_stderr(stderr))
                    fixture.enter_context(
                        patch.dict(
                            os.environ,
                            {"XDG_STATE_HOME": str(self.root / "host-state")},
                        )
                    )
                    journal = fixture.enter_context(
                        patch.object(lifecycle_output, "record", side_effect=record)
                    )
                    for mock in (
                        patch.object(
                            box, "loading_stage", return_value=contextlib.nullcontext()
                        ),
                        patch.object(box, "check_private_output"),
                        patch.object(box, "start_container"),
                        patch.object(box, "prepare_runtime"),
                        patch.object(box, "run_native_tui", return_value=0),
                        patch.object(workspace_service, "Owner", side_effect=source),
                        patch.object(
                            workspace_service, "client_command", return_value=[]
                        ),
                        patch.object(
                            workspace_service, "history_source", side_effect=source
                        ),
                        patch.object(
                            workspace_service,
                            "wait_history",
                            side_effect=KeyboardInterrupt
                            if case == "interrupt"
                            else None,
                        ),
                        patch.object(
                            box, "list_container_sessions", return_value=infos
                        ),
                        patch.object(
                            box, "export_container_session", side_effect=export
                        ),
                        patch.object(box, "run", side_effect=host_run),
                        patch.object(box, "stop_container", side_effect=stop),
                    ):
                        fixture.enter_context(mock)
                    if error is None:
                        self.assertEqual(
                            box.launch_environment(self.path, self.data, args), 0
                        )
                    else:
                        with self.assertRaises(error) as raised:
                            box.launch_environment(self.path, self.data, args)
                        self.assertEqual(
                            getattr(
                                raised.exception, "history_outcome_reported", False
                            ),
                            not verbose or case in ("partial", "unsettled"),
                        )
                        if case == "pending-stop":
                            self.assertEqual(
                                str(raised.exception), "private-stop-error"
                            )
                if verbose:
                    self.assertIn("oc-box: History sync summary:", stdout.getvalue())
                    self.assertEqual(
                        stdout.getvalue().splitlines().count(legacy_success),
                        int(omitted),
                    )
                    if omitted:
                        self.assertIn("omits from its export", stdout.getvalue())
                    if case in ("partial", "unsettled"):
                        self.assertIn(
                            "Pending reasons: unfinished assistant message "
                            "at the end of the session: 1.",
                            stderr.getvalue(),
                        )
                        self.assertNotIn(pending["id"], stderr.getvalue())
                    elif case == "pending-stop":
                        self.assertIn(
                            "Inspect the workspace before retrying with 'oc-box sync'.",
                            stderr.getvalue(),
                        )
                        self.assertNotIn("Retry with 'oc-box sync'", stderr.getvalue())
                        self.assertNotIn("Pending reasons:", stderr.getvalue())
                else:
                    lines = [
                        line
                        for line in stdout.getvalue().splitlines()
                        if not line.startswith("oc-box: ")
                    ] + stderr.getvalue().splitlines()
                    self.assertEqual(len(lines), 1)
                    self.assertTrue(lines[0].startswith(message), lines)
                    self.assertNotIn("private-", lines[0])
                    self.assertNotIn("Interrupted work may be incomplete", lines[0])
                if case in ("partial", "unsettled"):
                    self.assertEqual(stderr.getvalue().count(message), 1)
                    self.assertIn("pending: 1.", stderr.getvalue())
                    self.assertIn(
                        "Sync does not settle unfinished work.", stderr.getvalue()
                    )
                    self.assertNotIn("Retry with 'oc-box sync'", stderr.getvalue())
                    self.assertNotIn("private-pending-error", stderr.getvalue())
                    self.assertEqual(
                        "--lifecycle-diagnostics" in stderr.getvalue(), not verbose
                    )
                self.assertEqual(
                    events[-3:], ["lease closed", "final stop", "history.result"]
                )
                self.assertEqual(events.count("history.result"), 1)
                for sentinel in (
                    "private-pending-error",
                    "private-lease-error",
                    "private-stop-error",
                    "private-verification-mismatch",
                    good["id"],
                    pending["id"],
                ):
                    self.assertNotIn(sentinel, repr(journal.call_args_list))
                passes = [
                    call.kwargs
                    for call in journal.call_args_list
                    if call.args == ("history.pass",)
                ]
                if case == "interrupt":
                    self.assertEqual(passes, [])
                else:
                    self.assertEqual(passes[0]["stage"], "private-endpoint")
                    self.assertEqual(
                        passes[0]["metrics"]["updated"],
                        int(case not in ("empty", "unsettled", "unverified")),
                    )
                    state = box.session_state(self.path)
                    self.assertEqual(
                        good["id"] in state.get("synced", {}),
                        bool(passes[0]["metrics"]["updated"]),
                    )
                    self.assertEqual(passes[0]["metrics"]["interrupted"], int(omitted))
                    if omitted:
                        ident = state["host_sessions"][good["id"]]
                        annotation = host[ident]["info"]["metadata"]["oc-box.archive"]
                        self.assertEqual(annotation["interrupted"], {"assistant": 2})

    def test_pre_history_stop_failure_reports_shutdown_not_history(self):
        args = SimpleNamespace(
            command="start", _opencode_release="2.2.6", import_session=None
        )
        for stop_error, diagnostic in (
            (None, False),
            (box.BoxError("private-native-stop-error"), False),
            (box.BoxError("native-stop-error"), True),
            (KeyboardInterrupt(), False),
            (SystemExit(7), False),
        ):
            startup_error = box.BoxError("actionable-startup-error")
            output, errors = io.StringIO(), io.StringIO()
            with (
                self.subTest(stop_error=type(stop_error), diagnostic=diagnostic),
                patch.object(
                    sys,
                    "argv",
                    [
                        "oc-box",
                        "start",
                        *(["--lifecycle-diagnostics"] if diagnostic else []),
                    ],
                ),
                patch.object(
                    box,
                    "main",
                    side_effect=lambda: box.launch_environment(
                        self.path, self.data, args
                    ),
                ),
                patch.object(box, "check_private_output"),
                patch.object(box, "start_container"),
                patch.object(box, "prepare_runtime", side_effect=startup_error),
                patch.object(box, "stop_container", side_effect=stop_error) as stop,
                patch.object(box, "sync_sessions") as sync,
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(errors),
            ):
                if isinstance(stop_error, SystemExit):
                    with self.assertRaises(SystemExit) as raised:
                        box.entrypoint()
                    self.assertIs(raised.exception, stop_error)
                    self.assertEqual(raised.exception.code, 7)
                else:
                    self.assertEqual(
                        box.entrypoint(),
                        130 if isinstance(stop_error, KeyboardInterrupt) else 1,
                    )
            stop.assert_called_once_with(self.data)
            sync.assert_not_called()
            self.assertNotIn("History", output.getvalue() + errors.getvalue())
            self.assertNotIn("oc-box sync", errors.getvalue())
            if stop_error is None:
                self.assertIn(str(startup_error), errors.getvalue())
                self.assertNotIn("Workspace shutdown", errors.getvalue())
            else:
                notice = (
                    "oc-box: Workspace shutdown could not be verified. "
                    "Container data retained; inspect the workspace on the host."
                )
                self.assertEqual(errors.getvalue().count(notice), 1)
                self.assertNotIn("private-native-stop-error", errors.getvalue())
                if diagnostic:
                    self.assertEqual(errors.getvalue().count("native-stop-error"), 1)

    def test_an_interrupted_removal_keeps_its_remedy_when_cleanup_repeats_it(self):
        args = argparse.Namespace(
            command="sync",
            resume=False,
            new=False,
            import_session=None,
            model=None,
            opencode_args=[],
        )
        remedy = box.InterruptedRemoval("run 'podman rm --force fixture'")
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["oc-box", "sync"]),
            patch.object(
                box,
                "main",
                side_effect=lambda: box.launch_environment(self.path, self.data, args),
            ),
            patch.object(box, "check_private_output"),
            patch.object(box.dependencies, "require"),
            patch.object(
                box,
                "detect_opencode_release",
                return_value=self.data.get("opencode_version", "1.18.25"),
            ),
            patch.object(box, "start_container", side_effect=remedy),
            patch.object(box, "stop_container", side_effect=remedy),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(box.entrypoint(), 1)
        self.assertIn("podman rm --force fixture", errors.getvalue())

    def test_inventory_pages_include_children_and_archived_sessions(self):
        root = self.session("ses_root")
        child = self.session("ses_child", parent="ses_root")
        child["time"]["archived"] = 2
        calls = []

        def request(method, target):
            calls.append((method, target))
            return (
                {"data": [root], "cursor": {"next": "next/+?="}}
                if len(calls) == 1
                else {"data": [child], "cursor": {"next": None}}
            )

        self.assertEqual(
            v2.session_inventory(request, str(self.project)), [root, child]
        )
        self.assertIn("cursor=next%2F%2B%3F%3D", calls[1][1])
        self.assertNotIn("parentID", calls[0][1])
        self.assertNotIn("archived=", calls[0][1])

    def test_inventory_rejects_bad_pages_duplicates_and_cursor_loops(self):
        entry = self.session("ses_root")
        pages = {
            "nonobject": [None],
            "missing cursor": [{"data": []}],
            "bad entry": [{"data": [None], "cursor": {}}],
            "foreign directory": [
                {"data": [self.session("ses_foreign")], "cursor": {}}
            ],
            "duplicate": [
                {"data": [entry], "cursor": {"next": "next"}},
                {"data": [entry], "cursor": {}},
            ],
            "cursor loop": [
                {"data": [], "cursor": {"next": "next"}},
                {"data": [], "cursor": {"next": "next"}},
            ],
            "bad cursor": [{"data": [], "cursor": {"next": 1}}],
        }
        pages["foreign directory"][0]["data"][0]["location"]["directory"] = "/foreign"
        for name, responses in pages.items():
            with self.subTest(name=name):
                iterator = iter(responses)
                with self.assertRaises(ValueError):
                    v2.session_inventory(lambda *_: next(iterator), str(self.project))

    def test_live_inventory_reuses_endpoint_through_private_stdin_only(self):
        connection = {
            "workspace": self.data["id"],
            "url": "http://127.0.0.1:1234",
            "password": "synthetic-private-password",
        }
        token = workspace_service.CONNECTION.set(connection)
        try:
            with patch.object(
                box, "run", return_value=self.result([self.session("ses_root")])
            ) as run:
                values = box.list_container_sessions(self.data)
            self.assertEqual(values[0]["id"], "ses_root")
            call = run.call_args
            self.assertEqual(
                json.loads(call.kwargs["input"])["endpoint"],
                {key: connection[key] for key in ("url", "password")},
            )
            self.assertNotIn(connection["password"], " ".join(call.args[0]))
            self.assertTrue(call.kwargs["private"])
        finally:
            workspace_service.CONNECTION.reset(token)

    def test_refresh_reconciles_missing_sources_without_selecting_children(self):
        state = {
            "sessions": ["ses_deleted", "ses_root"],
            "last": "ses_deleted",
            "host_sessions": {"ses_deleted": "ses_archive_deleted"},
            "synced": {"ses_deleted": "retained-digest"},
        }
        box.atomic_json(box.session_file(self.path), state)
        listing = [
            self.session("ses_root", 2),
            self.session("ses_child", 100, "ses_root"),
        ]
        with patch.object(box, "run", return_value=self.result(listing)):
            refreshed = box.refresh_sessions(self.path, self.data)
        self.assertEqual(refreshed["sessions"], ["ses_root"])
        self.assertEqual(refreshed["last"], "ses_root")
        self.assertEqual(refreshed["missing"], ["ses_deleted"])
        self.assertEqual(refreshed["host_sessions"], state["host_sessions"])
        self.assertEqual(refreshed["synced"], state["synced"])

    def test_refresh_stops_tracking_agents_but_keeps_their_host_copy_records(self):
        records = {"ses_root": "a", "ses_child": "b"}
        box.atomic_json(
            box.session_file(self.path),
            {
                "sessions": ["ses_root", "ses_child"],
                "last": "ses_root",
                "host_sessions": {"ses_root": "ses_x", "ses_child": "ses_y"},
                "synced": dict(records),
                "export_digests": dict(records),
                "db_hashes": dict(records),
            },
        )
        listing = [
            self.session("ses_root", 2),
            self.session("ses_child", 100, "ses_root"),
        ]
        with patch.object(box, "run", return_value=self.result(listing)):
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["sessions"], ["ses_root"])
        self.assertEqual(state["missing"], [])
        self.assertEqual(state["export_digests"], {"ses_root": "a"})
        self.assertEqual(state["db_hashes"], {"ses_root": "a"})
        self.assertEqual(state["synced"], records)
        self.assertEqual(state["host_sessions"]["ses_child"], "ses_y")

    def test_refresh_covers_a_main_conversation_moved_outside_the_project_folder(
        self,
    ):
        listing = [
            self.session("ses_root", 2),
            self.session("ses_moved", 100, directory="/elsewhere", project="prj"),
        ]
        with patch.object(box, "run", return_value=self.result(listing)):
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["sessions"], ["ses_root", "ses_moved"])
        self.assertEqual(state["elsewhere"], ["ses_moved"])
        # Resuming stays with conversations in the project folder.
        self.assertEqual(state["last"], "ses_root")
        with patch.object(box, "run", return_value=self.result(listing[:1])):
            state = box.refresh_sessions(self.path, self.data)
        self.assertNotIn("elsewhere", state)
        self.assertEqual(state["missing"], ["ses_moved"])

    def test_inventory_from_another_folder_must_name_its_project(self):
        listing = [self.session("ses_stray", directory="/elsewhere")]
        with patch.object(box, "run", return_value=self.result(listing)):
            with self.assertRaisesRegex(box.BoxError, "inventory entry"):
                box.list_container_sessions(self.data)

    def test_checked_purge_inventory_still_tracks_agents(self):
        listing = [self.session("ses_root"), self.session("ses_child", 2, "ses_root")]
        state = box.refresh_sessions(self.path, self.data, inventory=listing)
        self.assertEqual(state["sessions"], ["ses_root", "ses_child"])

    def test_export_accepts_another_folder_only_for_a_listed_moved_conversation(self):
        exported = {
            "info": self.session("ses_moved", directory="/elsewhere", project="prj"),
            "messages": [],
        }
        with patch.object(
            box, "run_v2_history", return_value=self.result({"data": exported})
        ) as history:
            history.return_value.quiet_export_envelope = True
            with patch.object(box, "validate_session_export"):
                with self.assertRaisesRegex(box.BoxError, "moved outside"):
                    box.export_container_session(self.data, "ses_moved")
                self.assertEqual(
                    box.export_container_session(self.data, "ses_moved", moved=True),
                    exported,
                )

    def listing_routes(self, calls, *, folder, whole, projects):
        def request(method, target):
            calls.append(target)
            if target == "/api/project":
                if isinstance(projects, Exception):
                    raise projects
                return projects
            rows = whole if target.startswith("/api/session?project=") else folder
            return {"data": rows, "cursor": {"next": None}}

        return request

    def test_inventory_adds_the_git_projects_conversations_from_other_folders(self):
        # Callers of the folder listing itself never ask about projects.
        calls = []
        request = self.listing_routes(calls, folder=[], whole=[], projects=[])
        self.assertEqual(v2.session_inventory(request, str(self.project)), [])
        self.assertEqual(len(calls), 1)
        root = self.session("ses_root", project="prj")
        older = self.session("ses_before_git", project="old")
        moved = self.session("ses_moved", directory="/elsewhere", project="prj")
        other = self.session("ses_other", directory="/other", project="oth")
        git = {"id": "prj", "canonical": str(self.project), "vcs": "git"}
        folder, everything = [root, older], [root, older, moved]
        cases = {
            "git project": ([git], everything),
            "recorded at another clone": ([{**git, "canonical": "/clone"}], everything),
            "not git": ([{**git, "vcs": None}], folder),
            "another repository": ([{**git, "id": "oth", "canonical": "/o"}], folder),
            "shared id of repositories without commits": (
                [{**git, "id": "global"}],
                folder,
            ),
        }
        for name, (projects, expected) in cases.items():
            with self.subTest(name=name):
                request = self.listing_routes(
                    [],
                    folder=[root, older],
                    # A server that ignores the filter returns other projects too.
                    whole=[root, moved, other],
                    projects=projects,
                )
                self.assertEqual(
                    v2.sync_inventory(request, str(self.project)), expected
                )
        nameless = self.session("ses_nameless", directory="/elsewhere")
        refused = {
            "missing route": (HTTPError("/api/project", 404, "no", {}, None), []),
            "server failure": (HTTPError("/api/project", 500, "no", {}, None), []),
            "wrapped reply": ({"data": [git]}, []),
            "entry without a folder": ([{"id": "prj", "vcs": "git"}], []),
            "conversation without a project": ([git], [nameless]),
        }
        for name, (projects, whole) in refused.items():
            with self.subTest(name=name):
                request = self.listing_routes(
                    [], folder=[root], whole=whole, projects=projects
                )
                with self.assertRaises((HTTPError, ValueError, v2.FixedError)):
                    v2.sync_inventory(request, str(self.project))

    def test_empty_inventory_clears_resume_and_rediscovery_clears_missing(self):
        box.atomic_json(
            box.session_file(self.path), {"sessions": ["ses_root"], "last": "ses_root"}
        )
        with patch.object(box, "run", return_value=self.result([])):
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["sessions"], [])
        self.assertIsNone(state["last"])
        self.assertEqual(state["missing"], ["ses_root"])
        with patch.object(
            box, "run", return_value=self.result([self.session("ses_root")])
        ):
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["missing"], [])
        self.assertEqual(state["last"], "ses_root")

    def test_archived_roots_remain_in_sync_inventory_but_are_not_automatic_resume_targets(
        self,
    ):
        archived = self.session("ses_archived", 100)
        archived["time"]["archived"] = 101
        available = self.session("ses_available", 2)
        child = self.session("ses_child", 200, "ses_available")
        with patch.object(
            box, "run", return_value=self.result([archived, available, child])
        ):
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["last"], "ses_available")
        self.assertEqual(set(state["sessions"]), {"ses_archived", "ses_available"})
        with patch.object(box, "run", return_value=self.result([archived])):
            state = box.refresh_sessions(self.path, self.data)
        self.assertIsNone(state["last"])
        self.assertEqual(state["sessions"], ["ses_archived"])
        archived["time"]["archived"] = 0
        with patch.object(box, "run", return_value=self.result([archived])):
            state = box.refresh_sessions(self.path, self.data)
        self.assertIsNone(state["last"])
        self.assertEqual(state["sessions"], ["ses_archived"])

    def test_invalid_or_failed_inventory_does_not_change_resume_or_archive_state(self):
        box.atomic_json(
            box.session_file(self.path), {"sessions": ["ses_root"], "last": "ses_root"}
        )
        before = box.session_file(self.path).read_bytes()
        invalid = [
            None,
            {"data": []},
            [None],
            [self.session("invalid")],
            [self.session("ses_root"), self.session("ses_root")],
            [{**self.session("ses_root"), "location": None}],
            [{**self.session("ses_root"), "time": {}}],
        ]
        for value in invalid:
            with (
                self.subTest(value=value),
                patch.object(box, "run", return_value=self.result(value)),
            ):
                with self.assertRaises(box.BoxError):
                    box.sync_sessions(self.path, self.data)
                self.assertEqual(box.session_file(self.path).read_bytes(), before)
                self.assertFalse((self.path.parent / "history").exists())
        with patch.object(
            box, "run", side_effect=box.BoxError("synthetic transport failure")
        ):
            with self.assertRaises(box.BoxError):
                box.sync_sessions(self.path, self.data)
        self.assertEqual(box.session_file(self.path).read_bytes(), before)

    def test_deleted_source_keeps_last_archive_while_a_live_fork_syncs_idempotently(
        self,
    ):
        dead_archive = self.path.parent / "history" / "ses_old_archive.json"
        box.atomic_json(dead_archive, {"retained": "last good transcript"})
        before = dead_archive.read_bytes()
        box.atomic_json(
            box.session_file(self.path),
            {
                "sessions": ["ses_deleted"],
                "last": "ses_deleted",
                "host_sessions": {"ses_deleted": "ses_old_archive"},
            },
        )
        fork = self.session("ses_fork", 2)
        fork["fork"] = {
            "sessionID": "ses_root",
            "boundary": {"type": "before", "messageID": "msg_boundary"},
        }
        infos = [self.session("ses_root"), fork]
        exports = {item["id"]: {"info": item, "messages": []} for item in infos}
        host, imports = {}, []

        def host_run(command, **_kwargs):
            if "import" in command:
                archived = box.read_json(Path(command[-2]))
                imports.append(archived["info"]["id"])
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                host[archived["info"]["id"]] = archived
            elif "export" in command:
                return self.result(host[command[-2]])
            elif "api" in command:
                return self.result({"data": [], "cursor": {}})
            elif "delete" in command:
                host.pop(command[-2])
            return self.result(None)

        output = io.StringIO()
        with (
            patch.object(
                box, "list_container_sessions", return_value=infos
            ) as inventory,
            patch.object(
                box,
                "export_container_session",
                side_effect=lambda _, ident: copy.deepcopy(exports[ident]),
            ) as export,
            patch.object(box, "run", side_effect=host_run) as run,
            patch("sys.stdout", output),
        ):
            box.sync_sessions(self.path, self.data)
            self.assertEqual(len(imports), 2)
            box.sync_sessions(self.path, self.data)
            self.assertEqual(len(imports), 2)
            exports["ses_fork"]["info"]["title"] = "Changed fork"
            box.sync_sessions(self.path, self.data)
        self.assertEqual(inventory.call_count, 3)
        self.assertEqual(export.call_count, 6)
        self.assertEqual(len(imports), 3)
        summaries = [
            line
            for line in output.getvalue().splitlines()
            if line.startswith("oc-box: History sync summary:")
        ]
        self.assertEqual(len(summaries), 3)
        for summary, unchanged, updated in zip(summaries, (0, 2, 1), (2, 0, 1)):
            self.assertRegex(
                summary,
                r"^oc-box: History sync summary: source=standalone, "
                r"sessions=2, exported=2, "
                rf"unchanged={unchanged}, updated={updated}, pending=0, "
                r"elapsed=\d+\.\ds\.$",
            )
        self.assertEqual(dead_archive.read_bytes(), before)
        self.assertNotIn(
            "ses_deleted", [call.args[1] for call in export.call_args_list]
        )
        deletion = next(
            call.args[0] for call in run.call_args_list if "delete" in call.args[0]
        )
        self.assertEqual(
            deletion[-2], box.archive_id(self.data["id"] + "-v2", "ses_fork", "ses")
        )
        archived = box.read_json(
            self.path.parent / "history" / (deletion[-2] + ".json")
        )
        self.assertNotIn("fork", archived["info"])
        self.assertEqual(
            archived["info"]["metadata"]["oc-box.archive"]["fork"]["sessionID"],
            box.archive_id(self.data["id"] + "-v2", "ses_root", "ses"),
        )

    def test_v1_discovery_keeps_legacy_transport_and_resume_behavior(self):
        self.data["opencode_version"] = "1.19.5"
        box.atomic_json(self.path, self.data)
        listing = [{"id": "ses_root", "directory": str(self.project), "updated": 1}]
        with patch.object(box, "run", return_value=self.result(listing)) as run:
            state = box.refresh_sessions(self.path, self.data)
        self.assertEqual(state["last"], "ses_root")
        self.assertEqual(box.session_file(self.path).name, "sessions.json")
        self.assertIn("--pure", run.call_args.args[0])
        self.assertNotIn("sessions", run.call_args.args[0])

    def test_relationship_provenance_is_namespaced_without_reactivating_privileges(
        self,
    ):
        info = self.session("ses_child", parent="ses_root")
        info.update(
            {
                "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
                "fork": {
                    "sessionID": "ses_root",
                    "boundary": {"type": "through", "messageID": "msg_parent"},
                },
                "revert": {"messageID": "msg_child"},
                "metadata": {"user": {"sessionID": "ses_root"}},
            }
        )
        source = {
            "info": info,
            "messages": [
                {
                    "id": "msg_child",
                    "type": "user",
                    "text": "ses_root msg_parent",
                    "time": {"created": 1},
                }
            ],
        }
        before = copy.deepcopy(source)
        archived = box.archive_session(source, self.data)
        metadata = archived["info"]["metadata"]
        self.assertEqual(metadata["user"], info["metadata"]["user"])
        self.assertEqual(
            metadata["oc-box.archive"]["fork"]["boundary"]["messageID"],
            box.archive_id(self.data["id"] + "-v2", "msg_parent", "msg"),
        )
        for key in ("parentID", "fork", "permissions", "revert"):
            self.assertNotIn(key, archived["info"])
        self.assertEqual(archived["messages"][0]["text"], source["messages"][0]["text"])
        self.assertEqual(source, before)

    def test_existing_relationship_annotation_is_retained_as_source_metadata(self):
        source = {"info": self.session("ses_child", parent="ses_root"), "messages": []}
        source["info"]["metadata"] = {"oc-box.archive": {"user": "original value"}}
        archived = box.archive_session(source, self.data)
        annotation = archived["info"]["metadata"]["oc-box.archive"]
        self.assertEqual(annotation["version"], 1)
        self.assertEqual(annotation["sourceMetadata"], {"user": "original value"})

    def test_host_child_links_keep_that_archive_and_sync_the_others(self):
        sources = {
            ident: {"info": self.session(ident, updated), "messages": []}
            for ident, updated in (("ses_root", 2), ("ses_other", 1))
        }
        archive = box.archive_session(sources["ses_root"], self.data)["info"]["id"]
        state = {
            "sessions": list(sources),
            "last": "ses_root",
            "synced": {"ses_root": "previous"},
            "host_sessions": {"ses_root": archive},
        }
        box.atomic_json(box.session_file(self.path), state)

        def native(*args, **kwargs):
            children = any("parentID=" + archive in str(arg) for arg in args[0])
            return self.result(
                {"data": [{"id": "ses_host_child"}] if children else [], "cursor": {}}
            )

        with (
            patch.object(
                box,
                "list_container_sessions",
                return_value=[source["info"] for source in sources.values()],
            ),
            patch.object(
                box,
                "export_container_session",
                side_effect=lambda _data, ident: sources[ident],
            ),
            patch.object(box, "run", side_effect=native) as run,
            patch.object(box, "verify_host_archive") as verify,
        ):
            with self.assertRaisesRegex(box.BoxError, "linked child sessions"):
                box.sync_sessions(self.path, self.data)
        self.assertFalse(any("delete" in call.args[0] for call in run.call_args_list))
        self.assertEqual(
            sum("import" in call.args[0] for call in run.call_args_list), 1
        )
        verify.assert_called_once()
        synced = box.session_state(self.path)["synced"]
        self.assertEqual(synced["ses_root"], "previous")
        self.assertIn("ses_other", synced)

    def test_a_host_write_refusal_keeps_the_unverified_cleanup_flag(self):
        refused = host_archive_service.DirectArchiveError("conflict", mutated=True)
        refused.history_local_cleanup_failed = True
        archived = {"info": self.session("ses_root"), "messages": []}
        with (
            patch.object(box, "host_command", return_value=["/synthetic/opencode"]),
            patch.object(box, "private_host_env", return_value={}),
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=refused
            ),
            self.assertRaisesRegex(box.BoxError, "verification failed") as raised,
        ):
            box._archive_host_session_direct(
                self.path, self.data, archived, replace=False
            )
        self.assertTrue(raised.exception.history_local_cleanup_failed)

    def test_a_direct_write_refused_for_host_content_keeps_that_copy(self):
        refused = host_archive_service.DirectArchiveError("host-content")
        archived = {"info": self.session("ses_root"), "messages": []}
        with (
            patch.object(box, "host_command", return_value=["/synthetic/opencode"]),
            patch.object(box, "private_host_env", return_value={}),
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=refused
            ),
            self.assertRaisesRegex(box.BoxError, "content the workspace copy") as raised,
        ):
            box._archive_host_session_direct(
                self.path, self.data, archived, replace=True
            )
        self.assertTrue(raised.exception.history_host_kept)

    def test_a_recovery_pass_goes_on_past_a_kept_copy(self):
        infos = [self.session("ses_held", 2), self.session("ses_other")]
        for flag, others_copied in (
            ("history_host_kept", True),
            ("history_host_unchecked", False),  # The recovery host may be failing.
        ):
            written = []

            def write(_box, _path, _data, archived, _target, ident, *args, **kwargs):
                if ident == "ses_held":
                    error = box.BoxError("private-error")
                    setattr(error, flag, True)
                    raise error
                written.append(ident)

            box.atomic_json(box.session_file(self.path), {"sessions": []})
            with (
                self.subTest(flag=flag),
                patch.object(
                    history_sync_engine.history_reader,
                    "current",
                    return_value=SimpleNamespace(
                        audited_host=object(), remaining=lambda: 100
                    ),
                ),
                patch.object(
                    history_sync_engine.history_reader,
                    "export_pass",
                    return_value=contextlib.nullcontext(),
                ),
                patch.object(
                    box, "_live_export_pass", return_value=contextlib.nullcontext()
                ),
                patch.object(history_sync_engine.history_reader, "assert_host_safe"),
                patch.object(box, "_require_resolved_history_write"),
                patch.object(box, "list_container_sessions", return_value=infos),
                patch.object(
                    box,
                    "export_container_session",
                    side_effect=lambda _data, ident: {
                        "info": next(i for i in infos if i["id"] == ident),
                        "messages": [],
                    },
                ),
                patch.object(
                    history_sync_engine, "_archive_to_host", side_effect=write
                ),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaises(box.BoxError),
            ):
                box.sync_sessions(self.path, self.data)
            self.assertEqual(written, ["ses_other"] if others_copied else [])

    def test_blocked_archive_with_unverified_cleanup_stops_the_sync(self):
        sources = {
            ident: {"info": self.session(ident, updated), "messages": []}
            for ident, updated in (("ses_root", 2), ("ses_other", 1))
        }
        archive = box.archive_session(sources["ses_root"], self.data)["info"]["id"]
        state = {
            "sessions": list(sources),
            "last": "ses_root",
            "synced": {"ses_root": "previous"},
            "host_sessions": {"ses_root": archive},
        }
        for flag in (
            "history_destination_cleanup_failed",
            "history_local_cleanup_failed",
        ):
            with self.subTest(flag=flag):
                box.atomic_json(box.session_file(self.path), state)
                error = box.BoxError("Host archive has linked child sessions.")
                error.history_host_children = True
                setattr(error, flag, True)
                with (
                    patch.object(
                        box,
                        "list_container_sessions",
                        return_value=[source["info"] for source in sources.values()],
                    ),
                    patch.object(
                        box,
                        "export_container_session",
                        side_effect=lambda _data, ident: sources[ident],
                    ),
                    patch.object(box, "guard_host_archive_children", side_effect=error),
                    patch.object(box, "run") as run,
                ):
                    with self.assertRaises(box.BoxError) as raised:
                        box.sync_sessions(self.path, self.data)
                self.assertIs(raised.exception, error)
                run.assert_not_called()
                self.assertEqual(
                    box.session_state(self.path)["synced"], state["synced"]
                )

    def test_native_import_conflict_noop_is_not_marked_as_synced(self):
        source = {"info": self.session("ses_root"), "messages": []}
        cases = {
            "title": {"title": "Unchanged host after native CLI conflict"},
            "permissions": {
                "permissions": [{"action": "*", "resource": "*", "effect": "allow"}]
            },
            "fork": {
                "fork": {
                    "sessionID": "ses_other",
                    "boundary": {"type": "through", "messageID": "msg_other"},
                }
            },
            "revert": {"revert": {"messageID": "msg_other"}},
            "created": {"time": {"created": 2, "updated": 999}},
            "archived": {"time": {"created": 1, "updated": 999, "archived": 3}},
            "idle": {"time": {"created": 1, "updated": 999, "idle": 3}},
            "usage": {"cost": 12},
        }
        for name, changes in cases.items():
            wrong = box.archive_session(source, self.data)
            wrong["info"]["location"] = {
                "directory": str(self.path.parent / "controller")
            }
            wrong["info"].update(changes)
            actions = []

            def host_run(argv, **_kwargs):
                if "export" in argv:
                    return self.result(wrong)
                if "api" in argv and "parentID=" in argv[argv.index("get") + 1]:
                    return self.result({"data": [], "cursor": {}})
                actions.extend(word for word in ("delete", "import") if word in argv)
                return self.result({"data": {}})

            # Only a title without oc-box's prefix marks a copy as someone else's.
            expected = (
                "content the workspace copy lacks"
                if name == "title"
                else "verification failed"
            )
            with (
                self.subTest(field=name),
                patch.object(
                    box, "list_container_sessions", return_value=[source["info"]]
                ),
                patch.object(box, "export_container_session", return_value=source),
                patch.object(box, "run", side_effect=host_run),
                self.assertRaisesRegex(box.BoxError, expected),
            ):
                box.sync_sessions(self.path, self.data)
            if name == "title":
                self.assertEqual(actions, ["import"])
            self.assertNotIn("ses_root", box.session_state(self.path).get("synced", {}))

    def test_audited_history_reports_an_absent_session_only_when_asked(self):
        reader = SimpleNamespace(
            audited_host=SimpleNamespace(command=lambda _box: "/proc/123/fd/9"),
            remaining=lambda: 100,
        )

        @contextlib.contextmanager
        def lease(*_args, **_kwargs):
            yield {"url": "http://127.0.0.1:12345", "password": "synthetic"}

        replies = {
            "absent": '{"_tag":"SessionNotFoundError"}',
            "failed": '{"_tag":"UnknownError"}',
        }
        token = box.history_reader.CURRENT.set(reader)
        try:
            for name, stdout in replies.items():
                for asked in (False, True):
                    failed = subprocess.CompletedProcess([], 1, stdout, "")
                    with (
                        self.subTest(reply=name, asked=asked),
                        patch.object(
                            history_overlap_writer, "pinned_archive_service", lease
                        ),
                        patch.object(box, "private_host_env", return_value={}),
                        patch.object(box, "run", return_value=failed),
                    ):
                        call = lambda: box._run_host_archive(
                            self.path,
                            {**self.data, "opencode_version": "2.6.7"},
                            "api",
                            "get",
                            "/api/session/ses_example",
                            missing_ok=asked,
                        )
                        if asked and name == "absent":
                            self.assertIs(call(), failed)
                        else:
                            with self.assertRaisesRegex(box.BoxError, "pinned"):
                                call()
        finally:
            box.history_reader.CURRENT.reset(token)

    def test_unchecked_host_copy_is_kept_and_does_not_block_other_sessions(self):
        infos = [self.session("ses_claimed"), self.session("ses_other")]
        claimed = box.archive_session({"info": infos[0], "messages": []}, self.data)[
            "info"
        ]["id"]
        state = box.session_state(self.path)
        state["host_sessions"] = {"ses_claimed": claimed}
        box.atomic_json(box.session_file(self.path), state)
        written = {}
        touched = []

        def export(_data, ident):
            info = next(info for info in infos if info["id"] == ident)
            return {"info": copy.deepcopy(info), "messages": []}

        def host_run(argv, **_kwargs):
            if "api" in argv:
                return subprocess.CompletedProcess(argv, 1, "", "unreachable")
            if "import" in argv:
                archived = box.read_json(Path(argv[-2]))
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                written[archived["info"]["id"]] = archived
            elif "export" in argv:
                return self.result(written[argv[-2]])
            touched.extend(word for word in argv if word == claimed)
            return self.result(None)

        with (
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=export),
            patch.object(box, "run", side_effect=host_run),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(box.BoxError, "could not be checked"),
        ):
            box.sync_sessions(self.path, self.data)
        state = box.session_state(self.path)
        self.assertIn("ses_other", state["synced"])
        self.assertNotIn("ses_claimed", state["synced"])
        self.assertEqual(state["host_sessions"]["ses_claimed"], claimed)
        self.assertEqual(touched, [])

    def test_refusals_during_a_host_copy_check_stop_the_sync_unchanged(self):
        expired = box.BoxError("the command ran out of time")
        expired.history_budget_expired = True
        refusals = {
            "recovery": box.history_recovery.RecoveryError("deadline"),
            "ownership": box.workspace_control.ControlError("synthetic refusal"),
            "writer": history_overlap_writer.WriterRefusal("deadline"),
            "reader": box.history_reader.Refusal("deadline"),
            "budget": expired,
        }
        infos = [self.session("ses_claimed"), self.session("ses_other")]
        claimed = box.archive_session({"info": infos[0], "messages": []}, self.data)[
            "info"
        ]["id"]
        state = box.session_state(self.path)
        state["host_sessions"] = {"ses_claimed": claimed}
        box.atomic_json(box.session_file(self.path), state)

        def export(_data, ident):
            info = next(info for info in infos if info["id"] == ident)
            return {"info": copy.deepcopy(info), "messages": []}

        for name, refusal in refusals.items():

            def host_run(argv, **_kwargs):
                if "api" in argv:
                    raise refusal
                self.fail("The host was changed after a refusal.")

            with (
                self.subTest(refusal=name),
                patch.object(box, "list_container_sessions", return_value=infos),
                patch.object(box, "export_container_session", side_effect=export),
                patch.object(box, "run", side_effect=host_run),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(type(refusal)) as raised:
                    box.sync_sessions(self.path, self.data)
                self.assertIs(raised.exception, refusal)
                self.assertEqual(box.session_state(self.path).get("synced", {}), {})

    def test_held_back_host_copy_is_named_on_screen_with_its_remedy(self):
        kept, good = self.session("ses_held", 2), self.session("ses_good")
        infos = [kept, good]
        archived = box.archive_session({"info": kept, "messages": []}, self.data)[
            "info"
        ]["id"]
        state = box.session_state(self.path)
        state["host_sessions"] = {"ses_held": archived}
        cases = {
            "kept": "holds content the workspace copy lacks",
            "unchecked": "could not be checked",
            "children": "has linked child conversations",
        }
        for command, (case, expected) in itertools.product(
            ("sync", "start"), cases.items()
        ):
            box.atomic_json(box.session_file(self.path), state)
            # Only a copy that could otherwise be replaced gets to the child check.
            title = "private-host-title"
            if case == "children":
                title = "[oc-box project] " + title
            host = {
                archived: {
                    "info": {**self.session(archived), "title": title},
                    "messages": [],
                }
            }

            def host_run(argv, **_kwargs):
                if "import" in argv:
                    copied = box.read_json(Path(argv[-2]))
                    copied["info"]["location"] = {
                        "directory": str(self.path.parent / "controller")
                    }
                    host.setdefault(copied["info"]["id"], copied)
                elif "export" in argv:
                    return self.result(host[argv[-2]])
                elif "api" in argv:
                    if case == "unchecked" and any(archived in word for word in argv):
                        return subprocess.CompletedProcess(
                            argv, 1, "{}", "private-lookup-error"
                        )
                    if case == "children" and any(
                        "parentID=" + archived in word for word in argv
                    ):
                        return self.result({"data": [{}], "cursor": {}})
                    if any("parentID=" in word for word in argv):
                        return self.result({"data": [], "cursor": {}})
                    return self.result({"data": {}})
                else:
                    self.fail("The held host copy must not be changed.")
                return self.result(None)

            owner = SimpleNamespace(
                connection={"url": "http://127.0.0.1:7777"},
                publish=Mock(),
                wait_clients=Mock(),
                clients=0,
                child=SimpleNamespace(returncode=0),
            )

            @contextlib.contextmanager
            def source(*_args, **_kwargs):
                token = workspace_service.CONNECTION.set(owner.connection)
                try:
                    yield owner
                finally:
                    workspace_service.CONNECTION.reset(token)

            args = SimpleNamespace(
                command=command,
                import_session=None,
                _opencode_release="2.2.6",
                resume=True,
                new=False,
                model=None,
            )
            with self.subTest(command=command, case=case), contextlib.ExitStack() as fx:
                fx.enter_context(
                    lifecycle_output.invocation(command, self.root / "state")
                )
                stdout = fx.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stderr = fx.enter_context(contextlib.redirect_stderr(io.StringIO()))
                for mock in (
                    patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "host")}),
                    patch.object(
                        box, "loading_stage", return_value=contextlib.nullcontext()
                    ),
                    patch.object(box, "check_private_output"),
                    patch.object(box, "start_container"),
                    patch.object(box, "stop_container"),
                    patch.object(box, "prepare_runtime"),
                    patch.object(box, "run_native_tui", return_value=0),
                    patch.object(workspace_service, "Owner", side_effect=source),
                    patch.object(workspace_service, "client_command", return_value=[]),
                    patch.object(
                        workspace_service, "history_source", side_effect=source
                    ),
                    patch.object(workspace_service, "wait_history"),
                    patch.object(box, "list_container_sessions", return_value=infos),
                    patch.object(
                        box,
                        "export_container_session",
                        side_effect=lambda _data, ident: {
                            "info": copy.deepcopy(
                                good if ident == "ses_good" else kept
                            ),
                            "messages": [],
                        },
                    ),
                    patch.object(box, "run", side_effect=host_run),
                ):
                    fx.enter_context(mock)
                # A second run must report it again, not call the history synced.
                for _ in range(2):
                    stderr.seek(0)
                    stderr.truncate()
                    try:
                        code = box.launch_environment(self.path, self.data, args)
                    except box.BoxError as error:
                        # Nothing else is printed for a reported outcome.
                        self.assertTrue(error.history_outcome_reported)
                    else:
                        self.assertNotEqual(code, 0)
                    (named,) = [
                        line
                        for line in stderr.getvalue().splitlines()
                        if archived in line
                    ]
                    self.assertIn(expected, named)
                    self.assertIn("'oc-box sync'", named)
                    if case == "kept":
                        self.assertIn("'opencode session export ID > ID.json'", named)
                        self.assertIn("'opencode session delete ID'", named)
                    self.assertNotIn("private-", stdout.getvalue() + stderr.getvalue())
                    self.assertNotIn("History synced.", stdout.getvalue())

    def test_held_back_host_copies_survive_recovery_and_unsafe_outcomes(self):
        idents = [f"ses_held_{number}" for number in range(7)]
        report = box.history_recovery.Report(
            manual=True,
            recovery_attempted=True,
            reason="snapshot-failed",
            kept_host_copies=(*idents, idents[0], "not a session private-text"),
        )
        with (
            lifecycle_output.invocation("sync", self.root / "state", verbose=True),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            box._report_history_result(report, recovered=False, error=None)
        self.assertIn(", ".join(idents[:5]) + " and 2 more.", stderr.getvalue())
        self.assertNotIn("private-text", stderr.getvalue())
        for reason in ("cleanup-unverified", "destination-unverified"):
            report.reason = reason
            with (
                self.subTest(reason=reason),
                lifecycle_output.invocation("sync", self.root / "state"),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                box._report_history_result(report, recovered=False, error=None)
                self.assertNotIn("ses_held_0", stderr.getvalue())

    def test_a_held_host_copy_is_recorded_before_the_pass_stops(self):
        info = self.session("ses_held")
        archived = box.archive_session({"info": info, "messages": []}, self.data)[
            "info"
        ]["id"]
        for flag, field in (
            ("history_host_kept", "kept_host_copies"),
            ("history_host_unchecked", "unchecked_host_copies"),
            ("history_host_children", "children_host_copies"),
        ):
            error = box.BoxError("private-error")
            setattr(error, flag, True)
            # A recovery pass stops at the first held copy; so does this flag.
            error.history_local_cleanup_failed = True
            report = box.history_recovery.Report()
            token = box.history_recovery.REPORT.set(report)
            try:
                with (
                    self.subTest(flag=flag),
                    patch.object(box, "list_container_sessions", return_value=[info]),
                    patch.object(
                        box,
                        "export_container_session",
                        return_value={"info": info, "messages": []},
                    ),
                    patch.object(
                        history_sync_engine, "_archive_to_host", side_effect=error
                    ),
                    self.assertRaises(box.BoxError),
                ):
                    box.sync_sessions(self.path, self.data)
            finally:
                box.history_recovery.REPORT.reset(token)
            self.assertEqual(getattr(report, field), (archived,))

    def test_a_later_successful_pass_holds_nothing_back(self):
        report = box.history_recovery.Report(
            kept_host_copies=("ses_held",),
            unchecked_host_copies=("ses_other",),
            children_host_copies=("ses_parent",),
        )
        token = box.history_recovery.REPORT.set(report)
        try:
            with patch.object(box, "list_container_sessions", return_value=[]):
                box.sync_sessions(self.path, self.data, announce=False)
        finally:
            box.history_recovery.REPORT.reset(token)
        self.assertEqual(
            report.kept_host_copies
            + report.unchecked_host_copies
            + report.children_host_copies,
            (),
        )

    def v1_host(self):
        """A host that behaves like OpenCode 1.3.4 to 1.19.6 did when probed."""
        self.data["opencode_version"] = "1.19.5"
        box.atomic_json(self.path, self.data)
        copies, sources, calls, failing = {}, {}, [], {}
        children = set()

        def message(number, text, session):
            return {
                "info": {"id": f"msg_{number}", "sessionID": session},
                "parts": [
                    {
                        "id": f"prt_{number}",
                        "messageID": f"msg_{number}",
                        "sessionID": session,
                        "type": "text",
                        "text": text,
                    }
                ],
            }

        def workspace(ident, title, *texts):
            sources[ident] = {
                "info": {
                    "id": ident,
                    "directory": str(self.project),
                    "title": title,
                    "time": {"created": 1, "updated": len(texts)},
                },
                "messages": [
                    message(f"{ident}_{number}", text, ident)
                    for number, text in enumerate(texts)
                ],
            }

        def host_run(argv, **_kwargs):
            words = argv[argv.index("--pure") + 1 :]
            action = words[1] if words[0] == "session" else words[0]
            if action == "db":
                parent = words[1].split("'")[1]
                calls.append(("db", parent))
                return self.result([{"id": "ses_child"}] if parent in children else [])
            if action == "import":
                incoming = box.read_json(Path(words[1]))
                ident = incoming["info"]["id"]
                calls.append(("import", ident))
                if ident not in copies:
                    copies[ident] = incoming
                else:  # Existing text and title are kept, new messages added.
                    have = {m["info"]["id"] for m in copies[ident]["messages"]}
                    copies[ident]["messages"].extend(
                        m for m in incoming["messages"] if m["info"]["id"] not in have
                    )
                return self.result(None)
            ident = words[-1]
            calls.append((action, ident))
            # 1.x names any conversation it cannot export as not found.
            broken = action == "export" and failing.get(ident, 0) > 0
            if broken:
                failing[ident] -= 1
            if broken or ident not in copies:
                return subprocess.CompletedProcess(
                    argv, 1, "", f"Error: Session not found: {ident}\n"
                )
            if action == "delete":
                del copies[ident]
                return self.result(None)
            return self.result(copies[ident])

        def sync(call=None):
            with (
                patch.object(
                    box,
                    "list_container_sessions",
                    side_effect=lambda _data: [
                        copy.deepcopy(value["info"]) for value in sources.values()
                    ],
                ),
                patch.object(
                    box,
                    "export_container_session",
                    side_effect=lambda _data, ident: copy.deepcopy(sources[ident]),
                ),
                patch.object(box, "host_command", lambda _data, *a: ["oc", *a]),
                patch.object(box, "private_host_env", return_value={}),
                patch.object(box, "run", side_effect=host_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                if call is None:
                    box.sync_sessions(self.path, self.data)
                else:
                    call()

        def lose_record(ident):
            state = box.session_state(self.path)
            del state["synced"][ident], state["host_sessions"][ident]
            box.atomic_json(box.session_file(self.path), state)

        return SimpleNamespace(
            copies=copies,
            calls=calls,
            workspace=workspace,
            sync=sync,
            lose_record=lose_record,
            message=message,
            failing=failing,
            children=children,
        )

    def test_v1_new_conversation_is_looked_up_once_then_imported(self):
        host = self.v1_host()
        host.workspace("ses_new", "New", "first")
        host.sync()
        # The second export reads back a copy that was taken to be absent.
        self.assertEqual(
            [action for action, _ in host.calls], ["export", "import", "export"]
        )
        self.assertIn("ses_new", box.session_state(self.path)["synced"])

    def test_v1_failed_export_never_costs_a_host_message(self):
        initial = box.session_state(self.path)
        for failures, mapped in itertools.product((1, 10**9), (False, True)):
            with self.subTest(failures=failures, mapped=mapped):
                box.atomic_json(box.session_file(self.path), initial)
                host = self.v1_host()
                host.workspace("ses_root", "Root", "first")
                host.sync()
                ((ident, copied),) = host.copies.items()
                copied["messages"].append(
                    host.message("host", "typed on the host", ident)
                )
                host.lose_record("ses_root")
                if mapped:  # A record that still maps the copy but never verified it.
                    state = box.session_state(self.path)
                    state.setdefault("host_sessions", {})["ses_root"] = ident
                    box.atomic_json(box.session_file(self.path), state)
                host.failing[ident] = failures
                host.calls.clear()
                for count in (1, 2, 3):
                    host.workspace("ses_root", "Root", *["first", "b", "c"][:count])
                    with self.assertRaises(box.BoxError):
                        host.sync()
                    self.assertNotIn(
                        "ses_root", box.session_state(self.path).get("synced", {})
                    )
                self.assertNotIn(("delete", ident), host.calls)
                self.assertIn(
                    "typed on the host",
                    [m["parts"][0]["text"] for m in host.copies[ident]["messages"]],
                )

    def test_v1_host_copy_continued_after_a_lost_record_is_never_replaced(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first")
        host.sync()
        ((ident, copied),) = host.copies.items()
        copied["messages"].append(host.message("host", "typed on the host", ident))
        host.lose_record("ses_root")
        for texts in (("first",), ("first", "second")):
            host.workspace("ses_root", "Root", *texts)
            host.calls.clear()
            with self.assertRaisesRegex(box.BoxError, "`opencode export ID > ID.json`"):
                host.sync()
            self.assertEqual(host.calls, [("export", ident)])
            self.assertNotIn("ses_root", box.session_state(self.path).get("synced", {}))
        self.assertEqual(len(host.copies[ident]["messages"]), 2)

    def test_v1_held_back_host_copy_is_named_on_screen_with_1x_commands(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first")
        host.sync()
        ((ident, copied),) = host.copies.items()
        copied["messages"].append(host.message("host", "private-host-text", ident))
        host.lose_record("ses_root")
        args = SimpleNamespace(
            command="sync", import_session=None, _opencode_release="1.19.5"
        )

        def command_line():
            with (
                lifecycle_output.invocation("sync", self.root / "state"),
                patch.object(
                    box, "loading_stage", return_value=contextlib.nullcontext()
                ),
                patch.object(box, "check_private_output"),
                patch.object(box, "start_container"),
                patch.object(box, "stop_container"),
                patch.object(box, "prepare_runtime"),
                self.assertRaises(box.BoxError),
            ):
                box.launch_environment(self.path, self.data, args)

        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            host.sync(command_line)
        (named,) = [line for line in stderr.getvalue().splitlines() if ident in line]
        self.assertIn("'opencode export ID > ID.json'", named)
        self.assertNotIn("session export", stderr.getvalue())
        self.assertNotIn("private-", stderr.getvalue())

    def test_v1_synced_copy_keeps_what_was_written_on_the_host(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first")
        host.sync()
        ((ident, copied),) = host.copies.items()
        copied["messages"].append(host.message("host", "typed on the host", ident))
        for texts in (("first", "second"), ("first", "second", "third")):
            host.workspace("ses_root", "Root", *texts)
            host.calls.clear()
            with self.assertRaisesRegex(box.BoxError, "content the workspace copy"):
                host.sync()
            self.assertEqual(host.calls, [("export", ident)])
        self.assertEqual(len(host.copies[ident]["messages"]), 2)
        # The record goes, so that purge and background sync leave the copy alone.
        state = box.session_state(self.path)
        self.assertNotIn("ses_root", state.get("synced", {}))
        self.assertNotIn("ses_root", state.get("host_sessions", {}))

    def test_v1_synced_copy_follows_messages_removed_in_the_workspace(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first", "undone")
        host.sync()
        host.workspace("ses_root", "Root", "first")
        host.calls.clear()
        host.sync()
        self.assertEqual(
            [action for action, _ in host.calls], ["export", "db", "delete", "import"]
        )
        (copied,) = host.copies.values()
        self.assertEqual([m["parts"][0]["text"] for m in copied["messages"]], ["first"])

    def test_v1_replacement_never_takes_a_child_conversation_with_it(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first", "undone")
        host.sync()
        ((ident, _),) = host.copies.items()
        host.children.add(ident)
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                if recorded:
                    host.workspace("ses_root", "Root", "first")
                else:  # Without a record, nothing on the host may be missing.
                    host.lose_record("ses_root")
                    host.workspace("ses_root", "Root", "first", "undone", "more")
                host.calls.clear()
                with self.assertRaisesRegex(box.BoxError, "linked child sessions"):
                    host.sync()
                self.assertNotIn(("delete", ident), host.calls)
                self.assertEqual(len(host.copies[ident]["messages"]), 2)

    def purge_host(self, version):
        """Recorded host copies of each kind, and a purge that deletes them."""
        self.data["opencode_version"] = version
        box.atomic_json(self.path, self.data)
        native = version.startswith("2.")
        names = ("clean", "written", "parent", "gone")
        idents = {name: f"ses_abc123_{name}" for name in names}
        typed = {"written": "msg_typed"}

        def message(name):
            ident = typed.get(name, f"msg_abc123_{name}")
            if native:
                return {"id": ident, "type": "user", "time": {"created": 1}}
            return {"info": {"id": ident}, "parts": []}

        def document(name):
            value = {"info": {"id": idents[name], "title": name}}
            value["messages"] = [message(name)]
            if native:
                value["info"] = self.session(idents[name])
            else:
                value["messages"][0]["info"]["sessionID"] = idents[name]
            return value

        copies = {idents[n]: document(n) for n in names if n != "gone"}
        deleted, broken = [], set()

        def host_run(argv, **_kwargs):
            words = [word for word in argv if word not in ("oc", "--pure")]
            missing = subprocess.CompletedProcess(argv, 1, "", "")
            if words[0] == "db":
                parent = words[1].split("'")[1]
                return self.result([{}] if parent == idents["parent"] else [])
            if words[:2] == ["api", "get"]:
                ident = words[2].rsplit("/", 1)[-1]
                if "parentID=" in ident:
                    parent = ident.split("parentID=")[1].split("&")[0]
                    data = [{}] if parent == idents["parent"] else []
                    return self.result({"data": data, "cursor": {}})
                if ident in copies:
                    return self.result({"data": {}})
                missing.stdout = json.dumps({"_tag": "SessionNotFoundError"})
                return missing
            ident = words[-1]
            if "delete" in words:
                self.assertIn(ident, copies, "deleted a copy that is not there")
                deleted.append(ident)
                copies.pop(ident)
                return self.result(None)
            if ident in broken:
                missing.stderr = "private-host-failure"
                return missing
            if ident not in copies:
                missing.stderr = f"Error: Session not found: {ident}"
                return missing
            return self.result(copies[ident])

        state = box.session_state(self.path)
        state["host_sessions"] = {f"ses_{n}": idents[n] for n in names}
        state["synced"] = {f"ses_{n}": "0" * 64 for n in names}
        box.atomic_json(box.session_file(self.path), state)

        def purge():
            args = argparse.Namespace(yes=True, delete_sessions=True, all=False)
            with (
                patch.object(box.dependencies, "require"),  # No host OpenCode here.
                patch.object(box, "detect_opencode_release", return_value=version),
                patch.object(box, "inspect_owned", return_value=None),
                patch.object(box, "stop_container"),
                patch.object(box, "remove_resources"),
                patch.object(box, "host_command", lambda _data, *a: ["oc", *a]),
                patch.object(box, "private_host_env", return_value={}),
                patch.object(box, "run", side_effect=host_run),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                box.purge(self.path, self.data, args)
            return stderr.getvalue()

        return SimpleNamespace(
            purge=purge, idents=idents, deleted=deleted, broken=broken
        )

    def test_purge_deletes_only_host_copies_that_are_its_own(self):
        for version, export in (
            ("2.2.6", "opencode session export"),
            ("1.19.5", "opencode export"),
        ):
            with self.subTest(version=version):
                if not self.path.exists():  # The previous purge removed it.
                    self.path, self.data = box.create_workspace(
                        self.project, "tumbleweed"
                    )
                host = self.purge_host(version)
                shown = host.purge()
                self.assertEqual(host.deleted, [host.idents["clean"]])
                self.assertFalse(self.path.exists())
                lines = shown.splitlines()
                (written,) = [l for l in lines if host.idents["written"] in l]
                self.assertIn("written there", written)
                self.assertIn(f"`{export} ID > ID.json`", written)
                (parent,) = [l for l in lines if host.idents["parent"] in l]
                self.assertIn("child conversations", parent)
                # A copy that is not there is said so, not silently passed over.
                self.assertIn(host.idents["gone"], shown)
                self.assertNotIn(host.idents["clean"], shown)

    def test_purge_stops_at_a_host_copy_it_cannot_check_and_can_be_run_again(self):
        host = self.purge_host("2.2.6")
        host.broken.add(host.idents["written"])
        with self.assertRaisesRegex(box.BoxError, "kept the workspace") as raised:
            host.purge()
        self.assertIn(host.idents["written"], str(raised.exception))
        self.assertNotIn("private-", str(raised.exception))
        # Only the copy checked before it was deleted.
        self.assertEqual(host.deleted, [host.idents["clean"]])
        self.assertTrue(self.path.exists())
        host.broken.clear()
        shown = host.purge()
        self.assertEqual(host.deleted, [host.idents["clean"]])
        self.assertIn(host.idents["clean"], shown)
        self.assertFalse(self.path.exists())

    def test_v1_stale_unrecorded_copy_is_replaced_whole(self):
        host = self.v1_host()
        host.workspace("ses_root", "Before", "first")
        host.sync()
        host.lose_record("ses_root")
        host.workspace("ses_root", "After", "first, edited", "second")
        host.calls.clear()
        host.sync()
        self.assertEqual(
            [action for action, _ in host.calls], ["export", "db", "delete", "import"]
        )
        (copied,) = host.copies.values()
        self.assertTrue(copied["info"]["title"].endswith("] After"))
        self.assertEqual(
            [m["parts"][0]["text"] for m in copied["messages"]],
            ["first, edited", "second"],
        )

    def test_v1_host_copy_that_cannot_be_looked_up_is_left_alone(self):
        host = self.v1_host()
        host.workspace("ses_root", "Root", "first")

        def broken(_box, _path, _data, *arguments, **_options):
            self.assertIn("export", arguments)
            return subprocess.CompletedProcess([], 1, "", "database is locked")

        with (
            patch.object(
                box,
                "_run_host_archive",
                side_effect=lambda *a, **k: broken(box, *a, **k),
            ),
            self.assertRaisesRegex(box.BoxError, "could not be checked"),
        ):
            host.sync()
        self.assertEqual(box.session_state(self.path).get("synced", {}), {})

    def test_kept_host_copy_drops_the_claim_that_named_it(self):
        info = self.session("ses_claimed")
        claimed = box.archive_session({"info": info, "messages": []}, self.data)[
            "info"
        ]["id"]
        state = box.session_state(self.path)
        state["host_sessions"] = {"ses_claimed": claimed}
        box.atomic_json(box.session_file(self.path), state)
        changes = []

        def host_run(argv, **_kwargs):
            if "export" in argv:
                return self.result({"info": self.session(claimed), "messages": []})
            changes.extend(word for word in ("delete", "import") if word in argv)
            return self.result({"data": {}})

        with (
            patch.object(box, "list_container_sessions", return_value=[info]),
            patch.object(
                box,
                "export_container_session",
                return_value={"info": info, "messages": []},
            ),
            patch.object(box, "run", side_effect=host_run),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(box.BoxError, "content the workspace copy lacks"),
        ):
            box.sync_sessions(self.path, self.data)
        self.assertEqual(changes, [])
        self.assertNotIn(
            "ses_claimed", box.session_state(self.path).get("host_sessions", {})
        )

    def test_host_archive_verification_accepts_only_native_timestamp_normalization(
        self,
    ):
        source = {"info": self.session("ses_root"), "messages": []}
        source["info"]["time"].update(busy=30, idle=20, viewed=40, archived=50)
        source["info"]["outcome"] = "succeeded"
        archived = box.archive_session(source, self.data)
        imported = copy.deepcopy(archived)
        imported["info"]["location"] = {
            "directory": str(self.path.parent / "controller")
        }
        imported["info"]["time"].update(updated=999, busy=20, viewed=20)
        with patch.object(box, "run", return_value=self.result(imported)):
            box.verify_host_archive(self.path, self.data, archived)
        imported["info"]["time"]["viewed"] = 40
        with (
            patch.object(box, "run", return_value=self.result(imported)),
            self.assertRaisesRegex(box.BoxError, "verification failed"),
        ):
            box.verify_host_archive(self.path, self.data, archived)

        zero_cases = {
            "zero creation/archive": {"created": 0, "archived": 0},
            "zero idle/outcome": {"idle": 0, "busy": 0, "viewed": 0},
            "zero busy/viewed": {"idle": 10, "busy": 0, "viewed": 0},
        }
        for name, changes in zero_cases.items():
            zero_source = {"info": self.session("ses_zero"), "messages": []}
            zero_source["info"]["time"].update(changes)
            if "idle" in changes:
                zero_source["info"]["outcome"] = "succeeded"
            zero_archive = box.archive_session(zero_source, self.data)
            zero_import = copy.deepcopy(zero_archive)
            zero_import["info"]["location"] = {
                "directory": str(self.path.parent / "controller")
            }
            zero_import["info"]["time"]["updated"] = 999
            with (
                self.subTest(case=name),
                patch.object(box, "run", return_value=self.result(zero_import)),
            ):
                box.verify_host_archive(self.path, self.data, zero_archive)

    def test_checked_export_pages_through_empty_tail_and_matches_projection(self):
        message = {
            "id": "msg_user",
            "type": "user",
            "text": "retained",
            "time": {"created": 1},
        }
        exported = {"info": self.session("ses_root"), "messages": [message]}
        responses = iter(
            [
                {"data": [message], "cursor": {"next": "last/+"}},
                {"data": [], "cursor": {}},
                {"data": exported},
            ]
        )
        calls = []

        def request(method, target):
            calls.append(target)
            return next(responses)

        self.assertEqual(v2.checked_export(request, "ses_root"), exported)
        self.assertIn("order=asc", calls[0])
        self.assertIn("cursor=last%2F%2B", calls[1])
        self.assertNotIn("order=", calls[1])

    def test_quiet_export_wire_keeps_only_the_fully_checked_value(self):
        message = {**self.user("msg_user"), "text": "línea 🧪"}
        unfinished = self.stale("msg_unfinished")
        ident = "ses_root"
        export = {"info": self.session(ident), "messages": [message]}
        wire = json.dumps(
            {"data": export}, ensure_ascii=False, separators=(",", ":")
        ).encode()
        for case in (
            "direct",
            "large",
            "other-envelope-fields",
            "duplicate-keys",
            "not-utf8",
            "omitted",
            "pending",
            "changed",
        ):
            with self.subTest(case=case):
                projected = [message]
                body = wire
                if case == "other-envelope-fields":
                    body = wire[:-1] + b',"unexpected":"not passed to host"}'
                elif case == "duplicate-keys":
                    body = wire.replace(
                        b'"messages":', b'"messages":[{"ignored":1}],"messages":', 1
                    )
                elif case == "not-utf8":
                    body = wire.decode().encode("utf-16")
                elif case == "omitted":
                    projected.insert(0, unfinished)
                elif case == "pending":
                    projected.append(unfinished)
                elif case == "changed":
                    projected = [{**message, "text": "different"}]
                calls = []

                def request(method, route, *, raw=False):
                    self.assertEqual(method, "GET")
                    calls.append(route)
                    if route.endswith("/export"):
                        self.assertTrue(raw)
                        return v2._read_quiet_wire(body)
                    self.assertFalse(raw)
                    if route == "/api/session/active":
                        return {"data": {}}
                    return {"data": projected, "cursor": {}}

                cap = 1 if case == "large" else 16 * 1024 * 1024
                with patch.object(v2, "_QUIET_EXPORT_WIRE_LIMIT", cap):
                    if case in ("pending", "changed"):
                        with self.assertRaises(v2.FixedError) as refused:
                            v2._quiet_export_wire(request, ident)
                        self.assertEqual(
                            str(refused.exception),
                            v2.UNSETTLED if case == "pending" else v2.CHANGED,
                        )
                        self.assertEqual(len(calls), 1 if case == "pending" else 2)
                        continue
                    result = v2._quiet_export_wire(request, ident)
                expected = export
                if case == "omitted":
                    expected = {**export, v2.INTERRUPTED: {"assistant": 1}}
                    self.assertEqual(calls[-1], "/api/session/active")
                self.assertEqual(json.loads(result), {"data": expected})
                self.assertEqual(result == body, case == "direct")

    def test_quiet_export_envelope_cannot_skip_host_identity_validation(self):
        ident = "ses_root"
        payload = {"info": self.session(ident), "messages": [self.user("msg_user")]}
        for value in (
            payload,
            {"data": payload, "extra": True},
            {
                "data": {**payload, "info": self.session("ses_other")},
            },
        ):
            with self.subTest(value=value):
                result = self.result(value)
                result.quiet_export_envelope = True
                with (
                    patch.object(box, "run_v2_history", return_value=result),
                    self.assertRaises(box.BoxError),
                ):
                    box.export_container_session(self.data, ident)
        result = self.result({"data": payload})
        result.quiet_export_envelope = True
        with patch.object(box, "run_v2_history", return_value=result):
            self.assertEqual(box.export_container_session(self.data, ident), payload)

    def test_live_worker_reuses_checked_bytes_on_the_same_request_path(self):
        ident = "ses_root"
        message = {**self.user("msg_user"), "text": "línea 🧪"}
        export = {"info": self.session(ident), "messages": [message]}
        wire = json.dumps(
            {"data": export}, ensure_ascii=False, separators=(",", ":")
        ).encode()
        endpoint = {"url": "http://127.0.0.1:12345", "password": "synthetic-only"}
        for checked_wire in (False, True):
            with self.subTest(checked_wire=checked_wire):
                settings = {
                    "endpoint": endpoint,
                    "session": ident,
                    "checked_export_wire": checked_wire,
                }
                calls = []

                def request(method, route, *, raw=False):
                    calls.append((method, route, raw))
                    if route.endswith("/export"):
                        return v2._read_quiet_wire(wire) if raw else {"data": export}
                    return {"data": [message], "cursor": {}}

                output = io.BytesIO()
                with (
                    io.TextIOWrapper(output, encoding="utf-8") as stdout,
                    patch.object(
                        v2, "endpoint_request", return_value=request
                    ) as connect,
                    patch.object(sys, "stdin", io.StringIO(json.dumps(settings))),
                    patch.object(sys, "stdout", stdout),
                ):
                    v2.main(["export", "synthetic-opencode"])
                    self.assertEqual(output.getvalue() == wire, checked_wire)
                    self.assertEqual(
                        json.loads(output.getvalue()),
                        {"data": export} if checked_wire else export,
                    )
                connect.assert_called_once_with(endpoint)
                self.assertEqual(
                    calls,
                    [
                        (
                            "GET",
                            f"/api/session/{ident}/message?limit=100&order=asc",
                            False,
                        ),
                        (
                            "GET",
                            f"/api/experimental/session/{ident}/export",
                            checked_wire,
                        ),
                    ],
                )
        with (
            patch.object(sys, "stdin", io.StringIO('{"checked_export_wire":true}')),
            patch.object(v2, "server") as standalone,
            self.assertRaisesRegex(v2.FixedError, "endpoint"),
        ):
            v2.main(["export", "synthetic-opencode"])
        standalone.assert_not_called()

    def test_live_history_bridge_reports_transport_failure_without_replay(self):
        self.assertEqual(
            v2.HISTORY_TRANSPORT,
            "Private OpenCode 2.x history source connection was interrupted.",
        )
        endpoint = {"url": "http://127.0.0.1:12345", "password": "synthetic-only"}
        inventory = {"directory": "/synthetic", "endpoint": endpoint}
        inventory_route = "/api/session?directory=%2Fsynthetic&order=asc&limit=100"
        export = {
            "session": "ses_root",
            "endpoint": endpoint,
            "checked_export_wire": True,
        }
        timed_out = Mock()
        timed_out.read.side_effect = TimeoutError("synthetic response detail")
        for case, action, settings, responses, routes in (
            (
                "connection-refused",
                "sessions",
                inventory,
                [URLError(ConnectionRefusedError(errno.ECONNREFUSED, "synthetic"))],
                [inventory_route],
            ),
            (
                "disconnected",
                "sessions",
                inventory,
                [RemoteDisconnected("synthetic disconnect detail")],
                [inventory_route],
            ),
            (
                "export-body-timeout",
                "export",
                export,
                [
                    io.BytesIO(b'{"data":[],"cursor":{}}'),
                    contextlib.nullcontext(timed_out),
                ],
                [
                    "/api/session/ses_root/message?limit=100&order=asc",
                    "/api/experimental/session/ses_root/export",
                ],
            ),
        ):
            opener = Mock()
            opener.open.side_effect = responses
            output = io.BytesIO()
            with (
                self.subTest(case=case),
                io.TextIOWrapper(output, encoding="utf-8") as stdout,
                patch.object(v2, "build_opener", return_value=opener),
                patch.object(v2, "server") as standalone,
                patch.object(sys, "stdin", io.StringIO(json.dumps(settings))),
                patch.object(sys, "stdout", stdout),
            ):
                with self.assertRaises(v2.FixedError) as raised:
                    v2.main([action, "synthetic-opencode"])
                self.assertEqual(str(raised.exception), v2.HISTORY_TRANSPORT)
                self.assertEqual(output.getvalue(), b"")
                standalone.assert_not_called()
                requests = [call.args[0] for call in opener.open.call_args_list]
                self.assertEqual(
                    [(request.get_method(), request.selector) for request in requests],
                    [("GET", route) for route in routes],
                )

    def test_history_bridge_keeps_http_schema_and_nonlive_failures_distinct(self):
        endpoint = {"url": "http://127.0.0.1:12345", "password": "synthetic-only"}
        for case, action, supplied, response, error in (
            (
                "http-auth",
                "sessions",
                endpoint,
                HTTPError(endpoint["url"], 401, "synthetic auth detail", {}, None),
                HTTPError,
            ),
            (
                "inventory-schema",
                "sessions",
                endpoint,
                io.BytesIO(b'{"data":[]}'),
                v2.FixedError,
            ),
            (
                "malformed-json",
                "sessions",
                endpoint,
                io.BytesIO(b'{"data":'),
                json.JSONDecodeError,
            ),
            (
                "quiet-lease",
                "quiet-history-sessions",
                endpoint,
                RemoteDisconnected("synthetic quiet source detail"),
                RemoteDisconnected,
            ),
            (
                "standalone",
                "sessions",
                None,
                RemoteDisconnected("synthetic standalone detail"),
                RemoteDisconnected,
            ),
        ):
            opener = Mock()
            opener.open.side_effect = [response]
            settings = {"directory": "/synthetic", "endpoint": supplied}
            with (
                self.subTest(case=case),
                patch.object(v2, "build_opener", return_value=opener),
                patch.object(
                    v2,
                    "server",
                    side_effect=lambda _binary: contextlib.nullcontext(
                        v2.endpoint_request(endpoint)
                    ),
                ) as standalone,
                patch.object(sys, "stdin", io.StringIO(json.dumps(settings))),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                with self.assertRaises(error) as raised:
                    v2.main([action, "synthetic-opencode"])
                if case == "inventory-schema":
                    self.assertEqual(str(raised.exception), v2.INVENTORY)
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(opener.open.call_count, 1)
                if supplied is None:
                    standalone.assert_called_once_with("synthetic-opencode")
                else:
                    standalone.assert_not_called()

    def test_checked_export_refuses_unsettled_or_changing_history(self):
        messages = [
            {"id": "msg_assistant", "type": "assistant", "time": {"created": 1}},
            {"id": "msg_shell", "type": "shell", "status": "running"},
            {"id": "msg_compaction", "type": "compaction", "status": "running"},
        ]
        for message in messages:
            calls = []

            def request(method, target, calls=calls, message=message):
                calls.append(target)
                return {"data": [message], "cursor": {}}

            with (
                self.subTest(type=message["type"]),
                self.assertRaisesRegex(ValueError, "unsettled"),
            ):
                v2.checked_export(request, "ses_root")
            self.assertEqual(len(calls), 1)
        responses = iter(
            [
                {"data": [], "cursor": {}},
                {"data": {"info": self.session("ses_root"), "messages": messages}},
            ]
        )
        with self.assertRaisesRegex(ValueError, "changed or omitted"):
            v2.checked_export(lambda *_: next(responses), "ses_root")

    def test_checked_export_rejects_malformed_pages_and_repeated_message_ids(self):
        message = {
            "id": "msg_user",
            "type": "user",
            "text": "retained",
            "time": {"created": 1},
        }
        cases = {
            "missing cursor": [{"data": []}],
            "bad message": [{"data": [None], "cursor": {}}],
            "bad empty cursor": [{"data": [], "cursor": {"next": 1}}],
            "duplicate message": [
                {"data": [message], "cursor": {"next": "next"}},
                {"data": [message], "cursor": {}},
            ],
            "repeated cursor": [
                {"data": [message], "cursor": {"next": "next"}},
                {"data": [{**message, "id": "msg_second"}], "cursor": {"next": "next"}},
            ],
        }
        for name, pages in cases.items():
            with self.subTest(name=name):
                responses = iter(pages)
                with self.assertRaises(ValueError):
                    v2.checked_export(lambda *_: next(responses), "ses_root")

    def export_requests(self, messages, exported=None, active=None):
        """A request double for the message pages, the export and idle activity."""
        info = self.session("ses_root")
        calls = []

        def request(method, target):
            calls.append(target)
            if target.endswith("/export"):
                return {"data": {"info": info, "messages": exported or []}}
            if target == "/api/session/active":
                return {"data": active or {}}
            return {"data": messages, "cursor": {}}

        return request, calls

    def stale(self, ident, completed=None):
        time = {"created": 1}
        if completed is not None:
            time["completed"] = completed
        return {"id": ident, "type": "assistant", "time": time}

    def user(self, ident):
        return {"id": ident, "type": "user", "text": "kept", "time": {"created": 1}}

    def test_superseded_unfinished_assistants_are_omitted_and_counted(self):
        messages = [
            self.user("msg_a"),
            self.stale("msg_stale_one"),
            self.stale("msg_stale_two"),
            self.user("msg_b"),
            self.stale("msg_done", completed=5),
        ]
        expected = [messages[0], messages[3], messages[4]]
        request, calls = self.export_requests(messages, expected)
        exported = v2.checked_export(request, "ses_root")
        self.assertEqual(exported["messages"], expected)
        self.assertEqual(exported[v2.INTERRUPTED], {"assistant": 2})
        self.assertEqual(calls[-1], "/api/session/active")
        # Sessions without such messages are returned exactly as before.
        request, calls = self.export_requests([messages[0]], [messages[0]])
        self.assertNotIn(v2.INTERRUPTED, v2.checked_export(request, "ses_root"))
        self.assertNotIn("/api/session/active", calls)

    def test_unfinished_history_that_may_still_change_is_still_refused(self):
        stale = self.stale("msg_stale")
        done = self.user("msg_later")
        running = {"id": "msg_shell", "type": "shell", "status": "running"}
        cases = {
            "tail": [self.user("msg_a"), stale],
            "only unfinished": [stale],
            "unfinished then unfinished tail": [
                self.user("msg_a"),
                stale,
                self.stale("msg_tail"),
            ],
            "running shell with later settled": [running, done],
            "settled before, unfinished after the last settled": [
                stale,
                done,
                self.stale("msg_tail"),
            ],
        }
        for name, messages in cases.items():
            with self.subTest(name=name):
                request, _ = self.export_requests(messages, [])
                with self.assertRaises(v2.FixedError) as raised:
                    v2.checked_export(request, "ses_root")
                self.assertEqual(str(raised.exception), v2.UNSETTLED)
        # A session executing right now is live even when later messages exist.
        messages = [stale, done]
        request, _ = self.export_requests(
            messages, [done], {"ses_root": {"type": "running"}}
        )
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(request, "ses_root")
        self.assertEqual(str(raised.exception), v2.UNSETTLED)
        # A native export that disagrees with the projection stays a refusal.
        request, _ = self.export_requests(messages, [stale, done])
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(request, "ses_root")
        self.assertEqual(str(raised.exception), v2.CHANGED)
        request, _ = self.export_requests(messages, [done], {"ses_root": 1})
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(request, "ses_root")
        self.assertEqual(str(raised.exception), v2.UNSETTLED)
        request, _ = self.export_requests(messages, [done], active=None)
        bad = lambda method, target: (
            {"data": []} if target == "/api/session/active" else request(method, target)
        )
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(bad, "ses_root")
        self.assertEqual(str(raised.exception), v2.ACTIVITY)

    def test_idle_source_omits_and_counts_every_unsettled_entry(self):
        done = self.user("msg_done")
        tail = self.stale("msg_tail")
        shell = {"id": "msg_shell", "type": "shell", "status": "running"}
        compaction = {"id": "msg_compact", "type": "compaction", "status": "running"}
        for name, messages, omitted in (
            ("unfinished tail", [done, tail], 1),
            ("only unfinished", [tail], 1),
            ("running shell", [done, shell], 1),
            ("running compaction", [done, compaction], 1),
            ("all of them", [shell, done, compaction, tail], 3),
        ):
            with self.subTest(name=name):
                kept = [message for message in messages if message is done]
                request, calls = self.export_requests(messages, kept)
                exported = v2.checked_export(request, "ses_root", idle=True)
                self.assertEqual(exported["messages"], kept)
                self.assertEqual(exported[v2.INTERRUPTED], {"assistant": omitted})
                self.assertEqual(calls[-1], "/api/session/active")
        # Work this source itself resumed, or a disagreeing export, still refuses.
        request, _ = self.export_requests([done, tail], [done], {"ses_root": {}})
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(request, "ses_root", idle=True)
        self.assertEqual(str(raised.exception), v2.UNSETTLED)
        request, _ = self.export_requests([done, tail], [done, tail])
        with self.assertRaises(v2.FixedError) as raised:
            v2.checked_export(request, "ses_root", idle=True)
        self.assertEqual(str(raised.exception), v2.CHANGED)

    def test_left_running_workspace_is_stopped_before_it_counts_as_idle(self):
        def state(running, paused=False):
            return {
                "State": {
                    "Running": running,
                    "Paused": paused,
                    "Restarting": False,
                    "Pid": 42 if running else 0,
                    "Status": "running" if running else "exited",
                }
            }

        for name, found, after, stops, idle in (
            ("missing", None, None, 0, True),
            ("already stopped", state(False), None, 0, True),
            ("left running", state(True), state(False), 1, True),
            ("would not stop", state(True), state(True), 1, False),
            ("paused", state(False, paused=True), None, 0, False),
        ):
            with (
                self.subTest(name=name),
                patch.object(box, "inspect_owned", return_value=after),
                patch.object(box, "stop_container") as stop,
            ):
                token = box._IDLE_HISTORY_SOURCE.set(False)
                try:
                    box._idle_sync_container({}, found)
                    self.assertIs(box._IDLE_HISTORY_SOURCE.get(), idle)
                finally:
                    box._IDLE_HISTORY_SOURCE.reset(token)
                self.assertEqual(stop.call_count, stops)

    def test_only_whitelisted_constant_messages_can_be_fixed_errors(self):
        import ast

        tree = ast.parse(Path(v2.__file__).read_text())
        names = {
            node.targets[0].id: node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and isinstance(node.targets[0], ast.Name)
        }
        raised = [
            node.args[0].id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and getattr(node.func, "id", None) == "FixedError"
            and node.args
            and isinstance(node.args[0], ast.Name)
        ]
        self.assertTrue(raised)
        for name in raised:
            self.assertIn(names[name], v2.FIXED_MESSAGES, name)
        self.assertTrue(v2.PENDING_MESSAGES < v2.FIXED_MESSAGES)
        with self.assertRaises(AssertionError):
            v2.FixedError("native said: secret-token")
        self.assertEqual(
            v2.fixed_message("noise\n" + v2.MARKER + v2.UNSETTLED + "\n"), v2.UNSETTLED
        )
        for stderr in (
            "",
            None,
            v2.MARKER + "native said: secret-token",
            "xx" + v2.MARKER + v2.UNSETTLED,
        ):
            self.assertIsNone(v2.fixed_message(stderr))

    def test_bridge_process_exposes_only_fixed_messages(self):
        source = Path(v2.__file__).read_text()
        endpoint = {"url": "http://example.invalid:1", "password": "p"}
        for payload, code, marker in (
            ({"directory": "/x", "endpoint": endpoint}, 2, v2.ENDPOINT),
            ({}, 1, None),
        ):
            result = subprocess.run(
                ["python3", "-c", source, "sessions", "/nonexistent/opencode"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(result.returncode, code)
            self.assertEqual(v2.fixed_message(result.stderr), marker)
            self.assertNotIn("Traceback", result.stderr)

    def test_live_source_helper_exit_preserves_fixed_transport_failure(self):
        with socket.socket() as inactive:
            inactive.bind(("127.0.0.1", 0))
            port = inactive.getsockname()[1]
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    Path(v2.__file__).read_text(),
                    "sessions",
                    "/nonexistent/opencode",
                ],
                input=json.dumps(
                    {
                        "directory": "/synthetic",
                        "endpoint": {
                            "url": f"http://127.0.0.1:{port}",
                            "password": "synthetic-only",
                        },
                    }
                ),
                capture_output=True,
                text=True,
                timeout=10,
            )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, v2.MARKER + v2.HISTORY_TRANSPORT + "\n")

    def test_pending_reason_is_closed_and_paired_with_the_latest_fixed_error(self):
        fixed = v2.MARKER + v2.UNSETTLED + "\n"
        detail = v2.PENDING_REASON_MARKER + "assistant-tail\n"
        changed = v2.MARKER + v2.CHANGED + "\n"
        self.assertEqual(v2.pending_reason(fixed + detail), "assistant-tail")
        self.assertEqual(v2.pending_reason(fixed + detail + changed), "source-changed")
        for stderr in (
            fixed,
            detail,
            fixed + v2.PENDING_REASON_MARKER + "private-native-text",
            fixed + "other diagnostic\n" + detail,
            detail + fixed,
        ):
            with self.subTest(stderr=stderr):
                self.assertEqual(v2.pending_reason(stderr), "unavailable")

    def test_history_failures_show_fixed_reasons_never_private_output(self):
        def failed(stderr, code=1):
            return subprocess.CompletedProcess([], code, "", stderr)

        with patch.object(box, "run", return_value=failed(v2.MARKER + v2.UNSETTLED, 2)):
            with self.assertRaises(box.HistoryPending) as raised:
                box.run_v2_history(self.data, "export", session="ses_root")
        self.assertEqual(str(raised.exception), v2.UNSETTLED)
        with patch.object(box, "run", return_value=failed(v2.MARKER + v2.INVENTORY, 2)):
            with self.assertRaises(box.BoxError) as raised:
                box.run_v2_history(self.data, "sessions")
        self.assertNotIsInstance(raised.exception, box.HistoryPending)
        self.assertEqual(str(raised.exception), v2.INVENTORY)
        with patch.object(
            box,
            "run",
            return_value=failed(
                "provider token=secret-token\n" + v2.MARKER + "token=secret-token"
            ),
        ):
            with self.assertRaises(box.BoxError) as raised:
                box.run_v2_history(self.data, "sessions")
        self.assertEqual(str(raised.exception), "podman failed (exit 1)")
        self.assertNotIn("secret-token", str(raised.exception))
        ok = subprocess.CompletedProcess([], 0, "[]", "")
        with patch.object(box, "run", return_value=ok):
            self.assertIs(box.run_v2_history(self.data, "sessions"), ok)

    def test_only_live_ordinary_bridge_transport_failure_enables_reader_retry(self):
        data = {**self.data, "opencode_version": "2.4.3"}
        connection = {
            "workspace": data["id"],
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-only",
        }
        binding = box._QuietSyncBinding(data["container"], (), {"PATH": "/usr/bin"})
        binding.start_verified = True
        quiet_source = Mock()
        quiet_source.read_command.return_value = ["quiet", "sessions"]
        marker = v2.MARKER + v2.HISTORY_TRANSPORT
        for case, live, quiet, code, message, eligible in (
            ("live", connection, False, 2, marker, True),
            ("wrong-exit", connection, False, 1, marker, False),
            ("not-ready", connection, False, 2, v2.MARKER + v2.NOT_READY, False),
            ("schema", connection, False, 2, v2.MARKER + v2.INVENTORY, False),
            ("unrecognized", connection, False, 2, marker + " synthetic detail", False),
            ("standalone", None, False, 2, marker, False),
            ("quiet", connection, True, 2, marker, False),
        ):
            token = box._QUIET_SYNC_BINDING.set(binding if quiet else None)
            try:
                result = subprocess.CompletedProcess([], code, "", message + "\n")
                with (
                    self.subTest(case=case),
                    patch.object(
                        workspace_service, "live_connection", return_value=live
                    ),
                    patch.object(
                        workspace_service,
                        "quiet_history_source",
                        return_value=quiet_source if quiet else None,
                    ),
                    patch.object(
                        box, "exec_command", return_value=["ordinary", "sessions"]
                    ),
                    patch.object(box, "run", return_value=result) as run,
                ):
                    with self.assertRaises(box.BoxError) as raised:
                        box.run_v2_history(data, "sessions")
                    self.assertIs(
                        getattr(raised.exception, "history_source_read_failed", False),
                        eligible or case == "not-ready",
                    )
                    self.assertIs(
                        getattr(raised.exception, "history_audited_disconnect", False),
                        eligible,
                    )
                    self.assertEqual(
                        box.history_recovery.exit_retry_eligible(
                            box, data, raised.exception
                        ),
                        eligible,
                    )
                    self.assertNotIn("synthetic detail", str(raised.exception))
                    run.assert_called_once()
                    self.assertEqual(
                        run.call_args.args[0],
                        ["quiet" if quiet else "ordinary", "sessions"],
                    )
            finally:
                box._QUIET_SYNC_BINDING.reset(token)

    def test_24_live_outer_command_timeout_does_not_authorize_reader(self):
        data = {**self.data, "opencode_version": "2.4.3"}
        connection = {
            "workspace": data["id"],
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-only",
        }
        failure = box.BoxError("The history helper command timed out.")
        failure.__cause__ = subprocess.TimeoutExpired("synthetic", 180)
        with (
            patch.object(workspace_service, "live_connection", return_value=connection),
            patch.object(box, "exec_command", return_value=["ordinary", "sessions"]),
            patch.object(box, "run", side_effect=failure) as run,
            self.assertRaises(box.BoxError) as raised,
        ):
            box.run_v2_history(data, "sessions")
        run.assert_called_once()
        self.assertIs(raised.exception, failure)
        self.assertTrue(failure.history_source_read_failed)
        self.assertFalse(getattr(failure, "history_audited_disconnect", False))
        self.assertFalse(box.history_recovery.exit_retry_eligible(box, data, failure))

    def test_boxed_bridge_contract_refusals_never_authorize_generic_automatic_retry(
        self,
    ):
        data = {**self.data, "opencode_version": "2.3.2"}
        for streaming in (False, True):
            for message in v2.FIXED_MESSAGES:
                with self.subTest(streaming=streaming, message=message):
                    result = subprocess.CompletedProcess([], 2, "", v2.MARKER + message)
                    worker = Mock()
                    worker.run.return_value = result
                    token = box.history_reader.EXPORTS.set(
                        worker if streaming else None
                    )
                    try:
                        with patch.object(box, "run", return_value=result):
                            with self.assertRaises(box.BoxError) as raised:
                                box.run_v2_history(data, "sessions")
                    finally:
                        box.history_reader.EXPORTS.reset(token)
                    self.assertEqual(str(raised.exception), message)
                    self.assertEqual(
                        box.history_recovery.exit_retry_eligible(
                            box, data, raised.exception
                        ),
                        message in v2.PENDING_MESSAGES or message == v2.NOT_READY,
                    )

    def test_successful_bridge_output_rejected_by_host_validators_never_enables_retry(
        self,
    ):
        data = {**self.data, "opencode_version": "2.3.2"}
        cases = (
            (
                [self.session("ses_root", updated="private-invalid-time")],
                lambda: box.list_container_sessions(data),
            ),
            (
                {"info": self.session("ses_other"), "messages": []},
                lambda: box.export_container_session(data, "ses_root"),
            ),
            (
                {
                    "info": self.session("ses_root"),
                    "messages": ["private-invalid-message"],
                },
                lambda: box.export_container_session(data, "ses_root"),
            ),
        )
        for value, validate in cases:
            with (
                self.subTest(value=value),
                patch.object(box, "run", return_value=self.result(value)),
            ):
                with self.assertRaises(box.BoxError) as raised:
                    validate()
            self.assertFalse(
                box.history_recovery.exit_retry_eligible(box, data, raised.exception)
            )

    def test_oversized_session_does_not_block_other_sessions_and_is_reported(self):
        # The real capture limit, with a container that never stops answering
        # for one session.
        container = (
            "import json, sys\n"
            "exports = json.loads(sys.argv[1])\n"
            "ident = (sys.argv[2:] or [None])[0]\n"
            "if ident is None:\n"
            "    ident = json.load(sys.stdin)['session']\n"
            "if ident == 'ses_big':\n"
            "    while True: sys.stdout.write('private-content ' * 4096)\n"
            "print(json.dumps(exports[ident]))\n"
        )
        real_run = box.run
        for version in ("2.2.6", "1.2.0"):
            with self.subTest(version=version):
                v2_source = version.startswith("2.")
                data = {**self.data, "opencode_version": version}
                infos = [self.session("ses_big", 3), self.session("ses_other", 2)]
                infos.append(self.session("ses_last"))
                if not v2_source:
                    infos = [
                        {
                            "id": item["id"],
                            "directory": str(self.project),
                            "updated": item["time"]["updated"],
                        }
                        for item in infos
                    ]
                exports = {item["id"]: {"info": item, "messages": []} for item in infos}
                big = box.archive_session(exports["ses_big"], data)["info"]["id"]
                archive = self.path.parent / "history" / (big + ".json")
                archive.parent.mkdir(exist_ok=True, mode=0o700)
                archive.write_text("last good archive")
                box.atomic_json(
                    box.session_file(self.path),
                    {
                        "sessions": [item["id"] for item in infos],
                        "last": "ses_big",
                        "synced": {"ses_big": "previous"},
                        "host_sessions": {"ses_big": big},
                        "db_hashes": {"ses_big": {}},
                        "db_snapshot_stamp": {},
                    },
                )
                host, imports, deletes = {}, [], []

                def command(_data, args):
                    named = [value for value in args if value in exports]
                    return [
                        sys.executable,
                        "-c",
                        container,
                        json.dumps(exports),
                        *named,
                    ]

                def run(argv, **kwargs):
                    if kwargs.get("output_limit") is not None:
                        return real_run(argv, **kwargs)
                    if "import" in argv:
                        archived = box.read_json(
                            Path(argv[-1 if not v2_source else -2])
                        )
                        imports.append(archived["info"]["id"])
                        if v2_source:
                            archived["info"]["location"] = {
                                "directory": str(self.path.parent / "controller")
                            }
                        host[archived["info"]["id"]] = archived
                    elif "delete" in argv:
                        deletes.append(argv[argv.index("delete") + 1])
                    elif "export" in argv:
                        wanted = argv[argv.index("export") + 1]
                        if not v2_source and wanted not in host:
                            return subprocess.CompletedProcess(
                                argv, 1, "", f"Error: Session not found: {wanted}"
                            )
                        return self.result(host[wanted])
                    elif "api" in argv:
                        return self.result({"data": [], "cursor": {}})
                    return self.result(None)

                errors = io.StringIO()
                with (
                    patch.object(box, "list_container_sessions", return_value=infos),
                    patch.object(box, "exec_command", side_effect=command),
                    patch.object(box, "run", side_effect=run),
                    patch.object(
                        box.opencode_v2_io,
                        "history_worker_payload_limit",
                        return_value=1024 * 1024,
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(errors),
                ):
                    with self.assertRaises(box.BoxError) as raised:
                        box.sync_sessions(self.path, data)

                state = box.session_state(self.path)
                self.assertEqual(len(imports), 2)
                self.assertNotIn(big, imports)
                self.assertEqual(deletes, [])
                self.assertEqual(state["synced"]["ses_big"], "previous")
                self.assertEqual(
                    set(state["synced"]), {"ses_big", "ses_other", "ses_last"}
                )
                self.assertEqual(archive.read_text(), "last good archive")
                self.assertNotIn("ses_big", state.get("db_hashes", {}))
                self.assertNotIn("db_snapshot_stamp", state)
                message = str(raised.exception)
                self.assertIn("1 session(s) not updated", message)
                self.assertIn("size limit", message)
                self.assertNotIsInstance(raised.exception, box.HistoryPending)
                self.assertIn("ses_big", errors.getvalue())
                self.assertIn("size limit", errors.getvalue())
                self.assertNotIn("private-content", errors.getvalue() + message)
                self.assertEqual(
                    box._history_failure_reason(raised.exception), "session-size"
                )
                self.assertIn(
                    box.history_recovery.journal_reason("session-size"),
                    activity_log.REASONS,
                )
                # No automatic deletion of job rows while a session is uncopied.
                self.assertNotIn("session-size", box._AUTO_CLEAR_SAFE_REASONS)
                for release in ("2.3.2", "2.4.3", "2.5.0"):
                    self.assertFalse(
                        box.history_recovery.exit_retry_eligible(
                            box,
                            {**data, "opencode_version": release},
                            raised.exception,
                        ),
                        release,
                    )

    def oversized_error(self, **flags):
        error = box.BoxError("Session data is over the size limit.")
        error.history_session_oversized = True
        for name, value in flags.items():
            setattr(error, name, value)
        return error

    def test_oversized_session_is_reported_beside_other_unsynced_sessions(self):
        infos = [self.session("ses_big", 2), self.session("ses_stuck")]

        def export(_data, ident):
            if ident == "ses_big":
                raise self.oversized_error()
            raise box.HistoryPending(v2.UNSETTLED)

        with (
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=export),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(box.HistoryPending) as raised,
        ):
            box.sync_sessions(self.path, self.data)
        message = str(raised.exception)
        self.assertIn("1 session(s) not settled yet", message)
        self.assertIn("1 session(s) not updated: larger than", message)
        self.assertEqual(box._history_failure_reason(raised.exception), "pending")

    def test_oversized_session_stops_a_pass_that_must_copy_everything(self):
        infos = [self.session("ses_big", 2), self.session("ses_other")]
        state = {"sessions": ["ses_big", "ses_other"], "last": "ses_big", "synced": {}}
        guarded = Mock()
        guarded.inventory.return_value = copy.deepcopy(state)
        audited = SimpleNamespace(audited_host=object())
        cases = {
            "guarded-purge": (box._GUARDED_PURGE_HISTORY, guarded, {}),
            "audited": (box.history_reader.CURRENT, audited, {}),
            "source-cleanup": (None, None, {"history_source_cleanup_failed": True}),
            "local-cleanup": (None, None, {"history_local_cleanup_failed": True}),
        }
        for name, (variable, value, flags) in cases.items():
            with self.subTest(case=name):
                box.atomic_json(box.session_file(self.path), state)
                error = self.oversized_error(**flags)
                token = variable.set(value) if variable is not None else None
                try:
                    with (
                        patch.object(
                            box, "list_container_sessions", return_value=infos
                        ),
                        patch.object(
                            box, "export_container_session", side_effect=error
                        ) as export,
                        self.assertRaises(box.BoxError) as raised,
                    ):
                        box._sync_sessions(
                            self.path,
                            self.data,
                            box.time.monotonic(),
                            "standalone",
                            dict.fromkeys(
                                (
                                    "sessions",
                                    "exported",
                                    "unchanged",
                                    "updated",
                                    "pending",
                                    "interrupted",
                                ),
                                0,
                            ),
                        )
                finally:
                    if token is not None:
                        variable.reset(token)
                self.assertIs(raised.exception, error)
                export.assert_called_once()

    def test_capture_limit_keeps_unverified_local_cleanup(self):
        def unverified(*_args, **_kwargs):
            error = box.history_recovery.RecoveryError("output-limit")
            error.history_local_cleanup_failed = True
            raise error

        with self.assertRaises(box.BoxError) as raised:
            box._capture_limited(unverified, ["podman"], 16, one_session=True)
        self.assertTrue(raised.exception.history_session_oversized)
        self.assertTrue(raised.exception.history_local_cleanup_failed)

    def test_purge_refuses_while_a_session_is_too_large_to_copy(self):
        infos = [self.session("ses_big", 2), self.session("ses_other")]

        def export(_data, ident):
            if ident == "ses_big":
                raise self.oversized_error()
            return {"info": infos[1], "messages": []}

        def run(argv, **_kwargs):
            if "export" in argv:
                archived = box.read_json(imported[0])
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                return self.result(archived)
            if "import" in argv:
                imported.append(Path(argv[-2]))
            elif "api" in argv:
                return self.result({"data": [], "cursor": {}})
            return self.result(None)

        imported = []
        args = SimpleNamespace(yes=True, delete_sessions=False, all=False)
        with (
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="2.2.6"),
            patch.object(
                box, "inspect_owned", return_value={"State": {"Running": True}}
            ),
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=export),
            patch.object(box, "run", side_effect=run),
            patch.object(box, "stop_container") as stop,
            patch.object(box, "remove_resources") as remove,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(box.BoxError, "size limit"),
        ):
            box.purge(self.path, self.data, args)
        remove.assert_not_called()
        stop.assert_called_once()
        self.assertEqual(len(imported), 1)
        self.assertTrue(self.path.exists())
        self.assertTrue((self.project / box.MARKER).exists())

    def test_pending_session_does_not_block_other_sessions_and_is_reported(self):
        infos = [
            self.session("ses_first"),
            self.session("ses_stuck", 2),
            self.session("ses_last", 3),
        ]
        exports = {item["id"]: {"info": item, "messages": []} for item in infos}
        exports["ses_last"][v2.INTERRUPTED] = {"assistant": 2}
        host, imports = {}, []

        def export(_data, ident):
            if ident == "ses_stuck":
                raise box.HistoryPending(v2.UNSETTLED)
            return copy.deepcopy(exports[ident])

        def host_run(command, **_kwargs):
            if "import" in command:
                archived = box.read_json(Path(command[-2]))
                imports.append(archived["info"]["id"])
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                host[archived["info"]["id"]] = archived
            elif "export" in command:
                return self.result(host[command[-2]])
            elif "api" in command:
                return self.result({"data": [], "cursor": {}})
            return self.result(None)

        output = io.StringIO()
        with (
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=export),
            patch.object(box, "run", side_effect=host_run),
            patch("sys.stdout", output),
        ):
            with self.assertRaises(box.BoxError) as raised:
                box.sync_sessions(self.path, self.data)
        archive = lambda ident: (
            self.path.parent
            / "history"
            / (box.archive_id(self.data["id"] + "-v2", ident, "ses") + ".json")
        )
        self.assertTrue(archive("ses_first").exists() and archive("ses_last").exists())
        self.assertFalse(archive("ses_stuck").exists())
        self.assertEqual(len(imports), 2)
        state = box.session_state(self.path)
        self.assertEqual(set(state["synced"]), {"ses_first", "ses_last"})
        message = str(raised.exception)
        self.assertIn("1 session(s) not settled yet", message)
        self.assertIn(v2.UNSETTLED, message)
        self.assertIn("other sessions were synchronized", message)
        self.assertNotIn("ses_stuck", message)
        summaries = [
            line
            for line in output.getvalue().splitlines()
            if line.startswith("oc-box: History sync summary:")
        ]
        self.assertEqual(len(summaries), 1)
        self.assertRegex(
            summaries[0],
            r"^oc-box: History sync summary: source=standalone, "
            r"sessions=3, exported=2, unchanged=0, updated=2, pending=1, "
            r"elapsed=\d+\.\ds\.$",
        )
        self.assertIn("1 session(s) contain unfinished work", output.getvalue())
        self.assertLess(
            output.getvalue().index(summaries[0]),
            output.getvalue().index("1 session(s) contain unfinished work"),
        )
        self.assertNotIn("Session history synced", output.getvalue())
        annotation = box.read_json(archive("ses_last"))["info"]["metadata"][
            "oc-box.archive"
        ]
        self.assertEqual(annotation["interrupted"], {"assistant": 2})
        self.assertNotIn(v2.INTERRUPTED, box.read_json(archive("ses_last")))
        self.assertNotIn(
            "oc-box.archive",
            box.read_json(archive("ses_first"))["info"].get("metadata", {}),
        )
        # A later settled retry completes normally and keeps the other archives.
        exports["ses_stuck"] = {"info": infos[1], "messages": []}
        before = archive("ses_first").read_bytes()

        def settled(_data, ident):
            return copy.deepcopy(exports[ident])

        output = io.StringIO()
        with (
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=settled),
            patch.object(box, "run", side_effect=host_run),
            patch("sys.stdout", output),
        ):
            box.sync_sessions(self.path, self.data)
        self.assertEqual(len(imports), 3)
        self.assertEqual(archive("ses_first").read_bytes(), before)
        self.assertRegex(
            output.getvalue(),
            r"oc-box: History sync summary: source=standalone, "
            r"sessions=3, exported=3, unchanged=2, updated=1, pending=0, "
            r"elapsed=\d+\.\ds\.",
        )
        self.assertIn("Session history synced", output.getvalue())

    def test_admitted_quiet_read_failure_keeps_prior_archive_and_does_not_replay(self):
        sessions = ["ses_saved", "ses_failed", "ses_later"]
        before = {"info": self.session("ses_failed"), "messages": []}
        archives = self.path.parent / "history"
        failed_archive = box.archive_session(before, self.data)
        failed_path = archives / (failed_archive["info"]["id"] + ".json")
        old_digest = box.atomic_json(failed_path, failed_archive, checksum=True)
        old_bytes = failed_path.read_bytes()
        binding = box._QuietSyncBinding(
            self.data["container"], (), {"PATH": "/usr/bin"}
        )
        binding.start_verified = True
        connection = {
            "workspace": self.data["id"],
            "url": "http://127.0.0.1:1234",
            "password": "synthetic-test-password",
        }
        for failure in ("redirect", "timeout"):
            with self.subTest(failure=failure):
                box.atomic_json(
                    box.session_file(self.path),
                    {"sessions": sessions, "synced": {"ses_failed": old_digest}},
                )
                requests = []
                source = Mock()
                source.read_command.side_effect = lambda _data, action: [
                    "quiet",
                    action,
                ]

                def run(command, **kwargs):
                    if command[:1] == ["quiet"]:
                        if command[1] == "sessions":
                            return self.result(
                                [self.session(ident) for ident in sessions]
                            )
                        ident = json.loads(kwargs["input"])["session"]
                        requests.append(ident)
                        if ident == "ses_failed":
                            if failure == "timeout":
                                raise box.BoxError(
                                    "test timeout"
                                ) from subprocess.TimeoutExpired(command, 180)
                            return subprocess.CompletedProcess(
                                command, 2, "", v2.MARKER + v2.ENDPOINT + "\n"
                            )
                        return self.result(
                            {"data": {"info": self.session(ident), "messages": []}}
                        )
                    self.assertIn("import", command)
                    return self.result(None)

                output = io.StringIO()
                token = box._QUIET_SYNC_BINDING.set(binding)
                try:
                    with (
                        patch.object(
                            workspace_service,
                            "live_connection",
                            return_value=connection,
                        ),
                        patch.object(
                            workspace_service,
                            "quiet_history_source",
                            return_value=source,
                        ),
                        patch.object(box, "run", side_effect=run),
                        patch.object(box, "exec_command") as ordinary,
                        patch.object(box, "verify_host_archive") as verify,
                        contextlib.redirect_stdout(output),
                        self.assertRaises(box.BoxError),
                    ):
                        box.sync_sessions(self.path, self.data)
                finally:
                    box._QUIET_SYNC_BINDING.reset(token)
                ordinary.assert_not_called()
                verify.assert_called_once()
                self.assertEqual(requests, sessions[:2])
                state = box.session_state(self.path)
                self.assertEqual(set(state["synced"]), set(sessions[:2]))
                self.assertEqual(state["synced"]["ses_failed"], old_digest)
                self.assertEqual(failed_path.read_bytes(), old_bytes)
                self.assertNotIn("Session history synced", output.getvalue())

    def test_manual_repeat_keeps_pending_checkpoint_and_repairs_only_local_copies(self):
        args = SimpleNamespace(
            command="sync", _opencode_release="2.4.1", import_session=None
        )
        infos = [self.session(f"ses_{name}") for name in ("first", "pending", "last")]
        exports = {
            entry["id"]: {"info": copy.deepcopy(entry), "messages": []}
            for entry in infos
        }
        host, imports = {}, []
        pending = False

        def export(_data, ident):
            if pending and ident == "ses_pending":
                raise box.HistoryPending(v2.UNSETTLED)
            return copy.deepcopy(exports[ident])

        def host_run(command, **_kwargs):
            if "import" in command:
                archived = box.read_json(Path(command[-2]))
                ident = archived["info"]["id"]
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                host[ident] = archived
                imports.append(ident)
            elif "export" in command:
                return self.result(host[command[-2]])
            elif "api" in command:
                return self.result({"data": [], "cursor": {}})
            elif "delete" in command:
                host.pop(command[-2])
            else:
                self.fail("unexpected destination operation")
            return self.result(None)

        def run(*, expected=None):
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                if expected is None:
                    self.assertEqual(
                        box.launch_environment(self.path, self.data, args), 0
                    )
                else:
                    with self.assertRaises(box.HistoryPending):
                        box.launch_environment(self.path, self.data, args)
                    (line,) = stderr.getvalue().splitlines()
                    self.assertIn(expected, line)
                    self.assertIn("prior archives retained", line)
                    self.assertNotIn("retry with 'oc-box sync'", line)

        with (
            lifecycle_output.invocation("sync", self.root / "state"),
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(box, "check_private_output"),
            patch.object(box, "start_container"),
            patch.object(box, "prepare_runtime"),
            patch.object(box, "stop_container"),
            patch.object(
                workspace_service,
                "history_source",
                side_effect=lambda *_: contextlib.nullcontext(),
            ),
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(box, "export_container_session", side_effect=export) as source,
            patch.object(box, "run", side_effect=host_run) as destination,
        ):
            run()
            old = box.session_state(self.path)
            archive = {
                name: self.path.parent / "history" / (ident + ".json")
                for name, ident in old["host_sessions"].items()
            }
            old_pending = archive["ses_pending"].read_bytes()
            pending = True
            exports["ses_last"]["info"]["title"] = "Changed without a new timestamp"
            run(expected="Newly verified: 1; already checkpointed: 1; pending: 1.")
            before_repeat = {name: path.stat().st_ino for name, path in archive.items()}
            destination.reset_mock()
            run(expected="Newly verified: 0; already checkpointed: 2; pending: 1.")
            self.assertEqual(
                {name: path.stat().st_ino for name, path in archive.items()},
                before_repeat,
            )
            # Repair an absent or corrupted private copy without replacing the
            # previously verified host archive or trusting the checkpoint alone.
            first, last = archive["ses_first"], archive["ses_last"]
            original_bytes = first.read_bytes(), last.read_bytes()
            first.unlink()
            last.write_bytes(b"X" * len(original_bytes[1]))
            run(expected="Newly verified: 0; already checkpointed: 2; pending: 1.")
            self.assertEqual((first.read_bytes(), last.read_bytes()), original_bytes)
            self.assertEqual(archive["ses_pending"].read_bytes(), old_pending)
            self.assertEqual(
                box.session_state(self.path)["synced"]["ses_pending"],
                old["synced"]["ses_pending"],
            )
            self.assertEqual(source.call_count, 12)
            destination.assert_not_called()
            self.assertEqual(len(imports), 4)

    def test_quiet_24_manual_sync_pins_proven_stopped_source_and_verifies_final_stop(
        self,
    ):
        release = "2.4.2"
        data = {**self.data, "ready": True, "opencode_version": release}
        box.atomic_json(self.path, data)
        args = SimpleNamespace(
            command="sync", _opencode_release=release, import_session=None
        )
        ident = "a" * 64
        stopped = {
            "Id": ident,
            "State": {"Running": False, "Status": "exited", "Pid": 0, "ConmonPid": 0},
            "Config": {
                "Labels": {box.LABEL: data["id"]},
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "exec sleep infinity"],
                "Env": ["PATH=" + box.history_reader.PATH],
            },
            "HostConfig": {"PidMode": "private", "RestartPolicy": {"Name": "no"}},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": data["project"],
                    "Destination": data["project"],
                },
                {
                    "Type": "volume",
                    "Name": data["home_volume"],
                    "Source": str(self.root / "volume"),
                    "Destination": data["home"],
                },
            ],
        }
        running = {
            **stopped,
            "State": {"Running": True, "Status": "running", "Pid": 123},
        }
        for case in (
            "name-rebound",
            "inspect-failed",
            "preparation-failed",
            "initially-running",
        ):
            with self.subTest(case=case):
                # A workspace left running is stopped first, then pinned the same way.
                left_running = case == "initially-running"
                target = ident
                calls = []
                original_running = left_running
                preparing = False
                lost_inspection = False

                def engine(command, **options):
                    nonlocal original_running, lost_inspection
                    action = tuple(command[1:])
                    calls.append(action)
                    if action[:2] == ("container", "inspect"):
                        if len(calls) == 1:  # Initial, read-only name resolution.
                            self.assertEqual(action[-1], data["container"])
                        else:
                            self.assertEqual(action[-1], target)
                        if (
                            preparing
                            and case == "inspect-failed"
                            and not lost_inspection
                        ):
                            lost_inspection = True
                            return subprocess.CompletedProcess(command, 1, "", "")
                        return self.result([running if original_running else stopped])
                    if action[0] != "start":
                        self.assertTrue(original_running)
                    self.assertEqual(options["env"], box.maintenance_host_env())
                    if action[0] == "start":
                        self.assertEqual(action[-1], ident)
                        original_running = True
                    elif action[0] == "stop":
                        self.assertEqual(action[-1], ident)
                        original_running = False
                    elif action[0] == "exec":
                        self.assertEqual(action[1], target)
                    else:
                        self.fail(f"unexpected synthetic engine action {action[0]}")
                    return self.result(None)

                def prepare(_path, supplied, _version, **_kwargs):
                    nonlocal preparing
                    preparing = True
                    self.assertEqual(supplied["container"], target)
                    # A process-local override introduced during preparation
                    # cannot send a bound command to a substitute engine.
                    with patch.dict(
                        os.environ,
                        {
                            "CONTAINER_HOST": "synthetic-other-engine",
                            "XDG_RUNTIME_DIR": str(self.root / "substitute-runtime"),
                        },
                    ):
                        command = box.exec_command(supplied, ["true"])
                    self.assertNotIn("CONTAINER_HOST", command.environment)
                    self.assertNotIn("XDG_RUNTIME_DIR", command.environment)
                    self.assertIn(ident, command)
                    if case == "preparation-failed":
                        raise box.BoxError("synthetic preparation failed")

                with (
                    lifecycle_output.invocation("sync", self.root / "state"),
                    contextlib.redirect_stdout(io.StringIO()),
                    patch.dict(
                        os.environ,
                        {
                            "OC_BOX_STATE_HOME": str(self.root / "state"),
                            "HOME": str(self.root / "host-home"),
                        },
                        clear=True,
                    ),
                    patch.object(box, "check_private_output"),
                    patch.object(box, "check_resource_controllers"),
                    patch.object(box, "prepare_runtime", side_effect=prepare),
                    patch.object(box, "run", side_effect=engine),
                    patch.object(box, "stop_container") as ordinary_stop,
                    patch.object(
                        workspace_service,
                        "history_source",
                        return_value=contextlib.nullcontext(),
                    ) as source,
                    patch.object(box, "sync_sessions") as sync,
                ):
                    if case.endswith("-failed"):
                        with self.assertRaises(box.BoxError):
                            box.launch_environment(self.path, data, args)
                    else:
                        self.assertEqual(
                            box.launch_environment(self.path, data, args), 0
                        )
                self.assertIsNone(box._QUIET_SYNC_BINDING.get())
                if case.endswith("-failed"):
                    source.assert_not_called()
                    sync.assert_not_called()
                else:
                    expected = {**data, "container": target}
                    source.assert_called_once_with(box, expected, stopped_source=True)
                    sync.assert_called_once_with(self.path, expected, announce=False)
                self.assertEqual(calls.count(("start", ident)), 1)
                self.assertEqual(
                    calls.count(("stop", "--time", "10", ident)),
                    2 if left_running else 1,
                )
                self.assertFalse(original_running)
                ordinary_stop.assert_not_called()

    def test_persisted_options_refuse_scope_changes_before_backend(self):
        for options in (
            ["start", "--persisted"],
            ["sync", "--persisted", "--cpus", "2"],
            ["sync", "--persisted", "--pids-limit", "128"],
            ["sync", "--persisted", "--device", "/dev/example"],
        ):
            with (
                self.subTest(options=options),
                patch.object(box, "check_backend") as backend,
                self.assertRaisesRegex(box.BoxError, "--persisted applies only"),
            ):
                box.main(options)
            backend.assert_not_called()

    def test_persisted_sync_never_bypasses_legacy_replacement_enrollment(self):
        data = {
            **self.data,
            box.runtime_safeguard.entrypoint_migration.RECEIPT: {"synthetic": True},
        }
        args = SimpleNamespace(command="sync", persisted=True)
        with (
            contextlib.ExitStack() as context,
            patch.object(box.runtime_safeguard, "load", return_value=None),
            patch.object(box, "_launch_persisted_sync") as snapshot,
            patch.object(box, "detect_opencode_release") as probe,
            self.assertRaisesRegex(
                box.BoxError, "has not completed guarded runtime enrollment"
            ),
        ):
            box._locked_workspace_command(self.path, data, args, context, None)
        snapshot.assert_not_called()
        probe.assert_not_called()

    def test_other_history_refusals_still_abort_and_interrupted_count_is_validated(
        self,
    ):
        infos = [self.session("ses_first"), self.session("ses_second", 2)]
        with (
            patch.object(box, "list_container_sessions", return_value=infos),
            patch.object(
                box, "export_container_session", side_effect=box.BoxError(v2.EXPORT)
            ) as export,
        ):
            with self.assertRaises(box.BoxError) as raised:
                box.sync_sessions(self.path, self.data)
        self.assertEqual(str(raised.exception), v2.EXPORT)
        self.assertEqual(export.call_count, 1)
        source = {"info": self.session("ses_root"), "messages": []}
        remap = lambda ident, prefix: "arch_" + ident
        for value in (0, -1, True, "2", {}):
            export_value = {**source, v2.INTERRUPTED: {"assistant": value}}
            with self.subTest(value=value), self.assertRaises(ValueError):
                box.opencode_compat.native_archive(export_value, self.data, remap)
        with self.assertRaises(ValueError):
            box.opencode_compat.native_archive(
                {**source, v2.INTERRUPTED: 3}, self.data, remap
            )


if __name__ == "__main__":
    unittest.main()
