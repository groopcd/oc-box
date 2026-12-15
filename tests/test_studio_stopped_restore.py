"""Stopped restore preflight against synthetic file/control state only."""

from contextlib import contextmanager
from contextvars import copy_context
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import oc_box, session_backups, workspace_control, workspace_identity
from oc_box import studio_session_provenance as provenance
from oc_box import studio_stopped_restore as stopped
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_prepared_profile as prepared

from test_session_backups import transcript
from test_web_studio_guest_prepared_work import (
    AUTOMATION_SCHEMA,
    JOB_SCHEMA,
    KV_SCHEMA,
    _INBOX,
    _MACHINE,
)
from test_web_studio_guest_restore_delta import (
    DIRECTORY,
    PROJECT,
    SCHEMA,
    _message,
    _sequence,
    _session,
)
from test_web_studio_guest_root_preflight import _PROJECT


_SOURCE_ROOT = "ses_original"
_WORKSPACE = "a" * 32
_CAPABILITY = {
    "version": 1,
    "status": "capabilities",
    "atomic": True,
    "limits": {"bytes": 32 * 1024 * 1024, "sessions": 128, "messages": 16384},
}


class StoppedRestorePreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        project = self.root / "project"
        volume = "oc-box-home-" + _WORKSPACE
        home = self.root / "volumes" / volume / "_data"
        store = home / ".local/share/opencode"
        config = home / ".config/opencode/oc-box-profile.json"
        for path in (
            project,
            store,
            config.parent,
            home / ".local/state",
            home / ".cache",
        ):
            path.mkdir(parents=True, mode=0o700)
        config.write_text("{}\n")
        self.data = {
            "version": 2,
            "id": _WORKSPACE,
            "project": str(project),
            "container_project": DIRECTORY,
            "container": "oc-box-" + _WORKSPACE,
            "home": "/home/synthetic",
            "home_volume": volume,
            "ready": True,
            "opencode_version": "2.4.1",
        }
        workspace_identity.record(self.data, *workspace_identity.snapshot(project))
        self.mounts = str(project), DIRECTORY, str(home), self.data["home"]
        self.registration = self.root / "workspaces" / _WORKSPACE / "workspace.json"
        self.registration.parent.mkdir(parents=True, mode=0o700)
        self.registration.write_text(json.dumps(self.data))
        self.token = workspace_control.capture(self.registration)
        self.files = tuple(store / name for name in prepared._SQLITE)
        self.db = sqlite3.connect(self.files[0])
        self.addCleanup(self.db.close)
        self.db.executescript(
            SCHEMA.replace(
                "CREATE TABLE project (id text PRIMARY KEY);", _PROJECT + ";"
            )
        )
        self.db.execute("PRAGMA wal_autocheckpoint=0")
        for sql in (AUTOMATION_SCHEMA, JOB_SCHEMA, KV_SCHEMA, _INBOX, _MACHINE):
            self.db.execute(sql)
        self.db.execute(
            "INSERT INTO project (id, worktree, vcs, time_created, time_updated,"
            " time_active, sandboxes) VALUES (?, ?, 'git', 0, 0, 0, '[]')",
            (PROJECT, DIRECTORY),
        )
        _session(self.db, _SOURCE_ROOT)
        _message(self.db, "msg_original", _SOURCE_ROOT)
        _sequence(self.db, _SOURCE_ROOT, 1)
        self.db.commit()
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()

        source = provenance.checked_source(
            _WORKSPACE,
            _SOURCE_ROOT,
            ((_SOURCE_ROOT, None, PROJECT, DIRECTORY, None, None),),
            subpath="",
        )
        self.ciphertext = session_backups._VerifiedStudioCiphertext(123, "b" * 64)
        provenance.record(
            self.root, self.registration, self.data, source, self.ciphertext
        )

    def reviewed(self, *, files=None, receipt=True):
        directory = self.mounts[1]
        item = transcript(_SOURCE_ROOT, directory=directory)
        if files is not None:
            item["messages"][0]["files"] = files
        requests = session_backups._imports(
            {
                "source": {
                    "origin": "workspace",
                    "store": _WORKSPACE,
                    "id": _SOURCE_ROOT,
                },
                "sessions": [item],
            },
            directory,
            set(),
            project_id=PROJECT,
        )
        body = session_backups._json(requests)
        witnessed = provenance._lookup(
            self.root, self.registration, self.data, self.ciphertext
        )
        return (
            provenance.RestoreInput(
                witnessed[0],
                body,
                1,
                _review=(
                    (self.ciphertext, witnessed, hashlib.sha256(body).digest())
                    if receipt
                    else None
                ),
            ),
            requests[0],
        )

    @contextmanager
    def pinned_preflight(self, review, *, context=None, **changes):
        deadline = monotonic() + 5.0
        with (
            oc_box.workspace_lock(self.registration),
            prepared.pin(*self.mounts[::2], deadline=deadline) as pins,
        ):
            options = {
                "state_root": self.root,
                "registration": self.registration,
                "data": self.data,
                "stop_token": self.token,
                "pins": pins,
                "mount_signature": self.mounts,
                "native_version": "2.4.1",
                "deadline": deadline,
                **changes,
            }
            if context == "copied":
                yield copy_context().run(stopped.preflight, review, **options)
            else:
                yield stopped.preflight(review, **options)

    def check(self, review, **changes):
        with self.pinned_preflight(review, **changes) as result:
            return result

    def assert_refused(self, review, **changes):
        with self.assertRaisesRegex(
            session_backups.SessionBackupError, "stopped-restore-preflight-unverified"
        ):
            self.check(review, **changes)
        self.assertFalse(review.pending())

    def test_exact_project_and_fresh_keys_on_closed_store_do_not_create_sidecars(self):
        self.db.close()
        main, *companions = self.files
        before = main.read_bytes()
        review, request = self.reviewed()
        self.assertEqual(self.check(review).fresh_ids, (request["info"]["id"],))
        self.assertTrue(review.pending())  # A preflight is not write admission.
        self.assertEqual(main.read_bytes(), before)
        self.assertFalse(any(path.exists() for path in companions))

    def test_readback_requires_exact_fresh_rows_and_preserves_every_original_table(
        self,
    ):
        review, request = self.reviewed()
        fresh = request["info"]["id"]
        deadline = monotonic() + 5.0
        with self.pinned_preflight(review, deadline=deadline) as baseline:

            def verify():
                with prepared.pin(*self.mounts[::2], deadline=deadline) as after:
                    return baseline.verify_delta(after, deadline=deadline)

            def refused():
                with self.assertRaisesRegex(
                    session_backups.SessionBackupError,
                    "stopped-restore-delta-unverified",
                ):
                    verify()

            refused()
            _session(self.db, fresh)
            _message(self.db, request["messages"][0]["id"], fresh)
            _sequence(self.db, fresh, 1)
            self.db.commit()
            self.assertEqual(verify(), (fresh,))
            for change, arguments, restore in (
                (
                    "UPDATE project SET time_updated = 99 WHERE id = ?",
                    (PROJECT,),
                    "UPDATE project SET time_updated = 0 WHERE id = ?",
                ),
                (
                    "UPDATE session_v2 SET permission = '[{}]' WHERE id = ?",
                    (fresh,),
                    "UPDATE session_v2 SET permission = NULL WHERE id = ?",
                ),
                (
                    "UPDATE session_v2 SET time_updated = time_updated + 1 WHERE id = ?",
                    (_SOURCE_ROOT,),
                    "UPDATE session_v2 SET time_updated = time_updated - 1 WHERE id = ?",
                ),
            ):
                with self.subTest(change=change):
                    self.db.execute(change, arguments)
                    self.db.commit()
                    refused()
                    self.db.execute(restore, arguments)
                    self.db.commit()
                    self.assertEqual(verify(), (fresh,))
            workspace_control.request_stop(self.registration)
            refused()

    def test_native_wire_spends_the_review_and_requires_exact_reaped_reply(self):
        self.db.close()
        review, original = self.reviewed()
        deadline = monotonic() + 5.0
        fresh = original["info"]["id"]
        with self.pinned_preflight(review, deadline=deadline) as baseline:
            options = {
                "state_root": self.root,
                "data": self.data,
                "capability_exit": 0,
                "capability_reply": session_backups._json(_CAPABILITY) + b"\n",
                "deadline": deadline,
            }
            request = baseline.native_request(**options)
            self.assertFalse(review.pending())
            with self.assertRaises(session_backups.SessionBackupError):
                baseline.native_request(**options)

        payload = json.loads(request.payload)
        stamp = self.files[0].stat()
        self.assertEqual(
            payload["database"],
            {
                "path": "/home/synthetic/.local/share/opencode/oc-box-v2.db",
                "device": str(stamp.st_dev),
                "inode": str(stamp.st_ino),
            },
        )
        self.assertEqual(
            payload["scope"],
            {"directory": DIRECTORY, "projectID": PROJECT, "subpath": ""},
        )
        self.assertEqual(payload["version"], 1)
        self.assertEqual(
            payload["sessions"],
            [
                {
                    "info": {
                        key: value
                        for key, value in original["info"].items()
                        if key != "permissions"
                    },
                    "messages": original["messages"],
                }
            ],
        )
        accepted = {"version": 1, "status": "ok", "ids": [fresh]}
        refused = {
            "version": 1,
            "status": "refused",
            "reason": "key-conflict",
            "ids": [],
        }
        outcome = stopped.NativeAcknowledgment
        for code, reply, expected in (
            (0, accepted, outcome.ACCEPTED),
            (1, refused, outcome.REFUSED),
            (1, {**refused, "reason": "unconfirmed"}, outcome.UNCONFIRMED),
            (0, {**accepted, "ids": [fresh, "ses_other"]}, outcome.UNCONFIRMED),
            (0, {**accepted, "version": True}, outcome.UNCONFIRMED),
            (1, accepted, outcome.UNCONFIRMED),
        ):
            with self.subTest(code=code, reply=reply):
                self.assertIs(
                    request.acknowledgment(code, session_backups._json(reply) + b"\n"),
                    expected,
                )
        self.assertIs(
            request.acknowledgment(0, session_backups._json(accepted)),
            outcome.UNCONFIRMED,
        )

    def test_same_path_host_writer_uses_original_backing_and_native_scope(self):
        project, _, home, guest_home = self.mounts
        self.mounts = project, project, home, guest_home
        self.data.pop("container_project")
        self.registration.write_text(json.dumps(self.data))
        with self.db:
            self.db.execute("UPDATE project SET worktree=?", (project,))
            self.db.execute("UPDATE session_v2 SET directory=?", (project,))
        self.db.close()
        self.files[0].chmod(0o600)
        original_bytes = self.files[0].read_bytes()
        source = provenance.checked_source(
            _WORKSPACE,
            _SOURCE_ROOT,
            ((_SOURCE_ROOT, None, PROJECT, project, None, None),),
            subpath="",
        )
        self.ciphertext = session_backups._VerifiedStudioCiphertext(123, "d" * 64)
        provenance.record(
            self.root, self.registration, self.data, source, self.ciphertext
        )
        review, original = self.reviewed()
        deadline = monotonic() + 5.0
        with self.pinned_preflight(
            review,
            deadline=deadline,
            writer_location=stopped.WriterLocation.HOST_SAME_PATH,
        ) as baseline:
            request = baseline.native_request(
                state_root=self.root,
                data=self.data,
                capability_exit=0,
                capability_reply=session_backups._json(_CAPABILITY) + b"\n",
                deadline=deadline,
            )
        payload = json.loads(request.payload)
        stamp = self.files[0].stat()
        self.assertEqual(
            payload["database"],
            {
                "path": str(self.files[0]),
                "device": str(stamp.st_dev),
                "inode": str(stamp.st_ino),
            },
        )
        self.assertEqual(
            payload["scope"],
            {"directory": project, "projectID": PROJECT, "subpath": ""},
        )
        self.assertEqual(request.fresh_ids, (original["info"]["id"],))
        self.assertEqual(self.files[0].read_bytes(), original_bytes)
        self.assertFalse(any(path.exists() for path in self.files[1:]))

    def test_host_writer_refuses_a_moved_guest_project(self):
        review, _ = self.reviewed()
        self.assert_refused(
            review, writer_location=stopped.WriterLocation.HOST_SAME_PATH
        )

    def test_native_wire_refuses_missing_atomic_capability_and_too_small_input(self):
        self.db.close()
        for invalid in (
            {**_CAPABILITY, "atomic": False},
            {**_CAPABILITY, "limits": {**_CAPABILITY["limits"], "bytes": 20}},
        ):
            review, _ = self.reviewed()
            deadline = monotonic() + 5.0
            with (
                self.subTest(capability=invalid),
                self.pinned_preflight(review, deadline=deadline) as baseline,
                self.assertRaisesRegex(
                    session_backups.SessionBackupError,
                    "stopped-restore-native-request-unverified",
                ),
            ):
                baseline.native_request(
                    state_root=self.root,
                    data=self.data,
                    capability_exit=0,
                    capability_reply=session_backups._json(invalid) + b"\n",
                    deadline=deadline,
                )
            self.assertFalse(review.pending())

    def test_native_wire_refuses_existing_sidecars_without_changing_them(self):
        review, _ = self.reviewed()
        deadline = monotonic() + 5.0
        before = tuple(file.read_bytes() for file in self.files)
        with (
            self.pinned_preflight(review, deadline=deadline) as baseline,
            self.assertRaisesRegex(
                session_backups.SessionBackupError,
                "stopped-restore-native-request-unverified",
            ),
        ):
            baseline.native_request(
                state_root=self.root,
                data=self.data,
                capability_exit=0,
                capability_reply=session_backups._json(_CAPABILITY) + b"\n",
                deadline=deadline,
            )
        self.assertEqual(tuple(file.read_bytes() for file in self.files), before)
        self.assertFalse(review.pending())

    def test_native_restore_history_cannot_reference_other_locations_or_snapshots(self):
        review, _ = self.reviewed()
        location = {"location": {"directory": DIRECTORY}, "projectID": PROJECT}
        message = {
            "id": "msg_fixture",
            "type": "location-switched",
            **location,
            "previous": location,
        }
        stopped._check_import_history([{"messages": [message]}], review.source)
        for invalid in (
            {**message, "previous": None},
            {**message, "previous": {**location, "subpath": "different"}},
            {**message, "location": {"directory": "/other"}},
            {"type": "assistant", "snapshot": "synthetic"},
        ):
            with (
                self.subTest(message=invalid),
                self.assertRaises(session_backups.SessionBackupError),
            ):
                stopped._check_import_history([{"messages": [invalid]}], review.source)

    def test_native_restore_history_admits_textual_compaction_with_local_prior_tail(
        self,
    ):
        review, _ = self.reviewed()
        earlier = {"id": "msg_tail", "type": "user"}
        summary = {
            "id": "msg_summary",
            "type": "compaction",
            "metadata": {"keepID": earlier["id"]},
        }
        stopped._check_import_history([{"messages": [earlier, summary]}], review.source)
        for requests in (
            [{"messages": [earlier, {**summary, "native": {"messages": []}}]}],
            [{"messages": [summary, earlier]}],
            [{"messages": [earlier]}, {"messages": [summary]}],
        ):
            with (
                self.subTest(requests=requests),
                self.assertRaises(session_backups.SessionBackupError),
            ):
                stopped._check_import_history(requests, review.source)

    def test_refuses_wal_only_scope_work_and_collisions_without_changes(self):
        for fault in (
            "null-subpath",
            "ambiguous-project",
            "inbox",
            "session",
            "message",
            "aggregate",
        ):
            with self.subTest(fault=fault):
                review, item = self.reviewed()
                fresh = item["info"]["id"]
                if fault == "null-subpath":
                    self.db.execute("UPDATE session_v2 SET path=NULL")
                elif fault == "ambiguous-project":
                    self.db.execute(
                        "INSERT INTO project (id, worktree, vcs, time_created, time_updated,"
                        " time_active, sandboxes) VALUES ('other', ?, 'git', 0, 0, 0, '[]')",
                        (DIRECTORY,),
                    )
                elif fault == "inbox":
                    self.db.execute(
                        "INSERT INTO session_inbox VALUES (?, ?, 'user', '{}', 'queued', 0, 1)",
                        ("inbox_fixture", _SOURCE_ROOT),
                    )
                elif fault == "session":
                    _session(self.db, fresh, directory="/separate")
                elif fault == "message":
                    _message(self.db, item["messages"][0]["id"], _SOURCE_ROOT, seq=2)
                elif fault == "aggregate":
                    _sequence(self.db, fresh, 0)
                self.db.commit()
                before = tuple(file.read_bytes() for file in self.files)
                self.assert_refused(review)
                self.assertEqual(
                    tuple(file.read_bytes() for file in self.files), before
                )
                # Reset only the synthetic fixtures within this test.
                self.db.execute(
                    "UPDATE session_v2 SET path='' WHERE id=?", (_SOURCE_ROOT,)
                )
                self.db.execute("DELETE FROM project WHERE id='other'")
                self.db.execute("DELETE FROM session_inbox")
                self.db.execute("DELETE FROM session_v2 WHERE id=?", (fresh,))
                self.db.execute("DELETE FROM session_message WHERE seq=2")
                self.db.execute(
                    "DELETE FROM event_sequence WHERE aggregate_id=?", (fresh,)
                )
                self.db.commit()

    def test_refuses_copy_of_lock_context_wrong_mount_and_unbound_or_media_input(self):
        review, _ = self.reviewed()
        self.assert_refused(review, context="copied")
        review, _ = self.reviewed()
        self.assert_refused(review, mount_signature=(*self.mounts[:3], "/alternate"))
        review, _ = self.reviewed(receipt=False)
        self.assert_refused(review)
        review, _ = self.reviewed()
        review._requests += b"\n"
        self.assert_refused(review)
        review, _ = self.reviewed(files=[{"mime": "image/png", "data": "eA=="}])
        self.assert_refused(review)

    def test_existing_fence_and_changed_stop_token_are_not_adopted(self):
        path = self.registration.with_name(fence._SLOT)
        path.mkdir(mode=0o700)
        review, _ = self.reviewed()
        with patch.object(stopped, "_check_image") as audit:
            self.assert_refused(review)
        audit.assert_not_called()
        path.rmdir()

        review, _ = self.reviewed()
        real_audit = stopped._check_image

        def stop_after_read(*args):
            real_audit(*args)
            workspace_control.request_stop(self.registration)

        with patch.object(stopped, "_check_image", side_effect=stop_after_read):
            self.assert_refused(review)
        self.assertNotEqual(workspace_control.observe(self.registration), self.token)

    def test_exact_restore_intent_admits_only_its_reviewed_tree(self):
        self.db.close()
        review, original = self.reviewed()
        other, _ = self.reviewed()
        fresh = original["info"]["id"]
        target = fence.StoppedRestore(_WORKSPACE, "c" * 64, (fresh,), "d" * 64)
        deadline = monotonic() + 5.0
        with (
            oc_box.workspace_lock(self.registration),
            prepared.pin(*self.mounts[::2], deadline=deadline) as pins,
        ):
            reservation = fence.reserve_stopped_restore(
                self.registration,
                target,
                baseline=self.token,
                verify_stopped=lambda _: target,
                deadline=deadline,
            )
            options = {
                "state_root": self.root,
                "registration": self.registration,
                "data": self.data,
                "stop_token": self.token,
                "pins": pins,
                "mount_signature": self.mounts,
                "native_version": "2.4.1",
                "deadline": deadline,
                "reservation": reservation,
            }
            with self.assertRaises(session_backups.SessionBackupError):
                stopped.preflight(other, **options)
            self.assertFalse(other.pending())
            baseline = stopped.preflight(review, **options)
            request = baseline.native_request(
                state_root=self.root,
                data=self.data,
                capability_exit=0,
                capability_reply=session_backups._json(_CAPABILITY) + b"\n",
                deadline=deadline,
            )
            self.assertEqual(request.fresh_ids, target.fresh_ids)
            self.assertFalse(review.pending())
            self.assertIs(
                fence.lookup(self.registration, _WORKSPACE).status,
                fence.Status.UNRESOLVED,
            )

    def test_identical_replacement_registration_is_not_the_reviewed_inode(self):
        review, _ = self.reviewed()
        replacement = self.registration.with_name("replacement.json")
        replacement.write_bytes(self.registration.read_bytes())
        replacement.replace(self.registration)
        self.assert_refused(review)

    def test_pins_to_a_replacement_project_do_not_match_the_registration(self):
        review, _ = self.reviewed()
        project = Path(self.mounts[0])
        project.rename(project.with_name("original-project"))
        project.mkdir(mode=0o700)
        self.assert_refused(review)


@unittest.skipUnless(
    hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"), "Linux pidfds required"
)
class NativeRestoreExchangeTests(unittest.TestCase):
    def test_exact_writer_reap_and_bounded_acknowledgment_are_independent(self):
        request_payload = b'{"version":1}'
        fresh = "ses_" + "a" * 32
        ack = session_backups._json({"version": 1, "status": "ok", "ids": [fresh]})
        outcome = stopped.NativeAcknowledgment
        for output, errors, expected in (
            (ack + b"\n", b"", stopped.NativeExchange(outcome.ACCEPTED, True)),
            (ack, b"", stopped.NativeExchange(outcome.UNCONFIRMED, True)),
            (ack + b"\n", b"x", stopped.NativeExchange(outcome.UNCONFIRMED, True)),
            (b"x" * 8193, b"", stopped.NativeExchange(outcome.UNCONFIRMED, False)),
        ):
            request = stopped._NativeRequest(request_payload, (fresh,))
            script = (
                "import sys\n"
                f"assert sys.stdin.buffer.read() == {request_payload!r}\n"
                f"sys.stdout.buffer.write({output!r})\n"
                f"sys.stderr.buffer.write({errors!r})"
            )
            with (
                self.subTest(expected=expected),
                subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", "-c", script],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ) as child,
            ):
                fd = os.pidfd_open(child.pid)
                try:
                    with patch.object(child, "wait", side_effect=AssertionError):
                        result = request.exchange(child, fd, deadline=monotonic() + 5)
                    self.assertEqual(result, expected)
                    self.assertEqual(
                        request.exchange(child, fd, deadline=monotonic() + 5),
                        stopped.NativeExchange(outcome.UNCONFIRMED, False),
                    )
                finally:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main()
