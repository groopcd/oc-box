"""Focused kernel check for the prepared resident's initially absent sidecars."""

from contextlib import closing, ExitStack, nullcontext
from dataclasses import replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_workspace_actions as actions
from oc_box import web_studio_guest_live_history as history
from oc_box import web_studio_guest_prepared_carrier as carrier
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_prepared_wire as wire

from test_history_reader import AUTOMATION_SCHEMA, JOB_SCHEMA, KV_SCHEMA
from test_web_native_pair import native_info
from test_web_studio_guest_prepared_work import _INBOX, _MACHINE, _session_table


_CHILD = """
import os
import sys

store, other = sys.argv[1:]
os.chmod(store + '/oc-box-v2.db', 0o600)
main = os.open(store + '/oc-box-v2.db', os.O_RDONLY)
wal = os.open(store + '/oc-box-v2.db-wal', os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
shm = os.open(store + '/oc-box-v2.db-shm', os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
os.write(1, b'R')
if os.read(0, 1) == b'X':
    os.close(wal)
    wal = os.open(other + '/oc-box-v2.db-wal', os.O_RDONLY)
    os.write(1, b'X')
    os.read(0, 1)
"""


class RestoreWireTests(unittest.TestCase):
    seal = b"s" * 16
    payload = b"synthetic opaque restore body"

    def setUp(self):
        self.header = wire.restore_header(self.seal, 1, self.payload, 3)

    def test_restored_snapshot_boundary_is_distinct_and_batch_bound(self):
        body = b"[[],[]]"
        frame = wire.restore_checked_frame(self.header, body)
        self.assertEqual(len(frame), wire.RESTORE_CHECKED_SIZE)
        self.assertEqual(wire.restore_checked_size(frame, self.header), len(body))
        stale = wire.restore_header(self.seal, 2, self.payload, 3)
        request = wire.restore_snapshot_request(self.header)
        self.assertEqual(len(request), wire.RESTORE_SNAPSHOT_SIZE)
        self.assertEqual(request, wire.RESTORE_SNAPSHOT + sha256(self.header).digest())
        self.assertNotEqual(request, wire.restore_snapshot_request(stale))
        with self.assertRaises(prepared.PreparedProfileError):
            wire.restore_snapshot_request(wire.SETTLE + self.seal)
        too_large = (
            frame[:-36] + (wire.HISTORY_LIMIT + 1).to_bytes(4, "big") + frame[-32:]
        )
        for candidate, header in (
            (frame, stale),
            (frame + b"\0", self.header),
            (too_large, self.header),
            (wire.CHECKED + self.seal + b"\0\0\0\7", self.header),
        ):
            with (
                self.subTest(candidate=candidate),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.restore_checked_size(candidate, header)

    def test_header_binds_seal_sequence_length_hash_and_member_count(self):
        digest = sha256(self.payload).digest()
        self.assertEqual(
            self.header,
            b"\xbaOGA\x01"
            + self.seal
            + (1).to_bytes(4, "big")
            + len(self.payload).to_bytes(4, "big")
            + digest
            + b"\x03",
        )
        self.assertEqual(len(self.header), wire.RESTORE_HEADER_SIZE)
        self.assertEqual(
            wire.parse_restore_header(self.header, self.seal, 1),
            (len(self.payload), digest, 3),
        )
        self.assertIs(
            wire.verify_restore_payload(self.header, self.payload), self.payload
        )
        for body in (
            self.payload[:-1],
            self.payload + b"\0",
            b"X" + self.payload[1:],
            bytearray(self.payload),
        ):
            with (
                self.subTest(body=body),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.verify_restore_payload(self.header, body)

    def test_header_refuses_exhaustion_wrong_custody_and_replayed_sequence(self):
        largest = b"x" * wire.RESTORE_LIMIT
        header = wire.restore_header(
            self.seal, wire.MAX_SEQUENCE, largest, wire.RESTORE_MEMBER_LIMIT
        )
        self.assertEqual(
            wire.parse_restore_header(header, self.seal, wire.MAX_SEQUENCE),
            (wire.RESTORE_LIMIT, sha256(largest).digest(), wire.RESTORE_MEMBER_LIMIT),
        )
        for seal, sequence, body, members in (
            (self.seal, 0, self.payload, 1),
            (self.seal, wire.MAX_SEQUENCE + 1, self.payload, 1),
            (self.seal, True, self.payload, 1),
            (self.seal, 1, b"", 1),
            (self.seal, 1, largest + b"x", 1),
            (self.seal, 1, self.payload, 0),
            (self.seal, 1, self.payload, wire.RESTORE_MEMBER_LIMIT + 1),
            (self.seal[:-1], 1, self.payload, 1),
        ):
            with (
                self.subTest(
                    seal=seal, sequence=sequence, size=len(body), members=members
                ),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.restore_header(seal, sequence, body, members)

        prefix = wire.RESTORE_HEADER + self.seal
        digest_and_count = self.header[-33:]
        for candidate, seal, sequence in (
            (self.header, self.seal, 2),
            (self.header, self.seal, True),
            (self.header, b"t" * 16, 1),
            (self.header[:-1], self.seal, 1),
            (self.header + b"\0", self.seal, 1),
            (wire.SETTLE + self.header[len(wire.RESTORE_HEADER) :], self.seal, 1),
            (self.header[:-1] + b"\0", self.seal, 1),
            (self.header[:-1] + bytes((wire.RESTORE_MEMBER_LIMIT + 1,)), self.seal, 1),
            (
                prefix
                + (1).to_bytes(4, "big")
                + (wire.RESTORE_LIMIT + 1).to_bytes(4, "big")
                + digest_and_count,
                self.seal,
                1,
            ),
            (
                prefix
                + (wire.MAX_SEQUENCE + 1).to_bytes(4, "big")
                + self.header[len(prefix) + 4 :],
                self.seal,
                wire.MAX_SEQUENCE + 1,
            ),
        ):
            with (
                self.subTest(candidate=candidate, sequence=sequence),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.parse_restore_header(candidate, seal, sequence)

    def test_grant_requires_the_exact_header_and_next_ordinal(self):
        grant = wire.restore_grant(self.header, 1)
        self.assertEqual(len(grant), wire.RESTORE_GRANT_SIZE)
        self.assertEqual(wire.parse_restore_grant(grant, self.header, 1), 1)
        other = wire.restore_header(self.seal, 1, b"different body", 3)
        for frame, header, ordinal in (
            (grant, self.header, 2),  # Duplicate of the previously consumed ordinal.
            (wire.restore_grant(self.header, 3), self.header, 2),  # Skipped ordinal.
            (grant, other, 1),
            (grant[:-1], self.header, 1),
            (grant + b"\0", self.header, 1),
        ):
            with (
                self.subTest(frame=frame, ordinal=ordinal),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.parse_restore_grant(frame, header, ordinal)
        for ordinal in (0, 4, True):
            with (
                self.subTest(ordinal=ordinal),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.restore_grant(self.header, ordinal)

    def test_result_counts_distinguish_refusal_full_and_uncertain(self):
        outcome = wire.RestoreOutcome
        for report in (
            (outcome.REFUSED, 0, 0),
            (outcome.FULL, 3, 3),
            (outcome.UNCERTAIN, 1, 0),
            (outcome.UNCERTAIN, 2, 2),
            (outcome.UNCERTAIN, 3, 3),  # Final whole-store verification can fail.
        ):
            with self.subTest(report=report):
                result = wire.restore_result(self.header, *report)
                self.assertEqual(len(result), wire.RESTORE_RESULT_SIZE)
                self.assertEqual(wire.parse_restore_result(result, self.header), report)

        result = wire.restore_result(self.header, outcome.FULL, 3, 3)
        other = wire.restore_header(self.seal, 2, self.payload, 3)
        for frame, header in (
            (result, other),
            (result[:-1], self.header),
            (result + b"\0", self.header),
            (result[:-3] + b"!\x03\x03", self.header),
        ):
            with (
                self.subTest(frame=frame),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                wire.parse_restore_result(frame, header)

        for status, attempted, verified in (
            (outcome.REFUSED, 1, 0),
            (outcome.FULL, 2, 2),
            (outcome.UNCERTAIN, 0, 0),
            (outcome.UNCERTAIN, 1, 2),
            (outcome.UNCERTAIN, 4, 3),
        ):
            with self.subTest(status=status, attempted=attempted, verified=verified):
                with self.assertRaises(prepared.PreparedProfileError):
                    wire.restore_result(self.header, status, attempted, verified)
                corrupt = result[:-3] + status.value + bytes((attempted, verified))
                with self.assertRaises(prepared.PreparedProfileError):
                    wire.parse_restore_result(corrupt, self.header)


class NativeSendReviewTests(unittest.TestCase):
    def scope(self):
        return prepared.PreparedScope(
            ("a" * 32, "b" * 64, "2026-03-04T05:06:07Z", "c" * 32),
            b"0" * 16,
            "/synthetic/project",
            "/synthetic/home",
            prepared.PreparedEvidence(
                ((0, 0, 0),) * 9 + (None,),
                (0,) * 6 + (b"p" * 32,),
                (0,) * 6,
                None,
                None,
                b"s" * 32,
            ),
        )

    def test_sealed_review_applies_only_the_literal_provider_exception(self):
        base = self.scope()
        review = prepared.NativeSendReview("ses_fixture", "openai", "gpt-4.1")
        reviewed = replace(base, native_send_review=review)
        frame = wire.encode(reviewed)
        received = wire.decode(frame, base.seal)
        self.assertEqual(received, reviewed)
        with self.assertRaises(prepared.PreparedProfileError):
            wire.decode(frame, b"x" * 16)
        with self.assertRaises(prepared.PreparedProfileError):
            wire.decode(frame.replace(b'"openai"', b'"opena*"'), base.seal)

        original_env = supervisor._environment(base, "private-fixture-token")
        reviewed_env = supervisor._environment(received, "private-fixture-token")
        original_policy = json.loads(original_env.pop("OPENCODE_CONFIG_CONTENT"))
        reviewed_policy = json.loads(reviewed_env.pop("OPENCODE_CONFIG_CONTENT"))
        self.assertEqual(original_env, reviewed_env)
        self.assertEqual(
            reviewed_policy["policies"].pop(),
            {"action": "provider.use", "resource": "openai", "effect": "allow"},
        )
        self.assertEqual(reviewed_policy, original_policy)
        with self.assertRaises(prepared.PreparedProfileError):
            supervisor._environment(received, None, fixture=True)

    def test_spawn_grant_requires_the_exact_review_delivered_in_the_frame(self):
        review = prepared.NativeSendReview("ses_fixture", "openai", "gpt-4.1")
        base = self.scope()
        reviewed = replace(base, native_send_review=review)
        custody = object.__new__(carrier.Custody)
        custody._delivered = True
        custody._sequence = 1
        custody._fixture = None
        custody._startup_sqlite = None
        custody._native_send_granted = None
        custody._scope = SimpleNamespace(native_send_review=review)
        custody._held = SimpleNamespace(
            _owner=SimpleNamespace(_path=Path("/synthetic/registry")),
            _scope=reviewed,
            _pins=Mock(),
        )
        custody._check, custody._run, custody._write_grant = Mock(), Mock(), Mock()
        with (
            patch.object(
                carrier.workspace_control, "admission", return_value=nullcontext()
            ),
            patch.object(carrier.work, "prove") as prove,
        ):
            custody._frame = wire.encode(base)
            with self.assertRaises(carrier.host.CustodyError):
                custody._grant(2, carrier.host.authority.STARTUP, None, monotonic() + 1)
            custody._write_grant.assert_not_called()
            self.assertIsNone(custody._startup_sqlite)
            self.assertIsNone(custody._native_send_granted)

            custody._frame = wire.encode(reviewed)
            deadline = monotonic() + 1
            custody._grant(2, carrier.host.authority.STARTUP, None, deadline)
            prove.assert_called_with(custody._held._pins, deadline, capture=True)
            custody._write_grant.assert_called_once()
            self.assertIs(custody._startup_sqlite, prove.return_value)
            self.assertIs(custody._native_send_granted, review)


class PreparedSupervisorIdentityTests(unittest.TestCase):
    def test_ctime_only_requires_same_pinned_sqlite_content(self):
        changed_content = ("database", "wal", "shm")
        for change in ("chmod", *changed_content, "mode", "mtime", "size", "inode"):
            with (
                self.subTest(change=change),
                TemporaryDirectory(prefix="ocb-prepared-ctime-") as directory,
                ExitStack() as stack,
            ):
                root = Path(directory)
                home, cwd = root / "home", root / "project"
                store = home / ".local/share/opencode"
                config = home / ".config/opencode/oc-box-profile.json"
                for path in (
                    cwd,
                    store,
                    config.parent,
                    home / ".local/state",
                    home / ".cache",
                ):
                    path.mkdir(parents=True, mode=0o700)
                config.write_text("{}\n")
                files = tuple(store / name for name in prepared._SQLITE)
                for path, body in zip(
                    files,
                    (b"SQLite format 3\0" + bytes(84), b"wal", b"shm"),
                    strict=True,
                ):
                    path.write_bytes(body)
                    path.chmod(0o600)
                deadline = monotonic() + 3
                before = stack.enter_context(
                    prepared.pin(str(cwd), str(home), deadline=deadline)
                )
                snapshot = prepared._snapshot_sqlite(before, deadline)
                # Leave one clock tick even on filesystems using coarse timestamps.
                sleep(0.01)
                if change == "chmod":
                    for path in files:
                        path.chmod(0o600)
                elif change in changed_content:
                    index = changed_content.index(change)
                    path = files[index]
                    info = path.stat()
                    body = path.read_bytes()
                    path.write_bytes(body[:-1] + b"X")
                    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
                elif change == "mode":
                    files[0].chmod(0o640)
                elif change == "mtime":
                    info = files[0].stat()
                    os.utime(files[0], ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
                elif change == "size":
                    with files[0].open("ab") as stream:
                        stream.write(b"X")
                else:
                    old = files[0].rename(root / "old.sqlite")
                    info = old.stat()
                    files[0].write_bytes(old.read_bytes())
                    files[0].chmod(0o600)
                    os.utime(files[0], ns=(info.st_atime_ns, info.st_mtime_ns))

                after = stack.enter_context(before.reopen(deadline=deadline))
                if change == "chmod":
                    for old, new in zip(
                        before.evidence.sqlite_stamps,
                        after.evidence.sqlite_stamps,
                        strict=True,
                    ):
                        self.assertEqual(old[:-1], new[:-1])
                        self.assertLess(old[-1], new[-1])
                    self.assertEqual(
                        supervisor._transition(
                            before, after, startup=snapshot, deadline=deadline
                        ),
                        after.evidence.sqlite_stamps,
                    )
                    for invalid in (
                        None,
                        replace(snapshot, pins=after),
                        replace(snapshot, digests=()),
                    ):
                        with self.assertRaises(prepared.PreparedProfileError):
                            supervisor._transition(
                                before, after, startup=invalid, deadline=deadline
                            )
                    custody = object.__new__(carrier.Custody)
                    custody._ready_until = deadline
                    custody._startup_sqlite = snapshot
                    custody._held = SimpleNamespace(
                        _pins=before, _owner=SimpleNamespace(_prepared_resources=stack)
                    )
                    with patch.object(
                        carrier.host.ResidentExecCustody, "_ready_frame"
                    ) as frame:
                        self.assertIs(
                            custody._ready_frame(b"frame"), frame.return_value
                        )
                else:
                    if change in changed_content:
                        old = before.evidence.sqlite_stamps[index]
                        new = after.evidence.sqlite_stamps[index]
                        self.assertEqual(old[:-1], new[:-1])
                        self.assertLess(old[-1], new[-1])
                    with self.assertRaises(prepared.PreparedProfileError):
                        supervisor._transition(
                            before, after, startup=snapshot, deadline=deadline
                        )

    def test_canonical_guest_location_keeps_vcs_projects_eligible(self):
        with (
            TemporaryDirectory(prefix="ocb-prepared-location-") as directory,
            ExitStack() as stack,
        ):
            scratch = Path(directory).resolve()
            home = scratch / "home"
            project = home / "nested/project"
            project.mkdir(parents=True)
            held = SimpleNamespace(
                _guest=True,
                _paths=(str(project), str(home)),
                _mounts=(102, 101),
                cwd=prepared._open(stack, project, prepared._DIR),
                home=prepared._open(stack, home, prepared._DIR),
            )
            overrides = {}
            init_namespace = "/proc/self/ns/mnt"
            marker_reads = []
            ambiguous_markers = False
            native_open, native_stat = prepared._open, os.stat

            def open_at(pins, name, flags, parent=None):
                return native_open(
                    pins, "/" if name == "/proc/1/root" else name, flags, parent
                )

            def fd_path(fd):
                return Path(os.readlink(f"/proc/self/fd/{fd}"))

            def guest_mount(fd):
                path = fd_path(fd)
                if path in overrides:
                    return overrides[path]
                if path == project:
                    return 102
                if path.is_relative_to(home):
                    return 101
                return 100

            def guest_stat(path, *args, **kwargs):
                if path == "/proc/1/ns/mnt":
                    path = init_namespace
                if path in (".git", ".hg"):
                    self.assertIs(kwargs["follow_symlinks"], False)
                    parent = fd_path(kwargs["dir_fd"])
                    marker_reads.append((parent, path))
                    if not parent.is_relative_to(scratch):
                        raise FileNotFoundError()  # Ignore unrelated host ancestry.
                    if ambiguous_markers:
                        raise PermissionError()
                return native_stat(path, *args, **kwargs)

            def observe(*, markers=False):
                with ExitStack() as pins:
                    deadline = monotonic() + 2
                    location, chain = prepared._canonical_location(pins, held, deadline)
                    return location, (
                        prepared._markerless_stamp(chain, deadline) if markers else None
                    )

            with (
                patch.object(prepared, "_open", side_effect=open_at),
                patch.object(prepared, "_mount", side_effect=guest_mount),
                patch.object(os, "stat", side_effect=guest_stat),
            ):
                canonical, _ = observe()
                self.assertEqual(marker_reads, [])
                initial = observe(markers=True)
                self.assertEqual(initial[0], canonical)
                self.assertIsNotNone(initial[1])
                host_ancestors = len(scratch.parents)
                repeat = observe(markers=True)
                self.assertEqual(repeat[0], canonical)
                self.assertIsNotNone(repeat[1])
                # Ignore unrelated parallel-worker mtime updates on shared /tmp ancestors.
                self.assertEqual(
                    repeat[1][host_ancestors:], initial[1][host_ancestors:]
                )
                for marker, create, remove in (
                    (project / ".git", Path.mkdir, Path.rmdir),
                    (
                        project / ".git",
                        lambda p: p.write_bytes(b"synthetic worktree marker\n"),
                        Path.unlink,
                    ),
                    (home / ".hg", Path.mkdir, Path.rmdir),
                    (scratch / ".git", lambda p: p.symlink_to("missing"), Path.unlink),
                ):
                    with self.subTest(marker=marker, create=create):
                        create(marker)
                        marker_reads.clear()
                        self.assertEqual(observe(), (canonical, None))
                        self.assertEqual(marker_reads, [])
                        self.assertEqual(observe(markers=True), (canonical, None))
                        self.assertIn((marker.parent, marker.name), marker_reads)
                        remove(marker)

                ambiguous_markers = True
                self.assertEqual(observe(markers=True), (canonical, None))
                ambiguous_markers = False

                previous = scratch.stat()
                os.utime(
                    scratch,
                    ns=(previous.st_atime_ns, previous.st_mtime_ns - 1_000_000_000),
                )
                current = observe(markers=True)
                self.assertEqual(current[0], canonical)
                self.assertIsNotNone(current[1])
                self.assertNotEqual(current[1], initial[1])

                overrides[project.parent] = 103
                with self.assertRaises(prepared.PreparedProfileError):
                    observe()
                overrides[home] = 104
                del overrides[project.parent]
                with self.assertRaises(prepared.PreparedProfileError):
                    observe()
                overrides.clear()
                init_namespace = scratch
                with self.assertRaises(prepared.PreparedProfileError):
                    observe()

    def test_final_history_binding_and_wal_commit_after_final_ready(self):
        with (
            TemporaryDirectory(prefix="ocb-prepared-final-") as directory,
            ExitStack() as stack,
        ):
            database = Path(directory) / "synthetic.db"
            writer = stack.enter_context(
                closing(sqlite3.connect(database, isolation_level=None))
            )
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE fixture (id INTEGER)")
            reader = stack.enter_context(
                closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True))
            )
            current = history._data_version_witness(reader)
            output, sink = os.pipe()
            stack.callback(os.close, output)
            stack.callback(os.close, sink)
            seal = b"s" * 16
            expected = wire.final_request(seal, b"[[],[]]")
            grant = object()
            authority = SimpleNamespace(
                _read=lambda *_: wire.final_request(seal, b"wrong"),
                _seal=seal,
                _tx=(sink,),
                _retirement_current=lambda *_: grant,
            )
            owner = supervisor._Supervisor(authority, None)
            owner._source_current = current
            deadline = monotonic() + 2
            with self.assertRaises(prepared.PreparedProfileError):
                owner._finalize_history(expected, deadline)
            self.assertFalse(select.select([output], [], [], 0)[0])

            authority._read = lambda *_: expected
            owner._finalize_history(expected, deadline)
            self.assertEqual(os.read(output, 512), wire.FINAL_READY + seal)
            entry = object.__new__(supervisor._PreparedEntry)
            entry._supervisor = owner
            entry._controller = SimpleNamespace(_monitor=None)
            self.assertIs(entry._retirement_current(object(), deadline), grant)

            writer.execute("INSERT INTO fixture VALUES (1)")
            writer.execute("DELETE FROM fixture")
            # Even reverting the logical contents commits to the original WAL.
            with self.assertRaises(ValueError):
                entry._retirement_current(object(), deadline)

    def test_optional_tree_scope_keeps_raw_workspace_and_checks_the_whole_graph(self):
        project, directory = "project", "/fixture/project"
        root = ("ses_root", None, project, directory, None, None)
        child = ("ses_child", "ses_root", project, directory, None, None)
        empty_root = (*root[:4], "", None)
        empty_child = (*child[:4], "", None)
        nonempty = ((*root[:4], "subdir", None), (*child[:4], "subdir", None))
        digest = wire.tree_digest((root, child))
        refused = (False, None)
        for label, rows, expected_digest, expected in (
            ("uniform NULL", (root, child), digest, (True, wire.TreePathKind.NULL)),
            (
                "uniform empty",
                (empty_root, empty_child),
                digest,
                (True, wire.TreePathKind.EMPTY),
            ),
            ("mixed NULL/empty", (empty_child, root), digest, (True, None)),
            ("mixed empty/NULL", (child, empty_root), digest, (True, None)),
            (
                "uniform nonempty",
                nonempty,
                wire.tree_digest(nonempty),
                (True, wire.TreePathKind.NONEMPTY),
            ),
            ("wrong digest", nonempty, digest, refused),
            ("remote child", (root, (*child[:-1], "remote")), digest, refused),
            ("empty raw workspace", (root, (*child[:-1], "")), digest, refused),
            (
                "relocated child",
                (root, (*child[:3], "/fixture/other", None, None)),
                digest,
                refused,
            ),
            ("missing child", (root,), digest, refused),
            (
                "unexpected child",
                (
                    root,
                    child,
                    ("ses_extra", "ses_root", project, directory, None, None),
                ),
                digest,
                refused,
            ),
            (
                "different raw subpath",
                (root, (*child[:4], "subdir", None)),
                digest,
                refused,
            ),
            (
                "unrelated broken parent chain",
                (
                    root,
                    child,
                    ("ses_other", "ses_missing", project, directory, "", None),
                ),
                digest,
                refused,
            ),
        ):
            with self.subTest(label=label), closing(sqlite3.connect(":memory:")) as db:
                if not hasattr(db, "setlimit"):
                    self.skipTest("bounded SQLite field limits require Python 3.11")
                db.execute(
                    "CREATE TABLE session_v2 (id, parent_id, project_id, directory, path, workspace_id)"
                )
                db.executemany("INSERT INTO session_v2 VALUES (?, ?, ?, ?, ?, ?)", rows)
                db.commit()
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                limit = db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
                witness = history._data_version_witness(db)
                deadline = monotonic() + 2
                self.assertEqual(
                    witness.check_tree("ses_root", expected_digest, deadline), expected
                )
                witness(deadline)
                self.assertEqual(db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH), limit)

    def test_optional_tree_kind_cannot_be_attested_after_a_new_wal_generation(self):
        if not hasattr(sqlite3.Connection, "setlimit"):
            self.skipTest("bounded SQLite field limits require Python 3.11")
        with (
            TemporaryDirectory(prefix="ocb-prepared-tree-wal-") as directory,
            ExitStack() as stack,
        ):
            database = Path(directory) / "synthetic.db"
            writer = stack.enter_context(
                closing(sqlite3.connect(database, isolation_level=None))
            )
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute(
                "CREATE TABLE session_v2 (id, parent_id, project_id, directory, path, workspace_id)"
            )
            writer.execute(
                "INSERT INTO session_v2 VALUES ('ses_root', NULL, 'p', '/p', NULL, NULL)"
            )
            reader = stack.enter_context(
                closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True))
            )
            digest = wire.tree_digest((("ses_root", None, "p", "/p", None, None),))
            witness = history._data_version_witness(reader)
            deadline = monotonic() + 2
            self.assertEqual(
                witness.check_tree("ses_root", digest, deadline),
                (True, wire.TreePathKind.NULL),
            )
            writer.execute("UPDATE session_v2 SET path = ''")
            with self.assertRaises(ValueError):
                witness.check_tree("ses_root", digest, deadline)
            self.assertEqual(
                history._data_version_witness(reader).check_tree(
                    "ses_root", digest, deadline
                ),
                (True, wire.TreePathKind.EMPTY),
            )

    def test_optional_tree_result_can_finalize_but_uncertainty_cannot(self):
        seal = b"s" * 16
        final = wire.final_request(seal, b"[[],[]]")
        refused = (False, None)
        for label, raw, expected, uncertainty in (
            ("uniform empty path", b"", (True, wire.TreePathKind.EMPTY), None),
            ("mixed paths", b"", (True, None), None),
            ("invalid UTF-8", b"\xff", refused, None),
            ("metadata byte limit", b"x" * 4097, refused, None),
            ("SQLite value limit", b"x" * (300 * 1024), refused, None),
            ("source recheck failed", b"", (True, wire.TreePathKind.EMPTY), ValueError),
            ("unexpected SQLite error", b"\xff", refused, sqlite3.DatabaseError),
            ("surplus byte", b"\xff", refused, ValueError),
            ("partial EOF", b"\xff", refused, ValueError),
        ):
            with self.subTest(label=label), ExitStack() as stack:
                db = stack.enter_context(closing(sqlite3.connect(":memory:")))
                if not hasattr(db, "setlimit"):
                    self.skipTest("bounded SQLite field limits require Python 3.11")
                db.execute(
                    "CREATE TABLE session_v2 "
                    "(id, parent_id, project_id, directory, path, workspace_id)"
                )
                db.execute(
                    "INSERT INTO session_v2 "
                    "VALUES ('ses_root', NULL, 'p', '/p', ?, NULL)",
                    ("" if expected[1] is wire.TreePathKind.EMPTY else None,),
                )
                db.execute(
                    "INSERT INTO session_v2 "
                    "VALUES ('ses_child', 'ses_root', 'p', ?, CAST(? AS TEXT), NULL)",
                    ("/p" if expected[0] else "/other", raw),
                )
                members = [("ses_root", None, "p", "/p", None, None)]
                if expected[0]:
                    members.append(("ses_child", "ses_root", "p", "/p", None, None))
                request = wire.tree_request(
                    final, "ses_root", wire.tree_digest(members)
                )
                db.commit()
                db.execute("PRAGMA query_only=ON")
                limit = db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
                if label == "unexpected SQLite error":
                    db.set_authorizer(
                        lambda action, table, *_: (
                            sqlite3.SQLITE_DENY
                            if action == sqlite3.SQLITE_READ and table == "session_v2"
                            else sqlite3.SQLITE_OK
                        )
                    )

                src, peer = os.pipe()
                output, sink = os.pipe()
                stack.callback(os.close, output)
                source = stack.enter_context(os.fdopen(src, "rb", buffering=0))
                sender = stack.enter_context(os.fdopen(peer, "wb", buffering=0))
                target = stack.enter_context(os.fdopen(sink, "wb", buffering=0))
                authority = prepared.GuestAuthority(source, target)
                authority._seal = seal
                owner = supervisor._Supervisor(authority, None)
                witness = owner._history_witness = history._data_version_witness(db)
                checkpoints = []

                def source_current(until):
                    witness(until)
                    self.assertFalse(authority._events(until))
                    checkpoints.append(until)
                    if label == "source recheck failed" and len(checkpoints) == 2:
                        raise ValueError("synthetic source drift")

                def finish():
                    self.assertTrue(select.select([output], [], [], 0)[0])
                    reply = os.read(output, 512)
                    self.assertEqual(
                        wire.parse_tree_result(reply, seal, request), expected
                    )
                    self.assertEqual(sender.write(final), len(final))

                owner._source_current = source_current
                authority.wait_for_retirement = finish
                frame = request
                if label == "surplus byte":
                    frame += b"\0"
                elif label == "partial EOF":
                    frame = request[:-1]
                self.assertEqual(sender.write(frame), len(frame))
                if label == "partial EOF":
                    sender.close()
                deadline = monotonic() + 2
                if uncertainty is not None:
                    with self.assertRaises(uncertainty):
                        owner._finalize_or_check_tree(final, deadline)
                    self.assertFalse(owner._final_ready)
                    self.assertFalse(select.select([output], [], [], 0)[0])
                else:
                    owner._finalize_or_check_tree(final, deadline)
                    self.assertTrue(owner._final_ready)
                    self.assertTrue(select.select([output], [], [], 0)[0])
                    self.assertEqual(os.read(output, 512), wire.FINAL_READY + seal)
                self.assertIs(db.text_factory, str)
                self.assertEqual(db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH), limit)
                self.assertFalse(db.in_transaction)

    def test_optional_tag_fragment_starts_the_cap_without_extending_finalization(self):
        for tag, deadline, capped in (
            (wire.TREE_CHECK, 103, 103),
            (wire.TREE_CHECK, 108, 105),
            (wire.FINALIZE, 108, 108),
        ):
            with self.subTest(tag=tag, deadline=deadline):
                observed = []

                def events(until, *, wait):
                    observed.append(until)
                    if len(observed) > 1:
                        raise TimeoutError
                    return True

                owner = supervisor._Supervisor(
                    SimpleNamespace(_events=events, _rx=(0,)), None
                )
                with (
                    patch.object(supervisor, "monotonic", return_value=100),
                    patch.object(supervisor.os, "read", return_value=tag[:1]),
                    self.assertRaises(TimeoutError),
                ):
                    owner._finalize_or_check_tree(b"", deadline)
                self.assertEqual(observed, [deadline, capped])
                self.assertFalse(owner._final_ready)

    def test_optional_tree_frame_is_bound_to_the_exact_checked_payload(self):
        seal = b"s" * 16
        final = wire.final_request(seal, b"[[],[]]")
        digest = wire.tree_digest((("ses_root", None, "p", "/p", None, None),))
        request = wire.tree_request(final, "ses_root", digest)
        self.assertEqual(wire.tree_choice(request, final), ("ses_root", digest))
        for invalid, expected in (
            (request + b"\0", final),
            (request[:-1], final),
            (request, wire.final_request(seal, b"[[],[0]]")),
            (request, wire.final_request(b"t" * 16, b"[[],[]]")),
        ):
            with self.assertRaises(prepared.PreparedProfileError):
                wire.tree_choice(invalid, expected)
        for matched, kind in (
            (False, None),
            (True, None),
            *((True, kind) for kind in wire.TreePathKind),
        ):
            reply = wire.tree_result(seal, request, matched, kind)
            self.assertEqual(len(reply), wire.TREE_RESULT_SIZE)
            self.assertEqual(
                wire.parse_tree_result(reply, seal, request), (matched, kind)
            )
        accepted = wire.tree_result(seal, request, True, wire.TreePathKind.EMPTY)
        refused = wire.tree_result(seal, request, False)
        for invalid, reply_seal, reply_request in (
            (accepted + b"\0", seal, request),
            (accepted[:-1], seal, request),
            (b"\xb9OGA\x01" + accepted[5:-1], seal, request),
            (accepted[:-2] + b"x-", seal, request),
            (accepted[:-1] + b"?", seal, request),
            (refused[:-1] + wire.TreePathKind.EMPTY.value, seal, request),
            (accepted, b"t" * 16, request),
            (accepted, seal, wire.tree_request(final, "ses_other", digest)),
            (
                accepted,
                seal,
                wire.tree_request(
                    wire.final_request(seal, b"[[],[0]]"), "ses_root", digest
                ),
            ),
        ):
            with self.assertRaises(prepared.PreparedProfileError):
                wire.parse_tree_result(invalid, reply_seal, reply_request)

    def test_optional_tree_receipt_kind_requires_original_qualified_exports(self):
        empty = wire.TreePathKind.EMPTY
        for label, kind, expected in (
            ("qualified exports", empty, (True, empty)),
            ("unqualified exports", empty, (False, None)),
            ("conflicting kind", wire.TreePathKind.NONEMPTY, None),
            ("changed foreground identity", empty, None),
        ):
            with self.subTest(label=label):
                custody = object.__new__(carrier.Custody)
                custody._on_owner_thread = Mock(return_value=True)
                custody._tree_attempted = custody._retirement_attempted = False
                custody._tree_result = None
                custody._seal = b"s" * 16
                custody._tx = (17,)
                custody._check_outer = Mock()
                custody._run = Mock()
                custody._wait = Mock(return_value=None)
                custody._readable = Mock()
                custody._readable.poll.return_value = []
                identity = object()
                checked = custody._checked = carrier.CheckedHistory(
                    identity, b"[[],[]]"
                )
                plan = SimpleNamespace(
                    root="ses_root",
                    members=(("ses_root", None, "p", "/p", None, None),),
                )
                launch = SimpleNamespace(
                    owner=SimpleNamespace(custody=custody),
                    _history=checked,
                    _resident_work_fenced=Mock(
                        side_effect=[
                            identity,
                            object()
                            if label == "changed foreground identity"
                            else identity,
                        ]
                    ),
                )
                source_actions = SimpleNamespace(
                    _launch=launch,
                    _checked_backup_exports=Mock(
                        return_value=None if label == "unqualified exports" else [{}]
                    ),
                )
                handoff = launch._workspace_handoff = actions._ResidentArchiveHandoff(
                    source_actions, None, session_backup=plan
                )
                request = wire.tree_request(
                    wire.final_request(custody._seal, checked._payload),
                    plan.root,
                    wire.tree_digest(plan.members),
                )
                reply = wire.tree_result(custody._seal, request, True, kind)
                custody._read_history = Mock(return_value=reply)
                deadline = monotonic() + 2
                with patch.object(
                    carrier.os, "write", return_value=len(request)
                ) as write:
                    result = custody.check_session_tree(
                        checked, handoff, deadline=deadline
                    )
                    self.assertIsNone(
                        custody.check_session_tree(checked, handoff, deadline=deadline)
                    )
                    write.assert_called_once_with(17, request)
                custody._read_history.assert_called_once_with(
                    wire.TREE_RESULT_SIZE, deadline
                )
                self.assertIs(custody._tree_result, result)
                if expected is None:
                    self.assertIsNone(result)
                else:
                    self.assertIs(result.source, checked)
                    self.assertIs(result.handoff, handoff)
                    self.assertEqual((result.matched, result.path_kind), expected)

    def test_new_sidecars_require_original_child_fds_not_just_paths(self):
        with (
            TemporaryDirectory(prefix="ocb-prepared-identity-") as directory,
            ExitStack() as stack,
        ):
            root = Path(directory)
            home, cwd, other = root / "home", root / "project", root / "foreign"
            store = home / ".local/share/opencode"
            config = home / ".config/opencode/oc-box-profile.json"
            for path in (
                cwd,
                other,
                store / "blobs",
                config.parent,
                home / ".cache",
                home / ".local/state",
            ):
                path.mkdir(parents=True, mode=0o700)
            config.write_text("{}\n")
            database = store / "oc-box-v2.db"
            database.write_bytes(b"SQLite format 3\0" + bytes(84))
            database.chmod(0o600)
            (store / "blobs/blob_synthetic").write_bytes(b"original")
            (other / "oc-box-v2.db-wal").write_bytes(b"foreign")
            deadline = monotonic() + 4
            held = stack.enter_context(
                prepared.pin(str(cwd), str(home), deadline=deadline)
            )
            self.assertIsNone(held.evidence.wal)
            self.assertIsNone(held.evidence.shm)
            startup = prepared._snapshot_sqlite(held, deadline)
            executable = os.open("/proc/self/exe", os.O_PATH | os.O_CLOEXEC)
            stack.callback(os.close, executable)
            child = subprocess.Popen(
                (
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _CHILD,
                    str(store),
                    str(other),
                ),
                cwd=cwd,
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )

            def cleanup_fixture():
                # Only this local stand-in observes fixture stdin as a command.
                child.stdin.close()
                try:
                    child.wait(timeout=3)
                finally:
                    child.stdout.close()

            stack.callback(cleanup_fixture)

            def mark(expected):
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(child.stdout.read(1), expected)

            mark(b"R")
            supervisor._verify_ready(
                stack, held, child, child.pid, executable, deadline, startup=startup
            )
            stamps = tuple((store / name).stat() for name in prepared._SQLITE)
            child.stdin.write(b"X")
            mark(b"X")
            self.assertEqual(
                [row.st_ino for row in stamps],
                [(store / name).stat().st_ino for name in prepared._SQLITE],
            )
            with self.assertRaises(prepared.PreparedProfileError):
                supervisor._verify_ready(
                    stack, held, child, child.pid, executable, deadline, startup=startup
                )
            self.assertIsNone(os.waitid(os.P_PID, child.pid, supervisor._PEEK))


class PreparedStockLogTests(unittest.TestCase):
    def pins(self, stack, deadline, *, present):
        root = Path(stack.enter_context(TemporaryDirectory(prefix="ocb-prepared-log-")))
        cwd, home = root / "project", root / "home"
        store = home / ".local/share/opencode"
        log = store / "log"
        config = home / ".config/opencode/oc-box-profile.json"
        for path in (cwd, store, config.parent, home / ".cache", home / ".local/state"):
            path.mkdir(parents=True, mode=0o700)
        config.write_text("{}\n")
        for name in prepared._SQLITE:
            (store / name).write_bytes(b"SQLite format 3\0" + bytes(84))
        if present != "none":
            log.mkdir(mode=0o700)
        if present == "both":
            (log / "opencode.log").write_bytes(b"original")
        held = stack.enter_context(prepared.pin(str(cwd), str(home), deadline=deadline))
        return held, log

    def test_ready_and_checked_history_recheck_stock_log_and_wal(self):
        for change in ("early-wal-bytes", "late-wal-ctime", "late-companion"):
            with self.subTest(change=change):
                self._check_stock_log_and_wal(change)

    def _check_stock_log_and_wal(self, change):
        with ExitStack() as stack:
            deadline = monotonic() + 3
            held, log = self.pins(stack, deadline, present="both")
            native_log = log / "opencode.log"
            strict = prepared._companions(held.store, held._mounts[1], deadline)
            info = log.stat()
            os.utime(log, ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
            with native_log.open("ab") as stream:
                stream.write(b" startup")
            self.assertNotEqual(
                strict, prepared._companions(held.store, held._mounts[1], deadline)
            )
            with patch.object(supervisor, "_native_files") as native_files:
                ready = supervisor._verify_ready(
                    stack, held, None, None, None, deadline
                )
                self.assertEqual(native_files.call_count, 2)
            self.assertIs(ready._stock_log, held._stock_log)
            self.assertEqual(ready.evidence.store, held.evidence.store)
            repinned = stack.enter_context(
                prepared.pin(*held._paths, deadline=deadline)
            )
            self.assertEqual(repinned.evidence, ready.evidence)
            with self.assertRaises(prepared.PreparedProfileError):
                supervisor._transition(held, repinned)
            file_fd, _ = held._stock_log[1]
            self.assertTrue(fcntl.fcntl(file_fd, fcntl.F_GETFL) & os.O_PATH)

            source, sink = os.pipe()
            stack.callback(os.close, source)
            stack.callback(os.close, sink)
            seal = b"s" * 16
            authority = SimpleNamespace(
                _read=lambda *_: wire.SETTLE + seal,
                _ask=lambda _, grant, __: grant,
                _events=lambda *_: False,
                _seal=seal,
                _identity=SimpleNamespace(pid=42, url="http://127.0.0.1:1234"),
                _tx=(sink,),
            )
            owner = supervisor._Supervisor(
                authority, SimpleNamespace(cwd=held._paths[0])
            )
            owner.ready_profile = ready
            owner.entry = SimpleNamespace(
                _outer_live=lambda *_, **__: True,
                _startup=SimpleNamespace(_rx=(source,)),
                verified=True,
            )
            owner.child = owner.native = None
            wal = log.parent / prepared._SQLITE[1]
            wal.chmod(0o600)
            before_wal = wal.stat()

            def observe(*_, during, **__):
                with native_log.open("ab") as stream:
                    stream.write(b" checked export")
                sleep(0.002)
                if change == "early-wal-bytes":
                    wal.write_bytes(b"x" * before_wal.st_size)
                    os.utime(wal, ns=(before_wal.st_atime_ns, before_wal.st_mtime_ns))
                else:
                    wal.chmod(0o600)
                self.assertGreater(wal.stat().st_ctime_ns, before_wal.st_ctime_ns)
                during(None)
                return lambda _: None

            with (
                patch.object(supervisor, "_native_files"),
                patch.object(prepared, "_exclusive_resident"),
                patch.object(supervisor.resident, "_no_system_config"),
                patch.object(history, "observe_quiet", side_effect=observe),
                patch.object(
                    history.native, "session_inventory", return_value=[]
                ) as inventory,
            ):
                if change == "early-wal-bytes":
                    with self.assertRaises(prepared.PreparedProfileError):
                        owner._checked_history("fixture", deadline)
                    inventory.assert_not_called()
                    self.assertFalse(select.select([source], [], [], 0)[0])
                    return
                self.assertEqual(
                    owner._checked_history("fixture", deadline),
                    wire.final_request(seal, b"[[],[]]"),
                )
                self.assertEqual(
                    os.read(source, 128),
                    wire.CHECKED
                    + seal
                    + len(b"[[],[]]").to_bytes(4, "big")
                    + b"[[],[]]",
                )
                owner._source_current(deadline)
                if change == "late-wal-ctime":
                    sleep(0.002)
                    wal.chmod(0o600)
                else:
                    (log / "trim-sibling.tmp").write_bytes(b"extra metadata")
                with self.assertRaises(prepared.PreparedProfileError):
                    owner._source_current(deadline)

    def test_original_log_identity_and_other_companions_are_still_strict(self):
        for change in ("file", "directory", "mode", "hardlink", "symlink", "sibling"):
            with self.subTest(change=change), ExitStack() as stack:
                deadline = monotonic() + 3
                held, log = self.pins(stack, deadline, present="both")
                native_log = log / "opencode.log"
                outside = Path(held._paths[0]).parent / "original"
                if change == "file":
                    native_log.rename(outside)
                    native_log.write_bytes(b"original")
                elif change == "directory":
                    log.rename(outside)
                    log.mkdir(mode=0o700)
                    native_log.write_bytes(b"original")
                elif change == "mode":
                    native_log.chmod(native_log.stat().st_mode ^ 0o040)
                elif change == "hardlink":
                    os.link(native_log, outside)
                elif change == "symlink":
                    native_log.rename(outside)
                    native_log.symlink_to(outside)
                else:
                    sibling = log / "other.log"
                    sibling.write_bytes(b"initial")
                    with prepared.pin(*held._paths, deadline=deadline) as with_sibling:
                        sibling.write_bytes(b"changed")
                        with self.assertRaises(prepared.PreparedProfileError):
                            with_sibling.check(deadline)
                    continue
                with self.assertRaises(prepared.PreparedProfileError):
                    held.check(deadline)

    def test_absence_does_not_authorize_later_log_creation(self):
        for present in ("none", "directory"):
            with self.subTest(present=present), ExitStack() as stack:
                deadline = monotonic() + 3
                held, log = self.pins(stack, deadline, present=present)
                held.check(deadline)
                if present == "none":
                    log.mkdir(mode=0o700)
                else:
                    (log / "opencode.log").write_bytes(b"new")
                with self.assertRaises(prepared.PreparedProfileError):
                    held.check(deadline)


class RestoreSourceTests(unittest.TestCase):
    workspace = "a" * 32
    project = "synthetic-git-project"
    password = "p" * 42 + "A"

    def fixture(self, stack, deadline):
        if not hasattr(sqlite3.Connection, "setlimit"):
            self.skipTest("bounded SQLite field limits require Python 3.11")
        root = Path(
            stack.enter_context(TemporaryDirectory(prefix="ocb-restore-source-"))
        )
        cwd, home = root / "project", root / "home"
        store = home / ".local/share/opencode"
        config = home / ".config/opencode/oc-box-profile.json"
        for path in (cwd, store, config.parent, home / ".cache", home / ".local/state"):
            path.mkdir(parents=True, mode=0o700)
        config.write_text("{}\n")
        writer = stack.enter_context(
            closing(sqlite3.connect(store / history._DATABASE, isolation_level=None))
        )
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        for sql in (
            AUTOMATION_SCHEMA,
            JOB_SCHEMA,
            KV_SCHEMA,
            _INBOX,
            _MACHINE,
            _session_table(),
            """CREATE TABLE project (
                id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, name TEXT,
                icon_url TEXT, icon_url_override TEXT, icon_color TEXT,
                time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
                time_initialized INTEGER, time_active INTEGER NOT NULL,
                time_archived INTEGER, sandboxes TEXT NOT NULL, commands TEXT
            )""",
        ):
            writer.execute(sql)
        writer.execute(
            "INSERT INTO project (id, worktree, vcs, time_created, time_updated, time_active, sandboxes)"
            " VALUES (?, ?, 'git', 1, 2, 3, '[]')",
            (self.project, str(cwd)),
        )
        for name in prepared._SQLITE:
            (store / name).chmod(0o600)
        held = stack.enter_context(prepared.pin(str(cwd), str(home), deadline=deadline))
        scope = prepared.PreparedScope(
            (self.workspace, "b" * 64, "2026-01-01T00:00:00Z", "c" * 32),
            b"s" * 16,
            str(cwd),
            str(home),
            held.evidence,
        )
        identity = history.startup.NativeIdentity("http://127.0.0.1:1234", 42, "2.4.1")
        source, sink = os.pipe()
        stack.callback(os.close, source)
        stack.callback(os.close, sink)
        authority = SimpleNamespace(
            _identity=identity, _events=Mock(return_value=False)
        )
        owner = supervisor._Supervisor(authority, scope)
        owner.ready_profile = held
        owner.entry = SimpleNamespace(
            _outer_live=lambda *_, **__: True,
            _startup=SimpleNamespace(identity=identity, _rx=(source,)),
            verified=True,
        )
        stack.callback(owner._history_pins.close)
        stack.enter_context(patch.object(supervisor, "_native_files"))
        stack.enter_context(patch.object(history, "_native_files"))
        stack.enter_context(patch.object(prepared, "_exclusive_resident"))
        stack.enter_context(patch.object(supervisor.resident, "_no_system_config"))
        calls = []
        replies = {
            "/api/info": native_info(identity.url, identity.version, identity.pid),
            "/api/session/active": {"data": {}},
            "/api/experimental/job": {"data": []},
            "/api/project": [
                {
                    "id": self.project,
                    "canonical": str(cwd),
                    "vcs": "git",
                    "sandboxes": [],
                    "time": {"created": 1, "updated": 2, "active": 3},
                }
            ],
            "/api/location": {
                "directory": str(cwd),
                "project": {
                    "id": self.project,
                    "directory": str(cwd),
                    "canonical": str(cwd),
                },
            },
        }

        def request(endpoint):
            self.assertEqual(endpoint, {"url": identity.url, "password": self.password})

            def read(method, route, *, deadline, max_body):
                self.assertEqual(method, "GET")
                self.assertGreater(deadline, monotonic())
                self.assertEqual(max_body, 4096 if route == "/api/location" else 8192)
                calls.append(route)
                reply = replies[route]
                return reply() if callable(reply) else reply

            return read

        stack.enter_context(
            patch.object(history.native, "endpoint_request", side_effect=request)
        )
        return owner, writer, replies, calls

    def test_unverified_default_never_queries_native_location(self):
        for fault in ("missing", "boolean", "foreign", "revoked"):
            with self.subTest(fault=fault), ExitStack() as stack:
                deadline = monotonic() + 4
                owner, _, _, calls = self.fixture(stack, deadline)

                def loaded(identity, directory, until):
                    self.assertEqual(directory, owner._scope.cwd)
                    self.assertLessEqual(until, deadline)
                    if fault == "boolean":
                        return True
                    if fault == "foreign":
                        return replace(identity)
                    return None if "/api/project" in calls else identity

                self.assertIsNone(
                    owner._restore_source(
                        self.password,
                        deadline,
                        loaded_default=None if fault == "missing" else loaded,
                    )
                )
                self.assertNotIn("/api/location", calls)

    def test_retains_original_quiet_reader_and_independent_native_git_root(self):
        with ExitStack() as stack:
            deadline = monotonic() + 4
            owner, writer, _, calls = self.fixture(stack, deadline)
            identity, quiet, scope, current = owner._restore_source(
                self.password, deadline, loaded_default=lambda identity, *_: identity
            )
            self.assertIs(identity, owner.authority._identity)
            self.assertEqual(scope, (self.workspace, self.project, owner._scope.cwd))
            self.assertEqual(calls[-2:], ["/api/project", "/api/location"])
            self.assertEqual(quiet._db.execute("PRAGMA query_only").fetchone(), (1,))
            original_version = quiet._version
            self.assertIs(current(identity, quiet, scope, deadline), identity)
            writer.execute(
                "INSERT INTO session_v2 (id, project_id, directory, path) VALUES (?, ?, ?, '')",
                ("ses_fixture_addition", self.project, owner._scope.cwd),
            )
            # A planned commit is checked by RestoreDelta. The owner/scope
            # callback still needs the original witness, with its old stamp.
            self.assertIs(current(identity, quiet, scope, deadline), identity)
            self.assertEqual(quiet._version, original_version)
            self.assertNotEqual(
                quiet._db.execute("PRAGMA data_version").fetchone(), original_version
            )
            self.assertIsNone(
                owner._restore_source(
                    self.password,
                    deadline,
                    loaded_default=lambda identity, *_: identity,
                )
            )
            owner._history_pins.close()
            self.assertIsNone(current(identity, quiet, scope, deadline))

    def test_raw_and_both_native_observations_are_required(self):
        for fault in (
            "no-raw-project",
            "raw-global",
            "raw-markerless",
            "foreign-list",
            "ambiguous-list",
            "nested-location",
            "cold-location-write",
        ):
            with self.subTest(fault=fault), ExitStack() as stack:
                deadline = monotonic() + 4
                owner, writer, replies, calls = self.fixture(stack, deadline)
                if fault == "no-raw-project":
                    writer.execute("DELETE FROM project")
                elif fault == "raw-global":
                    writer.execute("UPDATE project SET id = 'global'")
                elif fault == "raw-markerless":
                    writer.execute("UPDATE project SET vcs = NULL")
                elif fault == "foreign-list":
                    replies["/api/project"][0]["id"] = "foreign-project"
                elif fault == "ambiguous-list":
                    row = replies["/api/project"][0]
                    replies["/api/project"].append({**row, "id": "another-project"})
                elif fault == "nested-location":
                    replies["/api/location"]["project"]["directory"] += "/nested"
                else:
                    location = replies["/api/location"]

                    def write_before_reply():
                        writer.execute("UPDATE project SET time_active = 4")
                        return location

                    replies["/api/location"] = write_before_reply
                self.assertIsNone(
                    owner._restore_source(
                        self.password,
                        deadline,
                        loaded_default=lambda identity, *_: identity,
                    )
                )
                if fault.startswith("raw-") or fault in (
                    "no-raw-project",
                    "foreign-list",
                    "ambiguous-list",
                ):
                    self.assertNotIn("/api/location", calls)

    def test_current_rechecks_original_claim_project_config_and_companions(self):
        for fault in (
            "identity",
            "scope",
            "quiet",
            "pipe",
            "project",
            "location",
            "config",
            "companion",
        ):
            with self.subTest(fault=fault), ExitStack() as stack:
                deadline = monotonic() + 4
                owner, writer, replies, _ = self.fixture(stack, deadline)
                identity, quiet, scope, current = owner._restore_source(
                    self.password,
                    deadline,
                    loaded_default=lambda identity, *_: identity,
                )
                if fault == "identity":
                    owner.authority._identity = replace(identity)
                elif fault == "pipe":
                    owner.authority._events.return_value = True
                elif fault == "project":
                    writer.execute("UPDATE project SET time_active = 4")
                elif fault == "location":
                    replies["/api/location"]["project"]["canonical"] += "/other"
                elif fault == "config":
                    (
                        Path(owner._scope.home) / ".config/opencode/oc-box-profile.json"
                    ).write_text('{"warming":true}')
                elif fault == "companion":
                    (
                        Path(owner._scope.home) / ".local/share/opencode/unplanned"
                    ).write_bytes(b"synthetic")
                self.assertIsNone(
                    current(
                        identity,
                        history._DataVersion(quiet._db) if fault == "quiet" else quiet,
                        (scope[0], "foreign", scope[2]) if fault == "scope" else scope,
                        deadline,
                    )
                )
                owner.authority._identity = identity
                owner.authority._events.return_value = False
                self.assertIsNone(current(identity, quiet, scope, deadline))
