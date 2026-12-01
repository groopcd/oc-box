"""Focused host history handoff with synthetic native results and no engine."""

from contextlib import ExitStack, closing, nullcontext
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import oc_box as box
from oc_box import web_manager_foreground as foreground
from oc_box import web_studio_guest_host_history as host


class HostHistoryTests(unittest.TestCase):
    def test_original_paired_batch_checkpoints_only_after_complete_readback(self):
        release = "2.4.1"
        data = {
            "id": "a" * 32,
            "project": "/synthetic-project",
            "opencode_version": release,
        }
        identity = host.coordinator.GuestOwnerIdentity(
            data["id"],
            "b" * 32,
            "c" * 64,
            "2026-03-04T05:06:07Z",
            "http://127.0.0.1:1234",
            42,
            release,
        )

        def source(*suffixes, extend_existing=False):
            records = [
                {
                    "info": {
                        "id": "ses_" + suffix,
                        "location": {"directory": data["project"]},
                        "time": {
                            "created": 1,
                            "idle": 2,
                            "updated": 2 if suffix == "existing" else 3,
                            **({"archived": 4} if suffix == "archived" else {}),
                        },
                        **({"parentID": "ses_existing"} if suffix == "child" else {}),
                        "title": "Synthetic",
                        "metadata": {"fixtureFlag": True},
                    },
                    "messages": [
                        {
                            "id": "msg_" + suffix,
                            "type": "user",
                            "text": "PRIVATE_SYNTHETIC",
                        }
                    ],
                }
                for suffix in suffixes
            ]
            if extend_existing:
                existing = records[suffixes.index("existing")]
                existing["info"]["time"].update(idle=3, updated=3)
                existing["messages"].append(
                    {
                        "id": "msg_followup",
                        "type": "user",
                        "text": "PRIVATE_SYNTHETIC follow-up",
                    }
                )
            return host.carrier.CheckedHistory(
                identity, host._json([[item["info"] for item in records], records])
            )

        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            data_home = root / "data"
            store = data_home / "opencode"
            store.mkdir(parents=True, mode=0o700)
            db_path = store / "fixture.db"
            registry = root / "registry"
            controller = registry / "controller"
            controller.mkdir(parents=True, mode=0o700)
            workspace = registry / "workspace.json"
            box.atomic_json(workspace, data)
            stop_token = host.workspace_control.capture(workspace)
            history = registry / "history"
            history.mkdir(mode=0o700)
            foreign = history / "unrelated.json"
            box.atomic_json(foreign, {"original": True})
            checkpoint = registry / "sessions-v2.json"
            retired = box.archive_id(data["id"] + "-v2", "ses_retired", "ses")
            retired_archive = box.archive_session(
                source("retired").unpack()[1][0], data
            )
            retired_path = history / (retired + ".json")
            box.atomic_json(retired_path, retired_archive)
            retired_digest = hashlib.sha256(retired_path.read_bytes()).hexdigest()
            box.atomic_json(
                checkpoint,
                {
                    "sessions": ["ses_retired"],
                    "last": "ses_retired",
                    "missing": ["ses_missing"],
                    "host_sessions": {"ses_retired": retired},
                    "synced": {"ses_retired": retired_digest},
                    "retained": {"fixture": True},
                },
            )
            baseline = checkpoint.read_bytes()
            database = stack.enter_context(closing(sqlite3.connect(db_path)))
            self.assertEqual(
                database.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
            )
            database.execute(
                "CREATE TABLE session_v2(id TEXT PRIMARY KEY, directory TEXT)"
            )
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?)", (retired, str(controller))
            )
            database.commit()
            sqlite_files = tuple(
                store / (db_path.name + suffix) for suffix in host._SQLITE_SUFFIXES
            )
            for path in sqlite_files:
                path.chmod(0o600)
            fake_host = SimpleNamespace(
                digest=host._SHA256, command=lambda _: "/pinned"
            )
            stack.enter_context(
                patch.dict(os.environ, {"XDG_DATA_HOME": str(data_home)})
            )
            stack.enter_context(
                patch.object(
                    host.runtime_safeguard,
                    "pinned_host",
                    return_value=nullcontext(fake_host),
                )
            )
            stack.enter_context(patch.object(host.guards, "_check_system_config"))
            stack.enter_context(patch.object(host.guards, "_check_24_host_service"))
            stack.enter_context(patch.object(host.history, "_durable_quiet"))
            native_rows = {
                retired: {
                    **retired_archive,
                    "info": {
                        **retired_archive["info"],
                        "location": {"directory": str(controller)},
                    },
                },
            }
            imports, exports = [], []
            bad_readback = stop_after = None
            during_export = None

            def spawn(command, *, stdout, stdin, env, **_):
                self.assertEqual(command[0], "/pinned")
                self.assertNotIn("PRIVATE_SYNTHETIC", repr(command) + repr(env))
                self.assertIn("/fd/", env["XDG_DATA_HOME"])
                if command[1:] == ["--version"]:
                    output = f"opencode v{release}\n".encode("ascii")
                elif command[1:] == ["debug", "paths", "db"]:
                    output = os.fsencode(db_path) + b"\n"
                elif command[1:3] == ["session", "import"]:
                    self.assertEqual(
                        command[3:],
                        [
                            "/proc/self/fd/0",
                            "--directory",
                            str(controller),
                            "--standalone",
                        ],
                    )
                    self.assertTrue(host.private_memory.is_sealed(stdin))
                    value = json.loads(os.pread(stdin, 65536, 0))
                    ident = value["info"]["id"]
                    self.assertNotIn(ident, native_rows)
                    database.execute(
                        "INSERT INTO session_v2 VALUES (?, ?)",
                        (ident, value["info"]["location"]["directory"]),
                    )
                    database.commit()
                    native_rows[ident] = value
                    imports.append(ident)
                    if ident == bad_readback:
                        value["messages"][0]["text"] = "MISMATCH"
                    output = ("Imported session: " + ident + "\n").encode()
                else:
                    self.assertEqual(command[1:3], ["session", "export"])
                    self.assertEqual(command[4:], ["--standalone"])
                    ident = command[3]
                    exports.append(ident)
                    output = host._json(native_rows[ident]) + b"\n"
                    if during_export is not None:
                        during_export()
                    if ident == stop_after:
                        host.workspace_control.request_stop(workspace)
                os.write(stdout, output)
                return SimpleNamespace(wait=lambda *, timeout: 0)

            stack.enter_context(
                patch.object(host.subprocess, "Popen", side_effect=spawn)
            )

            def held(receipt):
                custody = object.__new__(host.carrier.Custody)
                custody._checked = receipt

                def check_live_borrow(ident, *, deadline):
                    self.assertIs(ident, identity)
                    self.assertTrue(
                        host.workspace_control.unchanged(workspace, stop_token)
                    )

                custody._run = SimpleNamespace(check_live_borrow=check_live_borrow)
                custody._check_outer = Mock()
                producer = SimpleNamespace(
                    _owner=SimpleNamespace(box=box, path=registry / "workspace.json"),
                    _proof=SimpleNamespace(data=data),
                )
                owner = host.HeldResidentOwner(
                    SimpleNamespace(identity=identity), None, custody, producer
                )
                run = object.__new__(foreground._ForegroundLaunch)
                run.owner = owner
                run._identity = identity
                run._history = receipt
                run._resident_workers_drained = Mock(return_value=True)
                run._resident_work_fenced = Mock(
                    side_effect=lambda **_: (
                        identity
                        if host.workspace_control.unchanged(workspace, stop_token)
                        else None
                    )
                )
                return run

            def archive(run, receipt):
                return host.archive(run, receipt, deadline=monotonic() + 8)

            def projected(suffix):
                return box.archive_id(data["id"] + "-v2", "ses_" + suffix, "ses")

            def review(receipt, target="existing", *, change_selection=False):
                run = held(receipt)
                pending = host._Pass(run, run.owner, receipt, monotonic() + 8)
                setattr(run.owner.custody, host._CLAIM, pending)
                with pending.resources as evidence:
                    root = Path(evidence.enter_context(tempfile.TemporaryDirectory()))
                    dest = host._Destination(pending, root, box, workspace)
                    dest.open()
                    if change_selection:
                        evidence.enter_context(
                            patch.dict(os.environ, {"XDG_DATA_HOME": str(root)})
                        )
                    verdict = host._review_repeat(dest, "ses_" + target)
                    self.assertFalse(pending.attempted)
                    self.assertIsNone(pending.receipt)
                    return verdict

            def saved_history():
                return {item.name: item.read_bytes() for item in history.iterdir()}

            def assert_repeat(receipt, verdict, *, readback=()):
                before = (
                    checkpoint.stat().st_ino,
                    checkpoint.read_bytes(),
                    saved_history(),
                    host._json(native_rows),
                    receipt.unpack(),
                )
                previous_exports, previous_imports = len(exports), len(imports)
                run = held(receipt)
                result = archive(run, receipt)
                self.assertIs(result.status, host.Status.REFUSED)
                self.assertIs(result.repeat, verdict)
                self.assertIsNone(result.receipt)
                claimed = getattr(run.owner.custody, host._CLAIM)
                self.assertFalse(claimed.attempted)
                self.assertIsNone(claimed.publication)
                self.assertEqual(len(imports), previous_imports)
                self.assertEqual(tuple(exports[previous_exports:]), readback)
                self.assertEqual(
                    (
                        checkpoint.stat().st_ino,
                        checkpoint.read_bytes(),
                        saved_history(),
                        host._json(native_rows),
                        receipt.unpack(),
                    ),
                    before,
                )

            receipt = source("existing", "child", "archived")
            run = held(receipt)
            self.assertIs(archive(run, source("existing")).status, host.Status.REFUSED)
            self.assertEqual(imports, [])
            self.assertEqual(checkpoint.read_bytes(), baseline)
            result = archive(run, receipt)
            self.assertIs(result.status, host.Status.VERIFIED)
            self.assertIs(result.receipt.source, receipt)
            self.assertIs(result.receipt._pass.receipt, result.receipt)
            self.assertEqual(result.receipt.count, 3)
            self.assertGreater(run._resident_work_fenced.call_count, 1)
            self.assertIs(archive(run, receipt).status, host.Status.REFUSED)
            known = [projected(suffix) for suffix in ("existing", "child", "archived")]
            self.assertEqual(imports, known)
            raw, snapshot = checkpoint.read_bytes(), saved_history()
            state = json.loads(raw)
            self.assertEqual(
                state["sessions"], ["ses_existing", "ses_child", "ses_archived"]
            )
            self.assertEqual(state["missing"], ["ses_missing", "ses_retired"])
            self.assertEqual(state["last"], "ses_existing")
            self.assertEqual(state["host_sessions"]["ses_retired"], retired)
            self.assertEqual(state["synced"]["ses_retired"], retired_digest)
            self.assertEqual(state["retained"], {"fixture": True})
            self.assertEqual(snapshot["unrelated.json"], b'{\n  "original": true\n}\n')
            self.assertEqual(
                result.receipt.checkpoint_digest, hashlib.sha256(raw).hexdigest()
            )
            native_receipt = result.receipt
            self.assertIs(
                host.verify_publication(
                    native_receipt, foreground=run, deadline=monotonic() + 8
                ),
                native_receipt,
            )
            with patch.object(host, "_directory_identity", return_value=(0, 0)):
                with self.assertRaises(host._Refusal):
                    host.verify_publication(
                        native_receipt, foreground=run, deadline=monotonic() + 8
                    )
            for exported in receipt.unpack()[1]:
                source_id = exported["info"]["id"]
                archive_id = state["host_sessions"][source_id]
                saved = snapshot[archive_id + ".json"]
                self.assertEqual(json.loads(saved), box.archive_session(exported, data))
                self.assertEqual(
                    state["synced"][source_id], hashlib.sha256(saved).hexdigest()
                )
                self.assertEqual(
                    (history / (archive_id + ".json")).stat().st_mode & 0o777, 0o600
                )

            old = known[0]
            canonical = checkpoint.stat().st_ino
            receipt = source("existing", "child", "archived")
            with patch.object(host, "_review_repeat") as repeat:
                result = archive(held(receipt), receipt)
                repeat.assert_not_called()
            self.assertIs(result.status, host.Status.VERIFIED)
            self.assertIsNone(result.repeat)
            self.assertEqual(checkpoint.stat().st_ino, canonical)
            self.assertEqual(imports, known)
            self.assertIs(review(receipt), host._Repeat.UNCHANGED)

            def same_mode_chmod():
                sleep(0.01)  # Ensure an observable ctime step on coarse Linux clocks.
                for path in sqlite_files:
                    before = host.studio_registry._stamp(path.stat())
                    path.chmod(0o600)
                    after = host.studio_registry._stamp(path.stat())
                    self.assertEqual(after[:-1], before[:-1])
                    self.assertGreater(after[-1], before[-1])

            during_export = same_mode_chmod
            self.assertIs(review(receipt), host._Repeat.UNCHANGED)
            self.assertIs(archive(held(receipt), receipt).status, host.Status.VERIFIED)
            self.assertEqual(imports, known)
            self.assertEqual(checkpoint.stat().st_ino, canonical)
            with patch.object(host.prepared, "_SQLITE_LIMITS", (0, 0, 0)):
                self.assertIs(review(receipt), host._Repeat.CONCURRENT)
            during_export = None

            for path in sqlite_files:
                with self.subTest(changed_file=path.name):
                    original = path.read_bytes()
                    info = path.stat()

                    def replace_bytes():
                        sleep(0.01)
                        with path.open("r+b", buffering=0) as stream:
                            stream.seek(-1, os.SEEK_END)
                            stream.write(bytes((original[-1] ^ 1,)))
                        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
                        before = host.studio_registry._stamp(info)
                        after = host.studio_registry._stamp(path.stat())
                        self.assertEqual(after[:-1], before[:-1])
                        self.assertGreater(after[-1], before[-1])

                    during_export = replace_bytes
                    try:
                        self.assertIs(review(receipt), host._Repeat.CONCURRENT)
                    finally:
                        during_export = None
                        with path.open("r+b", buffering=0) as stream:
                            stream.seek(-1, os.SEEK_END)
                            stream.write(original[-1:])

            replaced = sqlite_files[1]
            parked = root / "parked-wal"

            def replace_inode():
                replaced.rename(parked)
                replaced.write_bytes(parked.read_bytes())
                info = parked.stat()
                replaced.chmod(0o600)
                os.utime(replaced, ns=(info.st_atime_ns, info.st_mtime_ns))

            during_export = replace_inode
            try:
                self.assertIs(review(receipt), host._Repeat.CONCURRENT)
            finally:
                during_export = None
                parked.replace(replaced)

            unknown = store / "unrecognized"
            during_export = lambda: unknown.touch()
            try:
                self.assertIs(review(receipt), host._Repeat.CONCURRENT)
            finally:
                during_export = None
                unknown.unlink(missing_ok=True)

            # A fresh entry earlier in the batch cannot cross the mutation
            # boundary while any prior binding lacks exact evidence.
            exact = source("absent", "existing")
            for name in (
                host.history_write_intent.PENDING_NAME,
                host.history_write_intent.RECEIPT_NAME,
            ):
                marker = registry / name
                box.atomic_json(marker, {"fixture": True})
                marker_bytes = marker.read_bytes()
                assert_repeat(exact, None)
                self.assertEqual(marker.read_bytes(), marker_bytes)
                marker.unlink()

            old_path = history / (old + ".json")
            old_path.unlink()
            prior_row = native_rows.pop(old)
            database.execute("DELETE FROM session_v2 WHERE id=?", (old,))
            database.commit()
            assert_repeat(exact, None)  # Checkpoint still binds the old ID.
            box.atomic_json(old_path, json.loads(snapshot[old_path.name]))
            assert_repeat(exact, None, readback=(retired,))  # Native row still missing.
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?)", (old, str(controller))
            )
            database.commit()
            native_rows[old] = prior_row

            retired_path.unlink()
            assert_repeat(exact, None)  # A noncurrent source is still bound.
            box.atomic_json(retired_path, retired_archive)

            fresh_id = projected("absent")
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?)", (fresh_id, str(controller))
            )
            database.commit()
            assert_repeat(exact, None)  # A present native row cannot be adopted.
            database.execute("DELETE FROM session_v2 WHERE id=?", (fresh_id,))
            database.commit()
            fresh_path = history / (fresh_id + ".json")
            box.atomic_json(fresh_path, box.archive_session(exact.unpack()[1][0], data))
            assert_repeat(exact, None)  # Nor can a file left by an earlier attempt.
            fresh_path.unlink()
            with patch.object(
                host.history, "_durable_quiet", side_effect=host._Refusal
            ):
                assert_repeat(exact, None)

            marker = registry / host.history_write_intent.PENDING_NAME

            def note_old_writer():
                if not marker.exists():
                    box.atomic_json(marker, {"arrived": True})

            during_export = note_old_writer
            assert_repeat(exact, None, readback=(retired, *known))
            during_export = None
            self.assertEqual(json.loads(marker.read_bytes()), {"arrived": True})
            marker.unlink()

            # A second launch has real new transcript content and the old
            # native archive is still the exact independently verified prior.
            # Do not silently use the create-only profile for only the new ID.
            prior_native = host._json(native_rows[old])
            receipt = source("absent", "existing", extend_existing=True)
            self.assertIs(review(receipt), host._Repeat.CHANGED)
            number = len(exports)
            self.assertIs(review(receipt, "absent"), host._Repeat.INCOMPLETE)
            self.assertIs(
                review(receipt, change_selection=True), host._Repeat.UNVERIFIED
            )
            self.assertEqual(len(exports), number)
            journal = registry / host.history_write_intent.PENDING_NAME
            box.atomic_json(journal, {"fixture": True})
            intent = journal.read_bytes()
            self.assertIs(review(receipt), host._Repeat.INCOMPLETE)
            assert_repeat(receipt, host._Repeat.INCOMPLETE)
            self.assertEqual(journal.read_bytes(), intent)
            self.assertEqual(len(exports), number)
            journal.unlink()

            # A bare map, a wrong expected digest, or another row's mapping
            # cannot establish the immediately preceding canonical provenance.
            for label, sync, mapping, verdict in (
                (
                    "legacy",
                    {
                        key: value
                        for key, value in state["synced"].items()
                        if key != "ses_existing"
                    },
                    state["host_sessions"],
                    host._Repeat.INCOMPLETE,
                ),
                (
                    "digest",
                    {**state["synced"], "ses_existing": "0" * 64},
                    state["host_sessions"],
                    host._Repeat.CONFLICT,
                ),
                (
                    "mapping",
                    state["synced"],
                    {"ses_existing": known[1]},
                    host._Repeat.CONFLICT,
                ),
            ):
                with self.subTest(label=label):
                    box.atomic_json(
                        checkpoint, {**state, "synced": sync, "host_sessions": mapping}
                    )
                    self.assertIs(review(receipt), verdict)
                    self.assertEqual(len(exports), number)
                    if (
                        label != "mapping"
                    ):  # An invalid map refuses before the change check.
                        assert_repeat(receipt, verdict)
                    assert_repeat(exact, None)
            box.atomic_json(checkpoint, state)

            def replace_checkpoint():
                # Identical bytes at a different inode are still a concurrent
                # publication, not evidence that the checked input stayed current.
                box.atomic_json(checkpoint, state)

            during_export = replace_checkpoint
            self.assertIs(review(receipt), host._Repeat.CONCURRENT)
            self.assertEqual(checkpoint.read_bytes(), raw)

            def commit_during_export():
                database.execute(
                    "UPDATE session_v2 SET directory=? WHERE id=?",
                    ("/synthetic-moved", old),
                )
                database.commit()

            during_export = commit_during_export
            # Exercise the live SQLite version witness independently of the
            # directory and sidecar stamps, which can stay stable in WAL mode.
            with patch.object(
                host._Destination, "_same_readback_store", return_value=True
            ):
                self.assertIs(review(receipt), host._Repeat.CONCURRENT)
            during_export = None
            number = len(exports)
            with patch.object(host.prepared, "_sqlite_digest") as digest:
                self.assertIs(review(receipt), host._Repeat.HOST_CONFLICT)
                digest.assert_not_called()  # No native export took place.
            assert_repeat(receipt, host._Repeat.HOST_CONFLICT)
            self.assertEqual(len(exports), number)  # No export from a moved archive.
            database.execute(
                "UPDATE session_v2 SET directory=? WHERE id=?", (str(controller), old)
            )
            database.commit()

            assert_repeat(receipt, host._Repeat.CHANGED, readback=(old,))
            with patch.object(
                host, "_review_repeat", return_value=host._Repeat.UNCHANGED
            ):
                assert_repeat(receipt, host._Repeat.UNCHANGED)
            self.assertEqual(imports, known)
            self.assertNotIn(projected("absent"), native_rows)
            self.assertEqual(host._json(native_rows[old]), prior_native)
            self.assertEqual(checkpoint.read_bytes(), raw)
            self.assertEqual(saved_history(), snapshot)

            native_rows[old]["info"]["metadata"]["fixtureFlag"] = 1
            self.assertIs(review(receipt), host._Repeat.HOST_CONFLICT)
            assert_repeat(exact, None, readback=(retired, old))
            native_rows[old]["info"]["metadata"]["fixtureFlag"] = True
            native_rows[old]["messages"][0]["text"] = "HOST_EDIT"
            self.assertIs(review(receipt), host._Repeat.HOST_CONFLICT)
            assert_repeat(receipt, host._Repeat.HOST_CONFLICT, readback=(old,))
            receipt = source("absent", "existing")
            with patch.object(host, "_review_repeat") as repeat:
                result = archive(held(receipt), receipt)
                repeat.assert_not_called()
            self.assertIs(result.status, host.Status.REFUSED)
            self.assertIsNone(result.repeat)
            self.assertEqual(imports, known)
            self.assertEqual(native_rows[old]["messages"][0]["text"], "HOST_EDIT")
            native_rows[old] = json.loads(prior_native)

            mixed = source("existing", "child", "archived", "absent")
            result = archive(held(mixed), mixed)
            self.assertIs(result.status, host.Status.VERIFIED)
            known.append(fresh_id)
            self.assertEqual(imports, known)
            published = json.loads(checkpoint.read_bytes())
            for field in ("host_sessions", "synced"):
                self.assertEqual(
                    {key: published[field][key] for key in state[field]}, state[field]
                )
            self.assertEqual(published["host_sessions"]["ses_absent"], fresh_id)
            self.assertEqual(
                {name: saved_history()[name] for name in snapshot}, snapshot
            )
            raw, snapshot = checkpoint.read_bytes(), saved_history()

            bad_readback = projected("uncertain")
            receipt = source("first", "uncertain")
            run = held(receipt)
            result = archive(run, receipt)
            self.assertIs(result.status, host.Status.RETAIN_UNCONFIRMED)
            self.assertIsNone(result.receipt)
            self.assertEqual(imports, known + [projected("first"), bad_readback])
            self.assertIn(bad_readback, native_rows)
            self.assertIs(archive(run, receipt).status, host.Status.REFUSED)
            assert_repeat(receipt, None)  # A separate pass cannot adopt partial rows.
            self.assertEqual(checkpoint.read_bytes(), raw)
            self.assertEqual(saved_history(), snapshot)

            stop_after = projected("stop_race")
            receipt = source("stop_race")
            self.assertIs(
                archive(held(receipt), receipt).status, host.Status.RETAIN_UNCONFIRMED
            )
            self.assertIn(stop_after, native_rows)
            self.assertEqual(checkpoint.read_bytes(), raw)
            self.assertEqual(saved_history(), snapshot)
