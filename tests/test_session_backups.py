"""Synthetic session history only; no native shared service or host credentials."""

import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from oc_box import backup_crypto as crypto
from oc_box import backups
from oc_box import session_backups as engine
from oc_box import studio_session_provenance as provenance
from oc_box import tui_operation_io, tui_operations, tui_sessions
from oc_box import web_studio_guest_prepared_wire as prepared_wire


def transcript(
    ident="ses_root", *, parent=None, directory="/source", text="SYNTHETIC_SECRET"
):
    info = {
        "id": ident,
        "projectID": "global",
        "location": {"directory": directory},
        "title": "Synthetic",
        "time": {"created": 1, "updated": 2},
        "cost": 0,
        "tokens": {
            "input": 0,
            "output": 0,
            "reasoning": 0,
            "cache": {"read": 0, "write": 0},
        },
        "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
    }
    if parent:
        info["parentID"] = parent
    return {
        "info": info,
        "messages": [
            {
                "id": "msg_" + ident[4:],
                "type": "user",
                "text": text,
                "time": {"created": 1},
            }
        ],
    }


def page(values, cursor=None):
    return {"data": values, "cursor": {"next": cursor, "previous": None}}


class Native:
    def __init__(self, *values):
        self.values = {value["info"]["id"]: copy.deepcopy(value) for value in values}
        self.calls, self.active, self.jobs = [], {}, []
        self.hook, self.import_hook = None, None

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, copy.deepcopy(body)))
        if self.hook:
            value = self.hook(method, path, body)
            if value is not None:
                return value
        if path == "/api/session/active":
            return {"data": copy.deepcopy(self.active)}
        if path == "/api/experimental/job":
            return {"data": copy.deepcopy(self.jobs)}
        parsed = urlsplit(path)
        if parsed.path == "/api/session":
            query = parse_qs(parsed.query)
            assert (
                "directory" not in query
                and "parentID" not in query
                and "archived" not in query
            )
            return page([copy.deepcopy(item["info"]) for item in self.values.values()])
        if path == "/api/experimental/session/import":
            assert method == "POST"
            if self.import_hook:
                value = self.import_hook(body)
                if value is not None:
                    return value
            ident = body["info"]["id"]
            if ident in self.values:
                raise RuntimeError("SYNTHETIC_PRIVATE_NATIVE_ERROR")
            self.values[ident] = copy.deepcopy(
                {key: body[key] for key in ("info", "messages")}
            )
            return {"data": copy.deepcopy(body["info"])}
        if path.startswith("/api/experimental/session/") and path.endswith("/export"):
            return {"data": copy.deepcopy(self.values[unquote(path.split("/")[-2])])}
        if parsed.path.endswith("/message"):
            ident = unquote(parsed.path.split("/")[-2])
            return page(copy.deepcopy(self.values[ident]["messages"]))
        if parsed.path.startswith("/api/session/") and method == "GET":
            return {
                "data": copy.deepcopy(
                    self.values[unquote(parsed.path.split("/")[-1])]["info"]
                )
            }
        raise AssertionError("Unexpected fixture operation")

    def catalog(self, *, ownership="exclusive", managed_ids=()):
        return tui_sessions.SessionCatalog(
            self,
            "host",
            "synthetic-store",
            ownership=None if ownership is None else lambda *_: ownership,
            managed_ids=managed_ids,
        )

    def mutations(self):
        return [call for call in self.calls if call[0] != "GET"]


class RestorePagingTests(unittest.TestCase):
    def test_restore_inventory_and_checked_export_accept_stock_terminal_pages(self):
        target = Native(transcript("ses_existing"))
        original = copy.deepcopy(target.values["ses_existing"])
        root = transcript()
        payload = {
            "source": {"origin": "host", "store": "synthetic-store", "id": "ses_root"},
            "sessions": [root],
        }

        def stock_pages(_method, path, _body):
            route = urlsplit(path)
            if route.path == "/api/session":
                rows = [item["info"] for item in target.values.values()]
            elif route.path.endswith("/message"):
                ident = route.path.split("/")[-2]
                rows = target.values[ident]["messages"]
            else:
                return None
            if not rows or "cursor" in parse_qs(route.query):
                return {"data": [], "cursor": {}}
            return {
                "data": copy.deepcopy(rows),
                "cursor": {"previous": "prev", "next": "more"},
            }

        target.hook = stock_pages
        catalog = target.catalog()
        with patch.object(engine, "_load", return_value=payload):
            plan = engine.prepare_restore(
                catalog, "/synthetic/session.ocsession", "/target"
            )
        self.assertEqual(target.mutations(), [])
        result = engine.restore(catalog, plan)
        self.assertEqual(result["created_ids"], plan.review["created_ids"])
        self.assertEqual(target.values["ses_existing"], original)
        (ident,) = result["created_ids"]
        self.assertEqual(
            target.values[ident]["messages"][0]["text"], root["messages"][0]["text"]
        )
        self.assertTrue(
            any(path.endswith(f"/{ident}/export") for _, path, _ in target.calls)
        )

        with (
            patch.object(tui_sessions, "MAX_PAGES", 1),
            self.assertRaises(engine.SessionBackupError) as caught,
        ):
            engine._export(catalog, ident)
        self.assertEqual(caught.exception.reason, "history-limit")

    def test_checked_export_refuses_other_empty_or_malformed_terminal_pages(self):
        for tail in (
            {"data": transcript("ses_other")["messages"], "cursor": {}},
            {"data": [], "cursor": {"previous": "prev"}},
            {"data": [], "cursor": {}, "extra": None},
            page([], "more"),
        ):
            with self.subTest(tail=tail):
                native = Native(transcript())

                def messages(_method, path, _body):
                    route = urlsplit(path)
                    if not route.path.endswith("/message"):
                        return None
                    if "cursor" in parse_qs(route.query):
                        return tail
                    return page(native.values["ses_root"]["messages"], "more")

                native.hook = messages
                with self.assertRaises(engine.SessionBackupError) as caught:
                    engine._export(native.catalog(), "ses_root")
                self.assertEqual(caught.exception.reason, "incomplete-history")
                self.assertFalse(
                    any(path.endswith("/export") for _, path, _ in native.calls)
                )


class ReviewedInspectionTests(unittest.TestCase):
    def test_changed_reviewed_input_refuses_before_prompt(self):
        for change in ("parent", "file", "during-copy"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                parent = Path(temp)
                archive = parent / "synthetic.ocsession"
                archive.write_bytes(b"synthetic ciphertext")
                archive.chmod(0o600)
                reviewed_parent = tui_operations.directory_identity(parent)
                reviewed_file = tui_operations.file_identity(archive)
                if change == "parent":
                    reviewed_parent[1] += 1
                elif change == "file":
                    archive.write_bytes(b"longer synthetic ciphertext")

                def copy_ciphertext(source, _directory):
                    self.assertEqual(source.read(), b"synthetic ciphertext")
                    archive.write_bytes(b"longer synthetic ciphertext")

                with (
                    patch.object(
                        engine, "_unpack", side_effect=copy_ciphertext
                    ) as unpack,
                    patch.object(crypto, "tools") as tools,
                    patch.object(crypto, "load_key") as load_key,
                    self.assertRaises(engine.SessionBackupError) as caught,
                ):
                    engine.inspect(
                        archive,
                        reviewed_parent=reviewed_parent,
                        reviewed_file=reviewed_file,
                    )
                self.assertEqual(caught.exception.reason, "selection-changed")
                self.assertEqual(unpack.call_count, int(change == "during-copy"))
                tools.assert_not_called()
                load_key.assert_not_called()


class StudioPublicationTests(unittest.TestCase):
    def test_published_ciphertext_is_read_back_even_if_inode_and_size_match(self):
        payload = {
            "source": {"origin": "workspace", "store": "synthetic", "id": "ses_root"},
            "sessions": [transcript()],
        }
        ciphertext = {
            name: b"synthetic ciphertext: " + name.encode() for name in engine.ENTRIES
        }
        link = backups._link_archive

        def stage(directory, *_args, **_kwargs):
            for name, value in ciphertext.items():
                (directory / name).write_bytes(value)

        for damage in (False, True):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                output = root / "synthetic.ocsession"
                parent = root.stat()
                identity = (parent.st_dev, parent.st_ino)

                def link_output(fd, parent, name):
                    link(fd, parent, name)
                    if damage:
                        before = output.stat()
                        with output.open("r+b") as archive:
                            archive.write(b"X")
                        after = output.stat()
                        self.assertTrue(os.path.samestat(before, after))
                        self.assertEqual(before.st_size, after.st_size)

                with (
                    patch.object(engine, "_stage_tree", side_effect=stage),
                    patch.object(backups, "_link_archive", side_effect=link_output),
                ):
                    if damage:
                        with self.assertRaises(engine.SessionBackupError) as caught:
                            engine._publish_studio_tree(
                                output, identity, payload, protect=lambda: None
                            )
                        self.assertEqual(
                            caught.exception.reason, "publication-unconfirmed"
                        )
                    else:
                        published = engine._publish_studio_tree(
                            output, identity, payload, protect=lambda: None
                        )

                self.assertEqual(list(root.iterdir()), [output])
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                if damage:
                    self.assertTrue(output.read_bytes().startswith(b"X"))
                else:
                    packed = output.read_bytes()
                    self.assertEqual(published.size, len(packed))
                    self.assertEqual(
                        published.sha256, hashlib.sha256(packed).hexdigest()
                    )
                    with (
                        tempfile.TemporaryDirectory() as unpacked,
                        output.open("rb") as source,
                    ):
                        directory = Path(unpacked)
                        engine._unpack(source, directory)
                        self.assertEqual(
                            {
                                name: (directory / name).read_bytes()
                                for name in ciphertext
                            },
                            ciphertext,
                        )


class StudioProvenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name).resolve()
        self.workspace = "a" * 32
        self.registration = (
            self.state / "workspaces" / self.workspace / "workspace.json"
        )
        self.registration.parent.mkdir(parents=True, mode=0o700)
        self.data = {"id": self.workspace, "project": "/synthetic/project"}
        self.registration.write_text(json.dumps(self.data))
        self.members = (
            ("ses_root", None, "synthetic-project", "/synthetic/project", None, None),
            (
                "ses_child",
                "ses_root",
                "synthetic-project",
                "/synthetic/project",
                None,
                None,
            ),
        )
        self.ciphertext = engine._VerifiedStudioCiphertext(123, "b" * 64)
        self.receipts = self.state / provenance._DIRECTORY

    def source(self, subpath=None):
        return provenance.checked_source(
            self.workspace, "ses_root", self.members, subpath=subpath
        )

    def test_exact_native_scope_preserves_null_and_empty(self):
        null, empty = self.source(), self.source("")
        self.assertIsNone(null.subpath)
        self.assertEqual(empty.subpath, "")
        self.assertNotEqual(null.tree_sha256, empty.tree_sha256)
        with self.assertRaisesRegex(engine.SessionBackupError, "source-provenance"):
            self.source("not-the-reviewed-path")

    def test_published_receipt_is_private_and_never_replaced(self):
        provenance.record(
            self.state, self.registration, self.data, self.source(""), self.ciphertext
        )
        (name,) = tuple(self.receipts.iterdir())
        self.assertEqual(name.name, self.ciphertext.sha256 + ".json")
        self.assertEqual(stat.S_IMODE(self.receipts.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(name.stat().st_mode), 0o600)
        before = name.read_bytes()
        record = json.loads(before)
        self.assertEqual(
            record["ciphertext"], {"sha256": self.ciphertext.sha256, "size": 123}
        )
        self.assertEqual(record["source"]["workspace"], self.workspace)
        self.assertEqual(record["source"]["root"], "ses_root")
        self.assertEqual(record["source"]["subpath"], "")
        with self.assertRaisesRegex(engine.SessionBackupError, "source-provenance"):
            provenance.record(
                self.state, self.registration, self.data, self.source(), self.ciphertext
            )
        self.assertEqual(name.read_bytes(), before)

    def test_changed_registration_and_linked_receipt_directory_refuse(self):
        self.registration.write_text(json.dumps({**self.data, "project": "/other"}))
        with self.assertRaisesRegex(engine.SessionBackupError, "source-provenance"):
            provenance.record(
                self.state, self.registration, self.data, self.source(), self.ciphertext
            )
        self.assertFalse(self.receipts.exists())
        self.registration.write_text(json.dumps(self.data))
        foreign = self.state / "unrelated"
        foreign.mkdir(mode=0o700)
        self.receipts.symlink_to(foreign, target_is_directory=True)
        with self.assertRaisesRegex(engine.SessionBackupError, "source-provenance"):
            provenance.record(
                self.state, self.registration, self.data, self.source(), self.ciphertext
            )
        self.assertEqual(list(foreign.iterdir()), [])

    def test_restore_review_attests_pinned_ciphertext_before_unlock(self):
        stored = transcript(directory="/synthetic/project")
        stored["info"]["projectID"] = "synthetic-project"
        child = transcript(
            "ses_child", parent="ses_root", directory="/synthetic/project"
        )
        child["info"]["projectID"] = "synthetic-project"
        payload = {
            "source": {
                "origin": "workspace",
                "store": self.workspace,
                "id": "ses_root",
            },
            "sessions": [stored, child],
        }
        source = self.source("")
        archive = self.state / "synthetic.ocsession"
        components = {name: name.encode() * 2 for name in engine.ENTRIES}
        manifest = {}

        def stage(directory, *_args, **_kwargs):
            for name, value in components.items():
                (directory / name).write_bytes(value)
            manifest.update(
                format=engine.FORMAT,
                format_version=engine.VERSION,
                review=engine._review(payload),
                components={
                    name: crypto.digest(directory / name)
                    for name in ("key.age", "sessions.age")
                },
            )

        parent = self.state.stat()
        reviewed_parent = [parent.st_dev, parent.st_ino]
        with patch.object(engine, "_stage_tree", side_effect=stage):
            ciphertext = engine._publish_studio_tree(
                archive, tuple(reviewed_parent), payload, protect=lambda: None
            )
        original_bytes = archive.read_bytes()

        for change in (
            "missing",
            "different-ciphertext",
            "receipt-replacement",
            "archive-replacement",
            None,
            "null-source",
            "different-directory",
            "nested-subpath",
        ):
            with self.subTest(change=change):
                if change == "different-ciphertext":
                    provenance.record(
                        self.state, self.registration, self.data, source, ciphertext
                    )
                    with archive.open("r+b") as output:
                        output.seek(512)  # Keep the tar header and byte count intact.
                        output.write(b"X")
                elif change != "missing":
                    archive.write_bytes(original_bytes)
                if change in ("null-source", "different-directory", "nested-subpath"):
                    receipt = self.receipts / (ciphertext.sha256 + ".json")
                    receipt.unlink()  # Replace only this isolated fixture's receipt.
                    if change == "null-source":
                        alternate = self.source()
                    elif change == "different-directory":
                        members = tuple(
                            (*row[:3], "/synthetic/other", *row[4:])
                            for row in self.members
                        )
                        alternate = provenance.checked_source(
                            self.workspace, "ses_root", members, subpath=""
                        )
                    else:
                        members = tuple(
                            (*row[:4], "nested", None) for row in self.members
                        )
                        alternate = provenance.checked_source(
                            self.workspace, "ses_root", members, subpath="nested"
                        )
                    provenance.record(
                        self.state,
                        self.registration,
                        self.data,
                        alternate,
                        ciphertext,
                    )

                def unlock(*_args):
                    if change == "receipt-replacement":
                        receipt = self.receipts / (ciphertext.sha256 + ".json")
                        replacement = self.receipts / "replacement"
                        replacement.write_bytes(receipt.read_bytes())
                        replacement.chmod(0o600)
                        replacement.replace(receipt)
                    if change == "archive-replacement":
                        replacement = archive.with_suffix(".replacement")
                        replacement.write_bytes(original_bytes)
                        replacement.chmod(0o600)
                        replacement.replace(archive)
                    return object()

                with (
                    patch.object(tui_operations, "_host_guard"),
                    patch.object(tui_operations, "_require_foreground"),
                    patch.object(tui_operation_io, "protect_private_input"),
                    patch.object(crypto, "tools"),
                    patch.object(crypto, "load_key", side_effect=unlock) as load_key,
                    patch.object(
                        engine,
                        "_decrypt",
                        side_effect=lambda path, *_: engine._json(
                            manifest if path.name == "manifest.age" else payload
                        ),
                    ),
                ):

                    def review():
                        return provenance.review_restore_archive(
                            self.state,
                            self.registration,
                            self.data,
                            archive,
                            reviewed_parent=reviewed_parent,
                            reviewed_file=list(crypto._file_stamp(archive.stat())),
                        )

                    if change is not None:
                        reason = {
                            "archive-replacement": "selection-changed",
                            "null-source": "native-scope",
                            "different-directory": "native-scope",
                            "nested-subpath": "native-scope",
                        }.get(change, "source-provenance")
                        with self.assertRaisesRegex(
                            engine.SessionBackupError,
                            reason,
                        ):
                            review()
                        self.assertEqual(
                            load_key.call_count,
                            int(
                                change in ("receipt-replacement", "archive-replacement")
                            ),
                        )
                        if change == "missing":
                            self.assertFalse(self.receipts.exists())
                    else:
                        verified = review()
                        self.assertEqual(verified.source, source)
                        borrowed_source, payload_bytes, count = (
                            verified._checked_review(
                                self.state, self.registration, self.data
                            )
                        )
                        self.assertIs(borrowed_source, verified.source)
                        self.assertEqual(count, 2)
                        seal, sequence = b"s" * 16, 1
                        with self.assertRaises(TypeError):
                            copy.copy(verified)
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            with self.assertRaisesRegex(
                                engine.SessionBackupError, "invalid-review"
                            ):
                                pool.submit(
                                    verified.take, seal=seal, sequence=sequence
                                ).result(timeout=2)
                        header, body = verified.take(seal=seal, sequence=sequence)
                        self.assertEqual(body, payload_bytes)
                        with self.assertRaisesRegex(
                            engine.SessionBackupError, "invalid-review"
                        ):
                            verified._checked_review(
                                self.state, self.registration, self.data
                            )
                        size, _, member_count = prepared_wire.parse_restore_header(
                            header, seal, sequence
                        )
                        self.assertEqual(size, len(body))
                        self.assertEqual(member_count, 2)
                        root, child = engine._decode_studio_root_requests(
                            prepared_wire.verify_restore_payload(header, body),
                            member_count=member_count,
                            workspace=source.workspace,
                            project=source.project,
                            directory=source.directory,
                        )
                        with self.assertRaisesRegex(
                            engine.SessionBackupError, "invalid-review"
                        ):
                            verified.take(seal=seal, sequence=sequence)
                        self.assertNotEqual(root["info"]["id"], "ses_root")
                        self.assertNotEqual(child["info"]["id"], "ses_child")
                        self.assertNotIn("parentID", root["info"])
                        self.assertEqual(child["info"]["parentID"], root["info"]["id"])
                        for item, original in zip((root, child), payload["sessions"]):
                            self.assertEqual(item["info"]["projectID"], source.project)
                            self.assertEqual(
                                item["location"], {"directory": source.directory}
                            )
                            self.assertEqual(item["info"]["permissions"], [])
                            self.assertNotIn("subpath", item["info"])
                            self.assertNotEqual(
                                item["messages"][0]["id"], original["messages"][0]["id"]
                            )
                            self.assertEqual(
                                item["messages"][0]["text"],
                                original["messages"][0]["text"],
                            )
                        load_key.assert_called_once()


class StudioImportReadbackTests(unittest.TestCase):
    def test_prepared_restore_refuses_unqualified_blob_effects(self):
        project, directory = "synthetic-project", "/synthetic/project"
        workspace = "a" * 32
        payload = {
            "source": {"origin": "workspace", "store": workspace, "id": "ses_root"},
            "sessions": [transcript(directory=directory)],
        }
        source_message = payload["sessions"][0]["messages"][0]
        for kind in ("user-file", "tool-file"):
            with self.subTest(kind=kind):
                prepared = copy.deepcopy(payload)
                messages = prepared["sessions"][0]["messages"]
                if kind == "user-file":
                    messages[0]["files"] = [{"mime": "image/png", "data": "eA=="}]
                else:
                    messages[0] = {
                        "id": source_message["id"],
                        "type": "assistant",
                        "time": {"created": 1, "completed": 2},
                        "content": [
                            {
                                "type": "tool",
                                "state": {
                                    "status": "completed",
                                    "content": [
                                        {
                                            "type": "file",
                                            "uri": "data:image/png;base64,eA==",
                                        }
                                    ],
                                },
                            }
                        ],
                    }
                requests = engine._imports(
                    prepared, directory, set(), project_id=project
                )
                with self.assertRaisesRegex(
                    engine.SessionBackupError, "native-restore-media"
                ):
                    engine._validate_studio_root_requests(
                        requests,
                        workspace=workspace,
                        project=project,
                        directory=directory,
                    )

    def test_fresh_id_absence_requires_the_complete_unfiltered_inventory(self):
        chosen = "ses_" + "f" * 32
        unrelated = transcript("ses_existing")["info"]
        for fault in (None, "foreign-collision", "incomplete", "loop"):
            with self.subTest(fault=fault):
                requests = []

                def inventory(method, route):
                    self.assertEqual(method, "GET")
                    parsed = urlsplit(route)
                    self.assertEqual(parsed.path, "/api/session")
                    query = parse_qs(parsed.query, keep_blank_values=True)
                    requests.append(query)
                    if "cursor" not in query:
                        self.assertEqual(query, {"order": ["asc"], "limit": ["100"]})
                        return page([unrelated], "later")
                    self.assertEqual(query["cursor"], ["later"])
                    if fault == "foreign-collision":
                        return page(
                            [transcript(chosen, directory="/synthetic/other")["info"]]
                        )
                    if fault == "incomplete":
                        return {"data": [unrelated], "cursor": {}}
                    if fault == "loop":
                        return page([], "later")
                    return {"data": [], "cursor": {}}

                catalog = tui_sessions.SessionCatalog(
                    inventory, "workspace", "synthetic"
                )
                if fault is None:
                    engine.verify_studio_fresh_ids(catalog, (chosen,))
                else:
                    reason = (
                        "identity-collision"
                        if fault == "foreign-collision"
                        else "native-scope"
                    )
                    with self.assertRaisesRegex(engine.SessionBackupError, reason):
                        engine.verify_studio_fresh_ids(catalog, (chosen,))
                self.assertEqual(len(requests), 2)

    def test_prepared_requests_bind_foreign_fields_and_parent_first_order(self):
        project, directory = "synthetic-project", "/synthetic/project"
        workspace = "a" * 32
        payload = {
            "source": {"origin": "workspace", "store": workspace, "id": "ses_root"},
            "sessions": [
                transcript(directory=directory),
                transcript("ses_child_a", parent="ses_root", directory=directory),
                transcript("ses_child_b", parent="ses_root", directory=directory),
            ],
        }
        root, *children = engine._imports(payload, directory, set(), project_id=project)
        # Fresh sibling IDs need not retain the old siblings' lexical order.
        requests = [
            root,
            *sorted(children, key=lambda row: row["info"]["id"], reverse=True),
        ]

        def verify(rows):
            engine._validate_studio_root_requests(
                rows, workspace=workspace, project=project, directory=directory
            )

        verify(requests)
        encoded = engine._json(requests)
        for body, count in ((b" " + encoded, 3), (encoded, 2)):
            with self.assertRaisesRegex(
                engine.SessionBackupError, "invalid-restore-requests"
            ):
                engine._decode_studio_root_requests(
                    body,
                    member_count=count,
                    workspace=workspace,
                    project=project,
                    directory=directory,
                )
        for fault in (
            "route",
            "privilege",
            "scope",
            "parent",
            "message-owner",
            "duplicate-id",
        ):
            with self.subTest(fault=fault):
                altered = copy.deepcopy(requests)
                child = altered[1]
                if fault == "route":
                    child["route"] = "/api/session"
                elif fault == "privilege":
                    child["info"]["permissions"] = [{"effect": "allow"}]
                elif fault == "scope":
                    child["info"]["projectID"] = "foreign-project"
                elif fault == "parent":
                    child["info"]["parentID"] = "ses_" + "f" * 32
                elif fault == "message-owner":
                    child["messages"][0]["sessionID"] = root["info"]["id"]
                else:
                    child["info"]["id"] = root["info"]["id"]
                with self.assertRaisesRegex(
                    engine.SessionBackupError, "invalid-restore-requests"
                ):
                    verify(altered)

    def test_exact_native_root_membership_and_independent_readbacks(self):
        project, directory = "synthetic-project", "/synthetic/project"
        payload = {
            "source": {"origin": "workspace", "store": "synthetic", "id": "ses_root"},
            "sessions": [transcript(directory=directory)],
        }
        expected = engine._imports(payload, directory, set(), project_id=project)
        item = expected[0]
        identity = item["info"]["id"]
        for fault in (
            None,
            "missing-membership",
            "foreign-list",
            "foreign-get",
            "foreign-export",
        ):
            with self.subTest(fault=fault):
                native = Native({key: item[key] for key in ("info", "messages")})

                def observations(method, route, _body):
                    self.assertEqual(method, "GET")
                    parsed = urlsplit(route)
                    if parsed.path == "/api/session":
                        self.assertEqual(
                            parse_qs(parsed.query, keep_blank_values=True),
                            {
                                "order": ["asc"],
                                "limit": ["100"],
                                "project": [project],
                                "subpath": [""],
                            },
                        )
                        if fault == "missing-membership":
                            return {"data": [], "cursor": {}}
                        row = copy.deepcopy(item["info"])
                        if fault == "foreign-list":
                            row["location"]["directory"] += "/foreign"
                        return page([row])
                    if (
                        fault == "foreign-get"
                        and parsed.path == f"/api/session/{identity}"
                    ):
                        return {"data": {**item["info"], "projectID": "other"}}
                    if fault == "foreign-export" and parsed.path.endswith("/export"):
                        return {
                            "data": {
                                "info": {**item["info"], "projectID": "other"},
                                "messages": item["messages"],
                            }
                        }
                    return None

                native.hook = observations
                catalog = tui_sessions.SessionCatalog(native, "workspace", "synthetic")
                if fault is None:
                    engine.verify_studio_root_imports(catalog, expected)
                    self.assertTrue(
                        any(route.endswith("/export") for _, route, _ in native.calls)
                    )
                else:
                    with self.assertRaisesRegex(
                        engine.SessionBackupError, "native-scope"
                    ):
                        engine.verify_studio_root_imports(catalog, expected)
                self.assertEqual(native.mutations(), [])


class GatesTests(unittest.TestCase):
    def test_refusals_precede_paths_tools_and_transport(self):
        with (
            patch.object(engine, "_parent") as paths,
            patch.object(engine, "_load") as load,
        ):
            for name in ("backup", "prepare_restore", "restore"):
                for flags, reason in (
                    ({"read_only": True}, "read-only"),
                    ({"demo": True}, "demo-disabled"),
                ):
                    args = {
                        "backup": (None, "ses_root", "/bad"),
                        "prepare_restore": (None, "/bad", "/target"),
                        "restore": (None, None),
                    }[name]
                    with (
                        self.subTest(name=name, flags=flags),
                        self.assertRaises(engine.SessionBackupError) as caught,
                    ):
                        getattr(engine, name)(*args, **flags)
                    self.assertEqual(caught.exception.reason, reason)
            with self.assertRaises(engine.SessionBackupError):
                engine.inspect("/bad", demo=True)
            paths.assert_not_called()
            load.assert_not_called()

    def test_flat_runtime_import(self):
        package = str(Path(engine.__file__).parent)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); import session_backups; "
                "assert session_backups.FORMAT == 'oc-box-session-backup'; "
                "assert 'backup_crypto' not in sys.modules",
                package,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, "Flat import failed")


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age required")
class SessionBackupsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = crypto.small(["age-keygen"])
        cls.recipient = (
            crypto.small(["age-keygen", "-y"], data=cls.private).decode().strip()
        )

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="oc-box-session-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.identity = self.root / "identity"
        self.identity.write_bytes(self.private)
        self.identity.chmod(0o600)
        self.output = self.root / "history.ocsession"
        self.source = Native(
            transcript(), transcript("ses_child", parent="ses_root", directory="/other")
        )

    def backup(self, native=None, **options):
        return engine.backup(
            (native or self.source).catalog(),
            "ses_root",
            self.output,
            recipients=[self.recipient],
            **options,
        )

    def plan(self, native, **options):
        catalog = native.catalog(**options)
        return catalog, engine.prepare_restore(
            catalog, self.output, "/target", identities=[self.identity]
        )

    def refused(self, reason, action):
        with self.assertRaises(engine.SessionBackupError) as caught:
            action()
        self.assertEqual(caught.exception.reason, reason)
        self.assertNotIn("SYNTHETIC_SECRET", str(caught.exception))
        self.assertNotIn("PRIVATE_NATIVE_ERROR", str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)
        return caught.exception

    def entries(self):
        with tarfile.open(self.output) as archive:
            return {item.name: archive.extractfile(item).read() for item in archive}

    def repack(self, entries, *, members=None):
        with (
            self.output.open("wb") as destination,
            tarfile.open(
                fileobj=destination, mode="w|", format=tarfile.USTAR_FORMAT
            ) as archive,
        ):
            for name, value in members or list(entries.items()):
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o600, len(value)
                archive.addfile(info, io.BytesIO(value))

    def altered_payload(self, alter):
        """Re-encrypt intentionally malformed authenticated synthetic history."""
        entries = self.entries()
        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            root = Path(temporary)
            for name, value in entries.items():
                (root / name).write_bytes(value)
            private = crypto.load_key(root / "key.age", [self.identity])
            payload = json.loads(
                engine._decrypt(root / "sessions.age", private, engine.MAX_HISTORY)
            )
            alter(payload)
            (root / "sessions.age").unlink()
            crypto.encrypt_bytes(
                json.dumps(payload).encode(),
                self.recipient_for(private),
                root / "sessions.age",
            )
            manifest = json.loads(
                engine._decrypt(root / "manifest.age", private, engine.MAX_METADATA)
            )
            manifest["components"]["sessions.age"] = crypto.digest(
                root / "sessions.age"
            )
            (root / "manifest.age").unlink()
            crypto.encrypt_bytes(
                json.dumps(manifest).encode(),
                self.recipient_for(private),
                root / "manifest.age",
            )
            self.repack({name: (root / name).read_bytes() for name in engine.ENTRIES})

    @staticmethod
    def recipient_for(private):
        return crypto.small(["age-keygen", "-y"], data=private).decode().strip()

    def test_encrypted_tree_round_trip_and_metadata_only_inspection(self):
        before = copy.deepcopy(self.source.values)
        review = self.backup()
        self.assertEqual(review["session_count"], 2)
        self.assertEqual(review["message_count"], 2)
        self.assertEqual(set(self.entries()), set(engine.ENTRIES))
        self.assertNotIn(b"SYNTHETIC_SECRET", self.output.read_bytes())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.output.stat().st_nlink, 1)
        inspection = engine.inspect(
            self.output, identities=[self.identity], read_only=True
        )
        self.assertNotIn("SYNTHETIC_SECRET", json.dumps(inspection))
        self.assertEqual(inspection["sessions"][1]["location"]["directory"], "/other")
        target = Native(transcript("ses_existing"))
        original = copy.deepcopy(target.values)
        catalog, plan = self.plan(target)
        self.assertEqual(target.mutations(), [])
        detached = plan.review
        detached["created_ids"].clear()
        self.assertEqual(len(plan.review["created_ids"]), 2)
        result = engine.restore(catalog, plan)
        self.assertFalse(result["atomic"])
        self.assertEqual(len(result["created_ids"]), 2)
        self.assertEqual(target.values["ses_existing"], original["ses_existing"])
        root, child = [target.values[ident] for ident in result["created_ids"]]
        self.assertEqual(child["info"]["parentID"], root["info"]["id"])
        for item in (root, child):
            self.assertRegex(item["info"]["id"], r"^ses_[0-9a-f]{32}$")
            self.assertRegex(item["messages"][0]["id"], r"^msg_[0-9a-f]{32}$")
            self.assertEqual(item["info"]["permissions"], [])
            self.assertEqual(item["info"]["location"], {"directory": "/target"})
            self.assertEqual(item["messages"][0]["text"], "SYNTHETIC_SECRET")
        self.assertEqual(self.source.values, before)
        self.assertEqual(self.source.mutations(), [])
        self.refused("invalid-review", lambda: engine.restore(catalog, plan))
        self.assertEqual(set(self.root.iterdir()), {self.identity, self.output})

    def test_unknown_ownership_activity_and_invalid_inventories_refuse(self):
        cases = (
            (None, {}, [], "ownership-unknown"),
            ("exclusive", {"ses_root": {"type": "running"}}, [], "session-active"),
            (
                "exclusive",
                {},
                [
                    {
                        "id": "job_fixture",
                        "sessionID": "ses_root",
                        "kind": "shell",
                        "status": "completed",
                    }
                ],
                "session-active",
            ),
        )
        for owner, active, jobs, reason in cases:
            native = Native(transcript())
            native.active, native.jobs = active, jobs
            self.refused(
                reason,
                lambda: engine.backup(
                    native.catalog(ownership=owner),
                    "ses_root",
                    self.output,
                    recipients=[self.recipient],
                ),
            )
            self.assertFalse(self.output.exists())
        native = Native(transcript())
        native.hook = lambda _m, p, _b: (
            {"data": []} if urlsplit(p).path == "/api/session" else None
        )
        self.refused("invalid-inventory", lambda: self.backup(native))

    def test_readonly_backup_does_not_apply_managed_child_or_terminal_delete_fences(
        self,
    ):
        catalog = self.source.catalog(managed_ids=["ses_root"])
        catalog._previews["unrelated-delete-token"] = {"untouched": True}
        engine.backup(catalog, "ses_root", self.output, recipients=[self.recipient])
        self.assertEqual(
            catalog._previews, {"unrelated-delete-token": {"untouched": True}}
        )
        self.assertFalse(
            any(path.endswith("/terminal") for _, path, _ in self.source.calls)
        )

    def test_snapshot_and_cross_directory_children_revalidated(self):
        for change in ("metadata", "child", "late-child", "message", "origin"):
            native = Native(transcript())
            catalog = native.catalog()
            count = [0]

            def hook(_method, path, _body):
                if path.endswith("/export"):
                    count[0] += 1
                    if change == "metadata":
                        native.values["ses_root"]["info"]["time"]["updated"] += 1
                    elif change == "child" or (
                        change == "late-child" and count[0] == 2
                    ):
                        native.values["ses_added"] = transcript(
                            "ses_added", parent="ses_root", directory="/other"
                        )
                    elif change == "message" and count[0] == 2:
                        native.values["ses_root"]["messages"][0]["text"] = "CHANGED"
                    elif change == "origin":
                        catalog.store = "other"

            native.hook = hook
            with (
                self.subTest(change=change),
                self.assertRaises(engine.SessionBackupError),
            ):
                engine.backup(
                    catalog, "ses_root", self.output, recipients=[self.recipient]
                )
            self.assertFalse(self.output.exists())

    def test_unsettled_tail_shell_and_incomplete_message_pagination(self):
        for kind in ("assistant", "shell", "compaction", "cursor"):
            native = Native(transcript())
            if kind == "cursor":
                native.hook = lambda _m, p, _b: (
                    page([], "more") if urlsplit(p).path.endswith("/message") else None
                )
                reason = "incomplete-history"
            else:
                native.values["ses_root"]["messages"].append(
                    {
                        "id": "msg_pending",
                        "type": kind,
                        "time": {"created": 3},
                        "status": "running",
                    }
                )
                reason = "unsettled-history"
            with self.subTest(kind=kind):
                self.refused(reason, lambda: self.backup(native))

    def test_interrupted_count_retained_without_unfinished_turn(self):
        native = Native(transcript())
        pending = {"id": "msg_interrupted", "type": "assistant", "time": {"created": 0}}
        native.hook = lambda _m, p, _b: (
            page([pending] + copy.deepcopy(native.values["ses_root"]["messages"]))
            if urlsplit(p).path.endswith("/message")
            else None
        )
        self.assertEqual(self.backup(native)["interrupted_assistant_count"], 1)
        target = Native()
        catalog, plan = self.plan(target)
        result = engine.restore(catalog, plan)
        restored = target.values[result["created_ids"][0]]
        self.assertEqual(
            restored["info"]["metadata"]["oc-box.session-backup"]["interrupted"],
            {"assistant": 1},
        )
        self.assertEqual(len(restored["messages"]), 1)

    def test_native_error_text_and_partial_commit_are_not_false_success(self):
        self.backup()
        for stage in ("before", "after", "conflict", "corrupt", "inventory"):
            target = Native(transcript("ses_existing"))
            before = copy.deepcopy(target.values["ses_existing"])
            catalog, plan = self.plan(target)
            count = [0]

            def imported(body):
                count[0] += 1
                if count[0] == 1:
                    return None
                ident = body["info"]["id"]
                if stage in ("after", "corrupt", "inventory"):
                    target.values[ident] = copy.deepcopy(
                        {key: body[key] for key in ("info", "messages")}
                    )
                if stage in ("before", "after"):
                    raise RuntimeError("SYNTHETIC_PRIVATE_NATIVE_ERROR")
                if stage == "corrupt":
                    target.values[ident]["messages"][0]["text"] = "WRONG"
                if stage == "inventory":
                    target.values["ses_foreign"] = transcript("ses_foreign")
                return {"data": copy.deepcopy(body["info"])}

            target.import_hook = imported
            with (
                self.subTest(stage=stage),
                self.assertRaises(engine.SessionBackupError) as caught,
            ):
                engine.restore(catalog, plan)
            error = caught.exception
            self.assertNotIn("PRIVATE_NATIVE_ERROR", str(error))
            self.assertEqual(len(error.attempted_ids), 2)
            self.assertEqual(
                len(error.created_ids), 1 if stage in ("before", "conflict") else 2
            )
            self.assertEqual(target.values["ses_existing"], before)
            self.assertFalse(
                any(method in ("DELETE", "PATCH") for method, _, _ in target.calls)
            )

    def test_cancel_after_native_commit_before_ack_retains_attempts_without_more_io(
        self,
    ):
        self.backup()
        original = copy.deepcopy(self.source.values)
        for cancel_at in (1, 2):
            with self.subTest(cancel_at=cancel_at):
                destination = Native(transcript("ses_existing"))
                catalog, plan = self.plan(destination)
                planned = plan.review["created_ids"]
                imports = []

                def commit_then_interrupt(body):
                    ident = body["info"]["id"]
                    imports.append(ident)
                    destination.values[ident] = copy.deepcopy(
                        {key: body[key] for key in ("info", "messages")}
                    )
                    if len(imports) == cancel_at:
                        raise KeyboardInterrupt
                    return {"data": copy.deepcopy(body["info"])}

                destination.import_hook = commit_then_interrupt
                error = self.refused("cancelled", lambda: engine.restore(catalog, plan))
                self.assertEqual(error.attempted_ids, tuple(planned[:cancel_at]))
                self.assertEqual(error.created_ids, tuple(planned[: cancel_at - 1]))
                self.assertEqual(destination.calls[-1][0], "POST")
                self.assertEqual(len(destination.mutations()), cancel_at)
                self.assertEqual(
                    set(destination.values), {"ses_existing"} | set(imports)
                )
                self.assertIsNone(plan._payload)
                self.assertEqual(self.source.values, original)

    def test_cancel_during_failure_recovery_inventory_retains_prior_observed_and_attempted_ids(
        self,
    ):
        self.backup()
        for fail_at in (1, 2):
            with self.subTest(fail_at=fail_at):
                destination = Native(transcript("ses_existing"))
                catalog, plan = self.plan(destination)
                planned = plan.review["created_ids"]
                imports = []
                recovering = False

                def commit_then_fail(body):
                    nonlocal recovering
                    ident = body["info"]["id"]
                    imports.append(ident)
                    destination.values[ident] = copy.deepcopy(
                        {key: body[key] for key in ("info", "messages")}
                    )
                    if len(imports) == fail_at:
                        recovering = True
                        raise RuntimeError("PRIVATE synthetic post-commit failure")
                    return {"data": copy.deepcopy(body["info"])}

                def interrupted_recovery(method, path, body):
                    if recovering and urlsplit(path).path == "/api/session":
                        raise KeyboardInterrupt

                destination.import_hook = commit_then_fail
                destination.hook = interrupted_recovery
                error = self.refused("cancelled", lambda: engine.restore(catalog, plan))
                self.assertEqual(error.attempted_ids, tuple(planned[:fail_at]))
                self.assertEqual(error.created_ids, tuple(planned[: fail_at - 1]))
                self.assertEqual(destination.calls[-1][0], "GET")
                self.assertEqual(
                    urlsplit(destination.calls[-1][1]).path, "/api/session"
                )
                self.assertEqual(len(destination.mutations()), fail_at)
                self.assertEqual(
                    set(destination.values), {"ses_existing"} | set(imports)
                )
                self.assertIsNone(plan._payload)

    def test_restore_plan_is_bound_integrity_checked_quiet_and_single_use(self):
        self.backup()
        for change in (
            "target",
            "payload",
            "review",
            "inventory",
            "activity",
            "closed",
            "pid",
        ):
            target = Native(transcript("ses_existing"))
            catalog, plan = self.plan(target)
            connection = catalog
            if change == "target":
                connection = target.catalog()
            elif change == "payload":
                plan._payload[0]["info"]["permissions"] = [{"action": "*"}]
            elif change == "review":
                plan._review["destination"]["directory"] = "/wrong"
            elif change == "inventory":
                target.values["ses_added"] = transcript("ses_added")
            elif change == "activity":
                target.active = {"ses_existing": {"type": "running"}}
            elif change == "closed":
                plan.close()
            elif change == "pid":
                plan._pid = -1
            with (
                self.subTest(change=change),
                self.assertRaises(engine.SessionBackupError),
            ):
                engine.restore(connection, plan)
            self.assertEqual(target.mutations(), [])

    def test_privilege_metadata_and_foreign_parent_not_reactivated(self):
        native = Native(transcript(parent="ses_foreign"))
        native.values["ses_root"]["info"].update(
            {
                "agent": "unsafe",
                "model": {"providerID": "unsafe"},
                "config": {"danger": True},
                "auth": {"secret": "SYNTHETIC_SECRET"},
                "jobs": ["unsafe"],
                "fork": {"sessionID": "ses_foreign"},
                "revert": {},
                "metadata": {
                    "oc-box.archive": {"privilege": "unsafe"},
                    "untrusted": "unsafe",
                },
            }
        )
        self.backup(native)
        target = Native(transcript("ses_foreign"))
        catalog, plan = self.plan(target)
        engine.restore(catalog, plan)
        info = next(
            value["info"]
            for ident, value in target.values.items()
            if ident != "ses_foreign"
        )
        self.assertFalse(
            set(info)
            & {"parentID", "agent", "model", "config", "auth", "jobs", "fork", "revert"}
        )
        self.assertEqual(set(info["metadata"]), {"oc-box.session-backup"})

    def test_existing_output_symlinks_hardlinks_and_unsafe_input_refuse(self):
        self.output.write_bytes(b"UNCHANGED")
        self.refused("output-exists", lambda: self.backup())
        self.assertEqual(self.source.calls, [])
        self.assertEqual(self.output.read_bytes(), b"UNCHANGED")
        self.output.unlink()
        self.backup()
        link = self.root / "link"
        link.symlink_to(self.output)
        with self.assertRaises(engine.SessionBackupError):
            engine.inspect(link, identities=[self.identity])
        link.unlink()
        os.link(self.output, link)
        self.refused(
            "unsafe-input",
            lambda: engine.inspect(self.output, identities=[self.identity]),
        )
        link.unlink()
        self.output.chmod(0o644)
        self.refused(
            "unsafe-input",
            lambda: engine.inspect(self.output, identities=[self.identity]),
        )
        self.output.chmod(0o600)
        directory_link = self.root / "parent-link"
        directory_link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(engine.SessionBackupError):
            engine.inspect(
                directory_link / self.output.name, identities=[self.identity]
            )

    def test_tampered_ciphertext_validated_before_history_decryption_or_import(self):
        self.backup()
        entries = self.entries()
        value = bytearray(entries["sessions.age"])
        value[-1] ^= 1
        entries["sessions.age"] = bytes(value)
        self.repack(entries)
        original = engine._decrypt
        seen = []

        def decrypt(path, *args):
            seen.append(path.name)
            return original(path, *args)

        target = Native()
        with patch.object(engine, "_decrypt", side_effect=decrypt):
            self.refused("ciphertext-mismatch", lambda: self.plan(target))
        self.assertEqual(seen, ["manifest.age"])
        self.assertEqual(target.calls, [])

    def test_envelope_names_duplicates_links_extensions_and_trailing_data(self):
        self.backup()
        entries = self.entries()
        cases = (
            [("../key.age", entries["key.age"])] + list(entries.items())[1:],
            list(entries.items()) + [("sessions.age", b"extra")],
            [
                ("key.age", b"key"),
                ("key.age", b"duplicate"),
                ("sessions.age", b"history"),
            ],
        )
        for members in cases:
            self.repack(entries, members=members)
            with self.assertRaises(engine.SessionBackupError):
                engine.inspect(self.output, identities=[self.identity])
        self.repack(entries)
        with self.output.open("ab") as stream:
            stream.write(b"NOT_A_SECOND_ARCHIVE")
        self.refused(
            "invalid-envelope",
            lambda: engine.inspect(self.output, identities=[self.identity]),
        )
        for kind in (
            tarfile.SYMTYPE,
            tarfile.LNKTYPE,
            tarfile.FIFOTYPE,
            tarfile.XHDTYPE,
        ):
            with (
                self.output.open("wb") as stream,
                tarfile.open(
                    fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT
                ) as archive,
            ):
                info = tarfile.TarInfo("key.age")
                info.type, info.mode, info.linkname = kind, 0o600, "/outside"
                archive.addfile(info)
            with self.assertRaises(engine.SessionBackupError):
                engine.inspect(self.output, identities=[self.identity])

    def test_session_and_history_limits(self):
        with patch.object(engine, "MAX_SESSIONS", 1):
            self.refused("session-limit", lambda: self.backup())
        with patch.object(engine, "MAX_HISTORY", 32):
            self.refused("history-limit", lambda: self.backup())
        self.backup()
        with patch.object(engine, "MAX_CIPHERTEXT", 1):
            self.refused(
                "invalid-envelope",
                lambda: engine.inspect(self.output, identities=[self.identity]),
            )
        with patch.object(engine, "MAX_HISTORY", 32):
            self.refused(
                "history-limit",
                lambda: engine.inspect(self.output, identities=[self.identity]),
            )

    def test_fresh_id_collision_refuses_without_import_or_existing_changes(self):
        self.backup()
        target = Native(transcript("ses_" + "a" * 32))
        original = copy.deepcopy(target.values)
        with patch.object(engine.secrets, "token_hex", return_value="a" * 32):
            self.refused("identity-collision", lambda: self.plan(target))
        self.assertEqual(target.values, original)
        self.assertEqual(target.mutations(), [])

    def test_malformed_assistant_content_and_unknown_types_refuse_fixed(self):
        for content in (None, 42, ["text"], [{"type": "tool", "state": None}]):
            payload = {
                "source": {"origin": "host", "store": "synthetic", "id": "ses_root"},
                "sessions": [transcript()],
            }
            payload["sessions"][0]["messages"][0].update(
                type="assistant", content=content, time={"created": 1, "completed": 2}
            )
            self.refused("invalid-message", lambda: engine._validate_tree(payload))
        payload["sessions"][0]["messages"][0]["type"] = []
        self.refused("invalid-message", lambda: engine._validate_tree(payload))

    def test_output_race_never_replaces_existing_file_and_cleans_ciphertext_stage(self):
        original_link = engine.os.link

        def raced_link(source, destination, **kwargs):
            self.output.write_bytes(b"CONCURRENT_EXISTING")
            return original_link(source, destination, **kwargs)

        with patch.object(engine.os, "link", side_effect=raced_link):
            self.refused("output-exists", lambda: self.backup())
        self.assertEqual(self.output.read_bytes(), b"CONCURRENT_EXISTING")
        self.assertEqual(set(self.root.iterdir()), {self.identity, self.output})

    def test_crypto_failure_never_publishes_output_or_plaintext(self):
        with patch.object(
            crypto, "encrypt_bytes", side_effect=crypto.BackupError("SYNTHETIC_SECRET")
        ):
            self.refused("encryption-failed", lambda: self.backup())
        self.assertFalse(self.output.exists())
        self.assertEqual(set(self.root.iterdir()), {self.identity})

    def test_nonregular_input_is_opened_nonblocking_then_refused(self):
        os.mkfifo(self.output, 0o600)
        self.refused(
            "unsafe-input",
            lambda: engine.inspect(self.output, identities=[self.identity]),
        )

    def test_authenticated_duplicate_ids_and_invalid_tree_refuse_before_target_io(self):
        for alter in (
            lambda p: p["sessions"].append(p["sessions"][0]),
            lambda p: p["sessions"][1]["messages"][0].update(id="msg_root"),
            lambda p: p["sessions"][1]["info"].update(parentID="ses_missing"),
        ):
            if self.output.exists():
                self.output.unlink()
            self.backup()
            self.altered_payload(alter)
            target = Native()
            with self.assertRaises(engine.SessionBackupError):
                self.plan(target)
            self.assertEqual(target.calls, [])

    def test_process_local_warning_and_large_history_above_old_crypto_limit(self):
        native = Native(transcript(text="X" * (crypto.MAX_SMALL + 100)))
        review = engine.backup(
            native.catalog(ownership="process-local"),
            "ses_root",
            self.output,
            recipients=[self.recipient],
        )
        self.assertEqual(review["warning"], tui_sessions.PROCESS_LOCAL_WARNING)
        target = Native()
        catalog, plan = self.plan(target, ownership="process-local")
        result = engine.restore(catalog, plan)
        self.assertEqual(result["warning"], tui_sessions.PROCESS_LOCAL_WARNING)
        self.assertEqual(
            len(target.values[result["created_ids"][0]]["messages"][0]["text"]),
            crypto.MAX_SMALL + 100,
        )
        self.assertEqual(crypto.MAX_SMALL, 4 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
