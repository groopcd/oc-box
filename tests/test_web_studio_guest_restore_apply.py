from copy import deepcopy
from time import monotonic
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from oc_box import session_backups as backups
from oc_box import web_studio_guest_live_history as live
from oc_box import web_studio_guest_prepared_wire as wire
from oc_box import web_studio_guest_restore_apply as restore

from test_session_backups import Native, page, transcript
from test_web_native_pair import native_info
from test_web_studio_guest_restore_delta import (
    DIRECTORY,
    PROJECT,
    _sequence,
    _session,
    _store,
)


_SEAL, _SEQUENCE = b"s" * 16, 7
_SCOPE = ("a" * 32, PROJECT, DIRECTORY)
_IDENTITY = live.startup.NativeIdentity("http://127.0.0.1:14141", 141, "2.4.1")


def _checked_page(rows, query):
    start = int(query.get("cursor", ["0"])[0])
    rows = rows[start : start + 100]
    if not rows:
        return {"data": [], "cursor": {}}
    return page(deepcopy(rows), str(start + len(rows)))


class SyntheticCarrier:
    def __init__(self, reader, writer):
        workspace, project, directory = _SCOPE
        self.plan = backups._imports(
            {
                "source": {"origin": "workspace", "store": workspace, "id": "ses_root"},
                "sessions": [
                    transcript(directory=directory),
                    transcript("ses_child", parent="ses_root", directory=directory),
                ],
            },
            directory,
            set(),
            project_id=project,
        )
        self.ids = [item["info"]["id"] for item in self.plan]
        self.payload = backups._json(self.plan)
        self.header = wire.restore_header(
            _SEAL, _SEQUENCE, self.payload, len(self.plan)
        )
        existing = transcript("ses_old", directory=directory)
        existing["info"]["projectID"] = project
        self.native = Native(existing)
        self.writer = writer
        self.quiet = live._DataVersion(reader)
        self.trace, self.checks = [], []
        self.on_grant = self.on_post = self.on_read = None

    def current(self, identity, quiet, scope, deadline):
        self.checks.append((identity, quiet, scope, deadline))
        if identity is _IDENTITY and quiet is self.quiet and scope == _SCOPE:
            return identity
        return None

    def grant(self, header, ordinal, deadline):
        self.trace.append(("grant", ordinal))
        if self.on_grant is not None:
            return self.on_grant(header, ordinal, deadline)
        return wire.restore_grant(header, ordinal)

    def request(self, method, route, body=None, *, deadline, max_body):
        assert monotonic() < deadline and type(max_body) is int and max_body > 0
        if method == "POST":
            ident = body["info"]["id"]
            self.trace.append(("POST", ident))
            assert route == "/api/experimental/session/import"
            reply = self.native(method, route, body)
            _session(self.writer, ident, parent=body["info"].get("parentID"))
            for seq, message in enumerate(body["messages"], 1):
                self.writer.execute(
                    "INSERT INTO session_message VALUES (?, ?, ?, ?, 1, 1, ?)",
                    (
                        message["id"],
                        ident,
                        message["type"],
                        seq,
                        backups._json(message).decode(),
                    ),
                )
            _sequence(self.writer, ident, len(body["messages"]))
            self.writer.commit()
            return reply if self.on_post is None else self.on_post(ident, reply)
        assert method == "GET" and body is None
        self.trace.append(("GET", route))
        if self.on_read is not None:
            override = self.on_read(route)
            if override is not None:
                return override
        if route == "/api/info":
            return native_info(_IDENTITY.url, _IDENTITY.version, _IDENTITY.pid)
        parsed = urlsplit(route)
        if parsed.path == "/api/session":
            query = parse_qs(parsed.query, keep_blank_values=True)
            if "directory" in query:
                assert query["directory"] == [DIRECTORY]
                assert query["order"] == ["asc"] and query["limit"] == ["100"]
                rows = [
                    item["info"]
                    for item in self.native.values.values()
                    if item["info"]["location"]["directory"] == DIRECTORY
                ]
                return _checked_page(rows, query)
            assert query in (
                {"order": ["asc"], "limit": ["100"]},
                {
                    "order": ["asc"],
                    "limit": ["100"],
                    "project": [PROJECT],
                    "subpath": [""],
                },
            )
        if parsed.path.endswith("/message"):
            query = parse_qs(parsed.query)
            assert query["limit"] == ["100"]
            return _checked_page(
                self.native.values[parsed.path.split("/")[-2]]["messages"], query
            )
        return self.native(method, route)

    def apply(self, **overrides):
        args = {
            "header": self.header,
            "payload": self.payload,
            "seal": _SEAL,
            "sequence": _SEQUENCE,
            "workspace": _SCOPE[0],
            "project": _SCOPE[1],
            "directory": _SCOPE[2],
            "identity": _IDENTITY,
            "original_quiet": self.quiet,
            "source_current": self.current,
            "next_grant": self.grant,
            "request": self.request,
            "deadline": monotonic() + 2,
            **overrides,
        }
        return restore.apply(**args)


class RestoreApplyTests(unittest.TestCase):
    def test_initial_activity_refuses_before_any_import_grant(self):
        for route, data in (
            ("/api/session/active", {"data": {"ses_old": {"type": "busy"}}}),
            ("/api/session/active", {"data": {}, "surplus": True}),
            ("/api/experimental/job", {"data": [{"id": "job_synthetic"}]}),
        ):
            with self.subTest(route=route, data=data), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)
                carrier.on_read = lambda path: data if path == route else None
                self.assertEqual(carrier.apply(), (wire.RestoreOutcome.REFUSED, 0, 0))
                self.assertTrue(all(entry[0] == "GET" for entry in carrier.trace))
                self.assertEqual(carrier.native.mutations(), [])

    def test_existing_and_combined_checked_history_capacity_precede_any_grant(self):
        for case, text_size, byte_limit, request_limit in (
            ("existing bytes", 4096, 4096, 256),
            ("combined bytes", 3000, 4096, 256),
            ("existing requests", 10, 4096, 4),
            ("combined requests", 10, 4096, 10),
        ):
            with (
                self.subTest(case=case),
                _store() as (reader, writer),
                patch.multiple(
                    wire, HISTORY_LIMIT=byte_limit, HISTORY_REQUESTS=request_limit
                ),
            ):
                carrier = SyntheticCarrier(reader, writer)
                existing = carrier.native.values["ses_old"]
                existing["messages"][0]["text"] = "x" * text_size
                before = len(backups._json([[existing["info"]], [existing]]))
                self.assertEqual(before > byte_limit, case == "existing bytes")
                if case == "combined bytes":
                    exports = [
                        {"info": item["info"], "messages": item["messages"]}
                        for item in (existing, *carrier.plan)
                    ]
                    rows = [item["info"] for item in exports]
                    self.assertGreater(len(backups._json([rows, exports])), byte_limit)

                self.assertEqual(carrier.apply(), (wire.RestoreOutcome.REFUSED, 0, 0))
                self.assertTrue(
                    any(
                        route.startswith("/api/session?directory=")
                        for _, route in carrier.trace
                    )
                )
                self.assertEqual(
                    carrier.trace[-1],
                    (
                        "GET",
                        "/api/session/ses_old/message?limit=100&cursor=1"
                        if case == "existing requests"
                        else "/api/experimental/session/ses_old/export",
                    ),
                )
                self.assertTrue(all(method == "GET" for method, _ in carrier.trace))
                self.assertEqual(carrier.native.mutations(), [])

    def test_change_during_checked_export_refuses_before_any_grant(self):
        with _store() as (reader, writer):
            carrier = SyntheticCarrier(reader, writer)
            export_route = "/api/experimental/session/ses_old/export"

            def drift(route):
                if route == export_route:
                    writer.execute("UPDATE unrelated SET counter=1")
                    writer.commit()

            carrier.on_read = drift
            self.assertEqual(carrier.apply(), (wire.RestoreOutcome.REFUSED, 0, 0))
            self.assertEqual(carrier.trace[-1], ("GET", export_route))
            self.assertTrue(all(method == "GET" for method, _ in carrier.trace))
            self.assertEqual(carrier.native.mutations(), [])
            self.assertFalse(reader.in_transaction)

    def test_short_frame_neither_reads_a_grant_nor_returns_a_verified_source(self):
        for target in ("query", "result"):
            for short_by in (1, None):
                with (
                    self.subTest(target=target, short_by=short_by),
                    _store() as (reader, writer),
                ):
                    carrier = SyntheticCarrier(reader, writer)
                    reads, writes = [], []

                    def read_frame(size, _deadline):
                        reads.append(size)
                        if len(reads) == 1:
                            return carrier.payload
                        return wire.restore_grant(carrier.header, len(reads) - 1)

                    def write_frame(frame, _deadline):
                        kind = (
                            "query"
                            if frame.startswith(wire.RESTORE_QUERY)
                            else "result"
                        )
                        writes.append(kind)
                        if kind == target:
                            return 0 if short_by is None else len(frame) - short_by
                        return len(frame)

                    with self.assertRaises(restore.prepared.PreparedProfileError):
                        restore.exchange(
                            carrier.header,
                            seal=_SEAL,
                            sequence=_SEQUENCE,
                            deadline=monotonic() + 2,
                            read_frame=read_frame,
                            write_frame=write_frame,
                            workspace=_SCOPE[0],
                            project=PROJECT,
                            directory=DIRECTORY,
                            identity=_IDENTITY,
                            original_quiet=carrier.quiet,
                            source_current=carrier.current,
                            request=carrier.request,
                        )
                    self.assertEqual(
                        writes,
                        ["query"]
                        if target == "query"
                        else ["query", "query", "result"],
                    )
                    self.assertEqual(len(reads), 1 if target == "query" else 3)
                    self.assertEqual(
                        len(carrier.native.mutations()), 0 if target == "query" else 2
                    )

    def test_exact_native_sequence_on_the_original_reader(self):
        with _store() as (reader, writer):
            carrier = SyntheticCarrier(reader, writer)
            self.assertEqual(carrier.apply(), (wire.RestoreOutcome.FULL, 2, 2))
            root, child = carrier.ids
            self.assertEqual(
                [entry for entry in carrier.trace if entry[0] != "GET"],
                [("grant", 1), ("POST", root), ("grant", 2), ("POST", child)],
            )
            self.assertEqual(
                carrier.trace[:2],
                [("GET", "/api/info"), ("GET", "/api/session?order=asc&limit=100")],
            )
            self.assertEqual(
                carrier.trace[-2:],
                [("GET", "/api/session/active"), ("GET", "/api/experimental/job")],
            )
            # Each transcript is checked after its exact ACK and again after
            # the full raw delta, with a scope-qualified native inventory.
            for ident in carrier.ids:
                self.assertEqual(
                    carrier.trace.count(
                        ("GET", f"/api/experimental/session/{ident}/export")
                    ),
                    2,
                )
            self.assertTrue(carrier.checks)
            self.assertTrue(all(row[1] is carrier.quiet for row in carrier.checks))
            self.assertFalse(reader.in_transaction)

    def test_bad_plan_or_missing_independent_proof_never_calls_native(self):
        with _store() as (reader, writer):
            carrier = SyntheticCarrier(reader, writer)
            noncanonical = b" " + carrier.payload
            media = deepcopy(carrier.plan)
            media[0]["messages"][0]["files"] = [{"mime": "image/png", "data": "eA=="}]
            media = backups._json(media)
            replacements = (
                {"seal": b"t" * 16},
                {"sequence": _SEQUENCE + 1},
                {"payload": carrier.payload + b" "},
                {
                    "payload": noncanonical,
                    "header": wire.restore_header(_SEAL, _SEQUENCE, noncanonical, 2),
                },
                {
                    "payload": media,
                    "header": wire.restore_header(_SEAL, _SEQUENCE, media, 2),
                },
                {"project": "another-project"},
                {"directory": DIRECTORY + "/nested"},
                {"identity": True},
                {"original_quiet": None},
                {"source_current": None},
                {"source_current": lambda *_: True},
                {
                    "source_current": lambda *_: type(_IDENTITY)(
                        _IDENTITY.url, _IDENTITY.pid, _IDENTITY.version
                    )
                },
                {"next_grant": None},
                {"deadline": monotonic() - 1},
            )
            for index, replacement in enumerate(replacements):
                with self.subTest(case=index):
                    self.assertEqual(
                        carrier.apply(**replacement),
                        (wire.RestoreOutcome.REFUSED, 0, 0),
                    )
            self.assertEqual(carrier.trace, [])

    def test_global_native_inventory_and_raw_baseline_both_precede_grants(self):
        for fault in (
            "foreign-collision-on-next-page",
            "inventory-write",
            "wrong-native-pid",
            "raw-collision",
            "stale-quiet",
        ):
            with self.subTest(fault=fault), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)
                if fault == "foreign-collision-on-next-page":
                    foreign = transcript(carrier.ids[0], directory="/foreign")["info"]

                    def extra_page(route):
                        if route == "/api/session?order=asc&limit=100":
                            return page([], "remaining")
                        if route == "/api/session?order=asc&limit=100&cursor=remaining":
                            return page([foreign])

                    carrier.on_read = extra_page
                elif fault == "inventory-write":

                    def write_during_inventory(route):
                        if route == "/api/session?order=asc&limit=100":
                            writer.execute("UPDATE unrelated SET counter=1")
                            writer.commit()

                    carrier.on_read = write_during_inventory
                elif fault == "wrong-native-pid":
                    carrier.on_read = lambda route: (
                        native_info(_IDENTITY.url, _IDENTITY.version, _IDENTITY.pid + 1)
                        if route == "/api/info"
                        else None
                    )
                elif fault == "raw-collision":
                    _session(writer, carrier.ids[0])
                    writer.commit()
                    carrier.quiet = live._DataVersion(reader)
                else:
                    writer.execute("UPDATE unrelated SET counter=1")
                    writer.commit()
                self.assertEqual(carrier.apply(), (wire.RestoreOutcome.REFUSED, 0, 0))
                self.assertTrue(all(method == "GET" for method, _ in carrier.trace))
                if fault == "foreign-collision-on-next-page":
                    self.assertTrue(carrier.trace[-1][1].endswith("cursor=remaining"))

    def test_exact_grant_and_current_gate_are_rechecked_before_dispatch(self):
        for fault in (
            "boolean",
            "missing",
            "other-header",
            "next-ordinal",
            "source-lost",
            "stamp-drift",
        ):
            with self.subTest(fault=fault), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)

                def grant(header, ordinal, _deadline):
                    if fault == "boolean":
                        return True
                    if fault == "missing":
                        return None
                    if fault == "other-header":
                        header = wire.restore_header(
                            b"x" * 16, _SEQUENCE, carrier.payload, 2
                        )
                    if fault == "next-ordinal":
                        ordinal += 1
                    if fault == "stamp-drift":
                        writer.execute("UPDATE unrelated SET counter=1")
                        writer.commit()
                    return wire.restore_grant(header, ordinal)

                def current(*args):
                    if fault == "source-lost" and ("grant", 1) in carrier.trace:
                        return None
                    return carrier.current(*args)

                carrier.on_grant = grant
                self.assertEqual(
                    carrier.apply(source_current=current),
                    (wire.RestoreOutcome.REFUSED, 0, 0),
                )
                self.assertEqual(carrier.trace[-1], ("grant", 1))

    def test_consumed_first_grant_cannot_dispatch_the_next_member(self):
        with _store() as (reader, writer):
            carrier = SyntheticCarrier(reader, writer)
            carrier.on_grant = lambda header, *_: wire.restore_grant(header, 1)
            self.assertEqual(carrier.apply(), (wire.RestoreOutcome.UNCERTAIN, 1, 1))
            self.assertEqual(carrier.trace[-1], ("grant", 2))
            self.assertEqual(len(carrier.native.mutations()), 1)

    def test_lost_reply_keeps_attempted_and_verified_prefix_without_further_reads(self):
        for ordinal in (1, 2):
            with self.subTest(ordinal=ordinal), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)
                lost = carrier.ids[ordinal - 1]

                def lose(ident, reply):
                    if ident == lost:
                        raise TimeoutError("synthetic private transport error")
                    return reply

                carrier.on_post = lose
                self.assertEqual(
                    carrier.apply(),
                    (wire.RestoreOutcome.UNCERTAIN, ordinal, ordinal - 1),
                )
                self.assertEqual(carrier.trace[-1], ("POST", lost))
                self.assertEqual(
                    writer.execute(
                        "SELECT id FROM session_v2 WHERE id=?", (lost,)
                    ).fetchone(),
                    (lost,),
                )

    def test_ack_and_independent_native_readback_are_both_required(self):
        for fault in (
            "no-ack",
            "surplus-ack",
            "wrong-scope-ack",
            "wrong-parent-ack",
            "wrong-get",
        ):
            with self.subTest(fault=fault), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)
                root = carrier.ids[0]

                def ack(_ident, reply):
                    if fault == "no-ack":
                        return None
                    if fault == "surplus-ack":
                        reply["surplus"] = True
                    if fault == "wrong-scope-ack":
                        reply["data"]["location"]["directory"] += "/foreign"
                    if fault == "wrong-parent-ack":
                        reply["data"]["parentID"] = None
                    return reply

                def read(route):
                    if fault == "wrong-get" and route == f"/api/session/{root}":
                        return {
                            "data": {**carrier.plan[0]["info"], "projectID": "wrong"}
                        }

                carrier.on_post, carrier.on_read = ack, read
                self.assertEqual(carrier.apply(), (wire.RestoreOutcome.UNCERTAIN, 1, 0))
                self.assertEqual(
                    carrier.trace[-1][0], "GET" if fault == "wrong-get" else "POST"
                )
                self.assertNotIn(("grant", 2), carrier.trace)

    def test_individual_verification_does_not_replace_final_delta_and_quiet(self):
        for fault in (
            "raw-existing-change",
            "earlier-transcript-change",
            "late-write",
            "active",
            "malformed-quiet",
            "current-lost",
        ):
            with self.subTest(fault=fault), _store() as (reader, writer):
                carrier = SyntheticCarrier(reader, writer)
                root, child = carrier.ids

                def after_post(ident, reply):
                    if ident == child and fault == "raw-existing-change":
                        writer.execute(
                            "UPDATE session_v2 SET path='' WHERE id='ses_old'"
                        )
                        writer.commit()
                    if ident == child and fault == "earlier-transcript-change":
                        carrier.native.values[root]["messages"][0]["text"] = "changed"
                    return reply

                def finish(route):
                    if (
                        route == "/api/session/active"
                        and len(carrier.native.mutations()) == 2
                    ):
                        if fault == "active":
                            return {"data": {root: {"type": "busy"}}}
                        if fault == "malformed-quiet":
                            return {"data": {}, "surplus": True}
                        if fault == "late-write":
                            writer.execute("UPDATE unrelated SET counter=1")
                            writer.commit()

                def current(*args):
                    if (
                        fault == "current-lost"
                        and len(carrier.native.mutations()) == 2
                        and carrier.trace[-1:] == [("GET", "/api/experimental/job")]
                    ):
                        return None
                    return carrier.current(*args)

                carrier.on_post, carrier.on_read = after_post, finish
                self.assertEqual(
                    carrier.apply(source_current=current),
                    (wire.RestoreOutcome.UNCERTAIN, 2, 2),
                )
                self.assertEqual(len(carrier.native.mutations()), 2)
                self.assertFalse(reader.in_transaction)
