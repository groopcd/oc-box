"""Private restore framing on synthetic owned pipes, with no native writes."""

import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
import select
import subprocess
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import oc_box as box
from oc_box import session_backups, studio_session_provenance as provenance
from oc_box import web_manager_foreground as foreground
from oc_box import web_studio_guest_prepared_carrier as carrier
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_wire as wire
from oc_box import web_studio_guest_restore_apply as restore
from oc_box import web_studio_guest_resident_carrier as resident
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner
from test_web_studio_guest_restore_apply import SyntheticCarrier, _IDENTITY, _SCOPE
from test_web_studio_guest_restore_delta import _store


_WORKSPACE, _PROJECT, _CWD = _SCOPE
_PATH = Path("/synthetic/workspace.json")


def _read(fd, size):
    deadline = monotonic() + 3
    result = bytearray()
    while len(result) < size:
        readable, _, _ = select.select([fd], [], [], max(0, deadline - monotonic()))
        if not readable:
            raise TimeoutError("The synthetic peer did not receive its frame.")
        chunk = os.read(fd, size - len(result))
        if not chunk:
            raise EOFError("The synthetic peer pipe closed.")
        result.extend(chunk)
    return bytes(result)


def _prepared_input(*, two=False):
    root = "ses_source"
    payload = {
        "source": {"origin": "workspace", "store": _WORKSPACE, "id": root},
        "sessions": [
            {
                "info": {
                    "id": root,
                    "time": {"created": 1, "updated": 2},
                },
                "messages": [
                    {
                        "id": "msg_source",
                        "type": "user",
                        "time": {"created": 1},
                        "text": "Synthetic approved history",
                    }
                ],
            }
        ],
    }
    members = [(root, None, _PROJECT, _CWD, None, None)]
    if two:
        child = "ses_source_child"
        payload["sessions"].append(
            {
                "info": {
                    "id": child,
                    "parentID": root,
                    "time": {"created": 3, "updated": 4},
                },
                "messages": [],
            }
        )
        members.append((child, root, _PROJECT, _CWD, None, None))
    imports = session_backups._imports(payload, _CWD, set(), project_id=_PROJECT)
    source = provenance.checked_source(_WORKSPACE, root, tuple(members), subpath="")
    return (
        provenance.RestoreInput(source, session_backups._json(imports), len(imports)),
        tuple(row["info"]["id"] for row in imports),
    )


class RestoreExchangeTests(unittest.TestCase):
    def test_prepared_projection_checks_requests_without_desktop_or_other_mutators(
        self,
    ):
        source = resident._source_payload(prepared=True)
        parts = ast.parse(source).body
        modules = ast.literal_eval(parts[0].value)
        prepared_input, _ = _prepared_input()
        _, payload = prepared_input.take(seal=b"s" * 16, sequence=4)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                """
import json, sys
from types import ModuleType
modules, payload, scope = json.load(sys.stdin)
for name, text in modules:
    module = ModuleType(name)
    sys.modules[name] = module
    exec(compile(text, "<projected>", "exec"), module.__dict__)
import session_backups as backups
import tui_sessions as sessions
import web_studio_guest_restore_apply as restore
assert callable(restore.exchange)
assert not hasattr(backups, "restore")
assert not hasattr(backups, "_load")
assert not hasattr(sessions, "SessionCatalog")
rows = backups._decode_studio_root_requests(
    payload.encode("ascii"), member_count=1, **scope
)
info = rows[0]["info"]
def read(method, route):
    assert method == "GET"
    if route.startswith("/api/session?"):
        assert "&project=" + scope["project"] + "&subpath=" in route
        return {"data": [info], "cursor": {"next": None}}
    if route.endswith("/export"):
        return {"data": {"info": info, "messages": rows[0]["messages"]}}
    if "/message" in route:
        return {"data": rows[0]["messages"], "cursor": {"next": None}}
    assert route == "/api/session/" + info["id"]
    return {"data": info}
backups._verify_studio_root_imports(read, rows)
""",
            ],
            input=session_backups._json(
                [
                    list(modules.items()),
                    payload.decode("ascii"),
                    {"workspace": _WORKSPACE, "project": _PROJECT, "directory": _CWD},
                ]
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_exact_approval_single_exchange_and_uncertain_grants(self):
        complete_restore = (
            None,
            "changed-after-report",
            "wrong-snapshot-frame",
            "missing-snapshot-end",
            "foreign-history",
            "stop-before-snapshot",
            "stop-during-decode",
        )
        for fault in (
            *complete_restore,
            "wrong-ordinal",
            "stop",
            "lost-reply",
            "false-refusal",
            "native-lost",
            "expired-review",
            "premature-query",
            "second-not-attempted",
        ):
            with self.subTest(fault=fault), ExitStack() as stack:
                approval, requested = _prepared_input(
                    two=fault == "second-not-attempted"
                )
                ident = requested[0]
                identity = SimpleNamespace(workspace_id=_WORKSPACE)
                in_read, in_write = os.pipe()
                to_peer, sender = (
                    stack.enter_context(os.fdopen(in_read, "rb")),
                    stack.enter_context(os.fdopen(in_write, "wb")),
                )
                out_read, out_write = os.pipe()
                receiver, from_peer = (
                    stack.enter_context(os.fdopen(out_read, "rb")),
                    stack.enter_context(os.fdopen(out_write, "wb")),
                )
                os.set_blocking(sender.fileno(), False)
                os.set_blocking(receiver.fileno(), False)
                polled = select.poll()
                polled.register(receiver.fileno(), select.POLLIN)
                custody = object.__new__(carrier.Custody)
                custody._tx = (sender.fileno(),)
                custody._rx = (receiver.fileno(),)
                custody._readable = polled
                custody._seal = b"s" * 16
                custody._sequence = 3
                custody._ready = SimpleNamespace(identity=identity)
                custody._result = custody._checked = None
                custody._history_attempted = False
                custody._restore_review = None
                custody._restore_attempted = False
                custody._retirement_attempted = False
                custody._held = SimpleNamespace(
                    _scope=SimpleNamespace(cwd=_CWD),
                    _owner=SimpleNamespace(
                        _path=_PATH,
                        _box=box,
                        _proof=SimpleNamespace(
                            data={
                                "project": "/synthetic/host",
                                "container_project": _CWD,
                            }
                        ),
                    ),
                )
                custody._on_owner_thread = lambda: True
                custody._check_handles = custody._check_outer = lambda _deadline: None
                custody._wait = lambda *, peek: None
                holding = []
                final_rows = []
                final_frames = []
                stop_published = False
                reading_snapshot = False

                def check_live(candidate, *, deadline):
                    self.assertIs(candidate, identity)
                    self.assertGreater(deadline, monotonic())
                    if stop_published:
                        raise prepared.PreparedProfileError()

                custody._run = SimpleNamespace(
                    check_live_borrow=check_live, _identity=identity
                )
                owner = HeldResidentOwner(
                    custody._ready,
                    custody._run,
                    custody,
                    SimpleNamespace(_path=_PATH, _baseline="opaque-stop"),
                )
                launch = foreground._ForegroundLaunch(
                    owner, identity, (), settings=True
                )
                launch.outcome = foreground.Outcome.CLOSED

                @contextmanager
                def admission(path, *, timeout):
                    self.assertEqual(path, _PATH)
                    self.assertGreater(timeout, 0)
                    holding.append("admission")
                    yield

                @contextmanager
                def retirement_gate(path, *, timeout):
                    nonlocal stop_published
                    self.assertEqual(path, _PATH)
                    self.assertGreater(timeout, 0)
                    if reading_snapshot:
                        holding.append("snapshot-publication")
                        stop_published = fault == "stop-before-snapshot"
                    else:
                        self.assertEqual(holding[-1], "admission")
                        holding.append("stop-publication")
                        stop_published = fault == "stop"
                    yield

                decode = custody.decode_restored_history

                def decode_snapshot(*args):
                    nonlocal stop_published
                    checked = decode(*args)
                    if fault == "stop-during-decode":
                        self.assertIsNotNone(checked)
                        stop_published = True
                    return checked

                polling_writable, query_pending = Event(), Event()
                old_poll = carrier.host.retirement._poll

                def poll(poller, until):
                    if fault == "premature-query" and poller is not polled:
                        polling_writable.set()
                        self.assertTrue(query_pending.wait(3))
                    return old_poll(poller, until)

                def peer():
                    header = _read(to_peer.fileno(), wire.RESTORE_HEADER_SIZE)
                    if fault == "premature-query":
                        self.assertTrue(polling_writable.wait(3))
                        os.write(from_peer.fileno(), wire.restore_query(header, 1))
                        query_pending.set()
                        return
                    if fault in complete_restore or fault == "native-lost":
                        with _store() as (reader, writer):
                            native = SyntheticCarrier(reader, writer)
                            if fault == "native-lost":

                                def lost_ack(*_args):
                                    raise OSError(
                                        "Synthetic native acknowledgment loss."
                                    )

                                native.on_post = lost_ack
                            result = restore.exchange(
                                header,
                                seal=custody._seal,
                                sequence=4,
                                deadline=deadline,
                                read_frame=lambda size, _: _read(
                                    to_peer.fileno(), size
                                ),
                                write_frame=lambda data, _: os.write(
                                    from_peer.fileno(), data
                                ),
                                workspace=_WORKSPACE,
                                project=_PROJECT,
                                directory=_CWD,
                                identity=_IDENTITY,
                                original_quiet=native.quiet,
                                source_current=native.current,
                                request=native.request,
                            )
                            self.assertEqual(
                                result.report,
                                (wire.RestoreOutcome.UNCERTAIN, 1, 0)
                                if fault == "native-lost"
                                else (wire.RestoreOutcome.FULL, 1, 1),
                            )
                            self.assertEqual(
                                [row for row in native.trace if row[0] == "POST"],
                                [("POST", ident)],
                            )
                            verified_source = result.verified_source
                            if fault == "native-lost":
                                self.assertIsNone(verified_source)
                                return
                            if fault == "stop-before-snapshot":
                                return
                            request = _read(
                                to_peer.fileno(), wire.RESTORE_SNAPSHOT_SIZE
                            )
                            self.assertEqual(
                                request, wire.restore_snapshot_request(header)
                            )
                            if fault == "changed-after-report":
                                writer.execute("UPDATE unrelated SET counter=1")
                                writer.commit()
                                with self.assertRaises(restore.delta.RestoreDeltaError):
                                    verified_source.take(
                                        _IDENTITY, native.quiet, deadline
                                    )
                                from_peer.close()
                            else:
                                with self.assertRaises(prepared.PreparedProfileError):
                                    verified_source.take(
                                        object(), native.quiet, deadline
                                    )

                                def observed(
                                    candidate,
                                    quiet,
                                    witness,
                                    *,
                                    fenced,
                                    deadline,
                                    during,
                                ):
                                    self.assertIs(candidate, _IDENTITY)
                                    self.assertIs(quiet, native.quiet)
                                    self.assertIs(witness._db, reader)
                                    self.assertIs(
                                        fenced(candidate, deadline), candidate
                                    )
                                    witness.check_verified(candidate, quiet, deadline)

                                    def read(method, route, **kwargs):
                                        self.assertEqual(method, "GET")
                                        if route.startswith("/api/session?directory="):
                                            return {
                                                "data": [
                                                    row["info"]
                                                    for row in native.native.values.values()
                                                ],
                                                "cursor": {"next": None},
                                            }
                                        return native.request(method, route, **kwargs)

                                    during(read)
                                    witness.check_verified(candidate, quiet, deadline)
                                    return candidate

                                with patch.object(
                                    restore.live,
                                    "observe_restored_quiet",
                                    side_effect=observed,
                                ):
                                    frame, payload = restore.collect_restored_history(
                                        result,
                                        _IDENTITY,
                                        native.quiet,
                                        fenced=lambda candidate, _: candidate,
                                        deadline=deadline,
                                    )
                                if fault == "wrong-snapshot-frame":
                                    frame = frame[:-1] + bytes((frame[-1] ^ 1,))
                                elif fault == "foreign-history":
                                    inventory, exports = carrier.host.named_native_json(
                                        payload
                                    )
                                    info = {
                                        **inventory[0],
                                        "id": "ses_foreign",
                                        "location": {"directory": "/synthetic/other"},
                                    }
                                    payload = session_backups._json(
                                        [
                                            inventory + [info],
                                            exports + [{"info": info, "messages": []}],
                                        ]
                                    )
                                    frame = wire.restore_checked_frame(header, payload)
                                final_frames.append((frame, payload))
                                if fault == "missing-snapshot-end":
                                    os.write(from_peer.fileno(), frame + payload)
                                    from_peer.close()
                                else:
                                    end = wire.restore_checked_end(frame, header)
                                    os.write(from_peer.fileno(), frame + payload + end)
                                with self.assertRaises(prepared.PreparedProfileError):
                                    verified_source.take(
                                        _IDENTITY, native.quiet, deadline
                                    )
                                final_rows.append(deepcopy(native.native.values[ident]))
                        return
                    size, _, count = wire.parse_restore_header(header, custody._seal, 4)
                    self.assertEqual(count, len(requested))
                    body = wire.verify_restore_payload(
                        header, _read(to_peer.fileno(), size)
                    )
                    self.assertEqual(
                        session_backups._decode(body)[0]["info"]["id"], ident
                    )
                    if fault == "wrong-ordinal":
                        query = wire.restore_query(header, 1)[:-1] + b"\x02"
                        os.write(from_peer.fileno(), query)
                        return
                    os.write(from_peer.fileno(), wire.restore_query(header, 1))
                    if fault == "stop":
                        return
                    grant = _read(to_peer.fileno(), wire.RESTORE_GRANT_SIZE)
                    self.assertEqual(wire.parse_restore_grant(grant, header, 1), 1)
                    if fault == "lost-reply":
                        from_peer.close()
                        return
                    if fault == "second-not-attempted":
                        os.write(from_peer.fileno(), wire.restore_query(header, 2))
                        second = _read(to_peer.fileno(), wire.RESTORE_GRANT_SIZE)
                        self.assertEqual(wire.parse_restore_grant(second, header, 2), 2)
                        os.write(
                            from_peer.fileno(),
                            wire.restore_result(
                                header, wire.RestoreOutcome.UNCERTAIN, 1, 1
                            ),
                        )
                        return
                    os.write(
                        from_peer.fileno(),
                        wire.restore_result(header, wire.RestoreOutcome.REFUSED, 0, 0),
                    )

                with (
                    patch.object(
                        launch, "_resident_workers_drained", return_value=True
                    ),
                    patch.object(
                        launch, "_resident_work_fenced", return_value=identity
                    ),
                    patch.object(
                        carrier.workspace_control, "unchanged", return_value=True
                    ),
                    patch.object(
                        carrier.workspace_control, "admission", side_effect=admission
                    ),
                    patch.object(
                        carrier.workspace_control,
                        "retirement_gate",
                        side_effect=retirement_gate,
                    ),
                    patch.object(carrier.host.retirement, "_poll", side_effect=poll),
                    patch.object(foreground._Terminal, "discard_typeahead"),
                    patch.object(foreground._Terminal, "write") as review_output,
                    patch.object(
                        foreground._Terminal, "line", return_value=b"RESTORE SESSIONS\n"
                    ),
                    patch.object(foreground._Terminal, "check"),
                ):
                    deadline = monotonic() + 4
                    review = launch.review_resident_restore(
                        foreground._Terminal(-1), approval, deadline=deadline
                    )
                    self.assertIsNotNone(review)
                    self.assertIn("RESTORE SESSIONS", review_output.call_args.args[0])
                    self.assertIsNone(
                        launch.review_resident_restore(
                            foreground._Terminal(-1), approval, deadline=deadline
                        )
                    )
                    self.assertIsNone(
                        launch.checked_resident_history(deadline=deadline)
                    )
                    self.assertIsNone(
                        custody.checked_history(
                            deadline=deadline, current=launch._resident_work_fenced
                        )
                    )
                    self.assertFalse(custody._history_attempted)
                    self.assertFalse(select.select([to_peer], [], [], 0)[0])
                    self.assertIsNone(
                        custody.exchange_restore(
                            replace(review, deadline=0), deadline=deadline
                        )
                    )
                    self.assertTrue(approval.pending())
                    if fault == "expired-review":
                        with patch.object(carrier, "monotonic", return_value=deadline):
                            self.assertIsNone(
                                custody.exchange_restore(review, deadline=deadline)
                            )
                        self.assertFalse(select.select([to_peer], [], [], 0)[0])
                        with self.assertRaises(session_backups.SessionBackupError):
                            approval.take(seal=custody._seal, sequence=4)
                        continue
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        waiter = pool.submit(peer)
                        result = custody.exchange_restore(review, deadline=deadline)
                        self.assertIsNone(
                            custody.read_restored_history(
                                replace(result), deadline=deadline
                            )
                        )
                        self.assertFalse(custody._history_attempted)
                        reading_snapshot = True
                        with patch.object(
                            custody,
                            "decode_restored_history",
                            side_effect=decode_snapshot,
                        ):
                            checked = custody.read_restored_history(
                                result, deadline=deadline
                            )
                        waiter.result(timeout=3)
                    self.assertIs(result.identity, identity)
                    self.assertEqual(result.requested, requested)
                    no_grants = ("wrong-ordinal", "stop", "premature-query")
                    self.assertEqual(
                        result.possibly_sent,
                        () if fault in no_grants else requested,
                    )
                    self.assertIs(
                        result.outcome,
                        wire.RestoreOutcome.FULL
                        if fault in complete_restore
                        else {
                            "native-lost": wire.RestoreOutcome.UNCERTAIN,
                            "second-not-attempted": wire.RestoreOutcome.UNCERTAIN,
                        }.get(fault),
                    )
                    self.assertEqual(
                        result.reported_verified,
                        (ident,)
                        if fault in complete_restore or fault == "second-not-attempted"
                        else (),
                    )
                    if fault is None:
                        self.check_final_contents(
                            custody, result, identity, final_rows[0]
                        )
                        frame, payload = final_frames[0]
                        self.assertIsNotNone(checked)
                        self.assertIs(checked.identity, identity)
                        self.assertIsNone(custody._checked)
                        self.assertIsNone(
                            custody.decode_restored_history(
                                result, frame, payload + b" "
                            )
                        )
                        inventory, exports = checked.unpack()
                        for item in exports:
                            if item["info"]["id"] == ident:
                                item["messages"][0]["text"] = (
                                    "Unapproved substitute history"
                                )
                        changed = session_backups._json([inventory, exports])
                        # Even a new matching frame cannot attest a substitute.
                        self.assertIsNone(
                            custody.decode_restored_history(
                                result,
                                wire.restore_checked_frame(result.header, changed),
                                changed,
                            )
                        )
                    else:
                        self.assertIsNone(checked)
                        self.assertFalse(
                            custody.verify_restored_history(
                                result, carrier.CheckedHistory(identity, b"[[],[]]")
                            )
                        )
                    self.assertIsNone(
                        custody.read_restored_history(result, deadline=deadline)
                    )
                    self.assertFalse(select.select([to_peer], [], [], 0)[0])
                    self.assertEqual(
                        holding,
                        ["admission", "stop-publication"]
                        * (
                            0
                            if fault in ("wrong-ordinal", "premature-query")
                            else len(requested)
                        )
                        + (
                            ["snapshot-publication"]
                            if fault in complete_restore
                            else []
                        ),
                    )
                    self.assertIsNone(
                        custody.exchange_restore(review, deadline=deadline)
                    )
                    self.assertIsNone(
                        custody.checked_history(
                            deadline=deadline, current=launch._resident_work_fenced
                        )
                    )

    def check_final_contents(self, custody, exchange, identity, exported):
        def proof(rows, exports, source=identity):
            return carrier.CheckedHistory(
                source, session_backups._json([rows, exports])
            )

        # Native stamps the import time, so `updated` is intentionally excluded.
        exported["info"]["time"]["updated"] += 10
        info = deepcopy(exported["info"])
        checked = proof([info], [exported])
        self.assertTrue(custody.verify_restored_history(exchange, checked))
        existing = {**info, "id": "ses_preexisting"}
        existing_export = {"info": existing, "messages": []}
        retained = proof([info, existing], [exported, existing_export])
        self.assertTrue(custody.verify_restored_history(exchange, retained))
        wrong_scope = {**existing, "location": {"directory": "/synthetic/other"}}
        for invalid in ({"info": wrong_scope, "messages": []}, {"info": existing}):
            self.assertFalse(
                custody.verify_restored_history(
                    exchange, proof([info, existing], [exported, invalid])
                )
            )
        with patch.dict(
            custody._held._owner._proof.data, {"container_project": "/synthetic/other"}
        ):
            self.assertFalse(custody.verify_restored_history(exchange, retained))
        self.assertFalse(custody.verify_restored_history(replace(exchange), checked))
        self.assertFalse(
            custody.verify_restored_history(
                exchange, proof([info], [exported], SimpleNamespace(**vars(identity)))
            )
        )
        self.assertFalse(custody.verify_restored_history(exchange, proof([], [])))
        self.assertFalse(
            custody.verify_restored_history(
                exchange, proof([info, info], [exported, exported])
            )
        )
        for field, altered in (
            ("projectID", "another-project"),
            ("permissions", [{"effect": "allow"}]),
            ("parentID", "ses_foreign"),
            ("agent", "unexpected"),
        ):
            with self.subTest(field=field):
                changed = {**info, field: altered}
                self.assertFalse(
                    custody.verify_restored_history(
                        exchange, proof([changed], [exported])
                    )
                )
                self.assertFalse(
                    custody.verify_restored_history(
                        exchange, proof([info], [{**exported, "info": changed}])
                    )
                )
        changed = deepcopy(exported)
        changed["messages"][0]["text"] = "Unapproved substitute history"
        self.assertFalse(
            custody.verify_restored_history(exchange, proof([info], [changed]))
        )
