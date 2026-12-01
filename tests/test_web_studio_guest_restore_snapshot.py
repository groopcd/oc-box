"""The unserved restored-history boundary on original synthetic guest pipes."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
import json
import os
import select
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_prepared_wire as wire
from oc_box import web_studio_guest_resident_authority as authority
from oc_box import web_studio_guest_restore_apply as restore
from test_web_studio_guest_live_history import _source
from test_web_studio_guest_restore_delta import DIRECTORY


class SnapshotPeer:
    def __init__(self, stack, source):
        guest_rx, self.host_tx = os.pipe()
        self.host_rx, guest_tx = os.pipe()
        stack.callback(os.close, self.host_tx)
        stack.callback(os.close, self.host_rx)
        guest_reader = stack.enter_context(os.fdopen(guest_rx, "rb", buffering=0))
        guest_writer = stack.enter_context(os.fdopen(guest_tx, "wb", buffering=0))
        self.authority = prepared.GuestAuthority(guest_reader, guest_writer)
        self.source = source
        self.identity = self.authority._identity = source.identity
        self.seal = self.authority._seal = b"s" * 16
        self.authority._sequence = 3
        scope = prepared.PreparedScope((), self.seal, DIRECTORY, "/example/home", None)
        self.owner = supervisor._Supervisor(self.authority, scope)
        self.owner._restore_observed = True
        stack.callback(self.owner._history_pins.close)
        guest_entry = supervisor._PreparedEntry(self.owner, source.endpoint["password"])
        guest_entry._startup = SimpleNamespace(identity=self.identity)
        guest_entry._rx, guest_entry._tx = self.authority._rx, self.authority._tx
        guest_entry._pipes = self.authority._poller
        guest_entry.verified = True
        self.owner.entry = self.authority._held = guest_entry

        payload = b"synthetic opaque restore body"
        self.header = wire.restore_header(self.seal, 4, payload, 2)
        self.request = wire.restore_snapshot_request(self.header)
        witness = source.accepted(source.quiet)
        verified = restore._VerifiedSource(self.identity, source.quiet, witness)

        def accepted(*_, retain_verified, **__):
            retain_verified(verified)
            return (wire.RestoreOutcome.FULL, 2, 2)

        self.send(payload)
        with patch.object(restore, "apply", side_effect=accepted):
            self.result = restore.exchange(
                self.header,
                seal=self.seal,
                sequence=4,
                deadline=monotonic() + 2,
                read_frame=self.authority._read,
                write_frame=lambda data, _: os.write(guest_tx, data),
                directory=DIRECTORY,
            )
        self.report = self.output()

    def send(self, data):
        if os.write(self.host_tx, data) != len(data):
            raise AssertionError("Incomplete fixture input.")

    def output(self):
        if not select.select([self.host_rx], [], [], 0)[0]:
            return b""
        return os.read(self.host_rx, 8192)

    def snapshot(self, *, result=None, deadline=None):
        def fenced(candidate, until):
            # The positive source callback is only usable on a drained pipe.
            if self.authority._events(until):
                raise AssertionError("Source check while a frame was pending.")
            return self.source.config_pins(candidate, until)

        return self.owner._checked_restored_history(
            self.result if result is None else result,
            self.identity,
            self.source.quiet,
            fenced=fenced,
            deadline=monotonic() + 2 if deadline is None else deadline,
        )


@contextmanager
def _peer():
    with _source() as source, ExitStack() as stack:
        yield SnapshotPeer(stack, source)


class RestoreSnapshotTests(unittest.TestCase):
    def test_one_exact_batch_checked_reply_with_no_ordinary_authority_transition(self):
        with _peer() as peer:
            self.assertEqual(
                wire.parse_restore_result(peer.report, peer.header),
                (wire.RestoreOutcome.FULL, 2, 2),
            )
            peer.send(peer.request)
            write, chunks = os.write, []

            def short_body_write(fd, data):
                if fd == peer.authority._tx[0] and type(data) is memoryview:
                    data = data[:256]
                    chunks.append(len(data))
                return write(fd, data)

            with patch.object(supervisor.os, "write", side_effect=short_body_write):
                peer.snapshot()
            self.assertGreater(len(chunks), 1)
            reply = peer.output()
            frame = reply[: wire.RESTORE_CHECKED_SIZE]
            body = reply[wire.RESTORE_CHECKED_SIZE : -wire.RESTORE_CHECKED_END_SIZE]
            end = reply[-wire.RESTORE_CHECKED_END_SIZE :]
            self.assertEqual(frame, wire.restore_checked_frame(peer.header, body))
            self.assertEqual(end, wire.restore_checked_end(frame, peer.header))
            inventory, exports = json.loads(body)
            self.assertEqual(exports, list(peer.source.native.values.values()))
            self.assertEqual(inventory, [row["info"] for row in exports])
            self.assertIsNone(peer.result.verified_source._witness)
            self.assertIsNone(peer.owner._history_witness)
            self.assertFalse(peer.owner._final_ready)
            self.assertEqual(peer.authority._sequence, 3)

            routes = list(peer.source.routes)
            peer.send(peer.request)
            with self.assertRaises(prepared.PreparedProfileError):
                peer.snapshot()
            self.assertEqual(peer.source.routes, routes)
            self.assertEqual(peer.output(), b"")
            self.assertTrue(peer.authority._events(monotonic() + 1))

    def test_wrong_batch_ordinary_settle_and_surplus_refuse_without_retry(self):
        for fault, error in (
            ("wrong batch", prepared.PreparedProfileError),
            ("ordinary settle", TimeoutError),
            ("surplus", authority.AuthorityError),
        ):
            with self.subTest(fault=fault), _peer() as peer:
                if fault == "wrong batch":
                    other = wire.restore_header(peer.seal, 4, b"other batch", 2)
                    request = wire.restore_snapshot_request(other)
                elif fault == "ordinary settle":
                    request = wire.SETTLE + peer.seal
                else:
                    request = peer.request * 2
                peer.send(request)
                budget = 0.1 if fault == "ordinary settle" else 1
                with self.assertRaises(error):
                    peer.snapshot(deadline=monotonic() + budget)
                self.assertEqual(peer.source.routes, [])
                self.assertIsNotNone(peer.result.verified_source._witness)
                self.assertEqual(peer.output(), b"")
                peer.send(peer.request)
                with self.assertRaises(prepared.PreparedProfileError):
                    peer.snapshot()
                self.assertEqual(peer.output(), b"")

    def test_local_result_must_match_the_original_full_exchange(self):
        with _peer() as peer:
            peer.send(peer.request)
            for result in (
                replace(peer.result, report=(wire.RestoreOutcome.UNCERTAIN, 2, 2)),
                replace(peer.result, report=(wire.RestoreOutcome.FULL, 1, 1)),
                replace(peer.result, directory=DIRECTORY + "/nested"),
                replace(
                    peer.result, header=wire.restore_header(peer.seal, 3, b"old", 2)
                ),
            ):
                with (
                    self.subTest(result=result),
                    self.assertRaises(prepared.PreparedProfileError),
                ):
                    peer.snapshot(result=result)
            self.assertTrue(peer.authority._events(monotonic() + 1))
            self.assertEqual(peer.source.routes, [])
            self.assertEqual(peer.output(), b"")

    def test_substitute_authority_pipe_refuses_before_reading_the_request(self):
        with _peer() as peer, ExitStack() as stack:
            peer.send(peer.request)
            substitute, writer = os.pipe()
            stack.callback(os.close, writer)
            pipe = stack.enter_context(os.fdopen(substitute, "rb", buffering=0))
            with (
                patch.object(peer.authority, "_source", pipe),
                self.assertRaises(authority.AuthorityError),
            ):
                peer.snapshot()
            self.assertTrue(peer.authority._events(monotonic() + 1))
            with self.assertRaises(prepared.PreparedProfileError):
                peer.snapshot()
            self.assertEqual(peer.source.routes, [])
            self.assertEqual(peer.output(), b"")

    def test_pre_or_post_collection_loss_refuses_without_disclosing_a_frame(self):
        for fault in (
            "source before collection",
            "source after collection",
            "authority after collection",
        ):
            with self.subTest(fault=fault), _peer() as peer:
                peer.send(peer.request)
                if fault == "source before collection":
                    peer.source.config.write_bytes(b"changed")
                original_collect = restore.collect_restored_history

                def collect(*args, **kwargs):
                    result = original_collect(*args, **kwargs)
                    if fault == "source after collection":
                        peer.source.writer.execute("UPDATE unrelated SET counter=1")
                        peer.source.writer.commit()
                    else:
                        peer.authority._interrupted = True
                    return result

                with patch.object(
                    restore, "collect_restored_history", side_effect=collect
                ) as collector:
                    with self.assertRaises(ValueError):
                        peer.snapshot()
                if fault == "source before collection":
                    collector.assert_not_called()
                    self.assertEqual(peer.source.routes, [])
                else:
                    collector.assert_called_once()
                    self.assertTrue(peer.source.routes)
                self.assertEqual(peer.output(), b"")

    def test_scope_loss_after_header_prevents_body_and_replay(self):
        with _peer() as peer:
            peer.send(peer.request)
            write = os.write

            def lose_scope(fd, data):
                sent = write(fd, data)
                if fd == peer.authority._tx[0] and type(data) is bytes:
                    self.assertTrue(data.startswith(wire.RESTORE_CHECKED))
                    peer.source.config.write_bytes(b"changed")
                return sent

            with patch.object(supervisor.os, "write", side_effect=lose_scope):
                with self.assertRaises(prepared.PreparedProfileError):
                    peer.snapshot()
            header_only = peer.output()
            self.assertEqual(len(header_only), wire.RESTORE_CHECKED_SIZE)
            self.assertGreater(wire.restore_checked_size(header_only, peer.header), 0)
            peer.source.config.write_bytes(b"synthetic config")
            peer.send(peer.request)
            with self.assertRaises(prepared.PreparedProfileError):
                peer.snapshot()
            self.assertEqual(peer.output(), b"")

    def test_scope_loss_after_the_body_prevents_completion(self):
        with _peer() as peer:
            peer.send(peer.request)
            write_body = supervisor._write_history_body

            def lose_scope(*args, **kwargs):
                write_body(*args, **kwargs)
                peer.source.config.write_bytes(b"changed")

            with (
                patch.object(supervisor, "_write_history_body", side_effect=lose_scope),
                self.assertRaises(prepared.PreparedProfileError),
            ):
                peer.snapshot()
            reply = peer.output()
            frame = reply[: wire.RESTORE_CHECKED_SIZE]
            body = reply[wire.RESTORE_CHECKED_SIZE :]
            self.assertEqual(frame, wire.restore_checked_frame(peer.header, body))
