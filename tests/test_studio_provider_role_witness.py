"""Role-provider wire assertions using only in-memory fixture doubles."""

from hashlib import sha256
import json
from threading import current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import studio_guest_provider_driver as driver
from tools.studio_installed_fixture import provider_role_child as child
from tools.studio_installed_fixture import provider_role_pipe as parent
from tools.studio_installed_fixture import provider_role_wire as wire
from tools.studio_installed_fixture.provider_receipts import (
    ProviderEvidenceRefused,
    RequestPlan,
)


_ORIGINAL = wire.profile("primary_original_open_code")
_REPEAT = wire.profile("repeat")


class _MemoryPeer:
    def __init__(self, value, *, fail_write=False):
        body = json.dumps(value).encode("ascii")
        self.pending = (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{wire.legacy.GUEST_PORT}\r\n"
            f"Authorization: Bearer {wire.legacy._KEY}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        self.fail_write = fail_write
        self.response = None

    def recv(self, size):
        size = min(size, 23)
        block, self.pending = self.pending[:size], self.pending[size:]
        return block

    def settimeout(self, _seconds):
        pass

    def sendall(self, response):
        if self.fail_write:
            raise OSError("synthetic write failure")
        self.response = response


def _request(rows):
    return {
        "model": wire.legacy.MODEL,
        "stream": True,
        "messages": [{"role": role, "content": text} for role, text in rows],
    }


class ChildCases(unittest.TestCase):
    def test_only_fixed_roles_and_exact_retained_messages(self):
        with self.assertRaises(wire.RoleWireRefused):
            wire.profile("primary")
        for scope in (_ORIGINAL, _REPEAT):
            with self.subTest(role=scope.role):
                peer = _MemoryPeer(_request(scope.transcript))
                request_digest, reply_digest = child._answer(
                    peer, scope, monotonic() + 2
                )
                expected = wire.projection_digest(
                    scope.role, scope.root, scope.transcript
                )
                self.assertEqual(request_digest, expected)
                _, payload = peer.response.split(b"\r\n\r\n", 1)
                chunk = json.loads(payload.splitlines()[0].removeprefix(b"data: "))
                written = chunk["choices"][0]["delta"]["content"].encode("utf-8")
                self.assertEqual(written, scope.reply.encode("utf-8"))
                self.assertEqual(reply_digest, sha256(written).hexdigest())
                self.assertTrue(payload.endswith(b"data: [DONE]\n\n"))

    def test_wrong_prior_assistant_or_failed_reply_cannot_produce_a_digest(self):
        for scope in (_ORIGINAL, _REPEAT):
            values = list(scope.transcript)
            values[2] = ("assistant", "Synthetic different retained reply.")
            mismatch = _MemoryPeer(_request(values))
            with self.subTest(role=scope.role), self.assertRaises(wire.RoleWireRefused):
                child._answer(mismatch, scope, monotonic() + 2)
            self.assertIsNone(mismatch.response)
            failed = _MemoryPeer(_request(scope.transcript), fail_write=True)
            with self.assertRaises(OSError):
                child._answer(failed, scope, monotonic() + 2)
            self.assertIsNone(failed.response)

    def test_finish_requires_one_completed_request_and_control_eof(self):
        for schedule, commands, second, complete in (
            (("control",), (b"FINISH\n",), False, False),
            (("peer", "control", "control"), (b"FINISH\n", b""), False, True),
            (("peer", "control", "control"), (b"FINISH\n", b""), True, False),
            (("peer", "control"), (b"FINISH\nx",), False, False),
        ):
            with self.subTest(schedule=schedule, commands=commands, second=second):
                peer = MagicMock()
                next_peer = (peer, ("127.0.0.1", 1))
                listener = SimpleNamespace(
                    accept=Mock(
                        side_effect=[
                            next_peer,
                            next_peer if second else BlockingIOError(),
                        ]
                    )
                )
                reads = [
                    ([0 if source == "control" else listener], [], [])
                    for source in schedule
                ]
                with (
                    patch.object(child.select, "select", side_effect=reads),
                    patch.object(child.os, "read", side_effect=commands),
                    patch.object(child, "_answer", return_value=("1" * 64, "2" * 64)),
                ):
                    if complete:
                        self.assertEqual(
                            child._serve(listener, _ORIGINAL, monotonic() + 2),
                            ("1" * 64, "2" * 64),
                        )
                    else:
                        with self.assertRaises(wire.RoleWireRefused):
                            child._serve(listener, _ORIGINAL, monotonic() + 2)


class ResultCases(unittest.TestCase):
    def test_strict_result_scope_counts_and_shape(self):
        packet = wire.result_frame(_ORIGINAL, "a" * 64, "b" * 64)
        self.assertEqual(wire.checked_result(packet, _ORIGINAL), ("a" * 64, "b" * 64))
        for changed, scope in (
            (packet, _REPEAT),
            (packet.replace(b'"requests":1', b'"requests":true'), _ORIGINAL),
            (packet.replace(b'"completed":1', b'"completed":2'), _ORIGINAL),
            (
                packet.replace(b'"completed":1', b'"completed":1,"completed":1'),
                _ORIGINAL,
            ),
            (packet + b"\n", _ORIGINAL),
            (packet[:-1], _ORIGINAL),
        ):
            with self.assertRaises(wire.RoleWireRefused):
                wire.checked_result(changed, scope)

    def test_parent_does_not_return_witness_without_eof_and_exact_reap(self):
        for outcome in ("clean", "surplus", "reap-unknown"):
            with self.subTest(outcome=outcome):
                self.check_parent(outcome)

    def check_parent(self, outcome):
        scope = _REPEAT
        plan = RequestPlan(scope.role, scope.root, scope.transcript, scope.reply)
        exec_child = object.__new__(parent.Popen)
        exec_child._child_created = False
        exec_child.returncode = None
        identity = parent.GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "synthetic-start",
            "http://127.0.0.1:42",
            32,
            "2.4.1",
        )
        admitted = parent.AdmittedRoleChild(
            exec_child,
            identity,
            "a" * 64,
            scope.role,
            scope.root,
            lambda _: admitted,
        )
        native = object()
        series = SimpleNamespace(
            _failed=False,
            _receipts=[],
            _witness=SimpleNamespace(_receipts={scope.role: (native, None, None)}),
        )
        slot = SimpleNamespace(
            _sequence=series, _native=native, _finishing=False, plan=plan
        )
        pipe = object.__new__(parent.RoleProviderPipe)
        pipe._slot, pipe._admitted, pipe._scope, pipe._observed = (
            slot,
            admitted,
            scope,
            None,
        )
        pipe._thread, pipe._phase, pipe._deadline = (
            current_thread(),
            "ready",
            monotonic() + 2,
        )
        pipe._child, pipe._cleanup_confirmed = exec_child, False
        pipe._verify_send = lambda _: True
        pipe._current_role = lambda _: True
        pipe._current = pipe._current_role
        pipe._reaped = False
        pipe._quiet, pipe._fd, pipe._close_pipe = (
            lambda _: None,
            lambda _: 4,
            lambda _: None,
        )
        request = wire.projection_digest(scope.role, scope.root, scope.transcript)
        reply = sha256(scope.reply.encode("utf-8")).hexdigest()
        packet = wire.result_frame(scope, request, reply)
        blocks = iter((packet[:10], packet[10:], b"x" if outcome == "surplus" else b""))
        pipe._read = lambda _size, _deadline: next(blocks)

        def reap(_deadline):
            if outcome == "reap-unknown":
                raise ChildProcessError()
            exec_child.returncode = 0
            pipe._reaped = True

        pipe._reap = Mock(side_effect=reap)
        with patch.object(driver.os, "write", return_value=len(wire.legacy._FINISH)):
            if outcome == "clean":
                proof = pipe.finish()
                self.assertIs(proof.child, exec_child)
                self.assertIs(proof.owner, identity)
                self.assertEqual(
                    (proof.request_sha256, proof.reply_sha256), (request, reply)
                )
                pipe._reap.assert_called_once()
            else:
                with self.assertRaises(ProviderEvidenceRefused):
                    pipe.finish()
                self.assertIsNone(pipe._observed)
                self.assertTrue(series._failed)
        self.assertEqual(series._receipts, [])
