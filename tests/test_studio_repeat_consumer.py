"""Repeat consumer over a real local descriptor and inert native readback."""

from contextlib import contextmanager, suppress
from hashlib import sha256
import json
import os
import select
import signal
import sys
from threading import Event
from time import monotonic
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.studio_installed_fixture import native_send_witness as native
from tools.studio_installed_fixture import provider_receipts as providers
from tools.studio_installed_fixture import provider_role_wire as wire
from tools.studio_installed_fixture import send_coordination as send
from tools.studio_installed_fixture import workspace_release_coordination as release


_PROFILE = wire.profile("repeat")
_ROOT = _PROFILE.root
_DIR = "/synthetic/project"
_PROJECT = "synthetic-project"
_DETAIL = b"/api/session/" + _ROOT.encode("ascii")
_INBOX = _DETAIL + b"/inbox"
_HISTORY = _DETAIL + b"/message?limit=40&order=asc"
_OLD_IDS = tuple(f"evt_primary_{n}" for n in range(6))
_LAST_SEQ = 30
_SCOPE = release.ReleaseScope(
    "a" * 64,
    "b" * 64,
    native._digest("workspace"),
    native._digest("container"),
    native._digest(_ROOT),
)
_HEADER = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    b"Transfer-Encoding: chunked\r\nCache-Control: no-cache, no-transform\r\n"
    b"X-Accel-Buffering: no\r\nX-Content-Type-Options: nosniff\r\n\r\n"
)


def _attempts():
    original = wire.profile("primary_original_open_code")
    return (
        native._attempt(
            "primary", "chat", (wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT)
        ),
        native._attempt(
            original.role,
            "original_open_code",
            (original.transcript[-1][1], original.reply),
        ),
        native._attempt("repeat", "chat", (_PROFILE.transcript[-1][1], _PROFILE.reply)),
    )


def _turn(attempt, index):
    base = index * 10
    return [
        {
            "id": f"msg_{index:012x}Abcdef12345678",
            "type": "user",
            "text": attempt.prompt,
            "metadata": attempt.metadata(),
            "time": {"created": base},
        },
        {
            "id": f"msg_assistant_{index}",
            "type": "assistant",
            "model": native._STOCK_DEFAULT_MODEL,
            "finish": "stop",
            "content": [{"type": "text", "text": attempt.reply}],
            "time": {"created": base + 1, "completed": base + 2},
        },
        {
            "id": f"msg_idle_{index}",
            "type": "idle",
            "outcome": "succeeded",
            "time": {"created": base + 3},
        },
    ]


def _primary_rows():
    chat, original, _ = _attempts()
    return [
        {"id": "msg_seed", "type": "user", "text": _PROFILE.transcript[0][1]},
        *_turn(chat, 1),
        *_turn(original, 2),
    ]


def _projection(mode):
    rows = _primary_rows()
    if mode == "nonfixture-history":
        rows[1]["text"] = "Synthetic changed primary"
    old_pairs = {
        role: {
            "user_id_sha256": native._digest(rows[index]["id"]),
            "assistant_id_sha256": native._digest(rows[index + 1]["id"]),
        }
        for role, index in zip(native._PRIMARY_ROLES, (1, 4), strict=True)
    }
    if mode == "swapped-pairs":
        chat, original = native._PRIMARY_ROLES
        old_pairs[chat], old_pairs[original] = old_pairs[original], old_pairs[chat]
    return {
        "workspace_sha256": _SCOPE.workspace_sha256,
        "container_sha256": _SCOPE.container_sha256,
        "root_sha256": _SCOPE.root_sha256,
        "generation_sha256": native._digest("old-generation"),
        "started_at_sha256": native._digest("old-start"),
        "scope_sha256": native.studio_send._proof_digest(
            (_DIR, _DIR, _PROJECT, 1)
        ).hex(),
        "history_sha256": sha256(
            b"".join(map(native.sessions._revision, rows))
        ).hexdigest(),
        "history_count": len(rows) + (mode == "wrong-count"),
        "event_id_sha256s": sorted(map(native._digest, _OLD_IDS)),
        "event_sequence": 2**53 - 2 if mode == "no-event-space" else _LAST_SEQ,
        "receipts": old_pairs,
    }


def _event(ident, kind, sequence, **data):
    return {
        "id": ident,
        "type": kind,
        "created": 4,
        "durable": {"aggregateID": _ROOT, "seq": sequence, "version": 1},
        "location": {"directory": _DIR},
        "data": {"sessionID": _ROOT, **data},
    }


def _chunk(value):
    data = b"data: " + json.dumps(value).encode("ascii") + b"\n\n"
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"


class _Peer:
    directory = _DIR

    def __init__(self, identity, deadline, flags, log, mode, *, post):
        self.deadline, self.identity, self.flags = deadline, identity, flags
        self._log, self._mode = log, mode
        _, _, repeat = _attempts()
        self.rows = _primary_rows()
        new_rows = _turn(repeat, 3)
        if post:
            self.rows.extend(new_rows)
        if mode in ("changed-history", "nonfixture-history"):
            self.rows[1]["text"] = "Synthetic changed primary"
        elif mode == "short-page":
            self.rows.pop(2)
        self._chunks = iter(
            (
                _HEADER
                + _chunk(
                    {
                        "id": _OLD_IDS[0]
                        if mode == "old-greeting"
                        else "evt_repeat_greeting",
                        "type": "server.connected",
                        "data": {},
                    }
                ),
                _chunk(
                    _event(
                        _OLD_IDS[1]
                        if mode == "old-enqueue-id"
                        else "evt_repeat_enqueue",
                        native._ENQUEUED,
                        _LAST_SEQ if mode == "old-sequence" else _LAST_SEQ + 1,
                        inboxID=new_rows[0]["id"],
                        item={
                            "type": "user",
                            "delivery": "queue",
                            "payload": {"text": repeat.prompt},
                        },
                    )
                ),
                _chunk(
                    _event(
                        "evt_repeat_success",
                        native._SUCCEEDED,
                        _LAST_SEQ + 2,
                    )
                ),
            )
        )
        self._tunnel = SimpleNamespace(
            receive=lambda: next(self._chunks),
            consumed=lambda: None,
            _queued_data=None,
        )

    def _get(self, path, _limit):
        self._log.append(path)
        if path == b"/api/info":
            return {
                "pid": self.identity.native_pid,
                "version": "2.4.1",
                "urls": [self.identity.endpoint],
            }
        if path == b"/api/location":
            return {
                "directory": _DIR,
                "project": {
                    "directory": _DIR,
                    "id": _PROJECT,
                    "canonical": "/synthetic/other"
                    if self._mode == "changed-scope"
                    else _DIR,
                },
            }
        if path == _DETAIL:
            return {
                "data": {
                    "id": _ROOT,
                    "projectID": _PROJECT,
                    "location": {"directory": _DIR},
                    "time": {"created": 1, "updated": 50},
                    "agent": "build",
                    "model": native._STOCK_DEFAULT_MODEL,
                }
            }
        if path == _HISTORY:
            return {
                "data": self.rows,
                "cursor": {
                    "previous": native.studio_send._asc_turn_cursor(
                        self.rows[0]["id"], "previous"
                    ),
                    "next": native.studio_send._asc_turn_cursor(
                        self.rows[-1]["id"], "next"
                    ),
                },
            }
        assert path in (native._ACTIVE, _INBOX)
        return {"data": [] if path == _INBOX else {}}

    def _start_send_events(self):
        self._log.append("subscribe")

    def _require(self):
        assert monotonic() < self.deadline

    def _step(self):
        # This is solely the synthetic external actor observing readiness.
        if self.flags["ready"].is_set() and not self.flags["gesture_started"].is_set():
            self._log.append("synthetic-gesture")
            self.flags["gesture_started"].set()
            self.flags["gesture_finished"].set()


def _exercise(fd, deadline, mode):
    case = unittest.TestCase()
    identity = providers.GuestOwnerIdentity(
        "workspace",
        "new-generation",
        "container",
        "new-start",
        "http://127.0.0.1:42",
        41,
        "2.4.1",
    )
    owner = native.HeldResidentOwner(
        SimpleNamespace(identity=identity), None, object.__new__(native.Custody)
    )
    run = native._ForegroundLaunch(
        owner, identity, frozenset(), workspace_only=True, send_only_chat=True
    )
    source = run.transport = object.__new__(native.OriginalPairTransport)
    lease = native._ResidentLease(source, owner, identity)
    source._selected_project = _PROJECT
    source._selected = SimpleNamespace(detail=_DETAIL, session=_ROOT, directory=_DIR)
    run.state = source._state = SimpleNamespace(
        _chat=object(),
        _selected_session=source._selected,
        _chat_ready=lambda: True,
    )
    source._coordinator = SimpleNamespace(_scope_current=lambda **_: True)
    flags = {
        name: Event()
        for name in ("ready", "gesture_started", "gesture_finished", "cancelled")
    }
    log = []

    @contextmanager
    def borrow(
        actual, selected_lease, root, *, deadline, use, live, observe_reviewed_send
    ):
        assert actual is source and selected_lease is lease and root == _ROOT
        assert use is None and observe_reviewed_send is True and live()
        post = bool(log)
        log.append("borrow")
        try:
            yield (
                _Peer(identity, deadline, flags, log, mode, post=post),
                lambda _: live(),
            )
        finally:
            log.append("retired")

    with (
        patch.object(native.sessions, "_source_binding", return_value=lease),
        patch.object(native.sessions, "_foreground", return_value=True),
        patch.object(native.HeldResidentOwner, "_control_withheld", return_value=True),
        patch.object(
            native.OriginalPairTransport, "reviewed_send_ready", return_value=True
        ),
        patch.object(native.sessions, "_borrow_paired", borrow),
    ):
        receiver = release.RepeatReleaseChild(fd, _SCOPE, deadline=deadline)
        receipt = receiver.receive(run, _ROOT)
        with case.assertRaises(ValueError):
            native.PreparedSendWitness(
                run, _ROOT, repeat_release=release.ReceivedWorkspaceRelease()
            )
        witness = native.PreparedSendWitness(run, _ROOT, repeat_release=receipt)
        for browser, admission, prior in (
            ("firefox", _SCOPE.admission_sha256, None),
            ("brave", "c" * 64, None),
            ("brave", _SCOPE.admission_sha256, object()),
        ):
            with case.assertRaises(providers.ProviderEvidenceRefused):
                providers.ProviderSequence(
                    witness, browser=browser, admission_sha256=admission, primary=prior
                )
        series = providers.ProviderSequence(
            witness, browser="brave", admission_sha256=_SCOPE.admission_sha256
        )
        slot = series.reserve("repeat")
        assert (
            slot.plan.role,
            slot.plan.root,
            slot.plan.transcript,
            slot.plan.reply,
        ) == (
            _PROFILE.role,
            _PROFILE.root,
            _PROFILE.transcript,
            _PROFILE.reply,
        )
        slot._finishing = True
        assert not slot.verify_send(identity, deadline)
        observed = witness.observe("repeat", deadline=deadline, **flags)
        assert (
            not flags["ready"].is_set() and not series._receipts
        )  # No provider/guest verdict.
        if mode == "clean":
            assert (
                observed is not None
                and observed.role == "repeat"
                and slot.verify_send(identity, deadline)
            )
            assert (
                log.count("subscribe") == 1
                and log.count("borrow") == log.count("retired") == 2
            )
            assert log.count("synthetic-gesture") == 1
            assert witness._retained.event_sequence == _LAST_SEQ + 2
            assert witness._retained.event_id_sha256s == frozenset(
                map(
                    native._digest,
                    (
                        *_OLD_IDS,
                        "evt_repeat_greeting",
                        "evt_repeat_enqueue",
                        "evt_repeat_success",
                    ),
                )
            )
        else:
            assert observed is None and witness._failed
            assert not slot.verify_send(identity, deadline)
            if mode not in ("old-enqueue-id", "old-sequence"):
                assert "synthetic-gesture" not in log
            assert log.count("retired") == 1
        after = log[:]
        assert (
            witness.observe("repeat", deadline=deadline, **flags) is None
            and log == after
        )


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open"),
    "Linux credentialed sockets required",
)
class RepeatConsumerTests(unittest.TestCase):
    def test_digest_baseline_and_fresh_native_role(self):
        for mode in (
            "clean",
            "changed-scope",
            "changed-history",
            "short-page",
            "wrong-count",
            "swapped-pairs",
            "nonfixture-history",
            "no-event-space",
            "old-greeting",
            "old-enqueue-id",
            "old-sequence",
        ):
            with self.subTest(mode=mode):
                self.exercise(mode)

    def exercise(self, mode):
        deadline = monotonic() + 5
        parent, child = release._socketpair()
        with parent, child:
            fd = child.fileno()
            os.set_inheritable(fd, True)
            pid = os.fork()
            if pid == 0:
                parent.close()
                try:
                    _exercise(fd, deadline, mode)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)
            child.close()
            pidfd = os.pidfd_open(pid)
            try:

                def current():
                    send._remaining(deadline)

                packet = release._read_one(parent, pid, current, deadline)
                release._decode(packet, release._REQUEST, {"binding", "epoch"}, _SCOPE)
                release._write_one(
                    parent,
                    release._encode(
                        release._RELEASE,
                        {
                            "binding": _SCOPE._wire(),
                            "release": _projection(mode),
                            "providers": ["d" * 64, "e" * 64],
                        },
                    ),
                    current,
                )
                self.assertTrue(
                    select.select([pidfd], [], [], max(0, deadline - monotonic()))[0]
                )
                waited, status = os.waitpid(pid, os.WNOHANG)
                self.assertEqual(waited, pid)
                pid = None
                self.assertEqual(status, 0)
            finally:
                os.close(pidfd)
                if pid is not None:
                    with suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
