"""Offline custody tests with real direct processes and synthetic owner objects."""

from contextlib import contextmanager, ExitStack, suppress
from copy import copy
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from threading import current_thread
from time import monotonic
from types import ModuleType, SimpleNamespace
import unittest
from weakref import WeakSet

from tools.studio_installed_fixture import send_coordination as send
from tools.studio_installed_fixture import workspace_release_coordination as release


_FILE = str(Path(__file__).resolve())
_BOOTSTRAP = "import runpy,sys; runpy.run_path(sys.argv[1])['_child'](*sys.argv[2:])"
_ROOT = "ses_synthetic_root"
_WORKSPACE = "synthetic_workspace"
_CONTAINER = "synthetic_container"
_OLD = ("primary-generation", "primary-start")
_NEW = ("repeat-generation", "repeat-start")
_REFUSAL = release.WorkspaceReleaseRefused


def _deadline():
    return monotonic() + 6


def _digest(value):
    return sha256(value.encode("ascii")).hexdigest()


_SCOPE = release.ReleaseScope(
    _digest("synthetic candidate"),
    _digest("synthetic batch"),
    _digest(_WORKSPACE),
    _digest(_CONTAINER),
    _digest(_ROOT),
)
_PROVIDERS = [_digest("chat provider"), _digest("original provider")]


def _projection():
    return {
        "workspace_sha256": _SCOPE.workspace_sha256,
        "container_sha256": _SCOPE.container_sha256,
        "root_sha256": _SCOPE.root_sha256,
        "generation_sha256": _digest(_OLD[0]),
        "started_at_sha256": _digest(_OLD[1]),
        "scope_sha256": _digest("selected native scope"),
        "history_sha256": _digest("verified retained prefix"),
        "history_count": 8,
        "event_id_sha256s": sorted(_digest(f"event {i}") for i in range(6)),
        "event_sequence": 33,
        "receipts": {
            role: {
                key: _digest(role + key)
                for key in ("user_id_sha256", "assistant_id_sha256")
            }
            for role in ("primary", "primary_original_open_code")
        },
    }


def _read(fd, deadline):
    if select.select([fd], [], [], max(0, deadline - monotonic()))[0]:
        return os.read(fd, 1)
    return None


def _module(name):
    module = ModuleType(release.__package__ + "." + name)
    sys.modules[module.__name__] = module
    return module


def _identity(epoch, *, workspace=_WORKSPACE, container=_CONTAINER):
    return SimpleNamespace(
        workspace_id=workspace,
        container_id=container,
        generation=epoch[0],
        started_at=epoch[1],
    )


def _mock_primary():
    native = _module("native_send_witness")
    provider = _module("provider_receipts")
    exact_result = object()

    class Witness:
        def __init__(self):
            self._source = object()
            self._root = _ROOT
            self._lease = SimpleNamespace(identity=_identity(_OLD))

        def workspace_release_projection(self, result):
            assert current_thread() is self.thread
            if result is not exact_result:
                raise ValueError("synthetic unbound result")
            return _projection()

    class Sequence:
        pass

    class Receipt:
        def __init__(self, role, digest):
            self.role, self.digest = role, digest

    witness, sequence = Witness(), Sequence()
    native.PreparedSendWitness = Witness
    native.sessions = SimpleNamespace(
        _foreground=lambda source: source is witness._source
    )
    provider.ProviderSequence, provider.ProviderReceipt = Sequence, Receipt
    provider._CLAIMED_WITNESSES = WeakSet([witness])
    sequence._witness, sequence._identity = witness, witness._lease.identity
    witness.thread = sequence._thread = current_thread()
    sequence._browser, sequence._admission_sha = "brave", _SCOPE.admission_sha256
    sequence._failed, sequence._pending = False, None
    roles = tuple(_projection()["receipts"])
    sequence._plans = tuple(SimpleNamespace(role=role) for role in roles)
    sequence._receipts = [
        Receipt(role, digest) for role, digest in zip(roles, _PROVIDERS)
    ]
    return witness, exact_result, sequence


def _mock_repeat(mode):
    native = _module("native_send_witness")
    # Inert nominal types stand in for the installed runtime; the new
    # fixture's real scope, epoch and object-identity checks still execute.
    for name in (
        "_ForegroundLaunch",
        "HeldResidentOwner",
        "Custody",
        "OriginalPairTransport",
        "_ResidentLease",
    ):
        setattr(native, name, type(name, (), {}))
    run = native._ForegroundLaunch()
    owner = run.owner = native.HeldResidentOwner()
    owner.custody = native.Custody()
    owner._control_withheld = lambda: True
    source = run.transport = native.OriginalPairTransport()
    lease = native._ResidentLease()
    epoch = {
        "old-generation": (_OLD[0], _NEW[1]),
        "old-start": (_NEW[0], _OLD[1]),
    }.get(mode, _NEW)
    lease.identity = run._identity = owner.identity = _identity(
        epoch,
        workspace="other" if mode == "wrong-workspace" else _WORKSPACE,
        container="other" if mode == "wrong-container" else _CONTAINER,
    )
    root = "ses_other" if mode == "wrong-root" else _ROOT
    lease.owner = owner
    run._workspace_only = run._send_only_chat = True
    run.outcome = run.retirement = None
    source._selected = SimpleNamespace(session=root)
    run.state = source._state = SimpleNamespace(
        _chat=object(),
        _chat_ready=lambda: True,
        _selected_session=source._selected,
    )
    source.reviewed_send_ready = lambda: True
    scope_checks = []

    def checked_current(*, deadline):
        assert monotonic() < deadline
        scope_checks.append(True)
        if mode == "generation-shift" and len(scope_checks) == 2:
            lease.identity.generation = "changed-at-use"
        if mode == "binding-shift" and len(scope_checks) == 2:
            source._coordinator = SimpleNamespace(_scope_current=checked_current)
        return True

    source._coordinator = SimpleNamespace(_scope_current=checked_current)
    native.conversation = SimpleNamespace(
        _session_id=lambda candidate: candidate == root
    )
    native.sessions = SimpleNamespace(
        _foreground=lambda peer: peer is source,
        _source_binding=lambda peer: lease if peer is source else None,
    )
    return run, root, scope_checks


def _synthetic_send(fd, role, deadline):
    # The existing handshake's state machine runs in the parent. Synthetic
    # packets exercise its exact child and retirement checks without a GUI.
    with socket.socket(fileno=fd) as peer:
        peer.settimeout(max(0, deadline - monotonic()))
        prefix = b"OSW1" + send._ROLES[role]
        peer.send(prefix + b"R")
        assert peer.recv(32) == prefix + b"S"
        peer.send(prefix + b"A")
        assert peer.recv(32) == prefix + b"F" and peer.recv(32) == b""
        peer.send(prefix + b"X")
        peer.shutdown(socket.SHUT_WR)


def _primary(fd, commands, notices, deadline, mode, chat, original):
    primary = release.PrimaryReleaseChild(fd, _SCOPE, deadline=deadline)
    assert not os.get_inheritable(fd)
    for channel, role in zip(
        (chat, original), ("primary", "primary_original_open_code")
    ):
        _synthetic_send(channel, role, deadline)
    assert _read(commands, deadline) == b"p"
    witness, result, series = _mock_primary()
    if mode == "pending-provider":
        series._pending = object()
    elif mode == "wrong-provider":
        series._receipts.reverse()
    elif mode == "result-shape":
        result = _projection()
    if mode in ("pending-provider", "wrong-provider", "result-shape"):
        try:
            primary.publish(witness, result, providers=series)
        except _REFUSAL:
            os.write(notices, b"e")
            return
        raise AssertionError("unverified local evidence was accepted")
    if mode in ("clean", "nonzero", "held-after-eof"):
        primary.publish(witness, result, providers=series)
        if mode == "held-after-eof":
            os.write(notices, b"p")
            assert _read(commands, deadline) == b"q"
        try:
            primary.publish(witness, result, providers=series)
        except _REFUSAL:
            return 7 if mode == "nonzero" else 0
        raise AssertionError("primary socket reused")
    projection, scope = _projection(), _SCOPE
    if mode == "wrong-source":
        scope = replace(scope, source_sha256=_digest("other source"))
    if mode == "extra-field":
        projection["text"] = "synthetic rejected text"
    if mode == "bool-count":
        projection["history_count"] = True
    data = release._encode(
        b"OWR1P",
        {"binding": scope._wire(), "release": projection, "providers": _PROVIDERS},
    )
    if mode == "oversized":
        data += b"x" * 3072
    elif mode == "empty":
        data = b""
    if mode == "duplicate-key":
        data = data.replace(
            b'"history_count":8', b'"history_count":8,"history_count":8'
        )
    if mode == "descendant":
        pid = os.fork()
        if pid == 0:
            primary._sock.send(data)
            primary._sock.shutdown(socket.SHUT_WR)
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
    elif mode == "rights":
        primary._sock.sendmsg(
            [data],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", commands))],
        )
        primary._sock.shutdown(socket.SHUT_WR)
    else:
        primary._sock.send(data)
        if mode == "extra-packet":
            primary._sock.send(data)
        primary._sock.shutdown(socket.SHUT_WR)
    primary.close()
    return 0


def _repeat(fd, commands, notices, deadline, mode):
    scope = (
        _SCOPE
        if mode != "wrong-batch"
        else replace(_SCOPE, admission_sha256=_digest("other batch"))
    )
    receiver = release.RepeatReleaseChild(fd, scope, deadline=deadline)
    if mode == "descendant-request":
        packet = release._encode(
            b"OWR1R", {"binding": scope._wire(), "epoch": list(map(_digest, _NEW))}
        )
        pid = os.fork()
        if pid == 0:
            receiver._sock.send(packet)
            receiver._sock.shutdown(socket.SHUT_WR)
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
    run, root, checks = _mock_repeat(mode)
    try:
        receipt = receiver.receive(run, root)
        if mode == "changed-after-receive":
            run.state._chat = object()
        for forged in (
            release.ReceivedWorkspaceRelease(),
            copy(receipt),
            _projection(),
        ):
            try:
                release._consume_repeat(forged, run, root)
            except _REFUSAL:
                continue
            raise AssertionError("an unissued receipt was consumed")
        # A fork can copy process memory, but it cannot take the issuer's
        # receipt. Its refusal does not consume the actual receiver's copy.
        if mode == "clean":
            pid = os.fork()
            if pid == 0:
                try:
                    release._consume_repeat(receipt, run, root)
                except _REFUSAL:
                    os._exit(0)
                os._exit(1)
            assert os.waitpid(pid, 0) == (pid, 0)
        result = release._consume_repeat(receipt, run, root)
    except _REFUSAL:
        os.write(notices, b"e")
    else:
        assert mode == "clean"
        assert (
            result.primary.scope == _SCOPE
            and result.primary.history_sha256 == _projection()["history_sha256"]
        )
        assert result.primary.provider_receipt_sha256s == tuple(_PROVIDERS)
        assert result.primary.generation_sha256 == _digest(_OLD[0]) and len(checks) == 3
        assert result.epoch == (_digest(_NEW[0]), _digest(_NEW[1]))
        try:
            release._consume_repeat(receipt, run, root)
        except _REFUSAL:
            pass
        else:
            raise AssertionError("issued receipt consumed twice")
        os.write(notices, b"r")
    try:
        receiver.receive(run, root)
    except _REFUSAL:
        pass
    else:
        raise AssertionError("repeat socket reused")
    _read(commands, deadline)  # Keep the new child held through delivery.


def _child(kind, mode, deadline, commands, notices, *descriptors):
    arguments = (int(commands), int(notices), float(deadline), mode)
    fd, *attempts = map(int, descriptors)
    if kind == "primary":
        sys.exit(_primary(fd, *arguments, *attempts))
    _repeat(fd, *arguments)


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Linux credentialed sockets and pidfd waits required",
)
class WorkspaceReleaseTests(unittest.TestCase):
    @contextmanager
    def launch(self, channel, kind, mode, *attempts):
        cr, cw = os.pipe()
        rr, rw = os.pipe()
        process = None
        held = None
        try:
            with ExitStack() as inherited:
                fds = (inherited.enter_context(channel),) + tuple(
                    inherited.enter_context(attempt.inherit_fd())
                    for attempt in attempts
                )
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        _BOOTSTRAP,
                        _FILE,
                        kind,
                        mode,
                        str(self.deadline),
                        str(cr),
                        str(rw),
                        *map(str, fds),
                    ],
                    pass_fds=(cr, rw, *fds),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            held = send.HeldSendChild(process)
            for attempt in attempts:
                attempt.bind(held, deadline=self.deadline)
            yield held, cw, rr
        finally:
            for fd in (cr, cw, rr, rw):
                os.close(fd)
            if process is not None and (
                held is None or held.reap(deadline=_deadline()) is None
            ):
                # Emergency cleanup only for an inert subprocess in this test.
                with suppress(ProcessLookupError):
                    process.kill()
                process.wait(timeout=6)

    def relay(self, stack, mode="clean", *, seconds=12):
        self.deadline = _deadline()
        relay = stack.enter_context(
            release.WorkspaceReleaseRelay(_SCOPE, deadline=monotonic() + seconds)
        )
        chat, original = [
            stack.enter_context(send.ParentSendAttempt(role))
            for role in ("primary", "primary_original_open_code")
        ]
        child, commands, notices = stack.enter_context(
            self.launch(relay.primary_fd(), "primary", mode, chat, original)
        )
        for attempt in (chat, original):
            attempt.wait_ready()
            attempt.start()
            attempt.finish()
            attempt.wait_retired()
        return relay, child, commands, notices, chat, original

    def test_primary_exact_reap_precedes_one_repeat_private_delivery(self):
        with ExitStack() as stack:
            relay, primary, commands, _, chat, original = self.relay(stack)
            with self.assertRaises(_REFUSAL), relay.repeat_fd():
                self.fail("repeat allowed without a measured primary exit")
            os.write(commands, b"p")
            # A useful release may already be buffered after a normal exit.
            self.assertTrue(select.select([primary._pidfd], [], [], 4)[0])
            self.assertIsNone(primary.exit_code)
            relay.collect(primary, chat=chat, original=original)
            self.assertEqual(primary.exit_code, 0)
            self.assertFalse(primary.custody_lost)
            expected = release.RepeatAdmission(
                release.owner_digest(release._epoch(relay._record)),
                release.owner_digest(tuple(map(_digest, _NEW))),
                sha256(relay._packet).hexdigest(),
            )
            repeat, commands, notices = stack.enter_context(
                self.launch(relay.repeat_fd(), "repeat", "clean")
            )
            self.assertNotEqual(primary._pid, repeat._pid)
            self.assertEqual(relay.deliver(repeat), expected)
            self.assertEqual(_read(notices, self.deadline), b"r")
            with self.assertRaises(_REFUSAL), relay.repeat_fd():
                self.fail("a replacement repeat child was allowed")
            os.write(commands, b"q")
            self.assertEqual(repeat.reap(deadline=self.deadline), 0)

    def test_original_channels_and_exact_zero_reap_are_independent_requirements(self):
        for mode in ("wrong-roles", "nonzero", "competing-waiter"):
            with self.subTest(mode=mode), ExitStack() as stack:
                child_mode = "nonzero" if mode == "nonzero" else "clean"
                relay, primary, commands, _, chat, original = self.relay(
                    stack, child_mode
                )
                os.write(commands, b"p")
                if mode == "competing-waiter":
                    self.assertEqual(primary._process.wait(timeout=5), 0)
                if mode == "wrong-roles":
                    chat, original = original, chat
                with self.assertRaises(_REFUSAL):
                    relay.collect(primary, chat=chat, original=original)
                with self.assertRaises(_REFUSAL), relay.repeat_fd():
                    self.fail("repeat allowed after an unverified primary")
                if mode == "nonzero":
                    self.assertEqual(primary.exit_code, 7)
                else:
                    self.assertIsNone(primary.exit_code)

    def test_strict_eof_without_reap_expires_and_cannot_be_replaced(self):
        with ExitStack() as stack:
            relay, primary, commands, notices, chat, original = self.relay(
                stack, "held-after-eof", seconds=1
            )
            os.write(commands, b"p")
            self.assertEqual(_read(notices, self.deadline), b"p")
            with self.assertRaisesRegex(
                _REFUSAL, "workspace-release-primary-reap-unverified"
            ):
                relay.collect(primary, chat=chat, original=original)
            self.assertIsNone(primary.exit_code)
            self.assertTrue(primary.custody_lost)
            os.write(commands, b"q")
            self.assertEqual(primary.reap(deadline=_deadline()), 0)
            self.assertTrue(primary.custody_lost)
            with self.assertRaises(_REFUSAL), relay.repeat_fd():
                self.fail("late reap authorized a replacement")

    def test_rejects_uncommitted_provider_receipts_and_unbound_result_objects(self):
        for mode in ("pending-provider", "wrong-provider", "result-shape"):
            with self.subTest(mode=mode), ExitStack() as stack:
                relay, primary, commands, notices, chat, original = self.relay(
                    stack, mode
                )
                os.write(commands, b"p")
                self.assertEqual(_read(notices, self.deadline), b"e")
                with self.assertRaises(_REFUSAL):
                    relay.collect(primary, chat=chat, original=original)

    def test_primary_requires_exact_credentialed_frame_closed_schema_and_eof(self):
        for mode in (
            "wrong-source",
            "extra-field",
            "bool-count",
            "oversized",
            "empty",
            "rights",
            "duplicate-key",
            "descendant",
            "extra-packet",
        ):
            with self.subTest(mode=mode), ExitStack() as stack:
                relay, primary, commands, _, chat, original = self.relay(stack, mode)
                os.write(commands, b"p")
                with self.assertRaises(_REFUSAL):
                    relay.collect(primary, chat=chat, original=original)
                self.assertIsNone(primary.exit_code)
                with self.assertRaises(_REFUSAL), relay.repeat_fd():
                    self.fail("a refused projection was replayed")

    def test_repeat_rechecks_scope_epoch_and_actual_identity_at_use(self):
        for mode in (
            "wrong-batch",
            "wrong-workspace",
            "wrong-container",
            "wrong-root",
            "old-generation",
            "old-start",
            "generation-shift",
            "binding-shift",
            "changed-after-receive",
            "descendant-request",
        ):
            with self.subTest(mode=mode), ExitStack() as stack:
                relay, primary, commands, _, chat, original = self.relay(stack)
                os.write(commands, b"p")
                relay.collect(primary, chat=chat, original=original)
                repeat, _, notices = stack.enter_context(
                    self.launch(relay.repeat_fd(), "repeat", mode)
                )
                if mode in (
                    "generation-shift",
                    "binding-shift",
                    "changed-after-receive",
                ):
                    relay.deliver(repeat)  # Wire delivery is not evidence of use.
                else:
                    with self.assertRaises(_REFUSAL):
                        relay.deliver(repeat)
                self.assertEqual(_read(notices, self.deadline), b"e")
                with self.assertRaises(_REFUSAL), relay.repeat_fd():
                    self.fail("a refused repeat was replaced")
