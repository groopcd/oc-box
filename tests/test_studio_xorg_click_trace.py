"""Offline tests only: no graphical session, perf, or BPF load."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import shutil
import socket
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.studio_installed_fixture import (
    x11_collect as collect,
    x11_delivery as delivery,
    xorg_click_trace as trace,
)


_NONCE = bytes(range(16))
_TARGET = delivery.Target(110, 0x400000, 0x400020, 0x1001, 120, 54)
_POINT = (20, 24)
_MASK = 0x1FFFFF


def _row(kind, /, **overrides):
    fields = {
        "observed_ns": 10 if kind == 4 else 20,
        "ordinal": kind - 3,
        "server_time": 0xFFFFFFFF if kind == 4 else 0,
        "xid": _TARGET.window,
        "root": _TARGET.root,
        "x": _TARGET.root_x << 16,
        "y": _TARGET.root_y << 16,
        "event_x": _POINT[0] << 16,
        "event_y": _POINT[1] << 16,
        "sequence": 0xFFFF if kind == 4 else 0,
        "device": 2,
        "source": 4,
        "kind": kind,
    }
    fields.update(overrides)
    return pack("<QIIIIiiiiHHHH", *fields.values())


def _result(press=None, release=None, *, status=(_NONCE, 2, 0, 0, 2)):
    return (
        pack("<16sIIII", *status)
        + (_row(4) if press is None else press)
        + (_row(5) if release is None else release)
    )


def _parse(snapshot):
    return trace._consume(snapshot, _NONCE, _TARGET, _POINT, 2, 4, 9, 21)


class ProofTests(unittest.TestCase):
    def test_device_relationship_requires_exact_enabled_master_and_attached_xtest(self):
        def result(ident, role, attachment, name, *, enabled=1, length=2):
            body = pack("<HHHHHBx", ident, role, attachment, 1, len(name), enabled)
            body += name.ljust((len(name) + 3) & ~3, b"\0")
            body += pack("<HHHH", 1, length, ident, 1)
            return pack("<BBHIH22x", 1, 48, 7, len(body) // 4, 1) + body

        control = SimpleNamespace(exchange=None)
        requests = []

        def accepts(master, source):
            def exchange(request, deadline):
                requests.append(request)
                return SimpleNamespace(
                    reply={b"\x02\x00": master, b"\x04\x00": source}[request[4:6]]
                )

            control.exchange = exchange
            trace._check_devices(control, 131, 2, 4, monotonic() + 2)

        master = result(2, 1, 3, b"Virtual core pointer")
        slave = result(4, 3, 2, b"Virtual core XTEST pointer")
        accepts(master, slave)
        self.assertEqual(
            requests, [pack("<BBHH2x", 131, 48, 2, ident) for ident in (2, 4)]
        )
        for invalid in (
            result(4, 3, 8, b"Virtual core XTEST pointer"),
            result(4, 3, 2, b"Virtual core XTEST pointer", enabled=0),
            result(4, 3, 2, b"Virtual core XTEST pointer", length=1),
            result(4, 3, 2, b"different XTEST pointer"),
            slave[:-4],
            slave + b"\0" * 4,
        ):
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "device-unverified"
            ):
                accepts(master, invalid)

    def test_exact_projected_pair_with_server_timestamp_and_sequence_wrap(self):
        self.assertEqual(len(_result()), 128)
        self.assertEqual(
            _parse(_result()),
            trace.RoutedClick(_TARGET, _POINT, 2, 4, 0xFFFFFFFF, 0),
        )

    def test_bad_framing_loss_replay_and_surplus_refuse(self):
        rows = (
            _result() + b"\0",
            _result()[:-1],
            bytearray(_result()),
            _result(status=(bytes(16), 2, 0, 0, 2)),
            _result(status=(_NONCE, 1, 0, 0, 1)),
            _result(status=(_NONCE, 3, 0, 0, 2)),
            _result(status=(_NONCE, 2, 1, 0, 2)),
            _result(status=(_NONCE, 2, 0, 1, 2)),
            _result(status=(_NONCE, 2, 0, 0, 1)),
        )
        for row in rows:
            with self.assertRaisesRegex(delivery.DeliveryUnverified, "count-or-loss"):
                _parse(row)

    def test_wrong_recipient_point_source_phase_or_dispatch_window_refuses(self):
        for fields in (
            {"xid": _TARGET.window + 1},
            {"root": _TARGET.root + 1},
            {"x": 1},
            {"y": 2},
            {"event_x": 3},
            {"event_y": 4},
            {"device": 4},
            {"source": 5},
            {"kind": 4},
            {"ordinal": 1},
            {"observed_ns": 8},
            {"observed_ns": 22},
        ):
            with (
                self.subTest(fields=fields),
                self.assertRaisesRegex(delivery.DeliveryUnverified, "click-unverified"),
            ):
                _parse(_result(release=_row(5, **fields)))
        for fields in ({"sequence": 0xFFFE}, {"server_time": 1001}):
            with self.assertRaisesRegex(
                delivery.DeliveryUnverified, "order-unverified"
            ):
                _parse(_result(release=_row(5, **fields)))

    def test_build_rejects_even_when_synthetic_elf_has_correct_note_and_call(self):
        data = bytearray(trace.PROBE_OFFSET + 16)
        data[:7] = b"\x7fELF\x02\x01\x01"
        data[0x370 : 0x370 + len(trace._BUILD_NOTE)] = trace._BUILD_NOTE
        data[trace.PROBE_OFFSET : trace.PROBE_OFFSET + len(trace._CALL)] = trace._CALL
        with TemporaryDirectory() as work:
            fake = Path(work) / "inert-elf"
            fake.write_bytes(data)
            descriptor = os.open(fake, os.O_PATH | os.O_CLOEXEC)
            try:
                with self.assertRaisesRegex(
                    delivery.DeliveryUnverified, "elf-unverified"
                ):
                    trace._stock_elf(descriptor)
            finally:
                os.close(descriptor)

    @unittest.skipUnless(shutil.which("cc"), "offline classifier needs a C compiler")
    def test_kernel_classifier_on_inert_memory(self):
        with TemporaryDirectory() as work:
            test = Path(work) / "classifier"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(Path(__file__).with_name("studio_xorg_click_classifier.c")),
                    "-o",
                    str(test),
                ],
                check=True,
                timeout=20,
            )
            subprocess.run([test], check=True, timeout=5)


class ScopeTests(unittest.TestCase):
    @contextmanager
    def _arm(self, phases, *, detach_failure=False, after_point=_POINT):
        @contextmanager
        def fake_probe(plan):
            phases.append("armed")
            fields = trace._CONFIG.unpack(plan.config)
            self.assertEqual(fields[1:7], (_NONCE, 300, 0x400000, 2, 0x400020, 0x1001))
            self.assertEqual(fields[11:], (131, 2, 4))

            def take_snapshot():
                self.assertEqual(phases[-1], "detached")
                phases.append("read")
                return _result(
                    press=_row(4, observed_ns=obs._start),
                    release=_row(5, observed_ns=obs._end),
                )

            try:
                yield take_snapshot
            finally:
                phases.append("detached")
            if detach_failure:
                raise OSError("private failure")

        with ExitStack() as stack:
            server = object.__new__(collect._Server)
            server.peer, server.exe, server.pidfd = (300, 200, 200), 3, 4
            server.current = lambda: None
            wire = object.__new__(collect._Wire)
            wire._socket = SimpleNamespace(family=socket.AF_UNIX)
            wire.mask = _MASK
            wire.exchange = lambda *_: SimpleNamespace(reply=pack("<8xHH20x", 2, 0))
            stack.enter_context(
                patch.object(collect, "_peer", return_value=server.peer)
            )
            stack.enter_context(patch.object(collect, "_extension", return_value=131))
            stack.enter_context(patch.object(trace, "_stock_elf"))
            stack.enter_context(patch.object(trace, "_check_devices"))
            stack.enter_context(patch.object(trace, "token_bytes", return_value=_NONCE))
            stack.enter_context(
                patch.object(
                    trace,
                    "_sample_recipient",
                    side_effect=(_POINT, _POINT, after_point),
                )
            )
            obs = stack.enter_context(
                trace.collect_output_click(
                    server,
                    wire,
                    _TARGET,
                    xres_opcode=130,
                    device=2,
                    source=4,
                    arm_probe=fake_probe,
                    deadline=monotonic() + 2,
                )
            )
            yield obs

    def test_one_dispatch_and_no_receipt_before_detach(self):
        phases = []
        with self._arm(phases) as obs:
            with self.assertRaisesRegex(delivery.DeliveryUnverified, "incomplete"):
                _ = obs.receipt
            with obs.dispatch_window():
                phases.append("dispatch")
            with self.assertRaisesRegex(delivery.DeliveryUnverified, "unavailable"):
                with obs.dispatch_window():
                    self.fail("duplicate dispatch")
        self.assertEqual(phases, ["armed", "dispatch", "detached", "read"])
        self.assertEqual(obs.receipt.target, _TARGET)

    def test_scope_and_detach_failure_refuse_and_never_read_snapshot(self):
        for options in ({"detach_failure": True}, {"after_point": (9, 9)}):
            phases = []
            with self.assertRaises(delivery.DeliveryUnverified):
                with self._arm(phases, **options) as obs:
                    with obs.dispatch_window():
                        phases.append("dispatch")
            self.assertEqual(phases, ["armed", "dispatch", "detached"])
            with self.assertRaisesRegex(delivery.DeliveryUnverified, "incomplete"):
                _ = obs.receipt

    def test_unattempted_or_interrupted_dispatch_also_detaches(self):
        for error in (None, KeyboardInterrupt):
            phases = []
            with self.assertRaises(error or delivery.DeliveryUnverified):
                with self._arm(phases) as obs:
                    if error:
                        with obs.dispatch_window():
                            raise error
            self.assertEqual(phases, ["armed", "detached"])
            with self.assertRaisesRegex(delivery.DeliveryUnverified, "incomplete"):
                _ = obs.receipt
