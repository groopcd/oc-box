from dataclasses import replace
import errno
import fcntl
import os
from time import monotonic
import unittest
from unittest.mock import Mock, patch

import test_studio_original_visible_pair as visible
from tools.studio_installed_fixture import original_area_capture as area


_RECTS = visible._CROPS


class FixtureProducer:
    """Only anonymous synthetic pixels; no native backend or approval."""

    def __init__(self):
        self.binding = area.AreaBinding(
            object(), object(), object(), object(), (1024, 768)
        )
        self.current = Mock(return_value=self.binding)
        self.review = Mock(side_effect=lambda review, **_: review)
        self.frames = []
        self.closed = []
        self.pixel = bytes((0x12, 0x34, 0x56))
        self.render = lambda rect: self.pixel * (rect[2] * rect[3])
        self.record = Mock(side_effect=self._record)
        self.retire = Mock(side_effect=self._retire)
        self.layout = {}
        self.padding = b""
        self.seals = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )

    def capture(self, **changes):
        return area.AreaCapture(
            **{
                "binding": self.binding,
                "rects": _RECTS,
                "deadline": monotonic() + 8,
                "current": self.current,
                "approve": self.review,
                "record_area": self.record,
                "retire_area": self.retire,
                **changes,
            }
        )

    def _record(self, request, *, deadline):
        assert monotonic() < deadline
        width, height = request.rect[2:]
        rgb = self.render(request.rect)
        packed = bytearray(b"\xff" * (width * height * 4))
        packed[0::4] = rgb[2::3]
        packed[1::4] = rgb[1::3]
        packed[2::4] = rgb[0::3]
        fd = os.memfd_create("studio-test-crop", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            written = os.write(fd, packed + self.padding)
            assert written == len(packed) + len(self.padding)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, self.seals)
        except BaseException:
            os.close(fd)
            raise
        frame = replace(
            area.AreaFrame(
                request,
                object(),
                request.rect,
                (width, height),
                "BGRx",
                (0, width * 4, len(packed), len(packed)),
                fd,
            ),
            **self.layout,
        )
        self.frames.append((request, frame))
        return frame

    def _retire(self, request, *, deadline):
        assert monotonic() < deadline
        for owner, frame in self.frames:
            if owner is request:
                # The actual pixel FD must already have been closed.
                try:
                    os.fstat(frame.fd)
                except OSError as error:
                    assert error.errno == errno.EBADF
                else:
                    raise AssertionError("pixel loan leaked")
                self.closed.append(request)
                return area.RetiredArea(request, frame.stream)
        self.closed.append(request)
        return area.RetiredArea(request, None)


class AreaCaptureTests(unittest.TestCase):
    def test_exact_rgb_transport_and_two_use_budget(self):
        source = FixtureProducer()
        capture = source.capture()
        source.review.assert_called_once()
        approved = source.review.call_args.args[0]
        self.assertIs(approved.binding, source.binding)
        self.assertEqual(approved.rects, _RECTS)
        source.record.assert_not_called()
        expected = tuple(source.render(rect) for rect in _RECTS)
        with patch.object(area.os, "pread", wraps=os.pread) as read:
            for _ in range(2):
                self.assertEqual(capture(_RECTS, deadline=monotonic() + 4), expected)
        self.assertEqual(
            [call.args[1:] for call in read.call_args_list],
            [(rect[2] * rect[3] * 4, 0) for rect in _RECTS] * 2,
        )
        with self.assertRaisesRegex(area.AreaUnverified, area._ADMISSION):
            capture(_RECTS, deadline=monotonic() + 4)
        self.assertEqual([req.rect for req, _ in source.frames], list(_RECTS) * 2)
        self.assertTrue(all(req.review is approved for req, _ in source.frames))
        self.assertEqual(source.closed, [req for req, _ in source.frames])

    def test_area_approval_is_independent_exact_and_required(self):
        cases = (
            (None, None),
            (True, None),
            (None, lambda review, **_: replace(review)),
            (None, RuntimeError("private desktop data")),
        )
        for value, side_effect in cases:
            with self.subTest(value=value, kind=type(side_effect).__name__):
                source = FixtureProducer()
                source.review.return_value, source.review.side_effect = (
                    value,
                    side_effect,
                )
                with self.assertRaisesRegex(area.AreaUnverified, f"^{area._APPROVAL}$"):
                    source.capture()
                source.record.assert_not_called()
                source.retire.assert_not_called()

    def test_geometry_scope_mismatch_cannot_start_a_stream(self):
        for rects in (
            (_RECTS[0],),
            (_RECTS[1], _RECTS[0], _RECTS[2]),
            ((746, 103, 152, 38), *_RECTS[1:]),
            ((745, 103, 512, 38), *_RECTS[1:]),
            ((745, 103, 152, 57), *_RECTS[1:]),
        ):
            with self.subTest(rects=rects):
                source = FixtureProducer()
                capture = source.capture()
                with self.assertRaisesRegex(area.AreaUnverified, area._ADMISSION):
                    capture(rects, deadline=monotonic() + 4)
                with self.assertRaises(area.AreaUnverified):
                    capture(_RECTS, deadline=monotonic() + 4)
                source.record.assert_not_called()
                source.retire.assert_not_called()

    def test_rebound_pins_refuse_before_pixels_and_retire_any_started_area(self):
        for phase in ("approval", "before stream", "before pixels", "after teardown"):
            for pin in ("seat", "compositor", "pipewire", "window"):
                with (
                    self.subTest(phase=phase, pin=pin),
                    patch.object(area.os, "pread", wraps=os.pread) as read,
                ):
                    source = FixtureProducer()
                    changed = replace(source.binding, **{pin: object()})
                    if phase == "approval":
                        source.current.side_effect = (source.binding, changed)
                        action = source.capture
                    else:
                        capture = source.capture()
                        count = (
                            "before stream",
                            "before pixels",
                            "after teardown",
                        ).index(phase)
                        source.current.side_effect = (source.binding,) * count + (
                            changed,
                        )
                        action = lambda: capture(_RECTS, deadline=monotonic() + 4)
                    with self.assertRaisesRegex(area.AreaUnverified, area._SOURCE):
                        action()
                    started = phase in ("before pixels", "after teardown")
                    self.assertEqual(source.record.call_count, int(started))
                    self.assertEqual(source.retire.call_count, int(started))
                    self.assertEqual(read.call_count, int(phase == "after teardown"))

    def test_broader_or_unsealed_payload_is_never_read(self):
        width, height = _RECTS[0][2:]
        size = width * height * 4
        cases = (
            ("different origin", {"rect": (0, 0, width, height)}, b"", None),
            ("swapped dimensions", {"size": (height, width)}, b"", None),
            ("unknown format", {"format": "RGBx"}, b"", None),
            ("padding rows", {"plane": (0, (width + 1) * 4, size, size)}, b"", None),
            ("nonzero offset", {"plane": (4, width * 4, size, size)}, b"", None),
            (
                "larger native plane",
                {"plane": (0, width * 4, size, size + 4)},
                b"",
                None,
            ),
            ("extra descriptor bytes", {}, b"outside crop", None),
            ("mutable descriptor", {}, b"", fcntl.F_SEAL_SEAL),
        )
        for case, layout, padding, seals in cases:
            with self.subTest(case=case), patch.object(area.os, "pread") as read:
                source = FixtureProducer()
                source.layout, source.padding = layout, padding
                if seals is not None:
                    source.seals = seals
                capture = source.capture()
                with self.assertRaisesRegex(area.AreaUnverified, area._FRAME):
                    capture(_RECTS, deadline=monotonic() + 4)
                read.assert_not_called()
                source.record.assert_called_once()
                source.retire.assert_called_once()
                self.assertEqual(source.closed, [source.frames[0][0]])

    def test_partial_start_and_cancellation_still_retire(self):
        for failure, expected in (
            (RuntimeError("private data"), area.AreaUnverified),
            (KeyboardInterrupt(), KeyboardInterrupt),
        ):
            with self.subTest(failure=type(failure).__name__):
                source = FixtureProducer()
                source.record.side_effect = failure
                capture = source.capture()
                with self.assertRaises(expected):
                    capture(_RECTS, deadline=monotonic() + 4)
                self.assertEqual(
                    source.retire.call_args.args, source.record.call_args.args
                )
                self.assertEqual(source.closed, [source.record.call_args.args[0]])

    def test_teardown_readback_must_match_and_failure_spends_review(self):
        for case in ("missing", "substituted stream", "substituted request"):
            with self.subTest(case=case):
                source = FixtureProducer()

                def retire(request, *, deadline):
                    retired = source._retire(request, deadline=deadline)
                    if case == "substituted request":
                        return replace(retired, request=replace(request))
                    if case == "substituted stream":
                        return replace(retired, stream=object())
                    return None

                source.retire.side_effect = retire
                capture = source.capture()
                with self.assertRaisesRegex(area.AreaUnverified, area._RETIREMENT):
                    capture(_RECTS, deadline=monotonic() + 4)
                with self.assertRaisesRegex(area.AreaUnverified, area._ADMISSION):
                    capture(_RECTS, deadline=monotonic() + 4)
                source.record.assert_called_once()
                source.retire.assert_called_once()

    def test_expired_review_and_insufficient_cleanup_time_do_not_start_capture(self):
        for now, deadline in ((11, 12), (10, 10.25), (10, float("inf"))):
            with (
                self.subTest(deadline=deadline),
                patch.object(area, "monotonic", return_value=10) as clock,
            ):
                source = FixtureProducer()
                capture = source.capture(deadline=11)
                clock.return_value = now
                with self.assertRaisesRegex(area.AreaUnverified, area._ADMISSION):
                    capture(_RECTS, deadline=deadline)
                source.record.assert_not_called()
                source.retire.assert_not_called()

    def test_retired_stream_cannot_supply_a_second_rectangle(self):
        source = FixtureProducer()
        source.layout = {"stream": object()}
        capture = source.capture()
        with patch.object(area.os, "pread", wraps=os.pread) as read:
            with self.assertRaisesRegex(area.AreaUnverified, area._SOURCE):
                capture(_RECTS, deadline=monotonic() + 4)
        read.assert_called_once()
        self.assertEqual(source.closed, [req for req, _ in source.frames])
        self.assertEqual(len(source.closed), 2)

    def test_real_contract_consumes_synthetic_area_frames(self):
        source = FixtureProducer()
        pixels = visible._capture(_RECTS, deadline=monotonic() + 4)
        source.render = dict(zip(_RECTS, pixels, strict=True)).__getitem__
        capture = source.capture()
        with visible._fixture(visible.fx._BROWSERS[0]) as (_, tab, _, _):
            candidate = visible.VisiblePairTests().observe(tab, capture)
        self.assertIsInstance(candidate, visible.pair.VisiblePair)
        self.assertEqual(len(source.closed), 6)
