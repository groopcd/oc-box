"""Source-only handoff for the Original visible pair's three RGB24 crops.

The candidate source is Mutter RecordArea's compositor scene, not scanout.
This module doesn't discover or open a compositor, PipeWire, or a consent
dialog. A future pinned fixture must independently verify a same-seat,
unscaled stage and browser/window coordinate binding, prove the exact native
area source before reading any pixels, and arrange a separate operator review.
Stock screen/monitor portal consent is not that review.
"""

from dataclasses import dataclass
import fcntl
import os
import stat
from threading import current_thread
from time import monotonic

from . import original_visible_pair as pair


_ADMISSION = "stock-original-area-admission-unverified"
_APPROVAL = "stock-original-area-approval-unverified"
_SOURCE = "stock-original-area-source-unverified"
_FRAME = "stock-original-area-frame-unverified"
_RETIREMENT = "stock-original-area-retirement-unverified"
_REVIEW_SECONDS = 60
_STOP_RESERVE = 0.5
_SEALS = (
    fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
)


class AreaUnverified(Exception):
    """Fixed refusal category, without desktop data."""


def _require(ok, category):
    if not ok:
        raise AreaUnverified(category)


def _call(operation, category, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except Exception:
        raise AreaUnverified(category) from None


def _ints(value, count):
    return (
        type(value) is tuple
        and len(value) == count
        and all(type(item) is int for item in value)
    )


def _rects(rects, stage_size):
    if not (type(rects) is tuple and len(rects) == 3):
        return False
    stage_width, stage_height = stage_size
    for rect in rects:
        if not _ints(rect, 4):
            return False
        x, y, width, height = rect
        if not (
            1 <= width <= pair._CROP_WIDTH
            and 1 <= height <= pair._CROP_HEIGHT
            and 0 <= x < x + width <= stage_width
            and 0 <= y < y + height <= stage_height
        ):
            return False
    return len(set(rects)) == 3


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class AreaBinding:
    """Opaque retained fixture pins and the checked origin-zero 1x stage size.

    Hold native connection/process custody in the fixture throughout capture.
    Comparing an equal-looking record reconstructed from names/PIDs is invalid.
    """

    seat: object
    compositor: object
    pipewire: object
    window: object
    stage_size: tuple


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class AreaReview:
    """Independent review of these exact regions for the two observation samples."""

    binding: AreaBinding
    rects: tuple
    deadline: float


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class AreaRequest:
    review: AreaReview
    rect: tuple


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class AreaFrame:
    """One area stream's layout and sole loaned pixel FD, owned by the reader.

    The pinned producer reports the actual recorded area, negotiated pixel
    format/size and single-plane layout, before any software crop or resize.
    ``plane`` is (offset, stride, chunk size, allocation size). The private
    handoff is an exact sealed memfd copy, not a PipeWire DMA-BUF or map.
    """

    request: AreaRequest
    stream: object
    rect: tuple
    size: tuple
    format: str
    plane: tuple
    fd: int


@dataclass(frozen=True, repr=False, slots=True, eq=False)
class RetiredArea:
    """Fixture readback after native session, stream and consumer retirement."""

    request: AreaRequest
    stream: object


def _has_loan(frame):
    return type(frame) is AreaFrame and type(frame.fd) is int and frame.fd >= 3


def checked_area_bytes(request, rect, size, pixel_format, plane):
    """Validate native geometry and layout before mapping or copying a frame."""
    _require(type(request) is AreaRequest and _ints(request.rect, 4), _FRAME)
    _, _, width, height = request.rect
    byte_count = width * height * 4
    _require(
        1 <= width <= pair._CROP_WIDTH
        and 1 <= height <= pair._CROP_HEIGHT
        and _ints(rect, 4)
        and rect == request.rect
        and _ints(size, 2)
        and size == (width, height)
        and type(pixel_format) is str
        and pixel_format == "BGRx"
        and _ints(plane, 4)
        and plane == (0, width * 4, byte_count, byte_count),
        _FRAME,
    )
    return byte_count


def _packed_frame(request, frame, deadline):
    _require(frame.request is request, _FRAME)
    size = checked_area_bytes(
        request, frame.rect, frame.size, frame.format, frame.plane
    )
    fd = frame.fd
    _require(
        not _call(os.get_inheritable, _FRAME, fd)
        and _call(fcntl.fcntl, _FRAME, fd, fcntl.F_GET_SEALS) & _SEALS == _SEALS,
        _FRAME,
    )
    info = _call(os.fstat, _FRAME, fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 0
        and info.st_size == size
        and monotonic() < deadline,
        _FRAME,
    )
    data = _call(os.pread, _FRAME, fd, size, 0)
    _require(len(data) == size, _FRAME)
    return data


class AreaCapture:
    """Prepare a fixture-only callable for ``observe_visible_pair``.

    ``current(deadline=...)`` must recheck the original seat, stage, compositor,
    PipeWire peer and window, returning the identical binding on success.
    A separate operator reviewer returns the exact ``AreaReview`` on approval,
    before the observer enters its short accessibility brackets.

    The source is trusted, pinned fixture code: ``record_area`` must use only
    the requested area, with cursor hidden, and nonblocking/bounded native I/O.
    Apply ``checked_area_bytes`` to native layout before touching its pixels.
    The producer owns any FD it doesn't deliver as a non-stdio loan.
    ``retire_area`` must attempt bounded teardown for that request (including
    partial creation). Require positive session closure from the pinned Mutter
    owner and retirement of the exact PipeWire stream and consumer before
    returning a matched ``RetiredArea``. This handoff cannot infer backend proof
    from pixels or authenticate its callbacks. The fixture's
    ``mutter_record_area.h`` component can supply the node for the exact
    request and verify its Mutter session closure. Future live wiring must
    independently pin the seat, compositor and PipeWire connection, verify
    the exact node and consumer retirement, and supply operator review.
    """

    def __init__(
        self, binding, rects, *, deadline, current, approve, record_area, retire_area
    ):
        now = monotonic()
        _require(
            type(binding) is AreaBinding
            and all(
                pin is not None
                for pin in (
                    binding.seat,
                    binding.compositor,
                    binding.pipewire,
                    binding.window,
                )
            )
            and _ints(binding.stage_size, 2)
            and all(1 <= dim <= pair._SCREEN_LIMIT for dim in binding.stage_size)
            and _rects(rects, binding.stage_size)
            and type(deadline) in (float, int)
            and now < deadline <= now + _REVIEW_SECONDS
            and all(map(callable, (current, approve, record_area, retire_area))),
            _ADMISSION,
        )
        self._review = AreaReview(binding, rects, deadline)
        self._owner = os.getpid(), current_thread()
        self._current, self._record, self._retire = current, record_area, retire_area
        self._streams = []
        self._remaining = 0
        self._check_binding(deadline)
        _require(
            _call(approve, _APPROVAL, self._review, deadline=deadline) is self._review
            and monotonic() < deadline,
            _APPROVAL,
        )
        self._check_binding(deadline)
        self._remaining = 2

    def _check_binding(self, deadline):
        _require(
            monotonic() < deadline
            and _call(self._current, _SOURCE, deadline=deadline) is self._review.binding
            and monotonic() < deadline,
            _SOURCE,
        )

    def _snapshot(self, rect, deadline):
        request = AreaRequest(self._review, rect)
        until = deadline - _STOP_RESERVE
        self._check_binding(until)
        stream = None
        frame = None
        try:
            try:
                frame = _call(self._record, _SOURCE, request, deadline=until)
                _require(_has_loan(frame), _FRAME)
                stream = frame.stream
                _require(
                    stream is not None
                    and all(stream is not old for old in self._streams),
                    _SOURCE,
                )
                self._streams.append(stream)
                self._check_binding(until)
                data = _packed_frame(request, frame, until)
                _require(monotonic() < until, _FRAME)
            finally:
                if _has_loan(frame):
                    _call(os.close, _FRAME, frame.fd)
        finally:
            retired = _call(self._retire, _RETIREMENT, request, deadline=deadline)
            _require(
                type(retired) is RetiredArea
                and retired.request is request
                and (stream is None or retired.stream is stream)
                and monotonic() < deadline,
                _RETIREMENT,
            )
        self._check_binding(deadline)
        rgb = bytearray(len(data) // 4 * 3)
        rgb[0::3] = data[2::4]
        rgb[1::3] = data[1::4]
        rgb[2::3] = data[0::4]
        return bytes(rgb)

    def __call__(self, rects, *, deadline):
        _require(self._owner == (os.getpid(), current_thread()), _ADMISSION)
        # Spend a sample before touching its source. Refusal poisons the rest
        # of the review, and a reentrant caller cannot start another sample.
        remaining, self._remaining = self._remaining, 0
        review = self._review
        now = monotonic()
        _require(
            remaining > 0
            and _rects(rects, review.binding.stage_size)
            and rects == review.rects
            and type(deadline) in (float, int)
            and deadline < float("inf")
            and now + _STOP_RESERVE < min(deadline, review.deadline),
            _ADMISSION,
        )
        until = min(deadline, review.deadline)
        data = tuple(self._snapshot(rect, until) for rect in rects)
        _require(monotonic() < until, _SOURCE)
        self._remaining = remaining - 1
        return data
