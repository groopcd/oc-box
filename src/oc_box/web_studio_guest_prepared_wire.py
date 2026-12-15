"""Typed prepared frames on the original resident authority pipes."""

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
import re
from struct import Struct

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from .web_studio_guest_resident_authority import MAX_SEQUENCE, SEAL_SIZE
else:
    import web_studio_guest_prepared_profile as prepared
    from web_studio_guest_resident_authority import MAX_SEQUENCE, SEAL_SIZE


REQUEST = b"\xb3OGA\x01"
SETTLE = b"\xb4OGA\x01"
CHECKED = b"\xb5OGA\x01"
FINALIZE = b"\xb6OGA\x01"
FINAL_READY = b"\xb7OGA\x01"
TREE_CHECK = b"\xb8OGA\x01"
TREE_RESULT = b"\xb9OGA\x02"
RESTORE_HEADER = b"\xbaOGA\x01"
RESTORE_GRANT = b"\xbbOGA\x01"
RESTORE_RESULT = b"\xbcOGA\x01"
RESTORE_QUERY = b"\xbdOGA\x01"
RESTORE_CHECKED = b"\xbeOGA\x01"
RESTORE_SNAPSHOT = b"\xbfOGA\x01"
RESTORE_CHECKED_END = b"\xc0OGA\x01"
TERMINAL_PIN = b"\xc1OGA\x01"
TERMINAL_BIND = b"\xc2OGA\x01"
TERMINAL_EXIT = b"\xc3OGA\x01"
TERMINAL_ACK = b"\xc4OGA\x01"
TERMINAL_CREATE = b"\xc5OGA\x01"
TERMINAL_CREATE_RESULT = b"\xc6OGA\x01"
TERMINAL_INTENT = b"\xc7OGA\x01"  # Pre-spawn scope variant, not a terminal operation.
TERMINAL_SIZE = 384
TERMINAL_ACK_SIZE = len(TERMINAL_ACK) + SEAL_SIZE + 32
TERMINAL_CREATE_RESULT_SIZE = (
    len(TERMINAL_CREATE_RESULT) + SEAL_SIZE + 32 + TERMINAL_SIZE
)
TERMINAL_SECONDS = 10
TREE_SECONDS = 5
TREE_ROOT_SIZE = 128
TREE_REQUEST_SIZE = len(TREE_CHECK) + 16 + 32 + TREE_ROOT_SIZE + 32
TREE_RESULT_SIZE = len(TREE_RESULT) + 16 + 32 + 2
TREE_LIMIT = 50
RESTORE_LIMIT = 8 * 1024 * 1024
RESTORE_MEMBER_LIMIT = 50
_RESTORE_FIELDS = Struct(f">{SEAL_SIZE}sII32sB")
RESTORE_HEADER_SIZE = len(RESTORE_HEADER) + _RESTORE_FIELDS.size
RESTORE_GRANT_SIZE = len(RESTORE_GRANT) + 32 + 1
RESTORE_QUERY_SIZE = len(RESTORE_QUERY) + 32 + 1
RESTORE_RESULT_SIZE = len(RESTORE_RESULT) + 32 + 3
RESTORE_CHECKED_SIZE = len(RESTORE_CHECKED) + 32 + 4 + 32
RESTORE_SNAPSHOT_SIZE = len(RESTORE_SNAPSHOT) + 32
RESTORE_CHECKED_END_SIZE = len(RESTORE_CHECKED_END) + 32
HISTORY_LIMIT = 16 * 1024 * 1024
HISTORY_REQUESTS = 256
READY = "oc-box.studio-guest-prepared/1"
SIZE = 4096  # One atomic Linux pipe write; never stream a partial scope.
_require = prepared._require


@dataclass(frozen=True, slots=True, repr=False)
class TerminalPin:
    root: str


@dataclass(frozen=True, slots=True, repr=False)
class TerminalCreate:
    root: str


@dataclass(frozen=True, slots=True, repr=False)
class TerminalBind:
    pty: str
    pid: int


@dataclass(frozen=True, slots=True, repr=False)
class TerminalExit:
    pty: str
    pid: int


_TERMINAL_TYPES = {
    TERMINAL_PIN: TerminalPin,
    TERMINAL_CREATE: TerminalCreate,
    TERMINAL_BIND: TerminalBind,
    TERMINAL_EXIT: TerminalExit,
}


def terminal_frame(record, seal, sequence):
    _require(
        type(seal) is bytes
        and len(seal) == SEAL_SIZE
        and type(sequence) is int
        and 1 <= sequence <= MAX_SEQUENCE
    )
    kind = type(record)
    if kind in (TerminalPin, TerminalCreate):
        _require(
            type(record.root) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", record.root)
        )
        tag = TERMINAL_PIN if kind is TerminalPin else TERMINAL_CREATE
        values = (record.root,)
    else:
        _require(
            kind in (TerminalBind, TerminalExit)
            and type(record.pty) is str
            and re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", record.pty)
            and type(record.pid) is int
            and 1 < record.pid <= 2**31 - 1
        )
        tag, values = TERMINAL_BIND, (record.pty, record.pid)
        if kind is TerminalExit:
            tag = TERMINAL_EXIT
    body = json.dumps(values, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    frame = tag + seal + sequence.to_bytes(4, "big") + body
    _require(len(frame) < TERMINAL_SIZE)
    return frame.ljust(TERMINAL_SIZE, b"\0")


def parse_terminal_frame(frame, seal, sequence):
    _require(type(frame) is bytes and len(frame) == TERMINAL_SIZE)
    prefix_size = len(TERMINAL_PIN)
    try:
        constructor = _TERMINAL_TYPES[frame[:prefix_size]]
        body = frame[prefix_size + SEAL_SIZE + 4 :].rstrip(b"\0")
        values = json.loads(body.decode("ascii"))
        _require(type(values) is list)
        record = constructor(*values)
        _require(terminal_frame(record, seal, sequence) == frame)
        return record
    except (KeyError, ValueError, UnicodeError, TypeError, RecursionError):
        raise prepared.PreparedProfileError() from None


def terminal_ack(seal, frame):
    _require(type(seal) is bytes and len(seal) == SEAL_SIZE)
    _require(type(frame) is bytes and len(frame) == TERMINAL_SIZE)
    return TERMINAL_ACK + seal + hashlib.sha256(frame).digest()


def _terminal_create_prefix(request, seal, sequence):
    _require(type(parse_terminal_frame(request, seal, sequence)) is TerminalCreate)
    return TERMINAL_CREATE_RESULT + seal + hashlib.sha256(request).digest()


def terminal_create_result(request, seal, sequence, created):
    """Report a checked PTY or a positive refusal before dispatch."""
    prefix = _terminal_create_prefix(request, seal, sequence)
    if created is None:
        return prefix + bytes(TERMINAL_SIZE)
    _require(type(created) is TerminalBind)
    return prefix + terminal_frame(created, seal, sequence)


def parse_terminal_create_result(frame, request, seal, sequence):
    prefix = _terminal_create_prefix(request, seal, sequence)
    _require(
        type(frame) is bytes
        and len(frame) == TERMINAL_CREATE_RESULT_SIZE
        and frame.startswith(prefix)
    )
    body = frame[len(prefix) :]
    if body == bytes(TERMINAL_SIZE):
        return None
    created = parse_terminal_frame(body, seal, sequence)
    _require(type(created) is TerminalBind)
    return created


class TreePathKind(Enum):
    """Uniform raw SQLite path kind, qualified by the normalized tree digest."""

    NULL = b"0"
    EMPTY = b"e"
    NONEMPTY = b"p"


def final_request(seal, payload):
    _require(type(seal) is bytes and len(seal) == 16)
    _require(type(payload) is bytes and 0 < len(payload) <= HISTORY_LIMIT)
    return FINALIZE + seal + hashlib.sha256(payload).digest()


def tree_digest(rows):
    return hashlib.sha256(
        json.dumps(
            rows, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode("ascii")
    ).digest()


def tree_request(final, root, digest):
    _require(type(root) is str and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", root))
    _require(type(digest) is bytes and len(digest) == 32)
    return (
        TREE_CHECK
        + final[len(FINALIZE) :]
        + root.encode("ascii").ljust(TREE_ROOT_SIZE, b"\0")
        + digest
    )


def tree_choice(request, final):
    prefix = TREE_CHECK + final[len(FINALIZE) :]
    _require(len(request) == TREE_REQUEST_SIZE and request.startswith(prefix))
    root = request[len(prefix) : -32].rstrip(b"\0").decode("ascii")
    digest = request[-32:]
    _require(tree_request(final, root, digest) == request)
    return root, digest


def tree_result(seal, request, matched, path_kind=None):
    _require(
        type(matched) is bool
        and (path_kind is None or (matched and type(path_kind) is TreePathKind))
    )
    return (
        TREE_RESULT
        + seal
        + hashlib.sha256(request).digest()
        + (b"y" if matched else b"n")
        + (b"-" if path_kind is None else path_kind.value)
    )


def parse_tree_result(reply, seal, request):
    _require(type(reply) is bytes and len(reply) == TREE_RESULT_SIZE)
    matched, kind = reply[-2:-1] == b"y", reply[-1:]
    try:
        path_kind = None if kind == b"-" else TreePathKind(kind)
    except ValueError:
        raise prepared.PreparedProfileError() from None
    _require(reply == tree_result(seal, request, matched, path_kind))
    return matched, path_kind


class RestoreOutcome(Enum):
    """Candidate report; even FULL is neither checked history nor authority."""

    REFUSED = b"n"
    FULL = b"y"
    UNCERTAIN = b"?"


def _check_restore_limits(sequence, size, member_count):
    _require(
        type(sequence) is int
        and 1 <= sequence <= MAX_SEQUENCE
        and 1 <= size <= RESTORE_LIMIT
        and type(member_count) is int
        and 1 <= member_count <= RESTORE_MEMBER_LIMIT
    )


def _restore_fields(header):
    _require(
        type(header) is bytes
        and len(header) == RESTORE_HEADER_SIZE
        and header.startswith(RESTORE_HEADER)
    )
    fields = _RESTORE_FIELDS.unpack_from(header, len(RESTORE_HEADER))
    _, sequence, size, _, member_count = fields
    _check_restore_limits(sequence, size, member_count)
    return fields


def restore_header(seal, sequence, payload, member_count):
    """Bind the exact opaque body and the reviewed member count."""
    _require(type(seal) is bytes and len(seal) == SEAL_SIZE and type(payload) is bytes)
    size = len(payload)
    _check_restore_limits(sequence, size, member_count)
    digest = hashlib.sha256(payload).digest()
    return RESTORE_HEADER + _RESTORE_FIELDS.pack(
        seal, sequence, size, digest, member_count
    )


def parse_restore_header(header, seal, sequence):
    """Return size, SHA-256 and member count for the expected seal and sequence."""
    seen_seal, seen_sequence, size, digest, member_count = _restore_fields(header)
    _require(
        type(seal) is bytes
        and seal == seen_seal
        and type(sequence) is int
        and sequence == seen_sequence
    )
    return size, digest, member_count


def verify_restore_payload(header, payload):
    """Check exact bytes after reading the bounded body, without interpreting it."""
    _, _, size, digest, _ = _restore_fields(header)
    _require(
        type(payload) is bytes
        and len(payload) == size
        and hashlib.sha256(payload).digest() == digest
    )
    return payload


def _restore_member(tag, header, ordinal):
    member_count = _restore_fields(header)[-1]
    _require(type(ordinal) is int and 1 <= ordinal <= member_count)
    return tag + hashlib.sha256(header).digest() + bytes((ordinal,))


def restore_query(header, ordinal):
    """Request one correlated grant; this frame does not authorize dispatch."""
    return _restore_member(RESTORE_QUERY, header, ordinal)


def parse_restore_query(frame, header, ordinal):
    _require(type(frame) is bytes and frame == restore_query(header, ordinal))
    return ordinal


def restore_grant(header, ordinal):
    """Encode the 1-based member correlation; the caller owns dispatch checks."""
    return _restore_member(RESTORE_GRANT, header, ordinal)


def parse_restore_grant(frame, header, ordinal):
    """Match only the caller's next expected member; no consumption is recorded."""
    _require(type(frame) is bytes and frame == restore_grant(header, ordinal))
    return ordinal


def restore_result(header, outcome, attempted, verified):
    """Encode counts for ordered prefixes of the reviewed members.

    REFUSED means no member was attempted. UNCERTAIN can include every member
    verified individually if the final whole-store check did not verify.
    """
    member_count = _restore_fields(header)[-1]
    _require(
        type(outcome) is RestoreOutcome
        and type(attempted) is int
        and type(verified) is int
        and 0 <= verified <= attempted <= member_count
    )
    if outcome is RestoreOutcome.REFUSED:
        _require(attempted == 0)
    elif outcome is RestoreOutcome.FULL:
        _require(verified == member_count)
    else:
        _require(attempted > 0)
    return (
        RESTORE_RESULT
        + hashlib.sha256(header).digest()
        + outcome.value
        + bytes((attempted, verified))
    )


def parse_restore_result(frame, header):
    """Return a structurally coherent candidate report bound to this header."""
    _require(type(frame) is bytes and len(frame) == RESTORE_RESULT_SIZE)
    try:
        outcome = RestoreOutcome(frame[-3:-2])
    except ValueError:
        raise prepared.PreparedProfileError() from None
    attempted, verified = frame[-2:]
    _require(frame == restore_result(header, outcome, attempted, verified))
    return outcome, attempted, verified


def restore_checked_frame(header, payload):
    """Correlate a bounded checked snapshot to the exact restore batch."""
    _restore_fields(header)
    _require(type(payload) is bytes and 0 < len(payload) <= HISTORY_LIMIT)
    return (
        RESTORE_CHECKED
        + hashlib.sha256(header).digest()
        + len(payload).to_bytes(4, "big")
        + hashlib.sha256(payload).digest()
    )


def restore_snapshot_request(header):
    """Request readback of this exact batch, never an ordinary SETTLE."""
    _restore_fields(header)
    return RESTORE_SNAPSHOT + hashlib.sha256(header).digest()


def restore_checked_size(frame, header):
    """Verify the frame boundary before reading a snapshot body."""
    _restore_fields(header)
    prefix = RESTORE_CHECKED + hashlib.sha256(header).digest()
    _require(
        type(frame) is bytes
        and len(frame) == RESTORE_CHECKED_SIZE
        and frame.startswith(prefix)
    )
    size = int.from_bytes(frame[len(prefix) : -32], "big")
    _require(0 < size <= HISTORY_LIMIT)
    return size


def restore_checked_end(frame, header):
    """Confirm this exact batch and body only after the final source check."""
    restore_checked_size(frame, header)
    return RESTORE_CHECKED_END + hashlib.sha256(frame).digest()


def _hex(value, size):
    _require(type(value) is str and re.fullmatch(rf"[0-9a-f]{{{size * 2}}}", value))
    return bytes.fromhex(value)


def _stamp(value, size):
    _require(type(value) is list and len(value) == size)
    _require(all(type(item) is int and -(2**63) <= item < 2**64 for item in value))
    return tuple(value)


def _row(scope):
    e = scope.evidence
    row = [
        scope.run,
        scope.seal.hex(),
        scope.cwd,
        scope.home,
        [
            e.roots,
            [*e.profile[:-1], e.profile[-1].hex()],
            e.database,
            e.wal,
            e.shm,
            e.store.hex(),
        ],
    ]
    review = scope.native_send_review
    intent = scope.terminal_intent
    if intent is not None:
        _require(type(intent) is prepared.TerminalIntent)
        row.append([intent.root])
    if review is not None:
        _require(
            type(review) is prepared.NativeSendReview
            and (intent is None or review.root == intent.root)
        )
        row.append([review.root, review.provider_id, review.model_id])
    return row


def encode(scope):
    _require(type(scope) is prepared.PreparedScope)
    tag = TERMINAL_INTENT if scope.terminal_intent is not None else b""
    raw = tag + json.dumps(
        _row(scope), ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")
    _require(0 < len(raw) < SIZE)
    return raw.ljust(SIZE, b"\0")


def decode(frame, seal):
    _require(type(frame) is bytes and len(frame) == SIZE and frame.endswith(b"\0"))
    terminal = frame.startswith(TERMINAL_INTENT)
    body = frame[len(TERMINAL_INTENT) :] if terminal else frame
    try:
        run, token, cwd, home, evidence, *reviews = json.loads(
            body.rstrip(b"\0").decode("ascii")
        )
        review = intent = None
        if terminal:
            _require(1 <= len(reviews) <= 2)
            row, *reviews = reviews
            _require(type(row) is list and len(row) == 1)
            intent = prepared.TerminalIntent(*row)
        _require(len(reviews) <= 1)
        if reviews:
            (row,) = reviews
            _require(type(row) is list and len(row) == 3)
            review = prepared.NativeSendReview(*row)
        workspace, container, started, generation = run
        _hex(workspace, 16)
        _hex(container, 32)
        _hex(generation, 16)
        _require(
            type(started) is str
            and re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})",
                started,
            )
        )
        _require(_hex(token, 16) == seal)
        prepared._locations(cwd, home, guest=True)
        roots, profile, database, wal, shm, companions = evidence
        _require(
            type(roots) is list and len(roots) == 10 and (wal is None) == (shm is None)
        )
        observed = prepared.PreparedEvidence(
            tuple(_stamp(row, 3) for row in roots[:9])
            + (None if roots[9] is None else _stamp(roots[9], 3),),
            (*_stamp(profile[:-1], 6), _hex(profile[-1], 32)),
            _stamp(database, 6),
            None if wal is None else _stamp(wal, 6),
            None if shm is None else _stamp(shm, 6),
            _hex(companions, 32),
        )
        scope = prepared.PreparedScope(
            tuple(run), seal, cwd, home, observed, review, intent
        )
        _require(encode(scope) == frame)
        return scope
    except (ValueError, TypeError, IndexError, RecursionError, UnicodeError):
        raise prepared.PreparedProfileError() from None


def receive(authority, deadline):
    _require(type(authority) is prepared.GuestAuthority and authority._sequence == 1)
    _require(not authority._events(deadline))
    request = REQUEST + authority._seal
    _require(os.write(authority._tx[0], request) == len(request))
    return decode(authority._read(SIZE, deadline), authority._seal)
