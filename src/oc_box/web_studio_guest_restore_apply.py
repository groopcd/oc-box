"""Unserved restore sequence for a reviewed synthetic carrier adapter."""

from copy import deepcopy
from dataclasses import dataclass
import os
from threading import current_thread

if __package__:
    from . import session_backups as backups
    from . import web_studio_guest_live_history as live
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_wire as wire
    from . import web_studio_guest_restore_delta as delta
else:
    import session_backups as backups
    import web_studio_guest_live_history as live
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_wire as wire
    import web_studio_guest_restore_delta as delta


_IMPORT = "/api/experimental/session/import"
_ACK_LIMIT = 64 * 1024
_STOCK_PAGE_SIZE = 100
# Binary64 JSON needs at most 17 significant digits. At the fixed/scientific
# boundary the longest spelling also has a sign, "0.", and five leading zeros.
_STOCK_NUMBER_BYTES = 25
_require = prepared._require


class _VerifiedSource:
    """One borrow of the exact accepted delta on the original reader."""

    __slots__ = ("_identity", "_quiet", "_witness", "_pid", "_thread")

    def __init__(self, identity, quiet, witness):
        self._identity = identity
        self._quiet = quiet
        self._witness = witness
        self._pid = os.getpid()
        self._thread = current_thread()

    def take(self, identity, quiet, deadline):
        _require(
            os.getpid() == self._pid
            and current_thread() is self._thread
            and identity is self._identity
            and quiet is self._quiet
        )
        witness, self._witness = self._witness, None
        _require(type(witness) is delta.RestoreDelta)
        witness.check(identity, deadline)
        return witness

    def __reduce__(self):
        raise TypeError("The verified Studio restore source cannot be copied.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _GuestExchangeResult:
    report: tuple
    verified_source: _VerifiedSource | None
    header: bytes | None = None
    directory: str | None = None


def _check_ack(reply, expected):
    _require(
        type(reply) is dict
        and reply.keys() == {"data"}
        and type(info := reply["data"]) is dict
        and info.get("id") == expected["id"]
        and info.get("projectID") == expected["projectID"]
        and type(info.get("location")) is dict
        and info["location"] == expected["location"]
        and ("parentID" in info) == ("parentID" in expected)
        and info.get("parentID") == expected.get("parentID")
        and "subpath" not in info
        and "workspaceID" not in info
    )


def _number_growth(value):
    if type(value) is dict:
        return sum(map(_number_growth, value.values()))
    if type(value) is list:
        return sum(map(_number_growth, value))
    if type(value) in (int, float):
        return max(0, _STOCK_NUMBER_BYTES - len(str(value)))
    return 0


def _stock_json_bound(value):
    # Key order does not affect length. ASCII escaping bounds both the stock
    # compact UTF-8 reply and the common collector's compact ASCII projection.
    return len(backups._json(value)) + _number_growth(value)


def _legacy_message_growth(message):
    # Stock 2.4.1 SessionLegacy runs at import and row decode. Its renames
    # remove the old keys; merges and schema omissions cannot copy their data.
    if message["type"] == "assistant":
        return sum(
            "state" in part
            for part in message.get("content", ())
            if part.get("type") in ("text", "reasoning")
        )  # "state" -> "native" can add one byte.
    if message["type"] != "compaction":
        return 0
    growth = len(b',"metadata":{}') if "recent" in message else 0
    context = message.get("providerContext")
    if type(context) is dict and type(entries := context.get("messages")) is list:
        for entry in entries:
            if type(entry) is dict and type(parts := entry.get("content")) is list:
                # Legacy media moves data/mediaType into media.source. Count
                # even non-media parts; only the wrapper can add bytes.
                growth += len(parts) * len(b',"media":{"source":{"type":"base64"}}')
    return growth


def _check_history_capacity(read, directory, requests, deadline):
    reads = 0

    def counted(method, route, **bounds):
        nonlocal reads
        reads += 1
        return read(method, route, **bounds)

    size = len(live.collect_checked_exports(counted, directory, deadline))
    # Stock Session.list and the message handler emit a next cursor on every
    # nonempty page, then an empty terminal page. Inserting N sessions adds at
    # most ceil(N / 100) inventory pages to the actual existing count.
    reads += (len(requests) + _STOCK_PAGE_SIZE - 1) // _STOCK_PAGE_SIZE
    for item in requests:
        live._budget(deadline)
        info, messages = item["info"], item["messages"]
        # In 2.4.1 SessionTransfer.import and SessionInfo.fromRow project
        # only these approved info fields (with a new update time), for
        # both inventory and export. Inline settled messages are encoded
        # to rows and decoded back through the same public schema; there
        # are no added parts, blob hydration or running-tool overlays.
        size += (
            2 * _stock_json_bound(info)
            + _stock_json_bound(messages)
            + sum(map(_legacy_message_growth, messages))
            + len(b'{"info":,"messages":},,')  # Export keys and two array commas.
        )
        # New messages use whole pages, one empty terminal page and one
        # export. They need no interrupted-assistant activity read.
        reads += (len(messages) + _STOCK_PAGE_SIZE - 1) // _STOCK_PAGE_SIZE + 2
        _require(reads <= wire.HISTORY_REQUESTS and size <= wire.HISTORY_LIMIT)

    # The 16 MiB per-reply limit also applies to a repaged inventory. Bound
    # the two base64url cursors with the larger directory inventory shape;
    # checked inventory IDs fit 128 ASCII characters and fresh message IDs
    # are shorter. The envelope also covers an export's {"data":...} wrapper.
    cursor_bytes = _stock_json_bound(
        {
            "directory": directory,
            "order": "asc",
            "anchor": {"id": "s" * 128, "time": 0, "direction": "previous"},
        }
    )
    envelope = len(b'{"data":[],"cursor":{"previous":"","next":""}}')
    envelope += 2 * 4 * ((cursor_bytes + 2) // 3)
    _require(size + envelope <= wire.HISTORY_LIMIT)


def apply(
    header,
    payload,
    *,
    seal,
    sequence,
    workspace,
    project,
    directory,
    identity,
    original_quiet,
    source_current,
    next_grant,
    request,
    deadline,
    retain_verified=None,
):
    """Return (outcome, attempted count, individually verified count).

    The private caller supplies independent root scope, the original retained
    quiet witness and its pinned native identity. ``source_current`` must check
    both original handles and the given (workspace, project, directory) scope;
    it returns the identical native identity only while those fences hold.
    It must tolerate the approved writes without rebasing the quiet witness.

    ``next_grant(header, ordinal, deadline)`` consumes an exact fresh frame
    only after the caller's original durable/stop check. Correlation bytes
    are not authority on their own. ``request`` is the same pinned adapter
    throughout, with bounded, strict native JSON replies and exact HTTP 200.
    The caller owns single-use header/grant admission and carrier cleanup.
    Even FULL covers only this sequence and the endpoint delta. It does not
    attribute intervening writes or authorize SETTLE. A private caller may
    retain the exact approved delta on the original read-only connection.
    """
    attempted = verified = 0
    try:
        _require(
            type(deadline) in (int, float)
            and type(identity) is live.startup.NativeIdentity
            and type(identity.version) is str
            and identity.version == live._VERSION
            and type(identity.pid) is int
            and 0 < identity.pid <= 2**31 - 1
            and type(original_quiet) is live._DataVersion
            and callable(source_current)
            and callable(next_grant)
            and callable(request)
            and (retain_verified is None or callable(retain_verified))
        )
        live._budget(deadline)
        prepared._path(directory)
        _, _, count = wire.parse_restore_header(header, seal, sequence)
        requests = backups._decode_studio_root_requests(
            wire.verify_restore_payload(header, payload),
            member_count=count,
            workspace=workspace,
            project=project,
            directory=directory,
        )
        scope = (workspace, project, directory)

        def current():
            live._budget(deadline)
            _require(
                source_current(identity, original_quiet, scope, deadline) is identity
            )
            live._budget(deadline)

        def read(method, route, *, deadline=deadline, max_body=wire.HISTORY_LIMIT):
            _require(method == "GET")
            current()
            reply = request(method, route, deadline=deadline, max_body=max_body)
            current()
            return reply

        port = live.native.named_native_port(identity.url)
        _require(identity.url == f"http://127.0.0.1:{port}")
        info = live.native.named_native_info(
            read("GET", "/api/info", max_body=8192), identity.version, identity.url
        )
        _require(info["pid"] == identity.pid)
        planned = tuple(
            (
                item["info"]["id"],
                item["info"].get("parentID"),
                tuple(message["id"] for message in item["messages"]),
            )
            for item in requests
        )
        current()
        baseline = delta.RestoreDelta(
            original_quiet,
            binding=identity,
            project=project,
            directory=directory,
            sessions=planned,
            deadline=deadline,
        )
        backups._verify_studio_fresh_ids(read, tuple(row[0] for row in planned))
        live.native.history_source_quiet(read, deadline=deadline, exact=True)
        baseline.check(identity, deadline)
        _check_history_capacity(read, directory, requests, deadline)
        current()
        baseline.check(identity, deadline)
        for ordinal, item in enumerate(requests, 1):
            body = deepcopy(item)
            current()
            wire.parse_restore_grant(
                next_grant(header, ordinal, deadline), header, ordinal
            )
            current()
            if ordinal == 1:
                # The original stamp may advance only across the full batch.
                baseline.check(identity, deadline)
            attempted = ordinal
            reply = request(
                "POST", _IMPORT, body, deadline=deadline, max_body=_ACK_LIMIT
            )
            current()
            _check_ack(reply, item["info"])
            backups._verify_studio_root_imports(read, [item])
            verified = ordinal

        current()
        baseline.verify(identity, deadline)
        # Re-read earlier members after all imports, under the accepted stamp.
        backups._verify_studio_root_imports(read, requests)
        live.native.history_source_quiet(read, deadline=deadline, exact=True)
        current()
        baseline.check(identity, deadline)
        if retain_verified is not None:
            retain_verified(_VerifiedSource(identity, original_quiet, baseline))
        return wire.RestoreOutcome.FULL, attempted, verified
    except (KeyboardInterrupt, Exception):
        # A lost or invalid reply may follow a commit. Never probe through that
        # failure or dispatch another import; retain only the verified prefix.
        outcome = (
            wire.RestoreOutcome.UNCERTAIN if attempted else wire.RestoreOutcome.REFUSED
        )
        return outcome, attempted, verified


def exchange(header, *, seal, sequence, deadline, read_frame, write_frame, **native):
    """Run one private, framed exchange using the caller's original handles.

    The caller must own the single header receive boundary and the authenticated
    writer adapter. The returned report is not permission to enter SETTLE.
    """
    _require(callable(read_frame) and callable(write_frame))
    live._budget(deadline)
    size, _, _ = wire.parse_restore_header(header, seal, sequence)
    payload = wire.verify_restore_payload(header, read_frame(size, deadline))
    partial_write = False

    def send(frame, until):
        nonlocal partial_write
        partial_write = True
        size = write_frame(frame, until)
        _require(type(size) is int and size == len(frame))
        partial_write = False

    def grant(request_header, ordinal, until):
        _require(request_header is header)
        send(wire.restore_query(header, ordinal), until)
        return read_frame(wire.RESTORE_GRANT_SIZE, until)

    retained = []
    report = apply(
        header,
        payload,
        seal=seal,
        sequence=sequence,
        deadline=deadline,
        next_grant=grant,
        retain_verified=retained.append,
        **native,
    )
    _require(not partial_write)
    send(wire.restore_result(header, *report), deadline)
    if report[0] is wire.RestoreOutcome.FULL:
        _require(len(retained) == 1)
        return _GuestExchangeResult(report, retained[0], header, native["directory"])
    return _GuestExchangeResult(report, None)


def collect_restored_history(result, identity, quiet, *, fenced, deadline):
    """Prepare a separate checked frame, without adopting it for retirement."""
    _require(
        type(result) is _GuestExchangeResult
        and result.report[0] is wire.RestoreOutcome.FULL
        and type(result.verified_source) is _VerifiedSource
    )
    witness = result.verified_source.take(identity, quiet, deadline)
    captured = []

    def collect(request):
        captured.append(
            live.collect_checked_exports(request, result.directory, deadline)
        )

    _require(
        live.observe_restored_quiet(
            identity, quiet, witness, fenced=fenced, deadline=deadline, during=collect
        )
        is identity
        and len(captured) == 1
    )
    payload = captured[0]
    return wire.restore_checked_frame(result.header, payload), payload
