"""Private standard-CLI V2 service lease for credential refresh and migration.

Used inside a workspace (and offline fixtures). Secret input/output stays in
memory/pipes; a fresh --stdio server never elects or modifies a shared service.
"""

import base64
import builtins
import contextlib
from functools import partial
import hashlib
from http.client import HTTPConnection, IncompleteRead
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from urllib.parse import quote, urlparse
from urllib.error import HTTPError, URLError
from urllib.request import HTTPErrorProcessor, Request, build_opener, ProxyHandler

if __package__:
    from .web_named_native_profile import (
        named_native_info,
        named_native_json,
        named_native_port,
        is_studio_version,
        named_native_supports,
    )
elif globals().get("__spec__") is not None:
    # A real flat import has a module spec. The offline safeguard probe
    # instead embeds this ordinary bridge in an isolated namespace with no
    # importable checkout. Named workers embed their audited profile directly.
    from web_named_native_profile import (
        named_native_info,
        named_native_json,
        named_native_port,
        is_studio_version,
        named_native_supports,
    )


def require_control_pipe():
    """Refuse credential-bearing readiness on a terminal or a disk file."""
    descriptor = sys.stdout.fileno()
    mode = os.fstat(descriptor).st_mode
    if stat.S_ISFIFO(mode):
        return descriptor
    if stat.S_ISSOCK(mode):
        # Some exec transports supply a local stream socket instead of a pipe.
        with socket.socket(fileno=os.dup(descriptor)) as channel:
            if channel.family == socket.AF_UNIX and channel.type == socket.SOCK_STREAM:
                channel.getpeername()
                return descriptor
    raise ValueError("Private OpenCode control output requires a local pipe or socket.")


def write_control_record(descriptor, record):
    """Send a bounded readiness frame to the already-checked control channel."""
    frame = (json.dumps(record) + "\n").encode("utf-8")
    if len(frame) > 4096:
        raise ValueError("Invalid private OpenCode control record.")
    while frame:
        size = os.write(descriptor, frame)
        if size <= 0:
            raise OSError("Private OpenCode control channel closed.")
        frame = frame[size:]


# Constant, secret-free explanations that may be shown on the host. Only these
# exact strings are ever surfaced; every other failure stays generic because
# native errors can contain credential-bearing request/response data.
ENDPOINT = "Invalid private OpenCode 2.x endpoint."
NOT_READY = "Private OpenCode 2.x server did not become ready."
READINESS = "Invalid private OpenCode 2.x readiness response."
BUILD_PLUGIN_FAILED = "The oc-box Build permissions plugin failed to activate."
BUILD_PLUGIN_TIMEOUT = "Timed out waiting for the oc-box Build permissions plugin."
INVENTORY = "Invalid OpenCode 2.x session inventory."
INVENTORY_ENTRY = "Invalid OpenCode 2.x session inventory entry."
INVENTORY_INCONSISTENT = "Inconsistent OpenCode 2.x session inventory."
INVENTORY_CURSOR = "Invalid OpenCode 2.x session inventory cursor."
PURGE_HOME_SCOPE = (
    "Guarded purge requires exactly one verified native history store in the private home; "
    "preserve any other or unverified history separately."
)
PURGE_PROJECT_SCOPE = "Guarded purge found native history outside the workspace project; preserve it separately."
PURGE_INVENTORY = "Guarded purge could not verify a complete native history inventory."
PURGE_REVERT = (
    "Guarded purge found a staged native revert; resolve it in OpenCode before purging."
)
PURGE_METADATA_SCHEMA = "Guarded purge found unsupported session metadata."
PURGE_METADATA_LIMIT = "Guarded purge session metadata exceeds the verification limits."
PURGE_METADATA_PROJECTION = "Guarded purge found persisted session metadata missing or different in the native projection."
PURGE_METADATA_CHANGED = "Guarded purge session metadata changed during verification."
PURGE_TRANSCRIPT_SCHEMA = (
    "Guarded purge found an unsupported stored transcript or part layout."
)
PURGE_TRANSCRIPT_LIMIT = "Guarded purge transcript exceeds the verification limits."
PURGE_TRANSCRIPT_PROJECTION = "Guarded purge found persisted transcript data missing or different in the native projection."
PURGE_TRANSCRIPT_CHANGED = "Guarded purge transcript changed during verification."
HISTORY = "Invalid OpenCode 2.x projected history."
HISTORY_MESSAGE = "Invalid OpenCode 2.x projected message."
HISTORY_INCONSISTENT = "Inconsistent OpenCode 2.x projected history."
HISTORY_CURSOR = "Invalid OpenCode 2.x projected history cursor."
EXPORT = "Invalid OpenCode 2.x history export."
ACTIVITY = "Invalid OpenCode 2.x activity response."
HISTORY_TRANSPORT = "Private OpenCode 2.x history source connection was interrupted."
UNSETTLED = "OpenCode 2.x history is unsettled; retry sync after completion."
CHANGED = "OpenCode 2.x history changed or omitted messages; retry sync."
WORKER = "OpenCode 2.x history worker failed."
# Refuses one session only; history helpers keep serving the others.
OVERSIZED = "OpenCode 2.x session export exceeds oc-box's size limit."
HISTORY_WORKER_PROTOCOL = "oc-box.history/1"
GUEST_OWNER_PROTOCOL = "oc-box.studio-guest-owner/1"
GUEST_OWNER_VERSION = "2.4.1"
HISTORY_WORKER_CONTROL = 65536
HISTORY_WORKER_ACTIVITY_PAYLOAD = 256 * 1024
HISTORY_WORKER_SESSIONS_PAYLOAD = 16 * 1024 * 1024
HISTORY_WORKER_DB_HASHES_PAYLOAD = 16 * 1024 * 1024
HISTORY_WORKER_EXPORT_PAYLOAD = 512 * 1024 * 1024
HISTORY_WORKER_PAYLOAD = HISTORY_WORKER_EXPORT_PAYLOAD
HISTORY_WORKER_EXPORT_FLOOR = 128 * 1024 * 1024
HISTORY_WORKER_TIMEOUT = 600


def history_worker_payload_limit(action, archive_service=None):
    """Return the memory-safe per-action host payload ceiling for history workers."""
    if action == "activity":
        return min(HISTORY_WORKER_ACTIVITY_PAYLOAD, HISTORY_WORKER_PAYLOAD)
    if action == "sessions":
        return min(HISTORY_WORKER_SESSIONS_PAYLOAD, HISTORY_WORKER_PAYLOAD)
    if action == "db_session_hashes":
        return min(HISTORY_WORKER_DB_HASHES_PAYLOAD, HISTORY_WORKER_PAYLOAD)
    if action in ("export", "export-wire"):
        ceiling = min(HISTORY_WORKER_EXPORT_PAYLOAD, HISTORY_WORKER_PAYLOAD)
        if ceiling <= HISTORY_WORKER_EXPORT_FLOOR:
            return ceiling
        if archive_service is None:
            try:
                if __package__:
                    from . import host_archive_service as archive_service
                else:
                    import host_archive_service as archive_service
            except ImportError:
                return ceiling
        return min(
            ceiling,
            max(HISTORY_WORKER_EXPORT_FLOOR, archive_service.direct_archive_limit()),
        )
    raise FixedError(WORKER)


HISTORY_WORKER_ACTION_TIMEOUT = 180
FIXED_MESSAGES = frozenset(
    (
        ENDPOINT,
        NOT_READY,
        READINESS,
        BUILD_PLUGIN_FAILED,
        BUILD_PLUGIN_TIMEOUT,
        INVENTORY,
        INVENTORY_ENTRY,
        INVENTORY_INCONSISTENT,
        INVENTORY_CURSOR,
        PURGE_HOME_SCOPE,
        PURGE_PROJECT_SCOPE,
        PURGE_INVENTORY,
        PURGE_REVERT,
        PURGE_METADATA_SCHEMA,
        PURGE_METADATA_LIMIT,
        PURGE_METADATA_PROJECTION,
        PURGE_METADATA_CHANGED,
        PURGE_TRANSCRIPT_SCHEMA,
        PURGE_TRANSCRIPT_LIMIT,
        PURGE_TRANSCRIPT_PROJECTION,
        PURGE_TRANSCRIPT_CHANGED,
        HISTORY,
        HISTORY_MESSAGE,
        HISTORY_INCONSISTENT,
        HISTORY_CURSOR,
        EXPORT,
        ACTIVITY,
        HISTORY_TRANSPORT,
        UNSETTLED,
        CHANGED,
        WORKER,
        OVERSIZED,
    )
)
# Refusals that only mean "not settled right now". The sync loop continues with
# other sessions after these; every other fixed message still aborts the sync.
PENDING_MESSAGES = frozenset((UNSETTLED, CHANGED))
INTERRUPTED = "ocBoxInterrupted"
MARKER = "oc-box-fixed: "
PENDING_REASON_MARKER = "oc-box-history-pending: "
UNSETTLED_REASONS = {
    "assistant-tail": "unfinished assistant message at the end of the session",
    "running-shell": "direct shell still marked running",
    "running-compaction": "compaction still marked running",
    "active-session": "session still active with unfinished assistant history",
}
PENDING_REASONS = {
    **UNSETTLED_REASONS,
    "source-changed": "source changed during export",
    "unavailable": "reason unavailable",
}


class FixedError(ValueError):
    """Carries only one of FIXED_MESSAGES; safe to show on the host."""

    def __init__(self, message):
        assert message in FIXED_MESSAGES
        super().__init__(message)


class UnsettledExport(FixedError):
    """Keep the original fixed refusal and an allowlisted diagnostic reason."""

    def __init__(self, reason):
        assert reason in UNSETTLED_REASONS
        super().__init__(UNSETTLED)
        self.reason = reason


def fixed_message(stderr):
    """Return the whitelisted explanation from a failed bridge, else None."""
    for line in reversed((stderr or "").splitlines()):
        if line.startswith(MARKER) and line[len(MARKER) :] in FIXED_MESSAGES:
            return line[len(MARKER) :]
    return None


def pending_reason(stderr):
    """Read an allowlisted detail paired with the latest fixed refusal."""
    lines = (stderr or "").splitlines()
    for index in range(len(lines) - 1, -1, -1):
        line = lines[index]
        if not line.startswith(MARKER) or line[len(MARKER) :] not in FIXED_MESSAGES:
            continue
        if line == MARKER + CHANGED:
            return "source-changed"
        if line == MARKER + UNSETTLED and index + 1 < len(lines):
            detail = lines[index + 1]
            if detail.startswith(PENDING_REASON_MARKER):
                reason = detail[len(PENDING_REASON_MARKER) :]
                if reason in UNSETTLED_REASONS:
                    return reason
        break
    return "unavailable"


def _deadline_timeout(deadline, maximum=60):
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise FixedError(NOT_READY)
    return min(maximum, remaining)


def _deadline_http(
    parsed, method, path, data, headers, deadline, *, max_body=None, decode=None
):
    """Public HTTPConnection socket access keeps every I/O within one budget."""
    connection = HTTPConnection(
        parsed.hostname, parsed.port, timeout=_deadline_timeout(deadline)
    )
    try:
        connection.connect()
        stream = connection.sock
        stream.settimeout(_deadline_timeout(deadline))
        connection.request(method, path, body=data, headers=headers)
        stream.settimeout(_deadline_timeout(deadline))
        with connection.getresponse() as response:
            if max_body is not None:
                # The bounded mode is the exact named readiness probe, not the
                # ordinary native JSON API. Never follow redirects or cookies.
                headers = response.headers
                if (
                    response.status != 200
                    or headers.get_all("Content-Type") != ["application/json"]
                    or headers.get_all("Content-Encoding", []) not in ([], ["identity"])
                    or any(
                        key in headers
                        for key in (
                            "Location",
                            "Set-Cookie",
                            "Set-Cookie2",
                            "Transfer-Encoding",
                        )
                    )
                ):
                    raise FixedError(READINESS)
            if response.status >= 400:
                raise HTTPError(
                    path, response.status, "Private request failed", {}, None
                )
            chunks, size = [], 0
            while not response.isclosed():
                stream.settimeout(_deadline_timeout(deadline))
                chunk = response.read1(
                    65536 if max_body is None else max_body + 1 - size
                )
                if not chunk:
                    break
                size += len(chunk)
                if max_body is not None and size > max_body:
                    raise FixedError(READINESS)
                chunks.append(chunk)
            _deadline_timeout(deadline)
            body = b"".join(chunks)
            if max_body is not None:
                if headers.get_all("Content-Length") != [str(len(body))]:
                    raise FixedError(READINESS)
                value = (decode or named_native_json)(body)
            else:
                value = json.loads(body) if body else None
            _deadline_timeout(deadline)
            return value
    finally:
        connection.close()


_QUIET_EXPORT_WIRE_LIMIT = 16 * 1024 * 1024


def _read_quiet_wire(body):
    """Return parsed native data and only an eligible original UTF-8 body."""
    # Do not forward bytes for hidden/ignored keys or non-UTF-8 encodings.
    # Keep the prior JSON projection as the fallback.
    if (
        not body
        or len(body) > _QUIET_EXPORT_WIRE_LIMIT
        or not body.startswith(b'{"data":')
    ):
        return (json.loads(body) if body else None), b""
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return json.loads(body), b""
    duplicate = False

    def object_from_pairs(pairs):
        nonlocal duplicate
        value = dict(pairs)
        duplicate |= len(value) != len(pairs)
        return value

    value = json.loads(text, object_pairs_hook=object_from_pairs)
    if not isinstance(value, dict) or set(value) != {"data"}:
        return value, b""
    return value, b"" if duplicate else body


class _NoHistoryRedirect(HTTPErrorProcessor):
    def http_response(self, request, response):
        # Refuse before urllib can invoke a handler with the lease credential.
        if 300 <= response.code < 400:
            response.close()
            raise FixedError(ENDPOINT)
        return super().http_response(request, response)

    https_response = http_response


def endpoint_request(endpoint, *, no_redirect=False):
    """Use a private loopback endpoint without persisting its credentials."""
    address, password = endpoint["url"], endpoint["password"]
    parsed = urlparse(address)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or not isinstance(password, str)
        or not password
    ):
        raise FixedError(ENDPOINT)
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()
    handlers = [ProxyHandler({})]
    if no_redirect:
        handlers.append(_NoHistoryRedirect())
    opener = build_opener(*handlers)

    def request(
        method, path, data=None, *, deadline=None, max_body=None, raw=False, decode=None
    ):
        headers = {"Authorization": auth, "Content-Type": "application/json"}
        encoded = json.dumps(data).encode() if data is not None else None
        if (
            raw
            and (deadline is not None or max_body is not None)
            or decode is not None
            and (deadline is None or max_body is None)
        ):
            raise FixedError(READINESS)
        if deadline is not None:
            if max_body is not None:
                return _deadline_http(
                    parsed,
                    method,
                    path,
                    encoded,
                    headers,
                    deadline,
                    max_body=max_body,
                    **({"decode": decode} if decode is not None else {}),
                )
            return _deadline_http(parsed, method, path, encoded, headers, deadline)
        if max_body is not None:
            raise FixedError(READINESS)
        req = Request(
            address.rstrip("/") + path,
            method=method,
            data=encoded,
            headers=headers,
        )
        with opener.open(req, timeout=60) as response:
            body = response.read()
            if not raw:
                return json.loads(body) if body else None
            return _read_quiet_wire(body)

    request.endpoint = {"url": address, "password": password}
    return request


def live_history_request(request, method, path, **options):
    """Classify only connection failures from an ordinary live history GET."""
    try:
        return request(method, path, **options)
    except (ConnectionError, TimeoutError, IncompleteRead):
        raise FixedError(HISTORY_TRANSPORT) from None
    except URLError as error:
        if not isinstance(error, HTTPError) and isinstance(
            error.reason, (ConnectionError, TimeoutError)
        ):
            raise FixedError(HISTORY_TRANSPORT) from None
        raise


def session_inventory(request, directory):
    """Read every page, including children and archived sessions, or fail closed."""
    query = (
        "/api/session?directory=" + quote(directory, safe="") + "&order=asc&limit=100"
    )
    values, identities, cursors = [], set(), set()
    cursor = None
    while True:
        page = request(
            "GET", query + ("&cursor=" + quote(cursor, safe="") if cursor else "")
        )
        if (
            not isinstance(page, dict)
            or not isinstance(page.get("data"), list)
            or not isinstance(page.get("cursor"), dict)
        ):
            raise FixedError(INVENTORY)
        for item in page["data"]:
            if not isinstance(item, dict):
                raise FixedError(INVENTORY_ENTRY)
            ident = item.get("id")
            if (
                not isinstance(ident, str)
                or ident in identities
                or not isinstance(item.get("location"), dict)
                or item.get("location", {}).get("directory") != directory
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
            identities.add(ident)
            values.append(item)
        cursor = page["cursor"].get("next")
        if cursor is None:
            return values
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise FixedError(INVENTORY_CURSOR)
        cursors.add(cursor)


def sync_inventory(request, directory):
    """The folder's sessions, plus its git project's from any other folder.

    session_inventory stays folder-only for its other callers. An unexpected
    project reply is an error: carrying on would leave moved conversations out.
    """
    values = session_inventory(request, directory)
    projects = request("GET", "/api/project")
    if not isinstance(projects, list) or not all(
        isinstance(project, dict)
        and isinstance(project.get("id"), str)
        and project["id"]
        and isinstance(project.get("canonical"), str)
        for project in projects
    ):
        raise FixedError(INVENTORY)
    here = {item.get("projectID") for item in values}
    seen = {item["id"] for item in values}
    for project in projects:
        # Some releases file every repository without commits under "global".
        if (
            project.get("vcs") != "git"
            or project["id"] == "global"
            or project["canonical"] != directory
            and project["id"] not in here
        ):
            continue
        for item in _project_sessions(request, project["id"]):
            if item["id"] not in seen:
                seen.add(item["id"])
                values.append(item)
    return values


def _project_sessions(request, project):
    """Read every page of one project's sessions, from any folder, or fail closed."""
    query = "/api/session?project=" + quote(project, safe="") + "&order=asc&limit=100"
    values, identities, cursors = [], set(), set()
    cursor = None
    while True:
        page = request(
            "GET", query + ("&cursor=" + quote(cursor, safe="") if cursor else "")
        )
        if (
            not isinstance(page, dict)
            or not isinstance(page.get("data"), list)
            or not isinstance(page.get("cursor"), dict)
        ):
            raise FixedError(INVENTORY)
        for item in page["data"]:
            if not isinstance(item, dict):
                raise FixedError(INVENTORY_ENTRY)
            ident = item.get("id")
            if (
                not isinstance(ident, str)
                or ident in identities
                or not isinstance(item.get("location"), dict)
                or not isinstance(item["location"].get("directory"), str)
                or not isinstance(item.get("projectID"), str)
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
            identities.add(ident)
            # A server that ignores the filter also returns other projects.
            if item.get("projectID") == project:
                values.append(item)
        cursor = page["cursor"].get("next")
        if cursor is None:
            return values
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise FixedError(INVENTORY_CURSOR)
        cursors.add(cursor)


def web_session_info(info):
    """Validate metadata for explicit browsing, not startup/history eligibility."""

    def ident(value):
        return (
            isinstance(value, str)
            and len(value) <= 128
            and re.fullmatch(r"ses[A-Za-z0-9_-]+", value) is not None
        )

    def timestamp(value):
        return type(value) in (int, float) and 0 <= value <= 2**53 - 1

    if (
        not isinstance(info, dict)
        or not ident(info.get("id"))
        or not isinstance(info.get("location"), dict)
        or not isinstance(info["location"].get("directory"), str)
        or not info["location"]["directory"].startswith("/")
        or not isinstance(info.get("time"), dict)
        or not timestamp(info["time"].get("updated"))
        or (
            info["time"].get("archived") is not None
            and not timestamp(info["time"]["archived"])
        )
        or (info.get("parentID") is not None and not ident(info["parentID"]))
    ):
        raise FixedError(INVENTORY_ENTRY)
    return info


def service_session_catalog(request):
    """Complete THIS private service's metadata; no directory/root/archive filter.

    Separate from session_inventory: this is only an explicit web chooser's
    discovery input, never a broader history-sync or automatic-resume scope.
    """
    query = "/api/session?order=asc&limit=100"
    values, identities, cursors = [], set(), set()
    cursor = None
    while True:
        page = request(
            "GET", query + ("&cursor=" + quote(cursor, safe="") if cursor else "")
        )
        if (
            not isinstance(page, dict)
            or not isinstance(page.get("data"), list)
            or not isinstance(page.get("cursor"), dict)
        ):
            raise FixedError(INVENTORY)
        for info in page["data"]:
            web_session_info(info)
            if info["id"] in identities:
                raise FixedError(INVENTORY_INCONSISTENT)
            identities.add(info["id"])
            values.append(info)
        cursor = page["cursor"].get("next")
        if cursor is None:
            return values
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise FixedError(INVENTORY_CURSOR)
        cursors.add(cursor)


def verified_web_sessions(request, members, *, directory=None):
    """Verify catalog members, or stop at the first eligible open workspace tab."""
    if (
        not isinstance(members, list)
        or len(members) > 4096
        or any(
            not isinstance(ident, str)
            or len(ident) > 128
            or re.fullmatch(r"ses[A-Za-z0-9_-]+", ident) is None
            for ident in members
        )
        or len(set(members)) != len(members)
    ):
        raise FixedError(INVENTORY_ENTRY)
    if directory is None:
        catalog = {info["id"] for info in service_session_catalog(request)}
        members = [ident for ident in members if ident in catalog]
    verified = []
    for ident in members:
        try:
            reply = request("GET", "/api/session/" + quote(ident, safe=""))
        except HTTPError as error:
            if error.code != 404:
                raise
            error.close()
            continue
        if not isinstance(reply, dict):
            raise FixedError(INVENTORY_ENTRY)
        info = web_session_info(reply.get("data"))
        if info["id"] != ident:
            raise FixedError(INVENTORY_INCONSISTENT)
        if directory is None:
            verified.append(info)
        elif (
            info["location"]["directory"] == directory
            and info.get("parentID") is None
            and info["time"].get("archived") is None
        ):
            return [info]
    return verified


def checked_export(request, ident, *, export_request=None, idle=False):
    """Native export filters unsettled messages; never accept that as full history.

    A running shell/compaction, or an unfinished assistant with nothing settled
    after it, is unsettled history and is refused. An unfinished assistant that
    the session has already moved past (a settled message follows it and the
    session is idle) will never settle: native keeps it out of its export, so the
    archive mirrors that export and the omitted count is reported separately.

    ``idle`` means the caller verified that the workspace's processes were gone
    before this source was opened. Nothing can finish any unsettled entry then,
    so all of them are left out and counted in the same way.
    """
    route = "/api/session/" + quote(ident, safe="") + "/message?limit=100"
    expected, identities, cursors = [], set(), set()
    omitted, trailing_unfinished = 0, False
    cursor = None
    while True:
        page = request(
            "GET",
            route + ("&cursor=" + quote(cursor, safe="") if cursor else "&order=asc"),
        )
        if (
            not isinstance(page, dict)
            or not isinstance(page.get("data"), list)
            or not isinstance(page.get("cursor"), dict)
        ):
            raise FixedError(HISTORY)
        for message in page["data"]:
            if not isinstance(message, dict) or not isinstance(message.get("id"), str):
                raise FixedError(HISTORY_MESSAGE)
            if message["id"] in identities:
                raise FixedError(HISTORY_INCONSISTENT)
            kind = message.get("type")
            running = (
                kind in ("shell", "compaction") and message.get("status") == "running"
            )
            if running and not idle:
                raise UnsettledExport(
                    "running-shell" if kind == "shell" else "running-compaction"
                )
            trailing_unfinished = (
                kind == "assistant" and message.get("time", {}).get("completed") is None
            )
            identities.add(message["id"])
            if running or trailing_unfinished:
                omitted += 1
            else:
                expected.append(message)
        cursor = page["cursor"].get("next")
        if cursor is not None and (not isinstance(cursor, str) or not cursor):
            raise FixedError(HISTORY_CURSOR)
        if not page["data"] or cursor is None:
            break
        if cursor in cursors:
            raise FixedError(HISTORY_CURSOR)
        cursors.add(cursor)
    if trailing_unfinished and not idle:
        raise UnsettledExport("assistant-tail")
    response = (request if export_request is None else export_request)(
        "GET", "/api/experimental/session/" + quote(ident, safe="") + "/export"
    )
    if not isinstance(response, dict) or not isinstance(response.get("data"), dict):
        raise FixedError(EXPORT)
    exported = response["data"]
    if exported.get("messages") != expected:
        raise FixedError(CHANGED)
    if omitted:
        # Read activity last: a turn that started during the export is live.
        activity = request("GET", "/api/session/active")
        if not isinstance(activity, dict) or not isinstance(activity.get("data"), dict):
            raise FixedError(ACTIVITY)
        if ident in activity["data"]:
            raise UnsettledExport("active-session")
        exported = {**exported, INTERRUPTED: {"assistant": omitted}}
    return exported


def _quiet_export_wire(request, ident, *, idle=False):
    """Keep the native JSON only if it represents exactly the checked result."""
    wire, native_value = b"", None

    def read_export(method, path):
        nonlocal wire, native_value
        response, raw = request(method, path, raw=True)
        if raw:
            wire, native_value = raw, response["data"]
        return response

    checked = checked_export(request, ident, export_request=read_export, idle=idle)
    if wire and checked is native_value:
        return wire
    # An interrupted-count annotation changes the object; do not emit the
    # original bytes, or any unrelated fields in a native response envelope.
    return json.dumps({"data": checked}, separators=(",", ":")).encode("utf-8")


def _wait_exact_child(child, timeout):
    deadline = time.monotonic() + timeout
    while True:
        pid, status = os.waitpid(child.pid, os.WNOHANG)
        if pid == child.pid and (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
            child.returncode = os.waitstatus_to_exitcode(status)
            return
        if pid != 0:
            raise FixedError(READINESS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired("OpenCode", timeout)
        time.sleep(min(remaining, 0.025))


@contextlib.contextmanager
def server(
    binary,
    *,
    exit_info=None,
    startup_deadline=None,
    strict_reap=False,
    exact_history_source=False,
    port=0,
):
    strict_reap = strict_reap or exact_history_source
    if startup_deadline is not None:
        _deadline_timeout(startup_deadline)
    if strict_reap and signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise FixedError(READINESS)
    password = secrets.token_urlsafe(32)
    env = {**os.environ, "OPENCODE_PASSWORD": password}
    descriptor = os.memfd_create("oc-box-v2-errors", os.MFD_CLOEXEC)
    with os.fdopen(descriptor, "w+b") as errors:
        child = subprocess.Popen(
            [binary, "serve", "--stdio", "--port", str(port)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
            env=env,
            start_new_session=True,
        )
        assert child.stdout is not None
        try:
            deadline = time.monotonic() + 45
            if startup_deadline is not None:
                deadline = min(deadline, startup_deadline)
            output = bytearray()
            while b"\n" not in output:
                if child.poll() is not None or time.monotonic() > deadline:
                    raise FixedError(NOT_READY)
                wait = (
                    0.1
                    if startup_deadline is None
                    else min(0.1, _deadline_timeout(deadline))
                )
                if select.select([child.stdout], [], [], wait)[0]:
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if exact_history_source and not chunk:
                        raise HistorySourceError("identity")
                    output.extend(chunk)
                if len(output) > (4096 if exact_history_source else 65536):
                    raise FixedError(READINESS)
            line, trailing = output.split(b"\n", 1)
            if exact_history_source:
                try:
                    record = named_native_json(line)
                    if trailing or type(record) is not dict or record.keys() != {"url"}:
                        raise HistorySourceError("identity")
                    address = record["url"]
                    named_native_port(address)
                except ValueError:
                    raise HistorySourceError("identity") from None
            else:
                address = json.loads(line)["url"]
            if port and address.rstrip("/") != f"http://127.0.0.1:{port}":
                raise FixedError(READINESS)
            request = endpoint_request(
                {"url": address, "password": password},
                **({"no_redirect": True} if exact_history_source else {}),
            )
            request.alive = lambda: child.poll() is None
            # Private within this worker; never trust a requested or
            # independently discovered process as the child just launched.
            request.child_pid = child.pid

            # Migration is asynchronous in upstream. Do not mistake an empty
            # session list for successful completion and lose the resume ID.
            deadline = time.monotonic() + 120
            if startup_deadline is not None:
                deadline = min(deadline, startup_deadline)
            while True:
                if startup_deadline is None:
                    status = request("GET", "/api/experimental/migration/v1")
                else:
                    _deadline_timeout(deadline)
                    status = request(
                        "GET",
                        "/api/experimental/migration/v1",
                        deadline=deadline,
                        **({"max_body": 8192} if exact_history_source else {}),
                    )
                    _deadline_timeout(deadline)
                if not isinstance(status, dict):
                    raise ValueError("Invalid OpenCode migration response.")
                status = status.get("data", status)
                if status.get("status") == "completed":
                    break
                if status.get("status") == "error" or time.monotonic() > deadline:
                    raise ValueError(
                        "OpenCode's V1-to-V2 session migration failed or timed out; the original V1 database is retained."
                    )
                time.sleep(
                    0.1
                    if startup_deadline is None
                    else min(0.1, _deadline_timeout(deadline))
                )
            yield request
        finally:
            forced = survivors = False
            clean_control = not exact_history_source or child.poll() is None
            if child.stdin:
                try:
                    child.stdin.close()
                except OSError:
                    if not exact_history_source:
                        raise
                    clean_control = False

            # For the proof variant, a returncode already cached by poll()
            # means the server was gone at/ before EOF. The caller cannot
            # accept it for normal retirement. For a still-live child require
            # a terminal waitpid status, not a synthetic Popen ECHILD result.
            def wait():
                if strict_reap:
                    if child.returncode is None:
                        _wait_exact_child(child, 5)
                else:
                    child.wait(timeout=5)

            try:
                try:
                    wait()
                except subprocess.TimeoutExpired:
                    forced = True
                    os.killpg(child.pid, signal.SIGKILL)
                    wait()
                if exact_history_source:
                    # The stock native child sends exactly one line on its
                    # control pipe, then closes it on retiring via stdin EOF.
                    clean_control = (
                        clean_control
                        and not forced
                        and child.returncode == 0
                        and bool(select.select([child.stdout], [], [], 0)[0])
                        and os.read(child.stdout.fileno(), 1) == b""
                    )
                    try:
                        os.killpg(child.pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        clean_control = False
                        survivors = True
            except (OSError, subprocess.SubprocessError):
                if exact_history_source:
                    raise HistorySourceError("cleanup-failed") from None
                raise
            finally:
                if child.stdout:
                    child.stdout.close()
            if exit_info is not None:
                exit_info.update(code=child.returncode, forced=forced)
            if not clean_control:
                error = HistorySourceError("cleanup-failed")
                error.native_exited = (
                    not forced
                    and not survivors
                    and child.returncode not in (None, 0)
                )
                raise error


def seed_database():
    root = Path(os.environ["XDG_DATA_HOME"]) / "opencode"
    source, target = root / "opencode.db", root / "oc-box-v2.db"
    if not source.is_file() or target.exists():
        return
    staged = root / (".oc-box-v2-" + secrets.token_hex(8) + ".db")
    try:
        descriptor = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        with (
            contextlib.closing(
                sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
            ) as old,
            contextlib.closing(sqlite3.connect(staged)) as new,
        ):
            old.backup(new)
        os.link(staged, target)
    finally:
        staged.unlink(missing_ok=True)


def refresh_credentials(binary, entries, *, drop_overrides=False):
    if not isinstance(entries, list):
        raise ValueError("Invalid OpenCode credential export.")
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("id"), str)
            or not isinstance(entry.get("value"), dict)
            or not isinstance(entry.get("label"), str)
        ):
            raise ValueError("Invalid OpenCode credential entry.")
    with server(binary) as request:
        current = {
            entry["id"]: entry for entry in request("GET", "/api/credential")["data"]
        }
        if drop_overrides:
            # Remove only what an earlier launch made from the host's
            # OPENCODE_AUTH_CONTENT; logins made any other way stay.
            wanted = {entry["id"] for entry in entries}
            for ident, old in list(current.items()):
                if (
                    ident.startswith("cred_ocbox_")
                    and old.get("label") == "oc-box auth override"
                    and ident not in wanted
                ):
                    request("DELETE", "/api/credential/" + quote(ident, safe=""))
                    del current[ident]
        for entry in entries:
            old = current.get(entry["id"])
            comparable = ("integrationID", "label", "value")
            if old and any(old.get(key) != entry.get(key) for key in comparable):
                request("DELETE", "/api/credential/" + quote(entry["id"], safe=""))
                old = None
            if old is None:
                request(
                    "POST",
                    "/api/credential",
                    {
                        key: entry[key]
                        for key in ("id", "integrationID", "label", "value")
                        if entry.get(key) is not None
                    }
                    | {"activate": bool(entry.get("active"))},
                )
        # Apply host active selections after all replacements, so the first
        # inactive entry in a new integration cannot accidentally win.
        for entry in entries:
            if entry.get("active"):
                request(
                    "POST",
                    "/api/credential/" + quote(entry["id"], safe="") + "/activate",
                )


PURGE_INVENTORY_SCOPE = "oc-box.private-home-v2/3"
PURGE_INVENTORY_LIMIT = 10000
_PURGE_METADATA_ROW_BYTES = 64 * 1024
_PURGE_METADATA_TOTAL_BYTES = 8 * 1024 * 1024
_PURGE_METADATA_NODES = 8192
_PURGE_METADATA_DEPTH = 32
_PURGE_SAFE_INTEGER = (1 << 53) - 1
_PURGE_EXPORT_BODY_BYTES = 64 * 1024 * 1024
_PURGE_TRANSCRIPT_ROW_BYTES = 64 * 1024
_PURGE_TRANSCRIPT_BYTES = 16 * 1024 * 1024
_PURGE_TRANSCRIPT_MESSAGES = 10000
_PURGE_TRANSCRIPT_PARTS = 20000
_PURGE_HOME_ENTRY_LIMIT = 100000
_PURGE_HOME_LINK_BYTES = 16 * 1024 * 1024
HISTORY_SOURCE_MAX_PAYLOAD = 196608
HISTORY_SOURCE_MARKER = "oc-box-history-source: "
HISTORY_SOURCE_FALLBACKS = frozenset(
    (
        "database-missing",
        "schedule-present",
        "jobs-present",
        "queued-work",
        "execution-present",
    )
)
# Scheduler rows remain a refusal: this profile validates the table layout,
# not the action/trigger records needed to positively identify a safe opt-out.
HISTORY_SOURCE_24_FALLBACKS = HISTORY_SOURCE_FALLBACKS - {"schedule-present"}
HISTORY_SOURCE_ERRORS = frozenset(
    (
        "payload",
        "database-missing",
        "database-unsafe",
        "database-invalid",
        "database-schema",
        "copy-space",
        "copy-failed",
        "schedule-schema",
        "schedule-present",
        "system-config",
        "job-schema",
        "job-metadata",
        "job-kind",
        "job-limit",
        "legacy-jobs",
        "jobs-present",
        "queued-work",
        "queue-metadata",
        "execution-present",
        "execution-schema",
        "video-state",
        "workspace-state",
        "push-state",
        "project-state",
        "migration-state",
        "space-schema",
        "space-state",
        "machine-schema",
        "machine-state",
        "blob-schema",
        "blob-state",
        "inbox-schema",
        "host-service-state",
        "deadline",
        "unsupported-version",
        "identity",
        "activity",
        "startup-timeout",
        "lease-timeout",
        "lease-ended",
        "control",
        "cleanup-failed",
    )
)


def history_source_2x(version):
    """Canonical stable OpenCode 2.x (>= 2.4.0) admitted by capability checks."""
    if type(version) is not str:
        return False
    match = re.fullmatch(r"2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version)
    return match is not None and int(match[1]) >= 4


def history_source_supported(version):
    return version == "2.3.0" or history_source_2x(version)


# Refusals about what a workspace's store holds: a copy with that removed is safe
# to open. Everything else (system policy, an unsafe or foreign file, the wrong
# binary) is not something a copy changes, and stays a refusal.
HISTORY_COPY_CATEGORIES = frozenset(
    (
        "database-invalid",
        "database-schema",
        "schedule-schema",
        "schedule-present",
        "job-schema",
        "job-metadata",
        "job-kind",
        "job-limit",
        "legacy-jobs",
        "jobs-present",
        "queue-metadata",
        "queued-work",
        "execution-schema",
        "execution-present",
        "video-state",
        "push-state",
        "workspace-state",
        "machine-schema",
        "machine-state",
        "inbox-schema",
        "project-state",
        "migration-state",
        "space-schema",
        "space-state",
        "blob-schema",
        "blob-state",
        "host-service-state",
        "deadline",
    )
)


class HistorySourceError(ValueError):
    """Fixed diagnostics for the optional, non-recovery source lease."""

    def __init__(self, category):
        self.category = category if category in HISTORY_SOURCE_ERRORS else "payload"
        super().__init__(self.category)


def _source_stat_identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink)


def _purge_home_scope(home, deadline, *, retained=None):
    """Prove scope for stock on-disk native stores, not arbitrary backup files."""
    home = os.fspath(home)
    if (
        not home.startswith("/")
        or home == "/"
        or home.startswith("//")
        or os.path.normpath(home) != home
    ):
        raise FixedError(PURGE_HOME_SCOPE)
    canonical = (".local", "share", "opencode", "oc-box-v2.db")
    allowed = {
        canonical,
        canonical[:-1] + ("oc-box-v2.db-wal",),
        canonical[:-1] + ("oc-box-v2.db-shm",),
    }
    legacy_kinds = ("session", "message", "part")
    legacy = {("storage", kind) for kind in legacy_kinds}
    entries, links = {(): (True, None)}, []
    count = link_bytes = 0
    observation = None
    project_seen = False

    def mount_id(fd):
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            for line in info:
                if line.startswith("mnt_id:\t"):
                    return int(line.partition("\t")[2])
        raise FixedError(PURGE_HOME_SCOPE)

    def stamp(info):
        return _source_stat_identity(info), info.st_size, info.st_ctime_ns

    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC

    def open_home():
        # O_NOFOLLOW on the final leaf alone would still follow an ancestor.
        fd = os.open("/", flags | os.O_DIRECTORY)
        try:
            for name in home.strip("/").split("/"):
                next_fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            return os.open(".", directory, dir_fd=fd)
        finally:
            os.close(fd)

    def walk(fd, parts, mount):
        nonlocal count, link_bytes, project_seen
        before = stamp(os.fstat(fd))
        if len(parts) > 64 or mount_id(fd) != mount:
            raise FixedError(PURGE_HOME_SCOPE)
        with os.scandir(fd) as children:
            for entry in children:
                count += 1
                _deadline_timeout(deadline)
                if count > _PURGE_HOME_ENTRY_LIMIT:
                    raise FixedError(PURGE_HOME_SCOPE)
                name = entry.name
                location = (*parts, name)
                # V1 also used per-session JSON under storage/. A separately
                # named SQLite store is possible via OPENCODE_DB or XDG. Never
                # open it as a database or follow aliases to look for history.
                if location[-2:] in legacy or (
                    location not in allowed
                    and re.search(
                        r"\.(?:db|sqlite3?)(?:-(?:wal|shm|journal))?$", name, re.I
                    )
                ):
                    raise FixedError(PURGE_HOME_SCOPE)
                child = os.open(name, flags, dir_fd=fd)
                try:
                    info = os.fstat(child)
                    if location == project:
                        if (
                            project_seen
                            or not stat.S_ISDIR(info.st_mode)
                            or (mount_id(child), info.st_dev, info.st_ino)
                            != observation[1]
                        ):
                            raise FixedError(PURGE_HOME_SCOPE)
                        project_seen = True
                        continue
                    if (
                        mount_id(child) != mount
                        or (location in allowed and not stat.S_ISREG(info.st_mode))
                        or (
                            len(location) < len(canonical)
                            and location == canonical[: len(location)]
                            and not stat.S_ISDIR(info.st_mode)
                        )
                    ):
                        raise FixedError(PURGE_HOME_SCOPE)
                    if stat.S_ISDIR(info.st_mode):
                        entries[location] = (True, None)
                        readable = os.open(".", directory, dir_fd=child)
                        try:
                            walk(readable, location, mount)
                        finally:
                            os.close(readable)
                    elif stat.S_ISLNK(info.st_mode):
                        # Linux readlinkat with an empty name reads this pinned
                        # symlink, not its target or a substituted directory entry.
                        target = os.readlink("", dir_fd=child)
                        size = len(os.fsencode(target))
                        link_bytes += size
                        if not 0 < size <= 4096 or link_bytes > _PURGE_HOME_LINK_BYTES:
                            raise FixedError(PURGE_HOME_SCOPE)
                        entries[location] = (False, target)
                        links.append(location)
                    elif stat.S_ISREG(info.st_mode):
                        entries[location] = (False, None)
                        # The filename is not authority: SQLite accepts
                        # extensionless paths. Inspect only signature bytes.
                        if location not in allowed and info.st_size >= 8:
                            with open(
                                f"/proc/self/fd/{child}", "rb", buffering=0
                            ) as stream:
                                header = stream.read(16)
                            if (
                                header.startswith(b"SQLite format 3\x00")
                                or header[:4]
                                in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
                                or header[:8] == b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
                            ):
                                raise FixedError(PURGE_HOME_SCOPE)
                    if stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) != stamp(
                        info
                    ):
                        raise FixedError(PURGE_HOME_SCOPE)
                finally:
                    os.close(child)
        if stamp(os.fstat(fd)) != before:
            raise FixedError(PURGE_HOME_SCOPE)

    def resolve(location):
        # Resolve against the audited physical tree, not the live filesystem.
        # No pathname selected by a symlink is ever opened or stat'ed.
        parent, pending, hops, steps = location[:-1], [location[-1]], 0, 0
        while pending:
            _deadline_timeout(deadline)
            steps += 1
            if steps > 4096:
                raise FixedError(PURGE_HOME_SCOPE)
            name = pending.pop()
            if name in ("", "."):
                continue
            if name == "..":
                if not parent:
                    raise FixedError(PURGE_HOME_SCOPE)
                parent = parent[:-1]
                continue
            candidate = parent + (name,)
            entry = entries.get(candidate)
            if entry is None:
                raise FixedError(PURGE_HOME_SCOPE)
            is_directory, target = entry
            if target is None:
                if pending and not is_directory:
                    raise FixedError(PURGE_HOME_SCOPE)
                parent = candidate
                continue
            hops += 1
            if hops > 40:
                raise FixedError(PURGE_HOME_SCOPE)
            if target.startswith("/"):
                if target != home and not target.startswith(home + "/"):
                    raise FixedError(PURGE_HOME_SCOPE)
                parent, target = (), target[len(home) :]
            pending.extend(reversed(target.split("/")))
        return parent

    try:
        project, check = (
            _purge_projection()["_retained_project"](home, *retained)
            if retained is not None
            else (None, None)
        )
        fd = open_home()
        try:
            original, mount = stamp(os.fstat(fd)), mount_id(fd)
            if check is not None:
                observation = check(os.fstat(fd), mount)
            walk(fd, (), mount)
            if check is not None and (
                not project_seen or check(os.fstat(fd), mount) != observation
            ):
                raise FixedError(PURGE_HOME_SCOPE)
            for location in links:
                target = resolve(location)
                # A physically innocent directory can be a legacy V1 store
                # via an in-home alias named storage.
                if location[-1] == "storage" and any(
                    target + (kind,) in entries for kind in legacy_kinds
                ):
                    raise FixedError(PURGE_HOME_SCOPE)
            current = open_home()
            try:
                if stamp(os.fstat(fd)) != original or (
                    stamp(os.fstat(current)),
                    mount_id(current),
                ) != (original, mount):
                    raise FixedError(PURGE_HOME_SCOPE)
            finally:
                os.close(current)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        raise FixedError(PURGE_HOME_SCOPE) from None


def _purge_decode_json(raw):
    return _purge_projection()["_purge_decode_json"](raw)


def _purge_metadata_signature(value):
    return _purge_projection()["_purge_metadata_signature"](value)


def _purge_native_metadata(info):
    return _purge_projection()["_purge_native_metadata"](info)


def _purge_projection():
    # Only the guarded invocation supplies this shipped source. An imported
    # host bridge can read the same installed resource; no input-frame code.
    source = globals().get("_guarded_purge_projection_source")
    if source is None:
        source = (
            Path(__file__).with_name("purge_projection.py").read_text(encoding="utf-8")
        )
    scope = dict(globals())
    builtins.exec(compile(source, "<oc-box purge projection>", "exec"), scope)
    return scope


def _purge_transcript_signature(session, messages):
    return _purge_projection()["transcript_signature"](session, messages)


def _purge_store_transcripts(connection, inventory, *, selected=None):
    return _purge_projection()["store_transcripts"](
        connection, inventory, selected=selected
    )


def _purge_store_inventory(connection, directory):
    return _purge_projection()["_purge_store_inventory"](connection, directory)


def _purge_no_native_revert(info):
    return _purge_projection()["_purge_no_native_revert"](info)


def _purge_session_inventory(request, directory, expected, deadline, *, transcripts):
    return _purge_projection()["session_inventory"](
        request, directory, expected, deadline, transcripts=transcripts
    )


def _purge_checked_export(request, ident, expected, deadline, *, transcript):
    return _purge_projection()["checked_export"](
        request, ident, expected, deadline, transcript=transcript
    )


def _history_source_24_paths(guards, database, deadline):
    """Check the audited blob root before following any SQLite sidecar path."""
    guards["_check_24_blobs"](database.parent, deadline)
    sides = False
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            info = database.with_name(database.name + suffix).lstat()
        except FileNotFoundError:
            continue
        sides = True
        if (
            suffix == "-journal"
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            raise HistorySourceError("database-unsafe")
    return sides


def _history_source_work(
    connection,
    guards,
    deadline,
    *,
    strict_layout,
    require_transcript_columns,
    serial_store_check=None,
):
    """Classify durable work in the caller's bound read-only snapshot."""

    def table(name, required, primary):
        if connection.execute(
            "SELECT type FROM sqlite_master WHERE name = ?", (name,)
        ).fetchall() != [("table",)]:
            raise HistorySourceError(
                "execution-schema" if name.startswith("session") else "job-schema"
            )
        columns = {
            row[1]: row
            for row in connection.execute("PRAGMA table_info('" + name + "')")
        }
        if (
            any(
                key not in columns or columns[key][2].upper() != kind
                for key, kind in required.items()
            )
            or not columns[primary][5]
        ):
            raise HistorySourceError(
                "execution-schema" if name.startswith("session") else "job-schema"
            )

    table(
        "job",
        {
            "notification_id": "TEXT",
            "id": "TEXT",
            "session_id": "TEXT",
            "kind": "TEXT",
            "status": "TEXT",
            "recovery": "TEXT",
        },
        "notification_id",
    )
    table("kv", {"key": "TEXT", "value": "TEXT"}, "key")
    if strict_layout:
        # This same snapshot must be clear of every audited 2.x
        # startup source before any native process can open it.
        guards["_check_scheduler"](connection, guards["SNAPSHOT_24"])
        guards["_check_24_state"](connection)
        inbox = {
            "id": ("TEXT", None, True),
            "session_id": ("TEXT", True, False),
            "type": ("TEXT", True, False),
            "payload": ("TEXT", True, False),
            "delivery": ("TEXT", True, False),
            "enqueued_seq": ("INTEGER", True, False),
            "time_created": ("INTEGER", True, False),
        }
        try:
            guards["_table_schema"](connection, "session_inbox", inbox, "job-schema")
        except guards["Refusal"]:
            try:
                guards["_table_schema"](
                    connection,
                    "session_inbox",
                    {**inbox, "wake_on_restart": ("INTEGER", True, False)},
                    "job-schema",
                )
            except guards["Refusal"]:
                raise HistorySourceError("execution-schema") from None
    else:
        table(
            "session_inbox",
            {"id": "TEXT", "session_id": "TEXT", "delivery": "TEXT"},
            "id",
        )
    table(
        "session_v2",
        {
            "id": "TEXT",
            "time_suspended": "INTEGER",
            "time_compacting": "INTEGER",
            "time_busy": "INTEGER",
            "time_idle": "INTEGER",
            **({"resume_attempts": "INTEGER"} if strict_layout else {}),
            **(
                {"directory": "TEXT", "revert": "TEXT"}
                if require_transcript_columns
                else {}
            ),
        },
        "id",
    )
    timestamps = ("time_suspended", "time_compacting", "time_busy", "time_idle")
    fields = [
        f"({name} IS NOT NULL AND "
        f"(typeof({name}) != 'integer'{f' OR {name} < 0' if strict_layout else ''}))"
        for name in timestamps
    ]
    if strict_layout:
        fields.append("(typeof(resume_attempts) != 'integer' OR resume_attempts < 0)")
    if connection.execute(
        "SELECT 1 FROM session_v2 WHERE " + " OR ".join(fields) + " LIMIT 1"
    ).fetchone():
        raise HistorySourceError("execution-schema")
    # Include legacy background records: migration must not turn a
    # superficially empty job table into resumed native work.
    if strict_layout:
        # This validates all known jobs, and refuses unknown kinds,
        # malformed recovery metadata and legacy jobs outright.
        guards["_check_jobs"](connection, deadline)
    if serial_store_check is not None:
        refusal = serial_store_check(connection)
        if refusal is not None:
            raise HistorySourceError(refusal)
    jobs = connection.execute('SELECT 1 FROM "job" LIMIT 1').fetchone() or (
        connection.execute(
            "SELECT 1 FROM kv WHERE key LIKE 'job.background/%' LIMIT 1"
        ).fetchone()
    )
    if (
        strict_layout
        and jobs
        and connection.execute(
            "SELECT 1 FROM job AS j LEFT JOIN session_v2 AS source "
            "ON source.id=j.session_id LEFT JOIN session_v2 AS child "
            "ON child.id=j.child_session_id WHERE source.id IS NULL "
            "OR (j.child_session_id IS NOT NULL AND child.id IS NULL) LIMIT 1"
        ).fetchone()
    ):
        raise HistorySourceError("job-metadata")
    queued = (
        connection.execute("SELECT 1 FROM session_inbox LIMIT 1").fetchone()
        if strict_layout or not jobs
        else None
    )
    if (
        strict_layout
        and queued
        and not guards["_history_source_24_queue_known"](connection)
    ):
        raise HistorySourceError("queue-metadata")
    claim = (
        "SELECT 1 FROM session_v2 WHERE time_suspended IS NOT NULL "
        "OR time_compacting IS NOT NULL "
        "OR (time_busy IS NOT NULL AND "
        "(time_idle IS NULL OR time_busy > time_idle))"
        + (" OR resume_attempts > 0" if strict_layout else "")
        + " LIMIT 1"
    )
    work = (
        "jobs-present"
        if jobs
        else "queued-work"
        if queued
        else "execution-present"
        if connection.execute(claim).fetchone()
        else None
    )
    if (
        not strict_layout
        and connection.execute("SELECT 1 FROM schedule LIMIT 1").fetchone()
    ):
        return "schedule-present"
    return work


_SOURCE_ABSENT = object()


def history_source_database(
    guards,
    database,
    *,
    deadline=None,
    version="2.3.0",
    expected=None,
    preflight=False,
    purge_inventory=None,
    project=None,
    config_project=None,
):
    """Read execution metadata only; never initialize, migrate or edit a store.

    All durable jobs, queues and claims exclude this optimization. In 2.4
    only recognized metadata may opt out before opening a native service;
    any indeterminate or post-start state is fatal.
    """
    exact = history_source_2x(version)
    try:
        guards["_check_system_config"]()
        if exact:
            if deadline is None:
                deadline = time.monotonic() + 5
            sides = _history_source_24_paths(guards, database, deadline)
            try:
                binding = database.lstat()
            except FileNotFoundError:
                if sides or expected not in (None, _SOURCE_ABSENT):
                    raise HistorySourceError("database-unsafe") from None
                if preflight:
                    return "database-missing"
                raise HistorySourceError("database-missing") from None
            if expected is _SOURCE_ABSENT:
                raise HistorySourceError("database-unsafe")
        else:
            binding = guards["_check_database"](database)
    except guards["Refusal"] as error:
        if not exact and error.category in HISTORY_SOURCE_FALLBACKS:
            return error.category
        raise HistorySourceError(error.category) from None
    except FileNotFoundError:
        raise HistorySourceError("database-missing") from None
    except OSError:
        raise HistorySourceError("database-unsafe") from None
    try:

        def verify(info):
            identity = _source_stat_identity(info)
            if (
                binding is None
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or info.st_mode & 0o022
                or identity != _source_stat_identity(binding)
                or (expected is not None and identity != expected)
            ):
                raise HistorySourceError("database-unsafe")

        verify(database.lstat())
        with contextlib.ExitStack() as stack:
            descriptor = os.open(database, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, descriptor)

            def bound():
                verify(os.fstat(descriptor))
                verify(database.lstat())

            bound()
            connection = stack.enter_context(
                contextlib.closing(
                    sqlite3.connect(
                        # Keep the canonical pathname so committed WAL rows remain
                        # visible; /proc/fd and immutable URIs are not substitutes.
                        database.as_uri() + "?mode=ro",
                        uri=True,
                        timeout=1
                        if deadline is None
                        else _deadline_timeout(deadline, 1),
                    )
                )
            )
            bound()
            if deadline is not None:
                connection.set_progress_handler(
                    lambda: int(time.monotonic() >= deadline), 1000
                )
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")

            fallback = _history_source_work(
                connection,
                guards,
                deadline,
                strict_layout=exact,
                require_transcript_columns=purge_inventory is not None,
                serial_store_check=(
                    lambda snapshot: guards["_history_source_2x_refusal"](
                        snapshot, project, config_project
                    )
                )
                if exact
                else None,
            )
            if exact and fallback is not None and not preflight:
                raise HistorySourceError(fallback)
            if fallback is None and purge_inventory is not None:
                purge_inventory(connection)
            bound()
        verify(database.lstat())
        if deadline is not None:
            _deadline_timeout(deadline)
    except OSError:
        raise HistorySourceError("database-unsafe") from None
    except guards["Refusal"] as error:
        raise HistorySourceError(error.category) from None
    except sqlite3.Error:
        if deadline is not None:
            _deadline_timeout(deadline)
        raise HistorySourceError("database-invalid") from None
    return fallback


def history_source_quiet(request, *, deadline=None, exact=False):
    """No foreground drain or job of any state may belong to this lease."""
    for route, empty in (
        ("/api/session/active", {}),
        ("/api/experimental/job", []),
    ):
        response = (
            request("GET", route)
            if deadline is None
            else request(
                "GET", route, deadline=deadline, **({"max_body": 8192} if exact else {})
            )
        )
        if (
            not isinstance(response, dict)
            or response.get("data") != empty
            or (exact and response.keys() != {"data"})
        ):
            raise HistorySourceError("activity")


def _history_source_24_identity(request, version, binary, executable, deadline):
    try:
        url = f"http://127.0.0.1:{named_native_port(request.endpoint['url'])}"
        info = request(
            "GET",
            "/api/info",
            deadline=min(deadline, time.monotonic() + 2),
            max_body=8192,
        )
        if (
            type(info) is not dict
            or info.keys()
            != {"version", "pid", "hostname", "urls", "paths", "capabilities"}
            or info["version"] != version
            or type(info["pid"]) is not int
            or info["pid"] != request.child_pid
            or info["urls"] != [url]
            or _source_stat_identity(os.stat(f"/proc/{request.child_pid}/exe"))
            != executable
            or _source_stat_identity(os.stat(binary)) != executable
            or not request.alive()
        ):
            raise HistorySourceError("identity")
    except (OSError, ValueError):
        raise HistorySourceError("identity") from None


def _history_source_payload(deadline):
    payload = bytearray()
    while b"\n" not in payload:
        if not select.select(
            [sys.stdin], [], [], min(0.1, _deadline_timeout(deadline))
        )[0]:
            continue
        chunk = os.read(0, min(4096, HISTORY_SOURCE_MAX_PAYLOAD + 1 - len(payload)))
        if not chunk:
            raise HistorySourceError("payload")
        payload.extend(chunk)
        if len(payload) > HISTORY_SOURCE_MAX_PAYLOAD:
            raise HistorySourceError("payload")
    if not payload.endswith(b"\n") or payload.count(b"\n") != 1:
        raise HistorySourceError("payload")
    return bytes(payload)


@contextlib.contextmanager
def _history_source_environment(settings, guards, exact):
    with guards["_remote_environment"](
        settings["home"], **({"version": settings["version"]} if exact else {})
    ) as (root, env):
        yield root, env, str(Path(root) / "version-data") if exact else None


@contextlib.contextmanager
def _pinned_history_source_binary(binary, digest, deadline, *, inherited=False):
    """For the guarded pass, verify stock bytes before any native execution."""
    if digest is None and not inherited:
        yield binary, lambda: None
        return
    fd = None
    try:
        if type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
            raise HistorySourceError("identity")
        if inherited:
            import fcntl

            # The sealed purge wrapper has already opened the canonical CLI
            # and exec'd this worker in the same process. Own that descriptor
            # directly; its proc name is only for executing the pinned file.
            match = re.fullmatch(rf"/proc/{os.getpid()}/fd/([1-9][0-9]{{0,9}})", binary)
            if match is None:
                raise HistorySourceError("identity")
            candidate = int(match[1])
            if not 3 <= candidate < 2**31 or not os.get_inheritable(candidate):
                raise HistorySourceError("identity")
            fd = candidate
            os.set_inheritable(fd, False)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            expected = os.O_NONBLOCK | os.O_NOFOLLOW
            if flags & (os.O_ACCMODE | os.O_PATH | expected) != expected:
                raise HistorySourceError("identity")
        else:
            fd = os.open(
                binary, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        info = os.fstat(fd)
        before = (
            _source_stat_identity(info),
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
            or not info.st_mode & 0o111
            or not 1 <= info.st_size <= 512 * 1024 * 1024
            or os.pread(fd, 4, 0) != b"\x7fELF"
        ):
            raise HistorySourceError("identity")
        actual = hashlib.sha256()
        offset = 0
        while offset < info.st_size:
            _deadline_timeout(deadline)
            part = os.pread(fd, min(1024 * 1024, info.st_size - offset), offset)
            if not part:
                raise HistorySourceError("identity")
            actual.update(part)
            offset += len(part)
        if actual.hexdigest() != digest:
            raise HistorySourceError("identity")

        def recheck():
            try:
                after = os.fstat(fd)
                now = (
                    _source_stat_identity(after),
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                )
                if now != before:
                    raise HistorySourceError("identity")
            except OSError:
                raise HistorySourceError("identity") from None

        recheck()
        _deadline_timeout(deadline)
    except OSError:
        if fd is not None:
            os.close(fd)
        raise HistorySourceError("identity") from None
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    try:
        yield f"/proc/{os.getpid()}/fd/{fd}", recheck
    finally:
        os.close(fd)


def _valid_project(value):
    return (
        type(value) is str
        and value.startswith("/")
        and not value.startswith("//")
        and value != "/"
        and os.path.normpath(value) == value
        and len(os.fsencode(value)) <= 4096
        and not any(char in value for char in "\0\r\n")
    )


@contextlib.contextmanager
def _unopenable_copy(category, published):
    """A copy that native cannot open either reports why the original was refused.

    Only when native gave up on it by itself and nothing was left running; any
    other failure, including an unverified cleanup, is reported as it is.
    """
    try:
        yield
    except HistorySourceError as error:
        if category and not published and getattr(error, "native_exited", False):
            raise HistorySourceError(category) from None
        raise


def history_source_lease(binary, *, purge_read=False):
    """Container-only optional quiet source; never a recovery Reader or owner.

    The caller holds its normal workspace lifecycle lock. There is no shared
    service discovery, controller socket, config refresh or execution request.
    Only the real source DATA directory survives in otherwise empty discovery
    roots. This function runs in a disposable isolated Python process, not the
    host interpreter: its environment/cwd changes are intentionally child-local.
    """
    startup_deadline = time.monotonic() + 45
    # No asynchronous alarm is armed: native cleanup always receives its own
    # finite wait/kill allowance, including a failure just before this deadline.
    payload = _history_source_payload(startup_deadline)
    if len(payload) > HISTORY_SOURCE_MAX_PAYLOAD or not payload.endswith(b"\n"):
        raise HistorySourceError("payload")
    settings = json.loads(payload)
    fields = {"guards", "version", "home"}
    purge_fields = fields | {"digest", "directory", "action", "session"}
    release = settings.get("version") if isinstance(settings, dict) else None
    exact = history_source_2x(release)
    if not purge_read and exact:
        fields.add("project")
        if not _valid_project(settings.get("project")):
            raise HistorySourceError("payload")
    if (
        not isinstance(settings, dict)
        or (purge_read and set(settings) - {"retained_project"} != purge_fields)
        or (not purge_read and set(settings) != fields)
        or not history_source_supported(release)
        or not isinstance(settings["guards"], str)
        or not isinstance(settings["home"], str)
        or not settings["home"].startswith("/")
        or os.path.normpath(settings["home"]) != settings["home"]
        or "\0" in settings["home"]
    ):
        raise HistorySourceError("payload")
    if purge_read and (
        not exact
        or type(settings["digest"]) is not str
        or not re.fullmatch(r"[a-f0-9]{64}", settings["digest"])
        or not _valid_project(settings["directory"])
        or not (
            settings["action"] == "sessions"
            and settings["session"] is None
            or settings["action"] == "export"
            and type(settings["session"]) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", settings["session"])
        )
    ):
        raise HistorySourceError("payload")
    descriptor = None if purge_read else require_control_pipe()
    guards = {"__name__": "oc_box_source_guards"}
    exec(settings["guards"], guards)
    database = Path(settings["home"]) / ".local/share/opencode/oc-box-v2.db"
    inspect_scope = purge_read and settings["action"] == "sessions"
    scope_options = {}
    if "retained_project" in settings:
        if not inspect_scope:
            raise HistorySourceError("payload")
        scope_options["retained"] = (
            settings["directory"],
            settings["retained_project"],
        )
    store_inventory = None
    store_transcripts = None

    def capture_inventory(connection):
        nonlocal store_inventory, store_transcripts
        inventory = _purge_store_inventory(connection, settings["directory"])
        if (
            store_inventory is not None
            and inventory.keys() != store_inventory.keys()
            or not inspect_scope
            and settings["session"] not in inventory
        ):
            raise FixedError(PURGE_INVENTORY)
        if store_inventory is not None and inventory != store_inventory:
            raise FixedError(PURGE_METADATA_CHANGED)
        transcripts = _purge_store_transcripts(
            connection,
            inventory,
            selected=None if inspect_scope else settings["session"],
        )
        if store_transcripts is not None and transcripts != store_transcripts:
            raise FixedError(PURGE_TRANSCRIPT_CHANGED)
        store_inventory = inventory
        store_transcripts = transcripts

    database_options = {}
    if inspect_scope:
        _purge_home_scope(settings["home"], startup_deadline, **scope_options)

    def refused(category):
        # Plain sync reads a copy of a store that may not have a server started
        # on it. The sealed purge read only ever accepts the original.
        if not exact or purge_read or category not in HISTORY_COPY_CATEGORIES:
            raise HistorySourceError(category) from None
        return category

    copied = None
    if exact:
        # A stale or active native registration is not permission to start a
        # second service on the source. Never discover it or read credentials.
        os.environ.clear()
        os.environ["XDG_STATE_HOME"] = settings["home"] + "/.local/state"
        try:
            guards["_check_24_host_service"](startup_deadline)
            try:
                expected = _source_stat_identity(database.lstat())
            except FileNotFoundError:
                expected = _SOURCE_ABSENT
            database_options = {
                "version": release,
                "expected": expected,
                "project": settings["directory"] if purge_read else settings["project"],
                # OpenCode registers the workspace's own config folder as a
                # project; admit exactly that folder beside the workspace.
                "config_project": settings["home"] + "/.config/opencode",
            }
            if purge_read:
                database_options["purge_inventory"] = capture_inventory
        except guards["Refusal"] as error:
            copied = refused(error.category)
        except OSError:
            copied = refused("database-unsafe")

    def inspect(deadline, **options):
        if copied:
            # The copy has no pending work to reread, but system policy outranks
            # the fence for it as much as for the original.
            try:
                guards["_check_system_config"]()
            except guards["Refusal"] as error:
                raise HistorySourceError(error.category) from None
            return None
        return history_source_database(
            guards, database, deadline=deadline, **options, **database_options
        )

    try:
        fallback = inspect(startup_deadline, preflight=exact)
    except HistorySourceError as error:
        fallback, copied = None, refused(error.category)
    if exact and not purge_read and fallback not in (None, "database-missing"):
        fallback, copied = None, fallback
    if copied and not os.path.lexists(database):
        # There is nothing to copy; keep the ordinary path for a missing store.
        fallback, copied = "database-missing", None
    if inspect_scope and fallback == "database-missing":
        raise FixedError(PURGE_HOME_SCOPE)
    if fallback and not exact:
        write_control_record(descriptor, {"fallback": fallback})
        return
    # Clear create-time secrets before *any* native command. Reuse only the
    # stdlib guard/environment helpers, not Reader's verified-stop lifetime.
    with (
        _pinned_history_source_binary(
            binary,
            settings["digest"] if purge_read else None,
            startup_deadline,
            inherited=purge_read,
        ) as (binary, recheck_binary),
        _history_source_environment(settings, guards, exact) as (
            root,
            env,
            probe_data,
        ),
    ):
        if copied:
            try:
                env["XDG_DATA_HOME"] = str(
                    guards["copy_history_source"](
                        settings["home"], root, time.monotonic() + 90
                    )
                )
            except guards["Refusal"] as error:
                raise HistorySourceError(error.category) from None
            startup_deadline = time.monotonic() + 45
        os.chdir(root)
        os.environ.clear()
        os.environ.update(env)
        executable = None
        if exact:
            try:
                info = os.stat(binary)
            except OSError:
                raise HistorySourceError("identity") from None
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                raise HistorySourceError("identity")
            executable = _source_stat_identity(info)
        recheck_binary()
        version = subprocess.run(
            [binary, "--version"],
            # Version attestation itself cannot see the ordinary source store.
            env=({**env, "XDG_DATA_HOME": probe_data} if exact else env),
            capture_output=True,
            text=True,
            timeout=_deadline_timeout(startup_deadline, 10),
        )
        try:
            if version.returncode:
                raise HistorySourceError("unsupported-version")
            (
                guards.get("_check_capability_version", guards["_check_version"])
                if exact
                else guards["_check_version"]
            )(version.stdout, release)
        except guards["Refusal"]:
            raise HistorySourceError("unsupported-version") from None
        if exact:
            try:
                if _source_stat_identity(os.stat(binary)) != executable:
                    raise HistorySourceError("identity")
            except OSError:
                raise HistorySourceError("identity") from None
            revalidated = inspect(startup_deadline, preflight=True)
            if revalidated != fallback:
                raise HistorySourceError("activity")
            if fallback:
                if purge_read or fallback not in HISTORY_SOURCE_24_FALLBACKS:
                    raise HistorySourceError(fallback)
                write_control_record(descriptor, {"fallback": fallback})
                return
        exit_info, published = {}, []
        _deadline_timeout(startup_deadline)
        recheck_binary()
        with (
            _unopenable_copy(copied, published),
            server(
                binary,
                exit_info=exit_info,
                startup_deadline=startup_deadline,
                **({"exact_history_source": True} if exact else {}),
            ) as request,
        ):
            if exact:
                _history_source_24_identity(
                    request, release, binary, executable, startup_deadline
                )
            history_source_quiet(
                request, deadline=startup_deadline, **({"exact": True} if exact else {})
            )
            # Check once more before publishing; startup must not introduce
            # durable work. A post-start refusal is fatal, never a fallback.
            if inspect(startup_deadline):
                raise HistorySourceError("activity")
            _deadline_timeout(startup_deadline)
            if purge_read:
                # The caller requests one checked read, never an endpoint or
                # control token. No fallback from this fenced native source.
                value = (
                    _purge_session_inventory(
                        request,
                        settings["directory"],
                        store_inventory,
                        startup_deadline,
                        transcripts=store_transcripts,
                    )
                    if inspect_scope
                    else _purge_checked_export(
                        request,
                        settings["session"],
                        store_inventory[settings["session"]],
                        time.monotonic() + 120,
                        transcript=store_transcripts[settings["session"]],
                    )
                )
            else:
                write_control_record(
                    descriptor,
                    {
                        "endpoint": request.endpoint,
                        **({"copied": copied} if copied else {}),
                    },
                )
                published.append(True)
                lease_deadline = time.monotonic() + 600
                while request.alive():
                    if time.monotonic() >= lease_deadline:
                        raise HistorySourceError("lease-timeout")
                    if select.select(
                        [sys.stdin],
                        [],
                        [],
                        min(0.1, max(0, lease_deadline - time.monotonic())),
                    )[0]:
                        if os.read(0, 1):
                            raise HistorySourceError("control")
                        break
                else:
                    raise HistorySourceError("lease-ended")
            final_deadline = time.monotonic() + 5
            if exact:
                _history_source_24_identity(
                    request, release, binary, executable, final_deadline
                )
            history_source_quiet(
                request, deadline=final_deadline, **({"exact": True} if exact else {})
            )
            if inspect(final_deadline):
                raise HistorySourceError("activity")
        if exit_info != {"code": 0, "forced": False}:
            raise HistorySourceError("cleanup-failed")
        if exact:
            inspect(final_deadline)
        if inspect_scope:
            _purge_home_scope(settings["home"], time.monotonic() + 15, **scope_options)
        if purge_read:
            print(json.dumps(value, separators=(",", ":")), flush=True)


def history_worker():
    """One already-guarded reader pass; this protocol never starts a service."""
    os.environ.clear()
    os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    pending, eof = bytearray(), object()
    deadline = time.monotonic() + 45

    def control():
        while b"\n" not in pending:
            if len(pending) >= HISTORY_WORKER_CONTROL:
                raise FixedError(WORKER)
            budget = _deadline_timeout(deadline, 180)
            if not select.select([incoming], [], [], budget)[0]:
                raise FixedError(NOT_READY)
            try:
                capacity = HISTORY_WORKER_CONTROL - len(pending)
                chunk = os.read(incoming, min(4096, capacity))
            except BlockingIOError:
                continue
            if not chunk:
                if pending:
                    raise FixedError(WORKER)
                return eof
            pending.extend(chunk)
        end = pending.index(b"\n")
        line = bytes(pending[:end])
        del pending[: end + 1]
        return json.loads(line.decode("utf-8"))

    def reply(header, body=b"", *, end=None):
        for content in ((json.dumps(header) + "\n").encode("utf-8"), body):
            view = memoryview(content)
            while view:
                budget = _deadline_timeout(
                    deadline if end is None else end, HISTORY_WORKER_ACTION_TIMEOUT
                )
                if not select.select([], [outgoing], [], budget)[1]:
                    raise FixedError(NOT_READY)
                try:
                    count = os.write(outgoing, view[:65536])
                except BlockingIOError:
                    continue
                if count <= 0:
                    raise FixedError(WORKER)
                view = view[count:]

    try:
        incoming, outgoing = sys.stdin.fileno(), sys.stdout.fileno()
        os.set_blocking(incoming, False)
        os.set_blocking(outgoing, False)
        settings = control()
        if settings is eof:
            return
        if not isinstance(settings, dict):
            raise FixedError(WORKER)
        if set(settings) != {"endpoint", "directory", "timeout"}:
            raise FixedError(WORKER)
        directory, timeout = settings["directory"], settings["timeout"]
        if (
            not isinstance(directory, str)
            or not directory.startswith("/")
            or len(directory) > 4096
            or any(char in directory for char in "\0\r\n")
            or type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= HISTORY_WORKER_TIMEOUT
        ):
            raise FixedError(WORKER)
        deadline = time.monotonic() + timeout
        endpoint = settings["endpoint"]
        if not isinstance(endpoint, dict) or set(endpoint) != {"url", "password"}:
            raise FixedError(ENDPOINT)
        request = endpoint_request(endpoint)
        del settings, endpoint, request.endpoint
        reply({"protocol": HISTORY_WORKER_PROTOCOL})

        def bounded_request(method, path):
            return request(method, path, deadline=action_deadline)

        sequence = 1
        while True:
            action_deadline = deadline
            try:
                message = control()
                if message is eof:
                    return
                action_deadline = min(
                    deadline, time.monotonic() + HISTORY_WORKER_ACTION_TIMEOUT
                )
                if (
                    not isinstance(message, dict)
                    or type(message.get("id")) is not int
                    or message["id"] != sequence
                ):
                    raise FixedError(WORKER)
                action, session = message.get("action"), message.get("session")
                keys = {"id", "action"}
                if action == "export":
                    keys.add("session")
                    if message.get("idle") is True:
                        keys.add("idle")
                if set(message) != keys or action not in ("sessions", "export"):
                    raise FixedError(WORKER)
                if action == "export" and (
                    not isinstance(session, str)
                    or len(session) > 256
                    or re.fullmatch(r"ses[A-Za-z0-9_-]+", session) is None
                ):
                    raise FixedError(WORKER)
                value = (
                    sync_inventory(bounded_request, directory)
                    if action == "sessions"
                    else checked_export(
                        bounded_request, session, idle="idle" in message
                    )
                )
                body = json.dumps(value).encode("utf-8")
                action_limit = min(
                    HISTORY_WORKER_PAYLOAD,
                    HISTORY_WORKER_SESSIONS_PAYLOAD
                    if action == "sessions"
                    else HISTORY_WORKER_EXPORT_PAYLOAD,
                )
                if len(body) > action_limit:
                    del value, body
                    raise FixedError(OVERSIZED if action == "export" else WORKER)
            except FixedError as error:
                reason = str(error)
                reply({"id": sequence, "error": reason}, end=action_deadline)
                if reason not in PENDING_MESSAGES and reason != OVERSIZED:
                    raise
            except Exception:
                reply({"id": sequence, "error": WORKER}, end=action_deadline)
                raise FixedError(WORKER) from None
            else:
                reply({"id": sequence, "size": len(body)}, body, end=action_deadline)
                del value, body
            sequence += 1
    except FixedError:
        raise
    except Exception:
        raise FixedError(WORKER) from None


def ready_plugins(request, directory, *, startup_deadline=None):
    """Wait for the required plugin, not merely for the HTTP server to answer."""
    query = "?location%5Bdirectory%5D=" + quote(directory, safe="")
    deadline = time.monotonic() + 60
    if startup_deadline is not None:
        deadline = min(deadline, startup_deadline)
    try:
        # Older releases warm the location through this call. On 2.4 a
        # successful response can still precede plugin registration.
        request("GET", "/api/model/default" + query, deadline=deadline)
        while time.monotonic() < deadline:
            response = request("GET", "/api/plugin" + query, deadline=deadline)
            plugins = response.get("data") if isinstance(response, dict) else None
            if not isinstance(plugins, list) or any(
                not isinstance(plugin, dict)
                or (
                    not isinstance(plugin.get("id"), str)
                    and not isinstance(plugin.get("state"), dict)
                )
                for plugin in plugins
            ):
                raise FixedError(READINESS)
            required = [
                plugin
                for plugin in plugins
                if plugin.get("id") == "oc-box.build-permissions"
            ]
            if required:
                state = required[0].get("state")
                if len(required) != 1 or not isinstance(state, dict):
                    raise FixedError(READINESS)
                status = state.get("status")
                if status not in ("active", "failed"):
                    raise FixedError(READINESS)
                if status == "failed":
                    raise FixedError(BUILD_PLUGIN_FAILED)
                if time.monotonic() < deadline:
                    return plugins
                break
            time.sleep(max(0, min(0.1, deadline - time.monotonic())))
    except TimeoutError:
        raise FixedError(BUILD_PLUGIN_TIMEOUT) from None
    except FixedError as error:
        if str(error) != NOT_READY:
            raise
        raise FixedError(BUILD_PLUGIN_TIMEOUT) from None
    raise FixedError(BUILD_PLUGIN_TIMEOUT)


def _verify_named_owner(request, deadline, version):
    """Confirm the actual private native release before granting owner readiness."""
    info = request(
        "GET", "/api/info", deadline=min(deadline, time.monotonic() + 2), max_body=8192
    )
    if not request.alive():
        raise FixedError(READINESS)
    try:
        return named_native_info(info, version, request.endpoint["url"])
    except ValueError:
        raise FixedError(READINESS) from None


def _guest_owner_record(request, deadline, version=GUEST_OWNER_VERSION):
    info = _verify_named_owner(request, deadline, version)
    if (
        info["pid"] != request.child_pid
        or time.monotonic() >= deadline
        or not request.alive()
    ):
        # An alternate process or an executable shim that retained its own
        # PID cannot establish this exact direct-child contract.
        raise FixedError(READINESS)
    return {
        "protocol": GUEST_OWNER_PROTOCOL,
        "endpoint": request.endpoint,
        "native": info,
    }


def main(argv):
    action, binary, *identity = argv
    owner_port = 0
    if action == "named-lease":
        if len(identity) != 1 or not named_native_supports(identity[0]):
            raise FixedError(READINESS)
    elif action == "guest-proof-lease":
        if len(identity) != 1 or not is_studio_version(identity[0]):
            raise FixedError(READINESS)
    elif action == "lease" and identity:
        if len(identity) != 1 or re.fullmatch(r"2[0-9]{4}", identity[0]) is None:
            raise FixedError(READINESS)
        owner_port = int(identity[0])
    elif identity:
        raise ValueError("Invalid private OpenCode arguments.")
    if action == "seed":
        seed_database()
    elif action in ("auth", "auth-drop-override"):
        refresh_credentials(
            binary, json.load(sys.stdin), drop_overrides=action != "auth"
        )
    elif action == "ready":
        with server(binary):
            pass
    elif action in (
        "sessions",
        "export",
        "quiet-history-sessions",
        "quiet-history-export",
    ):
        settings = json.load(sys.stdin)
        endpoint = settings.get("endpoint")
        quiet = action.startswith("quiet-history-")
        action = action.removeprefix("quiet-history-")
        checked_wire = action == "export" and (
            quiet or settings.get("checked_export_wire") is True
        )
        if (quiet or checked_wire) and (
            not isinstance(endpoint, dict) or set(endpoint) != {"url", "password"}
        ):
            raise FixedError(ENDPOINT)
        with (
            contextlib.nullcontext(
                endpoint_request(endpoint, **({"no_redirect": True} if quiet else {}))
            )
            if endpoint is not None
            else server(binary)
        ) as request:
            if endpoint is not None and not quiet:
                request = partial(live_history_request, request)
            idle = settings.get("idle") is True
            if checked_wire:
                sys.stdout.buffer.write(
                    _quiet_export_wire(request, settings["session"], idle=idle)
                )
                sys.stdout.buffer.flush()
                return
            value = (
                sync_inventory(request, settings["directory"])
                if action == "sessions"
                else checked_export(request, settings["session"], idle=idle)
            )
            print(json.dumps(value, separators=(",", ":")), flush=True)
    elif action in ("web-sessions", "open-tab-sessions"):
        settings = json.load(sys.stdin)
        tabs = action == "open-tab-sessions"
        value = verified_web_sessions(
            endpoint_request(settings["endpoint"], no_redirect=tabs),
            settings["members"],
            directory=settings["directory"] if tabs else None,
        )
        print(json.dumps(value), flush=True)
    elif action == "interrupted-repair-probe" and (
        probe := globals().get("_interrupted_repair_main")
    ):
        probe()
    elif action in ("lease", "named-lease", "guest-proof-lease"):
        descriptor = require_control_pipe()
        # Leave time for the owner-side control wait and service teardown.
        deadline = time.monotonic() + 165
        guest = action == "guest-proof-lease"
        exit_info = {}
        eof = False
        with server(
            binary,
            startup_deadline=deadline,
            **({"port": owner_port} if owner_port else {}),
            **({"exit_info": exit_info, "strict_reap": True} if guest else {}),
        ) as request:
            ready_plugins(request, os.getcwd(), startup_deadline=deadline)
            if action == "named-lease":
                _verify_named_owner(request, deadline, identity[0])
            record = (
                _guest_owner_record(request, deadline, identity[0])
                if guest
                else request.endpoint
            )
            # Control credentials are returned only through the owner's pipe,
            # kept in memory, and never written to the workspace or service.json.
            write_control_record(descriptor, record)
            while request.alive():
                if select.select([sys.stdin], [], [], 0.2)[0] and not os.read(
                    sys.stdin.fileno(), 4096
                ):
                    eof = not guest or request.alive()
                    break
        if guest and (
            not eof
            or exit_info.get("forced") is not False
            or exit_info.get("code") != 0
        ):
            raise FixedError(READINESS)
    elif action == "history-source":
        history_source_lease(binary)
    elif action == "guarded-purge-history":
        history_source_lease(binary, purge_read=True)
    elif action == "history-worker":
        history_worker()
    elif action == "plugins":
        with server(binary) as request:
            unknown_status = False
            for plugin in ready_plugins(request, os.getcwd()):
                state = plugin.get("state")
                if not isinstance(state, dict):
                    unknown_status = True
                    continue
                if state.get("status") == "failed":
                    source = plugin.get("source", {})
                    if not isinstance(source, dict):
                        source = {}
                    name = (
                        source.get("target")
                        or source.get("path")
                        or plugin.get("id")
                        or "unknown"
                    )
                    print(
                        "oc-box: OpenCode 2.x plugin unavailable: "
                        + str(name)
                        + "; port this plugin to the V2 API or install its V2-compatible release."
                    )
                    error = str(state.get("error", ""))
                    if "oc-box V1 adapter: unsupported hooks " in error:
                        match = re.search(
                            r"oc-box V1 adapter: unsupported hooks ([A-Za-z0-9., _-]+)",
                            error,
                        )
                        if match:
                            print(
                                "oc-box: OpenCode 2.x plugin unavailable: unsupported legacy hooks: "
                                + match[1][:300]
                            )
            if unknown_status:
                print(
                    "oc-box: OpenCode 2.x plugin unavailable: optional plugin status could not be verified."
                )
    else:
        raise ValueError("Unknown private OpenCode operation.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except HistorySourceError as error:
        print(HISTORY_SOURCE_MARKER + error.category, file=sys.stderr)
        sys.exit(2)
    except FixedError as error:
        # One of FIXED_MESSAGES only; the host re-checks it against the whitelist.
        print(MARKER + str(error), file=sys.stderr)
        if isinstance(error, UnsettledExport):
            print(PENDING_REASON_MARKER + error.reason, file=sys.stderr)
        sys.exit(2)
    except Exception:
        # Native errors can contain credential-bearing request/response data.
        print(
            "Private OpenCode 2.x operation failed; no private tool output was logged.",
            file=sys.stderr,
        )
        sys.exit(1)
