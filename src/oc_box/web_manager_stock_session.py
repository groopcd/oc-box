"""Bounded initial reads for one foreground-selected native 2.4.1 root."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from urllib.parse import quote_plus

if __package__:
    from . import web_native_pair as native
    from .web_sessions import native_session_route
else:
    import web_native_pair as native
    from web_sessions import native_session_route


_SESSION = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_MESSAGE = re.compile(r"msg_[A-Za-z0-9_-]{1,124}")
_VCS = re.compile(r"[a-z][a-z0-9._-]{0,31}")
_MESSAGE_TYPES = frozenset(
    {
        "user",
        "assistant",
        "system",
        "synthetic",
        "compaction",
        "idle",
        "agent-switched",
        "model-switched",
        "location-switched",
        "skill",
        "shell",
    }
)


def valid_session(value):
    return type(value) is str and _SESSION.fullmatch(value) is not None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Read:
    kind: str
    max_body: int
    uses: int = 1


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SelectedSession:
    session: str
    directory: str
    mount: bytes
    detail: bytes
    reads: MappingProxyType
    live: bool = False
    rune: bool = False


def selected_session(origin, session, directory, *, live=False, rune=False):
    if (
        not valid_session(session)
        or type(directory) is not str
        or not 1 < len(directory.encode("utf-8")) <= 1024
        or not directory.startswith("/")
        or not directory.isprintable()
        or str(PurePosixPath(directory)) != directory
        or any(part in ("", ".", "..") for part in directory[1:].split("/"))
    ):
        native._refuse()
    sid = session.encode("ascii")
    detail = b"/api/session/" + sid
    # URLSearchParams, not an arbitrary decoded directory or query map.
    location = b"?location%5Bdirectory%5D=" + quote_plus(directory, safe="*").replace(
        "~", "%7E"
    ).encode("ascii")
    if live:
        reads = {
            b"/api/session/active": Read("active", 65536, uses=64),
            b"/api/project": Read("project", 262144, uses=64),
            b"/api/location" + location: Read("location", 16384, uses=64),
            b"/api/vcs" + location: Read("vcs", 16384, uses=64),
            detail: Read("detail", 65536, uses=64),
            b"/api/session?limit=200&order=desc&parentID=" + sid: Read(
                "children", 1048576, uses=64
            ),
            detail + b"/message?limit=40&order=desc": Read(
                "messages", 8388608, uses=64
            ),
            detail + b"/inbox": Read("inbox", 262144, uses=64),
        }
        if rune:
            reads.update(
                {
                    b"/api/info": Read("info", 8192, uses=16),
                    b"/api/session?parentID=null&archived=false&order=desc&limit=500": Read(
                        "roots", 65536
                    ),
                    b"/api/session?parentID=" + sid + b"&order=desc&limit=200": Read(
                        "children", 1048576, uses=64
                    ),
                    detail + b"/message?limit=12&order=desc": Read(
                        "messages", 8388608, uses=64
                    ),
                }
            )
        reads = MappingProxyType(reads)
    else:
        reads = MappingProxyType(
            {
                b"/api/session/active": Read("active", 4096),
                b"/api/project": Read("project", 8192),
                b"/api/location" + location: Read("location", 4096, uses=2),
                b"/api/vcs" + location: Read("vcs", 4096),
                detail: Read("detail", 8192, uses=2),
                b"/api/session?limit=200&order=desc&parentID=" + sid: Read(
                    "children", 65536
                ),
                detail + b"/message?limit=40&order=desc": Read("messages", 131072),
                detail + b"/inbox": Read("inbox", 32768),
            }
        )
    return SelectedSession(
        session,
        directory,
        native_session_route(origin, session).encode("ascii"),
        detail,
        reads,
        live,
        rune,
    )


def _session_row(row, plan, *, project=None, child=False):
    if (
        type(row) is not dict
        or not valid_session(ident := row.get("id"))
        or type(project_id := row.get("projectID")) is not str
        or _PROJECT.fullmatch(project_id) is None
        or (project is not None and project_id != project)
        or row.get("location") != {"directory": plan.directory}
        or type(times := row.get("time")) is not dict
        or "archived" in times
        or any(
            type(times.get(key)) not in (int, float) or not 0 <= times[key] <= 2**53 - 1
            for key in ("created", "updated")
        )
        or (
            (row.get("parentID") != plan.session or ident == plan.session)
            if child
            else ("parentID" in row or ident != plan.session)
        )
    ):
        native._refuse()
    return project_id


def _envelope(raw, limit):
    _, _, body = native._reply(raw, max_body=limit)
    parsed = native.named_native_json(body)
    if type(parsed) is not dict:
        native._refuse()
    return parsed


def check_detail(raw, plan, project=None):
    parsed = _envelope(raw, plan.reads[plan.detail].max_body)
    if parsed.keys() != {"data"}:
        native._refuse()
    return _session_row(parsed["data"], plan, project=project)


def _page(value, *, limit):
    if (
        value.keys() != {"data", "cursor"}
        or type(rows := value["data"]) is not list
        or len(rows) > limit
        or type(cursor := value["cursor"]) is not dict
        or cursor.keys() - {"next", "previous"}
        or any(
            part is not None
            and (type(part) is not str or len(part) > 1024 or not part.isascii())
            for part in cursor.values()
        )
    ):
        native._refuse()
    return rows


def check_read(raw, plan, path, project):
    read = plan.reads[path]
    kind = read.kind
    if kind == "detail":
        check_detail(raw, plan, project)
        return
    value = _envelope(raw, read.max_body)
    if kind == "active":
        if (
            value.keys() != {"data"}
            or type(active := value["data"]) is not dict
            or (not plan.live and active.keys() - {plan.session})
            or any(
                not valid_session(sid) or slot != {"type": "running"}
                for sid, slot in active.items()
            )
        ):
            native._refuse()
    elif kind == "location":
        location = value.get("project")
        if (
            value.keys() != {"directory", "project"}
            or value["directory"] != plan.directory
            or type(location) is not dict
            or location.keys() != {"directory", "canonical", "id"}
            or location["id"] != project
            or any(
                type(location[key]) is not str
                or (
                    location[key] != plan.directory
                    and not (project == "global" and location[key] == "/")
                )
                for key in ("directory", "canonical")
            )
        ):
            native._refuse()
    elif kind == "vcs":
        if (
            value.keys() != {"location", "data"}
            or value["location"] != {"directory": plan.directory}
            or type(data := value["data"]) is not dict
            or "branch" not in data
            or data.keys() - {"branch", "provider"}
            or type(branch := data["branch"]) is not dict
            or branch.keys() - {"current", "default"}
            or any(
                type(v) is not str or len(v) > 256 or not v.isprintable()
                for v in branch.values()
            )
            or (
                "provider" in data
                and (
                    type(data["provider"]) is not str
                    or _VCS.fullmatch(data["provider"]) is None
                )
            )
        ):
            native._refuse()
    elif kind == "children":
        seen = set()
        for row in _page(value, limit=200):
            if plan.live and not plan.rune:
                if type(row) is not dict or not valid_session(row.get("id")):
                    native._refuse()
            else:
                _session_row(row, plan, project=project, child=True)
            if row["id"] in seen:
                native._refuse()
            seen.add(row["id"])
    else:
        if kind == "messages":
            rows = _page(value, limit=40)
            types = _MESSAGE_TYPES
        elif kind == "inbox":
            if (
                value.keys() != {"data"}
                or type(value["data"]) is not list
                or len(value["data"]) > 32
            ):
                native._refuse()
            rows, types = value["data"], {"user", "synthetic", "compaction", "move"}
        else:
            native._refuse()
        if plan.live:
            seen = set()
            for row in rows:
                if (
                    type(row) is not dict
                    or type(ident := row.get("id")) is not str
                    or _MESSAGE.fullmatch(ident) is None
                    or ident in seen
                    or type(row.get("type")) is not str
                ):
                    native._refuse()
                seen.add(ident)
            return
        seen = set()
        for row in rows:
            if (
                type(row) is not dict
                or type(ident := row.get("id")) is not str
                or _MESSAGE.fullmatch(ident) is None
                or ident in seen
                or type(row.get("type")) is not str
                or row["type"] not in types
                or row.get("sessionID", plan.session) != plan.session
                or (kind == "inbox" and row.get("sessionID") != plan.session)
                or row.get("location", {"directory": plan.directory})
                != {"directory": plan.directory}
                or row.get("projectID", project) != project
            ):
                native._refuse()
            if row["type"] == "move":
                payload = row.get("payload")
                if (
                    type(payload) is not dict
                    or payload.get("location") != {"directory": plan.directory}
                    or payload.get("projectID") != project
                ):
                    native._refuse()
            if row["type"] == "location-switched":
                previous = row.get("previous")
                if row.get("location") != {"directory": plan.directory} or (
                    previous is not None
                    and (
                        type(previous) is not dict
                        or previous.get("location") != {"directory": plan.directory}
                        or previous.get("projectID", project) != project
                    )
                ):
                    native._refuse()
            seen.add(ident)
