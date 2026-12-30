"""Bounded stock 2.4.1 composer catalogs and exact session selection wire."""

from dataclasses import dataclass
import json
import re
from types import MappingProxyType
from urllib.parse import quote_plus

if __package__:
    from . import web_manager_stock_send as send, web_native_pair as native
else:
    import web_manager_stock_send as send
    import web_native_pair as native


VERSION = "2.4.1"
MAX_BODY = 1024
MAX_REPLY = 1024
READ_USES = 2
CHOICE_USES = 12
LIMITS = MappingProxyType(
    {
        "provider": 128 * 1024,
        "model": 512 * 1024,
        "agent": 256 * 1024,
        "config": 128 * 1024,
    }
)
_MAX_ROWS = MappingProxyType(
    {"provider": 128, "model": 1024, "agent": 128, "config": 64}
)
_CHOICES = ("agent", "model")
_TOKEN = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._:/+-]{0,127}")
_SIZE = re.compile(rb"[1-9][0-9]{0,3}")
_COLOR = re.compile(r"#[a-fA-F0-9]{3}(?:[a-fA-F0-9]{3})?|[A-Za-z]{1,24}")
_MODALITIES = frozenset({"text", "audio", "image", "video", "pdf"})
_REASONING = frozenset({"reasoning", "reasoning_content", "reasoning_text"})


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Choice:
    raw: bytes
    kind: str
    value: str | dict


class Gate:
    def __init__(self):
        self.reading = {}
        self.used = {}
        self.choosing = None
        self.writes = 0
        self.uncertain = False


def target(profile, kind, *, mutation=False):
    suffix = b"/" + kind.encode("ascii")
    if mutation:
        return profile.detail + suffix
    query = quote_plus(profile.directory, safe="*").replace("~", "%7E").encode("ascii")
    return b"/api" + suffix + b"?location%5Bdirectory%5D=" + query


def match(start, profile):
    for method, kinds in ((b"GET", LIMITS), (b"POST", _CHOICES)):
        for kind in kinds:
            mutation = method == b"POST"
            path = target(profile, kind, mutation=mutation)
            if start == b" ".join((method, path, b"HTTP/1.1")):
                return path, kind, mutation
    return None


def kind_at(path):
    return path.split(b"?", 1)[0].rsplit(b"/", 1)[1].decode("ascii")


def framing(fields, origin, expected, *, mutation):
    if fields.keys() & {b"range", b"if-range"} or any(
        name.startswith(b"x-opencode-") for name in fields
    ):
        native._refuse()
    if not mutation:
        if fields.get(b"content-length", b"0") != b"0" or b"content-type" in fields:
            native._refuse()
        return 0
    length = fields.get(b"content-length", b"")
    if (
        origin != expected
        or fields.get(b"content-type") != b"application/json"
        or _SIZE.fullmatch(length) is None
        or int(length) > MAX_BODY
    ):
        native._refuse()
    return int(length)


def _token(value):
    if (
        type(value) is not str
        or _TOKEN.fullmatch(value) is None
        or value in {"prototype", "constructor"}
    ):
        native._refuse()
    return value


def _label(value, limit=256):
    if (
        type(value) is not str
        or len(value) > limit
        or (value and not value.isprintable())
    ):
        native._refuse()
    return value


def _ref(value):
    if type(value) is not dict or not {"id", "providerID"} <= value.keys() <= {
        "id",
        "providerID",
        "variant",
    }:
        native._refuse()
    return {key: _token(part) for key, part in value.items()}


def choice(raw, kind):
    try:
        value = native.named_native_json(raw)
        if kind not in _CHOICES or type(value) is not dict or value.keys() != {kind}:
            native._refuse()
        return Choice(
            raw, kind, _token(value[kind]) if kind == "agent" else _ref(value[kind])
        )
    except (ValueError, RecursionError):
        native._refuse()


def _number(value, *, maximum=2**53 - 1, integer=False):
    if (
        type(value) not in ((int,) if integer else (int, float))
        or not 0 <= value <= maximum
    ):
        native._refuse()
    return value


def _mapping(value, required, optional=()):
    if type(value) is not dict or not required <= value.keys() <= required.union(
        optional
    ):
        native._refuse()
    return value


def _rows(value, limit):
    if type(value) is not list or len(value) > limit:
        native._refuse()
    return value


def _provider(row):
    activation = row.get("activation")
    if activation not in ("auto", "enabled", "disabled"):
        native._refuse()
    return {
        "id": _token(row.get("id")),
        "name": _label(row.get("name")),
        "package": _token(row.get("package")),
        "activation": activation,
        **{
            key: _token(row[key])
            for key in ("canonical", "integrationID")
            if key in row
        },
    }


def _agent(row):
    if (
        row.get("mode") not in ("primary", "subagent", "all")
        or type(row.get("hidden")) is not bool
    ):
        native._refuse()
    # Keep the new-wire discriminator used by Md(), but omit prompts, policies,
    # and open-ended request options. None are needed for agent selection.
    result = {
        "id": _token(row.get("id")),
        "name": _label(row.get("name")),
        "mode": row["mode"],
        "hidden": row["hidden"],
        "request": {"settings": {}, "headers": {}, "body": {}},
        "permissions": [],
    }
    if "description" in row:
        result["description"] = _label(row["description"], 1024)
    if "model" in row:
        result["model"] = _ref(row["model"])
    if "color" in row and type(row["color"]) is str and _COLOR.fullmatch(row["color"]):
        result["color"] = row["color"]
    return result


def _cost(row):
    _mapping(row, {"input", "output", "cache"}, {"tier"})
    cache = _mapping(row["cache"], {"read", "write"})
    out = {
        "input": _number(row["input"]),
        "output": _number(row["output"]),
        "cache": {key: _number(part) for key, part in cache.items()},
    }
    if "tier" in row:
        tier = _mapping(row["tier"], {"type", "size"})
        if tier["type"] != "context":
            native._refuse()
        out["tier"] = {"type": "context", "size": _number(tier["size"], integer=True)}
    return out


def _model(row):
    cap = _mapping(
        row.get("capabilities"),
        {"input", "output", "tools"},
        {"freeform", "temperature"},
    )
    if type(cap["tools"]) is not bool or row.get("status") not in (
        "active",
        "alpha",
        "beta",
        "deprecated",
    ):
        native._refuse()
    if type(row.get("enabled")) is not bool:
        native._refuse()
    inputs = _rows(cap["input"], 16)
    outputs = _rows(cap["output"], 16)
    limits = _mapping(row.get("limit"), {"context", "output"}, {"input"})
    when = _mapping(row.get("time"), {"released"})
    variants = []
    seen = set()
    for entry in _rows(row.get("variants"), 32):
        if type(entry) is not dict or (ident := _token(entry.get("id"))) in seen:
            native._refuse()
        seen.add(ident)
        variants.append({"id": ident})
    result = {
        "id": _token(row.get("id")),
        "providerID": _token(row.get("providerID")),
        "modelID": _token(row.get("modelID")),
        "name": _label(row.get("name")),
        "capabilities": {
            "input": [
                part for part in inputs if type(part) is str and part in _MODALITIES
            ],
            "output": [
                part for part in outputs if type(part) is str and part in _MODALITIES
            ],
            "tools": cap["tools"],
        },
        "status": row["status"],
        "enabled": row["enabled"],
        "limit": {key: _number(part, integer=True) for key, part in limits.items()},
        "time": {"released": _number(when["released"], maximum=8_640_000_000_000_000)},
        "cost": [_cost(cost) for cost in _rows(row.get("cost"), 16)],
        "variants": variants,
    }
    for key in ("package", "family"):
        if key in row:
            result[key] = _token(row[key]) if key == "package" else _label(row[key])
    compatibility = row.get("compatibility")
    if type(compatibility) is dict:
        field = compatibility.get("reasoningField")
        if type(field) is str and field in _REASONING:
            result["compatibility"] = {"reasoningField": field}
    return result


def _config_rows(value):
    rows = _rows(value, _MAX_ROWS["config"])
    data = []
    for row in rows:
        if type(row) is not dict or type(row.get("type")) is not str:
            native._refuse()
        if row["type"] != "document" or type(info := row.get("info")) is not dict:
            continue
        model = info.get("model")
        if type(model) is str and "/" in model:
            provider, _, ident = model.partition("/")
            if _TOKEN.fullmatch(provider) and _TOKEN.fullmatch(ident):
                data.append({"type": "document", "info": {"model": model}})
        elif (
            type(model) is dict
            and {"providerID", "model"}
            <= model.keys()
            <= {"providerID", "model", "variant"}
            and all(
                type(part) is str and _TOKEN.fullmatch(part) for part in model.values()
            )
        ):
            data.append({"type": "document", "info": {"model": dict(model)}})
    return data


def catalog(raw, profile, kind):
    _, _, body = native._reply(raw, max_body=LIMITS[kind])
    if kind == "config":
        return _config_rows(native.named_native_json(body))
    value = _mapping(native.named_native_json(body), {"location", "data"})
    location = {"directory": profile.directory}
    if value["location"] != location:
        native._refuse()
    project = {"provider": _provider, "model": _model, "agent": _agent}[kind]
    seen, data = set(), []
    for row in _rows(value["data"], _MAX_ROWS[kind]):
        if type(row) is not dict:
            native._refuse()
        if kind == "model" and row.get("type", "chat") != "chat":
            continue
        entry = project(row)
        ident = (entry["providerID"], entry["id"]) if kind == "model" else entry["id"]
        if ident in seen:
            native._refuse()
        seen.add(ident)
        if (
            (kind == "provider" and entry["activation"] == "disabled")
            or (
                kind == "model"
                and (not entry["enabled"] or entry["status"] == "deprecated")
            )
            or (kind == "agent" and entry["hidden"])
        ):
            continue
        data.append(entry)
    return {"location": location, "data": data}


def advertises(choice, catalog, providers=None):
    if choice.kind == "agent":
        return any(
            row["id"] == choice.value and row["mode"] in ("primary", "all")
            for row in catalog["data"]
        )
    model = choice.value
    return any(row["id"] == model["providerID"] for row in providers["data"]) and any(
        row["id"] == model["id"]
        and row["providerID"] == model["providerID"]
        and (
            "variant" not in model
            or any(v["id"] == model["variant"] for v in row["variants"])
        )
        for row in catalog["data"]
    )


def request(site, profile, cookie, choice, *, auth_header=None):
    path = target(profile, choice.kind, mutation=True).decode("ascii")
    auth_line = (
        f"{auth_header[0]}: {auth_header[1]}"
        if auth_header is not None
        else f"Cookie: {cookie}"
    )
    head = (
        f"POST {path} HTTP/1.1\r\nHost: {site.authority}\r\n"
        f"Origin: {site.origin}\r\n{auth_line}\r\n"
        "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(choice.raw)}\r\n\r\n"
    )
    return head.encode("ascii") + choice.raw


UNCHANGED = (
    b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
)


def already_selected(choice, detail):
    # The setter takes no variant here, so it would reset any other one.
    return choice.kind == "model" and detail.get("model") in (
        choice.value,
        {**choice.value, "variant": "default"},
    )


def check_ack(raw, site):
    status, headers, body = native._reply(raw, max_body=0)
    optional = {
        "connection": ["close"],
        "vary": ["Origin"],
        "access-control-allow-origin": [site.origin],
        "access-control-allow-credentials": ["true"],
        "cache-control": ["no-store"],
    }
    if (
        status != 204
        or body
        or not raw.startswith(b"HTTP/1.1 204 No Content\r\n")
        or headers.keys() - (optional.keys() | {"date"})
        or any(len(values) != 1 for values in headers.values())
        or any(headers.get(key, want) != want for key, want in optional.items())
    ):
        native._refuse()


def _reply(status, value):
    body = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return (
        b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
        b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )


def catalog_reply(value):
    return _reply(b"200 OK", value)


def _error(message):
    # Both pinned setters decode the declared native 400 error envelope.
    return _reply(
        b"400 Bad Request", {"_tag": "InvalidRequestError", "message": message}
    )


REFUSED = _error("oc-box did not forward this selection change.")
UNCONFIRMED = _error(
    "oc-box could not confirm the selection change. It may have reached OpenCode."
)
SEND_BLOCKED = send._conflict(
    "oc-box blocked Send because a prior selection change was not confirmed."
)
