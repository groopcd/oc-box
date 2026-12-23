"""Unserved original-owner mint and iframe redemption over counted OGD v3."""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from hashlib import sha256
import hmac
import re
import secrets
import ssl
from threading import Event, current_thread
from time import monotonic, sleep

if __package__:
    from . import web_guest_duplex_exec as duplex, web_manager_owner as owners
    from . import (
        web_manager_ingress as ingress,
        web_manager_native_events as events,
        web_manager_possession as possession,
        web_manager_reservations as ports,
        web_manager_stock_composer as composer,
        web_manager_stock_send as send,
        web_manager_stock_session as session_view,
    )
    from . import web_native_pair as native, web_studio_guest_owner as guest
    from . import web_studio_compat as compat
    from . import web_studio_guest_binding as bindings
    from . import workspace_control
    from . import (
        web_studio_conversation as conversation,
        web_studio_send as studio_send,
    )
    from .web_studio_guest_send import _Peer as ChatPeer
    from .web_studio_guest_prepared_carrier import Custody, _FixtureStartup
    from .web_studio_guest_prepared_profile import NativeSendReview
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import web_guest_duplex_exec as duplex
    import web_manager_owner as owners
    import web_manager_ingress as ingress
    import web_manager_native_events as events
    import web_manager_possession as possession
    import web_manager_reservations as ports
    import web_manager_stock_composer as composer
    import web_manager_stock_send as send
    import web_manager_stock_session as session_view
    import web_native_pair as native
    import web_studio_compat as compat
    import web_studio_guest_binding as bindings
    import web_studio_guest_owner as guest
    import workspace_control
    import web_studio_conversation as conversation
    import web_studio_send as studio_send
    from web_studio_guest_send import _Peer as ChatPeer
    from web_studio_guest_prepared_carrier import Custody, _FixtureStartup
    from web_studio_guest_prepared_profile import NativeSendReview
    from web_studio_guest_resident_producer import HeldResidentOwner


_REPLY_LIMIT = native._MAX_HEAD + 4 + native._MAX_BODY
_ENTRY_SHA256 = "ed49a4994341f5361793da479696d45ca9e5a2c72ae6b4438d158684fbc8e220"
_ASSET_MIME = {
    b"js": ("text/javascript", "application/javascript"),
    b"css": ("text/css",),
    b"ico": ("image/x-icon", "image/vnd.microsoft.icon"),
    b"png": ("image/png",),
    b"ttf": ("font/ttf",),
    b"otf": ("font/otf",),
    b"woff": ("font/woff",),
    b"woff2": ("font/woff2",),
    b"wasm": ("application/wasm",),
    b"json": ("application/json",),
    b"wav": ("audio/wav", "audio/x-wav"),
    b"webmanifest": ("application/manifest+json",),
}
_CSP_PREFIX = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'"
_CSP_SUFFIX = (
    "; style-src 'self' 'unsafe-inline'; img-src 'self' data: https: blob:; "
    "font-src 'self' data:; media-src 'self' data: blob:; connect-src * data: blob:; "
    "worker-src 'self' blob:; frame-src 'self' blob:; object-src 'self' blob:"
)
_ENTRY_CSP = (
    _CSP_PREFIX + " 'sha256-DvjbVLSCqgtwL7bnRLffODAPpW63X4inV+gVnQBZwBw='" + _CSP_SUFFIX
)
_CHUNKED_ENTRY_CSP = _ENTRY_CSP.replace(
    "media-src 'self' data: blob:", "media-src 'self' data:"
)
_ASSET_CSP = _CSP_PREFIX + _CSP_SUFFIX
_CHUNKED_ASSET_CSP = _ASSET_CSP.replace(
    "media-src 'self' data: blob:", "media-src 'self' data:"
)
_STOCK_ASSET_CHUNK_OVERHEAD = 4096
_CATALOG_ETAG_PATHS = frozenset(
    (
        b"/api/config",
        b"/api/config/shell",
        b"/api/model",
        b"/api/provider",
        b"/api/agent",
        b"/api/skill",
        b"/api/project",
        b"/api/location",
    )
)
_CATALOG_VARY = "accept-encoding, authorization, x-opencode-directory, origin"
_STOCK_MODEL_NOOP = (
    b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
)


def _resident_send_review(owner, root):
    # The resident supplies the review from its original custody. The stock
    # text wire admits a narrower identifier grammar than the prepared scope.
    if type(owner) is HeldResidentOwner:
        review = getattr(owner, "native_send_review", None)
        if (
            type(review) is NativeSendReview
            and review.root == root
            and send._choice(review.provider_id)
            and send._choice(review.model_id)
        ):
            return review
    return None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Scope:
    owner: guest.GuestOwnerProof
    identity: guest.GuestOwnerIdentity


@dataclass(slots=True, eq=False, repr=False)
class _NativeSendTarget:
    scope: object
    profile: object
    project: str
    review: object


@dataclass(slots=True, eq=False, repr=False)
class _NativeTurn(_NativeSendTarget):
    text_digest: bytes
    delivery: str
    baseline: tuple | None = None
    replay: tuple[int, bytes] | None = None
    ident: str | None = None
    dispatched: bool = False
    retired: bool | None = None


class _Counted:
    def __init__(self):
        self.process = duplex._DuplexProcess()
        self.cancelled = Event()

    def wake(self):
        # A registry activity must retain the exact process, not just its Event.
        self.cancelled.set()


def _uses_token_auth(transport):
    return getattr(transport, "_native_token", None) is not None


def _upstream_cred(transport, cookie):
    return (
        {"auth": native._basic_token_auth(transport._native_token)}
        if _uses_token_auth(transport)
        else {"cookie": cookie}
    )


def _token_auth_option(transport):
    if _uses_token_auth(transport):
        return {
            "auth_header": (
                "Authorization",
                native._basic_token_auth(transport._native_token),
            )
        }
    return {}


def _hidden_credentials(transport, cookie):
    password, auth = _auth(transport._owner)
    hidden = (password, auth[6:], cookie.split("=", 1)[-1])
    if _uses_token_auth(transport):
        token = transport._native_token
        hidden += (token, native._basic_token_auth(token)[6:])
    return hidden


def _wire(site, method, path, *, auth=None, cookie=None, accept=None, keep_alive=False):
    if accept is None:
        accept = (
            "text/html"
            if path == "/" or path.startswith("/auth/")
            else "application/json"
        )
    fields = [
        f"{method} {path} HTTP/1.1",
        f"Host: {site.authority}",
        f"Origin: {site.origin}",
        "Accept: " + accept,
        "Accept-Encoding: identity",
        "Connection: " + ("keep-alive" if keep_alive else "close"),
    ]
    if method == "POST":
        fields.append("Content-Length: 0")
    if auth is not None:
        fields.append("Authorization: " + auth)
    if cookie is not None:
        fields.append("Cookie: " + cookie)
    return ("\r\n".join(fields) + "\r\n\r\n").encode("ascii")


def _auth(owner):
    value = (
        owner.ready.password
        if type(owner) is HeldResidentOwner
        else owner._connection["password"]
    )
    if type(value) is not str or guest._TOKEN.fullmatch(value) is None:
        native._refuse()
    return value, "Basic " + base64.b64encode(("opencode:" + value).encode()).decode(
        "ascii"
    )


def _identity(raw, scope):
    identity = scope.identity
    info = native._identity(native._reply(raw), identity.endpoint, identity.version)
    if info["pid"] != identity.native_pid:
        native._refuse()


def _project_options(value, fields, limit):
    return (
        type(value) is dict
        and value.keys() <= fields
        and all(
            type(text) is str and len(text.encode("utf-8")) <= limit
            for text in value.values()
        )
    )


def _checked_stock_reply(
    raw,
    site,
    *,
    html,
    asset=None,
    selected=None,
    request_path=b"",
    session_limit=None,
    version=compat.PINNED_241_VERSION,
):
    manifest_size = None
    if asset is not None:
        spec = ingress._stock_asset_spec(asset, selected, version=version)
        if spec is None:
            native._refuse()
        manifest_size, _ = spec
    limit = (
        compat.MAX_DYNAMIC_ENTRY_WIRE_BYTES
        if html
        else (manifest_size + _STOCK_ASSET_CHUNK_OVERHEAD)
        if asset is not None
        else session_limit
        if session_limit is not None
        else ingress.STOCK_STARTUP_READS.get(request_path, native._MAX_BODY)
    )
    status, headers, body = native._reply(raw, max_body=limit)
    chunked = (html or asset is not None) and headers.get("transfer-encoding") == [
        "chunked"
    ]
    if chunked:
        if "content-length" in headers:
            native._refuse()
        decoded = compat.decode_chunked_body(
            body,
            max_body=(
                manifest_size if asset is not None else compat.MAX_DYNAMIC_ENTRY_BYTES
            ),
        )
        if decoded is None:
            native._refuse()
        body = decoded
    stock_entry = (
        html
        and 0 < len(body) <= compat.MAX_DYNAMIC_ENTRY_BYTES
        and "content-security-policy" in headers
    )
    extra_headers = (
        {"content-security-policy", "x-content-type-options"}
        if (stock_entry or asset is not None)
        else set()
    )
    rune = native._prefers_json_pair(version)
    if rune and extra_headers:
        extra_headers.add("etag")
    catalog_etag = (
        not html
        and asset is None
        and request_path.partition(b"?")[0] in _CATALOG_ETAG_PATHS
        and "etag" in headers
    )
    if catalog_etag:
        extra_headers.add("etag")
    if chunked:
        if html and not stock_entry:
            native._refuse()
        extra_headers.add("transfer-encoding")
    cache = headers.get("cache-control", ["no-store"])
    if (
        status != 200
        or not raw.startswith(b"HTTP/1.1 200 OK\r\n")
        or not body
        or (not chunked and headers.get("content-length") != [str(len(body))])
        or headers.keys()
        - (
            {
                "content-length",
                "content-type",
                "connection",
                "date",
                "vary",
                "cache-control",
                "access-control-allow-origin",
                "access-control-allow-credentials",
                compat.CACHE_EXPOSE_HEADER,
            }
            | extra_headers
        )
        or any(len(values) != 1 for values in headers.values())
        or headers.get("connection", ["close"]) != ["close"]
        or headers.get("access-control-allow-origin", [site.origin]) != [site.origin]
        or headers.get("access-control-allow-credentials", ["true"]) != ["true"]
        or not compat.valid_cache_exposure(headers)
    ):
        native._refuse()
    mime = headers.get("content-type", [""])[0].lower()
    vary = headers.get("vary", ["Origin"])[0].lower()
    if asset is not None:
        suffix = compat.stock_asset_suffix(asset)
        mimes = _ASSET_MIME[suffix]
        if suffix in (b"js", b"css", b"webmanifest", b"json"):
            mimes += tuple(
                base + charset
                for base in mimes
                for charset in ("; charset=utf-8", ";charset=utf-8")
            )
        csp_values = headers.get("content-security-policy")
        csp_ok = (
            isinstance(csp_values, list)
            and len(csp_values) == 1
            and compat.validate_stock_csp(csp_values[0], allow_inline_script_hash=False)
        )
        body_ok = 0 < len(body) <= manifest_size
        if (
            mime not in mimes
            or not body_ok
            or (
                cache != ["public, max-age=31536000, immutable"]
                and not (rune and cache == ["no-cache"])
            )
            or vary
            not in (
                "accept-encoding",
                "origin, accept-encoding",
                "accept-encoding, origin",
            )
            or not csp_ok
            or headers.get("x-content-type-options") != ["nosniff"]
        ):
            native._refuse()
        return False
    if catalog_etag:
        # Native hashes the exact uncompressed JSON. Do not forward arbitrary
        # validators or accept a conditional/empty response from this GET.
        digest = base64.urlsafe_b64encode(sha256(body).digest()).rstrip(b"=")
        if (
            headers["etag"] != [f'W/"{digest.decode("ascii")}"']
            or vary != _CATALOG_VARY
            or cache != ["no-cache"]
        ):
            native._refuse()
    elif headers.get("vary", ["Origin"]) not in (
        ["Origin"],
        ["Origin, Accept-Encoding"],
    ) or cache not in (
        ["no-store"],
        ["no-cache"],
    ):
        native._refuse()
    if html:
        csp_values = headers.get("content-security-policy")
        entry_csp_ok = (
            isinstance(csp_values, list)
            and len(csp_values) == 1
            and compat.validate_stock_csp(
                csp_values[0], allow_inline_script_hash=True, entry_body=body
            )
        )
        if (
            mime
            not in ("text/html", "text/html; charset=utf-8", "text/html;charset=utf-8")
            or not body.lstrip().lower().startswith((b"<!doctype html", b"<html"))
            or (not stock_entry and len(body) > native._MAX_BODY)
            or (
                stock_entry
                and (
                    not entry_csp_ok
                    or headers.get("x-content-type-options") != ["nosniff"]
                    or cache != ["no-cache"]
                )
            )
        ):
            native._refuse()
    elif mime != "application/json":
        native._refuse()
    return stock_entry


_PROJECT_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_VCS = re.compile(r"[a-z][a-z0-9._-]{0,31}")


def _project_path(value, project_id, directory):
    # Native's global-project sentinel is metadata, not authority to browse /.
    return type(value) is str and (
        value == directory or (project_id == "global" and value == "/")
    )


def _checked_startup_metadata(raw, scope, path, *, max_body=None):
    if path == b"/api/info":
        _identity(raw, scope)
        return
    owner = scope.owner
    directory = owner.owner.box.container_project(owner.pinned_data())
    limit = max_body if max_body is not None else ingress.STOCK_STARTUP_READS[path]
    # The common stock envelope already checks status, length and MIME.
    _, _, body = native._reply(raw, max_body=limit)
    value = native.named_native_json(body)
    if path == b"/api/location":
        if (
            type(value) is not dict
            or value.keys() != {"directory", "project"}
            or value["directory"] != directory
            or type(project := value["project"]) is not dict
            or project.keys() != {"directory", "canonical", "id"}
            or type(ident := project["id"]) is not str
            or _PROJECT_ID.fullmatch(ident) is None
            or not _project_path(project["directory"], ident, directory)
            or not _project_path(project["canonical"], ident, directory)
        ):
            native._refuse()
        return
    if owners._is_attached(owner) and path == b"/api/project":
        if type(value) is not list or len(value) > 256:
            native._refuse()
        for row in value:
            if (
                type(row) is not dict
                or type(ident := row.get("id")) is not str
                or _PROJECT_ID.fullmatch(ident) is None
            ):
                native._refuse()
        return
    if path != b"/api/project" or type(value) is not list or len(value) > 16:
        native._refuse()
    seen = set()
    required = {"id", "canonical", "sandboxes", "time"}
    for row in value:
        if (
            type(row) is not dict
            or not required
            <= row.keys()
            <= required | {"name", "vcs", "icon", "commands"}
            or type(ident := row["id"]) is not str
            or _PROJECT_ID.fullmatch(ident) is None
            or ident in seen
            or not _project_path(row["canonical"], ident, directory)
            or row["sandboxes"] != []
            or type(times := row["time"]) is not dict
            or not {"created", "updated", "active"} <= times.keys()
            or times.keys() - {"created", "updated", "active", "archived"}
            or any(
                type(t) is not int or not 0 <= t <= 2**53 - 1 for t in times.values()
            )
            or (
                "name" in row
                and (
                    type(row["name"]) is not str
                    or len(row["name"]) > 256
                    or not row["name"].isprintable()
                )
            )
            or (
                "vcs" in row
                and (type(row["vcs"]) is not str or _VCS.fullmatch(row["vcs"]) is None)
            )
            or (
                "icon" in row
                and not _project_options(
                    row["icon"], {"url", "override", "color"}, 4096
                )
            )
            or (
                "commands" in row
                and not _project_options(row["commands"], {"start"}, 4096)
            )
        ):
            native._refuse()
        seen.add(ident)


def _checked_selected(fetch, site, profile, project=None):
    limit = profile.reads[profile.detail].max_body
    raw = fetch(profile.detail.decode("ascii"), max_body=limit)
    _checked_stock_reply(raw, site, html=False, session_limit=limit)
    return session_view.check_detail(raw, profile, project)


def _reviewed_model_matches(row, review):
    return (
        row["id"] == review.root
        and not {"subpath", "revert", "fork"} & row.keys()
        and studio_send._default_model_ref(
            row.get("model"),
            {"id": review.model_id, "providerID": review.provider_id},
            require_variant=True,
        )
    )


def _reviewed_catalogs(get, profile, review):
    """True for an exact match, False for a cold catalog, None for a mismatch."""

    def rows(kind):
        value = get(
            composer.target(profile, kind).decode("ascii"), composer.LIMITS[kind]
        )
        if (
            type(value) is not dict
            or value.keys() != {"location", "data"}
            or value["location"] != {"directory": profile.directory}
        ):
            native._refuse()
        entries = composer._rows(value["data"], composer._MAX_ROWS[kind])
        if any(type(row) is not dict for row in entries):
            native._refuse()
        return entries

    providers = rows("provider")
    # Stock 2.4.1 initially returns an empty catalog while settling. It must
    # eventually expose only the provider allowed by the fixed Studio policy.
    if not providers:
        return False
    if (
        len(providers) != 1
        or providers[0].get("id") != review.provider_id
        or providers[0].get("canonical", review.provider_id) != review.provider_id
        or providers[0].get("activation") not in {"auto", "enabled"}
    ):
        return None
    models = rows("model")
    if not models:
        return False
    seen = set()
    selected = None
    for row in models:
        model = composer._token(row.get("id"))
        if row.get("providerID") != review.provider_id or model in seen:
            return None
        seen.add(model)
        if model == review.model_id:
            selected = row
    if (
        selected is None
        or selected.get("modelID") != review.model_id
        or selected.get("enabled") is not True
        or selected.get("type", "chat") != "chat"
        or selected.get("status") not in {"active", "alpha", "beta"}
    ):
        return None
    return True


def _verify_pre_pair_root(peer, site, profile, auth, *, left, checked, review=None):
    """Only these GETs can precede mint on the original authenticated socket."""
    location_path = "/api/location"

    def step():
        peer.advance(milliseconds=min(25, int(left() * 1000)))

    def get(path, limit):
        pending = None

        def recv(size):
            nonlocal pending
            while pending is None:
                left()
                if (frame := peer.receive()) is not None:
                    pending = memoryview(frame)
                elif peer.ended:
                    return b""
                else:
                    step()
            part = bytes(pending[:size])
            pending = pending[len(part) :] or None
            if pending is None:
                peer.consumed()
            return part

        checked()
        if not peer.send(_wire(site, "GET", path, auth=auth, keep_alive=True)):
            native._refuse()
        # Reuse only the bounded HTTP framing reader, not Send preflight or
        # authorization. Do not pipe bytes from one reply into another request.
        body = studio_send._read_reply(recv, closing=False, limit=limit, raw=True)
        if pending is not None:
            native._refuse()
        while peer._queued_data is not None or peer._rx_credit is not None:
            step()
        left()
        peer.advance(milliseconds=0)
        if (
            peer.ended
            or peer.receive() is not None
            or peer._header is not None
            or peer._input
        ):
            native._refuse()
        return native.named_native_json(body)

    def location():
        value = get(location_path, ingress.STOCK_STARTUP_READS[b"/api/location"])
        if (
            type(value) is not dict
            or value.keys() != {"directory", "project"}
            or value["directory"] != profile.directory
            or type(project := value["project"]) is not dict
            or project.keys() != {"id", "directory", "canonical"}
            or type(ident := project["id"]) is not str
            or ident == "global"
            or _PROJECT_ID.fullmatch(ident) is None
            or project["directory"] != profile.directory
            or project["canonical"] != profile.directory
        ):
            native._refuse()
        return ident

    # The unqueried location is the held resident's native default. Do not
    # retry it with a directory override or treat a stored session as a location.
    project = location()

    def detail():
        value = get(
            profile.detail.decode("ascii"), profile.reads[profile.detail].max_body
        )
        if type(value) is not dict or value.keys() != {"data"}:
            native._refuse()
        row = value["data"]
        session_view._session_row(row, profile, project=project)
        if "subpath" in row:
            native._refuse()
        return row

    row = detail()
    ready = False
    if review is not None and _reviewed_model_matches(row, review):
        # Only repeat known empty, bounded stock reads on this same
        # authenticated stream. Transport errors are never a warm-up.
        for attempt in range(60):
            if attempt:
                if left() <= 0.5:
                    break
                sleep(0.2)
            ready = _reviewed_catalogs(get, profile, review)
            if ready is not False:
                break
        if ready is True and detail() != row:
            ready = False
    if location() != project:
        native._refuse()
    return project, row, ready is True


def _provider_endpoint():
    # The unserved review adapter itself names this original transport type.
    if __package__:
        from . import web_studio_provider_endpoint as endpoint
    else:
        import web_studio_provider_endpoint as endpoint
    return endpoint


class OriginalPairTransport:
    """Keep this exact handle, even if bind fails with uncertain mint cleanup.

    The private foreground count is distinct from a browser registration:
    mint cannot fabricate a worker. Redemption spends a count on the exact
    active native frame worker. No routes, host socket dial, or fallback.
    """

    def __init__(self, owner, allocation, pair):
        resident = type(owner) is HeldResidentOwner
        attached = owners._is_attached(owner)
        if (
            (
                not attached
                and type(owner) not in (guest.GuestOwnerProof, HeldResidentOwner)
            )
            or not owners._foreground(owner)
            or (
                not owner._control_withheld()
                if resident
                else owner.owner._guest_proof is not owner
            )
            or type(allocation) is not ports.DualReservations
            or allocation._foreground is not current_thread()
            or type(pair) is not ports._PrelistenPair
            or allocation.current(pair) is not pair
        ):
            native._refuse()
        self._owner, self._allocation, self._pair = owner, allocation, pair
        self._resident_lease = self._resident_ready = None
        self._attached_scope = _Scope(owner, owner.identity) if attached else None
        self._history_key = secrets.token_bytes(32) if attached else None
        self._binding = self._minted = self._redeemed = False
        self._mint_count = self._state = self._listening = None
        self._send_observer = None
        self._coordinator = None
        self._checked_pairing = None
        self._document_enabled = False
        self._return_enabled = False
        self._before_mount_enabled = False
        self._return_cookie_digest = None
        self._native_token = None
        self._stock_mount = False
        self._stock_events = False
        self._selected = self._selected_project = None
        self._send_choice = None
        self._native_send_review = self._native_turn = None
        self._native_send_ready = None
        self._workspace_only = False
        self._native_turn_verified = False
        self._stock_cookie_digest = None
        self._asset_cookie_digest = None
        self._reserve_ttl = 30

    @property
    def mint_retired(self):
        """All foreground borrows must close before the owner can drain."""
        return self._mint_count is None and self._send_observer is None

    def reviewed_send_ready(self):
        """Only the fixed original mint can record a ready native Send lane."""
        review = self._native_send_review
        return (
            review is not None
            and self._native_send_ready is review
            and self._resident_lease is not None
            and self._resident_lease.owner.native_send_review is review
            and self._mint_count is None
        )

    def _retain_coordinator(self, coordinator):
        # A failed mint can still leave this exact activated pair and its
        # registry in need of retirement.
        self._coordinator = coordinator

    def _prepare_resident(self, *, deadline):
        """One reviewed handoff; prove the real native service before listen."""
        owner = self._owner
        if not (
            owner._control_withheld()
            and owner._reserve_gateway(self)
            and owner._review_gateway_arm(self, deadline=deadline) is owner.run
        ):
            native._refuse()
        lease = self._resident_lease = bindings._ResidentLease(
            self, owner, owner.identity
        )

        def cheap():
            return (
                owners._foreground(owner)
                and self._allocation.current(self._pair) is self._pair
            )

        def current(limit):
            return cheap() and lease.current(limit) is lease.identity and cheap()

        # start() positively proves the kernel peer and authenticates a fresh
        # GET /api/info on this exact connection. Then independently observe
        # that a request without a credential on that connection is refused.
        raw = self._exchange(
            lease,
            _wire(self._pair.native, "GET", "/api/info"),
            deadline,
            cheap,
            current,
        )
        self._required_auth(raw)
        if not current(deadline):
            native._refuse()
        self._resident_ready = lease.identity

    def _relay_scope(self, identity):
        lease = self._resident_lease
        if lease is not None:
            if identity is not self._resident_ready or identity is not lease.identity:
                native._refuse()
            return lease
        if self._attached_scope is not None:
            if identity is not self._attached_scope.identity:
                native._refuse()
            return self._attached_scope
        if type(self._owner) is not guest.GuestOwnerProof:
            native._refuse()
        return _Scope(self._owner, identity)

    @staticmethod
    def _required_auth(raw):
        status, fields, _ = native._reply(raw)
        if status != 401 or {"set-cookie", "set-cookie2", "location"} & fields.keys():
            native._refuse()

    def bind(
        self,
        *,
        manager=None,
        frame=None,
        document=None,
        native_return=False,
        before_mount=False,
        stock_mount=False,
        stock_events=False,
        stock_session=None,
        stock_send=False,
        stock_composer=False,
        manager_read=None,
        manager_status=False,
        manager_workspace_reads=False,
        manager_page=False,
        manager_settings=False,
        chat=False,
        read_only_chat=False,
        send_only_chat=False,
        workspace_only=False,
        archive_result=None,
        manager_terminal=False,
        auto_panels=False,
        single_lifetime_terminal=True,
        grant_seconds=None,
        reserve_ttl=None,
        tls=None,
        tls_bounce=False,
    ):
        """Bind one unstarted possession instance with the fixed producers.

        ``manager_read`` is an explicit unserved adapter seam. It receives
        only an approved read grant and its exact typed query, never native
        credentials or frame evidence. It must honor the worker-local guard
        and deadline before any read and before releasing any result.
        For the internal stock-entry composition, ``manager_status`` binds the
        built-in Status-only responder; ``manager_workspace_reads`` admits the
        separately approvable Status, Logs, Storage and Measure capabilities.
        ``stock_session`` is an explicit foreground-selected root ID, not an
        input sourced from the browser, a recent-session row, or native events.
        ``stock_send`` explicitly enables the bounded stock text prompt on it.
        ``stock_composer`` enables its projected catalogs and two checked setters.
        ``read_only_chat`` requires the host-reviewed document for transcripts,
        the deferred stock mount, and its projected catalogs, without setters.
        ``send_only_chat`` requires writable native custody for the exact root.
        Its stock model request can acknowledge an already-selected no-op only.
        ``workspace_only`` combines that lane with separate manager proposals.
        No option starts the listeners.
        ``manager_page`` selects the fixed manager and pre-native documents and
        their same-tab proof exchange. It does not approve any manager reads.
        ``manager_settings`` enables only the proposal framing and enrollment
        subkey. The foreground must still arm the broker after read approval.
        """
        attached = owners._is_attached(self._owner)
        review = (
            _resident_send_review(self._owner, stock_session)
            if send_only_chat is True and not attached
            else None
        )
        if (
            self._binding
            or not owners._foreground(self._owner)
            or (document is not None and not callable(document))
            or type(native_return) is not bool
            or type(before_mount) is not bool
            or type(stock_mount) is not bool
            or type(stock_events) is not bool
            or (stock_events and not stock_mount)
            or (
                stock_session is not None
                and (
                    not (stock_events or (auto_panels and chat))
                    or not session_view.valid_session(stock_session)
                )
            )
            or type(stock_send) is not bool
            or type(chat) is not bool
            or type(read_only_chat) is not bool
            or type(send_only_chat) is not bool
            or type(workspace_only) is not bool
            or type(manager_terminal) is not bool
            or type(auto_panels) is not bool
            or type(single_lifetime_terminal) is not bool
            or (auto_panels and (not attached or not before_mount or stock_mount))
            or (not single_lifetime_terminal and not attached)
            or (grant_seconds is not None and not attached)
            or (
                reserve_ttl is not None
                and (
                    not attached
                    or type(reserve_ttl) is not int
                    or not 1 <= reserve_ttl <= 300
                )
            )
            or (
                tls is not None
                and (
                    not attached
                    or type(tls) is not dict
                    or set(tls.keys()) != {ports.Role.NATIVE, ports.Role.MANAGER}
                    or tls[ports.Role.NATIVE] is tls[ports.Role.MANAGER]
                    or not all(isinstance(ctx, ssl.SSLContext) for ctx in tls.values())
                    or self._pair.native.scheme != "https"
                    or self._pair.manager.scheme != "https"
                )
            )
            or (
                tls is None
                and (
                    self._pair.native.scheme != "http"
                    or self._pair.manager.scheme != "http"
                )
            )
            or type(tls_bounce) is not bool
            or (tls_bounce and tls is None)
            or (manager_terminal and not (workspace_only or attached))
            or (workspace_only and not send_only_chat)
            or (
                send_only_chat
                and (
                    (review is None and not attached)
                    or not compat.is_supported_studio_version(
                        self._owner.identity.version
                    )
                    or read_only_chat
                    or auto_panels
                    or not chat
                    or not stock_send
                    or not manager_workspace_reads
                    or stock_composer
                    or (not attached and manager_settings is not workspace_only)
                    or (attached and manager_settings)
                    or (archive_result is not None and not workspace_only)
                )
            )
            or (
                read_only_chat
                and (
                    not chat
                    or auto_panels
                    or not manager_workspace_reads
                    or stock_send
                    or stock_composer
                    or manager_settings
                )
            )
            or (
                chat
                and not (
                    (type(self._owner) is HeldResidentOwner or attached)
                    and manager_page
                    and (stock_mount or auto_panels)
                    and stock_session is not None
                )
            )
            or (stock_send and stock_session is None)
            or type(stock_composer) is not bool
            or (stock_composer and stock_session is None)
            or type(manager_status) is not bool
            or type(manager_workspace_reads) is not bool
            or (manager_status and manager_workspace_reads)
            or type(manager_page) is not bool
            or type(manager_settings) is not bool
            or (
                archive_result is not None
                and not (
                    manager_page
                    and manager_settings
                    and type(self._owner) is HeldResidentOwner
                )
            )
            or (manager_settings and not (manager_status or manager_workspace_reads))
            or (stock_mount and not before_mount)
            or (
                (manager_status or manager_workspace_reads)
                and (not (stock_mount or auto_panels) or manager_read is not None)
            )
            or (native_return and before_mount)
            or (
                manager_page
                and (
                    not (manager_status or manager_workspace_reads)
                    or manager is not None
                    or document is not None
                )
            )
            or (
                (native_return or before_mount)
                and document is None
                and not manager_page
            )
            or (
                manager_read is not None
                and not (before_mount and callable(manager_read))
            )
        ):
            native._refuse()
        self._binding = True
        self._document_enabled = document is not None or manager_page
        self._return_enabled = native_return
        self._before_mount_enabled = before_mount
        self._stock_mount = stock_mount
        self._stock_events = stock_events
        self._native_send_review = review
        self._workspace_only = workspace_only
        if type(self._owner) is HeldResidentOwner:
            try:
                self._prepare_resident(deadline=monotonic() + 5)
            except BaseException:
                self._allocation.close()
                raise
        if stock_session is not None:
            self._selected = session_view.selected_session(
                self._pair.native.origin,
                stock_session,
                self._owner.owner.box.container_project(self._owner.pinned_data()),
                live=owners._is_attached(self._owner),
            )
            self._active_chat_session = stock_session
        chat_handler = self._run_chat if chat else None
        if read_only_chat:
            chat_handler = self._read_chat
        self._reserve_ttl = reserve_ttl if reserve_ttl is not None else 30
        self._state = possession.bind_possession(
            self._owner,
            self._allocation,
            self._pair,
            reserve=self._reserve,
            manager=manager,
            frame=frame,
            redeem=self._redeem,
            _document=document,
            _observe_pairing=self._paired_for if self._document_enabled else None,
            _observe_return=(
                self._observe_native_return if native_return or before_mount else None
            ),
            _observe_events=self._stream_stock_events if stock_events else None,
            _match_mount_cookie=self._matches_issued_cookie if before_mount else None,
            _stock_mount=stock_mount,
            _stock_session=self._selected,
            _stock_send=stock_send,
            _stock_composer=stock_composer,
            _manager_read=manager_read,
            _manager_status=manager_status,
            _manager_workspace_reads=manager_workspace_reads,
            _manager_page=manager_page,
            _manager_settings=manager_settings,
            _retain_coordinator=self._retain_coordinator,
            _chat=chat_handler,
            _read_only_chat=read_only_chat,
            _archive_result=archive_result,
            **({"_send_only_chat": True} if send_only_chat else {}),
            **({"_workspace_only": True} if workspace_only else {}),
            **({"_manager_terminal": True} if manager_terminal else {}),
            **({"_auto_panels": True} if auto_panels else {}),
            **(
                {"_single_lifetime_terminal": False}
                if not single_lifetime_terminal
                else {}
            ),
            **({"_grant_seconds": grant_seconds} if grant_seconds is not None else {}),
            **({"_live_operations": True} if attached and manager_settings else {}),
            **({"_tls": tls} if tls is not None else {}),
            **({"_tls_bounce": True} if tls_bounce else {}),
            **(
                {"_resident": self._resident_lease}
                if self._resident_lease is not None
                else {}
            ),
        )
        return self._state

    def _reserve(self, listening, *, deadline):
        if (
            not self._binding
            or self._minted
            or not owners._foreground(self._owner)
            or self._state is not None
            or type(listening) is not ports._ListeningPair
            or listening.prelisten is not self._pair
            or type(listening._scope) is not guest.GuestOwnerIdentity
        ):
            native._refuse()
        self._minted = True
        self._listening = listening
        scope = self._relay_scope(listening._scope)
        site = listening.prelisten.native

        def cheap():
            return owners._foreground(self._owner) and (
                self._allocation.listening_current(listening) is listening
            )

        def current(limit):
            return (
                cheap()
                and (
                    self._owner.current(deadline=limit)
                    if self._resident_lease is None
                    else scope.current(limit)
                )
                is scope.identity
                and cheap()
            )

        if not current(deadline):
            native._refuse()
        _, auth = _auth(self._owner)
        if self._resident_lease is None:
            raw = self._exchange(
                scope, _wire(site, "GET", "/api/info"), deadline, cheap, current
            )
            self._required_auth(raw)
            raw = self._exchange(
                scope,
                _wire(site, "GET", "/api/info", auth=auth),
                deadline,
                cheap,
                current,
            )
            _identity(raw, scope)
        if self._selected is not None and self._resident_lease is None:
            # Keep the older foreground path on its existing detail contract.
            def detail(path, *, max_body):
                return self._exchange(
                    scope,
                    _wire(site, "GET", path, auth=auth),
                    deadline,
                    cheap,
                    current,
                    reply_limit=native._MAX_HEAD + 4 + max_body,
                )

            self._selected_project = _checked_selected(detail, site, self._selected)
        # A selected resident must also verify the canonical location on the
        # reserved POST's own authenticated native connection, before the POST.
        raw = self._exchange(
            scope,
            _wire(site, "POST", "/api/pair", auth=auth),
            deadline,
            cheap,
            current,
            **(
                {"admit_effect": True, "pre_pair_selection": self._selected is not None}
                if self._resident_lease is not None
                else {}
            ),
        )
        value = native._json_reply(native._reply(raw))
        if (
            value.keys() != {"code", "expires_in"}
            or type(value["code"]) is not str
            or native._CODE.fullmatch(value["code"]) is None
            or type(value["expires_in"]) is not int
            or value["expires_in"] != 300
            or monotonic() >= deadline
        ):
            native._refuse()
        ttl = min(self._reserve_ttl, value["expires_in"])
        return possession.ReservedNative(listening, value["code"], monotonic() + ttl)

    def _redeem(self, attempt, *, deadline, current):
        state = self._state
        if (
            state is None
            or type(attempt) is not possession.NativeAttempt
            or attempt.listening is not self._listening
            or attempt.origin != self._listening.prelisten.native.origin
            or self._redeemed
        ):
            native._refuse()
        coordinator, use, site = self._native_worker(attempt.exchange)
        workers = coordinator._workers

        def cheap():
            return coordinator._worker_current(site, use)

        with state._lock:
            if not state._live() or state._attempt is not attempt or not cheap():
                native._refuse()
            self._redeemed = True
        scope = self._relay_scope(self._listening._scope)

        def checked(limit):
            return monotonic() < limit and cheap() and current() is True and cheap()

        def exchange_one(request, *, effect=False):
            return self._exchange(
                scope,
                request,
                deadline,
                cheap,
                checked,
                workers=workers,
                use=use,
                **(
                    {"admit_effect": True}
                    if effect and self._resident_lease is not None
                    else {}
                ),
            )

        raw = exchange_one(
            _wire(
                site,
                "GET",
                "/auth/connect/" + attempt.code,
                accept=(
                    "application/json"
                    if native._prefers_json_pair(scope.identity.version)
                    else "text/html"
                ),
            ),
            effect=True,
        )
        password, auth = _auth(self._owner)
        if any(
            secret.encode("ascii") in raw
            for secret in (password, auth[6:], attempt.code)
        ):
            native._refuse()
        parsed_reply = native._reply(raw)
        token_mode = parsed_reply[0] == 200 and native._prefers_json_pair(
            scope.identity.version
        )
        if not token_mode:
            token = native._parse_cookie(parsed_reply, site.authority)
            browser_raw = raw
            cookie = native._cookie_name(site.authority) + "=" + token
            upstream = {"cookie": cookie}
        else:
            token = native._parse_token(parsed_reply)
            # The browser proves possession of a listener-local cookie. The
            # redeemed credential is usable against the native server and stays
            # entirely on this side of the relay.
            cookie = f"{native._cookie_name(site.authority)}={secrets.token_urlsafe(7)}.{secrets.token_urlsafe(32)}"
            upstream = {"auth": native._basic_token_auth(token)}
            browser_raw = (
                "HTTP/1.1 302 Found\r\n"
                "Location: /\r\n"
                f"Set-Cookie: {cookie}; Max-Age=3600; Path=/; HttpOnly; SameSite=Lax\r\n"
                f"Access-Control-Allow-Origin: {site.origin}\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        # Check the browser-facing envelope before using the cookie. Only
        # the later possession seam may write the unchanged checked bytes.
        result = possession.NativeReply(attempt, browser_raw)
        if possession._checked_reply(result, attempt) is not browser_raw:
            native._refuse()
        _identity(
            exchange_one(_wire(site, "GET", "/api/info", **upstream)),
            scope,
        )
        if not checked(deadline):
            native._refuse()
        if token_mode:
            self._native_token = token
        if self._document_enabled:
            self._checked_pairing = possession._CheckedPairing(
                attempt.listening, attempt.exchange, sha256(browser_raw).digest()
            )
        if self._return_enabled or self._before_mount_enabled:
            # Keep only a comparison digest, never the issued raw cookie.
            self._return_cookie_digest = sha256(cookie.encode("ascii")).digest()
        return result

    def _native_worker(self, exchange_identity):
        coordinator = self._state.coordinator
        active = getattr(coordinator._active, "registration", None)
        exchange = getattr(coordinator._active, "exchange", None)
        if (
            active is None
            or active[0] is not coordinator._native
            or exchange is None
            or exchange.identity is not exchange_identity
        ):
            native._refuse()
        return coordinator, active[2], self._listening.prelisten.native

    def _matches_issued_cookie(self, response, pairing, cookie):
        expected = self._return_cookie_digest
        return (
            type(pairing) is possession._CheckedPairing
            and self._paired_for(response) is pairing
            and expected is not None
            and type(cookie) is str
            and cookie.isascii()
            and hmac.compare_digest(expected, sha256(cookie.encode("ascii")).digest())
        )

    def _observe_native_return(self, attempt, cookie, *, deadline, current):
        """Check the presented credential on the exact native request worker."""
        if type(attempt) is possession._StockComposerAttempt:
            return self._composer_stock(
                attempt, cookie, deadline=deadline, current=current
            )
        if type(attempt) is possession._StockSendAttempt:
            return self._send_stock(attempt, cookie, deadline=deadline, current=current)
        state = self._state
        expected_type = (
            possession._BeforeMountAttempt
            if self._before_mount_enabled
            else possession._NativeReturn
        )
        asset_read = type(attempt) is possession._StockAssetAttempt
        startup_read = type(attempt) is possession._StockReadAttempt
        session_read = type(attempt) is possession._StockSessionAttempt
        stock_read = self._stock_mount and (asset_read or startup_read or session_read)
        if (
            state is None
            or not (self._return_enabled or self._before_mount_enabled)
            or (type(attempt) is not expected_type and not stock_read)
            or type(cookie) is not str
            or not cookie.isascii()
        ):
            native._refuse()
        coordinator, use, site = self._native_worker(attempt.exchange)

        def cheap():
            return coordinator._worker_current(site, use)

        with state._lock:
            if (
                not state._live()
                or not state._return_current(attempt)
                or self._paired_for(attempt.response) is not attempt.pairing
                or not cheap()
            ):
                native._refuse()
            if stock_read:
                if asset_read:
                    if (
                        ingress._stock_asset_spec(
                            attempt.path,
                            attempt.profile,
                            version=self._owner.identity.version,
                        )
                        is None
                        or state._assets_used.get(attempt.path, 0)
                        >= possession._ASSET_USES
                    ):
                        native._refuse()
                    digest = self._asset_cookie_digest
                elif session_read:
                    rule = attempt.profile.reads.get(attempt.path)
                    if (
                        rule is None
                        or state._session_reads_used.get(attempt.path, 0) >= rule.uses
                    ):
                        native._refuse()
                    digest = self._stock_cookie_digest
                else:
                    if (
                        attempt.path not in ingress.STOCK_STARTUP_READS
                        or attempt.path in state._stock_reads_used
                    ):
                        native._refuse()
                    digest = self._stock_cookie_digest
                matches = (
                    state._stock_entry is attempt.entry
                    and digest is not None
                    and hmac.compare_digest(
                        digest, sha256(cookie.encode("ascii")).digest()
                    )
                )
            elif (
                type(attempt) is possession._BeforeMountAttempt
                and attempt.original is not None
            ):
                # The lazy stock mount belongs to the already proved Chat
                # document. It presents the same original native cookie,
                # not another redemption or before-mount grant.
                matches = (
                    state._chat is attempt.original
                    and attempt.original.proof.profile is self._selected
                    and attempt.original.proof.project == self._selected_project
                    and hmac.compare_digest(attempt.original.proof.cookie, cookie)
                )
            else:
                matches = self._matches_issued_cookie(
                    attempt.response, attempt.pairing, cookie
                )
                self._return_cookie_digest = None
            if not matches:
                native._refuse()
            if asset_read:
                state._assets_used[attempt.path] = (
                    state._assets_used.get(attempt.path, 0) + 1
                )
            elif session_read:
                state._session_reads_used[attempt.path] = (
                    state._session_reads_used.get(attempt.path, 0) + 1
                )
            elif startup_read:
                state._stock_reads_used.add(attempt.path)

        def checked(limit):
            return monotonic() < limit and cheap() and current() is True and cheap()

        scope = self._relay_scope(self._listening._scope)

        def fetch(path, *, max_body=native._MAX_BODY, accept=None, inspect=True):
            return self._exchange(
                scope,
                _wire(
                    site,
                    "GET",
                    path,
                    **_upstream_cred(self, cookie),
                    accept=accept,
                ),
                deadline,
                cheap,
                checked,
                workers=coordinator._workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + max_body,
                inspect=inspect,
            )

        def checked_output(raw, *, assets_linked=False, session_project=None):
            if any(
                value.encode("ascii") in raw
                for value in _hidden_credentials(self, cookie)
            ):
                native._refuse()
            return possession._StockReply(
                attempt,
                raw,
                assets_linked=assets_linked,
                session_project=session_project,
            )

        if asset_read:
            path = attempt.path
            ver = scope.identity.version
            size, _ = ingress._stock_asset_spec(path, attempt.profile, version=ver)
            raw = fetch(
                path.decode("ascii"),
                max_body=size + _STOCK_ASSET_CHUNK_OVERHEAD,
                accept=_ASSET_MIME[compat.stock_asset_suffix(path)][0],
                inspect=False,
            )
            try:
                _checked_stock_reply(
                    raw,
                    site,
                    html=False,
                    asset=path,
                    selected=attempt.profile,
                    version=ver,
                )
            except Exception:
                with state._lock:
                    state._assets_used[path] = possession._ASSET_USES
                raise
            return checked_output(raw)

        def read_fetch(path, *, max_body=native._MAX_BODY, accept=None):
            return fetch(path, max_body=max_body, accept=accept, inspect=False)

        if startup_read:
            path = attempt.path
            if path != b"/api/info":
                _identity(read_fetch("/api/info"), scope)
            raw = read_fetch(
                path.decode("ascii"), max_body=ingress.STOCK_STARTUP_READS[path]
            )
            _checked_stock_reply(raw, site, html=False, request_path=path)
            _checked_startup_metadata(raw, scope, path)
            return checked_output(raw)
        if session_read:
            profile, path = attempt.profile, attempt.path
            rule = profile.reads[path]

            check_root = rule.kind in {"active", "children", "messages", "inbox"}
            _identity(read_fetch("/api/info"), scope)
            if check_root:
                _checked_selected(read_fetch, site, profile, attempt.project)
            raw = read_fetch(path.decode("ascii"), max_body=rule.max_body)
            _checked_stock_reply(
                raw, site, html=False, request_path=path, session_limit=rule.max_body
            )
            if rule.kind == "project":
                _checked_startup_metadata(raw, scope, path, max_body=rule.max_body)
            else:
                session_view.check_read(raw, profile, path, attempt.project)
            if check_root:
                _checked_selected(read_fetch, site, profile, attempt.project)
            return checked_output(raw)
        raw = fetch("/api/info")
        _identity(raw, scope)
        if type(attempt) is possession._BeforeMountAttempt and attempt.chat:
            profile = state._selected_session
            if (
                (self._resident_lease is None and self._attached_scope is None)
                or profile is None
                or profile is not self._selected
                or self._selected_project is None
            ):
                native._refuse()
            project = _checked_selected(fetch, site, profile, self._selected_project)
            return possession._ChatProof(attempt, profile, project, cookie)
        if self._stock_mount:
            profile = state._selected_session
            project = None
            if profile is not None:
                if profile is not self._selected or self._selected_project is None:
                    native._refuse()
                project = _checked_selected(
                    fetch, site, profile, self._selected_project
                )
            mount = "/" if profile is None else profile.mount.decode("ascii")
            ver = scope.identity.version
            limit = compat.MAX_DYNAMIC_ENTRY_WIRE_BYTES
            raw = fetch(mount, max_body=limit, accept="text/html")
            pinned_entry = _checked_stock_reply(
                raw, site, html=True, selected=profile, version=ver
            )
            if profile is not None and not pinned_entry:
                native._refuse()
            result = checked_output(
                raw, assets_linked=pinned_entry, session_project=project
            )
            self._stock_cookie_digest = sha256(cookie.encode("ascii")).digest()
            if pinned_entry:
                self._asset_cookie_digest = self._stock_cookie_digest
            return result
        return attempt

    def _choice_send_slot(self, attempt):
        state = self._state
        with state._lock:
            gate, composer_gate = state._send_gate, state._composer_gate
            if (
                not state._live()
                or state._chat_send_blocked
                or (gate is not None and gate.unconfirmed)
                or (
                    composer_gate is not None
                    and (composer_gate.uncertain or composer_gate.choosing is not None)
                )
            ):
                return False
            if type(attempt) is possession._ChatAttempt:
                return (
                    state._chat_active is attempt
                    and state._chat is attempt.admission
                    and attempt.text is not None
                    and (gate is None or gate.active is None)
                )
            return (
                type(attempt) is possession._StockSendAttempt
                and not state._chat_write_active()
                and gate is not None
                and gate.active is attempt
                and gate.dispatched is None
            )

    def _observe_send_choice(
        self, scope, attempt, cookie, *, use, deadline, cheap, current
    ):
        """One counted private metadata read batch, never a provider request."""
        endpoint = _provider_endpoint()
        choice = self._send_choice
        if (
            type(choice) is not endpoint._SendChoice
            or scope is not self._resident_lease
            or type(attempt)
            not in (possession._ChatAttempt, possession._StockSendAttempt)
        ):
            native._refuse()
        deadline = min(deadline, monotonic() + endpoint._WINDOW)
        stock = type(attempt) is possession._StockSendAttempt
        target = attempt if stock else attempt.admission.proof
        profile, project = target.profile, target.project
        if stock:
            # Compare the exact bytes that stock would forward, not a mutable
            # metadata dict or a preferred/default model from the browser.
            if send.parse(attempt.prompt.raw).model != {
                "providerID": choice.selected.provider_id,
                "modelID": choice.selected.model_id,
            }:
                native._refuse()
        site = self._pair.native
        workers = self._state.coordinator._workers

        def checked(limit):
            return (
                monotonic() < limit
                and cheap()
                and self._choice_send_slot(attempt)
                and current(limit)
                and self._choice_send_slot(attempt)
                and cheap()
            )

        def get(path, limit):
            raw = self._exchange(
                scope,
                _wire(
                    site,
                    "GET",
                    path.decode("ascii"),
                    **_upstream_cred(self, cookie),
                ),
                deadline,
                cheap,
                checked,
                workers=workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + limit,
            )
            _checked_stock_reply(
                raw, site, html=False, request_path=path, session_limit=limit
            )
            return raw

        def check():
            if not checked(deadline) or self._send_choice is not choice:
                native._refuse()
            endpoint._check_send_choice(
                choice, scope, profile, project, deadline=deadline
            )
            if not checked(deadline) or self._send_choice is not choice:
                native._refuse()

        def root():
            limit = profile.reads[profile.detail].max_body
            _, _, body = native._reply(get(profile.detail, limit), max_body=limit)
            detail = native.named_native_json(body)
            if type(detail) is not dict or detail.keys() != {"data"}:
                native._refuse()
            if (
                endpoint._detail_revision(detail["data"], choice.selected)
                != choice.revision
            ):
                native._refuse()

        check()
        _identity(get(b"/api/info", native._MAX_BODY), scope)
        root()
        providers, models = (
            composer.catalog(
                get(composer.target(profile, kind), composer.LIMITS[kind]),
                profile,
                kind,
            )
            for kind in ("provider", "model")
        )
        endpoint.metadata._check_catalogs(providers, models, choice.selected)
        root()
        check()
        return choice

    def _check_send_lane(self, scope, attempt, cookie, **worker):
        if self._native_send_review is not None:
            if (
                scope is not self._resident_lease
                or scope.owner.native_send_review is not self._native_send_review
                or not self.reviewed_send_ready()
                or not self._choice_send_slot(attempt)
            ):
                native._refuse()
            return
        # Preserve the prior providerless stock seam and the positively
        # retained, disposable fixture. Its policy is not reusable here.
        if (
            type(scope) is _Scope
            and self._resident_lease is None
            and scope.owner is self._owner
            and (
                type(scope.owner) is guest.GuestOwnerProof
                or owners._is_attached(scope.owner)
            )
        ):
            return
        if (
            type(scope) is bindings._ResidentLease
            and scope is self._resident_lease
            and type(custody := scope.owner.custody) is Custody
            and type(custody._fixture) is _FixtureStartup
        ):
            return
        self._observe_send_choice(scope, attempt, cookie, **worker)
        # Exact native selection is necessary but does not prove effective
        # endpoint, egress containment or credential custody. No non-fixture
        # writer can pass this boundary, even with a matching choice.
        native._refuse()

    def _begin_native_turn(self, scope, attempt, workers, use):
        stock = type(attempt) is possession._StockSendAttempt
        target = attempt if stock else attempt.admission.proof
        review = self._native_send_review
        turn = _NativeTurn(
            scope,
            target.profile,
            target.project,
            review,
            studio_send._text_digest(attempt.prompt.text if stock else attempt.text),
            attempt.prompt.delivery if stock else "queue",
        )
        state = self._state

        def retired(confirmed):
            with state._lock:
                if self._native_turn is turn:
                    if confirmed is True and not turn.dispatched:
                        self._native_turn = None
                    else:
                        turn.retired = confirmed is True
            return confirmed is True

        with state._lock:
            if self._native_turn is not None or not workers.on_retirement(use, retired):
                native._refuse()
            self._native_turn = turn
            self._native_turn_verified = False
        return turn

    @contextmanager
    def _native_turn_reader(
        self, turn, cookie, workers, use, deadline, current, *, peer=None
    ):
        site = self._pair.native

        def checked(limit):
            return (
                monotonic() < limit
                and turn.scope is self._resident_lease
                and turn.scope.owner.native_send_review is turn.review
                and current(limit)
            )

        def verify():
            if not checked(deadline):
                native._refuse()

        def raw(path, limit, accept=None):
            return self._exchange(
                turn.scope,
                _wire(
                    site,
                    "GET",
                    path,
                    **_upstream_cred(self, cookie),
                    accept=accept,
                ),
                deadline,
                lambda: workers.current(use),
                checked,
                workers=workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + limit,
            )

        def get(path, limit=studio_send._MAX_REPLY, *, raw=False):
            verify()
            return peer.query(path, limit=limit, raw=raw)

        def log(after):
            limit = 4096 if after == studio_send._LOG_PROBE else studio_send._TURN_BYTES
            root = turn.profile.session
            reply = raw(
                studio_send._log_path(root, after),
                limit,
                "text/event-stream",
            )
            return studio_send._turn_log(reply, site.origin, root, after)

        # Successful JSON reads share one existing bounded keep-alive peer.
        # Finite SSE and the scoped 404 retain separate counted EOF exchanges.
        if peer is not None:
            get("/api/info")
            yield raw, get, log
            return
        counted = _Counted()
        activity = workers.admit(use, wake=counted.wake)
        if activity is None:
            native._refuse()

        def running():
            return (
                monotonic() < deadline
                and not counted.cancelled.is_set()
                and workers.current(use)
            )

        try:
            tunnel = counted.process.start(
                turn.scope, deadline=deadline, current=checked, running=running
            )
            peer = ChatPeer(
                tunnel,
                site,
                cookie,
                deadline,
                check=verify,
                current=verify,
                identity=turn.scope.identity,
                **_token_auth_option(self),
            )
            peer.open()
            get("/api/info")
            yield raw, get, log
        finally:
            retired = False
            try:
                retired = counted.process.retire() is True
            finally:
                retired = workers.complete(use, activity, confirmed=retired)
            if not retired:
                native._refuse()

    @staticmethod
    def _native_turn_target(turn, get, *, catalog=False):
        profile = turn.profile
        root = conversation._data(get(profile.detail.decode("ascii")))
        session_view._session_row(root, profile, project=turn.project)
        if not _reviewed_model_matches(root, turn.review) or (
            catalog and _reviewed_catalogs(get, profile, turn.review) is not True
        ):
            native._refuse()
        return root

    @staticmethod
    def _native_turn_quiet(turn, get):
        active = conversation._data(get("/api/session/active"))
        if (
            type(active) is not dict
            or turn.profile.session in active
            or any(
                not conversation._session_id(ident) or value != {"type": "running"}
                for ident, value in active.items()
            )
            or conversation._data(get(turn.profile.detail.decode("ascii") + "/inbox"))
            != []
        ):
            native._refuse()

    @staticmethod
    def _native_turn_rows(turn, get):
        route = turn.profile.detail.decode("ascii") + "/message"
        return studio_send._durable_turn_rows(
            route, lambda path, limit: get(path, limit, raw=True)
        )

    def _native_turn_baseline(self, turn, reader, prompt=None):
        raw, get, log = reader
        profile = turn.profile
        route = profile.detail.decode("ascii") + "/message"
        high, _ = log(studio_send._LOG_PROBE)
        root = self._native_turn_target(turn, get, catalog=True)
        self._native_turn_quiet(turn, get)
        if prompt is not None:
            if prompt.delivery == "steer" and root.get("agent") != prompt.agent:
                native._refuse()
            proposed = prompt.ident
            studio_send._message_absent(
                raw(route + "/" + proposed, 4096),
                self._pair.native.origin,
                profile.session,
                proposed,
            )

        rows = self._native_turn_rows(turn, get)
        if len(rows) > studio_send._TURN_ROWS - 3:
            native._refuse()
        if rows:
            row = rows[-1]
            times = root["time"]
            if (
                type(row) is not dict
                or not conversation._message_id(row.get("id"))
                or row.get("type") != "idle"
                or row.get("outcome") != "succeeded"
                or not conversation._timestamp(
                    created := row.get("time", {}).get("created")
                )
                or root.get("outcome") != "succeeded"
                or not conversation._timestamp(idle := times.get("idle"))
                or not conversation._timestamp(busy := times.get("busy"))
                or busy > idle
                or created > idle
            ):
                native._refuse()
        elif "busy" in root["time"] or "idle" in root["time"] or "outcome" in root:
            native._refuse()
        after = high - 1 if high else None
        if self._native_turn_target(turn, get) != root:
            native._refuse()
        again, anchor = log(after)
        if again != high:
            native._refuse()
        if anchor:
            if len(anchor) != 1 or (
                not rows and anchor[0]["type"] != "session.created"
            ):
                native._refuse()
            anchor_digest = studio_send._proof_digest(anchor[0])
        else:
            # Stock 2.4.1 runs Bus with persist=false: event_sequence advances
            # while the event table stays empty. Anchor the verified watermark
            # and verify settlement against the durable message and session rows.
            after = high
            anchor_digest = None
        turn.baseline = (
            after,
            anchor_digest,
            len(rows),
            studio_send._proof_digest(rows),
        )
        return root

    def _recheck_native_enqueue(self, turn, get, baseline):
        # Called inside the same workspace admission used by the manager's
        # native archive writer. This is a readback, not a native compare-and-set.
        self._native_turn_quiet(turn, get)
        if self._native_turn_target(turn, get) != baseline:
            native._refuse()

    def _observe_native_turn(
        self, scope, proof, workers, use, deadline, current, *, peer
    ):
        """Gather private evidence on the already admitted transcript peer."""
        state = self._state
        with state._lock:
            turn = self._native_turn
            if (
                turn is None
                or turn.retired is not True
                or (ident := turn.ident) is None
                or turn.scope is not scope
                or turn.review is not self._native_send_review
                or turn.profile is not proof.profile
                or turn.project != proof.project
                or state._chat_send_blocked
                or state._send_gate.unconfirmed
            ):
                return None
        try:
            with self._native_turn_reader(
                turn, proof.cookie, workers, use, deadline, current, peer=peer
            ) as (_, get, log):
                verified = self._verify_native_turn(turn, get, log)
        except Exception:
            verified = None  # Keep the fence; a later explicit read can recheck.
        return turn, ident, verified

    def _native_turn_status(self, scope, attempt, deadline, evidence):
        """Publish only after the caller confirmed counted transcript retirement."""
        state = self._state
        proof = attempt.admission.proof
        with state._lock:
            review = self._native_send_review
            if (
                monotonic() >= deadline
                or not state._live()
                or state._chat_active is not attempt
                or state._chat is not attempt.admission
                or not state._chat_reads_current()
                or scope is not self._resident_lease
                or review is None
                or scope.owner.native_send_review is not review
                or proof.profile is not self._selected
                or proof.project != self._selected_project
                or state._chat_send_blocked
                or state._send_gate.unconfirmed
            ):
                return "unconfirmed"
            turn = self._native_turn
            if turn is None:
                return "verified" if self._native_turn_verified else "none"
            if turn.retired is None:
                return "pending"
            if (
                turn.retired is not True
                or turn.ident is None
                or turn.scope is not scope
                or turn.review is not review
                or turn.profile is not proof.profile
                or turn.project != proof.project
            ):
                return "unconfirmed"
            if evidence is None or evidence[0] is not turn:
                return "pending"
            _, ident, verified = evidence
            if ident != turn.ident or verified is None:
                return "unconfirmed"
            if verified is not True:
                return "pending"
            self._native_turn = None
            self._native_turn_verified = True
            return "verified"

    def _verify_native_turn(self, turn, get, log):
        after, anchor, prior_count, prior_digest = turn.baseline
        high, events = log(after)
        model = {"id": turn.review.model_id, "providerID": turn.review.provider_id}
        if anchor is not None:
            if not events or studio_send._proof_digest(events[0]) != anchor:
                native._refuse()
            if turn.replay is not None:
                count, digest = turn.replay
                if (
                    len(events) < count
                    or studio_send._proof_digest(events[:count]) != digest
                ):
                    native._refuse()
            turn.replay = (len(events), studio_send._proof_digest(events))
            settled = studio_send._settled_turn(
                events[1:], turn.ident, turn.text_digest, turn.delivery, model
            )
            if settled is None:
                return False
            assistant, idle = settled
            root = self._native_turn_target(turn, get)
            rows = self._native_turn_rows(turn, get)
            suffix = studio_send._new_turn_rows(rows, prior_count, prior_digest)
        else:
            if events or high < after:
                native._refuse()
            if high == after:
                return False
            root = self._native_turn_target(turn, get)
            rows = self._native_turn_rows(turn, get)
            if len(rows) - prior_count < 3 or rows[-1].get("type") != "idle":
                return False
            active = conversation._data(get("/api/session/active"))
            if type(active) is not dict or any(
                not conversation._session_id(ident) or value != {"type": "running"}
                for ident, value in active.items()
            ):
                native._refuse()
            inbox = conversation._data(
                get(turn.profile.detail.decode("ascii") + "/inbox")
            )
            if type(inbox) is not list:
                native._refuse()
            if turn.profile.session in active or inbox != []:
                return False
            suffix = studio_send._new_turn_rows(rows, prior_count, prior_digest)
            assistants = [row["id"] for row in suffix if row["type"] == "assistant"]
            if len(assistants) != 1:
                native._refuse()
            assistant, idle = assistants[0], suffix[-1]["id"]
        if (
            [row["id"] for row in suffix if row["type"] == "user"] != [turn.ident]
            or [row["id"] for row in suffix if row["type"] == "idle"] != [idle]
            or any(
                row["type"] not in {"user", "assistant", "idle", "system", "compaction"}
                for row in suffix
            )
            or suffix[-1]["id"] != idle
        ):
            native._refuse()
        by_id = {row["id"]: index for index, row in enumerate(suffix)}
        if assistant not in by_id or by_id[turn.ident] >= by_id[assistant]:
            native._refuse()
        user, reply, terminal = (
            suffix[by_id[turn.ident]],
            suffix[by_id[assistant]],
            suffix[-1],
        )
        if (
            type(text := user.get("text")) is not str
            or studio_send._text_digest(text) != turn.text_digest
            or any(user.get(key, []) != [] for key in ("files", "agents", "skills"))
            or reply["type"] != "assistant"
            or not studio_send._default_model_ref(reply.get("model"), model)
            or reply.get("finish") != "stop"
            or "error" in reply
            or type(parts := reply.get("content")) is not list
            or not any(
                type(part) is dict
                and part.get("type") == "text"
                and type(part.get("text")) is str
                and part["text"].strip()
                for part in parts
            )
            or not conversation._timestamp(reply.get("time", {}).get("completed"))
            or terminal.get("outcome") != "succeeded"
            or root.get("outcome") != "succeeded"
            or not conversation._timestamp(
                ended := terminal.get("time", {}).get("created")
            )
            or not conversation._timestamp(idle_time := root["time"].get("idle"))
            or not conversation._timestamp(busy := root["time"].get("busy"))
            or busy > idle_time
            or ended > idle_time
        ):
            native._refuse()
        self._native_turn_quiet(turn, get)
        if (
            self._native_turn_target(turn, get) != root
            or log(studio_send._LOG_PROBE)[0] != high
        ):
            native._refuse()
        return True

    def _read_chat(self, attempt, *, deadline, current):
        if attempt.text is not None:
            return None
        return self._run_chat(attempt, deadline=deadline, current=current)

    def _run_chat(self, attempt, *, deadline, current):
        """One projected read or explicit Send, never a native response proxy."""
        state = self._state
        coordinator = state.coordinator
        registration = getattr(coordinator._active, "registration", None)
        exchange = getattr(coordinator._active, "exchange", None)
        scope = self._relay_scope(self._listening._scope)
        proof = attempt.admission.proof
        if (
            (
                type(scope) is not bindings._ResidentLease
                and not (type(scope) is _Scope and owners._is_attached(scope.owner))
            )
            or registration is None
            or registration[0] is not coordinator._manager
            or getattr(exchange, "identity", None) is not attempt.exchange
            or proof.profile is not self._selected
            or proof.project != self._selected_project
            or not current()
        ):
            return "refused" if attempt.text is not None else None
        workers, use = coordinator._workers, registration[2]
        turn = None
        if attempt.text is not None:
            try:
                self._check_send_lane(
                    scope,
                    attempt,
                    proof.cookie,
                    use=use,
                    deadline=deadline,
                    cheap=lambda: coordinator._worker_current(self._pair.manager, use),
                    current=lambda _: current(),
                )
                if self._native_send_review is not None:
                    turn = self._begin_native_turn(scope, attempt, workers, use)
            except Exception:
                return "refused"
        counted = _Counted()
        activity = workers.admit(use, wake=counted.wake)
        if activity is None:
            return "refused" if attempt.text is not None else None
        peer = result = ack_id = evidence = None
        retired = False

        def cheap():
            return (
                monotonic() < deadline
                and not counted.cancelled.is_set()
                and coordinator._worker_current(self._pair.manager, use)
            )

        def checked():
            if not (cheap() and current() and cheap()):
                native._refuse()

        ident, profile = scope.identity, proof.profile
        is_attached = owners._is_attached(self._owner)
        live_allowed = (
            is_attached
            and not getattr(state, "_read_only_chat", False)
            and not getattr(state, "_send_only_chat", False)
        )
        live_panels_allowed = live_allowed and getattr(
            state, "_auto_panels_enabled", False
        )
        live_settings_allowed = live_allowed and getattr(
            state, "_settings_enabled", False
        )
        if attempt.rail:
            if not live_panels_allowed:
                workers.complete(use, activity, confirmed=True)
                return None
            active_sid = getattr(self, "_active_chat_session", profile.session)
            try:
                checked()
                result = self._owner.live_session_rail(
                    active_session=active_sid, deadline=deadline, check=checked
                )
                checked()
            except Exception:
                result = None
            finally:
                workers.complete(use, activity, confirmed=True)
            return result
        question_action = (
            attempt.live_action is not None and attempt.live_action[0] == 16
        )
        queue_kind = (
            attempt.live_action[0]
            if attempt.live_action is not None and attempt.live_action[0] in (17, 18)
            else None
        )
        history_action = (
            attempt.live_action is not None and attempt.live_action[0] == 19
        )
        if (
            attempt.live_action is not None
            and not question_action
            and queue_kind is None
            and not history_action
        ):
            action_kind, action_text = attempt.live_action
            send_dispatched = False
            try:
                checked()
                if action_kind == 6 and live_panels_allowed:
                    result = self._owner.live_status_snapshot(
                        deadline=deadline, check=checked
                    )
                elif (
                    action_kind in (20, 21, 22, 23, 24, 25)
                    and live_panels_allowed
                    and getattr(state, "_factory_enabled", False)
                ):
                    if action_kind == 20:
                        result = self._owner.live_factory_snapshot(check=checked)
                    elif action_kind == 21:
                        result = self._owner.live_factory_action(
                            action_text, deadline=deadline, check=checked
                        )
                    elif action_kind == 22:
                        result = self._owner.live_factory_findings(
                            action_text, deadline=deadline, check=checked
                        )
                    elif action_kind == 23:
                        result = self._owner.live_factory_models(
                            action_text, check=checked
                        )
                    elif action_kind == 24:
                        result = self._owner.live_orch_read(action_text, check=checked)
                    else:
                        send_dispatched = True
                        result = self._owner.live_orch_write(action_text, check=checked)
                elif action_kind == 7 and live_settings_allowed:
                    import json as _json

                    result = self._owner.apply_live_limits(
                        _json.loads(action_text), deadline=deadline, check=checked
                    )
                elif action_kind == 8 and live_panels_allowed:
                    result = self._owner.live_settings_read()
                elif action_kind == 9 and live_settings_allowed:
                    import json as _json

                    result = self._owner.live_settings_write(_json.loads(action_text))
                elif action_kind == 10 and live_panels_allowed:
                    active_sid = getattr(self, "_active_chat_session", profile.session)
                    result = self._owner.live_session_sidebar(
                        active_session=active_sid, deadline=deadline, check=checked
                    )
                elif action_kind == 11 and live_panels_allowed:
                    import json as _json

                    active_sid = getattr(self, "_active_chat_session", profile.session)
                    payload = _json.loads(action_text)
                    checked()
                    send_dispatched = True
                    result = self._owner.live_send_with_files(active_sid, payload)
                    if isinstance(result, dict) and result.get("status") == "refused":
                        send_dispatched = False
                elif action_kind == 12 and live_panels_allowed:
                    active_sid = getattr(self, "_active_chat_session", profile.session)
                    result = self._owner.live_command_catalog(
                        active_session=active_sid, deadline=deadline, check=checked
                    )
                elif action_kind == 13 and live_panels_allowed:
                    import json as _json

                    active_sid = getattr(self, "_active_chat_session", profile.session)
                    payload = _json.loads(action_text)
                    mutating_cmd = isinstance(payload, dict) and payload.get(
                        "action"
                    ) in (
                        "command",
                        "compact",
                        "skill",
                        "shell",
                    )
                    checked()
                    if mutating_cmd:
                        send_dispatched = True
                    result = self._owner.live_run_command(active_sid, payload)
                    if isinstance(result, dict) and result.get("status") == "refused":
                        send_dispatched = False
                    if isinstance(result, dict):
                        next_sid = result.get("switchSession")
                        if isinstance(next_sid, str) and session_view.valid_session(
                            next_sid
                        ):
                            self._active_chat_session = next_sid
                            broker = getattr(self._state, "_terminal_broker", None)
                            if broker is not None:
                                if hasattr(broker, "set_session"):
                                    broker.set_session(next_sid)
                                else:
                                    broker._session_id = next_sid
                elif action_kind == 14 and live_panels_allowed:
                    import json as _json

                    active_sid = getattr(self, "_active_chat_session", profile.session)
                    payload = _json.loads(action_text)
                    mutating_tab = (
                        isinstance(payload, dict)
                        and payload.get("action") == "create_and_send"
                    )
                    checked()
                    if mutating_tab:
                        send_dispatched = True
                    result = self._owner.live_session_tab_action(active_sid, payload)
                    if isinstance(result, dict) and result.get("status") == "refused":
                        send_dispatched = False
                    if isinstance(result, dict):
                        next_sid = result.get("switchSession")
                        if isinstance(next_sid, str) and session_view.valid_session(
                            next_sid
                        ):
                            self._active_chat_session = next_sid
                            broker = getattr(self._state, "_terminal_broker", None)
                            if broker is not None:
                                if hasattr(broker, "set_session"):
                                    broker.set_session(next_sid)
                                else:
                                    broker._session_id = next_sid
                elif action_kind == 15 and live_panels_allowed:
                    import json as _json

                    payload = _json.loads(action_text)
                    checked()
                    result = self._owner.live_file_preview(
                        payload, deadline=deadline, check=checked
                    )
                else:
                    result = None
                checked()
            except Exception:
                result = (
                    {"status": "unconfirmed" if send_dispatched else "refused"}
                    if action_kind == 11
                    else {
                        "orch": {
                            "status": "unconfirmed" if send_dispatched else "refused"
                        }
                    }
                    if action_kind == 25
                    else {"orch": None}  # the view drops what it shows
                    if action_kind == 24
                    else {
                        "ok": False,
                        "status": "unconfirmed" if send_dispatched else "refused",
                        "message": "Live workspace action failed.",
                    }
                    if action_kind in (13, 14) and send_dispatched
                    else {"ok": False, "message": "Live workspace action failed."}
                    if action_kind in (7, 9, 13, 14, 15)
                    else None
                )
            finally:
                workers.complete(use, activity, confirmed=True)
            return result
        if (
            attempt.select_session is not None
            or question_action
            or queue_kind is not None
            or history_action
        ) and not live_panels_allowed:
            workers.complete(use, activity, confirmed=True)
            return None
        target_session = (
            attempt.select_session
            if (live_panels_allowed and attempt.select_session is not None)
            else getattr(self, "_active_chat_session", profile.session)
            if is_attached
            else profile.session
        )
        target_detail = "/api/session/" + target_session
        try:
            tunnel = counted.process.start(
                scope,
                deadline=deadline,
                current=lambda _: cheap() and current(),
                running=cheap,
            )
            peer = ChatPeer(
                tunnel,
                self._pair.native,
                proof.cookie,
                deadline,
                check=checked,
                current=checked,
                identity=ident,
                **_token_auth_option(self),
            )
            peer.open()

            target_has_revert = False

            def get(path, limit=None):
                nonlocal target_has_revert
                options = {} if limit is None else {"limit": limit, "raw": True}
                value = peer.query(path, **options)
                if path == target_detail:
                    detail = conversation._data(
                        value if limit is None else conversation._json(value)
                    )
                    if isinstance(detail.get("revert"), dict) and detail["revert"].get(
                        "messageID"
                    ):
                        target_has_revert = True
                    if (
                        (not is_attached and detail.get("projectID") != proof.project)
                        or (not is_attached and "parentID" in detail)
                        or "archived" in detail.get("time", {})
                    ):
                        native._refuse()
                if path.startswith(target_detail + "/message?") and (
                    limit is None or len(value) <= 128
                ):
                    page = value if limit is None else conversation._json(value)
                    normalized = studio_send._turn_message_page(page)
                    if normalized is not page:
                        if limit is None:
                            return normalized
                        return b'{"data":[],"cursor":{"next":null,"previous":null}}'
                return value

            if question_action or queue_kind is not None:
                session_scope = studio_send.SendScope(
                    ident.workspace_id,
                    ident.generation,
                    ident.container_id,
                    ident.endpoint,
                    profile.directory,
                    ident.version,
                    target_session,
                    0,
                    attempt.admission,
                )

            def read_queue():
                raw = peer.query(
                    target_detail + "/inbox",
                    limit=conversation.LIVE_INBOX_BYTES,
                    raw=True,
                    inbox_read=True,
                )
                return conversation._queued_prompts(
                    raw, target_session, _hidden_credentials(self, proof.cookie)
                )

            if queue_kind == 17:
                studio_send._preflight(get, session_scope, live_attached=True)
                result = read_queue()
            elif queue_kind == 18:
                inbox_id, revision, operation = conversation._queue_action(
                    attempt.live_action[1], target_session
                )
                observer = (
                    self._queue_outcome(
                        scope,
                        proof.cookie,
                        workers,
                        use,
                        deadline,
                        checked,
                        target_session,
                        inbox_id,
                    )
                    if operation == "undo"
                    else nullcontext()
                )
                outcome = None
                with observer as observe_outcome:
                    with workspace_control.admission(
                        self._owner.owner.path,
                        timeout=min(2.0, studio_send._remaining(deadline)),
                    ):
                        checked()
                        studio_send._preflight(get, session_scope, live_attached=True)
                        row = next(
                            (
                                item
                                for item in read_queue()["items"]
                                if item["id"] == inbox_id
                                and item["revision"] == revision
                            ),
                            None,
                        )
                        if row is not None and (operation != "undo" or row["undoable"]):
                            changed = peer.query(
                                target_detail + "/inbox/" + inbox_id,
                                inbox_write="steer"
                                if operation == "steer"
                                else "delete",
                            )
                        else:
                            changed = False
                    if changed and observe_outcome is not None:
                        outcome = observe_outcome()
                result = {"status": "settled" if changed else "refused"}
                if outcome == "delivered":
                    result = {"status": "delivered"}
                elif outcome == "cancelled":
                    result["text"] = row["text"]
            elif question_action:
                with workspace_control.admission(
                    self._owner.owner.path,
                    timeout=min(2.0, studio_send._remaining(deadline)),
                ):
                    checked()
                    studio_send._preflight(get, session_scope, live_attached=True)
                    settled = conversation._question_write(
                        attempt.live_action[1],
                        peer,
                        target_detail,
                        target_session,
                        _hidden_credentials(self, proof.cookie),
                    )
                result = {"status": "settled" if settled else "refused"}
            elif attempt.text is None:
                result = conversation._conversation(
                    get,
                    ident.endpoint,
                    profile.directory,
                    target_session,
                    _hidden_credentials(self, proof.cookie),
                    expected_version=getattr(
                        ident, "version", conversation.NATIVE_VERSION
                    ),
                    live_attached=is_attached,
                    attached_text_only=is_attached and not live_panels_allowed,
                    live_questions=live_panels_allowed and not history_action,
                    history_key=self._history_key if live_panels_allowed else None,
                    earlier=attempt.live_action[1] if history_action else None,
                )
                if (
                    result is not None
                    and is_attached
                    and attempt.select_session is not None
                ):
                    self._active_chat_session = target_session
                    broker = getattr(self._state, "_terminal_broker", None)
                    if broker is not None:
                        if hasattr(broker, "set_session"):
                            broker.set_session(target_session)
                        else:
                            broker._session_id = target_session
                if result is not None and self._native_send_review is not None:
                    evidence = self._observe_native_turn(
                        scope,
                        proof,
                        workers,
                        use,
                        deadline,
                        lambda _: cheap() and current(),
                        peer=peer,
                    )
            else:
                body = studio_send._native_body(attempt.text)
                if turn is None:
                    send_scope = studio_send.SendScope(
                        ident.workspace_id,
                        ident.generation,
                        ident.container_id,
                        ident.endpoint,
                        profile.directory,
                        ident.version,
                        target_session,
                        0,
                        attempt.admission,
                    )
                    route = studio_send._preflight(
                        get, send_scope, live_attached=is_attached
                    )
                else:
                    with self._native_turn_reader(
                        turn,
                        proof.cookie,
                        workers,
                        use,
                        deadline,
                        lambda _: current(),
                        peer=peer,
                    ) as reader:
                        baseline = self._native_turn_baseline(turn, reader)
                    route = target_detail + "/prompt"
                with workspace_control.admission(
                    self._owner.owner.path,
                    timeout=min(2.0, studio_send._remaining(deadline)),
                ):
                    checked()
                    if turn is not None:
                        self._recheck_native_enqueue(turn, get, baseline)
                        checked()
                    if (
                        turn is not None
                        and scope.owner.native_send_review is not turn.review
                    ):
                        native._refuse()
                    if (
                        live_panels_allowed
                        and target_has_revert
                        and hasattr(self._owner, "commit_staged_revert")
                    ):
                        self._owner.commit_staged_revert(target_session)
                        checked()
                    reply = peer.query(route, body=body)
                ack_id = studio_send._acknowledged(reply, target_session, attempt.text)
                result = "queued"
        except Exception:
            pass
        finally:
            if turn is not None and peer is not None:
                turn.dispatched = peer.post_attempted
            try:
                retired = counted.process.retire() is True
            finally:
                retired = workers.complete(use, activity, confirmed=retired)
        if retired is True and result is not None and current():
            if turn is not None:
                turn.ident = ack_id
            elif attempt.text is None and self._native_send_review is not None:
                status = self._native_turn_status(scope, attempt, deadline, evidence)
                result = {**result, "turnStatus": status}
            return result
        if question_action or queue_kind == 18:
            return {
                "status": "unconfirmed"
                if peer is not None and peer.post_attempted
                else "refused"
            }
        if attempt.text is not None:
            return (
                "unconfirmed" if peer is not None and peer.post_attempted else "refused"
            )
        return None

    @contextmanager
    def _queue_outcome(
        self, scope, cookie, workers, use, deadline, checked, sid, inbox_id
    ):
        # A stock DELETE also returns 204 when delivery won the race.
        # Restore a draft only after observing cancellation of this exact item.
        counted = _Counted()
        activity = workers.admit(use, wake=counted.wake)
        if activity is None:
            native._refuse()
        site = self._pair.native
        outcome = None
        buffer = bytearray()

        def observe(data):
            nonlocal outcome, buffer
            buffer.extend(data)
            while True:
                line, sep, rest = buffer.partition(b"\n\n")
                if not sep:
                    if len(buffer) > events._EVENT_LIMIT:
                        native._refuse()
                    return
                buffer = rest
                if line == b": heartbeat":
                    continue
                if len(line) > events._EVENT_LIMIT or not line.startswith(b"data: "):
                    native._refuse()
                value = native.named_native_json(line[6:])
                if (
                    type(value) is dict
                    and value.get("type")
                    in ("session.inbox.cancelled", "session.inbox.delivered")
                    and value.get("data") == {"sessionID": sid, "inboxID": inbox_id}
                ):
                    next_outcome = value["type"].rsplit(".", 1)[1]
                    if outcome is not None and outcome != next_outcome:
                        native._refuse()
                    outcome = next_outcome

        def running():
            return not counted.cancelled.is_set() and monotonic() < deadline

        def current(_):
            checked()
            return running()

        try:
            tunnel = counted.process.start(
                scope, deadline=deadline, current=current, running=running
            )
            tunnel.open()
            response = events._Response(site.origin, after_connected=observe)

            def poll(until):
                if monotonic() >= until or not current(deadline) or tunnel.ended:
                    native._refuse()
                tunnel.advance(
                    milliseconds=min(25, int(studio_send._remaining(until) * 1000))
                )
                frame = tunnel.receive()
                if frame is not None:
                    response.feed(frame)
                    tunnel.consumed()

            while not tunnel.ready:
                poll(deadline)
            request = _wire(
                site,
                "GET",
                "/api/event?types=session.inbox.cancelled&types=session.inbox.delivered",
                accept="text/event-stream",
                **_upstream_cred(self, cookie),
            )
            if not current(deadline) or not tunnel.send(request):
                native._refuse()
            while response.prefix is not None:
                poll(deadline)

            def observe_outcome():
                until = min(deadline, monotonic() + 1.0)
                while outcome is None:
                    poll(until)
                return outcome

            yield observe_outcome
        finally:
            retired = False
            try:
                retired = counted.process.retire() is True
            finally:
                retired = workers.complete(use, activity, confirmed=retired)
            if not retired:
                native._refuse()

    def _send_stock(self, attempt, cookie, *, deadline, current):
        state = self._state
        coordinator, use, site = self._native_worker(attempt.exchange)
        scope = self._relay_scope(self._listening._scope)

        def cheap():
            return coordinator._worker_current(site, use)

        def checked(limit):
            return monotonic() < limit and cheap() and current() is True and cheap()

        with state._lock:
            digest = self._stock_cookie_digest
            if (
                not compat.is_supported_studio_version(scope.identity.version)
                or not state._live()
                or not state._return_current(attempt)
                or state._stock_entry is not attempt.entry
                or self._paired_for(attempt.response) is not attempt.pairing
                or attempt.path != send.target(attempt.profile)
                or type(cookie) is not str
                or not cookie.isascii()
                or digest is None
                or not hmac.compare_digest(
                    digest, sha256(cookie.encode("ascii")).digest()
                )
                or not cheap()
            ):
                native._refuse()
            gate = state._send_gate
            prompt = attempt.prompt
            if attempt.blocked:
                return possession._StockReply(attempt, send.REFUSED)
            if state._composer_gate is not None and state._composer_gate.uncertain:
                return possession._StockReply(attempt, composer.SEND_BLOCKED)
            if (conflict := gate.claim(prompt.ident)) is not None:
                return possession._StockReply(attempt, conflict)

        def exchange_one(wire, limit, dispatched=None):
            return self._exchange(
                scope,
                wire,
                deadline,
                cheap,
                checked,
                workers=coordinator._workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + limit,
                dispatched=dispatched,
                admit_effect=dispatched is not None
                and self._resident_lease is not None,
            )

        started = False
        turn = None
        raw = None

        def mark_dispatch():
            nonlocal started
            with state._lock:
                if (
                    gate.active is not attempt
                    or gate.dispatched is not None
                    or (
                        turn is not None
                        and scope.owner.native_send_review is not turn.review
                    )
                ):
                    native._refuse()
                gate.dispatched = attempt
            started = True
            if turn is not None:
                turn.dispatched = True

        def send_prompt(before_dispatch=mark_dispatch):
            return exchange_one(
                send.request(
                    site,
                    attempt.profile,
                    cookie,
                    prompt,
                    **_token_auth_option(self),
                ),
                send.MAX_REPLY,
                before_dispatch,
            )

        try:
            self._check_send_lane(
                scope,
                attempt,
                cookie,
                use=use,
                deadline=deadline,
                cheap=cheap,
                current=checked,
            )
            if self._native_send_review is not None:
                model = {
                    "id": self._native_send_review.model_id,
                    "providerID": self._native_send_review.provider_id,
                }
                if not studio_send._default_model_ref(
                    send.parse(prompt.raw).model, model, id_key="modelID"
                ):
                    native._refuse()
                workers = coordinator._workers
                turn = self._begin_native_turn(scope, attempt, workers, use)
                with self._native_turn_reader(
                    turn, cookie, workers, use, deadline, checked
                ) as reader:
                    baseline = self._native_turn_baseline(turn, reader, prompt=prompt)

                    def verify_and_dispatch():
                        self._recheck_native_enqueue(turn, reader[1], baseline)
                        if not checked(deadline):
                            native._refuse()
                        mark_dispatch()

                    # The existing counted reader stays live through the
                    # final comparison, under the stock POST admission.
                    raw = send_prompt(verify_and_dispatch)
            else:
                _identity(
                    exchange_one(
                        _wire(
                            site,
                            "GET",
                            "/api/info",
                            **_upstream_cred(self, cookie),
                        ),
                        native._MAX_BODY,
                    ),
                    scope,
                )
                profile = attempt.profile
                limit = profile.reads[profile.detail].max_body
                detail = exchange_one(
                    _wire(
                        site,
                        "GET",
                        profile.detail.decode("ascii"),
                        **_upstream_cred(self, cookie),
                    ),
                    limit,
                )
                _checked_stock_reply(detail, site, html=False, session_limit=limit)
                session_view.check_detail(detail, profile, attempt.project)
                _, _, body = native._reply(detail, max_body=limit)
                send.check_target(native.named_native_json(body)["data"], prompt)
            profile = attempt.profile
            if raw is None:
                raw = send_prompt()
            _checked_stock_reply(raw, site, html=False, session_limit=send.MAX_REPLY)
            send.check_ack(raw, profile.session, prompt)
            if any(
                value.encode("ascii") in raw
                for value in _hidden_credentials(self, cookie)
            ):
                native._refuse()
            if turn is not None:
                # The parsed ACK checked this exact echoed ID; the turn still
                # needs a new enqueue and delivery above the native baseline.
                turn.ident = prompt.ident
            return possession._StockReply(attempt, raw)
        except Exception:
            # Only a checked acknowledgement and exact worker retirement can
            # mean accepted. Any failure after queueing can be a delivered
            # mutation, even when the browser received no response at all.
            if started:
                with state._lock:
                    gate.unconfirmed = True
            return possession._StockReply(
                attempt, send.UNCONFIRMED if started else send.REFUSED
            )

    def _stock_model_noop(
        self, scope, attempt, cookie, workers, use, deadline, current
    ):
        state = self._state
        review = self._native_send_review
        profile = attempt.profile
        choice = attempt.choice
        if (
            review is None
            or scope is not self._resident_lease
            or scope.owner.native_send_review is not review
            or review.root != profile.session
            or profile is not self._selected
            or attempt.project != self._selected_project
            or attempt.kind != "model"
            or attempt.path != composer.target(profile, "model", mutation=True)
            or type(choice) is not composer.Choice
            or choice.kind != "model"
        ):
            native._refuse()
        model = {"id": review.model_id, "providerID": review.provider_id}
        parsed = composer.choice(choice.raw, "model")
        if (
            parsed.value.keys() != {"id", "providerID"}
            or parsed.value != choice.value
            or not studio_send._default_model_ref(parsed.value, model)
        ):
            native._refuse()

        with state._lock:
            chat = state._chat
        if type(chat) is not possession._ChatAdmission:
            native._refuse()

        def exact(limit):
            if not current(limit):
                return False
            with state._lock:
                gate = state._send_gate
                return (
                    state._live()
                    and state._return_current(attempt)
                    and getattr(state, "_chat_requires_read_grant", False) is True
                    and state._chat is chat
                    and chat.document.response is attempt.response
                    and chat.document.pairing is attempt.pairing
                    and chat.proof.profile is profile
                    and chat.proof.project == attempt.project
                    and hmac.compare_digest(cookie, chat.proof.cookie)
                    and state._chat_reads_current()
                    and gate is not None
                    and gate.active is None
                    and gate.dispatched is None
                    and not gate.unconfirmed
                    and not state._chat_send_blocked
                    and not state._chat_write_active()
                    and not state._composer_gate.uncertain
                    and self._native_turn is None
                    and scope.owner.native_send_review is review
                )

        if not exact(deadline):
            native._refuse()
        target = _NativeSendTarget(scope, profile, attempt.project, review)
        with self._native_turn_reader(
            target, cookie, workers, use, deadline, exact
        ) as (_, get, _):
            location = {
                "directory": profile.directory,
                "project": {
                    "id": attempt.project,
                    "directory": profile.directory,
                    "canonical": profile.directory,
                },
            }
            if get("/api/location") != location:
                native._refuse()
            before = self._native_turn_target(target, get, catalog=True)
            self._native_turn_quiet(target, get)
            times = before["time"]
            if "busy" in times and (
                not conversation._timestamp(times["busy"])
                or not conversation._timestamp(times.get("idle"))
                or times["busy"] > times["idle"]
            ):
                native._refuse()
            if self._native_turn_target(target, get) != before:
                native._refuse()
        if not exact(deadline):
            native._refuse()
        # Native returns 204 without publishing a model event for this same
        # provider/ID/default. This acknowledgement never sends its setter.
        return _STOCK_MODEL_NOOP

    def _composer_stock(self, attempt, cookie, *, deadline, current):
        state = self._state
        coordinator, use, site = self._native_worker(attempt.exchange)
        scope = self._relay_scope(self._listening._scope)
        profile, kind, choice = attempt.profile, attempt.kind, attempt.choice

        def cheap():
            return coordinator._worker_current(site, use)

        def checked(limit):
            return monotonic() < limit and cheap() and current() is True and cheap()

        with state._lock:
            digest = self._stock_cookie_digest
            if (
                not compat.is_supported_studio_version(scope.identity.version)
                or not state._live()
                or not state._return_current(attempt)
                or state._stock_entry is not attempt.entry
                or self._paired_for(attempt.response) is not attempt.pairing
                or attempt.path
                != composer.target(profile, kind, mutation=choice is not None)
                or type(cookie) is not str
                or not cookie.isascii()
                or digest is None
                or not hmac.compare_digest(
                    digest, sha256(cookie.encode("ascii")).digest()
                )
                or not cheap()
            ):
                native._refuse()
            gate = state._composer_gate
            if gate is None:
                native._refuse()
            if choice is None:
                uses = gate.used.get(kind, 0)
                if uses >= composer.READ_USES:
                    native._refuse()
                gate.used[kind] = uses + 1
            else:
                if gate.uncertain:
                    return possession._StockReply(
                        attempt,
                        composer.REFUSED
                        if self._native_send_review is not None
                        else composer.UNCONFIRMED,
                    )
                if gate.writes >= composer.CHOICE_USES or (
                    state._send_gate is not None and state._send_gate.unconfirmed
                ):
                    return possession._StockReply(attempt, composer.REFUSED)
                gate.writes += 1

        if choice is not None and self._native_send_review is not None:
            try:
                raw = self._stock_model_noop(
                    scope, attempt, cookie, coordinator._workers, use, deadline, checked
                )
            except Exception:
                raw = composer.REFUSED
            return possession._StockReply(attempt, raw)

        def exchange_one(wire, limit, dispatched=None):
            return self._exchange(
                scope,
                wire,
                deadline,
                cheap,
                checked,
                workers=coordinator._workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + limit,
                dispatched=dispatched,
                admit_effect=dispatched is not None
                and self._resident_lease is not None,
                inspect=dispatched is not None,
            )

        def get(path, limit=native._MAX_BODY):
            return exchange_one(
                _wire(
                    site,
                    "GET",
                    path,
                    **_upstream_cred(self, cookie),
                ),
                limit,
            )

        def get_catalog(catalog_kind):
            path = composer.target(profile, catalog_kind)
            limit = composer.LIMITS[catalog_kind]
            raw = get(path.decode("ascii"), limit)
            _checked_stock_reply(
                raw, site, html=False, request_path=path, session_limit=limit
            )
            return composer.catalog(raw, profile, catalog_kind)

        def get_detail():
            limit = profile.reads[profile.detail].max_body
            raw = get(profile.detail.decode("ascii"), limit)
            _checked_stock_reply(raw, site, html=False, session_limit=limit)
            session_view.check_detail(raw, profile, attempt.project)
            _, _, body = native._reply(raw, max_body=limit)
            detail = native.named_native_json(body)["data"]
            if "revert" in detail:
                native._refuse()
            return detail

        started = False

        def mark_dispatch():
            nonlocal started
            started = True

        try:
            _identity(get("/api/info"), scope)
            catalog = get_catalog(kind)
            if choice is not None:
                providers = get_catalog("provider") if kind == "model" else None
                if not composer.advertises(choice, catalog, providers):
                    native._refuse()
                get_detail()
                raw = exchange_one(
                    composer.request(
                        site,
                        profile,
                        cookie,
                        choice,
                        **_token_auth_option(self),
                    ),
                    0,
                    mark_dispatch,
                )
                composer.check_ack(raw, site)
                if get_detail().get(kind) != choice.value:
                    native._refuse()
            else:
                raw = composer.catalog_reply(catalog)
            if any(
                value.encode("ascii") in raw
                for value in _hidden_credentials(self, cookie)
            ):
                native._refuse()
            return possession._StockReply(attempt, raw)
        except Exception:
            if choice is None:
                native._refuse()
            if started:
                with state._lock:
                    gate.uncertain = True
            return possession._StockReply(
                attempt, composer.UNCONFIRMED if started else composer.REFUSED
            )

    def _stream_stock_events(
        self, attempt, cookie, *, setup_deadline, deadline, alive, current, write
    ):
        state = self._state
        if (
            state is None
            or not self._stock_events
            or type(attempt) is not possession._StockEventAttempt
            or attempt.path != b"/api/event"
            or type(cookie) is not str
            or not cookie.isascii()
        ):
            native._refuse()
        coordinator, use, site = self._native_worker(attempt.exchange)
        workers = coordinator._workers

        with state._lock:
            digest = self._stock_cookie_digest
            if (
                not state._live()
                or not state._return_current(attempt)
                or state._event_used
                or state._stock_entry is not attempt.entry
                or self._paired_for(attempt.response) is not attempt.pairing
                or digest is None
                or not hmac.compare_digest(
                    digest, sha256(cookie.encode("ascii")).digest()
                )
                or not coordinator._worker_current(site, use)
            ):
                native._refuse()
            state._event_used = True

        scope = self._relay_scope(self._listening._scope)

        def preflight(path, *, max_body=native._MAX_BODY):
            return self._exchange(
                scope,
                _wire(site, "GET", path, **_upstream_cred(self, cookie)),
                setup_deadline,
                lambda: alive(setup_deadline),
                current,
                workers=workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + max_body,
                inspect=False,
            )

        _identity(preflight("/api/info"), scope)

        counted = _Counted()
        activity = workers.admit(use, wake=counted.wake)
        if activity is None:
            native._refuse()

        def streaming_alive(limit):
            return not counted.cancelled.is_set() and alive(limit)

        def streaming_current(limit):
            return streaming_alive(limit) and current(limit) and streaming_alive(limit)

        try:
            peer = counted.process.start(
                scope,
                deadline=setup_deadline,
                current=streaming_current,
                inspect=False,
                **(
                    {"running": lambda: streaming_alive(setup_deadline)}
                    if self._resident_lease is not None
                    else {}
                ),
            )
            events.pump(
                peer,
                _wire(
                    site,
                    "GET",
                    "/api/event",
                    accept="text/event-stream",
                    **_upstream_cred(self, cookie),
                ),
                site.origin,
                setup_deadline=setup_deadline,
                deadline=deadline,
                alive=streaming_alive,
                current=streaming_current,
                write=write,
            )
        finally:
            retired = False
            try:
                retired = counted.process.retire() is True
            finally:
                retired = workers.complete(use, activity, confirmed=retired)
            if not retired:
                native._refuse()

    def _paired_for(self, response):
        """Only the earlier checked relay result, never browser liveness."""
        checked = self._checked_pairing
        if (
            type(response) is possession.ResponseWitness
            and type(checked) is possession._CheckedPairing
            and response.listening is checked.listening is self._listening
            and response.exchange is checked.exchange
            and response.digest == checked.digest
        ):
            return checked
        return None

    def _exchange(
        self,
        scope,
        request,
        deadline,
        cheap,
        current,
        *,
        workers=None,
        use=None,
        reply_limit=_REPLY_LIMIT,
        dispatched=None,
        admit_effect=False,
        pre_pair_selection=False,
        inspect=True,
    ):
        counted = _Counted()
        if workers is None:
            if not self.mint_retired or not owners._foreground(self._owner):
                native._refuse()
            self._mint_count = counted
        else:
            activity = workers.admit(use, wake=counted.wake)
            if activity is None:
                native._refuse()

        def left():
            result = deadline - monotonic()
            if result <= 0 or counted.cancelled.is_set() or not cheap():
                native._refuse()
            return result

        project = choice = ready_review = None
        try:
            resident = self._resident_lease
            peer = counted.process.start(
                scope,
                deadline=deadline,
                current=current,
                inspect=inspect,
                **({"running": left} if resident is not None else {}),
            )
            left()
            peer.open()
            while not peer.ready:
                peer.advance(milliseconds=min(25, int(left() * 1000)))

            if pre_pair_selection:
                if (
                    resident is None
                    or scope is not resident
                    or not compat.is_supported_studio_version(scope.identity.version)
                    or peer._native_identity is not scope.identity
                    or workers is not None
                    or self._state is not None
                    or self._selected is None
                    or not admit_effect
                ):
                    native._refuse()
                site = self._pair.native
                _, auth = _auth(self._owner)
                if request != _wire(site, "POST", "/api/pair", auth=auth):
                    native._refuse()

                def checked():
                    left()
                    if not current(deadline):
                        native._refuse()
                    left()

                review = self._native_send_review
                project, row, ready = _verify_pre_pair_root(
                    peer,
                    site,
                    self._selected,
                    auth,
                    left=left,
                    checked=checked,
                    review=review,
                )
                if ready:
                    ready_review = review
                custody = scope.owner.custody
                approved = (
                    custody._held._provider_review if type(custody) is Custody else None
                )
                if approved is not None:
                    endpoint = _provider_endpoint()
                    choice = endpoint._bind_send_choice(
                        approved,
                        scope,
                        self._selected,
                        project,
                        row,
                        deadline=min(deadline, monotonic() + endpoint._WINDOW),
                    )

            def send():
                if not current(deadline):
                    native._refuse()
                if dispatched is not None:
                    dispatched()
                if not peer.send(request):
                    native._refuse()

            if admit_effect:
                if scope is not resident or resident is None:
                    native._refuse()
                with workspace_control.admission(
                    self._owner.owner.path, timeout=min(2.0, left())
                ):
                    send()
                    while peer._queued_data is not None:
                        if peer.ended:
                            native._refuse()
                        peer.advance(milliseconds=min(25, int(left() * 1000)))
            else:
                send()
            reply = bytearray()
            while True:
                left()
                frame = peer.receive()
                if frame is not None:
                    if len(frame) > reply_limit - len(reply):
                        native._refuse()
                    reply.extend(frame)
                    peer.consumed()
                elif peer.ended:
                    if peer._queued_data is not None:
                        native._refuse()  # END is not acknowledgement of the request.
                    break
                peer.advance(milliseconds=min(25, int(left() * 1000)))
        finally:
            retired = False
            try:
                retired = counted.process.retire() is True
            finally:
                if workers is not None:
                    retired = workers.complete(use, activity, confirmed=retired)
                elif retired:
                    self._mint_count = None
            if not retired:
                native._refuse()
        if not current(deadline):
            native._refuse()
        if project is not None:
            self._selected_project = project
            self._send_choice = choice
            self._native_send_ready = ready_review
        return bytes(reply)
