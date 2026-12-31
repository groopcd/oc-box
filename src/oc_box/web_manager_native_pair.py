"""Unserved original-owner mint and iframe redemption over counted OGD v3."""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re
import secrets
import ssl
from threading import Event, current_thread
from time import monotonic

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
    from . import workspace_control
    from . import (
        web_studio_conversation as conversation,
        web_studio_send as studio_send,
    )
    from .web_studio_guest_send import _Peer as ChatPeer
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
    import web_studio_guest_owner as guest
    import workspace_control
    import web_studio_conversation as conversation
    import web_studio_send as studio_send
    from web_studio_guest_send import _Peer as ChatPeer


_REPLY_LIMIT = native._MAX_HEAD + 4 + native._MAX_BODY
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
_CREDENTIAL_SEND = (
    "Not sent: your text or an attached file contains this workspace's OpenCode "
    "password, token or sign-in cookie. Remove it and try again."
)
# The restricted page takes at most 512 bytes of Send reply.
_UNDO_SEND = (
    "Not sent: an undo is pending in this session, and sending would permanently "
    "discard the undone messages. Finish or clear the undo in OpenCode first "
    "(/redo restores them)."
)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Scope:
    owner: guest.GuestOwnerProof
    identity: guest.GuestOwnerIdentity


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


def _carries_credential(sent, hidden):
    """Whether browser text, or a file attached to it, holds a hidden credential.

    A pasted one would reach the model provider.
    """
    # A copy may drop or percent-encode the padding.
    hidden = [secret.rstrip("=") for secret in hidden]
    pending = [sent]
    try:
        pending.append(json.loads(sent))  # Actions: escaped text and attachments.
    except (ValueError, RecursionError):
        pass
    while pending:
        value = pending.pop()
        if type(value) is str:
            # Factory later drops invisible characters, rejoining a split value.
            value = "".join(filter(str.isprintable, value))
            if any(secret in value for secret in hidden):
                return True
        elif type(value) is list:
            pending += value
        elif type(value) is dict:
            pending += (*value, *value.values())
            files = value.get("files")
            for item in files if type(files) is list else ():
                try:
                    content = base64.b64decode(item["data"], validate=True)
                except (KeyError, TypeError, ValueError):
                    continue  # Not a file that could be attached.
                if any(secret.encode() in content for secret in hidden):
                    return True
    return False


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
    value = owner._connection["password"]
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
            or not stock_entry
            or not entry_csp_ok
            or headers.get("x-content-type-options") != ["nosniff"]
            or cache != ["no-cache"]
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


class OriginalPairTransport:
    """Keep this exact handle, even if bind fails with uncertain mint cleanup.

    The private foreground count is distinct from a browser registration:
    mint cannot fabricate a worker. Redemption spends a count on the exact
    active native frame worker. No routes, host socket dial, or fallback.
    """

    def __init__(self, owner, allocation, pair):
        attached = owners._is_attached(owner)
        if (
            (not attached and type(owner) is not guest.GuestOwnerProof)
            or not owners._foreground(owner)
            or owner.owner._guest_proof is not owner
            or type(allocation) is not ports.DualReservations
            or allocation._foreground is not current_thread()
            or type(pair) is not ports._PrelistenPair
            or allocation.current(pair) is not pair
        ):
            native._refuse()
        self._owner, self._allocation, self._pair = owner, allocation, pair
        self._attached_scope = _Scope(owner, owner.identity) if attached else None
        self._history_key = secrets.token_bytes(32) if attached else None
        self._binding = self._minted = self._redeemed = False
        self._mint_count = self._state = self._listening = None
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
        self._stock_cookie_digest = None
        self._asset_cookie_digest = None
        self._reserve_ttl = 30

    @property
    def mint_retired(self):
        """All foreground borrows must close before the owner can drain."""
        return self._mint_count is None

    def _retain_coordinator(self, coordinator):
        # A failed mint can still leave this exact activated pair and its
        # registry in need of retirement.
        self._coordinator = coordinator

    def _relay_scope(self, identity):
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
        without setters. ``send_only_chat`` requires an attached owner and adds
        Chat's text Send. Studio passes neither with ``stock_mount``, so those
        modes serve no native page, asset or API route.
        ``workspace_only`` combines that lane with separate manager proposals.
        No option starts the listeners.
        ``manager_page`` selects the fixed manager and pre-native documents and
        their same-tab proof exchange. It does not approve any manager reads.
        ``manager_settings`` enables only the proposal framing and enrollment
        subkey. The foreground must still arm the broker after read approval.
        """
        attached = owners._is_attached(self._owner)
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
                    not (stock_events or (chat and (auto_panels or not stock_mount)))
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
                    not attached
                    or not compat.is_supported_studio_version(
                        self._owner.identity.version
                    )
                    or read_only_chat
                    or auto_panels
                    or not chat
                    or stock_send is not stock_mount
                    or not manager_workspace_reads
                    or stock_composer
                    or manager_settings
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
                    attached
                    and manager_page
                    and before_mount
                    and (stock_mount or auto_panels or read_only_chat or send_only_chat)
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
            or (manager_settings and not (manager_status or manager_workspace_reads))
            or (stock_mount and not before_mount)
            or (
                (manager_status or manager_workspace_reads)
                and (not before_mount or manager_read is not None)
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
                and self._owner.current(deadline=limit) is scope.identity
                and cheap()
            )

        if not current(deadline):
            native._refuse()
        _, auth = _auth(self._owner)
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
        if self._selected is not None:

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
        raw = self._exchange(
            scope,
            _wire(site, "POST", "/api/pair", auth=auth),
            deadline,
            cheap,
            current,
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

        def exchange_one(request):
            return self._exchange(
                scope,
                request,
                deadline,
                cheap,
                checked,
                workers=workers,
                use=use,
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

        def fetch(path, *, max_body=native._MAX_BODY, accept=None):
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

        if startup_read:
            path = attempt.path
            if path != b"/api/info":
                _identity(fetch("/api/info"), scope)
            raw = fetch(
                path.decode("ascii"), max_body=ingress.STOCK_STARTUP_READS[path]
            )
            _checked_stock_reply(raw, site, html=False, request_path=path)
            _checked_startup_metadata(raw, scope, path)
            return checked_output(raw)
        if session_read:
            profile, path = attempt.profile, attempt.path
            rule = profile.reads[path]

            check_root = rule.kind in {"active", "children", "messages", "inbox"}
            _identity(fetch("/api/info"), scope)
            if check_root:
                _checked_selected(fetch, site, profile, attempt.project)
            raw = fetch(path.decode("ascii"), max_body=rule.max_body)
            _checked_stock_reply(
                raw, site, html=False, request_path=path, session_limit=rule.max_body
            )
            if rule.kind == "project":
                _checked_startup_metadata(raw, scope, path, max_body=rule.max_body)
            else:
                session_view.check_read(raw, profile, path, attempt.project)
            if check_root:
                _checked_selected(fetch, site, profile, attempt.project)
            return checked_output(raw)
        raw = fetch("/api/info")
        _identity(raw, scope)
        if type(attempt) is possession._BeforeMountAttempt and attempt.chat:
            profile = state._selected_session
            if (
                self._attached_scope is None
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

    def _check_send_lane(self, scope):
        if not (
            type(scope) is _Scope
            and scope.owner is self._owner
            and (
                type(scope.owner) is guest.GuestOwnerProof
                or owners._is_attached(scope.owner)
            )
        ):
            native._refuse()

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
            not (type(scope) is _Scope and owners._is_attached(scope.owner))
            or registration is None
            or registration[0] is not coordinator._manager
            or getattr(exchange, "identity", None) is not attempt.exchange
            or proof.profile is not self._selected
            or proof.project != self._selected_project
            or not current()
        ):
            return "refused" if attempt.text is not None else None
        workers, use = coordinator._workers, registration[2]
        if attempt.text is not None:
            try:
                self._check_send_lane(scope)
            except Exception:
                return "refused"
        kind, sent = attempt.live_action or (2, attempt.text)
        if sent is not None and _carries_credential(
            sent, _hidden_credentials(self, proof.cookie)
        ):
            refusal = {"status": "refused", "message": _CREDENTIAL_SEND}
            if kind == 25:
                return {"orch": refusal}
            return {"ok": False, **refusal} if kind in (13, 14) else refusal
        counted = _Counted()
        activity = workers.admit(use, wake=counted.wake)
        if activity is None:
            return "refused" if attempt.text is not None else None
        peer = result = None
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
                    action_kind in (24, 25)
                    and live_panels_allowed
                    and getattr(state, "_factory_enabled", False)
                ):
                    if action_kind == 24:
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
            else:
                body = studio_send._native_body(attempt.text)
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
                with workspace_control.admission(
                    self._owner.owner.path,
                    timeout=min(2.0, studio_send._remaining(deadline)),
                ):
                    checked()
                    # OpenCode commits a staged revert when it admits a prompt,
                    # and the send-only page cannot show that one is pending.
                    if getattr(
                        state, "_send_only_chat", False
                    ) and studio_send._undo_pending(get, target_session):
                        result = {"status": "refused", "message": _UNDO_SEND}
                    else:
                        if (
                            live_panels_allowed
                            and target_has_revert
                            and hasattr(self._owner, "commit_staged_revert")
                        ):
                            self._owner.commit_staged_revert(target_session)
                            checked()
                        reply = peer.query(route, body=body)
                if result is None:
                    studio_send._acknowledged(reply, target_session, attempt.text)
                    result = "queued"
        except Exception:
            pass
        finally:
            try:
                retired = counted.process.retire() is True
            finally:
                retired = workers.complete(use, activity, confirmed=retired)
        if retired is True and result is not None and current():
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
            tunnel = counted.process.start(scope, deadline=deadline, current=current)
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
            if _carries_credential(
                prompt.raw.decode("utf-8"), _hidden_credentials(self, cookie)
            ):
                return possession._StockReply(attempt, send.CREDENTIAL)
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
            )

        started = False

        def mark_dispatch():
            nonlocal started
            with state._lock:
                if gate.active is not attempt or gate.dispatched is not None:
                    native._refuse()
                gate.dispatched = attempt
            started = True

        def send_prompt():
            return exchange_one(
                send.request(
                    site,
                    attempt.profile,
                    cookie,
                    prompt,
                    **_token_auth_option(self),
                ),
                send.MAX_REPLY,
                mark_dispatch,
            )

        try:
            self._check_send_lane(scope)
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
            raw = send_prompt()
            _checked_stock_reply(raw, site, html=False, session_limit=send.MAX_REPLY)
            send.check_ack(raw, profile.session, prompt)
            if any(
                value.encode("ascii") in raw
                for value in _hidden_credentials(self, cookie)
            ):
                native._refuse()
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
                    return possession._StockReply(attempt, composer.UNCONFIRMED)
                if gate.writes >= composer.CHOICE_USES or (
                    state._send_gate is not None and state._send_gate.unconfirmed
                ):
                    return possession._StockReply(attempt, composer.REFUSED)
                gate.writes += 1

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
                detail = get_detail()
                if state._chat_requires_read_grant:
                    # Restricted Studio has no setters. The stock app asks for
                    # its model before Send, so answer only when nothing changes.
                    if not composer.already_selected(choice, detail):
                        native._refuse()
                    raw = composer.UNCHANGED
                else:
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

        try:
            peer = counted.process.start(scope, deadline=deadline, current=current)
            left()
            peer.open()
            while not peer.ready:
                peer.advance(milliseconds=min(25, int(left() * 1000)))

            def send():
                if not current(deadline):
                    native._refuse()
                if dispatched is not None:
                    dispatched()
                if not peer.send(request):
                    native._refuse()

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
        return bytes(reply)
