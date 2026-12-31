"""Unserved original-owner mint and iframe redemption over counted OGD v3."""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import secrets
import ssl
from threading import Event, current_thread
from time import monotonic

if __package__:
    from . import web_guest_duplex_exec as duplex, web_manager_owner as owners
    from . import (
        web_manager_native_events as events,
        web_manager_possession as possession,
        web_manager_reservations as ports,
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
    import web_manager_native_events as events
    import web_manager_possession as possession
    import web_manager_reservations as ports
    import web_manager_stock_session as session_view
    import web_native_pair as native
    import web_studio_compat as compat
    import web_studio_guest_owner as guest
    import workspace_control
    import web_studio_conversation as conversation
    import web_studio_send as studio_send
    from web_studio_guest_send import _Peer as ChatPeer


_REPLY_LIMIT = native._MAX_HEAD + 4 + native._MAX_BODY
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


def _wire(
    site,
    method,
    path,
    *,
    auth=None,
    cookie=None,
    accept="application/json",
    keep_alive=False,
):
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


def _checked_detail_reply(raw, site, limit):
    """Admit one bounded JSON reply for the selected conversation."""
    status, headers, body = native._reply(raw, max_body=limit)
    if (
        status != 200
        or not raw.startswith(b"HTTP/1.1 200 OK\r\n")
        or not body
        or headers.get("content-length") != [str(len(body))]
        or headers.keys()
        - {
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
        or any(len(values) != 1 for values in headers.values())
        or headers.get("connection", ["close"]) != ["close"]
        or headers.get("access-control-allow-origin", [site.origin]) != [site.origin]
        or headers.get("access-control-allow-credentials", ["true"]) != ["true"]
        or not compat.valid_cache_exposure(headers)
        or headers.get("content-type", [""])[0].lower() != "application/json"
        or headers.get("vary", ["Origin"])
        not in (["Origin"], ["Origin, Accept-Encoding"])
        or headers.get("cache-control", ["no-store"])
        not in (["no-store"], ["no-cache"])
    ):
        native._refuse()


def _checked_selected(fetch, site, profile, project=None):
    limit = profile.reads[profile.detail].max_body
    raw = fetch(profile.detail.decode("ascii"), max_body=limit)
    _checked_detail_reply(raw, site, limit)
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
        self._selected = self._selected_project = None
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
        stock_session=None,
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
        ``manager_status`` binds the built-in Status-only responder;
        ``manager_workspace_reads`` admits the separately approvable Status,
        Logs, Storage and Measure capabilities.
        ``stock_session`` is an explicit foreground-selected root ID, not an
        input sourced from the browser, a recent-session row, or native events.
        ``read_only_chat`` requires the host-reviewed document for transcripts.
        ``send_only_chat`` requires an attached owner and adds Chat's text Send.
        The native role serves the linking page only, no native OpenCode route.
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
            or (
                stock_session is not None
                and (not chat or not session_view.valid_session(stock_session))
            )
            or type(chat) is not bool
            or type(read_only_chat) is not bool
            or type(send_only_chat) is not bool
            or type(workspace_only) is not bool
            or type(manager_terminal) is not bool
            or type(auto_panels) is not bool
            or type(single_lifetime_terminal) is not bool
            or (auto_panels and (not attached or not before_mount))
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
                    or not manager_workspace_reads
                    or manager_settings
                )
            )
            or (
                read_only_chat
                and (
                    not chat
                    or auto_panels
                    or not manager_workspace_reads
                    or manager_settings
                )
            )
            or (
                chat
                and not (
                    attached
                    and manager_page
                    and before_mount
                    and (auto_panels or read_only_chat or send_only_chat)
                    and stock_session is not None
                )
            )
            or type(manager_status) is not bool
            or type(manager_workspace_reads) is not bool
            or (manager_status and manager_workspace_reads)
            or type(manager_page) is not bool
            or type(manager_settings) is not bool
            or (manager_settings and not (manager_status or manager_workspace_reads))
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
            _match_mount_cookie=self._matches_issued_cookie if before_mount else None,
            _stock_session=self._selected,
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
        state = self._state
        expected_type = (
            possession._BeforeMountAttempt
            if self._before_mount_enabled
            else possession._NativeReturn
        )
        if (
            state is None
            or not (self._return_enabled or self._before_mount_enabled)
            or type(attempt) is not expected_type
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
                or state._native_return is not attempt
                or self._paired_for(attempt.response) is not attempt.pairing
                or not cheap()
            ):
                native._refuse()
            matches = self._matches_issued_cookie(
                attempt.response, attempt.pairing, cookie
            )
            self._return_cookie_digest = None
            if not matches:
                native._refuse()

        def checked(limit):
            return monotonic() < limit and cheap() and current() is True and cheap()

        scope = self._relay_scope(self._listening._scope)

        def fetch(path, *, max_body=native._MAX_BODY):
            return self._exchange(
                scope,
                _wire(site, "GET", path, **_upstream_cred(self, cookie)),
                deadline,
                cheap,
                checked,
                workers=coordinator._workers,
                use=use,
                reply_limit=native._MAX_HEAD + 4 + max_body,
            )

        _identity(fetch("/api/info"), scope)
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

            if not current(deadline) or not peer.send(request):
                native._refuse()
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
