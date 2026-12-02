"""Pinned named Studio document and assets, never a native proxy."""

import socket
from types import MappingProxyType

if __package__:
    from . import (
        web_app_ingress,
        web_named_account_assets,
        web_named_headers,
        web_named_services,
        web_named_transport,
        web_sessions,
        web_studio_selection,
    )
else:
    import web_app_ingress
    import web_named_account_assets
    import web_named_headers
    import web_named_services
    import web_named_transport
    import web_sessions
    import web_studio_selection


_CSS = "text/css; charset=utf-8"
_JS = "text/javascript; charset=utf-8"
_SHELL_SCRIPT = "web_sessions.js"
_SHELL_SCRIPT_SIZE = 53_100
_SHELL_SCRIPT_PATH = web_sessions.NAMED_STUDIO_ASSET_PREFIX + _SHELL_SCRIPT
_PINNED = (
    (
        "web_sessions.css",
        18889,
        "b736b72e078bea890dc15f8aaabf80fe957de8e539af55efd03a9c2edc07b425",
    ),
    (
        _SHELL_SCRIPT,
        _SHELL_SCRIPT_SIZE,
        "8eaa60b569b94309d3997c5e61733393e981cba29c108dfbbd831445c85c91a6",
    ),
    (
        "web_studio_shell.css",
        1293,
        "06b5dba1306c41805c169edebb06b28a1511db7dc1b49b76d5ddcfe2665638b4",
    ),
    (
        "web_studio_shell.mjs",
        9812,
        "fa982428489bff94331ad95a8f782364df17989de7ea3ba9447170aa34c97619",
    ),
    (
        "web_studio_transcript.css",
        3010,
        "6606b20203d72d7fb68e8ba05b7adeb0102e9de194e42da135a50b7eed193f53",
    ),
    (
        "web_studio_transcript.mjs",
        7990,
        "b1138a246a0623680583e4a2d9dee42c0b5f83e2021998b633bb3b1460a57bb8",
    ),
    (
        "web_studio_composer.css",
        4052,
        "5177cc4ce743cfe33334ab20e551aecf6ae5864322425086d634bdf921462aa2",
    ),
    (
        "web_studio_composer.mjs",
        9804,
        "e77706b7ed5671c2dc1e805f06b2a9bac47b6eb150384b63dc0de720c6feee8d",
    ),
    (
        "web_named_studio_client.mjs",
        14017,
        "cc6f4bc1bd99c32dfc676c7926470f4ad3aa9c95181cb2867e01ba7c509b89e4",
    ),
    (
        "web_named_studio_entry.mjs",
        7305,
        "699a250d0c4d12c18df0ca77403e3041869ad0a6333b36bafe9fda9e987b1012",
    ),
)
ASSET_PATHS = frozenset(
    (web_sessions.NAMED_STUDIO_ASSET_PREFIX + name).encode("ascii")
    for name, _, _ in _PINNED
)
_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)
_PRIVATE = (
    b"Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
    b"X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
    b"Cross-Origin-Resource-Policy: same-origin\r\n"
)


def _refuse():
    raise web_named_headers.NamedRequestError() from None


def _interrupt(stream):
    try:
        socket.socket.shutdown(stream, socket.SHUT_RDWR)
    except OSError:
        pass


class NamedStudioUI:
    """First-party literal assets for the same borrowed named TLS worker."""

    def __init__(self, services, registry):
        if (
            type(services) is not web_named_services.NamedServices
            or type(registry) is not web_studio_selection.SelectionRegistry
            or registry._owner is not services._owner._lease.identity
            or registry._admission is not services.application.ingress._admission
        ):
            _refuse()
        self._app = services.application.ingress
        self._registry = registry
        leaf = services._owner._lease.project.rsplit("/", 1)[-1]
        self._name = (
            "".join(char for char in leaf[:80] if char.isprintable()).strip()
            or "Private workspace"
        )
        self._assets = MappingProxyType(
            {
                web_sessions.NAMED_STUDIO_ASSET_PREFIX
                + name: web_named_account_assets._source(name, size, digest)
                for name, size, digest in _PINNED
            }
        )

    def respond(self, stream, request, deadline, *, check):
        try:
            self._respond(stream, request, deadline, check=check)
        except (ValueError, OSError):
            _refuse()

    def _respond(self, stream, request, deadline, *, check):
        app = self._app
        if (
            type(request) is not web_named_transport.NamedRequest
            or request.role != "workspace"
            or request.method != "GET"
            or request.body != b""
            or not callable(check)
        ):
            _refuse()
        document = request.target == "/"
        if not document and request.target not in self._assets:
            _refuse()
        # A browser's direct top-level navigation has Fetch-Site "none".
        # Admit that only for this exact document; the generic app fetch
        # ingress deliberately excludes it for metadata and actions.
        token = web_named_headers.admit_headers(
            origin=app._origin,
            method=request.method,
            headers=request.headers,
            actual_tls=True,
            cookie_name=web_app_ingress.APP_COOKIE_NAME,
        )
        fields = web_named_headers._fields(
            request.headers, app._origin.value.removeprefix("https://")
        )
        css = request.target.endswith(".css")
        mode = (
            "navigate"
            if document
            else "cors"
            if request.target.endswith(".mjs")
            else "no-cors"
        )
        dest = "document" if document else "style" if css else "script"
        allowed_sites = ("none", "same-origin") if document else ("same-origin",)
        if (
            fields.get("sec-fetch-site") not in allowed_sites
            or fields.get("sec-fetch-mode") != mode
            or fields.get("sec-fetch-dest") != dest
            or fields.keys() & web_named_account_assets._FRAMING
            or fields.get("content-length", "0") != "0"
            or fields.get("connection", "close").lower() not in ("close", "keep-alive")
            or any(name.startswith("sec-websocket-") for name in fields)
        ):
            _refuse()
        check()
        browser = app._session(token)
        deadline = min(deadline, browser.expires_at)
        page = None
        delivered = False
        try:
            with app._admission.connection(
                app._binding, browser, cancel=lambda: _interrupt(stream)
            ) as use:

                def current():
                    if use is None or use.cancelled:
                        _refuse()
                    check()
                    app._require_current()
                    if page is not None:
                        self._registry.observe(page, deadline)
                    if use.cancelled:
                        _refuse()

                current()
                if document:
                    page = self._registry.bootstrap(browser, deadline=deadline)
                    body = web_sessions.document(
                        app._origin.value,
                        (),
                        "unavailable",
                        workspace_name=self._name,
                        named_studio=True,
                        named_page=page.public_state(),
                    )
                    mime, policy = "text/html; charset=utf-8", _CSP
                else:
                    body = self._assets[request.target]
                    mime = _CSS if css else _JS
                    policy = "default-src 'none'; frame-ancestors 'none'"
                # Only this exact size- and digest-pinned asset exceeds the document limit.
                body_limit = (
                    _SHELL_SCRIPT_SIZE
                    if request.target == _SHELL_SCRIPT_PATH
                    else web_named_transport._DOCUMENT_LIMIT
                )
                if not 0 < len(body) <= body_limit:
                    _refuse()
                wire = (
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                    + _PRIVATE
                    + f"Content-Type: {mime}\r\nContent-Security-Policy: {policy}\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                web_named_transport._write_wire(stream, wire, deadline, check=current)
                delivered = True
        finally:
            if page is not None and not delivered:
                # The document might have reached part of the browser. Do
                # not leave its original grant live after uncertain delivery.
                app._admission.begin_revocation(app._binding, browser)
