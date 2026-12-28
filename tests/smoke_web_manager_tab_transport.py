"""Lab only: WebCrypto possession and stock native pairing on the same iframe."""

import base64
from dataclasses import dataclass
import hmac
import json
import re
import secrets
import socket
from threading import Lock
from time import monotonic

from smoke_web_manager_bootstrap_browser import Handler, chromium, listen, require
from smoke_web_manager_same_tab_native import (
    _SESSION,
    assert_observed_draft,
    assert_one_tab,
    draft_snapshot,
    fixture_arguments,
    frame_context,
    frame_eval,
    frame_id,
    mint,
    run_fixture,
    wire,
)
from test_web_manager_tab_binding import _Allocation, _matches, _nonce, _Possession

from oc_box import web_native_pair, workspace_service
from oc_box.web_named_native_profile import named_native_port


_STUDIO = "/studio"
# A fixture dispatch on the native *pairing* namespace only, deliberately not
# a valid upstream code. No manager or host-operation routes on this origin.
_BOOT = "/auth/connect/oc-box-fixture"
_MOUNT_CHALLENGE = "/oc-box/studio/before-mount/challenge"
_MOUNT_CONFIRM = "/oc-box/studio/before-mount/confirm"
_MOUNT_DOMAIN = b"oc-box/studio-manager/before-mount/v1\0"
_FORM = "application/x-www-form-urlencoded"
_WORD = re.compile(rb"[A-Za-z0-9_-]{43}")
_JS_CRYPTO = r"""
    const enc = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replaceAll("+", "-").replaceAll("/", "_").replace(/=$/, "");
    const dec = text => Uint8Array.from(
      atob(text.replaceAll("-", "+").replaceAll("_", "/") + "="),
      c => c.charCodeAt(0));
    const word = text => typeof text === "string" && /^[A-Za-z0-9_-]{43}$/.test(text);
    const transcript = (role, ...words) => new Uint8Array([
      ...new TextEncoder().encode("studio-tab-fixture/v1/" + role + "\0"),
      ...words.flatMap(bytes => [...bytes])
    ]);
"""


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def read_form(request, *shapes):
    if (
        request.headers.get_all("Content-Type") != [_FORM]
        or "Transfer-Encoding" in request.headers
    ):
        return None
    for fields in shapes:
        size = sum(len(field) + 44 for field in fields) + len(fields) - 1
        if request.headers.get_all("Content-Length") != [str(size)]:
            continue
        raw = request.rfile.read(size)
        parts = raw.split(b"&")
        if len(raw) != size or len(parts) != len(fields):
            return None
        values = []
        for field, part in zip(fields, parts):
            name, _, word = part.partition(b"=")
            if name != field.encode("ascii") or _WORD.fullmatch(word) is None:
                return None
            value = base64.urlsafe_b64decode(word + b"=")
            if encode(value).encode("ascii") != word:
                return None
            values.append(value)
        return values
    return None


def listener_observer(server):
    listener = server.socket
    fd, address = listener.fileno(), listener.getsockname()
    require(
        fd >= 0 and address == server.server_address and address[0] == "127.0.0.1",
        "Lab listener was not pinned to literal loopback.",
    )

    def observe():
        try:
            return (
                server.socket is listener
                and listener.fileno() == fd
                and listener.getsockname() == address
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            )
        except OSError:
            return False

    return observe


def _native_reply(port, authority, route, origin, deadline, *, cookie=None):
    accept = "text/html" if route.startswith("/auth/") else "application/json"
    credential = "" if cookie is None else f"Cookie: {cookie}\r\n"
    request = (
        f"GET {route} HTTP/1.1\r\nHost: {authority}\r\nOrigin: {origin}\r\n"
        f"Accept: {accept}\r\nAccept-Encoding: identity\r\n"
        f"{credential}Connection: close\r\n\r\n"
    ).encode("ascii")
    limit = web_native_pair._MAX_HEAD + 4 + web_native_pair._MAX_BODY
    raw = bytearray()
    with socket.create_connection(
        ("127.0.0.1", port), timeout=web_native_pair._remaining(deadline)
    ) as peer:
        peer.sendall(request)
        while True:
            peer.settimeout(web_native_pair._remaining(deadline))
            chunk = peer.recv(min(4096, limit + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            require(len(raw) <= limit, "Native fixture reply exceeded its bound.")
    return bytes(raw)


def exact_pair_reply(port, authority, route, origin, forbidden):
    # Caller checked exact native-origin ingress. Carry the actual Origin
    # through unchanged; do not strip it, synthesize it, or attach credentials.
    raw = _native_reply(port, authority, route, origin, monotonic() + 5)
    value = web_native_pair._parse_cookie(web_native_pair._reply(raw), authority)
    require(
        not any(secret in raw for secret in forbidden),
        "Stock response unexpectedly contained a controller credential or pairing code.",
    )
    return raw, web_native_pair._cookie_name(authority) + "=" + value


@dataclass(frozen=True, repr=False)
class _BeforeMount:
    attempt: object
    slot: bytes
    challenge: bytes
    expected: bytes
    deadline: float


def refuse(result):
    status, headers, _ = result
    require(
        status == 401 and "Set-Cookie" not in headers and "Location" not in headers,
        "The refused exchange issued a cookie or redirect, or did not refuse.",
    )


def retain_window_and_replace(browser, session, bootstrap_url, original_frame):
    def loader():
        root = browser.call("Page.getFrameTree", session=session)["frameTree"]
        for row in root.get("childFrames", []):
            frame = row["frame"]
            if frame["id"] == original_frame and frame["url"] == bootstrap_url:
                return frame["loaderId"]
        return None

    original_loader = loader()
    original_doc = frame_context(browser, session, bootstrap_url)
    stamp = frame_eval(browser, session, original_doc, "performance.timeOrigin")
    require(
        original_loader and stamp, "Could not observe the original bootstrap document."
    )
    browser.evaluate(
        session,
        "globalThis.fixtureOriginalWindow = document.querySelector('#native').contentWindow",
    )
    frame_eval(browser, session, original_doc, "location.reload()")
    # Do not evaluate in the old context while Chrome is tearing it down.
    browser.until(
        lambda: (current := loader()) and current != original_loader,
        "No replacement bootstrap loader.",
    )

    def replacement_ready():
        doc = frame_context(browser, session, bootstrap_url)
        return doc and frame_eval(
            browser,
            session,
            doc,
            f"performance.timeOrigin !== {stamp} && "
            "document.documentElement.dataset.bootstrap === 'ready'",
        )

    browser.until(replacement_ready, "No fresh replacement bootstrap document.")
    require(
        frame_id(browser, session, bootstrap_url) == original_frame
        and browser.evaluate(
            session,
            "globalThis.fixtureOriginalWindow === document.querySelector('#native').contentWindow",
        ),
        "Replacement did not keep the original frame and WindowProxy.",
    )


class ChromiumPage:
    """Keep the original private CDP observations behind a page-local adapter."""

    def __init__(self, browser, context, tab, session):
        self.browser = browser
        self.context = context
        self.tab = tab
        self.session = session

    def navigate(self, url, condition):
        return self.browser.navigate(self.session, url, condition)

    def evaluate(self, expr):
        return self.browser.evaluate(self.session, expr)

    def until(self, probe, reason):
        return self.browser.until(probe, reason)

    def find_frame(self, url):
        return frame_id(self.browser, self.session, url)

    def frame_observer(self, url):
        context = frame_context(self.browser, self.session, url)
        if context:
            return lambda expr: frame_eval(self.browser, self.session, context, expr)
        return None

    def replace_bootstrap(self, url, original_frame):
        retain_window_and_replace(self.browser, self.session, url, original_frame)

    def insert_text(self, text):
        self.browser.call("Input.insertText", {"text": text}, session=self.session)

    def check_one_tab(self):
        assert_one_tab(self.browser, self.context, self.tab)


def exercise_case(page, native, names, generation, *, before_mount=False):
    backend = named_native_port(native.endpoint["url"])
    native_name, manager_name = names
    replacing = generation == 2
    lock = Lock()
    attempts = 0
    form_refusals = []
    issued_cookie = None
    root_cookie_matches = []
    adapter_error = []
    browser_authorization = []
    manager_cookies = []
    mount = None
    mount_offered = mount_claimed = mount_verified = False
    early_roots = []

    def mount_script():
        return f"""
            const post = (path, body, redirect) => fetch(path, {{
              method:"POST", credentials:"same-origin", redirect, cache:"no-store",
              referrerPolicy:"same-origin",
              headers:{{"Content-Type":{_js(_FORM)}}}, body
            }});
            const key = await crypto.subtle.importKey("raw", opening,
              {{name:"HMAC",hash:"SHA-256"}}, false, ["sign"]);
            const redemption = `binding=${{e.data.binding}}&opening=${{enc(opening)}}`;
            opening.fill(0);
            const r = await post({_js(_BOOT)}, redemption, "manual");
            if (r.type !== "opaqueredirect" || r.status !== 0) return;
            const offered = await post({_js(_MOUNT_CHALLENGE)}, "slot=" + slot, "error");
            if (!offered.ok) return;
            const challenge = await offered.text();
            if (!word(challenge)) return;
            const proof = enc(await crypto.subtle.sign("HMAC", key, new Uint8Array([
              ...new TextEncoder().encode({_js(_MOUNT_DOMAIN.decode("ascii"))}),
              ...dec(slot), ...dec(challenge)
            ])));
            const confirmed = await post({_js(_MOUNT_CONFIRM)},
              `challenge=${{challenge}}&proof=${{proof}}`, "error");
            if (confirmed.status === 204) location.replace("/");
        """

    class Manager(Handler):
        def exact(self):
            if "Authorization" in self.headers:
                browser_authorization.append(True)
                return False
            return (
                self.server is manager_server
                and self.path == _STUDIO
                and self.headers.get_all("Host") == [manager_authority]
            )

        def do_GET(self):
            if not self.exact():
                return self.reply(401)
            manager_cookies.append("Cookie" in self.headers)
            nonce = secrets.token_urlsafe(16)
            return self.reply(
                200,
                f"""<!doctype html><title>Fixture only</title>
                  <button id="pin" disabled>Pin lab frame</button>
                  <button id="submit" disabled>Continue lab exchange</button>
                  <button id="toggle">Toggle fixture controls</button>
                  <section id="controls" hidden>Fixture only</section>
                  <script nonce="{nonce}">
                  (async () => {{
                    {_JS_CRYPTO}
                    const start = location.hash.slice(1);
                    history.replaceState(null, "", {_js(_STUDIO)});
                    const post = (body) => fetch({_js(_STUDIO)},
                      {{method:"POST", body, credentials:"omit",
                        headers:{{"Content-Type":{_js(_FORM)}}}}});
                    if (!word(start)) return;
                    const seed = crypto.getRandomValues(new Uint8Array(32));
                    const key = await crypto.subtle.importKey("raw", seed,
                      {{name:"HMAC",hash:"SHA-256"}}, false, ["sign"]);
                    const enrollment = post("invite=" + start + "&key=" + enc(seed));
                    seed.fill(0);
                    const reply = await enrollment;
                    if (!reply.ok) return;
                    const slot = await reply.text();
                    if (!word(slot)) return;
                    const iframe = document.createElement("iframe");
                    iframe.id = "native";
                    const nativeOrigin = {_js(origin)};
                    const pin = document.querySelector("#pin");
                    const submit = document.querySelector("#submit");
                    let commitment, binding;
                    addEventListener("message", e => {{
                      if (commitment === undefined && e.origin === nativeOrigin
                          && e.source === iframe.contentWindow && e.data?.slot === slot
                          && word(e.data.commitment)) {{
                        commitment = e.data.commitment;
                        pin.disabled = false;
                      }}
                    }});
                    pin.addEventListener("click", async () => {{
                      pin.disabled = true;
                      const proof = enc(await crypto.subtle.sign("HMAC", key,
                        transcript("pin", dec(slot), dec(commitment))));
                      const input = `slot=${{slot}}&commitment=${{commitment}}&proof=${{proof}}`;
                      const pinned = await post(input);
                      if (!pinned.ok) return;
                      binding = await pinned.text();
                      // Re-send the *same* authenticated challenge, not a bad MAC.
                      if (word(binding) && (await post(input)).status === 401)
                        submit.disabled = false;
                    }}, {{once:true}});
                    submit.addEventListener("click", () => {{
                      submit.disabled = true;
                      iframe.contentWindow.postMessage({{slot, binding}}, nativeOrigin);
                    }});
                    iframe.src = nativeOrigin + {_js(_BOOT)};
                    document.body.append(iframe);
                    document.querySelector("#toggle").onclick = () => {{
                      const panel = document.querySelector("#controls");
                      panel.hidden = !panel.hidden;
                    }};
                  }})();
                  </script>""".encode(),
                headers=(
                    (
                        "Content-Security-Policy",
                        f"default-src 'none'; script-src 'nonce-{nonce}'; "
                        f"frame-src {origin}; connect-src 'self'; base-uri 'none'; "
                        "form-action 'none'; frame-ancestors 'none'",
                    ),
                ),
                referrer="same-origin",
            )

        def do_POST(self):
            if not self.exact() or self.headers.get_all("Origin") != [manager]:
                return self.reply(401)
            manager_cookies.append("Cookie" in self.headers)
            values = read_form(self, ("invite", "key"), ("slot", "commitment", "proof"))
            if values is None:
                return self.reply(401)
            with lock:
                value = (
                    possession.begin(manager, *values)
                    if len(values) == 2
                    else possession.pin(manager, *values)
                )
                result = (200, encode(value).encode("ascii")) if value else (401, b"")
            return self.reply(*result, mime="text/plain")

    class PairAdapter(Handler):
        def exact(self):
            if "Authorization" in self.headers:
                browser_authorization.append(True)
                return False
            return self.server is front_server and self.headers.get_all("Host") == [
                authority
            ]

        def do_GET(self):
            if not self.exact():
                return self.reply(401)
            if self.path == _BOOT:
                with lock:
                    slot = possession.bootstrap_slot()
                if slot is None:
                    return self.reply(401)
                nonce = secrets.token_urlsafe(16)
                form = (
                    ""
                    if before_mount
                    else f"""
                    <form id="pair" action="{_BOOT}" method="post">
                      <input name="binding" type="hidden">
                      <input name="opening" type="hidden">
                    </form>"""
                )
                submit = (
                    mount_script()
                    if before_mount
                    else """
                    const form = document.querySelector("#pair");
                    form.elements.binding.value = e.data.binding;
                    form.elements.opening.value = enc(opening);
                    opening.fill(0);
                    form.submit();"""
                )
                return self.reply(
                    200,
                    f"""<!doctype html><title>Pre-native fixture</title>
                    {form}
                    <script nonce="{nonce}">
                      (async () => {{
                        {_JS_CRYPTO}
                        const slot = {_js(encode(slot))}, manager = {_js(manager)};
                        const opening = crypto.getRandomValues(new Uint8Array(32));
                        const commitment = enc(await crypto.subtle.digest("SHA-256",
                          transcript("frame", dec(slot), opening)));
                        let sent = false;
                        addEventListener("message", async e => {{
                          if (sent || e.origin !== manager || e.source !== parent ||
                              e.data?.slot !== slot || !word(e.data.binding)) return;
                          sent = true;
                          {submit}
                        }});
                        document.documentElement.dataset.bootstrap = "ready";
                        parent.postMessage({{slot, commitment}}, manager);
                      }})();
                    </script>""".encode(),
                    headers=(
                        (
                            "Content-Security-Policy",
                            f"default-src 'none'; script-src 'nonce-{nonce}'; "
                            + ("connect-src 'self'; " if before_mount else "")
                            + f"form-action 'self'; frame-ancestors {manager}; base-uri 'none'",
                        ),
                    ),
                    referrer="same-origin",
                )
            if before_mount:
                with lock:
                    allowed = mount_verified
                    if not allowed and self.path == "/":
                        early_roots.append(True)
                if not allowed:
                    return self.reply(401)
            if (
                issued_cookie is None
                or observe_scope() is not allocation
                or not self.path.startswith("/")
                or self.path.startswith(("//", "/auth/connect/", "/api/pair"))
                or self.path == _STUDIO
            ):
                return self.reply(401)
            if self.path == "/":
                root_cookie_matches.append(
                    issued_cookie in self.headers.get("Cookie", "").split("; ")
                )
            return self.native_get()

        def do_POST(self):
            nonlocal attempts, issued_cookie, mount
            actual_origin = self.headers.get("Origin")
            if (
                not self.exact()
                or self.headers.get_all("Origin") != [origin]
                or self.headers.get_all("Content-Type") != [_FORM]
            ):
                return self.reply(401)
            if before_mount and self.path in (_MOUNT_CHALLENGE, _MOUNT_CONFIRM):
                return self.before_mount()
            if self.path != _BOOT:
                return self.reply(401)
            values = read_form(self, ("binding", "opening"))
            if values is None:
                return self.reply(401)
            with lock:
                slot = possession.bootstrap_slot()
                attempt = possession.start_native(actual_origin, *values)
                admitted = possession.native_current(attempt)
                if admitted:
                    attempts += 1
                else:
                    form_refusals.append(
                        (
                            self.headers.get("Sec-Fetch-Dest") == "iframe",
                            _matches(possession._binding, values[0]),
                        )
                    )
            if not admitted:
                return self.reply(401)
            try:
                raw, cookie = exact_pair_reply(
                    backend, authority, pairing, actual_origin, forbidden
                )
            except (OSError, RuntimeError, web_native_pair.NativePairError):
                adapter_error.append(True)
                return self.reply(502)
            with lock:
                current = possession.native_current(attempt)
                if before_mount and current:
                    nonce = _nonce()
                    ticket = _BeforeMount(
                        attempt,
                        slot,
                        nonce,
                        hmac.digest(values[1], _MOUNT_DOMAIN + slot + nonce, "sha256"),
                        min(possession._expires, monotonic() + 8),
                    )
                    self.close_connection = True
                    self.connection.settimeout(
                        web_native_pair._remaining(ticket.deadline)
                    )
                    self.wfile.write(raw)
                    if possession.native_current(attempt):
                        issued_cookie, mount = cookie, ticket
                    return
                possession.close()
                if current:
                    issued_cookie = cookie
            if not current:
                return self.reply(401)
            # Keep the upstream status line, header fields, cookie, Location,
            # and empty body framing intact, on this exact browser response.
            self.close_connection = True
            self.wfile.write(raw)

        def before_mount(self):
            nonlocal mount_offered, mount_claimed, mount_verified
            challenge_request = self.path == _MOUNT_CHALLENGE
            values = read_form(
                self, ("slot",) if challenge_request else ("challenge", "proof")
            )
            with lock:
                ticket = mount
                if (
                    values is None
                    or ticket is None
                    or issued_cookie is None
                    or self.headers.get_all("Cookie") != [issued_cookie]
                    or monotonic() >= ticket.deadline
                    or not possession.native_current(ticket.attempt)
                    or mount_claimed
                ):
                    return self.reply(401)
                if challenge_request:
                    if mount_offered or not _matches(ticket.slot, values[0]):
                        return self.reply(401)
                    mount_offered = True
                    return self.reply(
                        200, encode(ticket.challenge).encode(), mime="text/plain"
                    )
                if not mount_offered or not _matches(ticket.challenge, values[0]):
                    return self.reply(401)
                mount_claimed = True  # Spend even on a failed proof.
                if not _matches(ticket.expected, values[1]):
                    return self.reply(401)
            # One bounded cookie-only round trip on the pinned original lab
            # service. No redirect following, controller auth, or retry.
            try:
                raw = _native_reply(
                    backend,
                    authority,
                    "/api/info",
                    origin,
                    ticket.deadline,
                    cookie=issued_cookie,
                )
                info = web_native_pair._identity(
                    web_native_pair._reply(raw), backend_url, "2.4.1"
                )
            except (OSError, ValueError):
                return self.reply(401)
            with lock:
                if (
                    info["pid"] != pid
                    or mount is not ticket
                    or monotonic() >= ticket.deadline
                    or not possession.native_current(ticket.attempt)
                ):
                    return self.reply(401)
                mount_verified = True
                possession.close()
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()

        def native_get(self):
            # Stream ordinary read-only native GETs from this lab endpoint.
            # No credentials are added. This is not a general proxy or WS test.
            if any(
                name in self.headers
                for name in (
                    "Upgrade",
                    "Content-Length",
                    "Transfer-Encoding",
                )
            ):
                return self.reply(501)
            self.close_connection = True
            head = (
                self.raw_requestline
                + b"".join(
                    f"{name}: {value}\r\n".encode("latin-1")
                    for name, value in self.headers.raw_items()
                    if name.lower() != "connection"
                )
                + b"Connection: close\r\n\r\n"
            )
            try:
                with socket.create_connection(
                    ("127.0.0.1", backend), timeout=5
                ) as peer:
                    peer.sendall(head)
                    while chunk := peer.recv(65536):
                        self.wfile.write(chunk)
            except OSError:
                # The lab may leave a native GET event stream open on close.
                return

    with (
        listen("127.0.0.1", PairAdapter, server_identity=True) as front_server,
        listen("127.0.0.1", Manager, server_identity=True) as manager_server,
    ):
        front_port, shell_port = front_server.server_port, manager_server.server_port
        authority = f"{native_name}:{front_port}"
        origin = "http://" + authority
        manager_authority = f"{manager_name}:{shell_port}"
        manager = "http://" + manager_authority

        def post_native(origin_header, binding):
            return wire(
                front_port,
                authority,
                _BOOT,
                method="POST",
                origin=origin_header,
                form=f"binding={encode(binding)}&opening={encode(_nonce())}",
            )

        auth = "Basic " + base64.b64encode(
            ("opencode:" + native.endpoint["password"]).encode("ascii")
        ).decode("ascii")
        # A separate code measures what stock pairing itself checks. Do not
        # present the reserved code directly until the later replay probe.
        if not replacing and not before_mount:
            foreign = mint(backend, authority, origin, auth)
            status, headers, _ = wire(backend, authority, foreign, origin=manager)
            require(
                status == 302
                and "Set-Cookie" in headers
                and headers.get("Location") == "/",
                "The pinned stock pairing's sibling-Origin behavior changed.",
            )
            print(
                "Direct stock pairing with the sibling HTTP Origin: 302, cookie issued"
            )
        pairing = mint(backend, authority, origin, auth)
        forbidden = tuple(
            part.encode("ascii")
            for part in (
                auth,
                auth[6:],
                native.endpoint["password"],
                pairing.rsplit("/", 1)[1],
            )
        )
        allocation = _Allocation(
            manager, origin, manager_server, front_server, native, _SESSION, generation
        )
        front_current = listener_observer(front_server)
        manager_current = listener_observer(manager_server)
        endpoint, backend_url, pid = (
            native.endpoint,
            native.endpoint["url"],
            native.child_pid,
        )

        def observe_scope():
            if (
                front_current()
                and manager_current()
                and native.endpoint is endpoint
                and endpoint["url"] == backend_url
                and native.child_pid == pid
                and native.alive()
            ):
                return allocation
            return None

        possession = _Possession(allocation, observe_scope, monotonic)
        invite = encode(possession.invite)
        refuse(wire(front_port, authority, pairing, origin=origin))
        refuse(wire(front_port, authority, _STUDIO, origin=origin))
        before = draft_snapshot(native)
        require(before[2] == {"data": {}}, "Native service was not idle.")

        top_url, bootstrap_url = manager + _STUDIO, origin + _BOOT
        page.navigate(
            top_url + "#" + invite,
            "document.querySelector('#pin')?.disabled === false",
        )
        original_frame = page.find_frame(bootstrap_url)
        require(original_frame, "No matched pre-native frame.")
        refuse(post_native(origin, _nonce()))
        require(attempts == 0, "Unanswered exchange attempted native pairing.")
        with lock:
            slot = possession.bootstrap_slot()
        require(slot is not None, "No current registration challenge.")
        refuse(
            wire(
                shell_port,
                manager_authority,
                _STUDIO,
                method="POST",
                origin=manager,
                form=f"slot={encode(slot)}&commitment={encode(_nonce())}&proof={encode(_nonce())}",
            )
        )
        require(
            page.evaluate("document.querySelector('#pin').click(); true"),
            "Could not pin the pre-native frame.",
        )
        page.until(
            lambda: page.evaluate("!document.querySelector('#submit').disabled"),
            "WebCrypto challenge was not accepted once and refused on exact replay.",
        )
        with lock:
            binding = possession._binding  # Deliberately copy the public binding.
        refuse(post_native(origin, binding))
        require(
            attempts == 0 and form_refusals[-1] == (False, True),
            "A copied binding reached native redemption.",
        )
        refuse(post_native(manager, binding))

        if replacing:
            page.replace_bootstrap(bootstrap_url, original_frame)
        require(
            page.evaluate("document.querySelector('#submit').click(); true"),
            "Could not deliver the verified binding to the frame.",
        )
        if replacing:
            page.until(
                lambda: form_refusals[-1] == (True, True),
                "Replacement iframe did not submit the exact copied binding.",
            )
            require(
                attempts == 0 and issued_cookie is None and not root_cookie_matches,
                "A substituted frame reached native redemption.",
            )
            print(
                "Replacement document behind the original WindowProxy refused before native redemption"
            )
        elif before_mount:
            page.until(
                lambda: page.find_frame(origin + "/") == original_frame,
                "The pre-native document did not complete the before-mount exchange.",
            )
            view = page.frame_observer(origin + "/")
            require(
                attempts == 1
                and mount_offered
                and mount_claimed
                and mount_verified
                and not early_roots
                and not adapter_error
                and root_cookie_matches == [True]
                and view is not None
                and view("document.querySelectorAll('iframe').length === 0")
                and page.evaluate(
                    f"location.href === {_js(top_url)} && "
                    "document.querySelectorAll('iframe').length === 1 && "
                    "document.querySelector('#native').contentDocument === null"
                ),
                "The verified before-mount exchange did not lead to one stock native view.",
            )
        else:
            page.until(
                lambda: page.find_frame(origin + "/") == original_frame,
                "Original iframe did not follow the exact stock redirect.",
            )
            observer = page.frame_observer(origin + "/")
            require(
                attempts == 1
                and not adapter_error
                and root_cookie_matches == [True]
                and observer is not None
                and observer(
                    "(async()=>{try { parent.document.body; return false; } "
                    "catch(e) { if(e.name !== 'SecurityError') return false; } "
                    f"if (document.cookie.includes({_js(web_native_pair._cookie_name(authority))})) "
                    "return false;"
                    "const r = await fetch('/api/info'); "
                    "if (!r.ok) return false; const info = await r.json(); "
                    f"return info.version === '2.4.1' && info.pid === {pid};}})()",
                )
                and page.evaluate(
                    f"location.href === {_js(top_url)} && "
                    "document.querySelector('#native').contentDocument === null",
                ),
                "The matched frame did not receive independently authenticated native chat.",
            )
            refuse(post_native(origin, binding))
            refuse(wire(backend, authority, pairing, origin=origin))
            refuse(wire(front_port, authority, _STUDIO, origin=origin))
            refuse(
                wire(
                    front_port,
                    authority,
                    "/api/info",
                    origin=manager,
                    cookie=issued_cookie,
                )
            )
            refuse(
                wire(
                    shell_port,
                    manager_authority,
                    _STUDIO,
                    method="POST",
                    origin=manager,
                    form=f"invite={invite}&key={encode(_nonce())}",
                )
            )
            require(attempts == 1, "Replay attempted another pairing.")

            route = workspace_service.native_session_route(origin, _SESSION)
            # Normal native navigation inside the same iframe after the
            # stock Location, before the draft exists.
            observer(f"location.assign({_js(route)})")
            observer = page.until(
                lambda: page.frame_observer(origin + route),
                "The stock native session did not load from the paired iframe.",
            )
            require(
                page.find_frame(origin + route) == original_frame,
                "Native session loaded in a replacement iframe.",
            )
            assert_observed_draft(observer, page.evaluate, page.insert_text, page.until)
        page.check_one_tab()
        with lock:
            possession.close()
        require(
            not browser_authorization and manager_cookies and not any(manager_cookies),
            "Browser Authorization or a manager-origin cookie was observed.",
        )
        require(
            draft_snapshot(native) == before,
            "Native state changed during the draft probe.",
        )


_js = json.dumps


def loopback_pairs():
    for _ in range(2):
        suffix = secrets.token_hex(16) + ".localhost"
        yield "native." + suffix, "manager." + suffix


def exercise(browser_binary, native):
    pairs = tuple(loopback_pairs())
    with chromium(
        browser_binary, loopback_names=tuple(name for pair in pairs for name in pair)
    ) as browser:
        print("Lab browser:", browser.call("Browser.getVersion")["product"])
        context = browser.call("Target.createBrowserContext")["browserContextId"]
        original_tab, session = browser.target(context)
        try:
            page = ChromiumPage(browser, context, original_tab, session)
            for generation, names in enumerate(pairs, 1):
                exercise_case(page, native, names, generation)
        finally:
            browser.call("Target.disposeBrowserContext", {"browserContextId": context})


if __name__ == "__main__":
    args = fixture_arguments(__doc__)
    run_fixture(args.opencode, args.chromium, exercise)
    print(
        "PASS: WebCrypto possession, copied binding and replay refusals, "
        "exact same-frame native pairing, unsent draft."
    )
    print(
        "Lab-only possession; no local approval, Gateway integration, "
        "WebSocket or user browser acceptance."
    )
