"""Probe stock OpenCode 2.4.1 on sibling loopback names, with no manager grant.

Run from the checkout with PYTHONPATH=src. Only the existing private lab
Chromium harness is used. Pairing, cookie issuance and the frame are native;
the separate manager document has no host authority or production handoff.
"""

import argparse
import base64
from hashlib import file_digest
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

from smoke_session_sync_v2 import bounded, private_environment
from smoke_web_manager_bootstrap_browser import Handler, chromium, listen, require

from oc_box import oc_box as box, opencode_v2_io, web_native_pair
from oc_box import workspace_service


_DIGEST = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
_SESSION = "ses_same_tab_synthetic"
_DRAFT = "SYNTHETIC_UNSENT_SAME_TAB_DRAFT"
_EDITOR = "document.querySelector('[contenteditable=\"true\"]')"


def wire(
    port,
    authority,
    route,
    *,
    method="GET",
    origin=None,
    auth=None,
    cookie=None,
    form=None,
):
    headers = {"Host": authority, "Connection": "close", "Accept-Encoding": "identity"}
    headers["Accept"] = (
        "text/html" if route.startswith("/auth/") else "application/json"
    )
    if origin is not None:
        headers["Origin"] = origin
    if auth is not None:
        headers["Authorization"] = auth
    if cookie is not None:
        headers["Cookie"] = cookie
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, route, body=form, headers=headers)
        reply = connection.getresponse()
        body = reply.read(65537)
        require(len(body) <= 65536, "Native fixture HTTP reply exceeded its bound.")
        return reply.status, reply.headers, body
    finally:
        connection.close()


def origin_matrix(port, origin, sibling, auth):
    authority = urlsplit(origin).netloc
    statuses = [
        wire(port, authority, "/api/info", origin=value, auth=credential)[0]
        for value, credential in (
            (None, None),
            (None, auth),
            (origin, auth),
            (sibling, auth),
        )
    ]
    print(
        "Native /api/info (no auth, no Origin, own Origin, sibling Origin):", statuses
    )
    require(statuses == [401, 200, 200, 200], "Unexpected native auth scope.")


def mint(port, authority, origin, auth):
    status, _, body = wire(
        port, authority, "/api/pair", method="POST", origin=origin, auth=auth
    )
    pair = json.loads(body)
    require(
        status == 200
        and pair.get("expires_in") == 300
        and web_native_pair._CODE.fullmatch(pair.get("code", "")),
        "Unexpected native pairing response.",
    )
    return "/auth/connect/" + pair["code"]


def pairing_wire(port, authority, origin, sibling, auth):
    # Separate one-use code from the browser's. Keep its cookie in this private
    # raw probe, and only use it on the exact native authority that issued it.
    pairing = mint(port, authority, origin, auth)
    status, headers, body = wire(port, authority, pairing, origin=origin)
    replay, replay_headers, _ = wire(port, authority, pairing, origin=origin)
    print("Pairing HTML GET with own HTTP Origin (fresh, replay):", [status, replay])
    fields = headers.get_all("Set-Cookie", [])
    require(
        status == 302
        and replay == 401
        and "Set-Cookie" not in replay_headers
        and headers.get_all("Location") == ["/"]
        and not body
        and len(fields) == 1,
        "Unexpected native pairing redirect.",
    )
    cookie, *attributes = (item.strip() for item in fields[0].split(";"))
    name, _, value = cookie.partition("=")
    require(
        name == web_native_pair._cookie_name(authority)
        and web_native_pair._VALUE.fullmatch(value)
        and len(attributes) == 4
        and {attr.lower() for attr in attributes}
        == {"max-age=2592000", "path=/", "httponly", "samesite=lax"},
        "Unexpected native pairing cookie attributes.",
    )
    statuses = []
    sibling_access = None
    for candidate in (None, origin, sibling):
        status, headers, _ = wire(
            port, authority, "/api/info", origin=candidate, cookie=cookie
        )
        statuses.append(status)
        if candidate == sibling:
            sibling_access = headers.get("Access-Control-Allow-Origin")
    print("Paired cookie /api/info (no Origin, own Origin, sibling Origin):", statuses)
    print(
        "Access-Control-Allow-Origin absent for sibling Origin:", sibling_access is None
    )
    require(
        statuses == [200, 200, 401] and sibling_access is None,
        "Unexpected native cookie auth or cross-origin response policy.",
    )


def gateway_matrix(native, native_name, manager, auth):
    endpoint = urlsplit(native.endpoint["url"])

    def relay(_box, _data, port):
        require(port == endpoint.port, "Unexpected private relay destination.")
        return box.ContainerCommand(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                workspace_service.PROXY,
                str(port),
            ],
            {"PATH": "/usr/bin:/bin"},
        )

    # Keep Gateway dispatch unchanged. The only patch makes the ordinary raw
    # relay connect locally rather than through Podman.
    with (
        patch.object(workspace_service, "relay_command", side_effect=relay),
        workspace_service.Gateway(box, {}, native.endpoint) as gateway,
    ):
        address = urlsplit(gateway.url)
        alias = f"{native_name}:{address.port}"
        native_status = wire(
            address.port, alias, "/api/info", origin="http://" + alias, auth=auth
        )[0]
        # This asset used to have one admitted origin on the ordinary Gateway.
        # Studio assets now belong to their own ingress, not this native relay.
        legacy_assets = [
            wire(
                address.port,
                host,
                "/auth/oc-box-sessions.js",
                origin=origin,
                auth=auth,
            )
            for host, origin in (
                (address.netloc, gateway.url),
                (alias, None),
                (alias, "http://" + alias),
                (address.netloc, manager),
            )
        ]
    print(
        "Gateway native pass-through with sibling Host and its Origin:", native_status
    )
    print(
        "Retired Gateway asset (literal, alias, alias+Origin, sibling Origin):",
        [status for status, _, _ in legacy_assets],
    )
    require(
        native_status == 200
        and all(
            status == 404 and "Set-Cookie" not in headers and "Location" not in headers
            for status, headers, _ in legacy_assets
        ),
        "Gateway did not pass through native API traffic or exposed the retired asset.",
    )


def draft_snapshot(native):
    return (
        native("GET", "/api/experimental/session/" + _SESSION + "/export"),
        native("GET", "/api/session/" + _SESSION + "/inbox"),
        native("GET", "/api/session/active"),
    )


def frame_id(browser, session, frame_url):
    frames = browser.call("Page.getFrameTree", session=session)["frameTree"]
    for row in frames.get("childFrames", []):
        if row["frame"]["url"] == frame_url:
            return row["frame"]["id"]
    return None


def frame_context(browser, session, frame_url):
    ident = frame_id(browser, session, frame_url)
    if ident:
        return browser.call(
            "Page.createIsolatedWorld",
            {"frameId": ident, "worldName": "fixture-observer"},
            session=session,
        )["executionContextId"]
    return None


def frame_eval(browser, session, context, expression):
    value = browser.call(
        "Runtime.evaluate",
        {
            "contextId": context,
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": True,
        },
        session=session,
    )
    return value.get("result", {}).get("value")


def assert_draft(browser, session, context):
    assert_observed_draft(
        lambda expr: frame_eval(browser, session, context, expr),
        lambda expr: browser.evaluate(session, expr),
        lambda text: browser.call("Input.insertText", {"text": text}, session=session),
        browser.until,
    )


def assert_observed_draft(frame, evaluate, insert_text, until):
    stamp = until(
        lambda: frame(f"{_EDITOR}?.isContentEditable && performance.timeOrigin"),
        "The actual native composer did not become editable.",
    )
    require(
        frame(f"{_EDITOR}.focus(); document.activeElement === {_EDITOR}"),
        "The native composer could not receive focus.",
    )
    insert_text(_DRAFT)
    until(
        lambda: frame(f"{_EDITOR}.innerText === {json.dumps(_DRAFT)}"),
        "The native composer did not receive the unsent draft.",
    )
    require(
        evaluate(
            """(() => {
              const iframe = document.querySelector('#native');
              const toggle = document.querySelector('#toggle');
              const panel = document.querySelector('#controls');
              if (!panel.hidden) return false;
              toggle.click();
              if (panel.hidden) return false;
              toggle.click();
              return panel.hidden && iframe === document.querySelector('#native');
            })()""",
        )
        and frame(
            f"performance.timeOrigin === {stamp} && "
            f"{_EDITOR}.innerText === {json.dumps(_DRAFT)}"
        ),
        "Fixture controls reloaded the native document or changed its draft.",
    )


def assert_one_tab(browser, context, original_tab):
    tabs = {
        row["targetId"]
        for row in browser.call("Target.getTargets")["targetInfos"]
        if row.get("type") == "page" and row.get("browserContextId") == context
    }
    require(tabs == {original_tab}, "The fixture opened another page.")


def exercise(browser_binary, native):
    suffix = secrets.token_hex(16) + ".localhost"
    native_name, manager_name = "native." + suffix, "manager." + suffix
    port = urlsplit(native.endpoint["url"]).port
    authority = f"{native_name}:{port}"
    origin = "http://" + authority
    route = workspace_service.native_session_route(origin, _SESSION)
    native_url = origin + route
    cookie_name = web_native_pair._cookie_name(authority)
    auth = "Basic " + base64.b64encode(
        ("opencode:" + native.endpoint["password"]).encode("ascii")
    ).decode("ascii")
    manager_cookies = []
    cross_port_cookies = []

    class OtherPort(Handler):
        def do_GET(self):
            if self.headers.get("Host") != urlsplit(other_port).netloc:
                return self.reply(401)
            if self.path != "/observe":
                return self.reply(404)
            # Only record presence, not the credential. This is a separate
            # synthetic server on the native hostname, NOT a manager grant.
            cross_port_cookies.append(
                any(
                    part.strip().startswith(cookie_name + "=")
                    for part in self.headers.get("Cookie", "").split(";")
                )
            )
            return self.reply(204)

    class Manager(Handler):
        def do_GET(self):
            if self.headers.get("Host") != urlsplit(manager).netloc:
                return self.reply(401)
            if self.path != "/studio":
                return self.reply(404)
            manager_cookies.append("Cookie" in self.headers)
            nonce = secrets.token_urlsafe(16)
            return self.reply(
                200,
                (
                    "<!doctype html><title>Fixture only</title>"
                    '<button id="toggle">Toggle fixture controls</button>'
                    '<section id="controls" hidden>Fixture only</section>'
                    f'<iframe id="native" src="{native_url}"></iframe>'
                    f'<script nonce="{nonce}">'
                    'const toggle = document.querySelector("#toggle");'
                    'const controls = document.querySelector("#controls");'
                    'toggle.addEventListener("click", () => { controls.hidden = !controls.hidden; });'
                    "</script>"
                ).encode(),
                headers=(
                    (
                        "Content-Security-Policy",
                        f"default-src 'none'; script-src 'nonce-{nonce}'; "
                        f"frame-src {origin}; connect-src {other_port}; "
                        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                    ),
                ),
            )

    with (
        listen("127.0.0.1", OtherPort) as observer,
        listen("127.0.0.1", Manager) as manager_listener,
    ):
        other_port = f"http://{native_name}:{urlsplit(observer).port}"
        manager = f"http://{manager_name}:{urlsplit(manager_listener).port}"
        origin_matrix(port, origin, manager, auth)
        pairing_wire(port, authority, origin, manager, auth)
        gateway_matrix(native, native_name, manager, auth)
        pairing = mint(port, authority, origin, auth)
        before = draft_snapshot(native)
        require(before[2] == {"data": {}}, "Native service was not idle.")
        with chromium(
            browser_binary, loopback_names=(native_name, manager_name)
        ) as browser:
            print("Lab browser:", browser.call("Browser.getVersion")["product"])
            context = browser.call("Target.createBrowserContext")["browserContextId"]
            original_tab, session = browser.target(context)
            try:
                browser.navigate(
                    session,
                    origin + pairing,
                    f"location.href === {json.dumps(origin + '/')}",
                )
                require(
                    browser.evaluate(
                        session,
                        'fetch("/api/info").then(r => r.ok ? r.json() : false)'
                        '.then(info => info?.version === "2.4.1")',
                    ),
                    "The stock pairing did not authenticate the original tab.",
                )
                replay, headers, _ = wire(port, authority, pairing)
                require(
                    replay == 401 and "Set-Cookie" not in headers,
                    "The consumed native pairing link did not refuse replay.",
                )
                # This is explicit same-tab fixture navigation after the stock
                # redirect to '/'; no replacement of the actual native response.
                browser.navigate(
                    session,
                    manager + "/studio",
                    "document.querySelector('#native') !== null",
                )
                observer_context = browser.until(
                    lambda: frame_context(browser, session, native_url),
                    "The stock native session document did not load in the iframe.",
                )

                def frame(expr):
                    return frame_eval(browser, session, observer_context, expr)

                require(
                    frame(
                        "(async()=>{try { parent.document.body; return false; }"
                        'catch(e) { if(e.name !== "SecurityError") return false; }'
                        'const r = await fetch("/api/info");'
                        'return r.ok && (await r.json()).version === "2.4.1"; })()'
                    )
                    and browser.evaluate(
                        session,
                        "document.querySelector('#native').contentDocument === null",
                    )
                    and manager_cookies == [False],
                    "The sibling frame did not authenticate independently of the manager.",
                )
                require(
                    browser.evaluate(
                        session,
                        f"fetch({json.dumps(other_port + '/observe')}, "
                        "{mode:'no-cors',credentials:'include'}).then(r => r.type === 'opaque')",
                    )
                    and cross_port_cookies == [True],
                    "The native cookie was not observed on the separate same-host port.",
                )
                assert_draft(browser, session, observer_context)
                assert_one_tab(browser, context, original_tab)
            finally:
                browser.call(
                    "Target.disposeBrowserContext", {"browserContextId": context}
                )
        require(
            draft_snapshot(native) == before,
            "Native transcript, inbox or activity changed.",
        )


def fixture_arguments(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--chromium", type=Path, required=True)
    parser.add_argument("--opencode", type=Path, required=True)
    return parser.parse_args()


def run_fixture(opencode, browser, probe):
    binary = opencode.resolve(strict=True)
    with binary.open("rb") as source:
        require(
            file_digest(source, "sha256").hexdigest() == _DIGEST,
            "Wrong native binary digest.",
        )
    browser = browser.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="native-same-tab-") as directory:
        root = Path(directory)
        env = private_environment(root / "native")
        overlay = json.loads(env["OPENCODE_CONFIG_CONTENT"])
        overlay["policies"].append(
            {"action": "provider.use", "resource": "*", "effect": "deny"}
        )
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(overlay)
        project = root / "synthetic-project"
        project.mkdir()
        require(
            bounded([binary, "--version"], env, project).strip() == "opencode v2.4.1",
            "Wrong native executable version.",
        )
        previous = Path.cwd()
        os.chdir(project)
        exit_info = {}
        try:
            with (
                patch.dict(os.environ, env, clear=True),
                opencode_v2_io.server(
                    str(binary),
                    startup_deadline=monotonic() + 30,
                    exit_info=exit_info,
                    strict_reap=True,
                ) as native,
            ):
                info = native("GET", "/api/info")
                require(
                    urlsplit(native.endpoint["url"]).hostname == "127.0.0.1"
                    and info["version"] == "2.4.1"
                    and info["pid"] == native.child_pid
                    and native("GET", "/api/credential")["data"] == [],
                    "Unexpected synthetic service identity or credentials.",
                )
                created = native(
                    "POST",
                    "/api/session",
                    {
                        "id": _SESSION,
                        "location": {"directory": str(project)},
                        "title": "Synthetic Same Tab",
                    },
                )
                require(
                    created["data"]["id"] == _SESSION, "Wrong native fixture session."
                )
                probe(browser, native)
        finally:
            os.chdir(previous)
        require(
            exit_info == {"code": 0, "forced": False},
            "Native service did not retire normally.",
        )


def main():
    args = fixture_arguments(__doc__)
    run_fixture(args.opencode, args.chromium, exercise)
    print(
        "PASS: native pairing, isolated same-tab frame, unsent draft and cross-port cookie observation."
    )
    print(
        "No manager grant, production handoff, WebSocket, user browser or Podman acceptance."
    )


if __name__ == "__main__":
    main()
