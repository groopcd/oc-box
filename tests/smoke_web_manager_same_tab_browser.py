"""Synthetic same-tab browser transport probe; no installed launcher or grant.

Runs only a separate lab Chromium process and synthetic loopback servers.
The deployment candidate would use normal navigation in an already open tab.
This probe never opens or provisions a user's browser.
"""

import argparse
import json
from pathlib import Path
import secrets
from urllib.parse import urlsplit

from smoke_web_manager_bootstrap_browser import Handler, chromium, listen, require


_COOKIE = "__Host-ocbox-fixture-native"


def run(binary):
    # Different cookie hosts but a common candidate browser site. Random names
    # model new HTTP origins, not a new browser profile in a product flow.
    label = secrets.token_hex(16) + ".localhost"
    native_name = "native." + label
    manager_name = "manager." + label
    path = "/auth/connect/" + secrets.token_urlsafe(24)
    cookie = f"{_COOKIE}={secrets.token_urlsafe(24)}"
    paired = False
    native_frame_sites = []
    manager_reads = []

    class Native(Handler):
        def do_GET(self):
            nonlocal paired
            if self.headers.get("Host") != urlsplit(native).netloc:
                return self.reply(401)
            if self.path == path and not paired:
                paired = True
                return self.reply(
                    303,
                    headers=(
                        ("Location", manager + "/studio"),
                        (
                            "Set-Cookie",
                            cookie + "; Secure; HttpOnly; SameSite=Strict; Path=/",
                        ),
                    ),
                )
            if self.path != "/chat" or self.headers.get("Cookie") != cookie:
                return self.reply(401)
            if self.headers.get("Sec-Fetch-Dest") != "iframe":
                return self.reply(401)
            native_frame_sites.append(self.headers.get("Sec-Fetch-Site"))
            return self.reply(
                200,
                (
                    '<textarea id="draft"></textarea><script>'
                    "let isolated = false;"
                    'try { parent.document.body; } catch (e) { isolated = e.name === "SecurityError"; }'
                    'document.querySelector("#draft").value = "unsent fixture draft";'
                    f"parent.postMessage({{ isolated }}, {json.dumps(manager)});"
                    "</script>"
                ).encode(),
                headers=(("Content-Security-Policy", "frame-ancestors " + manager),),
            )

    class Manager(Handler):
        def do_GET(self):
            if (
                self.path != "/studio"
                or self.headers.get("Host") != urlsplit(manager).netloc
            ):
                return self.reply(401)
            manager_reads.append(self.headers.get("Cookie") is None)
            return self.reply(
                200,
                (
                    '<button id="toggle">Toggle fixture controls</button>'
                    '<section id="controls" hidden>Fixture only</section>'
                    '<iframe id="native"></iframe><script>'
                    'const frame = document.querySelector("#native");'
                    'const toggle = document.querySelector("#toggle");'
                    'const controls = document.querySelector("#controls");'
                    'toggle.addEventListener("click", () => { controls.hidden = !controls.hidden; });'
                    'window.addEventListener("message", (event) => {'
                    f"if (event.origin === {json.dumps(native)} && "
                    "event.source === frame.contentWindow && event.data?.isolated === true) {"
                    'document.body.dataset.frame = "isolated";'
                    "}});"
                    f"frame.src = {json.dumps(native + '/chat')};"
                    "</script>"
                ).encode(),
            )

    with (
        listen("127.0.0.1", Native) as native_listener,
        listen("127.0.0.1", Manager) as manager_listener,
    ):
        native = f"http://{native_name}:{urlsplit(native_listener).port}"
        manager = f"http://{manager_name}:{urlsplit(manager_listener).port}"
        with chromium(binary, loopback_names=(native_name, manager_name)) as browser:
            context = browser.call("Target.createBrowserContext")["browserContextId"]
            original_tab, session = browser.target(context)
            browser.navigate(
                session,
                native + path,
                f"location.href === {json.dumps(manager + '/studio')} && "
                'document.body?.dataset.frame === "isolated"',
            )
            require(
                paired
                and manager_reads == [True]
                and native_frame_sites == ["same-site"],
                "The browser did not isolate cookie hosts while keeping the iframe same-site.",
            )
            require(
                browser.evaluate(
                    session,
                    """(() => {
                    const frame = document.querySelector("#native");
                    const windowBefore = frame.contentWindow;
                    const toggle = document.querySelector("#toggle");
                    const controls = document.querySelector("#controls");
                    if (frame.contentDocument !== null || !controls.hidden) return false;
                    toggle.click();
                    if (controls.hidden) return false;
                    toggle.click();
                    return controls.hidden && frame === document.querySelector("#native")
                      && frame.contentWindow === windowBefore;
                    })()""",
                ),
                "Toggling the fixture controls changed the iframe or crossed its origin.",
            )
            require(
                native_frame_sites == ["same-site"], "The fixture reloaded the chat."
            )
            tabs = {
                target["targetId"]
                for target in browser.call("Target.getTargets")["targetInfos"]
                if target.get("type") == "page"
                and target.get("browserContextId") == context
            }
            require(tabs == {original_tab}, "The fixture opened another page.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, required=True)
    run(parser.parse_args().chromium.resolve(strict=True))
    print(
        "Same-tab sibling-loopback cookies and frame isolation passed (synthetic only)."
    )


if __name__ == "__main__":
    main()
