"""Verify the private managed one-use gateway with a real browser and native 2.4.1.

Run non-root in a disposable, loopback-only network namespace. The native
process, browser, wire, original listener and relay pipes are real. Outer
container inspect/exec and the one-turn, no-tool provider are synthetic.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from traceback import extract_tb
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from oc_box import (
    opencode_v2_io,
    web_guest_duplex_exec,
    web_studio_guest,
    web_studio_guest_gateway,
    web_studio_guest_http,
    web_studio_guest_ingress,
    web_studio_send,
)
from named_browser_send_fixture import Provider, REPLY_TEXT, SEND_TEXT
from smoke_named_pake_browser import browser_home, launch, loopback_namespace
from smoke_session_sync_v2 import FixtureFailure, require, seed
from smoke_web_studio_guest_owner import _NATIVE_SHA, digest, exercise


_SESSION = "ses_managed_guest_fixture"
_TITLE = "One-use Gateway fixture"
_OTHER = "ses_managed_guest_other"
_OTHER_TITLE = "Other synthetic conversation"


def verify(owner, project, browser, *, lose_receipt):
    original_exec = subprocess.Popen
    phase = "native-setup"
    navigation = []
    setup = opencode_v2_io.endpoint_request(owner.connection)

    def safe_seed(method, path, value):
        require(
            method == "POST" and path == "/api/experimental/session/import",
            "Unexpected native fixture setup call.",
        )
        value["info"]["permissions"] = [
            {"action": "tool.use", "resource": "*", "effect": "deny"}
        ]
        return setup(method, path, value)

    seed(safe_seed, _SESSION, project, title=_TITLE)
    if lose_receipt:
        seed(safe_seed, _OTHER, project, title=_OTHER_TITLE)
    container_id = owner._guest_proof.current().container_id
    spawned = []
    acknowledgments = []
    dropped = []

    def observe_ack(value, ident, text):
        require(
            not acknowledgments and ident == _SESSION and text == SEND_TEXT,
            "The gateway did not make exactly the expected native Send.",
        )
        original_ack(value, ident, text)
        acknowledgments.append(value["data"]["id"])

    def observe_reply(handler, worker, deadline, status, mime, body, **kwargs):
        # Drop delivery at the private gateway's response boundary, never
        # substitute the native request or acknowledgement.
        if lose_receipt and status == 200 and body == b'{"status":"queued"}':
            dropped.append("send")
            raise OSError("Synthetic loss before browser delivery.")
        if (
            lose_receipt
            and status == 200
            and not dropped
            and body.startswith(b'{"sessionID":"ses_managed_guest_fixture",')
        ):
            # A browser may retry an idempotent GET on a closed socket. Deliver
            # an explicit failed read so both engines exercise the same gate.
            dropped.append("initial-read")
            return original_reply(
                handler,
                worker,
                deadline,
                503,
                mime,
                b'{"status":"unavailable"}',
                **kwargs,
            )
        return original_reply(handler, worker, deadline, status, mime, body, **kwargs)

    original_ack = web_studio_send._acknowledged
    original_reply = web_studio_guest_http._GuestStudioHttp._reply

    def substitute(command, **kw):
        require(
            command[:14]
            == [
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/",
                container_id,
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
            ]
            and "OPENCODE_PASSWORD" not in kw["env"]
            and "OPENCODE_CONFIG_CONTENT" not in kw["env"]
            and SEND_TEXT not in " ".join(command),
            "Unexpected private relay command.",
        )
        peer = original_exec([sys.executable, *command[10:]], **kw)
        spawned.append(peer)
        return peer

    class OuterExec:
        Popen = staticmethod(substitute)

        def __getattr__(self, name):
            return getattr(subprocess, name)

    result = False
    gateway = web_studio_guest_gateway._ManagedGateway(owner._guest_proof, studio=True)
    try:
        with (
            patch.object(web_guest_duplex_exec, "subprocess", OuterExec()),
            patch.object(web_studio_send, "_acknowledged", observe_ack),
            patch.object(
                web_studio_guest_http._GuestStudioHttp, "_reply", observe_reply
            ),
        ):
            phase = "gateway"
            require(gateway.start(), "Private owning Gateway could not start.")
            link = setup("POST", "/api/pair")["code"]
            require(
                re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", link),
                "Native pairing code was invalid.",
            )
            origin = gateway.url
            pair_url = origin + "/auth/connect/" + link
            with browser.new_context(service_workers="block") as context:
                context.set_default_timeout(10000)
                page = context.new_page()
                errors = []
                calls = []
                page.on("pageerror", lambda _: errors.append(True))
                read_path = (
                    web_studio_guest_ingress.CONVERSATION + "?session=" + _SESSION
                )

                def observe_request(request):
                    if request.url in (
                        origin + read_path,
                        origin + web_studio_guest_ingress.SEND,
                    ):
                        calls.append(request.method)

                page.on("request", observe_request)

                def classified(url):
                    if url == pair_url:
                        return "pair"
                    if url == origin + web_studio_guest.PAGE_PATH:
                        return "document"
                    if url == origin + web_studio_guest.CONFIRM_PATH:
                        return "confirm"
                    if url == origin + read_path:
                        return "transcript"
                    if url == origin + web_studio_guest_ingress.SEND:
                        return "send"
                    if url.startswith(origin + "/oc-box/studio/"):
                        return "studio"
                    return "other"

                def network_failure(request):
                    code = request.failure
                    if (
                        type(code) is not str
                        or re.fullmatch(
                            r"(?:net::ERR_[A-Z_]{1,48}|NS_ERROR_[A-Z_]{1,48}|NS_BINDING_ABORTED)",
                            code,
                        )
                        is None
                    ):
                        code = "failure"
                    if len(navigation) < 20:
                        navigation.append((classified(request.url), code))

                def network_reply(reply):
                    if len(navigation) < 20:
                        navigation.append((classified(reply.url), reply.status))

                page.on("requestfailed", network_failure)
                page.on("response", network_reply)
                phase = "native-pairing"
                response = page.goto(pair_url, wait_until="load")
                require(
                    response.status == 200
                    and page.url == origin + web_studio_guest.PAGE_PATH
                    and not page.locator("iframe").count(),
                    "Native pairing did not open the first-party document.",
                )
                phase = "guest-confirmation"
                confirm = page.get_by_role(
                    "button", name="Confirm this browser", exact=True
                )
                with page.expect_response(
                    lambda reply: reply.url == origin + web_studio_guest.CONFIRM_PATH
                ) as proof:
                    confirm.click()
                require(
                    proof.value.status == 200,
                    "The original native cookie did not confirm.",
                )
                phase = "catalog-selection-transcript"
                session = page.get_by_role("tab", name=_TITLE, exact=True)
                session.click()
                center = page.locator("#workspace-studio-center")
                field = center.get_by_role("textbox", name="Message", exact=True)
                send = center.get_by_role("button", name="Send", exact=True)
                refresh = page.get_by_role(
                    "button", name="Refresh transcript", exact=True
                )
                refresh_status = page.locator(".workspace-chat-head").get_by_role(
                    "status"
                )
                send_status = center.locator(".composition-status")
                if lose_receipt:
                    expect(
                        center.get_by_text("Read-only transcript unavailable.")
                    ).to_be_visible()
                    expect(field).to_have_count(0)
                    refresh.evaluate("button => button.click()")
                    require(
                        calls == ["GET"], "A synthetic click refreshed the transcript."
                    )
                    refresh.click()
                    expect(refresh_status).to_have_text("Transcript refreshed.")
                expect(
                    center.get_by_text("SYNTHETIC_" + _SESSION, exact=True)
                ).to_be_visible(timeout=10000)
                phase = "send"
                field.fill(SEND_TEXT)
                if lose_receipt:
                    send.click()
                    expect(send_status).to_contain_text(
                        "The message may already be queued."
                    )
                    expect(field).to_have_value(SEND_TEXT)
                    expect(send).to_be_disabled()
                    require(
                        calls == ["GET", "GET", "POST"],
                        "A missing receipt triggered a replay or unattended refresh.",
                    )
                else:
                    with page.expect_response(
                        lambda reply: (
                            reply.url == origin + web_studio_guest_ingress.SEND
                        )
                    ) as sent:
                        send.click()
                    require(
                        sent.value.status == 200
                        and sent.value.json() == {"status": "queued"},
                        "The native queue receipt could not be verified.",
                    )
                    expect(send_status).to_contain_text("Execution is not confirmed.")
                    expect(field).to_have_value("")
                phase = "retained-conversation"
                if lose_receipt:
                    setup(
                        "POST",
                        "/api/experimental/session/" + _SESSION + "/wait",
                        deadline=monotonic() + 8,
                    )
                    field.fill("A new draft must survive Refresh.")
                    field.evaluate("editor => { window.fixtureDraft = editor; }")
                    refresh.click()
                    expect(refresh_status).to_have_text("Transcript refreshed.")
                    expect(field).to_have_value("A new draft must survive Refresh.")
                    require(
                        field.evaluate("editor => editor === window.fixtureDraft"),
                        "Explicit Refresh replaced the draft editor.",
                    )
                    expect(send_status).to_contain_text(
                        "The message may already be queued."
                    )
                expect(center.get_by_text(REPLY_TEXT, exact=True)).to_be_visible(
                    timeout=10000
                )
                expect(center.get_by_text(SEND_TEXT, exact=True)).to_have_count(1)
                if lose_receipt:
                    phase = "uncertainty-after-away-back"
                    page.get_by_role("tab", name=_OTHER_TITLE, exact=True).click()
                    expect(
                        center.get_by_text("SYNTHETIC_" + _OTHER, exact=True)
                    ).to_be_visible()
                    expect(center.get_by_text(SEND_TEXT, exact=True)).to_have_count(0)
                    field.fill("Another unsent draft.")
                    expect(send).to_be_enabled()
                    session.click()
                    expect(center.get_by_text(REPLY_TEXT, exact=True)).to_be_visible()
                    expect(field).to_have_value("")
                    field.fill(SEND_TEXT)
                    expect(send).to_be_disabled()
                    expect(send_status).to_contain_text(
                        "The message may already be queued."
                    )
                    require(
                        calls == ["GET", "GET", "POST", "GET", "GET"]
                        and dropped == ["initial-read", "send"],
                        "The uncertain Send was replayed or the refreshed transcript was not scoped.",
                    )
                    phase = "native-cookie-loss"
                    context.clear_cookies()
                    with page.expect_request(
                        lambda request: request.url == origin + read_path
                    ) as stale:
                        refresh.click()
                    require(
                        "cookie" not in stale.value.all_headers(),
                        "The fixture still sent a native cookie after removal.",
                    )
                    expect(refresh_status).to_have_text(
                        "Refresh unconfirmed; showing the previous transcript."
                    )
                    expect(field).to_have_value(SEND_TEXT)
                    expect(send).to_be_disabled()
                phase = "verify-native-history"
                messages = setup(
                    "GET",
                    "/api/experimental/session/" + _SESSION + "/export",
                    deadline=monotonic() + 5,
                    max_body=65536,
                )["data"]["messages"]
                users = [row for row in messages if row["type"] == "user"]
                assistants = [row for row in messages if row["type"] == "assistant"]
                require(
                    len(acknowledgments) == 1
                    and [row["text"] for row in users]
                    == ["SYNTHETIC_" + _SESSION, SEND_TEXT]
                    and users[-1]["id"] == acknowledgments[0]
                    and len(assistants) == 1
                    and [
                        (part["type"], part.get("text"))
                        for part in assistants[0]["content"]
                    ]
                    == [("text", REPLY_TEXT)]
                    and not any(row["type"] == "shell" for row in messages)
                    and calls.count("POST") == 1,
                    "Native history did not retain exactly one acknowledged text-only Send and reply.",
                )
                require(not errors, "The first-party browser script failed.")
                phase = "pairing-replay"
                replay = page.request.get(pair_url, max_redirects=0)
                require(
                    replay.status == 401, "Native one-use link replay was not refused."
                )
            phase = "drain"
            require(
                gateway.drain(),
                "Private browser worker or owner drain was not verified.",
            )
            require(
                spawned
                and all(peer.returncode == 0 for peer in spawned)
                and owner.child.poll() is None,
                "Not all exact relays retired before release to the fixture owner.",
            )
            result = True
    except FixtureFailure:
        raise
    except Exception as error:
        fixture_line = next(
            (
                frame.lineno
                for frame in reversed(extract_tb(error.__traceback__))
                if frame.name == "verify" and frame.filename == __file__
            ),
            None,
        )
        require(
            False,
            f"Private managed browser fixture refused during {phase} ({type(error).__name__}; "
            f"fixture line={fixture_line}; relays={len(spawned)}; fixed network categories={navigation}).",
        )
    finally:
        if not result and not gateway.drain():
            print(
                "Private managed browser fixture retirement was not verified.",
                file=sys.stderr,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", type=Path, required=True)
    engines = parser.add_mutually_exclusive_group(required=True)
    engines.add_argument("--chromium", type=Path)
    engines.add_argument("--firefox", type=Path)
    args = parser.parse_args()
    try:
        loopback_namespace()
        binary = args.opencode.resolve(strict=True)
        require(digest(binary) == _NATIVE_SHA, "Unexpected native artifact.")
        executable = (args.chromium or args.firefox).resolve(strict=True)
        with TemporaryDirectory(prefix="ocb-studio-managed-gateway-") as directory:
            root = Path(directory)
            home = browser_home(root, "browser")
            with sync_playwright() as pw:
                if args.chromium:
                    browser = launch(pw, executable, home, ("127.0.0.1",))
                    engine = "Chromium"
                else:
                    browser = pw.firefox.launch(
                        executable_path=executable,
                        timeout=10_000,
                        env={
                            "HOME": str(home),
                            "TMPDIR": str(home),
                            "PATH": "/usr/bin:/bin",
                            "LC_ALL": "C.UTF-8",
                            "XDG_CONFIG_HOME": str(home / ".config"),
                            "XDG_CACHE_HOME": str(home / ".cache"),
                        },
                        firefox_user_prefs={"network.proxy.type": 0},
                    )
                    engine = "Firefox"
                browser_version = browser.version
                try:
                    for lose_receipt in (False, True):
                        case = root / (
                            "missing-receipt" if lose_receipt else "acknowledged"
                        )
                        case.mkdir(mode=0o700)
                        with Provider(_SESSION).serving() as provider:
                            exercise(
                                case,
                                binary,
                                configure=provider.config,
                                test_gateway=lambda owner, project: verify(
                                    owner, project, browser, lose_receipt=lose_receipt
                                ),
                            )
                finally:
                    browser.close()
    except Exception as error:
        print(
            str(error)
            if type(error) is FixtureFailure
            else f"Private managed gateway fixture refused ({type(error).__name__}).",
            file=sys.stderr,
        )
        return 1
    print(
        f"PASS private {engine} {browser_version} and OpenCode 2.4.1: acknowledged and lost-receipt Sends, "
        "explicit refresh, draft and selection fences, native cookie refusal, and exact drain."
    )
    print(
        "Synthetic outer container inspect/exec and provider; no installed or Podman acceptance."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
