"""Integrated terminal panel/window lab; artificial loopback only.

    PYTHONPATH=src python3 -B tests/smoke_web_manager_terminal_window.py \
      --chromium /path/to/real/chrome

Uses the existing private CDP pipe, fresh synthetic profile, default popup and
origin policy, and no credentials, native process, or real manager routes.
"""

import argparse
from pathlib import Path

from smoke_web_manager_bootstrap_browser import Handler, chromium, listen


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "src/oc_box"
PAGE = b"""<!doctype html><meta charset="utf-8"><title>Terminal window lab</title>
<div id="panel"></div>
<textarea id="draft">original draft</textarea>
<iframe id="inert" srcdoc="&lt;title&gt;Inert sibling&lt;/title&gt;"></iframe>
<script type="module" src="/fixture.mjs"></script>"""
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "frame-src about:; base-uri 'none'; form-action 'none'"
)
ASSETS = {
    "/fixture.mjs": ROOT / "tests/web_manager_terminal_window_fixture.mjs",
    **{
        "/" + name: RUNTIME / name
        for name in (
            "web_manager_terminal_handoff.mjs",
            "web_manager_terminal_panel.mjs",
            "web_manager_terminal_viewport.mjs",
            "web_manager_terminal_window.mjs",
        )
    },
}


class Fixture(Handler):
    def do_GET(self):
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return self.reply(403)
        if self.path in ASSETS:
            return self.reply(
                200,
                ASSETS[self.path].read_bytes(),
                mime="text/javascript; charset=utf-8",
            )
        if self.path in ("/", "/blocked"):
            policy = CSP + (
                "; sandbox allow-scripts allow-same-origin"
                if self.path == "/blocked"
                else ""
            )
            return self.reply(200, PAGE, headers=(("Content-Security-Policy", policy),))
        if self.path in ("/replacement", "/sever"):
            headers = (("Content-Security-Policy", "default-src 'none'"),)
            if self.path == "/sever":
                headers += (("Cross-Origin-Opener-Policy", "same-origin"),)
            return self.reply(
                200,
                b'<title>Replacement lab document</title><div tabindex="0">Replacement input</div>',
                headers=headers,
            )
        return self.reply(404)


def click(browser, session, selector):
    browser.call("Page.bringToFront", session=session)
    point = browser.evaluate(
        session,
        f"""(() => {{
          const node = document.querySelector({selector!r});
          node?.scrollIntoView({{block: "nearest"}});
          const r = node?.getBoundingClientRect();
          return r?.width && r?.height ? [r.x + r.width / 2, r.y + r.height / 2] : null;
        }})()""",
    )
    assert point is not None, "Expected visible fixture control."
    for action in ("mousePressed", "mouseReleased"):
        browser.call(
            "Input.dispatchMouseEvent",
            {
                "type": action,
                "button": "left",
                "clickCount": 1,
                "x": point[0],
                "y": point[1],
            },
            session=session,
        )


def key(browser, session, value):
    code = "Key" + value.upper() if len(value) == 1 else value
    for kind in ("keyDown", "keyUp"):
        browser.call(
            "Input.dispatchKeyEvent",
            {"type": kind, "key": value, "code": code},
            session=session,
        )


def targets(browser, context):
    return {
        info["targetId"]
        for info in browser.call("Target.getTargets")["targetInfos"]
        if info.get("browserContextId") == context and info["type"] == "page"
    }


def state(browser, session, value):
    browser.until(
        lambda: browser.evaluate(session, "fixture.state()") == value,
        "Expected terminal window state: " + value,
    )


def opened(browser, context, manager_id, manager, origin):
    click(browser, manager, "#open")
    state(browser, manager, "window")
    child_targets = targets(browser, context) - {manager_id}
    assert len(child_targets) == 1, "A click must open exactly one child."
    child_id = child_targets.pop()
    child = browser.attach(child_id)
    assert browser.evaluate(child, "location.href") == "about:blank"
    assert browser.evaluate(child, "window.origin") == origin
    assert browser.evaluate(child, "window.opener === null")
    assert browser.evaluate(
        child,
        "!window.fixture && !document.querySelector('script, iframe, a, form, textarea')",
    )
    facts = browser.evaluate(manager, "fixture.facts()")
    assert facts["opens"] == 1 and facts["child"] and not facts["dock"]
    assert browser.evaluate(manager, "fixture.pinSurface()")
    return child_id, child


def pending_resize(browser, manager):
    return browser.until(
        lambda: browser.evaluate(
            manager, "fixture.facts().pending && fixture.facts().updates.at(-1)"
        ),
        "Expected geometry did not reach the synthetic resize sink.",
    )


def projection(browser, manager, child):
    update = pending_resize(browser, manager)
    metrics = browser.evaluate(
        child,
        """(() => {
          const ruler = document.querySelector('span[aria-hidden="true"]');
          const slot = document.querySelector('body > div:nth-child(2)');
          const cell = ruler.getBoundingClientRect(), size = slot.getBoundingClientRect();
          return [Math.floor(size.width / (cell.width / 16)), Math.floor(size.height / cell.height)];
        })()""",
    )
    assert metrics == [update["columns"], update["rows"]], (
        "Projected resize did not fit the real layout."
    )
    assert browser.evaluate(
        child, "document.querySelector('.workspace-manager-terminal-viewport').hidden"
    )
    return update


GRIP = '[aria-label="Resize terminal"]'


def dock_sizing(browser, manager):
    # A real captured pointer drag uses the displayed CSS cell dimensions.
    x, y, dx, dy = browser.evaluate(
        manager,
        """(() => {
          const grip = document.querySelector('[aria-label="Resize terminal"]');
          grip.scrollIntoView({block: "center"});
          const box = grip.getBoundingClientRect();
          const line = document.querySelector('.workspace-manager-terminal-line').getBoundingClientRect();
          return [box.x + box.width / 2, box.y + box.height / 2, line.width / 40, line.height];
        })()""",
    )
    for action, button, buttons, left, top in (
        ("mousePressed", "left", 1, x, y),
        ("mouseMoved", "left", 1, x + dx, y + dy),
    ):
        browser.call(
            "Input.dispatchMouseEvent",
            {
                "type": action,
                "button": button,
                "buttons": buttons,
                "clickCount": 1,
                "x": left,
                "y": top,
            },
            session=manager,
        )
    browser.until(
        lambda: (
            browser.evaluate(
                manager,
                "document.querySelector('.workspace-manager-terminal-resize-preview').textContent",
            )
            == "82 × 25"
        ),
        "Expected captured pointer resize preview.",
    )
    assert browser.evaluate(manager, "fixture.facts().updates.length") == 0
    browser.call(
        "Input.dispatchMouseEvent",
        {
            "type": "mouseReleased",
            "button": "left",
            "buttons": 0,
            "clickCount": 1,
            "x": x + dx,
            "y": y + dy,
        },
        session=manager,
    )
    assert pending_resize(browser, manager) == {
        "kind": "resize",
        "columns": 82,
        "rows": 25,
        "revision": 1,
    }
    assert browser.evaluate(manager, "document.querySelector('#open').disabled")
    assert browser.evaluate(manager, "fixture.project()")

    browser.evaluate(manager, f"document.querySelector({GRIP!r}).focus()")
    key(browser, manager, "ArrowRight")
    assert pending_resize(browser, manager) == {
        "kind": "resize",
        "columns": 83,
        "rows": 25,
        "revision": 2,
    }
    assert browser.evaluate(manager, "fixture.project()")

    click(browser, manager, "#panel summary")
    browser.evaluate(
        manager,
        """document.querySelectorAll('#panel input[type=number]')[0].value = '79';
        document.querySelectorAll('#panel input[type=number]')[1].value = '22';""",
    )
    click(browser, manager, "#panel details button")
    assert pending_resize(browser, manager) == {
        "kind": "resize",
        "columns": 79,
        "rows": 22,
        "revision": 3,
    }
    assert browser.evaluate(manager, "fixture.project()")


def controlled_return(browser, context, manager_id, manager, origin):
    browser.evaluate(
        manager,
        """document.querySelector('#open').click();
        document.querySelector('#open').dispatchEvent(new MouseEvent('click', {bubbles:true}));""",
    )
    assert targets(browser, context) == {manager_id}
    assert browser.evaluate(manager, "fixture.facts().opens") == 0
    dock_sizing(browser, manager)
    child_id, child = opened(browser, context, manager_id, manager, origin)
    first = projection(browser, manager, child)
    assert first["revision"] == 4
    assert browser.evaluate(
        manager, f"document.querySelector({GRIP!r}).parentElement.hidden"
    )
    click(browser, child, '[tabindex="0"]')
    key(browser, child, "a")  # Ack without the projected geometry is insufficient.
    assert browser.evaluate(manager, "fixture.facts().updates.length") == 4
    assert browser.evaluate(manager, "fixture.project()")
    key(browser, child, "b")
    assert browser.evaluate(manager, "fixture.facts().updates.at(-1)") == {
        "kind": "input",
        "text": "b",
    }

    window = browser.call("Browser.getWindowForTarget", {"targetId": child_id})
    assert (
        window["windowId"]
        != browser.call("Browser.getWindowForTarget", {"targetId": manager_id})[
            "windowId"
        ]
    ), "The terminal child was not a separate Chromium window."
    browser.call(
        "Browser.setWindowBounds",
        {"windowId": window["windowId"], "bounds": {"width": 660, "height": 400}},
    )
    second = projection(browser, manager, child)
    assert second["revision"] == first["revision"] + 1
    assert (second["columns"], second["rows"]) != (first["columns"], first["rows"])
    browser.evaluate(child, "document.querySelector('button').click()")
    assert browser.evaluate(manager, "fixture.state()") == "window"
    click(browser, child, "button")  # Return while a worker resize is still unsettled.
    state(browser, manager, "dock")
    browser.until(
        lambda: targets(browser, context) == {manager_id},
        "Exact returned child did not close.",
    )
    assert browser.evaluate(
        manager, "document.querySelector('#input').parentElement.hidden"
    )
    key(browser, manager, "c")
    assert browser.evaluate(manager, "fixture.facts().updates.at(-1).kind") == "resize"
    assert browser.evaluate(manager, "fixture.project()")
    click(browser, manager, "#input")
    key(browser, manager, "d")
    facts = browser.evaluate(manager, "fixture.facts()")
    assert (
        facts["dock"]
        and facts["closed"]
        and facts["sibling"]
        and facts["draft"] == "original draft"
    )
    assert [
        item.get("text") for item in facts["updates"] if item["kind"] == "input"
    ] == ["b", "d"]
    assert (
        browser.evaluate(manager, "document.querySelector('#dock').textContent")
        == "<literal>"
    )
    browser.evaluate(manager, f"document.querySelector({GRIP!r}).focus()")
    key(browser, manager, "ArrowLeft")
    assert pending_resize(browser, manager) == {
        "kind": "resize",
        "columns": second["columns"] - 1,
        "rows": second["rows"],
        "revision": second["revision"] + 1,
    }
    assert browser.evaluate(manager, "fixture.project()")
    assert (facts["attaches"], facts["detaches"]) == (1, 0)


def detach_from_popup(browser, context, manager_id, manager, origin):
    _, child = opened(browser, context, manager_id, manager, origin)
    projection(browser, manager, child)
    click(browser, manager, "#detach")
    browser.until(
        lambda: targets(browser, context) == {manager_id},
        "Explicit detach did not remove the exact child surface.",
    )
    facts = browser.evaluate(manager, "fixture.facts()")
    assert (facts["attaches"], facts["detaches"]) == (1, 1)
    assert facts["cleared"] and facts["pendingAborted"] and not facts["workerAborted"]
    assert browser.evaluate(
        manager, "fixture.notices()[0].startsWith('Requesting local retirement.')"
    )
    browser.evaluate(manager, "fixture.settleDetach(false)")
    browser.until(
        lambda: browser.evaluate(
            manager,
            "fixture.notices()[0].includes('Local retirement was not verified')",
        ),
        "Unknown retirement was not reported.",
    )
    click(browser, manager, "#attach")
    assert browser.evaluate(manager, "fixture.facts().attaches") == 1


def blocked(browser, context, manager_id, manager, _origin):
    click(browser, manager, "#open")
    state(browser, manager, "blocked")
    assert targets(browser, context) == {manager_id}
    click(browser, manager, "#input")
    key(browser, manager, "a")
    facts = browser.evaluate(manager, "fixture.facts()")
    assert facts["dock"] and facts["opens"] == 1 and facts["closed"] is None
    assert facts["updates"] == [{"kind": "input", "text": "a"}]


def original_input_listeners(browser, manager):
    node = browser.call(
        "Runtime.evaluate", {"expression": "fixture.originalInput()"}, session=manager
    )["result"]["objectId"]
    try:
        return {
            entry["type"]
            for entry in browser.call(
                "DOMDebugger.getEventListeners",
                {"objectId": node, "pierce": True},
                session=manager,
            )["listeners"]
        }
    finally:
        browser.call("Runtime.releaseObject", {"objectId": node}, session=manager)


def departure(browser, context, manager_id, manager, origin, mode):
    child_id, child = opened(browser, context, manager_id, manager, origin)
    resize = projection(browser, manager, child)
    assert {"keydown", "beforeinput"} <= original_input_listeners(browser, manager)
    redock = mode in ("close", "replacement", "sever")
    if mode == "close":
        browser.call("Target.closeTarget", {"targetId": child_id})
    elif mode == "slot":
        browser.evaluate(
            child,
            """(() => {
              const slot = document.querySelector('body > div:nth-child(2)');
              slot.replaceWith(slot.cloneNode(false));
            })()""",
        )
    elif mode == "owner":
        browser.evaluate(manager, "fixture.loseManager()")
    else:
        browser.navigate(
            child, origin + "/" + mode, "document.title === 'Replacement lab document'"
        )
    state(browser, manager, "dock-surface-retired" if redock else "window-unverified")
    facts = browser.evaluate(manager, "fixture.facts()")
    assert not facts["child"] and facts["originalEmpty"]
    assert facts["dock"] is redock and facts["cleared"] is not redock
    assert facts["pendingAborted"] is not redock
    assert not original_input_listeners(browser, manager) & {"keydown", "beforeinput"}
    if mode == "close":
        browser.until(
            lambda: targets(browser, context) == {manager_id},
            "Browser close did not retire the lab child.",
        )
    else:
        assert child_id in targets(browser, context), (
            "Replacement was incorrectly closed."
        )
        assert browser.evaluate(child, "document.title") == (
            "Studio session terminal"
            if mode in ("slot", "owner")
            else "Replacement lab document"
        )
        assert browser.evaluate(
            child,
            "!window.fixture && !document.querySelector('.workspace-manager-terminal-viewport')",
        )
        if redock:
            click(browser, child, '[tabindex="0"]')
            key(
                browser, child, "r"
            )  # Native input in the replacement has no terminal authority.
    # COOP can leave a live page while the original WindowProxy reports
    # closed, just like genuine close. Retirement is independent of that flag.
    expected_closed = mode in ("close", "sever")
    browser.until(
        lambda: browser.evaluate(manager, "fixture.facts().closed") is expected_closed,
        "Expected original proxy closure observation was not reproduced.",
    )
    assert browser.evaluate(
        manager, "document.querySelector('#input')?.parentElement.hidden !== false"
    )
    key(browser, manager, "z")
    assert browser.evaluate(manager, "fixture.facts().updates") == [resize]
    assert browser.evaluate(manager, "fixture.project()") is redock
    if redock:
        click(browser, manager, "#input")
        key(browser, manager, "y")
    click(browser, manager, "#open")
    facts = browser.evaluate(manager, "fixture.facts()")
    assert (
        facts["opens"] == 1 and facts["sibling"] and facts["draft"] == "original draft"
    )
    assert facts["updates"] == (
        [resize, {"kind": "input", "text": "y"}] if redock else [resize]
    )


def run(binary):
    with listen("127.0.0.1", Fixture) as origin, chromium(binary) as browser:
        version = browser.call("Browser.getVersion")["product"]
        for case in (
            "return",
            "detach",
            "blocked",
            "replacement",
            "slot",
            "owner",
            "close",
            "sever",
        ):
            context = browser.call("Target.createBrowserContext")["browserContextId"]
            try:
                manager_id, manager = browser.target(context)
                browser.navigate(
                    manager,
                    origin + ("/blocked" if case == "blocked" else "/"),
                    "!!window.fixture",
                )
                assert targets(browser, context) == {manager_id}
                assert browser.evaluate(
                    manager,
                    "fixture.facts().attaches === 0 && document.querySelector('#open').disabled",
                )
                click(browser, manager, "#attach")
                assert browser.evaluate(manager, "fixture.admit()")
                if case == "return":
                    controlled_return(browser, context, manager_id, manager, origin)
                elif case == "detach":
                    detach_from_popup(browser, context, manager_id, manager, origin)
                elif case == "blocked":
                    blocked(browser, context, manager_id, manager, origin)
                else:
                    departure(browser, context, manager_id, manager, origin, case)
            finally:
                browser.call(
                    "Target.disposeBrowserContext", {"browserContextId": context}
                )
            print(f"{case}: PASS")
    print(f"{version}: synthetic terminal window lab only")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, required=True)
    run(parser.parse_args().chromium.resolve(strict=True))
