"""Use the retained Firefox 159.0 artifact with the synthetic terminal panel.

Run inside a disposable loopback-only network namespace, with the matching
Playwright package pre-cached. No preferences, native binary or user profile.
"""

import argparse
from importlib.metadata import version
from pathlib import Path

from smoke_web_manager_bootstrap_browser import listen, require
from smoke_web_manager_tab_firefox import FirefoxPage, checked_firefox, firefox_lab
from smoke_web_manager_terminal_window import Fixture, GRIP


WAIT_MS = 8_000


def state(manager, expected):
    manager.until(
        lambda: manager.evaluate("fixture.state()") == expected,
        "Expected terminal window state: " + expected,
    )


def pending_resize(manager):
    return manager.until(
        lambda: manager.evaluate(
            "fixture.facts().pending && fixture.facts().updates.at(-1)"
        ),
        "Expected a resize on the original synthetic transport.",
    )


def project(manager):
    require(manager.evaluate("fixture.project()"), "Projected geometry was refused.")


def dock_sizing(manager):
    page = manager.page
    grip = page.locator(GRIP)
    grip.scroll_into_view_if_needed()
    box = grip.bounding_box()
    require(box is not None, "Dock grip was not visible.")
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    dx, dy = manager.evaluate(
        """(() => {
          const line = document.querySelector('.workspace-manager-terminal-line').getBoundingClientRect();
          return [line.width / 40, line.height];
        })()"""
    )
    page.mouse.move(x, y)
    page.mouse.down()
    try:
        page.mouse.move(x + dx, y + dy, steps=3)
        manager.until(
            lambda: (
                page.locator(
                    ".workspace-manager-terminal-resize-preview"
                ).text_content()
                == "82 × 25"
            ),
            "Trusted captured drag did not preview the expected cell size.",
        )
        require(
            manager.evaluate("fixture.facts().updates.length === 0"),
            "Dock drag sent before release.",
        )
    finally:
        page.mouse.up()
    require(
        pending_resize(manager)
        == {"kind": "resize", "columns": 82, "rows": 25, "revision": 1},
        "Dock drag did not send one resize at its matching release.",
    )
    require(
        page.locator("#open").is_disabled(),
        "The popup action was enabled during resize.",
    )
    project(manager)

    grip.focus()
    page.keyboard.press("ArrowRight")
    require(
        pending_resize(manager)
        == {"kind": "resize", "columns": 83, "rows": 25, "revision": 2},
        "The focused dock arrow did not use the next host revision.",
    )
    project(manager)

    page.locator("#panel summary").click()
    fields = page.locator("#panel input[type=number]")
    fields.nth(0).fill("79")
    fields.nth(1).fill("22")
    page.locator("#panel details button").click()
    require(
        pending_resize(manager)
        == {"kind": "resize", "columns": 79, "rows": 22, "revision": 3},
        "Exact dock sizing did not use the next host revision.",
    )
    project(manager)


def open_popup(manager, origin):
    page = manager.page
    manager.evaluate(
        """document.querySelector('#open').click();
        document.querySelector('#open').dispatchEvent(new MouseEvent('click', {bubbles:true}));"""
    )
    manager.check_one_tab()
    require(
        manager.evaluate("fixture.facts().opens === 0"),
        "An untrusted click reached window.open.",
    )
    with page.expect_popup(timeout=WAIT_MS) as opened:
        page.locator("#open").click()
    popup = opened.value
    state(manager, "window")
    require(
        set(manager.context.pages) == {page, popup},
        "Expected exactly one terminal popup.",
    )
    require(
        popup.evaluate(
            """origin => location.href === 'about:blank' && window.origin === origin &&
              window.opener === null && !window.fixture &&
              !document.querySelector('script, iframe, a, form, textarea')""",
            origin,
        ),
        "The terminal popup was not the pinned inert same-origin document.",
    )
    facts = manager.evaluate("fixture.facts()")
    require(
        facts["opens"] == 1 and facts["child"] and not facts["dock"],
        "The viewport was not uniquely adopted.",
    )
    require(
        manager.evaluate("fixture.pinSurface()"),
        "The original terminal surface was not pinned.",
    )
    return popup


def fit(manager, popup):
    update = pending_resize(manager)
    size = popup.evaluate(
        """() => {
          const slot = document.querySelector('body > div:nth-child(2)').getBoundingClientRect();
          const cell = document.querySelector('span[aria-hidden="true"]').getBoundingClientRect();
          return [Math.floor(slot.width / (cell.width / 16)), Math.floor(slot.height / cell.height)];
        }"""
    )
    require(
        size == [update["columns"], update["rows"]],
        "Popup resize did not fit the real layout.",
    )
    require(
        popup.evaluate(
            "document.querySelector('.workspace-manager-terminal-viewport').hidden"
        ),
        "Resize showed a viewport before the matching projection.",
    )
    return update


def redocked(manager, popup, expected):
    state(manager, expected)
    manager.until(
        lambda: popup.is_closed() and manager.context.pages == [manager.page],
        "The exact terminal popup did not close.",
    )
    facts = manager.evaluate("fixture.facts()")
    require(
        facts["dock"]
        and facts["originalEmpty"]
        and not facts["child"]
        and facts["attaches"] == 1
        and facts["detaches"] == 0
        and facts["sibling"]
        and facts["draft"] == "original draft",
        "The dock did not regain the original viewport and attempt.",
    )


def controlled_return(manager, origin):
    from playwright._impl._errors import TargetClosedError

    dock_sizing(manager)
    window_size = "[outerWidth, outerHeight, innerWidth, innerHeight]"
    manager_size = manager.evaluate(window_size)
    popup = open_popup(manager, origin)
    popup_size = popup.evaluate(window_size)
    require(popup_size != manager_size, "The popup did not have its own window size.")
    resize = fit(manager, popup)
    require(resize["revision"] == 4, "Popup fit reset the dock's host revision.")
    popup.locator('[tabindex="0"]').click()
    popup.keyboard.press("a")
    require(
        manager.evaluate("fixture.facts().updates.length === 4"),
        "Popup input bypassed the projection gate.",
    )
    project(manager)
    popup.keyboard.press("b")
    require(
        manager.evaluate("fixture.facts().updates.at(-1)")
        == {"kind": "input", "text": "b"},
        "Focused popup input did not reach the original transport.",
    )
    popup.evaluate("window.resizeTo(660, 400)")
    latest = fit(manager, popup)
    require(
        latest["revision"] == 5
        and popup.evaluate(window_size) != popup_size
        and manager.evaluate(window_size) == manager_size,
        "Real popup geometry did not change independently on the same revision stream.",
    )
    popup.evaluate("document.querySelector('button').click()")
    state(manager, "window")
    with popup.expect_event("close", timeout=WAIT_MS) as closed:
        try:
            popup.get_by_role("button", name="Return to dock and close window").click()
        except TargetClosedError:
            # The trusted handler can close the popup before Firefox reports the click result.
            pass
    require(closed.value is popup, "Return did not close the exact terminal popup.")
    redocked(manager, popup, "dock")
    require(
        manager.evaluate(
            "fixture.facts().pendingAborted === false && document.querySelector('#input').parentElement.hidden"
        ),
        "Return did not keep the pending popup projection gated in the dock.",
    )
    project(manager)
    manager.page.locator(GRIP).focus()
    manager.page.keyboard.press("ArrowLeft")
    dock_resize = {
        "kind": "resize",
        "columns": latest["columns"] - 1,
        "rows": latest["rows"],
        "revision": 6,
    }
    require(
        pending_resize(manager) == dock_resize,
        "Dock resize did not continue the popup revision.",
    )
    project(manager)
    manager.page.locator("#input").click()
    manager.page.keyboard.press("e")
    require(
        manager.evaluate("fixture.facts().updates.slice(-2)")
        == [dock_resize, {"kind": "input", "text": "e"}],
        "The returned dock did not deliver input on the original transport.",
    )


def browser_close(manager, origin):
    popup = open_popup(manager, origin)
    resize = fit(manager, popup)
    popup.close()  # Browser automation closes the page; no Return or JS close handler.
    redocked(manager, popup, "dock-surface-retired")
    require(
        manager.evaluate(
            "fixture.facts().pendingAborted === false && document.querySelector('#input').parentElement.hidden"
        ),
        "Browser close did not preserve the original pending resize through redock.",
    )
    project(manager)
    manager.page.locator("#input").click()
    manager.page.keyboard.press("c")
    facts = manager.evaluate("fixture.facts()")
    require(
        facts["updates"] == [resize, {"kind": "input", "text": "c"}],
        "The redock replayed or lost input.",
    )
    require(
        manager.page.locator("#open").is_disabled(),
        "A passive departure enabled another popup.",
    )


def detach(manager, origin):
    popup = open_popup(manager, origin)
    fit(manager, popup)
    manager.page.locator("#detach").click()
    manager.until(
        lambda: popup.is_closed() and manager.context.pages == [manager.page],
        "Explicit detach did not remove the exact child surface.",
    )
    facts = manager.evaluate("fixture.facts()")
    require(
        facts["attaches"] == facts["detaches"] == 1
        and facts["cleared"]
        and facts["pendingAborted"]
        and not facts["workerAborted"],
        "Detach mixed local disposition with worker retirement.",
    )
    require(
        manager.evaluate(
            "fixture.notices()[0].startsWith('Requesting local retirement.')"
        ),
        "Detach reported more than an outstanding request.",
    )
    manager.evaluate("fixture.settleDetach(false)")
    manager.until(
        lambda: manager.evaluate(
            "fixture.notices()[0].includes('Local retirement was not verified')"
        ),
        "Detach lost its uncertain retirement receipt.",
    )
    require(
        manager.page.locator("#attach").is_disabled(),
        "Unknown retirement enabled another attachment.",
    )


def blocked(manager, _origin):
    manager.page.locator("#open").click()
    # This Gecko artifact throws under CSP sandbox rather than returning
    # Chromium's null. Keep the product's conservative unverified copy.
    manager.until(
        lambda: manager.evaluate(
            "fixture.notices()[2] === 'The terminal is docked. The separate window could not be verified.'"
        ),
        "Expected the retained Firefox CSP refusal path.",
    )
    manager.check_one_tab()
    manager.page.locator("#input").click()
    manager.page.keyboard.press("d")
    facts = manager.evaluate("fixture.facts()")
    require(
        facts["dock"]
        and facts["opens"] == 1
        and facts["openOutcome"] == "exception"
        and facts["closed"] is None
        and facts["updates"] == [{"kind": "input", "text": "d"}],
        "A CSP-refused popup did not leave the original dock usable.",
    )


def run(binary):
    binary = checked_firefox(binary)
    require(
        version("playwright") == "1.65.2", "Use the retained Playwright 1.65.2 driver."
    )
    with listen("127.0.0.1", Fixture) as origin, firefox_lab(binary) as browser:
        require(browser.version == "159.0", "Unexpected lab browser version.")
        for case in (controlled_return, browser_close, detach, blocked):
            context = browser.new_context(no_viewport=True)
            context.set_default_timeout(WAIT_MS)
            try:
                manager = FirefoxPage(context.new_page(), context)
                manager.navigate(
                    origin + ("/blocked" if case is blocked else "/"),
                    "!!window.fixture",
                )
                manager.check_one_tab()
                require(
                    manager.evaluate(
                        "fixture.facts().attaches === 0 && document.querySelector('#open').disabled"
                    ),
                    "The panel opened or attached before review.",
                )
                manager.page.locator("#attach").click()
                require(
                    manager.evaluate("fixture.admit()"),
                    "The synthetic host projection was not admitted.",
                )
                case(manager, origin)
            finally:
                context.close()
            print(f"{case.__name__}: PASS")
    print("Firefox 159.0 (Playwright artifact), synthetic terminal lab only")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firefox", type=Path, required=True)
    run(parser.parse_args().firefox)
