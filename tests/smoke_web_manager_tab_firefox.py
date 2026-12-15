"""Phase 1 transport on the retained Playwright Firefox lab artifact only."""

import argparse
from contextlib import contextmanager
from hashlib import file_digest
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from smoke_web_manager_bootstrap_browser import require
from smoke_web_manager_same_tab_native import run_fixture
from smoke_web_manager_tab_transport import exercise_case, loopback_pairs


_FIREFOX_SHA = "e6310be5c0676269cd7361da247d52687fd2ea5c0edd739d201525350e7859f1"
_AUTOCONFIG_SHA = "41b2792f16747fe61c90eb5a2846e7ce025e376591ca5e481af52ec1ac9a40a8"
_WAIT_MS = 8_000


class FirefoxPage:
    """Observe the original frame and type into it through private automation."""

    def __init__(self, page, context):
        self.page = page
        self.context = context

    def until(self, probe, reason):
        deadline = monotonic() + _WAIT_MS / 1_000
        while monotonic() < deadline:
            if value := probe():
                return value
            self.page.wait_for_timeout(25)
        raise RuntimeError(reason)

    def evaluate(self, expr):
        return self.page.evaluate(expr)

    def navigate(self, url, condition):
        self.page.goto(url, wait_until="domcontentloaded", timeout=_WAIT_MS)
        self.until(
            lambda: self.evaluate(condition),
            "The expected Firefox fixture document was not reached.",
        )

    def find_frame(self, url):
        matches = [f for f in self.page.main_frame.child_frames if f.url == url]
        require(len(matches) <= 1, "The fixture has duplicate native frames.")
        return matches[0] if matches else None

    def frame_observer(self, url):
        frame = self.find_frame(url)
        return frame.evaluate if frame is not None else None

    def replace_bootstrap(self, url, original_frame):
        stamp = original_frame.evaluate("performance.timeOrigin")
        require(stamp, "Could not observe the original bootstrap document.")
        self.evaluate(
            "globalThis.fixtureOriginalWindow = document.querySelector('#native').contentWindow"
        )
        with original_frame.expect_navigation(
            url=url, wait_until="domcontentloaded", timeout=_WAIT_MS
        ):
            original_frame.evaluate("setTimeout(() => location.reload(), 0)")
        self.until(
            lambda: original_frame.evaluate(
                f"performance.timeOrigin !== {stamp} && "
                "document.documentElement.dataset.bootstrap === 'ready'"
            ),
            "No fresh replacement bootstrap document.",
        )
        require(
            self.find_frame(url) is original_frame
            and self.evaluate(
                "globalThis.fixtureOriginalWindow === document.querySelector('#native').contentWindow"
            ),
            "Replacement did not keep the original frame and WindowProxy.",
        )

    def insert_text(self, text):
        self.page.keyboard.insert_text(text)

    def check_one_tab(self):
        require(self.context.pages == [self.page], "The fixture opened another page.")


@contextmanager
def firefox_lab(binary):
    from playwright.sync_api import sync_playwright

    # As in the Phase 3 browser fixture, use a throwaway home/profile and a
    # private loopback network. This probe adds no Firefox prefs, proxy,
    # DNS mapping, trust setting or browser security override.
    with TemporaryDirectory(prefix="manager-tab-firefox-") as directory:
        env = {
            "HOME": directory,
            "TMPDIR": directory,
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
            "XDG_CONFIG_HOME": directory + "/config",
            "XDG_CACHE_HOME": directory + "/cache",
        }
        with patch.dict(os.environ, env, clear=True), sync_playwright() as driver:
            browser = driver.firefox.launch(
                executable_path=binary, headless=True, env=env, timeout=10_000
            )
            try:
                yield browser
            finally:
                browser.close()


def checked_firefox(path):
    require(
        [name for _, name in socket.if_nameindex()] == ["lo"],
        "Run only in a disposable network namespace with loopback up.",
    )
    firefox = path.resolve(strict=True)
    for path, digest in (
        (firefox, _FIREFOX_SHA),
        (firefox.with_name("playwright.cfg"), _AUTOCONFIG_SHA),
    ):
        with path.open("rb") as source:
            require(
                file_digest(source, "sha256").hexdigest() == digest,
                "Wrong retained Firefox lab artifact.",
            )
    return firefox


def exercise(binary, native):
    with firefox_lab(binary) as browser:
        print("Retained Playwright Firefox lab artifact:", browser.version)
        context = browser.new_context()
        try:
            page = FirefoxPage(context.new_page(), context)
            for generation, names in enumerate(loopback_pairs(), 1):
                exercise_case(page, native, names, generation)
        finally:
            context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firefox", type=Path, required=True)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()
    firefox = checked_firefox(args.firefox)
    run_fixture(args.opencode, firefox, exercise)
    print(
        "PASS: lab .localhost resolution and native cookie delivery, exact Origin, "
        "WebCrypto frame proof, replay/replacement refusals, unsent native draft."
    )
    print("Playwright artifact only; no ordinary Firefox or Brave acceptance.")


if __name__ == "__main__":
    main()
