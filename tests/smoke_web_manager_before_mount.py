"""One private lab case: prove pre-native possession before mounting stock UI."""

import argparse
from pathlib import Path
import socket

from smoke_web_manager_bootstrap_browser import chromium, require
from smoke_web_manager_same_tab_native import run_fixture
from smoke_web_manager_tab_firefox import FirefoxPage, checked_firefox, firefox_lab
from smoke_web_manager_tab_transport import ChromiumPage, exercise_case, loopback_pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    browsers = parser.add_mutually_exclusive_group(required=True)
    browsers.add_argument("--chromium", type=Path)
    browsers.add_argument("--firefox", type=Path)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()
    require(
        [name for _, name in socket.if_nameindex()] == ["lo"],
        "Run only in a disposable network namespace with loopback up.",
    )
    names = next(loopback_pairs())

    def probe(binary, native):
        manager = (
            firefox_lab(binary)
            if args.firefox
            else chromium(binary, loopback_names=names)
        )
        with manager as browser:
            if args.firefox:
                context = browser.new_context()
                try:
                    exercise_case(
                        FirefoxPage(context.new_page(), context),
                        native,
                        names,
                        1,
                        before_mount=True,
                    )
                finally:
                    context.close()
            else:
                context = browser.call("Target.createBrowserContext")[
                    "browserContextId"
                ]
                tab, session = browser.target(context)
                try:
                    exercise_case(
                        ChromiumPage(browser, context, tab, session),
                        native,
                        names,
                        1,
                        before_mount=True,
                    )
                finally:
                    browser.call(
                        "Target.disposeBrowserContext", {"browserContextId": context}
                    )

    browser = checked_firefox(args.firefox) if args.firefox else args.chromium
    run_fixture(args.opencode, browser, probe)
    print(
        "PASS: untouched 302, exact cookie and opening proof before the same iframe mounted."
    )
    print("Lab only: no post-navigation identity, browser grant, or local approval.")


if __name__ == "__main__":
    main()
