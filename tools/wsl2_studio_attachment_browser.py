"""Exercise the Linux Studio composer from Edge on the disposable Windows host."""

import argparse
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import struct
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlsplit
import zlib

from playwright.sync_api import Error as BrowserError, expect, sync_playwright


WORKING_ORIGIN = re.compile(r"(?:manager|native)\.[a-f0-9]+\.localhost")
COMPOSER = "#workspace-studio-composer"
GESTURES = """() => {
  window.studioProbe = {};
  for (const kind of ["drop", "paste"]) {
    document.addEventListener(kind, event => {
      if (!event.target.closest("#workspace-studio-composer")) return;
      const transfer = kind === "drop" ? event.dataTransfer : event.clipboardData;
      const files = Array.from(transfer?.files ?? []);
      window.studioProbe[kind] = {
        trusted: event.isTrusted,
        count: files.length,
        png: files.length === 1 && files[0].type === "image/png",
      };
    }, true);
  }
}"""


def png_fixture(path):
    def chunk(kind, data):
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data))
        )

    image = b"\x89PNG\r\n\x1a\n" + chunk(
        b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0)
    )
    image += chunk(b"IDAT", zlib.compress(b"\0\xff\0\0\0\0\xff")) + chunk(b"IEND", b"")
    path.write_bytes(image)


def windows_clipboard(path=None):
    if path is None:
        script = "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear()"
    else:
        script = """
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $image = [System.Drawing.Image]::FromFile($env:OCBOX_SYNTHETIC_CLIPBOARD_PNG)
        try { [System.Windows.Forms.Clipboard]::SetImage($image) }
        finally { $image.Dispose() }
        """
    env = dict(os.environ)
    if path is not None:
        env["OCBOX_SYNTHETIC_CLIPBOARD_PNG"] = str(path)
    result = subprocess.run(
        [
            "powershell.exe",
            "-STA",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
    )
    if result.returncode:
        raise RuntimeError("The Windows test clipboard operation failed.")


def test_browser(private_url, image, report):
    origin = urlsplit(private_url)
    assert origin.scheme == "https" and WORKING_ORIGIN.fullmatch(origin.hostname or "")

    def loopback_only(route):
        endpoint = urlsplit(route.request.url)
        if endpoint.scheme == "https" and WORKING_ORIGIN.fullmatch(
            endpoint.hostname or ""
        ):
            route.continue_()
        else:
            route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel="msedge",
            headless=False,
            args=[
                "--no-proxy-server",
                "--disable-background-networking",
                "--host-resolver-rules=MAP manager.*.localhost 127.0.0.1, MAP native.*.localhost 127.0.0.1",
            ],
        )
        try:
            report["edge_version"] = browser.version
            # Only this disposable Edge context accepts the fixture certificate.
            context = browser.new_context(
                ignore_https_errors=True, viewport={"width": 1440, "height": 900}
            )
            context.route("**/*", loopback_only)
            page = context.new_page()
            page.add_init_script(f"({GESTURES})();")
            faults = []
            page.on("pageerror", lambda _error: faults.append(True))
            report["stage"] = "pairing"
            page.goto(private_url, wait_until="domcontentloaded", timeout=25_000)
            composer = page.locator(COMPOSER)
            editor = composer.get_by_role("textbox", name="Message")
            attach = composer.locator(".studio-attach-btn")
            chips = composer.locator(".studio-attach-chip")
            send = composer.locator("button.send")
            expect(attach).to_be_enabled(timeout=40000)
            expect(send).to_be_disabled()
            report["paired"] = True

            def draft(label=None):
                expect(chips).to_have_count(1, timeout=10000)
                if label is not None:
                    expect(chips.first).to_contain_text(label)
                expect(editor).to_have_value("")
                expect(send).to_be_enabled()
                chips.first.locator(".studio-attach-rm").click()
                expect(chips).to_have_count(0)
                expect(send).to_be_disabled()

            report["stage"] = "picker"
            with page.expect_file_chooser(timeout=10_000) as selection:
                attach.click()
            selection.value.set_files(str(image))
            draft(image.name)
            report["picker_to_unsent_draft"] = True

            report["stage"] = "drag"
            geometry = editor.bounding_box()
            assert geometry is not None
            browser_input = context.new_cdp_session(page)
            try:
                target = {
                    "x": geometry["x"] + geometry["width"] / 2,
                    "y": geometry["y"] + geometry["height"] / 2,
                    "data": {
                        "items": [],
                        "files": [str(image)],
                        "dragOperationsMask": 1,
                    },
                }
                for event in ("dragEnter", "dragOver", "drop"):
                    browser_input.send(
                        "Input.dispatchDragEvent", {"type": event, **target}
                    )
            finally:
                browser_input.detach()
            report["drop_event"] = page.evaluate("window.studioProbe.drop ?? null")
            draft(image.name)
            assert report["drop_event"] == {"trusted": True, "count": 1, "png": True}
            report["drop_to_unsent_draft"] = True

            report["stage"] = "clipboard"
            windows_clipboard(image)
            try:
                page.bring_to_front()
                editor.click()
                editor.press("Control+v")
                report["paste_event"] = page.evaluate(
                    "window.studioProbe.paste ?? null"
                )
                draft(".png")
                assert report["paste_event"] == {
                    "trusted": True,
                    "count": 1,
                    "png": True,
                }
                report["paste_to_unsent_draft"] = True
            finally:
                windows_clipboard()
                report["clipboard_cleared"] = True
            report["uncaught_browser_errors"] = len(faults)
            assert not faults
            report["stage"] = "complete"
        finally:
            browser.close()


def main(args):
    report = {"stage": "start", "os": "Windows", "tls": "disposable self-signed HTTPS"}
    with tempfile.TemporaryDirectory(
        prefix="ocbox-studio-browser-", dir=os.environ["RUNNER_TEMP"]
    ) as temporary:
        image = Path(temporary) / "studio-attachment-probe.png"
        png_fixture(image)
        fixture = subprocess.Popen(
            [
                "wsl.exe",
                "-d",
                args.distro,
                "-u",
                "tester",
                "--exec",
                "python3",
                "-B",
                args.host,
                "--wheel",
                args.wheel,
                "--opencode",
                args.opencode,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
        )
        private_messages = Queue()

        def receive():
            for line in fixture.stdout:
                private_messages.put(json.loads(line))

        threading = Thread(target=receive, daemon=True)
        threading.start()
        try:
            report["stage"] = "wsl-studio-start"
            ready = private_messages.get(timeout=65)
            private_url = ready.pop("private_url")
            report.update(ready)
            test_browser(private_url, image, report)
        except (
            AssertionError,
            BrowserError,
            Empty,
            KeyError,
            RuntimeError,
            TimeoutError,
        ) as error:
            report["failure_kind"] = type(error).__name__
        finally:
            try:
                fixture.stdin.write("\n")
                fixture.stdin.flush()
            except OSError:
                pass
            try:
                status = fixture.wait(timeout=45)
            except subprocess.TimeoutExpired:
                fixture.kill()
                status = fixture.wait(timeout=8)
            threading.join(timeout=3)
            while not private_messages.empty():
                message = private_messages.get_nowait()
                if "native_inbox_and_messages_unchanged" in message:
                    report.update(message)
            report["host_exit_code"] = status
    passed = (
        all(
            report.get(name) is True
            for name in (
                "paired",
                "picker_to_unsent_draft",
                "drop_to_unsent_draft",
                "paste_to_unsent_draft",
                "native_inbox_and_messages_unchanged",
                "host_fixture_clean_exit",
                "clipboard_cleared",
            )
        )
        and report.get("stage") == "complete"
        and report.get("host_exit_code") == 0
    )
    report["outcome"] = "pass" if passed else "incomplete"
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--wheel", required=True)
    parser.add_argument("--opencode", required=True)
    parser.add_argument("--report", type=Path, required=True)
    raise SystemExit(main(parser.parse_args()))
