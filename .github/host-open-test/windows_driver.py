"""Windows side of the WSL 2 host-open test, for a disposable GitHub runner.

Opens real Windows Terminal, types a prompt, finds each file link on screen,
Alt-clicks it, then repeats the three files through Studio's "Open on Host" in
Edge. Evidence is a screenshot and the viewer process holding the staged copy.
"""

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import subprocess
import time
import traceback

from PIL import Image, ImageGrab, ImageOps
from playwright.sync_api import sync_playwright

DISTRO = os.environ["WSL_DISTRO"]
OUT = Path(os.environ["REPORT_DIR"])
TOOLS = "/home/tester/src/oc-box/.github/host-open-test"
CASES = (
    ("proof.md", "OPENTEXT", "mousepad"),
    ("sample.png", "OPENIMAGE", "ristretto"),
    ("article.html", "OPENPAGE", "netsurf"),
)
WORKSPACES = (("plain", "/home/tester/demo"), ("podman-arg", "/home/tester/demo-args"))
STAGED = "[o]c-box-open-v2"
results = []

user32 = ctypes.windll.user32
user32.SetProcessDPIAware()
user32.PostMessageW.argtypes = (
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
)


def note(*parts):
    print(*parts, flush=True)


def wsl(*command, timeout=180):
    return subprocess.run(
        ["wsl.exe", "-d", DISTRO, "-u", "tester", "-e", *command],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def shell(script):
    return wsl("bash", "-c", script).stdout.strip()


def wsl_path(path):
    drive, rest = os.path.splitdrive(str(path))
    return f"/mnt/{drive[0].lower()}{rest.replace(os.sep, '/')}"


def shot(name):
    image = ImageGrab.grab()
    image.save(OUT / f"{name}.png")
    return image


def words(image):
    found = []
    for variant in (image.convert("RGB"), ImageOps.invert(image.convert("RGB"))):
        path = OUT / "ocr-input.png"
        ImageOps.grayscale(variant).resize(
            (image.width * 3, image.height * 3), Image.LANCZOS
        ).save(path)
        output = wsl("tesseract", wsl_path(path), "stdout", "--psm", "11", "tsv").stdout
        for line in output.splitlines()[1:]:
            fields = line.split("\t")
            if len(fields) == 12 and fields[11].strip():
                left, top, width, height = (int(v) / 3 for v in fields[6:10])
                found.append((fields[11], left, top, width, height))
    path.unlink(missing_ok=True)
    return found


def locate(image, label):
    for text, left, top, width, height in words(image):
        index = text.upper().find(label.upper())
        if index >= 0:
            x = left + width * (index + len(label) / 2) / len(text)
            return int(x), int(top + height / 2)
    return None


def screen_text(image):
    return " ".join(word[0] for word in words(image))


def wait_for(label, seconds, name):
    deadline = time.monotonic() + seconds
    while True:
        time.sleep(4)
        point = locate(shot(name), label)
        if point or time.monotonic() > deadline:
            return point


def key(code, down):
    user32.keybd_event(code, 0, 0 if down else 2, 0)


def tap(code):
    key(code, True)
    time.sleep(0.03)
    key(code, False)


def type_text(text):
    for char in text:
        code = user32.VkKeyScanW(ord(char))
        if code & 0x100:
            key(0x10, True)
        tap(code & 0xFF)
        if code & 0x100:
            key(0x10, False)
        time.sleep(0.03)


def alt_click(x, y):
    user32.SetCursorPos(x, y)
    time.sleep(0.5)
    key(0x12, True)
    time.sleep(0.3)
    user32.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.1)
    user32.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(0.4)
    key(0x12, False)


def terminal_windows():
    handles = []
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def visit(handle, _):
        name = ctypes.create_unicode_buffer(80)
        user32.GetClassNameW(handle, name, 80)
        if name.value == "CASCADIA_HOSTING_WINDOW_CLASS" and user32.IsWindowVisible(
            handle
        ):
            handles.append(handle)
        return True

    user32.EnumWindows(callback(visit), 0)
    return handles


def open_terminal(project):
    """Open our own window: the runner's console may itself be a terminal window."""
    before = set(terminal_windows())
    note("terminal windows before:", len(before))
    subprocess.Popen(
        [
            "wt.exe",
            "-w",
            "new",
            "--maximized",
            "new-tab",
            "wsl.exe",
            "-d",
            DISTRO,
            "-u",
            "tester",
            "-e",
            "bash",
            f"{TOOLS}/tui.sh",
            project,
        ]
    )
    for _ in range(60):
        time.sleep(1)
        added = [handle for handle in terminal_windows() if handle not in before]
        if added:
            return added[0]
    return None


def focus(handle):
    user32.ShowWindow(handle, 3)
    tap(0x12)
    user32.SetForegroundWindow(handle)
    time.sleep(1.5)


def close_terminal(handle):
    user32.PostMessageW(handle, 0x0010, 0, 0)
    time.sleep(8)


def diagnose(tag):
    image = shot(f"{tag}-diagnose")
    note(tag, "screen reads:", screen_text(image)[:1500])
    note(tag, "tui env:", shell("cat ~/tui-env.txt 2>&1"))
    note(
        tag,
        "containers:",
        shell(
            "XDG_RUNTIME_DIR=/run/user/$(id -u) "
            "podman ps -a --format '{{.Names}} {{.Status}}' 2>&1"
        ),
    )
    note(
        tag,
        "processes:",
        shell("ps -eo args | grep -E '[o]c-box|[o]pencode' | cut -c1-160 | head -12"),
    )


def holders():
    return shell(f"ps -eo args | grep -E '{STAGED}' || true")


def close_viewers():
    shell(f"pkill -f '{STAGED}' || true; sleep 2")


def observe(record, viewer, name):
    """Wait for the expected viewer to hold a staged copy, then photograph it."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and viewer not in holders().lower():
        time.sleep(1)
    time.sleep(8)
    processes = holders()
    record["opened"] = viewer in processes.lower()
    record["processes"] = re.sub(r"[0-9a-f]{24,}", "<id>", processes).splitlines()[:6]
    text = screen_text(shot(name))
    record["screen_mentions_opened"] = "OPENED" in text.upper()
    record["steps"] = shell(
        "cat /tmp/hostopen-trace.log 2>/dev/null; : >/tmp/hostopen-trace.log"
    ).splitlines()[-8:]


def terminal_cases(tag, window):
    if not window:
        results.append({"workspace": tag, "path": "terminal", "error": "no-window"})
        diagnose(tag)
        return False
    time.sleep(8)
    focus(window)
    if not wait_for("Synthetic", 240, f"{tag}-tui-start"):
        note(tag, "TUI did not show its composer")
        diagnose(tag)
        results.append({"workspace": tag, "path": "terminal", "error": "tui-not-ready"})
        return False
    time.sleep(3)
    focus(window)
    type_text("show files")
    tap(0x0D)
    if not wait_for("OPENTEXT", 120, f"{tag}-tui-reply"):
        diagnose(tag)
        results.append({"workspace": tag, "path": "terminal", "error": "no-reply"})
        return False
    note(tag, "tui env:", shell("cat ~/tui-env.txt"))
    for name, label, viewer in CASES:
        record = {"workspace": tag, "path": "terminal", "file": name}
        results.append(record)
        close_viewers()
        focus(window)
        point = locate(shot(f"{tag}-tui-before-{label}"), label)
        if not point:
            record["error"] = "link-not-found-on-screen"
            continue
        record["clicked_at"] = point
        alt_click(*point)
        observe(record, viewer, f"{tag}-tui-after-{label}")
        note(json.dumps(record))
    close_viewers()
    focus(window)
    shot(f"{tag}-tui-end")
    return True


def studio_cases(tag, project):
    log = f"/home/tester/web-{tag}.log"
    server = subprocess.Popen(
        [
            "wsl.exe",
            "-d",
            DISTRO,
            "-u",
            "tester",
            "-e",
            "bash",
            f"{TOOLS}/web.sh",
            project,
            log,
        ],
        stdin=subprocess.PIPE,
    )
    url = None
    for _ in range(90):
        time.sleep(2)
        match = re.search(
            r"https?://manager\.[^\s\x1b]+", shell(f"cat {log} 2>/dev/null")
        )
        if match:
            url = match.group(0)
            break
    if not url:
        note(tag, "Studio printed no link:", shell(f"tail -c 1500 {log}"))
        results.append({"workspace": tag, "path": "studio", "error": "no-link"})
        server.terminate()
        return
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel="msedge",
            headless=False,
            args=["--start-maximized", "--no-first-run"],
        )
        page = browser.new_page(no_viewport=True)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)[:200]))
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=60_000)
            modal = page.locator("#studio-file-preview-modal")
            for name, label, viewer in CASES:
                record = {"workspace": tag, "path": "studio", "file": name}
                results.append(record)
                close_viewers()
                try:
                    page.bring_to_front()
                    page.locator(
                        "#workspace-studio-transcript "
                        f"button.studio-file-link[data-file-path='{name}']"
                    ).first.click(timeout=90_000)
                    button = modal.get_by_role("button", name="Open on Host")
                    note_box = modal.locator(".studio-fp-note")
                    try:
                        button.wait_for(timeout=30_000)
                    finally:
                        if note_box.count() and note_box.first.is_visible():
                            record["note"] = note_box.first.inner_text()[:300]
                        shot(f"{tag}-studio-preview-{label}")
                    button.click()
                    time.sleep(8)
                    record["status"] = modal.locator(".studio-fp-status").inner_text()[
                        :300
                    ]
                    shot(f"{tag}-studio-status-{label}")
                    observe(record, viewer, f"{tag}-studio-after-{label}")
                except Exception as error:
                    record["error"] = f"{type(error).__name__}: {error}"[:300]
                    shot(f"{tag}-studio-error-{label}")
                note(json.dumps(record))
                close = modal.locator(".studio-fp-close")
                if close.count() and close.first.is_visible():
                    close.first.click()
        except Exception as error:
            results.append(
                {"workspace": tag, "path": "studio", "error": str(error)[:300]}
            )
            shot(f"{tag}-studio-failed")
        finally:
            if errors:
                note(tag, "page errors:", errors[:5])
            browser.close()
    close_viewers()
    shell("pkill -f '[o]c-box web' || true")
    server.terminate()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # A session held open keeps the distro, and with it the model, running.
    model = subprocess.Popen(
        [
            "wsl.exe",
            "-d",
            DISTRO,
            "-u",
            "tester",
            "-e",
            "python3",
            f"{TOOLS}/fakemodel.py",
            "4999",
        ]
    )
    note("screen", ImageGrab.grab().size)
    note(
        "defaults:",
        shell(
            "for t in text/plain text/markdown image/png text/html; do "
            'echo "$t=$(xdg-mime query default $t)"; done'
        ),
    )
    shot("desktop-start")
    try:
        for tag, project in WORKSPACES:
            window = None
            try:
                window = open_terminal(project)
                if terminal_cases(tag, window):
                    studio_cases(tag, project)
            except Exception:
                traceback.print_exc()
                results.append({"workspace": tag, "error": "driver-exception"})
                shot(f"{tag}-driver-exception")
            if window:
                close_terminal(window)
            close_viewers()
    finally:
        model.terminate()
        (OUT / "results.json").write_text(json.dumps(results, indent=2))
    expected = len(WORKSPACES) * len(CASES) * 2
    passed = sum(1 for record in results if record.get("opened"))
    note(f"SUMMARY opened={passed} expected={expected}")
    raise SystemExit(0 if passed == expected else 1)


main()
