"""Provider-free native 2.x UI preference persistence, not host acceptance.

TMPDIR=/tmp/opencode python3 -B tests/smoke_native_preferences_v2.py
--opencode /path/to/opencode-v2

Only fresh private synthetic HOME/XDG directories and stdio-owned servers are
used. Real Ctrl+P / Open settings / arrow-key actions own every preference
change after the initial prompt/notifications-off host seed. No launcher
autoaccept flags, inline CLI overrides, providers, Podman or PTY recordings.
Config refresh uses production sync_config() and prepares its managed SDK from
the public npm registry without running package scripts.
"""

import argparse
import codecs
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
import unicodedata
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from smoke_session_sync_v2 import FixtureFailure, bounded, private_environment, require

from oc_box import opencode_compat, opencode_v2_io as bridge, sync_config


ROWS, COLUMNS = 40, 140


class Client:
    """Owned bounded PTY; only fixed-label flags and one transient screen."""

    def __init__(
        self,
        binary,
        env,
        project,
        endpoint,
        preferences,
        *,
        image_preview=False,
        session_id=None,
    ):
        require(
            "OPENCODE_CLI_CONFIG_CONTENT" not in env,
            "Native preference fixture refuses an inline CLI override.",
        )
        if image_preview:
            env = {
                **env,
                "OPENCODE_CLI_CONFIG_CONTENT": json.dumps(
                    {
                        "prompt": {"image_preview": True},
                        "session": {"image_preview": True},
                    }
                ),
            }
        self.preferences = preferences
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
        terminal = (
            "import fcntl,termios,os,sys;"
            "fcntl.ioctl(0,termios.TIOCSCTTY,0);"
            "os.execvpe(sys.argv[1],sys.argv[1:],os.environ)"
        )
        try:
            self.process = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    terminal,
                    binary,
                    str(project),
                    "--server",
                    endpoint["url"],
                    *(["--session", session_id] if session_id else []),
                ],
                cwd=project,
                env={**env, "OPENCODE_PASSWORD": endpoint["password"]},
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        except BaseException:
            os.close(self.master)
            raise
        finally:
            os.close(slave)
        self.reset_terminal()
        self.watch("Ask anything", "Connect a provider")

    def reset_terminal(self):
        self.state = "text"
        self.parameters = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.cells = [[" "] * COLUMNS for _ in range(ROWS)]
        self.row = self.column = 0
        self.synchronized = False
        self.written, self.changed_rows = set(), set()

    def watch(self, *labels):
        self.labels = dict.fromkeys(labels, False)
        self.written.clear()
        self.changed_rows.clear()

    def feed(self, data):
        # The TUI redraws only changed cells, so a phrase need not arrive
        # contiguously. Match labels on the resulting screen, not the bytes.
        for value in self.decoder.decode(data):
            if self.state == "escape":
                self.parameters = ""
                self.state = (
                    "csi" if value == "[" else "string" if value in "]P_^" else "text"
                )
            elif self.state == "csi":
                if "@" <= value <= "~":
                    self.state = "text"
                    self.apply_csi(self.parameters, value)
                elif len(self.parameters) < 64:
                    self.parameters += value
            elif self.state == "string":
                if value == "\x07":
                    self.state = "text"
                elif value == "\x1b":
                    self.state = "string-escape"
            elif self.state == "string-escape":
                self.state = "text" if value == "\\" else "string"
            elif value == "\x1b":
                self.state = "escape"
            elif value == "\r":
                self.column = 0
            elif value == "\n":
                self.line_feed()
            elif value == "\b":
                self.column = max(0, self.column - 1)
            elif value.isprintable():
                self.put(value)
        if not self.synchronized:
            self.match()

    def put(self, value):
        if unicodedata.category(value) in ("Mn", "Me"):
            return
        width = 2 if unicodedata.east_asian_width(value) in ("W", "F") else 1
        if self.column + width > COLUMNS:
            self.column = 0
            self.line_feed()
        glyph = [value, "\0"][:width]
        self.cells[self.row][self.column : self.column + width] = glyph
        self.written.update((self.row, self.column + i) for i in range(width))
        self.changed_rows.add(self.row)
        self.column += width

    def line_feed(self):
        if self.row < ROWS - 1:
            self.row += 1
        else:
            self.cells = self.cells[1:] + [[" "] * COLUMNS]
            self.written = {(row - 1, column) for row, column in self.written if row}

    def apply_csi(self, parameters, final):
        if parameters.startswith("?"):
            if parameters == "?2026" and final in "hl":
                self.synchronized = final == "h"
                if not self.synchronized:
                    self.match()
            elif parameters == "?1049" and final in "hl":
                self.erase(0, ROWS * COLUMNS)
            return
        if final not in "ABCDGHJKXdf" or parameters.strip("0123456789;"):
            return
        values = [int(value or 0) for value in parameters.split(";")]
        count = values[0] or 1
        if final in "Hf":
            self.row = count - 1
            self.column = (values[1] if len(values) > 1 and values[1] else 1) - 1
        elif final in "AB":
            self.row += count if final == "B" else -count
        elif final in "CD":
            self.column += count if final == "C" else -count
        elif final == "G":
            self.column = count - 1
        elif final == "d":
            self.row = count - 1
        self.row = max(0, min(ROWS - 1, self.row))
        self.column = max(0, min(COLUMNS, self.column))
        here = self.row * COLUMNS + self.column
        line = self.row * COLUMNS
        if final == "X":
            self.erase(here, min(here + count, line + COLUMNS))
        elif final in "JK":
            first, last = (
                (line, line + COLUMNS) if final == "K" else (0, ROWS * COLUMNS)
            )
            if values[0] == 0:
                first = here
            elif values[0] == 1:
                last = here + 1
            self.erase(first, last)

    def erase(self, first, last):
        for position in range(first, min(last, ROWS * COLUMNS)):
            row, column = divmod(position, COLUMNS)
            self.cells[row][column] = " "

    def match(self):
        # A label counts once it is on screen and something in it was drawn
        # after watch(); text merely left over from before does not.
        for row in self.changed_rows:
            text = "".join(self.cells[row])
            for label, found in self.labels.items():
                start = -1 if found else text.find(label)
                while start >= 0 and not self.labels[label]:
                    self.labels[label] = any(
                        (row, column) in self.written
                        for column in range(start, start + len(label))
                    )
                    start = text.find(label, start + 1)
        self.changed_rows.clear()

    def drain(self, duration):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            remaining = max(0, deadline - time.monotonic())
            if not select.select([self.master], [], [], min(0.1, remaining))[0]:
                continue
            try:
                data = os.read(self.master, 65536)
            except OSError:
                return
            if not data:
                return
            self.feed(data)

    def send(self, value, settle=0.15):
        os.write(self.master, value)
        self.drain(settle)

    def wait(self, condition, label, timeout=15):
        deadline = time.monotonic() + timeout
        while not condition():
            require(
                self.process.poll() is None and time.monotonic() < deadline,
                "Native preferences fixture timed out: " + label + ".",
            )
            self.drain(0.05)

    def ready(self):
        self.wait(lambda: any(self.labels.values()), "native home")
        self.drain(0.5)

    def setting(self, label):
        self.watch("Search commands", "Commands")
        self.send(b"\x10", 0.3)  # Official Ctrl+P command palette.
        self.wait(lambda: any(self.labels.values()), "command palette")
        self.watch("Open settings")
        self.send(b"Open settings", 0.5)
        self.wait(lambda: any(self.labels.values()), "Open settings command")
        self.watch("Settings", "Search settings", "Appearance", "Theme")
        self.send(b"\r", 0.6)
        self.wait(lambda: any(self.labels.values()), "settings dialog")
        self.watch(label)
        self.send(label.encode())
        self.wait(lambda: self.labels[label], "filtered setting")
        self.drain(0.3)

    def change(self, label, path, expected):
        self.setting(label)
        self.send(b"\x1b[C")  # Native Next value binding, not a file write.

        def changed():
            try:
                value = json.loads(self.preferences.read_bytes())
            except (OSError, ValueError):
                return False
            for name in path:
                if not isinstance(value, dict) or name not in value:
                    return False
                value = value[name]
            return value == expected

        self.wait(changed, label + " native file write", timeout=5)
        self.send(b"\x1b", 0.25)

    def close(self):
        result = None
        try:
            if self.process.poll() is None:
                self.send(b"\x1b")
                self.send(b"\x03")
                deadline = time.monotonic() + 8
                while self.process.poll() is None and time.monotonic() < deadline:
                    self.drain(0.1)
            result = self.process.poll()
        finally:
            if self.process.poll() is None:
                os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)
            os.close(self.master)
            self.reset_terminal()
        require(result == 0, "Native preferences TUI did not exit normally.")


def host_archive(config):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name in ("cli.json", "opencode.json"):
            content = (config / name).read_bytes()
            member = tarfile.TarInfo(name)
            member.size = len(content)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(content))
    return output.getvalue()


def refresh_config(home, host, release, env):
    if sync_config.sync_config(home, host_archive(host), release):
        return

    # Config copy generates a manifest; normal startup installs the managed SDK
    # before the native client can use the refreshed config directory.
    config = home / ".config/opencode"
    npm_env = {
        **env,
        "npm_config_userconfig": os.devnull,
        "npm_config_globalconfig": str(home / ".npmrc-global"),
    }
    npm_options = [
        "--registry=https://registry.npmjs.org",
        "--no-audit",
        "--no-fund",
        "--install-strategy=shallow",
        "--ignore-scripts",
    ]

    def npm(action, *args):
        try:
            subprocess.run(
                ["npm", action, *npm_options, *args],
                cwd=config,
                env=npm_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=120,
            )
        except (OSError, subprocess.SubprocessError):
            raise FixtureFailure(
                f"Native preferences SDK npm {action} failed."
            ) from None

    npm("install", "--package-lock-only")
    require(
        sync_config.sdk_lock_safe(config / "package-lock.json", release),
        "Native preferences SDK lock failed verification.",
    )
    npm("ci")
    require(
        sync_config.mark_sdk_installed(home, release),
        "Native preferences installed SDK failed verification.",
    )


def selected(preferences):
    value = json.loads(preferences.read_bytes())
    return (
        value.get("session", {}).get("permissions"),
        value.get("attention", {}).get("notifications"),
    )


def exercise(binary, root):
    project = root / "project"
    project.mkdir()
    env = private_environment(root / "native")
    home = Path(env["HOME"])
    for name, relative in (
        ("CONFIG", ".config"),
        ("STATE", ".local/state"),
        ("DATA", ".local/share"),
        ("CACHE", ".cache"),
    ):
        env["XDG_" + name + "_HOME"] = str(home / relative)
    env.update(
        {
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
        }
    )
    release = opencode_compat.version(bounded([binary, "--version"], env, project))
    require(
        opencode_compat.major(release) == 2, "Native preferences require OpenCode 2.x."
    )
    digest = hashlib.sha256()
    with open(binary, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    print("Native identity: OpenCode " + release + ", sha256=" + digest.hexdigest())

    host = root / "host-config/opencode"
    host.mkdir(parents=True)
    defaults = {
        "$schema": "https://opencode.ai/v2/cli.json",
        "session": {"permissions": "prompt"},
        "attention": {"notifications": False, "sound": False},
        "theme": {"name": "opencode"},
        "animations": False,
        "highlights": False,
    }
    (host / "cli.json").write_text(json.dumps(defaults, indent=2) + "\n")
    (host / "opencode.json").write_text('{"update":"disable"}\n')
    original_host = (host / "cli.json").read_bytes()
    refresh_config(home, host, release, env)
    preferences = home / ".config/opencode/cli.json"
    require(selected(preferences) == ("prompt", False), "Initial seed mismatch.")

    previous = Path.cwd()
    os.chdir(project)
    try:
        with patch.dict(os.environ, env, clear=True):
            first_exit = {}
            with bridge.server(binary, exit_info=first_exit) as native:
                require(
                    native("GET", "/api/credential")["data"] == [],
                    "Synthetic native preferences server inherited credentials.",
                )
                require(
                    bridge.session_inventory(native, str(project)) == [],
                    "Synthetic native preferences fixture was not empty.",
                )
                client = Client(binary, env, project, native.endpoint, preferences)
                try:
                    client.ready()
                    client.change(
                        "Permissions", ("session", "permissions"), "autoaccept"
                    )
                    client.change("Notifications", ("attention", "notifications"), True)
                finally:
                    client.close()
                require(
                    bridge.session_inventory(native, str(project)) == [],
                    "Settings interaction unexpectedly created a conversation.",
                )
            require(
                first_exit == {"code": 0, "forced": False},
                "Initial private native server did not stop cleanly.",
            )
            require(
                selected(preferences) == ("autoaccept", True),
                "Real native settings changes were not persisted.",
            )
            require(
                (host / "cli.json").read_bytes() == original_host,
                "Native UI changed the synthetic host preferences.",
            )
            native_preferences = preferences.read_bytes()
            print(
                "PASS: real Ctrl+P Open settings changes prompt -> autoaccept "
                "and notifications off -> on; native quit persists both.",
                flush=True,
            )

            defaults["theme"] = {"name": "tokyonight"}
            (host / "cli.json").write_text(json.dumps(defaults, indent=2) + "\n")
            (host / "opencode.json").write_text(
                '{"update":"disable","formatter":false}\n'
            )
            changed_host = (host / "cli.json").read_bytes()
            require(changed_host != original_host, "Host defaults did not change.")
            refresh_config(home, host, release, env)
            require(
                preferences.read_bytes() == native_preferences,
                "Production refresh replaced native CLI settings.",
            )
            require(
                json.loads((preferences.parent / "opencode.json").read_bytes())
                == {"update": "disable", "formatter": False},
                "Production refresh skipped the unrelated server config.",
            )

            second_exit = {}
            with bridge.server(binary, exit_info=second_exit) as native:
                client = Client(binary, env, project, native.endpoint, preferences)
                try:
                    client.ready()
                    require(
                        preferences.read_bytes() == native_preferences
                        and selected(preferences) == ("autoaccept", True),
                        "Restart changed native CLI settings.",
                    )
                    # The inverse transitions prove the restarted native UI
                    # loaded the retained values, not just unchanged disk bytes.
                    client.change("Permissions", ("session", "permissions"), "prompt")
                    client.change(
                        "Permissions", ("session", "permissions"), "autoaccept"
                    )
                    client.change(
                        "Notifications", ("attention", "notifications"), False
                    )
                    client.change("Notifications", ("attention", "notifications"), True)
                finally:
                    client.close()
                require(
                    bridge.session_inventory(native, str(project)) == []
                    and native("GET", "/api/credential")["data"] == [],
                    "Provider-free settings fixture changed sessions/credentials.",
                )
            require(
                second_exit == {"code": 0, "forced": False},
                "Restarted private native server did not stop cleanly.",
            )
            require(
                selected(preferences) == ("autoaccept", True)
                and (host / "cli.json").read_bytes() == changed_host,
                "Native restart did not retain private preferences/host separation.",
            )
            print(
                "PASS: production refresh applies changed server config but "
                "retains exact native cli.json; restarted real UI loads both "
                "preferences, confirmed by inverse/native cycles; host unchanged.",
                flush=True,
            )
    finally:
        os.chdir(previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", required=True, type=Path)
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(
        prefix="oc-box-native-preferences-v2-"
    ) as directory:
        exercise(str(arguments.opencode.resolve()), Path(directory))
    print(
        "Native synthetic PTY/config integration only: NOT interactive host/"
        "Podman acceptance, permission enforcement or desktop notification delivery.",
        flush=True,
    )


if __name__ == "__main__":
    main()
