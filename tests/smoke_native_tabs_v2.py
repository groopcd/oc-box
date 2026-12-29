"""Provider-free native PTY/tab-state integration, not host acceptance.

python3 -B tests/smoke_native_tabs_v2.py --opencode /path/to/opencode-v2

Only fresh private synthetic HOME/XDG directories and a stdio-owned server are
used. No Podman, shared service, real credentials, transcript logging or native
state-file edits. Native opens/closes/picker actions own every tab-state write.
Each new client must open its command palette before checking saved membership.
The helper's production client_command environment bridge is retained; only
its outer Podman exec boundary is replaced with local execution.
"""

import argparse
import contextlib
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from smoke_session_sync_v2 import (
    FixtureFailure,
    bounded,
    private_environment,
    require,
    seed,
)

from oc_box import native_tabs, opencode_compat, workspace_service
from oc_box import oc_box as box
from oc_box import opencode_v2_io as bridge


TERMINAL_QUERY = re.compile(
    rb"\x1b(?:\[(?:[?>]?[0-9;]*[cnu]|\?[0-9;]+\$p|[0-9;]*t)"
    rb"|\](?:10|11);\?(?:\x07|\x1b\\))"
)
TERMINAL_REPLIES = {
    b"\x1b[c": b"\x1b[?6c",
    b"\x1b[0c": b"\x1b[?6c",
    b"\x1b[>c": b"\x1b[>0;0;0c",
    b"\x1b[>0c": b"\x1b[>0;0;0c",
    b"\x1b[5n": b"\x1b[0n",
    b"\x1b[6n": b"\x1b[1;1R",
    b"\x1b[?6n": b"\x1b[?1;1R",
    b"\x1b[?u": b"\x1b[?0u",
    b"\x1b[18t": b"\x1b[8;40;140t",
    b"\x1b[14t": b"\x1b[4;640;1120t",
    b"\x1b[16t": b"\x1b[6;16;8t",
}


class Client:
    """Bounded real PTY; retain only flags and transient label matching state."""

    def __init__(self, binary, env, project, endpoint, selected):
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))

        command = [binary, str(project), "--server", endpoint["url"]]
        if selected:
            command.extend(["--session", selected])
        terminal = (
            "import fcntl,termios,os,sys;"
            "fcntl.ioctl(0,termios.TIOCSCTTY,0);"
            "os.execvpe(sys.argv[1],sys.argv[1:],os.environ)"
        )
        try:
            self.process = subprocess.Popen(
                [sys.executable, "-B", "-c", terminal, *command],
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
        self.close_glyph = False
        self.tail = b""
        self.query_tail = b""
        self.terminal_state = "text"
        self.palette_labels = ()
        self.palette_max = 0
        self.palette_tail = b" "
        self.palette_match = False

    def reply_to_terminal_queries(self, data):
        # A bare PTY does not answer OpenTUI's startup queries. Model the
        # configured xterm and keep only a bounded suffix for split escapes.
        content = self.query_tail + data
        consumed = 0
        for match in TERMINAL_QUERY.finditer(content):
            query = match.group()
            response = TERMINAL_REPLIES.get(query)
            if query.startswith(b"\x1b]10;"):
                response = b"\x1b]10;rgb:ffff/ffff/ffff\x1b\\"
            elif query.startswith(b"\x1b]11;"):
                response = b"\x1b]11;rgb:0000/0000/0000\x1b\\"
            elif query.startswith(b"\x1b[?") and query.endswith(b"$p"):
                response = query[:-2] + b";2$y"
            if response:
                os.write(self.master, response)
            consumed = match.end()
        tail = content[consumed:][-48:]
        escape = tail.find(b"\x1b")
        self.query_tail = tail[escape:] if escape >= 0 else b""

    def observe_palette(self, data):
        # Match printable labels, not bytes inside terminal control strings.
        # SGR can split a label; cursor movement and other controls end it.
        for value in data:
            if self.terminal_state == "escape":
                if value == ord("["):
                    self.terminal_state = "csi"
                    continue
                if value in b"]P^_X":
                    self.terminal_state = "string"
                    continue
                self.terminal_state = "text"
                value = ord(" ")
            elif self.terminal_state == "csi":
                if not 0x40 <= value <= 0x7E:
                    continue
                self.terminal_state = "text"
                if value == ord("m"):
                    continue
                value = ord(" ")
            elif self.terminal_state == "string":
                if value == 27:
                    self.terminal_state = "string-escape"
                elif value == 7:
                    self.terminal_state = "text"
                continue
            elif self.terminal_state == "string-escape":
                self.terminal_state = "text" if value == ord("\\") else "string"
                continue
            elif value == 27:
                self.terminal_state = "escape"
                continue

            if self.palette_labels and not self.palette_match:
                cell = bytes((value,)) if 0x20 <= value < 0x7F else b" "
                self.palette_tail = (self.palette_tail + cell)[-self.palette_max :]
                self.palette_match = any(
                    self.palette_tail.endswith(label) for label in self.palette_labels
                )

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
            self.close_glyph |= "✕".encode() in self.tail + data
            self.tail = data[-3:]
            self.reply_to_terminal_queries(data)
            self.observe_palette(data)

    def send(self, value, settle=0.2):
        os.write(self.master, value)
        self.drain(settle)

    def wait(self, condition, label, timeout=15):
        deadline = time.monotonic() + timeout
        while not condition():
            require(
                self.process.poll() is None and time.monotonic() < deadline,
                "Native tab fixture timed out: " + label + ".",
            )
            self.drain(0.05)

    def x_close(self, index):
        # Source-pinned native horizontal tab width caps at 32 cells. At 140
        # columns two tabs have that width, and their close control is right=1.
        # SGR motion must precede the click: native displays ✕ only on hover.
        column = (index + 1) * 32 - 1
        self.close_glyph = False
        self.send(f"\x1b[<35;{column};1M".encode(), 0.4)
        require(self.close_glyph, "Native X close control did not render on hover.")
        self.send(f"\x1b[<0;{column};1M".encode(), 0.08)
        self.send(f"\x1b[<0;{column};1m".encode(), 0.3)

    def picker(self, title):
        self.send(b"\x10", 0.3)  # Official Ctrl+P command palette.
        self.send(b"Switch session", 0.4)
        self.send(b"\r", 0.6)
        self.send(title.encode(), 0.5)
        self.send(b"\r", 0.3)

    def wait_for_label(self, keys, *labels):
        self.palette_labels = tuple(b" " + label + b" " for label in labels)
        self.palette_max = max(len(item) for item in self.palette_labels)
        self.palette_match = False
        self.palette_tail = b" "
        try:
            self.send(keys)
            self.wait(
                lambda: self.palette_match,
                "/".join(label.decode("ascii") for label in labels),
                timeout=8,
            )
        finally:
            self.palette_labels = ()
            self.palette_max = 0
            self.palette_tail = b" "

    def ready(self):
        # Saved membership may already match before this process can take input.
        self.wait_for_label(
            b"",
            b"Ask anything",
            b"Connect a provider",
            b"SyntheticKeep",
            b"SyntheticClosedNativeTab",
        )
        self.wait_for_label(b"\x10", b"Search commands", b"Commands")
        self.send(b"\x1b")

    def close(self):
        try:
            if self.process.poll() is None:
                try:
                    self.wait_for_label(b"\x10", b"Search commands", b"Commands")
                    # The search field must not itself echo the exact result label.
                    self.wait_for_label(b"Exit the ap", b"Exit the app")
                    self.send(b"\r")
                except OSError:
                    raise FixtureFailure(
                        "Native tab TUI quit transport failed."
                    ) from None
                deadline = time.monotonic() + 8
                while self.process.poll() is None and time.monotonic() < deadline:
                    self.drain(0.1)
            require(self.process.poll() == 0, "Native tab TUI exit failed.")
        finally:
            if self.process.poll() is None:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
            os.close(self.master)


def exercise(binary, root, *, probe=False):
    project = root / "project"
    project.mkdir()
    env = private_environment(root / "native")
    # Match the production private-volume layout, rather than host XDG roots.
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
            "XDG_RUNTIME_DIR": str(root),
        }
    )
    config = home / ".config/opencode"
    config.mkdir(parents=True)
    (config / "cli.json").write_text(
        json.dumps(
            {
                "$schema": "https://opencode.ai/v2/cli.json",
                "tabs": {"mode": "on", "scope": "cwd", "layout": "horizontal"},
                "animations": False,
                "highlights": False,
            }
        )
    )
    release = opencode_compat.version(bounded([binary, "--version"], env, project))
    eligible = release in ("2.3.0", "2.6.1", "2.6.3", "2.6.4", "2.6.5", "2.6.6")
    eligible = eligible and release in native_tabs.AUTO_RESUME_RELEASES
    require(
        native_tabs.supports_web_tabs(release) if probe else eligible,
        "Unexpected native tab fixture release.",
    )
    data = {
        "id": "a" * 32,
        "project": str(project),
        "home": str(home),
        "container": "synthetic-no-podman",
        "opencode_version": release,
    }
    original_run = box.run

    def local_exec(command, **settings):
        marker = command.index(data["container"])
        require(
            command[:3] == ["podman", "exec", "-i"]
            and command[marker + 1 : marker + 6]
            == ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
            "Native tab fixture lost its production client environment bridge.",
        )
        if "input" not in settings:
            settings["stdin"] = subprocess.DEVNULL
        return original_run(
            command[marker + 1 :],
            cwd=project,
            env=command.environment,
            **settings,
        )

    previous = Path.cwd()
    os.chdir(project)
    try:
        with patch.dict(os.environ, env, clear=True), bridge.server(binary) as native:
            connection = {**native.endpoint, "workspace": data["id"]}

            def snapshot():
                with patch.object(box, "run", side_effect=local_exec):
                    return native_tabs.inspect(
                        box, data, connection=connection, timeout=3
                    )

            def inventory():
                return bridge.session_inventory(native, str(project))

            def messages(ident):
                return native("GET", "/api/experimental/session/" + ident + "/export")[
                    "data"
                ]["messages"]

            require(
                snapshot().status == "missing",
                "Fresh synthetic native tab snapshot was not missing.",
            )
            require(
                native("GET", "/api/credential")["data"] == [],
                "Synthetic native tab server inherited credentials.",
            )
            keep = seed(native, "ses_tabs_keep", project, title="SyntheticKeep")
            closed = seed(
                native, "ses_tabs_closed", project, title="SyntheticClosedNativeTab"
            )
            before = {ident: messages(ident) for ident in (keep, closed)}

            @contextlib.contextmanager
            def client(selected, expected):
                process = Client(binary, env, project, native.endpoint, selected)
                try:
                    process.ready()
                    process.wait(
                        lambda: snapshot().tabs == tuple(expected),
                        "expected membership",
                    )
                    process.drain(1.3)
                    yield process
                finally:
                    process.close()

            with client(keep, [keep]):
                pass
            with client(closed, [keep, closed]) as process:
                process.x_close(1)
                process.wait(lambda: snapshot().tabs == (keep,), "X close")
            require(messages(closed) == before[closed], "X close changed history.")
            selected = native_tabs.choose(
                snapshot(), inventory(), closed, directory=str(project)
            )
            require(selected == keep, "Closed newest root remained a default.")
            if release in native_tabs.ATTACH_SAVED_TAB_RELEASES:
                owner = workspace_service.Owner(box, root / "fixture.json", data)
                owner.connection = connection
                owner.publish(closed)
                with patch.object(box, "run", side_effect=local_exec):
                    require(
                        owner.default_session(admission=True) == keep
                        and owner.session == closed,
                        "2.6.7 did not verify the saved replacement for attachment.",
                    )
            with client(selected, [keep]):
                pass
            print(
                f"PASS: native {release} literal X close retains exact history; restart "
                "selects only the remaining open root.",
                flush=True,
            )
            # An additional/default client cannot safely force a stale binding.
            with client(None, [keep]) as process:
                process.drain(0.3)
                process.x_close(0)
                process.wait(lambda: snapshot().tabs == (), "last X close")
            state = snapshot()
            if release in native_tabs.ATTACH_SAVED_TAB_RELEASES:
                with patch.object(box, "run", side_effect=local_exec):
                    require(
                        owner.default_session(admission=True) is None,
                        f"{release} offered an attachment after all tabs were closed.",
                    )
                print(
                    f"PASS: {release} attachment verifies the saved replacement and "
                    "returns no default after the final tab closes.",
                    flush=True,
                )
            require(
                state.status == "valid"
                and native_tabs.choose(
                    state, inventory(), closed, directory=str(project)
                )
                is None
                and native_tabs.revalidate(
                    state, inventory(), keep, directory=str(project)
                )
                is None,
                "Empty native scope fabricated a default binding.",
            )
            expected_ids = {item["id"] for item in inventory()}
            with client(None, []) as process:
                process.drain(1)
                require(snapshot().tabs == (), "Native home resurrected a tab.")
                process.picker("SyntheticClosedNativeTab")
                process.wait(lambda: snapshot().tabs == (closed,), "picker reopen")
            require(
                {item["id"] for item in inventory()} == expected_ids,
                "Empty home/reopen fabricated a conversation.",
            )
            require(
                {ident: messages(ident) for ident in before} == before,
                "Native close/reopen changed exact retained transcripts.",
            )
            require(
                native_tabs.revalidate(
                    snapshot(), inventory(), keep, directory=str(project)
                )
                == closed,
                "Picker-opened root did not become an eligible default.",
            )
            print(
                "PASS: final literal X stays closed on native-home restart; "
                "Ctrl+P Switch session reopens explicitly, with no created "
                "conversation and exact messages retained.",
                flush=True,
            )
    finally:
        os.chdir(previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", required=True, type=Path)
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Test the tab contract before a release audit.",
    )
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="oc-box-native-tabs-v2-") as directory:
        exercise(
            str(arguments.opencode.resolve()), Path(directory), probe=arguments.probe
        )
    print(
        "Native synthetic PTY integration only: NOT interactive host/Podman "
        "acceptance or last-active-tab restoration.",
        flush=True,
    )


if __name__ == "__main__":
    main()
