"""Exercise the packaged Factory command with literal keys in a private native PTY.

Run with:
uv run --no-project --with pyte python3 -B tests/smoke_factory_tui_v2.py --opencode /path/to/opencode
"""

import argparse
from pathlib import Path
import re
import tempfile

import pyte

from smoke_activity_timeline_v2 import SESSION, native_fixture, select_command
from smoke_native_preferences_v2 import Client
from smoke_session_sync_v2 import FixtureFailure, require, seed
from smoke_ui_state_v2 import Observer


COMMAND = "Open Factory"
# What /factory says in a window whose host offers no channel for the screens.
OFF = "Factory's screens are off in this window."


class FactoryClient(Client):
    """Also keeps the screen: a toast is drawn in pieces."""

    def __init__(self, *args, **kwargs):
        self.screen = pyte.Screen(140, 40)
        self.stream = pyte.ByteStream(self.screen)
        super().__init__(*args, **kwargs)

    def feed(self, data):
        self.stream.feed(data)
        super().feed(data)

    def says(self, sentence):
        # The message wraps inside the toast's frame.
        lines = (re.split("\u2503", line) for line in self.screen.display)
        toast = " ".join(parts[-2] for parts in lines if len(parts) > 2)
        return sentence in " ".join(toast.split())


def exercise(binary, root):
    opted_in = {"OC_BOX_FACTORY_TUI": "1", "OC_BOX_CONTAINER": "1"}
    reserved = "ses_" + "a" * 32
    with native_fixture(binary, root, include_addons=False) as fixture:
        project, env, cli, native = fixture
        seed(native, reserved, project)
        with Observer(native.endpoint) as observer:
            endpoint = {**native.endpoint, "url": observer.url}
            cases = (
                ("owner", opted_in, SESSION, "Synthetic activity reply", True),
                (
                    "disabled",
                    {"OC_BOX_CONTAINER": "1"},
                    SESSION,
                    "Synthetic activity reply",
                    False,
                ),
                (
                    "outside container",
                    {"OC_BOX_FACTORY_TUI": "1"},
                    SESSION,
                    "Synthetic activity reply",
                    False,
                ),
                ("Factory-owned", opted_in, reserved, "SYNTHETIC_" + reserved, False),
            )
            for label, flags, session, ready, allowed in cases:
                client = FactoryClient(
                    binary, {**env, **flags}, project, endpoint, cli, session_id=session
                )
                try:
                    client.watch(ready)
                    client.wait(lambda: client.labels[ready], label + " session")
                    client.drain(0.3)
                    select_command(
                        client,
                        "open factory",
                        COMMAND if allowed else "No results found",
                    )
                    client.send(b"\r")
                    if allowed:
                        client.wait(lambda: client.says(OFF), "the palette's answer")
                        client.wait(lambda: not client.says(OFF), "the message to go")
                        client.watch(COMMAND)
                        client.send(b"/factory")
                        client.wait(
                            lambda: client.labels[COMMAND], "Factory slash choice"
                        )
                        client.send(b"\r")
                        client.wait(lambda: client.says(OFF), "the slash answer")
                    client.send(b"\x1b")
                    select_command(client, "Exit the", "Exit the app")
                    client.send(b"\r", 0.6)
                except FixtureFailure as error:
                    raise FixtureFailure(f"{label}: {error}") from None
                finally:
                    client.close()
            require(
                observer.bad_posts == 0 and not observer.errors,
                "Unexpected native mutation or observer error.",
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="oc-box-factory-tui-v2-") as temporary:
        exercise(str(args.opencode.resolve()), Path(temporary))
    print(
        "PASS: native Factory palette and slash command, scoped refusals, no native mutation."
    )


if __name__ == "__main__":
    main()
