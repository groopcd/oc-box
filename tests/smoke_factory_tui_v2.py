"""Exercise the packaged Factory command with literal keys in a private native PTY.

Run with: python3 -B tests/smoke_factory_tui_v2.py --opencode /path/to/opencode
"""

import argparse
from pathlib import Path
import tempfile

from smoke_activity_timeline_v2 import SESSION, native_fixture, select_command
from smoke_native_preferences_v2 import Client
from smoke_session_sync_v2 import FixtureFailure, require, seed
from smoke_ui_state_v2 import Observer


PREFIX = b"\x1b]778;oc-box-factory:v1:"
OPEN = PREFIX + b"open:" + SESSION.encode() + b"\x07"
COMMAND = "Open Factory"


class FactoryClient(Client):
    def __init__(self, *args, **kwargs):
        self.requests = 0
        self.opens = 0
        self.prefix_tail = b""
        self.open_tail = b""
        super().__init__(*args, **kwargs)

    def feed(self, data):
        prefix_chunk = self.prefix_tail + data
        self.requests += prefix_chunk.count(PREFIX)
        self.prefix_tail = prefix_chunk[1 - len(PREFIX) :]
        open_chunk = self.open_tail + data
        self.opens += open_chunk.count(OPEN)
        self.open_tail = open_chunk[1 - len(OPEN) :]
        super().feed(data)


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
                        client.wait(lambda: client.opens == 1, "exact palette frame")
                        client.watch(COMMAND)
                        client.send(b"/factory")
                        client.wait(
                            lambda: client.labels[COMMAND], "Factory slash choice"
                        )
                        client.send(b"\r")
                        client.wait(lambda: client.opens == 2, "exact slash frame")
                    client.send(b"\x1b")
                    select_command(client, "Exit the", "Exit the app")
                    client.send(b"\r", 0.6)
                except FixtureFailure as error:
                    raise FixtureFailure(f"{label}: {error}") from None
                finally:
                    client.close()
                require(
                    client.requests == client.opens == (2 if allowed else 0),
                    label + " emitted an unexpected Factory frame.",
                )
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
        "PASS: native Factory palette and slash frames, scoped refusals, no native mutation."
    )


if __name__ == "__main__":
    main()
