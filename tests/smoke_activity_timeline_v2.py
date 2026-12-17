"""Smoke-test or preview the native Activity Timeline in private synthetic state."""

import argparse
from contextlib import contextmanager
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from smoke_native_preferences_v2 import Client
from smoke_session_sync_v2 import FixtureFailure, exported, private_environment, require
from smoke_ui_state_v2 import Observer

from oc_box import opencode_v2_io, ui_state
from oc_box import oc_box as box


SESSION = "ses_activity_example"
FINISHED_NOTICES = (("shell", "Shell", 51), ("subagent", "General", 52))


@contextmanager
def project_cwd(project):
    previous = Path.cwd()
    os.chdir(project)
    try:
        yield
    finally:
        os.chdir(previous)


def millis(second):
    return int(
        datetime.fromisoformat(f"2026-11-26T14:32:{second:02}+00:00").timestamp() * 1000
    )


def seed(request, project, *, inline=False):
    def tool(name, created, *, input=None, **timing):
        return {
            "type": "tool",
            "id": f"activity-{name}",
            "name": name,
            "time": {
                "created": millis(created),
                **{key: millis(value) for key, value in timing.items()},
            },
            "state": {
                "status": "completed",
                "input": input or {},
                "content": [{"type": "text", "text": "Synthetic result"}],
            },
        }

    content = []
    if inline:
        # A leading text part takes the assistant boundary ID. The visible
        # shell and edit then carry explicit native tool-part IDs in High.
        content.append({"type": "text", "text": "Inspecting the sample note."})
    content.append(
        tool(
            "shell",
            3,
            input={"command": "head -n 1 demo-notes.txt"} if inline else None,
            ran=7,
            completed=40,
        )
    )
    content.append(tool("read", 4, completed=38))
    if inline:
        content.append(
            tool("edit", 15, input={"path": "demo-notes.txt"}, ran=18, completed=42)
        )
    content.append({"type": "text", "text": "Synthetic activity reply"})

    request(
        "POST",
        "/api/experimental/session/import",
        {
            "info": {
                "id": SESSION,
                "projectID": "global",
                "title": "Synthetic activity session",
                "cost": 0,
                "tokens": {
                    "input": 0,
                    "output": 0,
                    "reasoning": 0,
                    "cache": {"read": 0, "write": 0},
                },
                "time": {"created": millis(1), "updated": millis(50)},
                "location": {"directory": str(project)},
            },
            "messages": [
                {
                    "id": "msg_activity_1",
                    "type": "user",
                    "time": {"created": millis(1)},
                    "text": "Synthetic activity prompt",
                },
                {
                    "id": "msg_activity_2",
                    "type": "assistant",
                    "agent": "build",
                    "model": {
                        "id": "synthetic-model",
                        "providerID": "synthetic-provider",
                    },
                    "time": {"created": millis(2), "completed": millis(49)},
                    "content": content,
                },
                {
                    "id": "msg_activity_3",
                    "type": "idle",
                    "outcome": "succeeded",
                    "time": {"created": millis(50)},
                },
                *(
                    {
                        "id": f"msg_activity_notice_{second}",
                        "type": "synthetic",
                        "text": "Synthetic background result",
                        "description": "Review the sample note",
                        "metadata": {
                            "source": source,
                            "state": "completed",
                            "agent": "general",
                        },
                        "time": {"created": millis(second)},
                    }
                    for source, _, second in FINISHED_NOTICES
                    if inline
                ),
            ],
            "location": {"directory": str(project)},
        },
    )


def select_command(client, query, title):
    client.watch("Search commands", "Commands")
    client.send(b"\x10")
    client.wait(lambda: any(client.labels.values()), "command palette")
    client.watch(title)
    client.send(query.encode())
    client.wait(lambda: client.labels[title], title)


@contextmanager
def native_fixture(binary, root, *, include_addons, inline=False, dialog_mode=None):
    project = root / "project"
    project.mkdir()
    env = private_environment(root / "native")
    env.update(TERM="xterm-256color", COLORTERM="truecolor", TZ="UTC")
    env["OC_BOX_STATE_HOME"] = str(root / "oc-box-state")
    config = Path(env["XDG_CONFIG_HOME"]) / "opencode"
    config.mkdir(exist_ok=True)
    destination = config / "plugins/oc-box-ui-state"
    destination.mkdir(parents=True)
    package = Path(__file__).resolve().parents[1] / "src/oc_box"
    for name, content in ui_state.package_sources(
        package, include_addons=include_addons, inline_timestamps=inline
    ).items():
        (destination / name).write_bytes(content)
    # Use the same combined package discovery as the owning workspace. The
    # native service and its plugin policy are synthetic, with no providers.
    server_config = json.loads(env["OPENCODE_CONFIG_CONTENT"])
    plugins = [str(destination)]
    if dialog_mode is not None:
        probe = destination.parent / "oc-box-dialog-probe"
        probe.mkdir()
        (probe / "package.json").write_text(
            json.dumps(
                {
                    "name": "oc-box-dialog-probe",
                    "type": "module",
                    "exports": {"./tui": "./tui.js"},
                }
            )
        )
        # Observe the real TUI input mode without recording any terminal output.
        (probe / "tui.js").write_text(f"""\
import {{ writeFileSync }} from "node:fs"
import {{ Plugin }} from "@opencode/plugin/tui"
import {{ createEffect }} from "solid-js"
export default Plugin.define({{
  id: "oc-box-dialog-probe",
  setup(context) {{
    return context.ui.slot({{ append: "app", render() {{
      createEffect(() => writeFileSync({json.dumps(str(dialog_mode))},
        context.keymap.mode.current() === "modal" ? "modal" : "other"))
      return null
    }} }})
  }},
}})
""")
        plugins.append(str(probe))
    server_config.update({"plugins": plugins, "policies": []})
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps(server_config)
    cli_config = config / "cli.json"
    cli_config.write_text(
        json.dumps(
            {
                "highlights": False,
                "animations": False,
                **(
                    {
                        "session": {
                            "verbosity": "high",
                            "grouping": "none",
                            "sidebar": "hide",
                        }
                    }
                    if inline
                    else {}
                ),
            }
        )
    )
    with (
        project_cwd(project),
        patch.dict(os.environ, env, clear=True),
        opencode_v2_io.server(binary, startup_deadline=time.monotonic() + 30) as native,
    ):
        require(
            native("GET", "/api/credential") == {"data": []},
            "Unexpected native credentials.",
        )
        seed(native, project, inline=inline)
        seeded = native("GET", f"/api/session/{SESSION}")["data"]
        require(
            isinstance(seeded, dict) and seeded.get("id") == SESSION,
            "The synthetic session was not visible after import.",
        )
        yield project, env, cli_config, native


def exercise(binary, root):
    dialog_mode = root / "dialog-mode"

    def has_mode(expected):
        return dialog_mode.is_file() and dialog_mode.read_text() == expected

    with native_fixture(
        binary, root, include_addons=True, dialog_mode=dialog_mode
    ) as fixture:
        project, env, cli_config, native = fixture
        before = exported(native, SESSION)
        inbox = f"/api/session/{SESSION}/inbox"
        checks = [native("GET", route) for route in (inbox, "/api/session/active")]
        with Observer(native.endpoint) as observer:
            endpoint = {**native.endpoint, "url": observer.url}
            for enabled, missing in ((True, False), (False, False), (True, True)):
                if missing:
                    # The prior clients have exited. Only remove the optional
                    # module from this run's fresh synthetic plugin package.
                    (
                        cli_config.parent
                        / "plugins/oc-box-ui-state/activity_timeline_tui.tsx"
                    ).unlink()
                client = Client(
                    binary,
                    {**env, **({"OC_BOX_ACTIVITY_TIMELINE": "1"} if enabled else {})},
                    project,
                    endpoint,
                    cli_config,
                    session_id=SESSION,
                )
                try:
                    client.watch("Synthetic activity reply")
                    client.wait(
                        lambda: client.labels["Synthetic activity reply"],
                        "synthetic session",
                    )
                    available = enabled and not missing
                    ready = (
                        "Open activity timeline" if available else "No results found"
                    )
                    select_command(client, "activity timeline", ready)
                    if available:
                        labels = (
                            "Loaded transcript",
                            "2026-11-26 14:32:07 +00:00",
                            "shell invoked",
                            "2026-11-26 14:32:04 +00:00",
                            "read call created",
                            "invocation time unknown",
                            "2026-11-26 14:32:02 +00:00",
                            "2026-11-26 14:32:01 +00:00",
                        )
                        client.watch(*labels)
                        client.send(b"\r")
                        for label in labels:
                            client.wait(
                                lambda: client.labels[label],
                                "activity dialog: " + label,
                            )
                        client.wait(
                            lambda: has_mode("modal"), "activity dialog owns input"
                        )
                        client.send(b"\x1b")
                        client.wait(
                            lambda: has_mode("other"),
                            "Escape closes the activity dialog",
                        )
                        client.watch("Open activity timeline")
                        client.send(b"/activity-time")
                        client.wait(
                            lambda: client.labels["Open activity timeline"],
                            "slash command after closing the dialog",
                        )
                        client.watch("Loaded transcript")
                        client.send(b"\r")
                        client.wait(
                            lambda: client.labels["Loaded transcript"],
                            "activity dialog from slash command",
                        )
                        client.wait(
                            lambda: has_mode("modal"),
                            "reopened activity dialog owns input",
                        )
                    client.send(b"\x1b")
                    client.wait(
                        lambda: has_mode("other"), "Escape restores nonmodal input"
                    )
                    select_command(client, "Exit the", "Exit the app")
                    client.send(b"\r", 0.6)
                finally:
                    client.close()
            require(
                observer.bad_posts == 0 and not observer.errors,
                "Unexpected native mutation or observer error.",
            )
        after = exported(native, SESSION)
        require(
            before["messages"] == after["messages"],
            "Opening the dialog changed native messages.",
        )
        require(
            before["info"]["tokens"] == after["info"]["tokens"],
            "Opening the dialog changed native token usage.",
        )
        require(
            checks
            == [native("GET", route) for route in (inbox, "/api/session/active")],
            "Opening the dialog changed native work state.",
        )


def exercise_inline(binary, root):
    stamps = tuple(
        f"2026-11-26 14:32:{second:02} +00:00"
        for second in (
            1,
            7,
            18,
            49,
            *(second for _, _, second in FINISHED_NOTICES),
        )
    )
    notices = tuple(f"{actor} finished" for _, actor, _ in FINISHED_NOTICES)
    ambiguous = "2026-11-26 14:32:04 +00:00"
    with native_fixture(binary, root, include_addons=True, inline=True) as fixture:
        project, env, cli, native = fixture
        before = exported(native, SESSION)
        inbox = f"/api/session/{SESSION}/inbox"
        checks = [native("GET", route) for route in (inbox, "/api/session/active")]
        with Observer(native.endpoint) as observer:
            endpoint = {**native.endpoint, "url": observer.url}
            for enabled, missing in ((True, False), (False, False), (True, True)):
                if missing:
                    (
                        cli.parent / "plugins/oc-box-ui-state/inline_timestamps_tui.mjs"
                    ).unlink()
                client = Client(
                    binary,
                    {
                        **env,
                        "OC_BOX_ACTIVITY_TIMELINE": "1",
                        **({"OC_BOX_INLINE_TIMESTAMPS": "1"} if enabled else {}),
                    },
                    project,
                    endpoint,
                    cli,
                    session_id=SESSION,
                )
                try:
                    client.watch(
                        "Synthetic activity reply", ambiguous, *stamps, *notices
                    )
                    client.wait(
                        lambda: client.labels["Synthetic activity reply"],
                        "native transcript",
                    )
                    client.wait(
                        lambda: all(client.labels[label] for label in notices),
                        "native finished notices",
                    )
                    if enabled and not missing:
                        client.wait(
                            lambda: all(client.labels[stamp] for stamp in stamps),
                            "inline prompt, assistant reply, tool and finished-notice timestamps",
                        )
                    else:
                        client.drain(0.3)
                        require(
                            not any(client.labels[stamp] for stamp in stamps),
                            "Unexpected inline timestamp.",
                        )
                    require(
                        not client.labels[ambiguous], "A grouped read was mislabeled."
                    )
                    select_command(
                        client, "activity timeline", "Open activity timeline"
                    )
                    client.send(b"\x1b")
                    select_command(client, "Exit the", "Exit the app")
                    client.send(b"\r", 0.6)
                finally:
                    client.close()
            require(
                observer.bad_posts == 0 and not observer.errors,
                "Unexpected native mutation or observer error.",
            )
        after = exported(native, SESSION)
        require(
            before["messages"] == after["messages"]
            and before["info"]["tokens"] == after["info"]["tokens"],
            "Inline timestamps changed history or token usage.",
        )
        require(
            checks
            == [native("GET", route) for route in (inbox, "/api/session/active")],
            "Inline timestamps changed native work state.",
        )


def demo(binary, root, setting, *, inline=False):
    addon = "inline-timestamps" if inline else "activity-timeline"
    with native_fixture(
        binary, root, include_addons=setting == "on" and not inline, inline=inline
    ) as fixture:
        project, env, _cli_config, native = fixture
        path, workspace = box.create_workspace(project, "tumbleweed")
        print(f"{addon} demo · native OpenCode · read-only synthetic session")
        require(
            box.main(["addon", addon, setting]) == 0,
            "The synthetic add-on preference could not be saved.",
        )
        enabled = box.workspace_ui_preferences(path, workspace)["addons"][addon]
        if inline:
            print(
                "Look below the prompt, tool rows and finished notices for matched inline timestamps."
                if enabled
                else "Inline timestamps are off; the native transcript should have no added timestamps."
            )
        elif enabled:
            print(
                "Look for Open activity timeline in Ctrl+P. If the add-on is unavailable, the TUI still opens normally."
            )
        else:
            print(
                "Inside the TUI: Ctrl+P → search for activity timeline; no command is listed."
            )
        if not inline:
            print("Esc closes the panel.")
        print("Use Ctrl+P → Exit the app to leave.", flush=True)
        with Observer(native.endpoint, read_only=True) as observer:
            client_env = {**env, "OPENCODE_PASSWORD": native.endpoint["password"]}
            if enabled:
                client_env[
                    "OC_BOX_INLINE_TIMESTAMPS" if inline else "OC_BOX_ACTIVITY_TIMELINE"
                ] = "1"
            return subprocess.run(
                [binary, str(project), "--server", observer.url, "--session", SESSION],
                cwd=project,
                env=client_env,
                timeout=900,
                check=False,
            ).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--opencode",
        required=True,
        type=lambda value: str(Path(value).resolve(strict=True)),
    )
    parser.add_argument(
        "--demo",
        choices=("on", "off"),
        help="open an interactive, read-only synthetic session with this saved add-on setting",
    )
    parser.add_argument(
        "--inline", action="store_true", help="use the stock inline-timestamps add-on"
    )
    args = parser.parse_args()
    if args.demo is not None and not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("--demo needs an interactive terminal")
    with tempfile.TemporaryDirectory(prefix="oc-box-activity-timeline-") as directory:
        if args.demo is not None:
            try:
                return demo(
                    args.opencode, Path(directory), args.demo, inline=args.inline
                )
            except KeyboardInterrupt:
                return 130
            except (
                FixtureFailure,
                OSError,
                ValueError,
                KeyError,
                subprocess.SubprocessError,
            ):
                print(
                    "Could not open the isolated demo: this OpenCode did not provide "
                    "the required private service or session-import behavior. "
                    "This does not prevent normal oc-box use.",
                    file=sys.stderr,
                )
                return 1
        if args.inline:
            exercise_inline(args.opencode, Path(directory))
        else:
            exercise(args.opencode, Path(directory))
    if args.inline:
        print(
            "Stock inline timestamps verified; ambiguous rows skipped, activity dialog retained, history and tokens unchanged."
        )
        return 0
    print(
        "Native activity dialog: open, Escape, dates, invocation times and load-failure fallback verified; messages, tokens and work state unchanged."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
