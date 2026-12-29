"""Unit tests for Phase 1 live Studio commands, tab RPC, timestamps, and web prefs."""

import base64
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import (
    oc_box as box,
    ui_state,
    web_studio_attach as attach,
    web_studio_commands as cmds,
    web_studio_conversation as conv,
    workspace_preferences as prefs,
)


def _make_fake_owner(api_fn, *, ui_binding=None):
    fake = object.__new__(attach.AttachedStudioOwner)
    fake._connection = {"workspace": "a" * 32}
    if ui_binding is not None:
        fake._connection["ui_state"] = ui_binding
    fake.owner = SimpleNamespace(
        box=SimpleNamespace(container_project=lambda d: "/proj/demo")
    )
    fake.data = {"id": "a" * 32, "container": "c1", "project": "/proj/demo"}
    fake.api_request = api_fn
    return fake


class WebPreferencesPersistenceTests(unittest.TestCase):
    def test_web_dashboard_preferences_roundtrip_and_validation(self):
        with tempfile.TemporaryDirectory(prefix="studio-web-prefs-") as td:
            root = Path(td)
            state = root / "state"
            proj = root / "demo"
            state.mkdir(mode=0o700)
            proj.mkdir(mode=0o700)
            with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(state)}):
                ws_path, ws_data = box.create_workspace(proj, "tumbleweed")
                ws_data["opencode_version"] = "2.5.1"
                box.atomic_json(ws_path, ws_data)

                # Absent file keeps exact legacy read() shape while Studio defaults inline_timestamps=True
                self.assertEqual(
                    prefs.read(ws_path, ws_data["id"]), {"host_drop": True}
                )
                fake = object.__new__(attach.AttachedStudioOwner)
                fake._connection = {"workspace": ws_data["id"]}
                fake.data = ws_data
                fake.owner = SimpleNamespace(box=box, path=ws_path)
                initial = fake.live_settings_read()["dashboard"]
                self.assertEqual(
                    initial,
                    {
                        "auto_refresh": True,
                        "refresh_interval": 2,
                        "theme": "navy",
                        "inline_timestamps": True,
                        "session_blink": True,
                    },
                )

                saved = fake.live_settings_write(
                    {
                        "section": "dashboard",
                        "values": {
                            "auto_refresh": False,
                            "refresh_interval": 15,
                            "theme": "slate",
                            "inline_timestamps": False,
                            "session_blink": False,
                        },
                    }
                )
                self.assertTrue(saved["ok"], saved)
                self.assertEqual(
                    saved["settings"]["dashboard"],
                    {
                        "auto_refresh": False,
                        "refresh_interval": 15,
                        "theme": "slate",
                        "inline_timestamps": False,
                        "session_blink": False,
                    },
                )

                # Reloading from disk preserves saved dashboard preferences
                reloaded = fake.live_settings_read()["dashboard"]
                self.assertEqual(reloaded["refresh_interval"], 15)
                self.assertEqual(reloaded["theme"], "slate")
                self.assertFalse(reloaded["inline_timestamps"])
                self.assertFalse(reloaded["session_blink"])
                self.assertFalse(reloaded["auto_refresh"])

                # Invalid values fail closed without mutating saved state
                for bad in (
                    {"refresh_interval": 0},
                    {"refresh_interval": 61},
                    {"refresh_interval": True},
                    {"theme": "neon"},
                    {"inline_timestamps": "yes"},
                    {"session_blink": "no"},
                ):
                    res = fake.live_settings_write(
                        {"section": "dashboard", "values": bad}
                    )
                    self.assertFalse(res["ok"], bad)
                self.assertEqual(
                    fake.live_settings_read()["dashboard"]["refresh_interval"], 15
                )

                with self.assertRaises(prefs.PreferenceError):
                    prefs.set_preferences(ws_path, ws_data["id"], web={"bogus": True})


class UiStateTabActionTests(unittest.TestCase):
    def test_request_tab_action_valid_and_fail_closed(self):
        meta = {"available": True, "generation": "1" * 32, "ownerClient": "2" * 32}
        calls = []

        def req(method, route, body):
            calls.append((method, route, body))
            return {"output": {"accepted": True}}

        self.assertTrue(
            ui_state.request_tab_action(meta, "/proj/demo", "close", "ses_abc", req)
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "POST")
        self.assertIn("/api/rpc/oc-box.ui-state/tabAction", calls[0][1])
        self.assertEqual(calls[0][2]["input"]["action"], "close")
        self.assertEqual(calls[0][2]["input"]["sessionID"], "ses_abc")

        self.assertFalse(
            ui_state.request_tab_action(meta, "/proj/demo", "delete", "ses_abc", req)
        )
        self.assertFalse(
            ui_state.request_tab_action(
                meta,
                "/proj/demo",
                "open",
                "ses_abc",
                lambda *a: {"output": {"accepted": False}},
            )
        )
        self.assertFalse(
            ui_state.request_tab_action(
                meta,
                "/proj/demo",
                "close",
                "ses_abc",
                lambda *a: (_ for _ in ()).throw(RuntimeError("down")),
            )
        )


class LiveConversationTimestampAndRevertTests(unittest.TestCase):
    def test_live_projection_includes_created_completed_and_revert_strict_omits_them(
        self,
    ):
        user_raw = {
            "id": "msg_user1",
            "type": "user",
            "text": "hello",
            "time": {"created": 1_700_000_001_000},
        }
        asst_raw = {
            "id": "msg_asst1",
            "type": "assistant",
            "content": [{"type": "text", "text": "world"}],
            "time": {"created": 1_700_000_002_000, "completed": 1_700_000_005_000},
        }
        live_u = conv._project_live_message(user_raw, set(), ())
        live_a = conv._project_live_message(asst_raw, set(), ())
        self.assertEqual(live_u["created"], 1_700_000_001_000)
        self.assertNotIn("completed", live_u)
        self.assertEqual(live_a["created"], 1_700_000_002_000)
        self.assertEqual(live_a["completed"], 1_700_000_005_000)

        shell_raw = {
            "id": "msg_sh1",
            "type": "shell",
            "shellID": "sh_1",
            "command": "git status",
            "status": "completed",
            "exit": 0,
            "output": "On branch devel\n",
            "time": {"created": 1_700_000_006_000},
        }
        live_sh = conv._project_live_message(shell_raw, set(), ())
        self.assertEqual(live_sh["role"], "assistant")
        self.assertIn("$ git status", live_sh["text"])
        self.assertIn("On branch devel", live_sh["text"])

        strict_u = conv._project_message(user_raw, set(), ())
        self.assertNotIn("created", strict_u)


class LiveSessionRailActivityTests(unittest.TestCase):
    def test_rail_tracks_running_and_assistant_only_updates(self):
        state = {
            "active": {"ses_tab1": {"type": "running"}},
            "updated": {"ses_tab1": 100, "ses_tab2": 100},
            "last_msg": {
                "ses_tab1": {"id": "msg_a1", "type": "assistant"},
                "ses_tab2": {"id": "msg_u1", "type": "user"},
            },
        }

        def api(method, path, value=None):
            if path.startswith("/api/session?"):
                return {
                    "data": [
                        {
                            "id": "ses_tab1",
                            "title": "Tab 1",
                            "time": {
                                "created": 1,
                                "updated": state["updated"]["ses_tab1"],
                            },
                        },
                        {
                            "id": "ses_tab2",
                            "title": "Tab 2",
                            "time": {
                                "created": 1,
                                "updated": state["updated"]["ses_tab2"],
                            },
                        },
                    ]
                }
            if path == "/api/session/active":
                return {"data": dict(state["active"])}
            if "/message?limit=1&order=desc&type=assistant" in path:
                sid = path.split("/")[3]
                msg = state["last_msg"][sid]
                return {"data": [msg] if msg.get("type") == "assistant" else []}
            return {}

        fake = _make_fake_owner(api)
        fake._open_tui_tabs = lambda **_options: (
            ["ses_tab1", "ses_tab2"],
            "valid",
            "ses_tab1",
        )

        # Poll 1: baselines updated without extra message peeks
        r1 = fake.live_session_rail(active_session="ses_tab1")
        by1 = {item["id"]: item for item in r1["tuiTabs"]}
        self.assertTrue(by1["ses_tab1"]["running"])
        self.assertFalse(by1["ses_tab2"]["running"])
        self.assertEqual(by1["ses_tab2"]["lastAssistant"], "")

        # Poll 2: Tab 2 gets renamed (updated bumps, old assistant msg predates old_u) -> no false blink
        state["updated"]["ses_tab2"] = 200
        state["last_msg"]["ses_tab2"] = {
            "id": "msg_old",
            "type": "assistant",
            "time": {"created": 50},
        }
        r2 = fake.live_session_rail(active_session="ses_tab1")
        by2 = {item["id"]: item for item in r2["tuiTabs"]}
        self.assertEqual(by2["ses_tab2"]["lastAssistant"], "")

        # Poll 3: Tab 2 gets a fast assistant reply between polls -> lastAssistant updates!
        state["updated"]["ses_tab2"] = 300
        state["last_msg"]["ses_tab2"] = {
            "id": "msg_a2",
            "type": "assistant",
            "time": {"created": 280},
        }
        r3 = fake.live_session_rail(active_session="ses_tab1")
        by3 = {item["id"]: item for item in r3["tuiTabs"]}
        self.assertEqual(by3["ses_tab2"]["lastAssistant"], "msg_a2")


class LiveSlashCommandsAndTabsTests(unittest.TestCase):
    def test_command_catalog_and_all_actions(self):
        calls = []
        session_state = {
            "id": "ses_active",
            "title": "Original",
            "agent": "build",
            "model": {"providerID": "copilot", "id": "gpt-5"},
            "time": {"created": 1, "updated": 2},
        }
        messages = [
            {"id": "msg_u2", "type": "user", "text": "second"},
            {"id": "msg_a1", "type": "assistant", "content": []},
            {"id": "msg_u1", "type": "user", "text": "first"},
        ]

        def api(method, path, value=None):
            calls.append((method, path, value))
            if path.startswith("/api/command"):
                return {
                    "data": [
                        {"name": "review", "description": "Review changes"},
                        {"name": "github:pr", "description": "MCP PR prompt"},
                    ]
                }
            if path.startswith("/api/skill"):
                return {
                    "data": [
                        {"id": "opencode", "name": "OpenCode", "description": "Docs"}
                    ]
                }
            if path.startswith("/api/agent"):
                return {
                    "data": [
                        {
                            "id": "build",
                            "name": "Build",
                            "mode": "primary",
                            "hidden": False,
                        },
                        {
                            "id": "secret",
                            "name": "Secret",
                            "mode": "subagent",
                            "hidden": True,
                        },
                    ]
                }
            if path.startswith("/api/provider"):
                return {"data": [{"id": "copilot", "name": "GitHub Copilot"}]}
            if path.startswith("/api/model"):
                return {
                    "data": [
                        {
                            "id": "gpt-5",
                            "providerID": "copilot",
                            "name": "GPT-5",
                            "enabled": True,
                            "variants": [{"id": "high", "label": "High"}],
                        }
                    ]
                }
            if path.startswith("/api/mcp"):
                return {
                    "data": [
                        {
                            "name": "exa",
                            "status": {"status": "connected"},
                            "title": "Exa",
                        }
                    ]
                }
            if path == "/api/session/ses_active" and method == "GET":
                return {"data": dict(session_state)}
            if path == "/api/session/ses_child" and method == "GET":
                return {
                    "data": {
                        "id": "ses_child",
                        "parentID": "ses_active",
                        "time": {"created": 1, "updated": 2},
                    }
                }
            if path == "/api/session/ses_active" and method == "PATCH":
                session_state["title"] = value["title"]
                return None
            if path == "/api/session/ses_active/message?limit=40&order=desc&type=user":
                return {"data": [m for m in messages if m["type"] == "user"]}
            if path == "/api/session/active":
                return {"data": {}}
            if path == "/api/session/ses_active/revert/stage":
                session_state["revert"] = {"messageID": value["messageID"]}
                return {"data": session_state["revert"]}
            if path == "/api/session/ses_active/revert" and method == "DELETE":
                session_state.pop("revert", None)
                return None
            if path == "/api/session/ses_active/revert/commit":
                session_state.pop("revert", None)
                return None
            if path == "/api/session/ses_active/fork":
                return {"data": {"id": "ses_forked", "title": "Forked"}}
            if path == "/api/session/ses_active/interrupt":
                return {"interrupted": True}
            if path == "/api/session/ses_active/diff":
                return {
                    "data": [
                        {
                            "file": "a.py",
                            "status": "modified",
                            "additions": 3,
                            "deletions": 1,
                            "patch": "+x",
                        }
                    ]
                }
            if path == "/api/session/ses_active/generate":
                return {"data": {"text": "Quick side answer", "cost": 0.001}}
            if path.startswith("/api/experimental/session/ses_active/export"):
                return {"data": {"session": "ses_active", "messages": []}}
            if path == "/api/session" and method == "POST":
                return {
                    "data": {
                        "id": "ses_new1",
                        "title": "New Chat",
                        "time": {"created": 10, "updated": 10},
                    }
                }
            if path == "/api/session/ses_new1" and method == "GET":
                return {
                    "data": {
                        "id": "ses_new1",
                        "title": "New Chat",
                        "time": {"created": 10, "updated": 10},
                    }
                }
            if path == "/api/session/ses_new1/prompt" and method == "POST":
                return {
                    "data": {
                        "id": "msg_1",
                        "sessionID": "ses_new1",
                        "type": "user",
                        "delivery": "queue",
                    }
                }
            if "/api/rpc/oc-box.ui-state/tabAction" in path:
                return {"output": {"accepted": True}}
            return None

        ui_binding = {
            "available": True,
            "generation": "1" * 32,
            "ownerClient": "2" * 32,
        }
        fake = _make_fake_owner(api, ui_binding=ui_binding)

        cat = fake.live_command_catalog("ses_active")
        self.assertEqual([c["name"] for c in cat["commands"]], ["review", "github:pr"])
        self.assertEqual([a["id"] for a in cat["agents"]], ["build"])
        self.assertEqual(cat["models"][0]["providerName"], "GitHub Copilot")
        self.assertEqual(cat["models"][0]["variants"], ["high"])
        self.assertEqual(cat["current"]["agent"], "build")

        # Undo steps back turn-by-turn, then redo restores
        u1 = fake.live_run_command("ses_active", {"action": "undo"})
        self.assertTrue(u1["ok"])
        self.assertEqual(u1["revert"]["messageID"], "msg_u2")
        u2 = fake.live_run_command("ses_active", {"action": "undo"})
        self.assertTrue(u2["ok"])
        self.assertEqual(u2["revert"]["messageID"], "msg_u1")
        u3 = fake.live_run_command("ses_active", {"action": "undo"})
        self.assertFalse(u3["ok"])

        # Sending a server command commits the staged revert automatically!
        b64 = base64.b64encode(b"hello").decode("ascii")
        rcmd = fake.live_run_command(
            "ses_active",
            {
                "action": "command",
                "name": "review",
                "text": "HEAD~1",
                "files": [{"name": "note.txt", "mime": "text/plain", "data": b64}],
            },
        )
        self.assertTrue(rcmd["ok"])
        self.assertEqual(rcmd["status"], "queued")
        self.assertNotIn("revert", session_state)

        # Rename, model, agent, compact, interrupt, mcps, diff, btw, export, reload, fork, shell
        self.assertTrue(
            fake.live_run_command(
                "ses_active", {"action": "rename", "title": "Renamed"}
            )["ok"]
        )
        self.assertTrue(
            fake.live_run_command(
                "ses_active",
                {
                    "action": "model",
                    "model": {
                        "providerID": "copilot",
                        "id": "gpt-5",
                        "variant": "high",
                    },
                },
            )["ok"]
        )
        self.assertTrue(
            fake.live_run_command("ses_active", {"action": "agent", "agent": "build"})[
                "ok"
            ]
        )
        self.assertTrue(
            fake.live_run_command("ses_active", {"action": "compact"})["ok"]
        )
        self.assertTrue(
            fake.live_run_command("ses_active", {"action": "interrupt"})["interrupted"]
        )
        self.assertEqual(
            fake.live_run_command("ses_active", {"action": "mcps"})["servers"][0][
                "status"
            ],
            "connected",
        )
        self.assertEqual(
            fake.live_run_command("ses_active", {"action": "diff"})["files"][0][
                "additions"
            ],
            3,
        )
        self.assertEqual(
            fake.live_run_command("ses_active", {"action": "btw", "prompt": "Why?"})[
                "text"
            ],
            "Quick side answer",
        )
        self.assertEqual(
            fake.live_run_command("ses_active", {"action": "export"})["filename"],
            "ses_active.json",
        )
        self.assertTrue(fake.live_run_command("ses_active", {"action": "reload"})["ok"])
        self.assertTrue(
            fake.live_run_command(
                "ses_active", {"action": "shell", "command": "git status"}
            )["ok"]
        )
        forked = fake.live_run_command("ses_active", {"action": "fork"})
        self.assertEqual(forked["switchSession"], "ses_forked")
        self.assertTrue(forked["tuiSynced"])

        # Lazy create_and_send refuses empty input BEFORE calling POST /api/session
        before_creates = sum(
            1 for m, p, _ in calls if m == "POST" and p == "/api/session"
        )
        bad = fake.live_session_tab_action(
            "ses_active", {"action": "create_and_send", "text": "   "}
        )
        self.assertFalse(bad["ok"])
        after_bad = sum(1 for m, p, _ in calls if m == "POST" and p == "/api/session")
        self.assertEqual(before_creates, after_bad)

        # Valid create_and_send creates session, opens TUI tab, and queues prompt
        created = fake.live_session_tab_action(
            "ses_active",
            {"action": "create_and_send", "text": "Start fresh", "agent": "build"},
        )
        self.assertTrue(created["ok"])
        self.assertEqual(created["status"], "queued")
        self.assertEqual(created["switchSession"], "ses_new1")
        self.assertTrue(created["tuiSynced"])

        # Close tab notifies TUI RPC without deleting/archiving the session
        closed = fake.live_session_tab_action(
            "ses_active", {"action": "close_tab", "sessionID": "ses_new1"}
        )
        self.assertTrue(closed["ok"])
        self.assertTrue(closed["tuiSynced"])
        self.assertFalse(
            any(m == "DELETE" and p == "/api/session/ses_new1" for m, p, _ in calls)
        )

        # open_tab refuses child sessions so non-root tabs never enter ui_state
        child_open = fake.live_session_tab_action(
            "ses_active", {"action": "open_tab", "sessionID": "ses_child"}
        )
        self.assertFalse(child_open["ok"])

        # export returns structured data (not double-encoded content)
        exp = fake.live_run_command("ses_active", {"action": "export"})
        self.assertTrue(exp["ok"])
        self.assertEqual(
            exp["data"], {"data": {"session": "ses_active", "messages": []}}
        )

    def test_compact_and_skill_uncertain_dispatch_returns_unconfirmed(self):
        def failing_api(method, path, value=None):
            if path == "/api/session/ses_active" and method == "GET":
                return {
                    "data": {
                        "id": "ses_active",
                        "title": "Active",
                        "time": {"created": 1, "updated": 2},
                    }
                }
            raise RuntimeError("simulated post-dispatch disconnect")

        fake = _make_fake_owner(failing_api)
        c_res = fake.live_run_command("ses_active", {"action": "compact"})
        self.assertFalse(c_res["ok"])
        self.assertEqual(c_res["status"], "unconfirmed")

        s_res = fake.live_run_command(
            "ses_active", {"action": "skill", "id": "opencode"}
        )
        self.assertFalse(s_res["ok"])
        self.assertEqual(s_res["status"], "unconfirmed")

        # Invalid skill token refuses cleanly before dispatch
        bad_skill = fake.live_run_command(
            "ses_active", {"action": "skill", "id": "bad id!"}
        )
        self.assertFalse(bad_skill["ok"])
        self.assertEqual(bad_skill["status"], "refused")


class WebStudioFilePreviewTests(unittest.TestCase):
    def test_preview_follows_no_symlink_to_the_recorded_project_folder(self):
        from oc_box import web_studio_file_preview as wfp
        from oc_box import workspace_identity

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            parent, other = root / "parent", root / "other"
            proj = parent / "proj"
            proj.mkdir(parents=True)
            (other / "proj").mkdir(parents=True)
            (proj / "note.txt").write_text("mine\n", encoding="utf-8")
            (other / "proj" / "note.txt").write_text("not mine\n", encoding="utf-8")
            fake = _make_fake_owner(lambda *_a: {})
            fake.data = {"id": "a" * 32, "project": str(proj)}

            def preview():
                return wfp.live_file_preview(fake, {"path": "note.txt"})

            def assert_refused():
                reply = preview()
                self.assertEqual(reply["reason"], "refused")
                self.assertNotIn("text", reply)

            with patch.object(wfp, "_host_open_enabled", return_value=False):
                assert_refused()  # No recorded identity.
                workspace_identity.record(fake.data, *workspace_identity.snapshot(proj))
                self.assertEqual(preview()["text"], "mine\n")
                # The folder itself, then only an ancestor, becomes a link
                # that still leads to the recorded folder.
                for path in (proj, parent):
                    moved = root / "moved"
                    path.rename(moved)
                    path.symlink_to(moved)
                    assert_refused()
                    path.unlink()
                    moved.rename(path)
                    self.assertEqual(preview()["text"], "mine\n")
                parent.rename(root / "moved")
                other.rename(parent)
                assert_refused()  # A different folder at the same path.

    def test_confined_preview_formats_secret_refusal_and_optional_host_open(self):
        import base64
        import struct
        import zlib
        from oc_box import file_preview_host, web_studio_file_preview as wfp
        from oc_box import workspace_identity

        def _tiny_png():
            def chunk(tag, data):
                return (
                    struct.pack(">I", len(data))
                    + tag
                    + data
                    + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
                )

            return (
                b"\x89PNG\r\n\x1a\n"
                + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(b"\x00\x00\xff\x00"))
                + chunk(b"IEND", b"")
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            proj = root / "proj"
            outside = root / "outside.txt"
            outside.write_text("outside secret\n", encoding="utf-8")
            (proj / "src").mkdir(parents=True)
            (proj / "shot.png").write_bytes(_tiny_png())
            (proj / "README.md").write_text("# Hello\n\nBody\n", encoding="utf-8")
            (proj / "src/app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
            (proj / "icon.svg").write_text(
                "<svg><script>alert(1)</script></svg>", encoding="utf-8"
            )
            (proj / "page.html").write_text(
                "<h1>Hi</h1><script>alert(1)</script>", encoding="utf-8"
            )
            (proj / "doc.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            (proj / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
            (proj / ".env.local").write_text("API_KEY=secret\n", encoding="utf-8")
            (proj / "vault.json").write_text("{}", encoding="utf-8")
            (proj / "priv.pem").write_text("PRIVATE", encoding="utf-8")
            os.symlink(str(outside), str(proj / "escape.txt"))

            fake = _make_fake_owner(lambda *_a: {})
            fake.data = {
                "project": str(proj),
                "container_project": str(proj),
                "ready": True,
                "opencode_version": "2.6.4",
            }
            workspace_identity.record(fake.data, *workspace_identity.snapshot(proj))
            desktop = patch.object(
                file_preview_host, "readiness_reason", return_value=None
            )
            desktop.start()
            self.addCleanup(desktop.stop)

            with patch.object(wfp, "_host_open_enabled", return_value=False):
                # 1. Valid formats inside workspace (relative and absolute)
                png = wfp.live_file_preview(fake, {"path": f"{proj}/shot.png"})
                self.assertTrue(png["ok"], png)
                self.assertEqual(png["kind"], "image")
                self.assertEqual(png["mime"], "image/png")
                self.assertTrue(base64.b64decode(png["dataB64"]).startswith(b"\x89PNG"))
                self.assertFalse(png["hostOpenAllowed"])

                md = wfp.live_file_preview(fake, {"path": "README.md"})
                self.assertTrue(md["ok"] and md["kind"] == "markdown")

                code = wfp.live_file_preview(fake, {"path": "src/app.py", "line": 2})
                self.assertTrue(
                    code["ok"] and code["kind"] == "text" and code["line"] == 2
                )

                svg = wfp.live_file_preview(fake, {"path": "icon.svg"})
                self.assertTrue(
                    svg["ok"] and svg["kind"] == "text"
                )  # NEVER active image

                html = wfp.live_file_preview(fake, {"path": "page.html"})
                self.assertTrue(html["ok"] and html["kind"] == "html")
                self.assertNotIn("<script>", html["sanitizedHtml"])

                pdf = wfp.live_file_preview(fake, {"path": "doc.pdf"})
                self.assertTrue(pdf["ok"] and pdf["kind"] == "pdf")

                scratch = "/var/tmp/synthetic-report/shot.png"
                with patch.object(
                    fake, "read_container_png", create=True, return_value=_tiny_png()
                ) as read:
                    scratch_image = wfp.live_file_preview(fake, {"path": scratch})
                    self.assertTrue(scratch_image["ok"], scratch_image)
                    self.assertEqual(scratch_image["mime"], "image/png")
                    self.assertFalse(scratch_image["hostOpenAllowed"])
                    for target, action in (
                        (scratch, "open_host"),
                        ("/proc/other.png", "preview"),
                        ("/tmp/opencode/../other.png", "preview"),
                        ("/tmp/opencode/.ssh/other.png", "preview"),
                        ("/tmp/opencode/readme.txt", "preview"),
                    ):
                        refusal = wfp.live_file_preview(
                            fake, {"path": target, "action": action}
                        )
                        self.assertEqual(refusal["reason"], "outside-workspace")
                    read.assert_called_once_with(scratch, deadline=None, check=None)

                # 2. Security boundaries fail closed
                for bad_path in (
                    "../outside.txt",
                    str(outside),
                    "/etc/passwd",
                    "escape.txt",
                    ".env",
                    ".env.local",
                    "vault.json",
                    "priv.pem",
                ):
                    res = wfp.live_file_preview(fake, {"path": bad_path})
                    self.assertFalse(res["ok"], (bad_path, res))

                # Missing file returns clear not-found vs symlink escape refusal
                missing = wfp.live_file_preview(
                    fake, {"path": "uploaded_attachment.pdf"}
                )
                self.assertFalse(missing["ok"])
                self.assertEqual(missing["reason"], "not-found")
                self.assertIn("not found in this workspace", missing["message"].lower())
                sym = wfp.live_file_preview(fake, {"path": "escape.txt"})
                self.assertFalse(sym["ok"])
                self.assertEqual(sym["reason"], "refused")

                # 3. open_host refused when disabled
                refused_open = wfp.live_file_preview(
                    fake, {"action": "open_host", "path": "shot.png"}
                )
                self.assertFalse(refused_open["ok"])

            # 4. open_host delegates to file_preview_host.open_artifact when enabled
            with (
                patch.object(wfp, "_host_open_enabled", return_value=True),
                patch.object(file_preview_host, "open_artifact") as mock_open,
                patch.object(
                    fake,
                    "host_mount_sources",
                    create=True,
                    return_value=[str(proj), "/synthetic/volume"],
                ) as mounts,
            ):
                png2 = wfp.live_file_preview(fake, {"path": "shot.png"})
                self.assertTrue(png2["hostOpenAllowed"])
                opened = wfp.live_file_preview(
                    fake, {"action": "open_host", "path": "shot.png"}
                )
                self.assertTrue(opened["ok"], opened)
                self.assertEqual(opened["message"], "Opened shot.png on host.")
                mock_open.assert_called_once()
                self.assertEqual(mock_open.call_args.args[0], "png")
                # A viewer still running is not reported as a refusal.
                mock_open.return_value = False
                sent = wfp.live_file_preview(
                    fake, {"action": "open_host", "path": "shot.png"}
                )
                self.assertTrue(sent["ok"], sent)
                self.assertIn("has not reported back", sent["message"])
                # Every reachable host path is passed to the opener, not only
                # the project; without that inventory nothing is opened.
                self.assertEqual(
                    mock_open.call_args.kwargs["host_mounts"],
                    [str(proj), "/synthetic/volume"],
                )
                note = wfp.live_file_preview(
                    fake, {"action": "open_host", "path": "README.md"}
                )
                self.assertTrue(note["ok"], note)
                self.assertEqual(mock_open.call_args.args[0], "txt")
                mounts.return_value = None
                mock_open.reset_mock()
                unverified = wfp.live_file_preview(
                    fake, {"action": "open_host", "path": "shot.png"}
                )
                self.assertEqual(unverified["reason"], "mount-recheck-unverified")
                mock_open.assert_not_called()

    def test_studio_host_open_needs_a_verified_mount_inventory(self):
        from oc_box import file_preview
        from oc_box.web_studio_attach import AttachedStudioError, AttachedStudioOwner

        container = "c" * 64
        owner = SimpleNamespace(
            owner=SimpleNamespace(box=SimpleNamespace()),
            identity=SimpleNamespace(container_id=container),
            _connection={},
            _engine_env={},
            _in_original_scope=lambda: True,
            _read_timeout=AttachedStudioOwner._read_timeout,
            pinned_data=lambda: {"container": container},
        )
        sources = ["/synthetic/project", "/synthetic/volume"]
        with (
            patch.object(file_preview, "client_binding") as binding,
            patch.object(
                file_preview, "host_export_mounts", return_value=sources
            ) as exports,
        ):
            for unverified in (None, ("d" * 64, {})):
                binding.return_value = unverified
                self.assertIsNone(AttachedStudioOwner.host_mount_sources(owner))
            exports.assert_not_called()
            binding.return_value = (container, {})
            self.assertEqual(AttachedStudioOwner.host_mount_sources(owner), sources)
            owner._in_original_scope = lambda: False
            with self.assertRaises(AttachedStudioError):
                AttachedStudioOwner.host_mount_sources(owner)


if __name__ == "__main__":
    unittest.main()
