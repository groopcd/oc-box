"""A new preference or add-on is one registry entry, with no interface code."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase

from oc_box import workspace_preferences as preferences
from oc_box.tui import DemoBackend
from oc_box.web_studio_attach import AttachedStudioOwner

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from textual.widgets import Button, Input, Label, Select, Static, Switch

    from oc_box.tui_app import DashboardApp
    from oc_box.tui_backend import DashboardBackend
    from oc_box.tui_settings import SettingsPanel

WORKSPACE = "a" * 32
EXTRA = (
    preferences.Preference("new_switch", "New switch", help="save the new switch"),
    preferences.Preference(
        "new_choice",
        "New choice",
        "one",
        kind="choice",
        choices=(("one", "One"), ("two", "Two")),
        help="save the new choice",
    ),
    preferences.Preference(
        "new_limit",
        "New limit",
        "off",
        kind="number",
        minimum=1,
        maximum=8,
        help="save the new limit",
    ),
    preferences.Preference("new-addon", "New add-on", addon=True),
)


class _Fixture:
    def prepare(self):
        temporary = tempfile.TemporaryDirectory(prefix="preference-registry-")
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name, WORKSPACE)
        directory.mkdir(mode=0o700)
        self.path = directory / "workspace.json"
        self.path.write_text(json.dumps({"id": WORKSPACE}))
        self.path.chmod(0o600)
        registry = patch.object(
            preferences, "PREFERENCES", preferences.PREFERENCES + EXTRA
        )
        registry.start()
        self.addCleanup(registry.stop)

    def saved(self):
        return preferences.read(self.path, WORKSPACE)


class RegistryTests(_Fixture, unittest.TestCase):
    def setUp(self):
        self.prepare()
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("OC_BOX_CONTAINER", None)
        self.box = SimpleNamespace(
            BoxError=RuntimeError,
            find_workspace=lambda project, workspace: (self.path, {"id": WORKSPACE}),
        )

    def run_command(self, function, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(function(self.box, list(arguments)), 0)
        return output.getvalue()

    def studio(self):
        owner = SimpleNamespace(
            data={"id": WORKSPACE}, owner=SimpleNamespace(path=self.path)
        )
        owner.live_settings_read = lambda: AttachedStudioOwner.live_settings_read(owner)
        return owner

    def test_preferences_command_saves_and_reports_new_entries(self):
        text = self.run_command(
            preferences.cli,
            "--new-switch",
            "on",
            "--new-choice",
            "two",
            "--new-limit",
            "4",
        )
        for line in (
            "Saved new switch preference: enabled.",
            "Saved new choice preference: two.",
            "Saved new limit preference: 4.",
        ):
            self.assertIn(line, text)
        report = json.loads(self.run_command(preferences.cli, "--json"))
        self.assertEqual(
            (report["new_switch"], report["new_choice"], report["new_limit"]),
            (True, "two", 4),
        )
        self.assertIn("New limit", self.run_command(preferences.cli, "--table"))
        self.run_command(preferences.cli, "--new-limit", "off")
        self.assertEqual(self.saved()["new_limit"], "off")
        for invalid in ("0", "9", "many"):
            with (
                self.subTest(invalid=invalid),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                preferences.parser().parse_args(["--new-limit", invalid])

    def test_entries_the_screens_cannot_draw_are_rejected(self):
        for options in (
            {"kind": "slider"},
            {"kind": "number", "inherit": "installation policy"},
            {"kind": "choice", "addon": True},
            {"addon": True, "inherit": "installation policy"},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                preferences.Preference("bad", "Bad", **options)

    def test_addon_command_lists_and_saves_a_new_addon(self):
        text = self.run_command(preferences.addon_cli, "new-addon", "on")
        self.assertIn("new-addon", text)
        self.assertTrue(self.saved()["addons"]["new-addon"])

    def test_studio_describes_and_saves_new_entries(self):
        studio = self.studio()
        fields = {
            field["key"]: field
            for field in AttachedStudioOwner.live_settings_read(studio)[
                "preference_fields"
            ]
        }
        self.assertEqual(fields["new_limit"]["maximum"], 8)
        self.assertEqual(fields["new_choice"]["choices"][1], ["two", "Two"])
        self.assertFalse(fields["new_addon"]["value"])
        reply = AttachedStudioOwner.live_settings_write(
            studio,
            {"section": "preferences", "values": {"new_addon": True, "new_limit": 2}},
        )
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["settings"]["preferences"]["new_limit"], 2)
        self.assertTrue(self.saved()["addons"]["new-addon"])

    def test_studio_sidebar_lists_new_switches_and_addons(self):
        preferences.set_preferences(
            self.path, WORKSPACE, host_file_open=True, new_switch=True
        )
        features = {
            row["label"]: row["enabled"]
            for row in AttachedStudioOwner._preference_features(self.studio())
        }
        self.assertIs(features["New switch"], True)
        self.assertIs(features["New add-on"], False)
        self.assertIs(features["Host file open"], True)
        self.assertNotIn("New choice", features)

    def test_screen_save_restores_inheritance_and_keeps_other_choices(self):
        preferences.set_preferences(
            self.path, WORKSPACE, host_file_open=True, new_switch=True
        )
        preferences.save_controls(
            self.path, WORKSPACE, {"host_file_open": None, "unknown": True}
        )
        saved = self.saved()
        self.assertNotIn("host_file_open", saved)
        self.assertNotIn("unknown", saved)
        self.assertTrue(saved["new_switch"])

    def test_one_invalid_screen_value_saves_nothing(self):
        reply = AttachedStudioOwner.live_settings_write(
            self.studio(),
            {"section": "preferences", "values": {"new_switch": True, "new_limit": 99}},
        )
        self.assertEqual(
            reply, {"ok": False, "message": "Invalid value for new_limit."}
        )
        self.assertFalse(self.path.with_name(preferences.FILE_NAME).exists())


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class TuiRegistryTests(_Fixture, FastAsyncioTestCase):
    def backend(self):
        path = self.path

        class Backend(DemoBackend):
            read_preferences = DashboardBackend.read_preferences if AVAILABLE else None
            save_preferences = DashboardBackend.save_preferences if AVAILABLE else None

            def selected(self, workspace):
                return path, {"id": workspace}

        return Backend()

    async def open_settings(self, app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        app._poll_timer.pause()
        app.action_tab("settings")
        await pilot.pause()

    async def test_tui_shows_and_saves_new_entries_without_undoing_other_changes(self):
        self.prepare()
        app = DashboardApp(self.backend())
        async with app.run_test(size=(100, 30)) as pilot:
            await self.open_settings(app, pilot)
            switch = app.query_one("#wspref-new_addon", Switch)
            self.assertIn(
                preferences.PODMAN_ARGS_OPEN_WARNING,
                [str(note.render()) for note in app.query(Static)],
            )
            self.assertFalse(switch.disabled)
            self.assertEqual(app.query_one("#wspref-new_choice", Select).value, "one")
            self.assertIn(
                "1–8, or off",
                str(app.query_one("#wspref-label-new_limit", Label).render()),
            )
            # Something else saves a choice after this screen loaded.
            preferences.set_preferences(self.path, WORKSPACE, factory=False)
            switch.value = True
            app.query_one("#wspref-new_limit", Input).value = "3"
            app.query_one("#save-workspace-preferences", Button).press()
            await pilot.pause()
            saved = self.saved()
            self.assertTrue(saved["addons"]["new-addon"])
            self.assertEqual(saved["new_limit"], 3)
            self.assertFalse(saved["factory"])
            self.assertFalse(app.query_one("#wspref-factory", Switch).value)

            switch.focus()
            switch.value = False
            await pilot.press("escape")
            await pilot.pause()
            self.assertTrue(switch.value)

            preferences.set_preferences(self.path, WORKSPACE, new_switch=True)
            app.action_tab("status")
            await pilot.pause()
            app.action_tab("settings")
            await pilot.pause()
            self.assertTrue(app.query_one("#wspref-new_switch", Switch).value)

    async def test_read_only_tui_shows_values_but_cannot_save(self):
        self.prepare()
        preferences.set_preferences(self.path, WORKSPACE, new_switch=True)
        app = DashboardApp(self.backend(), read_only=True)
        async with app.run_test(size=(100, 30)) as pilot:
            await self.open_settings(app, pilot)
            self.assertTrue(app.query_one("#wspref-new_switch", Switch).value)
            self.assertTrue(app.query_one("#wspref-new_switch", Switch).disabled)
            self.assertTrue(
                app.query_one("#save-workspace-preferences", Button).disabled
            )
            self.assertIn(
                "Read-only",
                str(app.query_one("#workspace-preferences-result", Static).render()),
            )
            label = app.query_one("#wspref-label-host_file_open", Label)
            label.update("Host file open (install default: enabled)")
            app.query_one(SettingsPanel).load_preferences(None, [], False)
            self.assertEqual(str(label.render()), "Host file open")


if __name__ == "__main__":
    unittest.main()
