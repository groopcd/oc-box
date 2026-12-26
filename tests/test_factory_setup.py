import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from oc_box import factory_agent, factory_sandbox, factory_setup


class Workspace:
    def __init__(self, directory, info, project):
        self.path = str(directory / "opencode.json")
        self.documents = [
            {"type": "document", "path": self.path, "info": info},
            {"type": "directory", "path": str(directory)},
        ]
        self.project = project

    def get(self, path, *, location=False, kind=dict):
        if path == "/api/config":
            return self.documents
        return {"data": []}


class SetupFixture(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.root = root.resolve()
        self.home, self.project = self.root / "home", self.root / "project"
        self.directory = self.home / ".config/opencode"
        for path in (self.project, self.directory / "plugins/one"):
            path.mkdir(parents=True)
        (self.directory / "AGENTS.md").write_text("Use tabs.\n")

    def build(self, info, statuses=None):
        return factory_setup.build(
            Workspace(self.directory, info, self.project).documents,
            statuses or {},
            directory=str(self.directory),
            home=str(self.home),
            project=str(self.project),
        )


class BuildTests(SetupFixture):
    def test_sign_ins_and_rules_are_never_taken(self):
        setup = self.build(
            {
                "providers": {"x": {"settings": {"apiKey": "SYNTHETIC-KEY"}}},
                "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
                "model": "x/y",
                "shell": "/bin/sh",
                "update": "auto",
                "username": "someone",
            }
        )
        self.assertEqual(set(setup.config), {"websearch"})
        self.assertNotIn("SYNTHETIC-KEY", json.dumps(setup.config))

    def test_folders_are_read_in_place_and_instructions_copied(self):
        setup = self.build({})
        self.assertEqual(setup.folders, [str(self.directory / "plugins")])
        self.assertEqual(
            setup.links,
            {"config/opencode/plugins": str(self.directory / "plugins")},
        )
        self.assertEqual(setup.files["config/opencode/AGENTS.md"], b"Use tabs.\n")
        self.assertNotIn(str(self.directory), setup.folders)

    def test_plugins_move_into_the_box_and_outside_ones_are_named(self):
        setup = self.build(
            {
                "plugins": [
                    str(self.directory / "plugins/one"),
                    {"package": "./plugins/two", "options": {"a": 1}},
                    "some-package@1.2.3",
                    str(self.home / "elsewhere/three"),
                ]
            }
        )
        plugins = setup.for_agent("/box")["plugins"]
        self.assertEqual(
            plugins,
            [
                "/box/config/opencode/plugins/one",
                {
                    "package": "/box/config/opencode/plugins/two",
                    "options": {"a": 1},
                },
                "some-package@1.2.3",
            ],
        )
        self.assertEqual(len(setup.left_out), 1)
        self.assertIn("three", setup.left_out[0])

    def test_servers_keep_only_how_to_start_them(self):
        (self.directory / "wrapper.mjs").write_text("// run\n")
        (self.directory / "secret.json").write_text("{}")
        servers = {
            "local": {
                "type": "local",
                "command": ["node", str(self.directory / "wrapper.mjs")],
                "environment": {"NAMED": "value"},
                "cwd": str(self.home),
            },
            "remote": {"type": "remote", "url": "https://example.invalid/mcp"},
            "headers": {
                "type": "remote",
                "url": "https://example.invalid/mcp",
                "headers": {"Authorization": "Bearer SYNTHETIC"},
            },
            "off": {"type": "local", "command": ["true"], "disabled": True},
            "broken": {"type": "local", "command": ["true"]},
            "private": {
                "type": "local",
                "command": ["node", str(self.directory / "secret.json")],
            },
            "hidden": {
                "type": "local",
                "command": [str(self.home / "bin/tool")],
            },
        }
        setup = self.build({"mcp": {"servers": servers}}, {"broken": "failed"})
        listed = setup.for_agent("/box")["mcp"]["servers"]
        self.assertEqual(setup.servers, ["local", "remote"])
        self.assertEqual(
            listed["remote"],
            {"type": "remote", "url": "https://example.invalid/mcp", "oauth": False},
        )
        self.assertNotIn("cwd", listed["local"])
        self.assertEqual(listed["local"]["environment"], {"NAMED": "value"})
        script = listed["local"]["command"][1]
        self.assertTrue(script.startswith("/box/config/opencode/server-"), script)
        self.assertEqual(setup.files[script.removeprefix("/box/")], b"// run\n")
        self.assertEqual(
            sorted(text.split(":")[0] for text in setup.left_out),
            [
                "MCP server broken",
                "MCP server headers",
                "MCP server hidden",
                "MCP server private",
            ],
        )
        self.assertNotIn("SYNTHETIC", json.dumps(setup.config))

    def test_subagents_use_the_runs_model_and_search_has_a_provider(self):
        setup = self.build(
            {"agents": {"review": {"model": "a/b", "variant": "c", "system": "S"}}}
        )
        self.assertEqual(setup.config["agents"], {"review": {"system": "S"}})
        self.assertEqual(setup.config["websearch"], {"provider": "exa"})
        chosen = self.build({"websearch": {"provider": "tavily"}})
        self.assertEqual(chosen.config["websearch"], {"provider": "tavily"})


class WriteTests(SetupFixture):
    def test_links_left_by_an_installation_reach_nothing_outside(self):
        box, outside = self.root / "box", self.root / "outside"
        for name in (".claude/skills", "opencode"):
            (outside / name).mkdir(parents=True)
            (outside / name / "keep").write_text("mine")
        box.mkdir()
        for name in ("home", "cache", "config", "data"):
            (box / name).symlink_to(outside)
        setup = self.build({})
        setup.links["home/.claude/skills"] = str(self.directory / "plugins")

        factory_setup.write(str(box), setup, factory_agent._remove_tree)

        self.assertEqual((outside / ".claude/skills/keep").read_text(), "mine")
        self.assertEqual((outside / "opencode/keep").read_text(), "mine")
        self.assertEqual(sorted(os.listdir(outside)), [".claude", "opencode"])
        for name in ("home", "cache", "config", "data"):
            self.assertFalse((box / name).is_symlink(), name)
        self.assertEqual((box / "config/opencode/AGENTS.md").read_text(), "Use tabs.\n")
        self.assertEqual(
            os.readlink(box / "config/opencode/plugins"),
            str(self.directory / "plugins"),
        )

    def test_what_an_installation_planted_is_not_loaded(self):
        box = self.root / "box"
        planted = [
            box / "config/opencode/plugins/planted.js",
            box / "home/.claude/CLAUDE.md",
            box / "home/.agents/skills/planted/SKILL.md",
            box / "cache/opencode/node_modules/planted.js",
        ]
        kept = box / "cache/uv/wheel"
        for path in (*planted, kept):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")

        factory_setup.write(str(box), self.build({}), factory_agent._remove_tree)

        for path in planted:
            self.assertFalse(path.exists(), path)
        self.assertEqual(kept.read_text(), "x")


class ReadableFolderTests(SetupFixture):
    def test_only_real_folders_below_the_home_apart_from_the_project(self):
        inside = self.home / "project-in-home"
        inside.mkdir()
        (self.home / "link").symlink_to(self.directory)
        paths = [
            str(self.directory / "plugins"),
            str(self.home),
            str(self.root),
            str(self.project),
            str(inside),
            str(self.home / "link"),
            str(self.home / "missing"),
        ]
        self.assertEqual(
            factory_sandbox.readable_dirs(paths, str(inside), str(self.home)),
            [str(self.directory / "plugins")],
        )

    def test_the_folders_between_are_listable(self):
        self.assertEqual(
            factory_sandbox.parent_dirs(
                ["/h/.config/opencode/plugins", "/h/.config/opencode/skills"], "/h"
            ),
            ["/h/.config/opencode", "/h/.config", "/h"],
        )


if __name__ == "__main__":
    unittest.main()
