import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oc_box import factory_agent, factory_sandbox, factory_setup, oc_box, sync_config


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

    def build(self, info, statuses=None, **options):
        return factory_setup.build(
            Workspace(self.directory, info, self.project).documents,
            statuses or {},
            directory=str(self.directory),
            home=str(self.home),
            project=str(self.project),
            **options,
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

    def test_a_setup_without_mcp_has_no_server_relay_key_or_script(self):
        (self.directory / "server.py").write_text("print()\n")
        servers = {
            "remote": {"type": "remote", "url": "https://example.test/mcp"},
            "local": {
                "type": "local",
                "command": ["python3", str(self.directory / "server.py")],
                "environment": {"TOOL_KEY": "SYNTHETIC-KEY"},
            },
            "unlisted": {
                "type": "local",
                "command": ["x"],
                "environment": {"TOOL_KEY": "SYNTHETIC-KEY"},
            },
        }
        full = self.build({"mcp": {"servers": servers}}, keyed=["local"])
        self.assertTrue(full.config["mcp"] and full.relayed and full.left_out)
        self.assertTrue([name for name in full.files if "/server-" in name])
        bare = self.build({"mcp": {"servers": servers}}, keyed=["local"], mcp=False)
        self.assertNotIn("mcp", bare.config)
        self.assertEqual((bare.servers, bare.relayed, bare.left_out), ([], [], []))
        self.assertEqual(set(bare.files), {"config/opencode/AGENTS.md"})
        self.assertNotIn("SYNTHETIC-KEY", json.dumps(bare.config))
        self.assertEqual(bare.folders, full.folders)  # the rest stays

    def test_each_server_is_listed_without_a_value_argument_or_address(self):
        secret = "SYNTHETIC-KEY"
        servers = {
            "remote": {"type": "remote", "url": f"https://a.test/mcp?key={secret}"},
            "local": {
                "type": "local",
                "command": ["/opt/tools/run-server", "--token", secret],
                "environment": {"B_KEY": secret, "A_URL": secret},
            },
            "plain": {"type": "local", "command": ["uvx", "some-server"]},
            "off": {"type": "local", "command": ["x"], "disabled": True},
            "unlisted": {"type": "local", "command": ["x"]},
            "factory": {"type": "local", "command": ["x"]},
        }
        keyed = ["local", "plain", "factory"]
        setup = self.build({"mcp": {"servers": servers}}, keyed=keyed)
        local = {"type": "local", "variables": [], "project": False}
        remote = {"name": "remote", "type": "remote", "program": "", "variables": []}
        self.assertEqual(
            setup.listing,
            [
                {**remote, "project": False},
                {
                    **local,
                    "name": "local",
                    "program": "run-server",
                    "variables": ["A_URL", "B_KEY"],
                },
                {**local, "name": "plain", "program": "uvx"},
            ],
        )
        self.assertNotIn(secret, json.dumps([setup.listing, setup.left_out]))
        # Factory's own note and request tool would take the place of this one.
        self.assertIn(
            "MCP server factory: Factory's own tool has that name", setup.left_out
        )
        self.assertEqual(
            [name for name in setup.config["mcp"]["servers"]],
            ["remote", "local", "plain"],
        )

    def test_a_plan_says_what_the_projects_configuration_adds(self):
        secret = "SYNTHETIC-KEY"

        def document(path, **servers):
            info = {"mcp": {"servers": servers}}
            return {"type": "document", "path": path, "info": info}

        local = {"type": "local", "command": ["/x/npx", secret]}
        remote = {"type": "remote", "url": f"https://a.test/?k={secret}"}
        documents = [
            document("/user/opencode.json", outside=local),
            document("/box/clone/opencode.json", a=local, b=local, c=remote, d=local),
            document(
                "/box/clone/.opencode/opencode.json",
                a={**local, "environment": {"TOOL_KEY": secret}},
                c=local,  # the later definition is the one that counts
                d={**local, "disabled": True},
                off={**local, "enabled": False},
                factory=local,
                shared=local,
                web=remote,
            ),
            {"type": "document", "info": {"mcp": {"servers": {"content": local}}}},
            {"type": "directory", "path": "/box/clone/.opencode"},
            {"type": "document", "path": "/box/clone/x.json", "info": {}},
        ]
        servers, left_out, unlisted = factory_setup.project_servers(
            documents, "/box/clone", ["shared"], {"a"}
        )
        self.assertEqual(
            servers,
            [
                {
                    "name": "a",
                    "type": "local",
                    "program": "npx",
                    "variables": ["TOOL_KEY"],
                    "project": True,
                },
                {
                    "name": "web",
                    "type": "remote",
                    "program": "",
                    "variables": [],
                    "project": True,
                },
            ],
        )
        # "off" has "enabled": false, with which OpenCode still starts it.
        self.assertEqual(unlisted, ["b", "c", "off"])
        named = [text.split(":")[0] for text in left_out]
        self.assertEqual(named, [f"MCP server {name}" for name in unlisted])
        self.assertIn("the project's config defines it", left_out[0])
        self.assertIn("oc-box factory tool-keys --allow b", left_out[0])
        self.assertNotIn(secret, json.dumps([servers, left_out]))

    def test_the_users_policies_outrank_the_projects_as_in_the_workspace(self):
        def rule(resource, effect="deny"):
            return {"action": "mcp.use", "resource": resource, "effect": effect}

        def document(path, *rules):
            entry = {"type": "document", "info": {"policies": list(rules)}}
            return entry | ({"path": str(path)} if path else {})

        seen = [  # as OpenCode lists them
            document("/etc/opencode/opencode.json", rule("system")),
            document(None, rule("organization")),
            document(self.directory / "opencode.json", rule("first")),
            document(self.directory / "opencode.jsonc", rule("first", "allow")),
            document(self.directory / "oc-box-profile.json", rule("launcher")),
            {"type": "directory", "path": str(self.directory)},
            document(self.root / "opencode.json", rule("above")),
            document(self.project / "opencode.json", rule("theirs", "allow")),
            document(self.project / ".opencode/opencode.json", rule("theirs")),
            {"type": "document", "path": "/x/opencode.json", "info": {}},
        ]
        expected = [
            rule("above"),
            rule("first", "allow"),
            rule("first"),  # the earlier file's, which is the one that counts
            rule("organization"),
            rule("system"),
        ]
        self.assertEqual(self.build({}, seen=seen).policies, expected)
        # A project that holds the configuration folder does not make it its own.
        mine = [document(self.directory / "opencode.json", rule("mine"))]
        policies = factory_setup.outranking_policies(
            mine, str(self.directory), str(self.home)
        )
        self.assertEqual(policies, [rule("mine")])
        asked = []

        class Server(Workspace):
            def get(self, path, *, location=False, kind=dict):
                if path == "/api/config" and location is True:
                    asked.append(path)
                    return seen
                return super().get(path, location=location, kind=kind)

        loaded = factory_setup.load(
            Server(self.directory, {}, self.project),
            str(self.root / "neutral"),
            home=str(self.home),
            project=str(self.project),
            mcp=False,
        )
        self.assertEqual((asked, loaded.policies), (["/api/config"], expected))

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
        setup = self.build(
            {"mcp": {"servers": servers}}, {"broken": "failed"}, keyed=["local"]
        )
        listed = setup.for_agent("/box")["mcp"]["servers"]
        self.assertEqual(setup.servers, ["local", "remote", "headers"])
        self.assertEqual(listed["remote"]["url"], "http://127.0.0.1:47815/mcp/0")
        self.assertNotIn("cwd", listed["local"])
        self.assertEqual(listed["local"]["environment"], {"NAMED": "value"})
        script = listed["local"]["command"][1]
        self.assertTrue(script.startswith("/box/config/opencode/server-"), script)
        self.assertEqual(setup.files[script.removeprefix("/box/")], b"// run\n")
        self.assertEqual(
            sorted(text.split(":")[0] for text in setup.left_out),
            ["MCP server broken", "MCP server hidden", "MCP server private"],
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


def remote(url="https://mcp.example.test/mcp", **settings):
    return {"type": "remote", "url": url, **settings}


class KeyTests(SetupFixture):
    KEY = "SYNTHETIC-MCP-KEY-0123456789"

    def servers(self, servers, **options):
        return self.build({"mcp": {"servers": servers}}, **options)

    def test_a_server_with_keys_is_reached_through_the_relay(self):
        setup = self.servers(
            {
                "headed": remote(
                    headers={"X-Api-Key": self.KEY}, codemode=False, timeout=9
                ),
                "queried": remote(f"https://q.example.test/mcp?key={self.KEY}"),
                "named": remote(f"https://user:{self.KEY}@n.example.test/mcp"),
                "pathed": remote(f"https://p.example.test/s/{self.KEY}/mcp"),
                "open": remote("https://o.example.test/mcp", protocol="legacy"),
            }
        )
        listed = setup.for_agent("/box", "relay-token")["mcp"]["servers"]
        relayed = {
            "type": "remote",
            "headers": {"Authorization": "Bearer relay-token"},
            "oauth": False,
        }
        self.assertEqual(
            listed["headed"],
            {
                **relayed,
                "url": "http://127.0.0.1:47815/mcp/0",
                "codemode": False,
                "timeout": 9,
            },
        )
        self.assertEqual(
            listed["queried"], {**relayed, "url": "http://127.0.0.1:47815/mcp/1"}
        )
        self.assertEqual(
            listed["named"], {**relayed, "url": "http://127.0.0.1:47815/mcp/2"}
        )
        self.assertEqual(
            listed["pathed"], {**relayed, "url": "http://127.0.0.1:47815/mcp/3"}
        )
        self.assertEqual(
            listed["open"],
            {**relayed, "url": "http://127.0.0.1:47815/mcp/4", "protocol": "legacy"},
        )
        self.assertEqual(
            setup.servers, ["headed", "queried", "named", "pathed", "open"]
        )
        self.assertEqual(setup.left_out, [])
        first = setup.relayed[0]
        self.assertEqual(
            (first.url, first.headers, first.codemode),
            ("https://mcp.example.test/mcp", {"X-Api-Key": self.KEY}, False),
        )
        self.assertEqual(len(setup.relayed), 5)
        # Nothing of them reaches a box, and they are not shown with the setup.
        seen = json.dumps([setup.config, listed, setup.left_out, repr(setup)])
        seen += repr(setup.files)
        for hidden in (self.KEY, "example.test"):
            self.assertNotIn(hidden, seen)

    def test_a_key_is_never_sent_over_plain_http_elsewhere(self):
        setup = self.servers(
            {
                "plain": remote("http://mcp.example.test/mcp", headers={"K": "v"}),
                "query": remote("http://10.0.0.2/mcp?key=v"),
                "local": remote("http://127.0.0.1:9/mcp", headers={"K": "v"}),
                "open": remote("http://10.0.0.2/mcp"),
            }
        )
        self.assertEqual(setup.servers, ["local"])
        self.assertEqual(
            setup.left_out,
            [
                f"MCP server {name}: its address must be HTTPS, or HTTP on this machine"
                for name in ("plain", "query", "open")
            ],
        )

    def test_a_server_that_needs_a_sign_in_is_left_out(self):
        setup = self.servers(
            {
                "identity": remote(identity="company"),
                "oauth": remote(headers={"X-Api-Key": self.KEY}),
            },
            signed_in=["oauth"],
        )
        self.assertEqual(setup.servers, [])
        self.assertEqual(setup.relayed, [])
        self.assertEqual(
            setup.left_out,
            [
                f"MCP server {name}: it uses a sign-in that agents cannot use"
                for name in ("identity", "oauth")
            ],
        )

    def test_stored_sign_ins_are_found_without_reading_a_credential(self):
        servers = {name: remote() for name in ("signed", "unsigned", "none")}
        workspace = Workspace(
            self.directory, {"mcp": {"servers": servers}}, self.project
        )
        asked = []
        replies = {
            "/api/mcp": [
                {"name": "signed", "integrationID": "mcp_a", "status": {}},
                {"name": "unsigned", "integrationID": "mcp_b", "status": {}},
                {"name": "none", "status": {}},
            ],
            "/api/integration": [
                {"id": "mcp_a", "connections": [{"type": "credential"}]},
                {"id": "mcp_b", "connections": []},
                {"id": "openai", "connections": [{"type": "credential"}]},
            ],
        }

        def get(path, *, location=False, kind=dict):
            asked.append((path, location))
            if path == "/api/config":
                return workspace.documents
            # A folder asked for the first time lists nothing yet.
            cold = asked.count((path, location)) == 1 and location == "/neutral"
            return {"data": [] if cold else replies[path]}

        workspace.get = get
        setup = factory_setup.load(
            workspace, "/neutral", home=str(self.home), project=str(self.project)
        )
        self.assertEqual(setup.servers, ["unsigned", "none"])
        self.assertIn("signed: it uses a sign-in", setup.left_out[0])
        self.assertNotIn("/api/credential", [path for path, _ in asked])

    def test_without_servers_that_could_sign_in_nothing_more_is_asked(self):
        servers = {"keyed": remote(headers={"K": "v"}, oauth=False)}
        workspace = Workspace(
            self.directory, {"mcp": {"servers": servers}}, self.project
        )
        asked, get = [], workspace.get
        workspace.get = lambda path, **options: (
            asked.append((path, options.get("location"))) or get(path, **options)
        )
        factory_setup.load(
            workspace, "/neutral", home=str(self.home), project=str(self.project)
        )
        self.assertEqual(
            asked,  # no sign-ins: only the two configurations and the statuses
            [("/api/config", "/neutral"), ("/api/config", True), ("/api/mcp", True)],
        )

    def test_a_local_server_reaches_agents_only_when_listed(self):
        (self.directory / "run.py").write_text("# run\n")
        local = {
            "type": "local",
            "command": ["python3", str(self.directory / "run.py")],
            "environment": {"TOOL_KEY": self.KEY},
        }
        servers = {
            "listed": local,
            "not listed": local,
            "plain": {"type": "local", "command": ["true"], "environment": {}},
        }
        setup = self.servers(servers, keyed=["listed", "other"])
        self.assertEqual(setup.servers, ["listed"])
        reason = "local servers are used only when you list them; allow it with: "
        self.assertEqual(
            setup.left_out,
            [
                f"MCP server not listed: {reason}"
                "oc-box factory tool-keys --allow 'not listed'",
                f"MCP server plain: {reason}oc-box factory tool-keys --allow plain",
            ],
        )
        listed = setup.for_agent("/box")["mcp"]["servers"]
        self.assertEqual(listed["listed"]["environment"], {"TOOL_KEY": self.KEY})
        self.assertNotIn("not listed", listed)
        # Without the list, neither its key nor its script reaches a box.
        setup = self.servers({"listed": local})
        self.assertNotIn(self.KEY, json.dumps(setup.config))
        self.assertEqual(list(setup.files), ["config/opencode/AGENTS.md"])

    def test_settings_that_could_hold_a_key_are_dropped(self):
        key = self.KEY
        setup = self.build(
            {
                "websearch": {"provider": "tavily", "apiKey": key},
                "formatter": {"one": {"command": ["f", key], "disabled": False}},
                "lsp": {"one": {"command": ["l"], "initialization": {"t": key}}},
                "agents": {
                    "build": {
                        "system": "S",
                        "model": "a/b",
                        "variant": "c",
                        "request": {
                            "headers": {"Authorization": f"Bearer {key}"},
                            "body": {"api_key": key},
                        },
                    }
                },
            }
        )
        self.assertEqual(setup.config["websearch"], {"provider": "tavily"})
        self.assertEqual(setup.config["agents"], {"build": {"system": "S"}})
        self.assertNotIn("formatter", setup.config)
        self.assertNotIn("lsp", setup.config)
        self.assertEqual(
            setup.left_out,
            [
                f"custom {name} settings: they can hold keys"
                for name in ("formatter", "lsp")
            ],
        )
        self.assertNotIn(key, json.dumps(setup.config))
        for value, kept in (
            (False, False),
            ({"apiKey": key}, {"provider": "exa"}),
            ("x", {"provider": "exa"}),
        ):
            setup = self.build({"websearch": value, "lsp": False, "formatter": True})
            self.assertEqual(setup.config["websearch"], kept)
            self.assertEqual(
                (setup.config["lsp"], setup.config["formatter"]), (False, True)
            )

    def test_instruction_and_skill_addresses_with_a_key_are_left_out(self):
        plain = "https://h.example.test/rules.md"
        setup = self.build(
            {
                "instructions": [
                    plain,
                    f"{plain}?token={self.KEY}",
                    f"HTTPS://user:{self.KEY}@h.example.test/rules.md",
                ],
                "skills": [
                    "https://h.example.test/skills/",
                    f"https://{self.KEY}@h.example.test/skills/",
                    f"https://h.example.test/skills/?sig={self.KEY}",
                ],
            }
        )
        self.assertEqual(setup.config["instructions"], [plain])
        self.assertEqual(setup.config["skills"], ["https://h.example.test/skills/"])
        self.assertEqual(
            sorted(setup.left_out),
            ["a skill address: it can hold a key"] * 2
            + ["an instruction address: it can hold a key"] * 2,
        )
        self.assertNotIn(self.KEY, json.dumps([setup.config, setup.left_out]))

    def test_plugin_options_lose_what_could_hold_a_key(self):
        key = self.KEY
        names = "apiKey API_TOKEN clientSecret password authorization Cookie headers"
        options = {
            **{name: key for name in names.split()},
            "baseURL": "https://api.example.test/v1",
            "configured": True,
            "package": "kept",
            "proxy": f"http://user:{key}@proxy.example.test",
            "nested": {
                "list": [{"token": key, "keep": 1}, f"https://x.test/?k={key}", "a"],
                "secrets": {"a": key},
            },
        }
        setup = self.build(
            {
                "plugins": [
                    {"package": "some-plugin", "options": options},
                    {"package": str(self.directory / "plugins/one"), "options": {}},
                    f"git+https://{key}@git.example.test/plugin.git",
                    {"package": f"https://x.test/p.tgz?sig={key}"},
                ]
            }
        )
        first, second = setup.for_agent("/box")["plugins"]
        self.assertEqual(
            first,
            {
                "package": "some-plugin",
                "options": {
                    "baseURL": "https://api.example.test/v1",
                    "configured": True,
                    "package": "kept",
                    "nested": {"list": [{"keep": 1}], "secrets": {}},
                },
            },
        )
        self.assertEqual(second["package"], "/box/config/opencode/plugins/one")
        self.assertEqual(
            setup.left_out,
            [
                "plugin some-plugin: options left out, as they can hold keys: "
                "apiKey, API_TOKEN, clientSecret, password, authorization, Cookie, "
                "headers, proxy, \u2026"
            ]
            + ["a plugin: its address can hold a key"] * 2,
        )
        self.assertNotIn(key, json.dumps([setup.config, setup.left_out]))


    def test_a_skill_entry_shares_only_a_folder_of_skills(self):
        for name in (
            ".ssh",
            ".local/share/opencode",
            ".config/gh",
            "documents/notes",
            ".dotfiles/skills/a",
            ".claude/skills/a",
            ".agents/skills/b",
            ".opencode/skills/c",
            "skills",
            "work/mine/one",
            "work/flat",
            "private/skills/.cache",
        ):
            (self.home / name).mkdir(parents=True)
        for name in ("work/mine/one/SKILL.md", "work/flat/SKILL.md"):
            (self.home / name).write_text("x")
        # Real skill folders: the known ones, one so named and ones holding skills.
        allowed = [".claude/skills", ".agents/skills/b", ".opencode/skills"]
        allowed += ["skills", "work/mine", "work/flat"]
        refused = ["", ".ssh", ".local/share", ".config", "documents", "work"]
        refused += [".dotfiles/skills", ".local/share/opencode"]
        setup = self.build({"skills": [f"~/{name}" for name in (*allowed, *refused)]})
        paths = [str(self.home / name) for name in allowed]
        self.assertEqual(setup.config["skills"], paths)
        shared = [f for f in setup.folders if not f.startswith(str(self.directory))]
        for name in refused:
            self.assertNotIn(str(self.home / name).rstrip("/"), shared, name)
        self.assertEqual(
            len([t for t in setup.left_out if t.startswith("a skill folder")]),
            len(refused),
        )

    def test_of_a_folder_of_the_users_own_only_the_skills_are_shared(self):
        documents = self.home / "Documents"
        (documents / "proj-notes").mkdir(parents=True)
        (documents / "taxes.txt").write_text("x")
        (documents / "proj-notes/SKILL.md").write_text("x")
        notes = self.home / "skills"
        for name in ("group/one", ".hidden/two", "plain"):
            (notes / name).mkdir(parents=True)
        for name in ("group/one/SKILL.md", ".hidden/two/SKILL.md", "taxes.txt"):
            (notes / name).write_text("x")
        setup = self.build({"skills": ["~/Documents", "~/skills"]})
        self.assertEqual(setup.config["skills"], [str(documents), str(notes)])
        shared = [f for f in setup.folders if not f.startswith(str(self.directory))]
        self.assertEqual(
            shared, [str(documents / "proj-notes"), str(notes / "group/one")]
        )

    def test_no_copied_file_is_reached_through_a_link_to_keys(self):
        """Dotfile links are followed, but never to credentials or OpenCode's data."""
        targets = {
            "data": ".local/share/opencode/log/today.log",
            "mcp": "elsewhere/mcp-auth.json",
            "auth": "elsewhere/auth.json",
            "ssh": ".ssh/config",
            "moved": "xdg/opencode/notes.md",
            "style": "dotfiles/style.md",
            "script": "dotfiles/server.py",
        }
        for name, target in targets.items():
            path = self.home / target
            path.parent.mkdir(parents=True, exist_ok=True)
            text = "spaces" if name in ("style", "script") else self.KEY
            path.write_text(f"{name} {text}\n")
            (self.directory / f"{name}.md").symlink_to(path)
        (self.directory / "tool.py").symlink_to(self.home / targets["auth"])
        (self.directory / "kept.py").symlink_to(self.home / targets["script"])
        info = {
            "instructions": [f"./{name}.md" for name in targets if name != "script"],
            "mcp": {
                "servers": {
                    name: {"type": "local", "command": ["python3", f"./{name}.py"]}
                    for name in ("tool", "kept")
                }
            },
        }
        (self.directory / "AGENTS.md").unlink()
        (self.directory / "AGENTS.md").symlink_to(self.home / targets["data"])
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.home / "xdg")}):
            setup = self.build(info, keyed={"tool", "kept"})
        files = b"".join(setup.files.values())
        self.assertNotIn(self.KEY.encode(), files)
        self.assertIn(b"style spaces", files)
        self.assertIn(b"script spaces", files)
        self.assertEqual(setup.servers, ["kept"])
        self.assertEqual(len(setup.config["instructions"]), 1)
        self.assertEqual(
            sorted(setup.left_out),
            ["AGENTS.md: it leads to keys or sign-ins"]
            + ["MCP server tool: it uses a file agents cannot see"]
            + ["an instruction file: it leads to keys or sign-ins"] * 5,
        )
        (self.directory / "AGENTS.md").unlink()
        (self.directory / "AGENTS.md").symlink_to(self.home / targets["style"])
        files = self.build({}).files
        self.assertEqual(files["config/opencode/AGENTS.md"], b"style spaces\n")

    def test_the_file_judged_for_keys_is_the_file_that_is_read(self):
        """What a link leads to is swapped just before it is read."""
        sites = {
            "AGENTS.md": ({}, "AGENTS.md"),
            "an instruction": ({"instructions": ["./style.md"]}, "style.md"),
            "a script": (
                {
                    "mcp": {
                        "servers": {
                            "tool": {
                                "type": "local",
                                "command": ["python3", "./tool.py"],
                            }
                        }
                    }
                },
                "tool.py",
            ),
        }
        for site, (info, name) in sites.items():
            for swapped in ("the file", "its folder"):
                with self.subTest(site, swapped=swapped):
                    self.setUp()
                    dotfiles = self.home / "dotfiles"
                    data = self.home / ".local/share/opencode"
                    for folder in (dotfiles, data):
                        folder.mkdir(parents=True)
                    (dotfiles / name).write_text("spaces\n")
                    (data / name).write_text(self.KEY)
                    (data / "auth.json").write_text(self.KEY)
                    (self.directory / name).unlink(missing_ok=True)
                    (self.directory / name).symlink_to(dotfiles / name)
                    real, done = factory_setup._read, []

                    def read(path):
                        if not done and os.path.realpath(path) == str(dotfiles / name):
                            done.append(True)
                            if swapped == "the file":
                                (dotfiles / name).unlink()
                                (dotfiles / name).symlink_to(data / "auth.json")
                            else:
                                dotfiles.rename(self.home / "moved")
                                dotfiles.symlink_to(data)
                        return real(path)

                    with patch.object(factory_setup, "_read", read):
                        setup = self.build(info, keyed={"tool"})
                    self.assertTrue(done, "nothing was read")
                    copied = b"".join(setup.files.values())
                    self.assertNotIn(self.KEY.encode(), copied)
                    self.assertIn(b"spaces", copied)

    def test_no_relative_instruction_leaves_the_configuration_folder(self):
        secret = self.home / ".local/share/opencode/auth.json"
        secret.parent.mkdir(parents=True)
        secret.write_text(self.KEY)
        outside = "../../.local/share/opencode/auth.json"
        entries = [
            "plugins/../" + outside,
            "a/b/../../" + outside,
            outside,
            "./" + outside,
            "plugins/*.md",
            "plugins/../AGENTS.md",
        ]
        setup = self.build({"instructions": entries})
        self.assertNotIn(self.KEY.encode(), b"".join(setup.files.values()))
        self.assertEqual(
            setup.config["instructions"][0], "plugins/*.md", setup.config
        )
        self.assertEqual(len(setup.config["instructions"]), 2)

    def test_of_plugin_options_only_what_is_listed_is_taken(self):
        key = self.KEY
        plain = {
            "baseURL": "https://api.example.test/v1",
            "url": "http://localhost:11434/api/v1/",
            "endpoint": "https://example.test",
            "model": "openai/gpt-5.1:high",
            "provider": "openai",
            "package": "@ai-sdk/openai-compatible",
            "temperature": 0.5,
            "enabled": False,
            "limit": None,
            "models": [1, {"model": "a", "fast": True}],
        }
        dropped = {
            "value": key,
            "args": ["serve", f"--token={key}"],
            "base_url": "https://api.example.test/v1",
            "proxy": {"url": f"https://u:{key}@x.test/v1"},
            "search": {"url": f"https://x.test/v1?sig={key}"},
            "hook": {"endpoint": f"https://x.test/services/T0/{key}"},
            "other": {"model": f"https://x.test/{key}", "baseURL": f"{key}"},
            "byKey": {f"{key}/{key}": True},
        }
        setup = self.build(
            {
                "plugins": [
                    {"package": "p", "options": {**plain, **dropped}},
                    {"package": "q", "options": key},
                    {"package": "r"},
                ]
            }
        )
        self.assertNotIn(key, json.dumps([setup.config, setup.left_out]))
        first, second, third = setup.config["plugins"]
        self.assertEqual(
            first["options"],
            {
                **plain,
                "args": [],
                "proxy": {},
                "search": {},
                "hook": {},
                "other": {},
                "byKey": {},
            },
        )
        self.assertEqual((second, third), ({"package": "q"}, {"package": "r"}))
        self.assertEqual(
            setup.left_out,
            [
                "plugin p: options left out, as they can hold keys: value, args, "
                "base_url, proxy.url, search.url, hook.endpoint, other.model, "
                "other.baseURL, \u2026",
                "plugin q: options left out, as they can hold keys: options",
            ],
        )

    def test_of_experimental_settings_only_the_listed_switches_are_taken(self):
        experimental = {
            "todo": True,
            "subagent_depth": 3,
            "machine_relays": [f"https://{self.KEY}@relay.test"],
            "anything": self.KEY,
        }
        setup = self.build({"experimental": experimental})
        self.assertEqual(
            setup.config["experimental"], {"todo": True, "subagent_depth": 3}
        )
        for value in ({"anything": self.KEY}, {"todo": self.KEY}, self.KEY):
            self.assertNotIn(
                "experimental", self.build({"experimental": value}).config
            )


class CheckoutTests(unittest.TestCase):
    def test_on_other_agents_work_nothing_starts_or_is_read_from_the_checkout(self):
        box = factory_setup._BOX
        anchored = ["/s", "https://h.test/s", f"{box}/config/opencode/skills"]
        servers = {"far": {"type": "remote"}, "near": {"type": "local"}}
        setup = factory_setup.Setup(
            config={
                "mcp": {"servers": servers},
                "skills": ["skills", "./own", *anchored],
                "formatter": True,
                "lsp": True,
                "plugins": ["p"],
            },
            files={"config/opencode/AGENTS.md": b"mine"},
            servers=["far", "near"],
        )
        apart = setup.apart_from_checkout(b"project")
        config = apart.for_agent("/b")
        self.assertEqual(list(config["mcp"]["servers"]), ["far"])
        self.assertEqual(
            config["skills"],
            ["/s", "https://h.test/s", "/b/config/opencode/skills"],
        )
        self.assertEqual((config["formatter"], config["lsp"]), (False, False))
        self.assertEqual(config["plugins"], ["p"])
        self.assertEqual(
            apart.files, {"config/opencode/AGENTS.md": b"mine\n\nproject"}
        )
        self.assertEqual(apart.servers, ["far"])
        self.assertEqual(
            apart.left_out,
            ["MCP server near: local servers do not run on other agents' work"],
        )
        # The setup other agents of the run get is left as it was.
        self.assertEqual(
            (setup.servers, len(setup.config["skills"]), setup.files),
            (["far", "near"], 5, {"config/opencode/AGENTS.md": b"mine"}),
        )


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

    def test_configuration_above_the_checkout_is_removed_without_following(self):
        box, outside = self.root / "box", self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("mine")
        planted = [
            "opencode.json",
            "opencode.jsonc",
            "AGENTS.md",
            "CLAUDE.md",
            ".opencode/plugins/planted.js",
            "home/.opencode/plugins/planted.js",
            "home/.gitconfig",
        ]
        links = [".claude", ".agents"]
        for name in planted:
            (box / name).parent.mkdir(parents=True, exist_ok=True)
            (box / name).write_text("x")
        for name in links:
            (box / name).symlink_to(outside)
        (box / "clone/.opencode").mkdir(parents=True)

        factory_setup.write(str(box), self.build({}), factory_agent._remove_tree)

        for name in (*planted, *links):
            self.assertFalse(os.path.lexists(box / name), name)
        self.assertEqual((outside / "keep").read_text(), "mine")
        self.assertTrue((box / "clone/.opencode").is_dir())  # the project's own


class LaunchedWorkspaceTests(SetupFixture):
    """Built from what the launcher really writes into a workspace."""

    RELEASE = "2.6.7"

    def launched(self, instructions="Use tabs.\n", **host_files):
        host = self.root / "host/opencode"
        files = {"plugins/mine.js": "export default {}\n", **host_files}
        if instructions is not None:
            files["AGENTS.md"] = instructions
        for name, text in files.items():
            (host / name).parent.mkdir(parents=True, exist_ok=True)
            (host / name).write_text(text)
        data = {
            "id": "7" * 32,
            "home": str(self.home),
            "project": str(self.project),
            "opencode_version": self.RELEASE,
        }
        with (
            patch.dict(os.environ, {"XDG_CONFIG_HOME": str(host.parent)}),
            patch.object(oc_box, "_has_kvm_device", return_value=True),
        ):
            payload = oc_box.config_archive(data)
        shutil.rmtree(self.directory)
        sync_config.sync_config(str(self.home), payload, self.RELEASE)

    def setup_of_it(self, info=None):
        profile = self.directory / "oc-box-profile.json"
        content = oc_box.container_build_config(self.RELEASE, home=str(self.home))
        documents = [
            {"path": str(self.directory / "opencode.json"), "info": info or {}},
            {"path": str(profile), "info": json.loads(profile.read_text())},
            {"info": content},
        ]
        return factory_setup.build(
            documents,
            {},
            directory=str(self.directory),
            home=str(self.home),
            project=str(self.project),
        )

    def test_agents_never_get_what_the_launcher_wrote_for_its_own_session(self):
        self.launched()
        generated = {p.name for p in (self.directory / "plugins").iterdir()}
        self.assertLess({"oc-box-build-permissions", "oc-box-ui-state"}, generated)
        self.assertTrue((self.directory / "skills/oc-box-guide/SKILL.md").is_file())

        setup = self.setup_of_it()

        self.assertEqual(list(setup.links), ["config/opencode/plugins/mine.js"])
        self.assertEqual(
            setup.config["plugins"],
            ["-oc-box.build-permissions", "-oc-box.ui-state"],
        )
        # The override that answered every question of the ``build`` agent.
        self.assertNotIn("permissions", setup.config["agents"]["build"])
        self.assertEqual(setup.left_out, [])
        box = self.root / "box"
        box.mkdir()
        factory_setup.write(str(box), setup, factory_agent._remove_tree)
        self.assertEqual(
            os.listdir(box / "config/opencode/plugins"), ["mine.js"]
        )

    def test_the_launch_note_is_left_out_and_the_users_instructions_stay(self):
        self.launched()
        written = (self.directory / "AGENTS.md").read_text()
        untrue = ("# oc-box environment", "host.containers.internal", "/dev/kvm")
        untrue += ("install packages and modify the container OS", "oc-box-guide")
        for words in untrue:
            self.assertIn(words, written)

        setup = self.setup_of_it({"instructions": ["./AGENTS.md"]})

        copies = [v for k, v in setup.files.items() if k.endswith("AGENTS.md")]
        self.assertEqual(copies, [b"Use tabs.\n"] * 2)

        # Whatever was written after the note in the workspace is kept too.
        (self.directory / "AGENTS.md").write_text(written + "\n## Later\nMore.\n")
        kept = self.setup_of_it().files["config/opencode/AGENTS.md"]
        self.assertEqual(kept, b"Use tabs.\n\n## Later\nMore.\n")

    def test_formatters_and_language_servers_are_off_for_agents_that_ask(self):
        self.launched()
        setup = self.setup_of_it({"lsp": True})
        # The launcher's profile turns formatting on for the workspace.
        config = setup.for_agent("/box")
        self.assertEqual((config["formatter"], config["lsp"]), (True, True))
        config = setup.for_agent("/box", asks=True)
        self.assertEqual((config["formatter"], config["lsp"]), (False, False))

    def test_a_note_alone_gives_no_instructions(self):
        self.launched(instructions=None)
        setup = self.setup_of_it({"instructions": ["./AGENTS.md"]})
        self.assertEqual(setup.files, {})
        self.assertNotIn("instructions", setup.config)

    def test_a_skill_of_the_users_own_under_the_guides_name_stays(self):
        self.launched(**{"skills/oc-box-guide/SKILL.md": "Mine.\n"})
        setup = self.setup_of_it()
        self.assertEqual(
            setup.links["config/opencode/skills"], str(self.directory / "skills")
        )


class ReadableFolderTests(SetupFixture):
    def test_credentials_and_factory_state_are_never_readable(self):
        private = (".ssh", ".gnupg", ".aws", ".config/gh", ".local/share/opencode")
        private += (".local/state/oc-box-factory",)
        holding = (".config", ".local", ".local/share", ".local/state")
        for name in (*private, ".config/opencode/skills", ".local/share/other"):
            (self.home / name).mkdir(parents=True, exist_ok=True)
        paths = [str(self.home / n) for n in (*private, *holding)]
        kept = [str(self.home / ".config/opencode/skills")]
        kept += [str(self.home / ".local/share/other")]
        self.assertEqual(
            factory_sandbox.readable_dirs(
                [*paths, *kept], str(self.project), str(self.home)
            ),
            kept,
        )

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
