"""The engine's model routes: only the chosen provider's secret is ever kept."""

import base64
import dataclasses
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from oc_box import factory_engine, factory_orch_host, factory_relay
from oc_box import factory_orch_protocol as protocol

PASSWORD = "synthetic-server-password"
# Every secret the server holds, by who may receive it.
SECRETS = {
    "alpha": "SYNTH-ALPHA-STORED",
    "beta": "SYNTH-BETA-CONFIG",
    "beta-header": "SYNTH-BETA-HEADER",
    "beta-body": "SYNTH-BETA-BODY",
    "variant-header": "SYNTH-VARIANT-HEADER",
    "variant-body": "SYNTH-VARIANT-BODY",
    "provider": "SYNTH-PROVIDER-SETTING",
    "anthropic": "SYNTH-ANTHROPIC-ENV",
    "unrelated-env": "SYNTH-UNRELATED-ENV",
    "openai": "SYNTH-OPENAI-OAUTH",
    "copilot": "gho_SYNTHCOPILOTTOKEN",
    "copilot-env": "gho_SYNTHCOPILOTFROMENV",
    "gh-token": "gho_SYNTHGHCLITOKEN",
    "github-token": "ghp_SYNTHACTIONSTOKEN",
    "zeta": "SYNTH-ZETA-STORED",
    "url": "SYNTH-URL-PASSWORD",
}


def model(provider, ident, package, base, **extra):
    settings = {"baseURL": base, **extra.pop("settings", {})}
    return {
        "providerID": provider,
        "id": ident,
        "modelID": ident,
        "name": f"{provider} {ident}",
        "enabled": True,
        "type": "chat",
        "package": package,
        "settings": settings,
        "limit": {"context": 1000, "output": 100},
        "variants": extra.pop("variants", []),
        **extra,
    }


COMPATIBLE = "@opencode/ai/providers/openai-compatible"
MODELS = [
    model("alpha", "m", COMPATIBLE, "https://api.alpha.example/v1"),
    model(
        "beta",
        "m",
        COMPATIBLE,
        "https://api.beta.example/v1",
        settings={"apiKey": SECRETS["beta"]},
        headers={"authorization": SECRETS["beta-header"]},
        body={"key": SECRETS["beta-body"]},
        variants=[
            {
                "id": "high",
                "settings": {"reasoningEffort": "high"},
                "headers": {"x-key": SECRETS["variant-header"]},
                "body": {"apiKey": SECRETS["variant-body"]},
            }
        ],
    ),
    model(
        "anthropic",
        "c",
        "@opencode/ai/providers/anthropic",
        "https://api.anthropic.com/v1",
    ),
    model(
        "openai",
        "o",
        "@opencode/ai/providers/openai/responses",
        "https://api.openai.com/v1",
    ),
    model(
        "github-copilot",
        "sonnet",
        "@opencode/ai/providers/anthropic",
        "https://api.githubcopilot.com/v1",
    ),
    model(
        "delta",
        "m",
        COMPATIBLE,
        f"https://user:{SECRETS['url']}@api.delta.example/v1",
    ),
]
PROVIDERS = [
    {
        "id": name,
        "integrationID": name,
        "settings": {"apiKey": SECRETS["provider"]},
    }
    for name in ("alpha", "beta", "anthropic", "openai", "github-copilot", "delta")
]


def connection(method="key", kind="credential", name=""):
    return {"type": kind, "id": "cred_x", "label": "x", "method": method, "name": name}


# Only COPILOT_GITHUB_TOKEN is Copilot's; the others are listed to show they
# would still not be read.
COPILOT_VARIABLES = ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
INTEGRATIONS = [
    {"id": "alpha", "connections": [connection()]},
    {
        "id": "anthropic",
        "connections": [connection("", "env", "ANTHROPIC_API_KEY")],
    },
    {"id": "openai", "connections": [connection("oauth")]},
    {
        "id": "github-copilot",
        "connections": [
            connection("device"),
            *(connection("", "env", name) for name in COPILOT_VARIABLES),
        ],
    },
    {"id": "delta", "connections": [connection()]},
]


def stored(integration, value):
    return {
        "id": "cred_" + integration,
        "integrationID": integration,
        "label": integration,
        "active": True,
        "value": value,
    }


CREDENTIALS = [
    stored("alpha", {"type": "key", "key": SECRETS["alpha"]}),
    stored(
        "openai",
        {"type": "oauth", "access": SECRETS["openai"], "refresh": SECRETS["openai"]},
    ),
    stored(
        "github-copilot",
        {
            "type": "oauth",
            "methodID": "device",
            "access": SECRETS["copilot"],
            "refresh": SECRETS["copilot"],
            "expires": 0,
        },
    ),
    stored("zeta", {"type": "key", "key": SECRETS["zeta"]}),
    stored("delta", {"type": "key", "key": SECRETS["zeta"]}),
]


class WorkspaceServer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        expected = base64.b64encode(f"opencode:{PASSWORD}".encode()).decode()
        if self.headers.get("Authorization") != f"Basic {expected}":
            self.send_response(401)
            self.end_headers()
            return
        path = self.path.partition("?")[0]
        data = {
            "/api/model": MODELS,
            "/api/provider": PROVIDERS,
            "/api/integration": self.server.integrations,
            "/api/credential": self.server.credentials,
        }.get(path)
        value = (
            {"version": "2.6.7", "pid": self.server.variables_pid}
            if path == "/api/info"
            else {"data": data}
        )
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def holds(value, secrets):
    """The secrets found anywhere inside an object graph."""
    text = json.dumps(value, default=repr) + repr(value)
    return sorted(name for name, secret in secrets.items() if secret in text)


class RemovalTests(unittest.TestCase):
    def test_ending_a_run_says_whether_its_folder_is_gone(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        with patch.dict(os.environ, {"HOME": temporary.name}):
            for keep, reply in ((True, {}), (False, {"removed": True})):
                with self.subTest(keep=keep):
                    engine = factory_engine.Engine(io.BytesIO())
                    engine.op_init(
                        {
                            "mode": "run",
                            "run_id": "F-" + "1" * 16,
                            "project": temporary.name,
                        }
                    )
                    self.assertTrue(os.path.isdir(engine.run_dir))
                    self.assertEqual(engine.op_end({"keep": keep}), reply)
                    self.assertEqual(os.path.isdir(engine.run_dir), keep)


class CredentialTests(unittest.TestCase):
    def setUp(self):
        # A process standing in for the workspace server's environment.
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), WorkspaceServer)
        self.server.integrations = INTEGRATIONS
        self.server.credentials = CREDENTIALS
        self.environment(
            ANTHROPIC_API_KEY=SECRETS["anthropic"],
            MISTRAL_API_KEY=SECRETS["unrelated-env"],
            COPILOT_GITHUB_TOKEN=SECRETS["copilot-env"],
            GH_TOKEN=SECRETS["gh-token"],
            GITHUB_TOKEN=SECRETS["github-token"],
        )
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        self.workspace = factory_engine.Workspace(self.port, PASSWORD, "/project")

    def environment(self, **variables):
        """Make the server report a process with exactly these variables."""
        holder = subprocess.Popen(["sleep", "60"], env=variables)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.server.variables_pid = holder.pid

    def without_stored_copilot(self, *, inactive=False):
        kept = [c for c in CREDENTIALS if c["integrationID"] != "github-copilot"]
        if inactive:
            kept += [
                {**c, "active": False}
                for c in CREDENTIALS
                if c["integrationID"] == "github-copilot"
            ]
            self.server.integrations = INTEGRATIONS
        else:  # stock OpenCode lists no credential connection either
            self.server.integrations = [
                {
                    **item,
                    "connections": [
                        c for c in item["connections"] if c["type"] == "env"
                    ],
                }
                if item["id"] == "github-copilot"
                else item
                for item in INTEGRATIONS
            ]
        self.server.credentials = kept

    def catalog(self):
        return factory_engine.Catalog(self.workspace)

    def state(self, catalog):
        return {k: v for k, v in vars(catalog).items() if k != "_workspace"}

    def test_the_catalog_keeps_no_secret_and_lists_none(self):
        catalog = self.catalog()
        self.assertEqual(holds(self.state(catalog), SECRETS), [])
        listing = catalog.listing()
        self.assertEqual(holds(listing, SECRETS), [])
        self.assertEqual(
            {item["model"]: item["supported"] for item in listing},
            {
                "alpha/m": True,
                "beta/m": True,
                "anthropic/c": True,
                "github-copilot/sonnet": True,
                "openai/o": False,  # an OAuth sign-in
                "delta/m": False,  # a key inside the URL
            },
        )

    def test_a_route_carries_exactly_the_chosen_secret(self):
        catalog = self.catalog()
        for ref, chosen in (
            ("alpha/m", "alpha"),
            ("beta/m#high", "beta"),
            ("anthropic/c", "anthropic"),
            ("github-copilot/sonnet", "copilot"),
        ):
            with self.subTest(ref=ref):
                route, variant = catalog.route(ref)
                self.assertEqual(route.key, SECRETS[chosen])
                others = {n: s for n, s in SECRETS.items() if n != chosen}
                fields = dataclasses.asdict(route)
                self.assertEqual(holds((fields, variant), others), [])
                self.assertNotIn(route.key, repr(route))
                self.assertEqual(holds(self.state(catalog), SECRETS), [])
        self.assertEqual(
            catalog.route("beta/m#high")[1],
            {"id": "high", "settings": {"reasoningEffort": "high"}, "body": {}},
        )

    def test_a_stored_copilot_sign_in_wins_over_the_environment(self):
        route, _ = self.catalog().route("github-copilot/sonnet")
        self.assertEqual(route.key, SECRETS["copilot"])

    def test_copilot_signs_in_from_its_own_variable(self):
        for inactive in (False, True):
            with self.subTest(inactive=inactive):
                self.without_stored_copilot(inactive=inactive)
                catalog = self.catalog()
                listed = {i["model"]: i["supported"] for i in catalog.listing()}
                self.assertTrue(listed["github-copilot/sonnet"])
                route, _ = catalog.route("github-copilot/sonnet")
                self.assertIsInstance(route, factory_relay.CopilotRoute)
                self.assertEqual(route.key, SECRETS["copilot-env"])
                others = {n: s for n, s in SECRETS.items() if n != "copilot-env"}
                self.assertEqual(holds(dataclasses.asdict(route), others), [])
                self.assertEqual(holds(self.state(catalog), SECRETS), [])
        self.assertEqual(
            factory_engine.read_provider_secret(
                self.workspace,
                "github-copilot",
                "sonnet",
                "github-copilot",
                [name.encode() for name in reversed(COPILOT_VARIABLES)],
            ),
            ([], SECRETS["copilot-env"]),
        )

    def test_other_github_tokens_never_sign_copilot_in(self):
        self.without_stored_copilot()
        self.environment(
            GH_TOKEN=SECRETS["gh-token"], GITHUB_TOKEN=SECRETS["github-token"]
        )
        # Listed but unset: no route. Not listed at all: not even offered.
        for listed in (True, False):
            if not listed:
                self.server.integrations = [
                    {"id": "github-copilot", "connections": []}
                ]
            catalog = self.catalog()
            with self.subTest(listed=listed):
                supported = {i["model"]: i["supported"] for i in catalog.listing()}
                self.assertEqual(supported["github-copilot/sonnet"], listed)
                with self.assertRaises(factory_relay.RouteError) as refused:
                    catalog.route("github-copilot/sonnet")
                self.assertEqual(refused.exception.code, "signin")
                self.assertEqual(holds(str(refused.exception), SECRETS), [])

    def test_only_the_chosen_integration_is_returned(self):
        entries, key = factory_engine.read_provider_secret(
            self.workspace, "alpha", "m", "alpha", []
        )
        self.assertEqual([item["integrationID"] for item in entries], ["alpha"])
        self.assertIsNone(key)
        entries, key = factory_engine.read_provider_secret(
            self.workspace, "anthropic", "c", "anthropic", [b"ANTHROPIC_API_KEY"]
        )
        self.assertEqual((entries, key), ([], SECRETS["anthropic"]))

    def test_refusals_name_no_secret(self):
        catalog = self.catalog()
        for ref, code in (
            ("openai/o", "oauth"),
            ("delta/m", "credential"),
            ("alpha/none", "model"),
            ("alpha/m#none", "model"),
        ):
            with self.subTest(ref=ref):
                with self.assertRaises(factory_relay.RouteError) as refused:
                    catalog.route(ref)
                self.assertEqual(refused.exception.code, code)
                self.assertEqual(holds(str(refused.exception), SECRETS), [])
                self.assertIsNone(refused.exception.__context__)

    def test_an_agent_gets_the_relay_token_only(self):
        catalog = self.catalog()
        with tempfile.TemporaryDirectory() as root:
            for ref in ("alpha/m", "beta/m#high", "github-copilot/sonnet"):
                route, variant = catalog.route(ref)
                agent = factory_engine.EngineAgent(
                    root,
                    "run",
                    "t1",
                    root,
                    route,
                    home=root,
                    variant_entry=variant,
                )
                with self.subTest(ref=ref):
                    config = agent.opencode_config()
                    self.assertEqual(holds(config, SECRETS), [])
                    self.assertEqual(holds(agent.environment(), SECRETS), [])
                    if variant:
                        models = config["providers"]["beta"]["models"]
                        self.assertEqual(models["m"]["variants"], [variant])

    def test_the_engine_never_sends_or_writes_a_secret(self):
        """A real engine process, watched on both of its streams."""
        work = Path(tempfile.mkdtemp(prefix="oc-box-engine-"))
        self.addCleanup(shutil.rmtree, work, True)
        log = work / "lines"
        script, data = factory_orch_host.engine_payload()

        class Command(list):
            environment = {"PATH": "/usr/bin:/bin", "HOME": str(work)}

        command = Command(
            [
                "/bin/sh",
                "-c",
                f'"$1" -I -S -B -c "$0" 2>>{log}.err | tee -a {log}',
                script,
                sys.executable,
            ]
        )
        link = factory_orch_host.EngineLink(command, data)
        self.addCleanup(link.close, wait=10)
        link.call(
            "init",
            {
                "mode": "tool",
                "run_id": "models",
                "project": str(work),
                "port": self.port,
                "password": PASSWORD,
            },
        )
        models = link.call("models")["models"]
        self.assertEqual(len(models), 6)
        self.assertEqual(
            link.call(
                "resolve",
                {
                    "models": [
                        "alpha/m",
                        "beta/m#high",
                        "anthropic/c",
                        "github-copilot/sonnet",
                    ]
                },
            ),
            {},
        )
        # The environment sign-in, through the same real engine.
        self.without_stored_copilot()
        self.assertEqual(
            link.call("resolve", {"models": ["github-copilot/sonnet"]}), {}
        )
        with self.assertRaises(protocol.EngineError) as refused:
            link.call("resolve", {"models": ["openai/o"]})
        self.assertEqual(
            (refused.exception.code, refused.exception.detail), ("model", "oauth")
        )
        link.close(wait=30)
        sent = log.read_text() + Path(f"{log}.err").read_text()
        self.assertIn('"event":"ready"', sent)
        self.assertEqual(holds(sent, {**SECRETS, "password": PASSWORD}), [])
        for path in work.rglob("*"):
            if path.is_file():
                self.assertEqual(
                    holds(path.read_text(errors="replace"), SECRETS), [], path
                )


if __name__ == "__main__":
    os.environ.pop("PYTHONPATH", None)
    unittest.main()
