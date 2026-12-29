"""Factory's raised limits for models on this computer."""

import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import (
    factory_engine,
    factory_orch_host,
    factory_relay,
    workspace_preferences,
)
from test_factory_orch import BASE, WORKSPACE, OrchestratorCase


NAME = "factory_local_limits"
AGENT = (factory_relay.AGENT_REQUESTS, factory_relay.AGENT_TOKENS)
RUN = (factory_relay.RUN_REQUESTS, factory_relay.RUN_TOKENS)
LOCAL = "http://host.containers.internal:13305/v1"
BILLED = "https://api.example.com/v1"


def route(base_url):
    return factory_relay.ModelRoute(
        provider="p", model="m", api="openai-chat", base_url=base_url, key="k"
    )


def ceilings(budget):
    return budget.requests, budget.tokens


class SavedMultiplierTests(unittest.TestCase):
    def test_one_by_default_and_read_each_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary, WORKSPACE)
            directory.mkdir(mode=0o700)
            path = directory / "workspace.json"
            path.write_text(json.dumps({"id": WORKSPACE}))
            path.chmod(0o600)
            host = factory_orch_host.WorkspaceHost(None, path, {"id": WORKSPACE})
            self.assertEqual(host.local_limits(), 1)
            for value in (100, "off"):
                with patch.dict(os.environ):
                    os.environ.pop("OC_BOX_CONTAINER", None)
                    workspace_preferences.set_preferences(
                        path, WORKSPACE, **{NAME: value}
                    )
                self.assertEqual(host.local_limits(), value)
            (directory / workspace_preferences.FILE_NAME).write_text("{")
            self.assertEqual(host.local_limits(), 1)

    def test_only_a_whole_number_in_range_or_off(self):
        item = next(p for p in workspace_preferences.PREFERENCES if p.name == NAME)
        for value in (1, 100, "off"):
            self.assertTrue(item.accepts(value), value)
        for value in (0, 101, -1, 2.0, True, "5", "on", None):
            self.assertFalse(item.accepts(value), value)

    def test_a_screen_says_what_a_bad_value_should_be(self):
        with self.assertRaisesRegex(
            workspace_preferences.PreferenceError, "from 1 to 100, or off"
        ):
            workspace_preferences.save_controls(
                "/project", "w" * 32, {"factory_local_limits": 101}
            )


class LocalRouteTests(unittest.TestCase):
    def test_only_addresses_of_this_computer_are_local(self):
        for url in (
            LOCAL,
            "http://127.0.0.1:8000/v1",
            "http://localhost/v1",
            "https://[::1]:443/v1",
        ):
            self.assertTrue(factory_relay.is_local(route(url)), url)
        for url in (
            BILLED,
            "https://localhost.example.com/v1",
            "https://192.168.1.2/v1",
        ):
            self.assertFalse(factory_relay.is_local(route(url)), url)

    def test_a_copilot_model_is_never_local(self):
        copilot = object.__new__(factory_relay.CopilotRoute)
        self.assertFalse(factory_relay.is_local(copilot))


class EngineLimitsTests(unittest.TestCase):
    def setUp(self):
        self.engine = factory_engine.Engine(io.BytesIO())
        self.engine.routes = {"p/local": (route(LOCAL), None)}
        self.agent = SimpleNamespace(
            budget=factory_relay.Budget(), run_budget=factory_relay.Budget(*RUN)
        )

    def apply(self, factor):
        self.engine.local_limits = factor
        applied = self.engine._set_limits(self.agent)
        return applied, ceilings(self.agent.budget), ceilings(self.agent.run_budget)

    def test_multiplies_the_agent_and_the_run_ceilings(self):
        self.assertEqual(
            self.apply(5),
            (5, tuple(5 * n for n in AGENT), tuple(5 * n for n in RUN)),
        )

    def test_off_removes_them(self):
        unlimited = (factory_relay.UNLIMITED,) * 2
        self.assertEqual(self.apply("off"), ("off", unlimited, unlimited))

    def test_one_billed_model_puts_the_usual_ceilings_back(self):
        self.apply("off")
        self.engine.routes["p/billed"] = (route(BILLED), None)
        self.assertEqual(self.apply("off"), (1, AGENT, RUN))

    def test_a_round_multiplies_its_own_allowance(self):
        self.engine.allowance = (150, 4_000_000)
        self.assertEqual(self.apply(2)[2], (300, 8_000_000))

    def test_the_default_leaves_the_budgets_as_they_are(self):
        self.agent.budget = factory_relay.Budget(7, 9)
        self.assertEqual(self.apply(1), (1, (7, 9), RUN))

    def test_init_takes_only_a_valid_multiplier(self):
        sandbox = factory_engine.factory_sandbox
        cases = ((5, 5), ("off", "off"), (0, 1), (101, 1), ("9", 1), (None, 1))
        for given, kept in cases:
            with self.subTest(given=given), tempfile.TemporaryDirectory() as home:
                engine = factory_engine.Engine(io.BytesIO())
                with (
                    patch.dict(os.environ, {"HOME": home}),
                    patch.object(sandbox, "check_host"),
                    patch.object(sandbox, "unix_sockets", return_value=True),
                    patch.object(sandbox, "check_layout"),
                ):
                    engine.op_init(
                        {
                            "mode": "tool",
                            "run_id": "F-1",
                            "project": home,
                            "local_limits": given,
                        }
                    )
                self.assertEqual(engine.local_limits, kept)


class CoordinatorLimitsTests(OrchestratorCase):
    def usage(self, factor):
        """The run's usage as shown when its engine applied ``factor``."""

        def opened(link, args):
            self.engines.agents[link.run, args["agent"]] = [link, args, 0]
            return {"commit": BASE, "dirty": False, "prepared": True, "limits": factor}

        self.engines.override["open"] = opened
        self.host.local_limits = lambda: factor
        run_id = self.building()
        spend = {"used_requests": 2, "used_tokens": 30}
        self.engines.emit("update", "planner", run=run_id, spend=spend)
        usage = self.until(lambda: self.extras(run_id)["usage"])
        inits = [args for op, args in self.engines.ops if op == "init"]
        self.assertEqual([args["local_limits"] for args in inits], [factor])
        return usage

    def test_shows_the_raised_maximums(self):
        usage = self.usage(5)
        self.assertEqual(
            (usage["max_requests"], usage["max_tokens"]),
            tuple(5 * n for n in RUN),
        )

    def test_a_stop_during_an_opening_leaves_the_multiplier_with_its_round(self):
        run_id = self.building()
        run = self.orchestrator.runs[run_id]
        run.rounds, run.stash = 1, {}

        def opened(link, args):
            run.stash = None  # the round was stopped while its agent opened
            return {"limits": 5}

        self.engines.override["open"] = opened
        self.orchestrator._open(run, run.agents["t1"])
        self.assertEqual(run.factors.get(1), 5)
        self.assertNotIn(0, run.factors)
        run.rounds = 0

    def test_shows_no_maximum_when_off(self):
        usage = self.usage("off")
        self.assertEqual((usage["max_requests"], usage["max_tokens"]), (0, 0))
        self.assertNotIn(" of ", usage["text"])


if __name__ == "__main__":
    unittest.main()
