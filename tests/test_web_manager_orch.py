import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_client, factory_orch_daemon, web_manager_orch
from oc_box import factory_orch_protocol as protocol
from oc_box import web_studio_attach as attach
from fake_orchestrator import WORKSPACE, FakeOrchestrator


START = {
    "request_key": "",
    "base": "HEAD",
    "goal": "Add a summary command.\r\n\tKeep it short.\x00",
    "approval": "ask",
    "permissions": "ask",
    "max_agents": 3,
    "planner_model": "example-a/sol",
    "builder_model": "example-a/sol",
    "reviewer_model": "example-b/sonnet#high",
}


class StudioOrchestratorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_root = Path(directory.name)
        self.registration = self.state_root / WORKSPACE / "workspace.json"
        self.box = SimpleNamespace(state_root=lambda: self.state_root)

    def fake(self, scenario="mockup"):
        fake = FakeOrchestrator(self.state_root, WORKSPACE, scenario)
        fake.start()
        self.addCleanup(fake.close)
        return fake

    def text(self, action, payload=None, *, generation="", workspace=WORKSPACE):
        return json.dumps(
            {
                "workspace_id": workspace,
                "action": action,
                "generation": generation,
                "payload": payload or {},
            }
        )

    def read(self, text, client=factory_client):
        return web_manager_orch.read(
            client, self.state_root, self.registration, WORKSPACE, text
        )

    def write(self, text):
        return web_manager_orch.write(
            factory_client, self.box, Path("/fixture"), {}, WORKSPACE, text
        )

    def test_view_sends_a_run_once_per_revision(self):
        fake = self.fake()
        first = self.read(self.text("view", workspace=""))
        self.assertEqual(first["status"], "ready")
        self.assertEqual(first["workspace_id"], WORKSPACE)
        self.assertIsNone(first["run"])
        row = first["snapshot"]["runs"][0]
        payload = {"run_id": row["id"], "revision": -1}
        second = self.read(self.text("view", payload, generation=fake.generation))
        self.assertEqual(second["run"]["id"], row["id"])
        self.assertEqual(second["words"]["network"], protocol.NETWORK_WARNING)
        self.assertEqual(
            second["words"]["answers"],
            {
                request["id"]: protocol.request_answers(request)
                for request in second["run"]["requests"]
            },
        )
        payload["revision"] = second["run"]["revision"]
        third = self.read(self.text("view", payload, generation=fake.generation))
        self.assertTrue(third["unchanged"])
        self.assertIsNone(third["run"])
        # Another coordinator's revision numbers mean nothing.
        fourth = self.read(self.text("view", payload, generation="0" * 32))
        self.assertEqual(fourth["run"]["id"], row["id"])

    def test_a_run_that_cannot_be_read_leaves_the_list_and_says_so(self):
        fake = self.fake()
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        real = factory_client.orch

        def orch(workspace_id, action, *args, **kwargs):
            if action == "orch_run":
                raise factory_client.FactoryError("unverified")
            return real(workspace_id, action, *args, **kwargs)

        with patch.object(factory_client, "orch", orch):
            view = self.read(
                self.text(
                    "view",
                    {"run_id": row["id"], "revision": -1},
                    generation=fake.generation,
                )
            )
        self.assertIsNone(view["run"])
        self.assertEqual(view["snapshot"]["runs"][0]["id"], row["id"])
        self.assertEqual(view["error"], factory_client.ERRORS["unverified"])

    def test_answers_follow_what_the_coordinator_can_show(self):
        fake = self.fake()
        row = self.read(self.text("view"))["snapshot"]["runs"][0]
        permission, network = fake._runs[-1].view["requests"][:2]
        for notice, answers in (
            (protocol.HIDDEN_NOTICE, ("deny",)),
            (protocol.HIDDEN_PATTERNS_NOTICE, ("once", "deny")),
        ):
            # Only a permission is limited; an agent cannot limit a website by name.
            permission["message"] = network["message"] = notice
            view = self.read(self.text("view", {"run_id": row["id"], "revision": -1}))
            self.assertEqual(view["words"]["answers"][permission["id"]], answers)
            self.assertEqual(view["words"]["answers"][network["id"]], protocol.ANSWERS)

    def test_view_reports_why_there_is_nothing_to_show(self):
        self.assertEqual(
            self.read(self.text("view")),
            {"status": "stopped", "saved": [], "workspace_id": WORKSPACE},
        )
        self.assertEqual(
            self.read(self.text("view"), client=SimpleNamespace())["status"],
            "orch-unsupported",
        )
        self.fake("unavailable")
        self.assertIn("Linux 7.1", self.read(self.text("view"))["sandbox"])

    def test_a_stopped_factory_lists_its_saved_runs_and_starts_nothing(self):
        rows = [{"id": "F-" + "1" * 16, "title": "F-" + "1" * 16}]
        with (
            patch.object(factory_orch_daemon, "saved_runs", return_value=rows) as saved,
            patch.object(factory_orch_daemon, "ensure") as ensure,
        ):
            view = self.read(self.text("view"))
            saved.side_effect = factory_client.FactoryError("storage")
            unreadable = self.read(self.text("view"))
        self.assertEqual((view["status"], view["saved"]), ("stopped", rows))
        saved.assert_called_with(self.registration)
        ensure.assert_not_called()
        self.assertEqual(unreadable["saved"], [])
        self.assertEqual(unreadable["message"], factory_client.ERRORS["storage"])

    def test_the_browser_envelope_is_bound_to_this_workspace(self):
        fake = self.fake()
        for text in (
            "not json",
            "[]",
            self.text("view", workspace="2" * 32),
            self.text("orch_models", workspace="", generation=fake.generation),
            self.text("orch_models"),  # no generation
            self.text("orch_stop", generation=fake.generation),  # a write
            self.text("view", generation="short"),
            json.dumps({**json.loads(self.text("view")), "extra": 1}),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.read(text), {"status": "refused"})
        for text in (
            self.text("orch_stop", workspace="", generation=fake.generation),
            self.text("orch_stop", {"run_id": "F-" + "0" * 16}),  # no generation
            self.text("orch_shutdown", generation=fake.generation),
            self.text("view", generation=fake.generation),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.write(text), {"status": "refused"})
        self.assertEqual(fake.calls, [])

    def test_pages_are_read_for_the_shown_coordinator_only(self):
        fake = self.fake("ready")
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        payload = {"run_id": run_id, "offset": 0}
        reply = self.read(self.text("orch_diff", payload, generation=fake.generation))
        self.assertEqual(reply["status"], "ok")
        self.assertIn("summarize()", reply["data"]["text"])
        old = self.read(self.text("orch_diff", payload, generation="0" * 32))
        self.assertEqual(old["status"], "refused")

    def test_start_is_stamped_as_studio_and_sent_once(self):
        fake = self.fake()
        ensure = Mock()
        key = factory_client.new_review_request_key(fake.generation)
        text = self.text(
            "orch_start",
            {**START, "request_key": key, "source": "cli"},
            generation=fake.generation,
        )
        fake.fail_next("unverified")  # it happens, but the reply is lost
        with patch.object(factory_orch_daemon, "ensure", ensure):
            self.assertEqual(self.write(text)["status"], "unconfirmed")
        ensure.assert_called_once()
        [(action, sent)] = fake.calls
        self.assertEqual(action, "orch_start")
        self.assertEqual(sent["source"], "studio")
        self.assertEqual(sent["goal"], "Add a summary command.\n    Keep it short.")

    def test_start_is_not_sent_to_a_coordinator_the_user_has_not_seen(self):
        fake = self.fake()
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(self.text("orch_start", START, generation="0" * 32))
        self.assertEqual(reply, {"status": "changed"})
        failure = factory_client.FactoryError("unavailable")
        with patch.object(factory_orch_daemon, "ensure", Mock(side_effect=failure)):
            for action in ("connect", "orch_start"):
                reply = self.write(self.text(action, START, generation=fake.generation))
                self.assertEqual(reply["status"], "refused", action)
                self.assertEqual(reply["code"], "unavailable", action)
        self.assertEqual(fake.calls, [])

    def test_every_write_ensures_the_coordinator_and_reads_never_do(self):
        fake = self.fake()
        run_id = self.read(self.text("view"))["snapshot"]["runs"][0]["id"]
        ensure = Mock()
        payload = {"run_id": run_id}
        with patch.object(factory_orch_daemon, "ensure", ensure):
            self.read(self.text("orch_models", generation=fake.generation))
            ensure.assert_not_called()
            fake.fail_next("not-stoppable")
            reply = self.write(
                self.text("orch_pause", payload, generation=fake.generation)
            )
            ensure.assert_called_once_with(self.box, Path("/fixture"), {})
            old = self.write(self.text("orch_stop", payload, generation="0" * 32))
            self.assertEqual(self.write(self.text("connect")), {"status": "ok"})
        self.assertEqual(reply["code"], "not-stoppable")
        self.assertEqual(reply["message"], factory_client.ERRORS["not-stoppable"])
        self.assertEqual(old, {"status": "changed"})
        self.assertEqual(ensure.call_count, 3)
        self.assertEqual([action for action, _ in fake.calls], ["orch_pause"])

    def test_recovery_is_passed_on_for_the_run_the_user_chose(self):
        fake = self.fake("recover")
        rows = self.read(self.text("view"))["snapshot"]["runs"]
        self.assertTrue(all(row["recoverable"] for row in rows))
        payload = {"run_id": rows[0]["id"]}
        with patch.object(factory_orch_daemon, "ensure", Mock()):
            reply = self.write(
                self.text("orch_recover", payload, generation=fake.generation)
            )
        self.assertEqual(reply["status"], "ok")
        self.assertEqual(fake.calls, [("orch_recover", payload)])

    def test_attached_owner_serves_only_a_verified_local_workspace(self):
        owner = SimpleNamespace(
            _factory_local=False,
            identity=SimpleNamespace(workspace_id=WORKSPACE),
            owner=SimpleNamespace(box=self.box, path=Path("/fixture")),
            data={},
        )
        fake = self.fake()
        stop = self.text("orch_stop", generation=fake.generation)
        read = attach.AttachedStudioOwner.live_orch_read
        write = attach.AttachedStudioOwner.live_orch_write
        self.assertEqual(read(owner, self.text("view"), check=Mock()), {"orch": None})
        self.assertEqual(
            write(owner, stop, check=Mock()), {"orch": {"status": "refused"}}
        )
        self.assertEqual(fake.calls, [])
        owner._factory_local = True
        view = read(owner, self.text("view"), check=Mock())["orch"]
        self.assertEqual(view["status"], "ready")


if __name__ == "__main__":
    unittest.main()
