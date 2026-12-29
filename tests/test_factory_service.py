"""The coordinator's socket: who it answers, and how long it serves."""

import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_client, factory_orch_protocol, factory_service


WORKSPACE = "1" * 32
GENERATION = "2" * 32


def orchestrator():
    return SimpleNamespace(
        workspace_id=WORKSPACE,
        generation=GENERATION,
        shutdown_requested=False,
        lost=False,
        handle=Mock(),
        start=Mock(),
        close=Mock(),
        active=Mock(return_value=False),
    )


class CoordinatorTests(unittest.TestCase):
    def ask(self, served, action, *, owner=True, payload=None, **fields):
        client, server = socket.socketpair()
        with client, server:
            request = {
                "version": 1,
                "workspace_id": WORKSPACE,
                "action": action,
                "payload": {} if payload is None else payload,
                **fields,
            }
            client.sendall(
                factory_client.encode_record(request, factory_client.REQUEST_LIMIT)
            )
            factory_service._answer(server, served, lambda: owner)
            return factory_client.read_record(client, factory_client.REPLY_LIMIT)

    def test_snapshot_reports_the_window_and_the_orchestrator_capability(self):
        served = orchestrator()
        self.assertEqual(
            self.ask(served, "snapshot")["data"],
            {
                "workspace_id": WORKSPACE,
                "generation": GENERATION,
                "ready": True,
                "paused": False,
                "capabilities": [
                    factory_orch_protocol.CAPABILITY,
                    *factory_orch_protocol.FEATURES,
                ],
                "workflows": [],
                "runs": [],
            },
        )
        self.assertEqual(
            self.ask(served, "snapshot", owner=False)["error"], "owner-gone"
        )
        served.handle.assert_not_called()

    def test_wire_refuses_other_workspaces_generations_and_removed_actions(self):
        served = orchestrator()
        for error, action, fields in (
            ("invalid", "snapshot", {"workspace_id": "0" * 32}),
            ("invalid", "snapshot", {"payload": {"extra": 1}}),
            ("invalid", "snapshot", {"extra": 1}),
            ("unavailable", "snapshot", {"generation": "0" * 32}),
            # What clients of an earlier release can still send.
            ("invalid", "start_review", {}),
            ("invalid", "pause_queue", {"generation": GENERATION}),
            ("invalid", "finding_target", {"generation": GENERATION}),
            ("unavailable", "orch_snapshot", {"generation": "0" * 32}),
        ):
            with self.subTest(action=action, fields=fields):
                self.assertEqual(self.ask(served, action, **fields)["error"], error)
        served.handle.assert_not_called()

    def test_a_window_run_coordinator_ends_with_its_window_and_its_socket(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}),
        ):
            self.assertIsNone(factory_client.snapshot(WORKSPACE, state_root=root))
            self.assertEqual(list(Path(root).iterdir()), [])
            endpoint = factory_client.address(WORKSPACE, state_root=root, create=True)
            served, ready, gone = orchestrator(), threading.Event(), threading.Event()
            listener = threading.Thread(
                target=factory_service._listen,
                args=(endpoint, served, lambda: not gone.is_set()),
                kwargs={"ready": ready},
                daemon=True,
            )
            listener.start()
            try:
                self.assertTrue(ready.wait(3))
                view = factory_client.snapshot(WORKSPACE, state_root=root)
                self.assertEqual(view["generation"], GENERATION)
                self.assertIsNone(factory_client.snapshot("3" * 32, state_root=root))
                with self.assertRaises(factory_client.FactoryError) as second:
                    factory_service._listen(endpoint, orchestrator(), lambda: True)
                self.assertEqual(second.exception.code, "already-serving")
            finally:
                gone.set()
                listener.join(10)
            self.assertFalse(listener.is_alive())
            self.assertFalse(endpoint.exists())
            served.start.assert_called_once_with()
            served.close.assert_called_once_with()

    def test_owner_socket_replacement_does_not_keep_factory_admitted(self):
        with tempfile.TemporaryDirectory() as root:
            address = Path(root) / "owner.sock"
            self.assertIsNone(factory_service._owner_socket_stamp(address))
            with (
                socket.socket(socket.AF_UNIX) as original,
                socket.socket(socket.AF_UNIX) as replacement,
            ):
                original.bind(str(address))
                stamp = factory_service._owner_socket_stamp(address)
                self.assertIsNotNone(stamp)
                address.unlink()
                replacement.bind(str(address))
                self.assertNotEqual(factory_service._owner_socket_stamp(address), stamp)

    def test_dead_owner_is_not_ready_even_if_the_socket_path_remains(self):
        with tempfile.TemporaryDirectory() as root:
            address = Path(root) / "owner.sock"
            with socket.socket(socket.AF_UNIX) as original:
                original.bind(str(address))
                original.listen()
                stamp = factory_service._owner_socket_stamp(address)
            self.assertEqual(factory_service._owner_socket_stamp(address), stamp)
            self.assertFalse(
                factory_service._owner_is_ready(address, stamp, os.getpid(), WORKSPACE)
            )


if __name__ == "__main__":
    unittest.main()
