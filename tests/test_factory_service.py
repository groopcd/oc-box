import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_client, factory_native, factory_service


WORKSPACE = "1" * 32
BASE = "a" * 40
HEAD = "b" * 40
MODELS = {"coder": "example-a/code", "reviewer": "example-b/review#high"}


class NativeError(Exception):
    uncertain = True


class Native:
    def __init__(self, *, models=MODELS):
        self.models = list(models.values())
        self.sessions = {}
        self.submitted = {}
        self.inspected = []

    @contextmanager
    def connection(self):
        yield self

    def check_models(self, models):
        if models != self.models:
            raise AssertionError(models)

    def capture(self, base, head):
        if (base, head) not in (("main", "HEAD"), (BASE, HEAD)):
            raise AssertionError((base, head))
        return BASE, HEAD, "fixture diff not for host persistence"

    def ensure_session(self, session_id, model):
        self.sessions[session_id] = model

    def submit(self, session_id, message_id, text):
        self.submitted[session_id] = (message_id, text)

    def result(self, session_id, message_id, model):
        # Both sessions must be dispatched before either one is awaited.
        if len(self.submitted) != 2 or self.submitted[session_id][0] != message_id:
            raise AssertionError(session_id)
        self.inspected.append(session_id)
        return "native response not for host persistence"

    def interrupt(self, session_id):
        raise AssertionError(f"Unexpected interrupt: {session_id}")


class FactoryTests(unittest.TestCase):
    def test_terminal_approval_refuses_resolution_to_a_different_commit(self):
        class ShortObjectStore(Native):
            def capture(self, base, head):
                return BASE, HEAD, "fixture diff"

        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                approval = {
                    "base": "a" * 64,
                    "head": "b" * 64,
                    "source": "terminal",
                    **MODELS,
                }
                with self.assertRaises(factory_client.FactoryError) as malformed:
                    book.request("start_review", {**approval, "head": HEAD})
                self.assertEqual(malformed.exception.code, "invalid")
                book.request("start_review", approval)
                stop = threading.Event()
                native = ShortObjectStore()
                factory_service._drive_run(
                    book, book.claim(stop), stop, native.connection, NativeError
                )
                run = book.request("snapshot", {})["runs"][0]
                self.assertEqual(
                    (run["state"], run["reason"], run["base"], run["head"]),
                    ("failed", "capture", approval["base"], approval["head"]),
                )
                self.assertEqual(native.sessions, {})
                self.assertEqual(native.submitted, {})
            finally:
                os.close(fd)

    def test_legacy_ui_starts_require_the_displayed_model_pair_at_admission(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                changed = dict.fromkeys(MODELS, "example-c/another")
                book.request("configure_review", changed)
                book = factory_service._RunBook(fd, WORKSPACE)
                self.assertEqual(
                    book.request("snapshot", {})["workflows"][0]["models"], changed
                )
                for source in ("studio", "textual"):
                    common = {"base": "main", "head": "HEAD", "source": source}
                    with self.assertRaises(factory_client.FactoryError) as missing:
                        book.request("start_review", common)
                    self.assertEqual(missing.exception.code, "models-required")
                    with self.assertRaises(factory_client.FactoryError) as stale:
                        book.request("start_review", {**common, **MODELS})
                    self.assertEqual(stale.exception.code, "models-changed")
                self.assertEqual(book.request("snapshot", {})["runs"], [])
                book.request("start_review", {**common, **changed})
                book.request(
                    "start_review",
                    {"base": BASE, "head": HEAD, "source": "terminal", **MODELS},
                )
                bridge, ui = book.request("snapshot", {})["runs"]
                self.assertEqual(
                    {step["id"]: step["model"] for step in ui["steps"]}, changed
                )
                self.assertEqual(
                    {step["id"]: step["model"] for step in bridge["steps"]}, MODELS
                )
            finally:
                os.close(fd)

    def test_definitive_native_failure_settles_without_stranding_the_run(self):
        class SettledNativeFailure(NativeError):
            category = "native-failure"
            uncertain = False

        for reconcile in (False, True):
            with (
                self.subTest(reconcile=reconcile),
                tempfile.TemporaryDirectory() as root,
            ):
                fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
                try:
                    book = factory_service._RunBook(fd, WORKSPACE)
                    book.request("configure_review", MODELS)
                    queued = book.request(
                        "start_review", {"base": "main", "head": "HEAD"}
                    )
                    run_id = queued["run_id"]
                    stop = threading.Event()
                    job = book.claim(stop)
                    bad_session = job["steps"][1]["session_id"]
                    expected_models = {
                        step["session_id"]: step["model"] for step in job["steps"]
                    }
                    test = self

                    class FailingReviewer(Native):
                        def result(self, session_id, message_id, model):
                            test.assertEqual(model, expected_models[session_id])
                            text = super().result(session_id, message_id, model)
                            if session_id == bad_session:
                                raise SettledNativeFailure
                            return text

                    native = FailingReviewer()
                    if reconcile:
                        book.update(run_id, base=BASE, head=HEAD, pin_state="complete")
                        for step in job["steps"]:
                            book.update(run_id, role=step["id"], state="running")
                            native.submitted[step["session_id"]] = (
                                step["message_id"],
                                "",
                            )
                        book = factory_service._RunBook(fd, WORKSPACE)
                        book.request("reconcile_run", queued)
                        job = book.claim(stop)

                    factory_service._drive_run(
                        book, job, stop, native.connection, NativeError
                    )
                    run = book.request("snapshot", {})["runs"][0]
                    self.assertEqual(
                        (run["state"], run["reason"]), ("failed", "outcome")
                    )
                    self.assertEqual(
                        [step["state"] for step in run["steps"]], ["complete", "failed"]
                    )
                    if reconcile:
                        self.assertEqual(native.sessions, {})
                finally:
                    os.close(fd)

    def test_editing_workflow_models_cannot_change_an_admitted_run(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                options = {"base": "main", "head": "HEAD"}
                first = book.request("start_review", options)["run_id"]
                newer = {**MODELS, "reviewer": "example-c/another"}
                book.request("configure_review", newer)
                second = book.request("start_review", options)["run_id"]
                view = book.request("snapshot", {})
                choices = {
                    run["id"]: {step["id"]: step["model"] for step in run["steps"]}
                    for run in view["runs"]
                }
                self.assertEqual(choices, {first: MODELS, second: newer})
            finally:
                os.close(fd)

    def test_local_clients_observe_one_run_and_disappear_after_owner_loss(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}),
        ):
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            ready = threading.Event()
            retired = threading.Event()
            settled = threading.Event()
            book = factory_service._RunBook(fd, WORKSPACE)
            original_settle = book.settle

            def settle(*args, **kwargs):
                original_settle(*args, **kwargs)
                settled.set()

            def owner_is_current():
                ready.set()
                return not retired.is_set()

            endpoint = factory_client.address(WORKSPACE, state_root=root, create=True)
            native = Native()
            listener = threading.Thread(
                target=factory_service._listen,
                args=(endpoint, book, native.connection, NativeError, owner_is_current),
            )
            try:
                with patch.object(book, "settle", side_effect=settle):
                    listener.start()
                    self.assertTrue(ready.wait(3))
                    initial = factory_client.snapshot(WORKSPACE, state_root=root)
                    self.assertIn("model_catalog", initial["capabilities"])
                    with self.assertRaises(factory_client.FactoryError) as error:
                        factory_client.call(
                            WORKSPACE,
                            "model_catalog",
                            state_root=root,
                            expected_generation=initial["generation"],
                        )
                    self.assertEqual(error.exception.code, "invalid")
                    self.assertEqual(native.sessions, {})
                    factory_client.call(
                        WORKSPACE, "configure_review", MODELS, state_root=root
                    )
                    job = factory_client.call(
                        WORKSPACE,
                        "start_review",
                        {"base": "main", "head": "HEAD"},
                        state_root=root,
                    )
                    self.assertTrue(settled.wait(3))
                    for _ in range(2):
                        view = factory_client.snapshot(WORKSPACE, state_root=root)
                        self.assertEqual(view["runs"][0]["id"], job["run_id"])
                        self.assertEqual(view["runs"][0]["state"], "complete")
                    self.assertIsNone(
                        factory_client.snapshot("2" * 32, state_root=root)
                    )
                    payload = {"run_id": job["run_id"], "role": "reviewer"}
                    for missing_or_stale in (None, "0" * 32):
                        with self.assertRaises(factory_client.FactoryError) as error:
                            factory_client.call(
                                WORKSPACE,
                                "finding_target",
                                payload,
                                state_root=root,
                                expected_generation=missing_or_stale,
                            )
                        self.assertEqual(error.exception.code, "unavailable")
                    registration = Path(root) / "workspace.json"
                    box = SimpleNamespace(state_root=lambda: root)
                    data = {"id": WORKSPACE}
                    session = view["runs"][0]["steps"][1]["session_id"]
                    verified = Mock(return_value=("synthetic private finding", False))

                    @contextmanager
                    def open_native(*args):
                        self.assertEqual(args, (box, registration, data))
                        yield SimpleNamespace(findings=verified)

                    with patch.object(factory_native, "NativeReview", open_native):
                        result = factory_client.read_findings(
                            box,
                            registration,
                            data,
                            **payload,
                            expected_generation=view["generation"],
                        )
                        self.assertEqual(
                            result,
                            {
                                **payload,
                                "session_id": session,
                                "model": MODELS["reviewer"],
                                "text": "synthetic private finding",
                                "truncated": False,
                            },
                        )
                        verified.assert_called_once_with(
                            session, native.submitted[session][0], MODELS["reviewer"]
                        )
                        self.assertNotIn(
                            "text", book.request("snapshot", {})["runs"][0]
                        )
                        self.assertNotIn(
                            "synthetic private finding",
                            (Path(root) / "runs-v2.json").read_text(),
                        )
            finally:
                retired.set()
                listener.join(3)
                os.close(fd)
            self.assertFalse(listener.is_alive())
            self.assertIsNone(factory_client.snapshot(WORKSPACE, state_root=root))
            self.assertFalse(endpoint.exists())

    def test_findings_expose_only_completed_review_steps_even_after_sibling_failure(
        self,
    ):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                run_id = book.request("start_review", {"base": BASE, "head": HEAD})[
                    "run_id"
                ]
                payload = {"run_id": run_id, "role": "coder"}
                with self.assertRaises(factory_client.FactoryError) as pending:
                    book.request("finding_target", payload)
                self.assertEqual(pending.exception.code, "findings-unavailable")
                book.claim(threading.Event())
                book.update(run_id, pin_state="complete")
                book.update(run_id, role="coder", state="complete")
                book.settle(run_id, "failed", "outcome")
                before = (Path(root) / "runs-v2.json").read_bytes()
                self.assertEqual(
                    book.request("finding_target", payload)["model"], MODELS["coder"]
                )
                self.assertEqual((Path(root) / "runs-v2.json").read_bytes(), before)
                for bad, code in (
                    ({"role": "reviewer"}, "findings-unavailable"),
                    ({"run_id": "F-" + "0" * 16}, "not-found"),
                    ({"role": []}, "invalid"),
                ):
                    with (
                        self.subTest(bad=bad),
                        self.assertRaises(factory_client.FactoryError) as error,
                    ):
                        book.request("finding_target", {**payload, **bad})
                    self.assertEqual(error.exception.code, code)
            finally:
                os.close(fd)

    def test_findings_are_discarded_if_target_changes_during_native_read(self):
        box = SimpleNamespace(state_root=lambda: "synthetic")
        run_id = "F-" + "1" * 16
        target = {
            "run_id": run_id,
            "role": "coder",
            "session_id": "ses_" + "1" * 32,
            "message_id": "msg_" + "1" * 32,
            "model": MODELS["coder"],
        }

        @contextmanager
        def open_native(*_):
            yield SimpleNamespace(
                findings=lambda *_: ("synthetic private finding", False)
            )

        with (
            patch.object(
                factory_client,
                "call",
                side_effect=[target, {**target, "model": MODELS["reviewer"]}],
            ),
            patch.object(factory_native, "NativeReview", open_native),
            self.assertRaises(factory_client.FactoryError) as error,
        ):
            factory_client.read_findings(
                box,
                None,
                {"id": WORKSPACE},
                run_id,
                "coder",
                expected_generation="1" * 32,
            )
        self.assertEqual(error.exception.code, "findings-unavailable")

    def test_models_do_not_cross_factory_generations_or_trigger_the_coordinator(self):
        box = SimpleNamespace(state_root=lambda: "synthetic")
        data = {"id": WORKSPACE}
        generation = "1" * 32
        view = {"generation": generation, "capabilities": ["model_catalog"]}
        models = [
            {"model": "fixture/models", "label": "Synthetic model", "variants": []}
        ]
        read = Mock(return_value=models)

        @contextmanager
        def open_native(*_):
            yield SimpleNamespace(models=read)

        with patch.object(factory_native, "NativeReview", open_native):
            with patch.object(factory_client, "snapshot", return_value=view):
                result = factory_client.read_models(
                    box, None, data, expected_generation=generation
                )
                self.assertEqual(
                    result,
                    {
                        "workspace_id": WORKSPACE,
                        "generation": generation,
                        "models": models,
                    },
                )
            with (
                patch.object(
                    factory_client,
                    "snapshot",
                    side_effect=[view, {**view, "generation": "2" * 32}],
                ),
                self.assertRaises(factory_client.FactoryError) as changed,
            ):
                factory_client.read_models(
                    box, None, data, expected_generation=generation
                )
            self.assertEqual(changed.exception.code, "unavailable")
            with (
                patch.object(factory_client, "snapshot", return_value=None),
                self.assertRaises(factory_client.FactoryError) as offline,
            ):
                factory_client.read_models(
                    box, None, data, expected_generation=generation
                )
            self.assertEqual(offline.exception.code, "unavailable")
        self.assertEqual(read.call_count, 2)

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

    def test_restart_finalizes_runs_without_a_pending_mutation(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                params = {"base": "main", "head": "HEAD"}
                first = book.request("start_review", params)["run_id"]
                book.claim(threading.Event())
                book = factory_service._RunBook(fd, WORKSPACE)
                second = book.request("start_review", params)["run_id"]
                active = book.claim(threading.Event())
                book.update(second, base=BASE, head=HEAD, pin_state="complete")
                for step in active["steps"]:
                    book.update(second, role=step["id"], state="complete")
                restored = factory_service._RunBook(fd, WORKSPACE).request(
                    "snapshot", {}
                )
                outcomes = {run["id"]: run["state"] for run in restored["runs"]}
                self.assertEqual(outcomes, {first: "cancelled", second: "complete"})
            finally:
                os.close(fd)

    def test_scoped_cancel_interrupts_only_submitted_review(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                run_id = book.request("start_review", {"base": "main", "head": "HEAD"})[
                    "run_id"
                ]

                class CancelOnSubmit(Native):
                    interrupted = None

                    def submit(self, session_id, message_id, text):
                        super().submit(session_id, message_id, text)
                        book.request("cancel_run", {"run_id": run_id})

                    def interrupt(self, session_id):
                        self.interrupted = session_id

                native = CancelOnSubmit()
                stop = threading.Event()
                job = book.claim(stop)
                factory_service._drive_run(
                    book, job, stop, native.connection, NativeError
                )
                self.assertEqual(native.interrupted, job["steps"][0]["session_id"])
                self.assertEqual(
                    book.request("snapshot", {})["runs"][0]["state"], "cancelled"
                )
                self.assertEqual(len(native.sessions), 1)
            finally:
                os.close(fd)

    def test_cancellation_during_session_creation_prevents_prompt_admission(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                queued = book.request("start_review", {"base": "main", "head": "HEAD"})

                class CancelDuringCreate(Native):
                    def ensure_session(self, session_id, model):
                        super().ensure_session(session_id, model)
                        book.request("cancel_run", queued)

                native = CancelDuringCreate()
                stop = threading.Event()
                factory_service._drive_run(
                    book, book.claim(stop), stop, native.connection, NativeError
                )
                self.assertEqual(list(native.sessions.values()), [MODELS["coder"]])
                self.assertEqual(native.submitted, {})
                self.assertEqual(
                    book.request("snapshot", {})["runs"][0]["state"], "cancelled"
                )
            finally:
                os.close(fd)

    def test_scoped_run_keeps_role_variants_and_persists_only_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                with self.assertRaises(factory_client.FactoryError) as error:
                    book.request(
                        "configure_review", {"coder": "p/a", "reviewer": "not a model"}
                    )
                self.assertEqual(error.exception.code, "models-required")
                models = {"coder": "p/a", "reviewer": "p/a#high"}
                book.request("configure_review", models)
                queued = book.request(
                    "start_review",
                    {"base": BASE, "head": HEAD, "source": "terminal", **models},
                )
                stop = threading.Event()
                job = book.claim(stop)
                native = Native(models=models)
                factory_service._drive_run(
                    book, job, stop, native.connection, NativeError
                )
                view = book.request("snapshot", {})
                self.assertEqual(view["workspace_id"], WORKSPACE)
                run = view["runs"][0]
                self.assertEqual(
                    (run["id"], run["base"], run["head"], run["state"]),
                    (queued["run_id"], BASE, HEAD, "complete"),
                )
                self.assertEqual(list(native.sessions.values()), list(models.values()))
                self.assertEqual(
                    [step["state"] for step in run["steps"]], ["complete", "complete"]
                )
                saved = (Path(root) / "runs-v2.json").read_text()
                self.assertNotIn("fixture diff", saved)
                self.assertNotIn("native response", saved)
                self.assertTrue(all("message_id" not in step for step in run["steps"]))
                self.assertEqual(
                    (Path(root) / "runs-v2.json").stat().st_mode & 0o777, 0o600
                )
            finally:
                os.close(fd)

    def test_restart_fences_inflight_submission_and_reconcile_does_not_send(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                run_id = book.request("start_review", {"base": "main", "head": "HEAD"})[
                    "run_id"
                ]
                job = book.claim(threading.Event())
                coder, reviewer = job["steps"]
                book.update(run_id, base=BASE, head=HEAD, pin_state="complete")
                book.update(run_id, role=coder["id"], state="running")
                book.update(run_id, role=reviewer["id"], state="submitting")
                book = factory_service._RunBook(fd, WORKSPACE)
                self.assertEqual(
                    book.request("snapshot", {})["runs"][0]["state"], "uncertain"
                )
                book.request("reconcile_run", {"run_id": run_id})
                stop = threading.Event()
                native = Native()
                native.submitted = {
                    step["session_id"]: (step["message_id"], "")
                    for step in job["steps"]
                }
                factory_service._drive_run(
                    book, book.claim(stop), stop, native.connection, NativeError
                )
                self.assertEqual(
                    book.request("snapshot", {})["runs"][0]["state"], "complete"
                )
                self.assertEqual(native.sessions, {})
                self.assertEqual(len(native.inspected), 2)
            finally:
                os.close(fd)

    def test_hidden_snapshot_is_inert_and_wire_refuses_other_workspace(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}),
        ):
            self.assertIsNone(factory_client.snapshot(WORKSPACE, state_root=root))
            self.assertEqual(list(Path(root).iterdir()), [])
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                client, server = socket.socketpair()
                with client, server:
                    request = {
                        "version": 1,
                        "workspace_id": "0" * 32,
                        "action": "snapshot",
                        "payload": {},
                    }
                    client.sendall(
                        factory_client.encode_record(
                            request, factory_client.REQUEST_LIMIT
                        )
                    )
                    factory_service._answer(server, book, WORKSPACE, lambda: True)
                    response = factory_client.read_record(
                        client, factory_client.REPLY_LIMIT
                    )
                    self.assertEqual(response.get("error"), "invalid")
                client, server = socket.socketpair()
                with client, server:
                    request = {
                        "version": 1,
                        "workspace_id": WORKSPACE,
                        "action": "pause_queue",
                        "payload": {},
                        "generation": "0" * 32,
                    }
                    client.sendall(
                        factory_client.encode_record(
                            request, factory_client.REQUEST_LIMIT
                        )
                    )
                    factory_service._answer(server, book, WORKSPACE, lambda: True)
                    response = factory_client.read_record(
                        client, factory_client.REPLY_LIMIT
                    )
                    self.assertEqual(response.get("error"), "unavailable")
                self.assertFalse(book.request("snapshot", {})["paused"])
                self.assertEqual(list(Path(root).iterdir()), [])
            finally:
                os.close(fd)

    def test_bad_saved_role_is_rejected_without_rewriting(self):
        with tempfile.TemporaryDirectory() as root:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                book.request("configure_review", MODELS)
                book.request("start_review", {"base": "main", "head": "HEAD"})
                state = Path(root) / "runs-v2.json"
                original = state.read_text()
                value = json.loads(original)
                value["runs"][0]["steps"][0]["session_id"] = "ses_foreign"
                changed = json.dumps(value)
                state.write_text(changed)
                with self.assertRaisesRegex(
                    factory_client.FactoryError, "state could not be verified"
                ):
                    factory_service._RunBook(fd, WORKSPACE)
                self.assertEqual(state.read_text(), changed)
            finally:
                os.close(fd)

    def test_released_state_is_imported_and_left_unchanged_for_rollback(self):
        steps = [
            {
                "id": role,
                "model": MODELS[role],
                "state": state,
                "session_id": "ses_" + digit * 32,
                "message_id": "msg_" + digit * 32,
            }
            for role, state, digit in (
                ("coder", "running", "2"),
                ("reviewer", "queued", "3"),
            )
        ]
        released = json.dumps(
            {
                "version": 1,
                "workspace_id": WORKSPACE,
                "models": MODELS,
                "paused": False,
                "runs": [
                    {
                        "id": "F-" + "4" * 16,
                        "state": "running",
                        "source": "cli",
                        "base": "main",
                        "head": "HEAD",
                        "cancel": False,
                        "reason": None,
                        "reconcile": False,
                        "steps": steps,
                    }
                ],
            }
        )
        shared = dict.fromkeys(MODELS, "example-a/shared")
        with tempfile.TemporaryDirectory() as root:
            old = Path(root) / "runs.json"
            old.write_text(released)
            old.chmod(0o600)
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
            try:
                book = factory_service._RunBook(fd, WORKSPACE)
                run = book.request("snapshot", {})["runs"][0]
                self.assertEqual(run["state"], "uncertain")
                self.assertEqual(
                    [step["state"] for step in run["steps"]],
                    ["uncertain", "cancelled"],
                )
                book.request("configure_review", shared)
                restored = factory_service._RunBook(fd, WORKSPACE)
                self.assertEqual(restored.data["models"], shared)
                self.assertEqual(old.read_text(), released)
            finally:
                os.close(fd)
