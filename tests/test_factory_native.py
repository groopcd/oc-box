import json
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import factory_native as native
from oc_box import oc_box as box


WORKSPACE = "a" * 32
SESSION = "ses_" + "b" * 32
MESSAGE = "msg_" + "c" * 32
MODEL = {"providerID": "fixture", "id": "model", "variant": "default"}
PROJECT = "/verified/project"


class NativeWorkerTests(unittest.TestCase):
    def setUp(self):
        self.worker = native.NativeReview(None, None, {"id": WORKSPACE})
        self.worker._project = PROJECT
        self.worker._project_id = "test-project"
        self.worker._location_query = "location%5Bdirectory%5D=%2Fverified%2Fproject"
        self.session = {
            "id": SESSION,
            "projectID": self.worker._project_id,
            "location": {"directory": PROJECT},
            "model": MODEL.copy(),
            "agent": "plan",
            "title": "Factory review",
            "permissions": [{"action": "*", "resource": "*", "effect": "deny"}],
            "metadata": native.session_metadata(WORKSPACE, SESSION, MODEL.copy()),
        }
        self.user = {
            "id": MESSAGE,
            "type": "user",
            "text": "synthetic private input",
            "metadata": native._prompt_marker(SESSION, MESSAGE),
        }
        self.assistant = {
            "id": "msg_native_assistant",
            "type": "assistant",
            "agent": "plan",
            "model": MODEL.copy(),
            "time": {"created": 1, "completed": 2},
            "finish": "stop",
            "content": [{"type": "text", "text": "synthetic finding"}],
        }
        self.idle = {"id": "msg_native_idle", "type": "idle", "outcome": "succeeded"}
        self.turn = []
        self.inbox = []
        self.cursor = {"next": None, "previous": None}
        self.worker._http = Mock(side_effect=self.http)
        self.worker._post = Mock()

    def http(self, path, _, *, interrupt=False):
        if path == f"/api/session/{SESSION}":
            return {"data": self.session} if self.session is not None else None
        if path == f"/api/session/{SESSION}/message?limit=8&order=asc":
            return {"data": self.turn, "cursor": self.cursor}
        if path == f"/api/session/{SESSION}/message?cursor=native-page":
            return {"data": [], "cursor": {"next": None, "previous": None}}
        if path == f"/api/session/{SESSION}/message?cursor=incomplete-page":
            return {
                "data": [{"id": "msg_extra"}],
                "cursor": {"next": None, "previous": None},
            }
        if path == f"/api/session/{SESSION}/inbox":
            return {"data": self.inbox}
        if path == f"/api/session/{SESSION}/interrupt?resume=false" and interrupt:
            self.session["outcome"] = "interrupted"
            self.turn = [self.user, {**self.idle, "outcome": "interrupted"}]
            return {"interrupted": True}
        self.fail(f"Unexpected native route {path}")

    def admit_session(self):
        data, self.session = self.session, None

        def create(path, payload, category, *, full):
            self.assertEqual((path, category, full), ("/api/session", "session", True))
            self.assertEqual(payload["permissions"], data["permissions"])
            self.assertEqual(payload["metadata"], data["metadata"])
            self.assertEqual(payload["agent"], "plan")
            self.assertEqual(payload["location"], {"directory": PROJECT})
            self.assertEqual(payload["model"], MODEL)
            self.session = data
            return {"id": SESSION}

        self.worker._post.side_effect = create
        self.worker.ensure_session(SESSION, "fixture/model")
        self.worker._post.reset_mock(side_effect=True)

    def admit_prompt(self):
        self.admit_session()
        self.worker._post.return_value = {
            "id": MESSAGE,
            "sessionID": SESSION,
            "type": "user",
            "delivery": "queue",
        }
        self.worker.submit(SESSION, MESSAGE, self.user["text"])
        path, intent, error = self.worker._post.call_args.args
        self.assertEqual((path, error), (f"/api/session/{SESSION}/prompt", "submit"))
        self.assertEqual(
            intent,
            {
                "id": MESSAGE,
                "text": self.user["text"],
                "delivery": "queue",
                "metadata": self.user["metadata"],
            },
        )

    def test_submit_checks_exact_session_permissions_and_cannot_replay(self):
        self.admit_prompt()
        with self.assertRaises(native.NativeError):
            self.worker.submit(SESSION, MESSAGE, self.user["text"])
        self.worker._post.assert_called_once()
        self.session["permissions"].append(
            {"action": "read", "resource": "*", "effect": "allow"}
        )
        with self.assertRaises(native.NativeError) as error:
            self.worker.result(SESSION, MESSAGE, "fixture/model")
        self.assertEqual(error.exception.category, "session")

    def test_uncertain_prompt_is_never_replayed(self):
        self.admit_session()
        self.worker._post.side_effect = native.NativeError("submit", uncertain=True)
        with self.assertRaises(native.NativeError) as error:
            self.worker.submit(SESSION, MESSAGE, self.user["text"])
        self.assertTrue(error.exception.uncertain)
        with self.assertRaises(native.NativeError):
            self.worker.submit(SESSION, MESSAGE, self.user["text"])
        self.worker._post.assert_called_once()

    def test_live_turn_cannot_accept_a_model_rebound_after_admission(self):
        self.admit_prompt()
        other = {**MODEL, "id": "other"}
        self.session.update(
            outcome="succeeded",
            model=other,
            metadata=native.session_metadata(WORKSPACE, SESSION, other),
        )
        self.turn = [self.user, {**self.assistant, "model": other}, self.idle]
        with self.assertRaises(native.NativeError) as error:
            self.worker.result(SESSION, MESSAGE, "fixture/model")
        self.assertEqual(error.exception.category, "result")

    def test_reconciliation_requires_whole_exact_successful_turn(self):
        # A fresh adapter has no local admission state and performs only GETs.
        self.session["outcome"] = "succeeded"
        self.assertIsNone(self.worker.result(SESSION, MESSAGE, "fixture/model"))
        self.turn = [self.user, self.assistant]
        self.assertIsNone(self.worker.result(SESSION, MESSAGE, "fixture/model"))
        self.turn.append(self.idle)
        self.cursor = {"next": "native-page", "previous": "native-previous"}
        self.assertEqual(
            self.worker.result(SESSION, MESSAGE, "fixture/model"), "synthetic finding"
        )
        other = {**MODEL, "variant": "other"}
        with (
            patch.dict(
                self.session,
                model=other,
                metadata=native.session_metadata(WORKSPACE, SESSION, other),
            ),
            patch.dict(self.assistant, model=other),
            self.assertRaises(native.NativeError) as error,
        ):
            self.worker.result(SESSION, MESSAGE, "fixture/model")
        self.assertEqual(error.exception.category, "result")
        for field, value in (("id", "msg_other"), ("metadata", {})):
            with self.subTest(field=field), patch.dict(self.user, {field: value}):
                with self.assertRaises(native.NativeError):
                    self.worker.result(SESSION, MESSAGE, "fixture/model")
        for failure in (
            {"finish": "length"},
            {"model": {**MODEL, "id": "other"}},
            {
                "content": [
                    *self.assistant["content"],
                    {"type": "tool", "executed": False},
                ]
            },
        ):
            with self.subTest(failure=failure), patch.dict(self.assistant, failure):
                with self.assertRaises(native.NativeError) as error:
                    self.worker.result(SESSION, MESSAGE, "fixture/model")
                self.assertEqual(error.exception.category, "native-failure")
        with patch.dict(self.idle, {"outcome": "failed"}):
            with self.assertRaises(native.NativeError) as error:
                self.worker.result(SESSION, MESSAGE, "fixture/model")
            self.assertEqual(error.exception.category, "native-failure")
        self.cursor["next"] = "incomplete-page"
        with self.assertRaises(native.NativeError):
            self.worker.result(SESSION, MESSAGE, "fixture/model")
        self.worker._post.assert_not_called()

    def test_findings_show_only_bounded_plain_assistant_text(self):
        self.worker._connection = {"password": "synthetic-control-secret"}
        self.session["outcome"] = "succeeded"
        self.turn = [self.user, self.assistant, self.idle]
        self.assistant["content"] = [
            {"type": "reasoning", "text": "private reasoning"},
            {"type": "text", "text": "finding\r\nnext\u0007\u202e line"},
        ]
        self.assertEqual(
            self.worker.findings(SESSION, MESSAGE, "fixture/model"),
            ("finding\nnext line", False),
        )
        self.assistant["content"][1]["text"] = "a" + "é" * native._FINDINGS_LIMIT
        text, truncated = self.worker.findings(SESSION, MESSAGE, "fixture/model")
        self.assertTrue(truncated)
        self.assertEqual(len(text.encode()), native._FINDINGS_LIMIT - 1)
        self.assistant["content"][1]["text"] = "synthetic-control-\u0007secret"
        with self.assertRaises(native.NativeError):
            self.worker.findings(SESSION, MESSAGE, "fixture/model")
        self.worker._post.assert_not_called()

    def test_findings_filter_controls_hidden_in_review_json(self):
        self.worker._connection = {"password": "synthetic-control-secret"}
        self.session["outcome"] = "succeeded"
        self.turn = [self.user, self.assistant, self.idle]
        digest = "a" * 64
        reply = {
            "digest": digest,
            "decision": "changes-requested",
            "notes": "\x1b]52;c;eA==\x07\x1b[2J\u202efirst\rsecond",
        }
        self.assistant["content"] = [{"type": "text", "text": json.dumps(reply)}]
        self.assertEqual(
            self.worker.findings(SESSION, MESSAGE, "fixture/model"),
            (
                f"Decision: changes-requested\nReviewed digest: {digest}\n\n"
                "]52;c;eA==[2Jfirst\nsecond",
                False,
            ),
        )
        reply["notes"] = "synthetic-control-secret"
        escaped = json.dumps(reply).replace("control-secret", "control-\\u0073ecret")
        self.assistant["content"][0]["text"] = escaped
        self.assertNotIn("synthetic-control-secret", escaped)
        with self.assertRaises(native.NativeError):
            self.worker.findings(SESSION, MESSAGE, "fixture/model")

    def test_interrupt_needs_consumed_prompt_and_durable_interrupted_turn(self):
        self.admit_prompt()
        self.inbox.append(self.user)
        with self.assertRaises(native.NativeError) as error:
            self.worker.interrupt(SESSION)
        self.assertTrue(error.exception.uncertain)
        self.assertFalse(
            any(
                call.kwargs.get("interrupt")
                for call in self.worker._http.call_args_list
            )
        )

    def test_verified_interrupt_and_no_replay(self):
        self.admit_prompt()
        self.turn = [self.user]
        self.worker.interrupt(SESSION)
        with self.assertRaises(native.NativeError) as error:
            self.worker.interrupt(SESSION)
        self.assertTrue(error.exception.uncertain)
        self.assertEqual(
            sum(
                call.kwargs.get("interrupt", False)
                for call in self.worker._http.call_args_list
            ),
            1,
        )

    def test_model_check_requires_enabled_exact_provider_model_and_variant(self):
        self.worker._http.side_effect = None
        self.worker._http.return_value = {
            "location": {"directory": PROJECT},
            "data": [
                {
                    "providerID": "fixture",
                    "id": "model",
                    "enabled": True,
                    "variants": ["fast"],
                }
            ],
        }
        self.worker.check_models(["fixture/model", "fixture/model#fast"])
        for model in ("wrong/model", "fixture/wrong", "fixture/model#wrong"):
            with self.subTest(model=model), self.assertRaises(native.NativeError):
                self.worker.check_models([model])

    def test_workspace_catalog_projects_only_enabled_models_and_supported_variants(
        self,
    ):
        self.worker._connection = {"password": "synthetic-private-password"}
        self.worker._http.side_effect = None
        self.worker._http.return_value = {
            "location": {"directory": PROJECT},
            "data": [
                {
                    "providerID": "fixture",
                    "id": "off",
                    "enabled": False,
                    "variants": [],
                },
                {
                    "providerID": "bad/provider",
                    "id": "ambiguous",
                    "enabled": True,
                    "variants": [],
                },
                {
                    "providerID": "fixture",
                    "id": "b",
                    "label": "Model β",
                    "enabled": True,
                    "variants": ["fast", "fast", "unsafe#suffix"],
                    "headers": {"private": "ignored"},
                },
                {
                    "providerID": "fixture",
                    "id": "a",
                    "label": "synthetic-private-password",
                    "enabled": True,
                    "variants": [],
                },
            ],
        }
        self.assertEqual(
            self.worker.models(),
            [
                {"model": "fixture/a", "label": "fixture/a", "variants": []},
                {"model": "fixture/b", "label": "Model β", "variants": ["fast"]},
            ],
        )
        self.assertTrue(self.worker._http.call_args.args[0].endswith("&types=chat"))
        self.worker._http.return_value["location"]["directory"] = "/different/project"
        with self.assertRaises(native.NativeError):
            self.worker.models()


class OwnerAndCaptureTests(unittest.TestCase):
    def test_device_worker_pins_container_without_inventing_a_guard_binding(self):
        cid = "1" * 64
        data = {
            "id": WORKSPACE,
            "project": PROJECT,
            "container": "workspace",
            "devices": ["/dev/kvm"],
        }
        inspected = {"Id": cid, "State": {"StartedAt": "initial", "Pid": 42}}
        host_env = {"PATH": "/usr/bin:/bin"}
        local_engine = {**host_env, "XDG_RUNTIME_DIR": "/fixture/run"}
        guarded = {"_runtime_container": cid, "_runtime_digest": "2" * 64}
        cases = (
            ("ordinary device workspace", {}, None, True),
            ("guarded device workspace", guarded, local_engine, True),
            ("missing guarded engine", guarded, None, False),
        )
        for label, binding, engine_env, accepted in cases:
            control, peer = socket.socketpair()

            @contextmanager
            def attach(_box, path, registration, *, create_runtime):
                self.assertFalse(create_runtime)
                with native.workspace_service._device_engine_scope(
                    registration, binding.get("_runtime_container"), engine_env
                ):
                    yield SimpleNamespace(
                        stream=control,
                        connection={
                            "url": "http://127.0.0.1:1234",
                            "password": "a" * 32,
                            "version": "2.6.6",
                            **binding,
                        },
                    )

            responses = [
                {"version": "2.6.6", "pid": 11},
                {"directory": PROJECT, "project": {"id": "p"}},
            ]
            with (
                self.subTest(label=label),
                control,
                peer,
                patch.object(native.workspace_service, "_attach_control", attach),
                patch.object(
                    native.workspace_service,
                    "validate_workspace",
                    return_value=inspected,
                ),
                patch.object(box, "maintenance_host_env", return_value=host_env),
                patch.object(
                    native.subprocess,
                    "run",
                    side_effect=[
                        SimpleNamespace(
                            returncode=0,
                            stdout=b"200\n" + json.dumps(response).encode(),
                        )
                        for response in responses
                    ],
                ) as spawn,
            ):
                review = native.NativeReview(box, Path("registry"), data)
                if not accepted:
                    with self.assertRaises(native.NativeError) as error, review:
                        self.fail("Worker attached without a guarded engine binding")
                    self.assertEqual(error.exception.category, "owner")
                    spawn.assert_not_called()
                    continue
                with review:
                    pass
                self.assertEqual(spawn.call_count, 2)
                prefix = [
                    "podman",
                    *(["--remote=false"] if engine_env else []),
                    "exec",
                    "-i",
                    "--workdir",
                    "/",
                    cid,
                ]
                for call in spawn.call_args_list:
                    (command,) = call.args
                    self.assertEqual(command[: len(prefix)], prefix)
                    self.assertEqual(call.kwargs["env"], engine_env or host_env)

    def test_owner_generation_change_fences_subsequent_io(self):
        box = SimpleNamespace(container_project=lambda _: PROJECT)
        data = {"id": WORKSPACE, "container": "workspace"}
        inspected = {"Id": "1" * 64, "State": {"StartedAt": "initial", "Pid": 42}}
        control, peer = socket.socketpair()
        with control, peer:

            @contextmanager
            def attach(_box, path, registration, *, create_runtime):
                self.assertFalse(create_runtime)
                yield SimpleNamespace(
                    stream=control,
                    connection={
                        "url": "http://127.0.0.1:1234",
                        "password": "a" * 32,
                        "version": "2.6.6",
                    },
                )

            with (
                patch.object(native.workspace_service, "_attach_control", attach),
                patch.object(
                    native.workspace_service,
                    "validate_workspace",
                    return_value=inspected,
                ),
                patch.object(
                    native.NativeReview,
                    "_http",
                    side_effect=[
                        {"version": "2.6.6", "pid": 11},
                        {"directory": PROJECT, "project": {"id": "p"}},
                    ],
                ),
                native.NativeReview(box, Path("registry"), data) as worker,
            ):
                worker._check()
                self.assertEqual(worker._pinned_data["container"], inspected["Id"])
                inspected["State"]["StartedAt"] = "different"
                with self.assertRaises(native.NativeError) as error:
                    worker.capture_file("a" * 40, "fixture.py")
                self.assertEqual(error.exception.category, "owner")

    @unittest.skipUnless(shutil.which("git"), "Git is required for the capture fixture")
    def test_capture_is_committed_bounded_and_never_uses_diff_helpers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve()

            def git(*args):
                return subprocess.check_output(
                    ("git", "-C", str(path), *args),
                    stderr=subprocess.DEVNULL,
                    text=True,
                ).strip()

            def commit(label):
                git("add", ".")
                git(
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-qm",
                    label,
                )
                return git("rev-parse", "HEAD")

            def run(base, head):
                return subprocess.run(
                    (sys.executable, "-I", "-S", "-B", "-c", native._GIT_WORKER),
                    input=json.dumps(
                        (str(path), base, head, native._DIFF_LIMIT)
                    ).encode(),
                    capture_output=True,
                    check=True,
                    timeout=native._TIMEOUT,
                ).stdout

            git("init", "-q")
            probe = subprocess.run(
                ("git", "--attr-source=HEAD", "--version"), capture_output=True
            )
            if probe.returncode:
                self.skipTest(
                    "Git does not support explicit committed attribute sources"
                )
            (path / ".gitattributes").write_text("*.txt diff=fixture\n")
            item = path / "sample.txt"
            item.write_text("before\n")
            old = commit("old")
            git("branch", "old", old)
            item.write_text("after\n")
            new = commit("new")
            git("config", "diff.external", "/bin/false")
            git("config", "diff.fixture.textconv", "/bin/false")
            item.write_text("dirty secret\n")
            (path / ".gitattributes").write_text("*.txt -diff\n")
            base, head, diff = run("old", "HEAD").split(b"\0", 2)
            self.assertEqual((base.decode(), head.decode()), (old, new))
            self.assertIn(b"-before\n+after\n", diff)
            self.assertNotIn(b"dirty secret", diff)
            self.assertEqual(run("--invalid", "HEAD"), b"")
            self.assertEqual(run("missing", "HEAD"), b"")
            git("restore", ".gitattributes")
            item.write_text("x" * (native._DIFF_LIMIT + 1))
            commit("oversize")
            self.assertEqual(run(new, "HEAD"), b"")


@unittest.skipUnless(shutil.which("git"), "Git is required for the capture fixture")
class FileCaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name).resolve()
        self.init_repo()
        self.worker = native.NativeReview(None, None, {"id": WORKSPACE})
        self.worker._project = str(self.repo)
        self.worker._connection = self.worker._pinned_data = {}
        self.worker._check = Mock()

        class LocalCommand(list):
            environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

        def command(_box, _data, _connection, script):
            return LocalCommand((sys.executable, "-I", "-S", "-B", "-c", script))

        patcher = patch.object(
            native.workspace_service, "history_worker_command", side_effect=command
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, *args, data=None):
        return (
            subprocess.check_output(
                ("git", "-C", str(self.repo), *args),
                input=data,
                stderr=subprocess.DEVNULL,
            )
            .decode("ascii")
            .strip()
        )

    def init_repo(self, *options):
        self.git("init", "-q", *options)
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "core.autocrlf", "false")

    def commit(self, *, stage=True):
        if stage:
            self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def assert_refused(self, base, path):
        with self.assertRaises(native.NativeError) as error:
            self.worker.capture_file(base, path)
        self.assertEqual(error.exception.category, "capture-file")
        self.assertFalse(error.exception.uncertain)

    def assert_tree_refused(self, base):
        with self.assertRaises(native.NativeError) as error:
            self.worker.capture_test_tree(base)
        self.assertEqual(error.exception.category, "capture-tree")
        self.assertFalse(error.exception.uncertain)

    def test_reads_pinned_commit_instead_of_head_index_or_checkout(self):
        path = self.repo / "-pkg" / "file_name-1.0.py"
        path.parent.mkdir()
        original = "value = 'café'\n"
        path.write_text(original, encoding="utf-8")
        path.chmod(0o755)
        base = self.commit()
        path.write_text("value = 'head'\n")
        head = self.commit()
        path.write_text("value = 'index'\n")
        relative = path.relative_to(self.repo).as_posix()
        self.git("add", "--", relative)
        path.write_text("value = 'dirty'\n")
        (self.repo / "untracked.py").write_text("value = 'untracked'\n")
        self.assertEqual(self.worker.capture_file(base, relative), original)
        self.assertEqual(self.worker.capture_file(head, relative), "value = 'head'\n")
        self.assert_refused(base, "untracked.py")
        self.assertEqual(self.worker._check.call_count, 6)

    def test_partial_clone_missing_blob_cannot_open_a_git_transport(self):
        (self.repo / "fixture.py").write_text("pass\n")
        base = self.commit()
        blob = self.git("rev-parse", base + ":fixture.py")
        self.git("config", "uploadpack.allowFilter", "true")
        clone = self.repo / "partial"
        self.git(
            "-c",
            "protocol.file.allow=always",
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-checkout",
            self.repo.as_uri(),
            str(clone),
        )
        self.repo = clone
        self.worker._project = str(clone)
        objects = self.git(
            "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"
        ).splitlines()
        self.assertNotIn(blob, objects)

        marker = clone / "transport-called"
        probe = clone / "upload-pack-probe"
        probe.write_text(
            f'#!/bin/sh\n: > {shlex.quote(str(marker))}\nexec git upload-pack "$@"\n'
        )
        probe.chmod(0o700)
        self.git("config", "remote.origin.uploadpack", str(probe))
        # Positive control: this isolated local remote is observable when
        # explicitly contacted, without fetching the missing fixture blob.
        self.git("-c", "protocol.file.allow=always", "ls-remote", "origin")
        self.assertTrue(marker.is_file())
        marker.unlink()

        # Older Git versions ignore the no-lazy-fetch variable. Test the
        # protocol restriction independently of that optional protection.
        script = native._GIT_WORKER.replace('"GIT_NO_LAZY_FETCH": "1",', "")
        self.assertNotEqual(script, native._GIT_WORKER)
        with patch.object(native, "_GIT_WORKER", script):
            self.assert_refused(base, "fixture.py")
            self.assert_tree_refused(base)
        self.assertFalse(marker.exists())
        self.assertEqual(
            self.git(
                "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"
            ).splitlines(),
            objects,
        )

    def test_requires_full_commit_id_and_exact_worker_reply(self):
        (self.repo / "fixture.py").write_text("pass\n")
        base = self.commit()
        self.git("tag", "-am", "fixture tag", "pinned", base)
        tag = self.git("rev-parse", "pinned")
        self.assertEqual(self.git("rev-parse", tag + "^{commit}"), base)
        for invalid in (tag, "HEAD", base[:12], "A" * 40, "0" * 40, "0" * 64):
            with self.subTest(base=invalid):
                self.assert_refused(invalid, "fixture.py")
                self.assert_tree_refused(invalid)
        with patch.object(self.worker, "_worker", return_value=b"0" * 40 + b"\0pass\n"):
            self.assert_refused(base, "fixture.py")

    def test_accepts_exact_sha256_commit(self):
        self.repo = self.repo / "sha256"
        self.repo.mkdir()
        self.init_repo("--object-format=sha256")
        self.worker._project = str(self.repo)
        (self.repo / "fixture.py").write_text("pass\n")
        base = self.commit()
        self.assertEqual(len(base), 64)
        self.assertEqual(self.worker.capture_file(base, "fixture.py"), "pass\n")
        self.assertIsInstance(self.worker.capture_test_tree(base), bytes)
        self.assert_refused(base[:40], "fixture.py")
        self.assert_tree_refused(base[:40])

    def test_source_requires_an_intact_commit_tree_and_literal_blob(self):
        directory = self.repo / "pkg"
        directory.mkdir()
        (directory / "fixture.py").write_bytes(b"value = 1\n")
        (directory / "sibling.py").write_bytes(b"value = 2\n")
        base = self.commit()
        path = "pkg/fixture.py"

        def proof(file):
            return subprocess.check_output(
                ("git", "-C", str(self.repo), "cat-file", "--batch"),
                input=f"{base}\n{base}:\n{base}:pkg\n{base}:pkg/{file}\n".encode(
                    "ascii"
                ),
            )

        exact = proof("fixture.py")
        self.assertEqual(self.worker.capture_file(base, path), "value = 1\n")
        for label, reply in (
            ("commit", exact.replace(b"fixture\n", b"changed\n", 1)),
            ("tree", exact.replace(b"100644 fixture.py\0", b"100644 another.py\0", 1)),
            ("blob", exact.replace(b"value = 1\n", b"value = 3\n", 1)),
            ("sibling", proof("sibling.py")),
            ("trailing", exact + b"\n"),
        ):
            with (
                self.subTest(label=label),
                patch.object(self.worker, "_worker", return_value=reply),
            ):
                self.assertNotEqual(reply, exact)
                self.assert_refused(base, path)

    def test_refuses_symlink_gitlink_directory_and_noncanonical_mode(self):
        (self.repo / "regular.py").write_text("pass\n")
        base = self.commit()
        link = self.repo / "link.py"
        link.symlink_to("regular.py")
        (self.repo / "directory.py").mkdir()
        (self.repo / "directory.py" / "nested.py").touch()
        self.git("add", ".")
        self.git(
            "update-index", "--add", "--cacheinfo", "160000," + base + ",module.py"
        )
        head = self.commit(stage=False)
        link.unlink()
        link.write_text("pass\n")
        for path in ("link.py", "link.py/nested.py", "module.py", "directory.py"):
            with self.subTest(path=path):
                self.assert_refused(head, path)

        oid = self.git("rev-parse", base + ":regular.py")
        tree = self.git(
            "hash-object",
            "-w",
            "-t",
            "tree",
            "--literally",
            "--stdin",
            data=b"100664 regular.py\0" + bytes.fromhex(oid),
        )
        noncanonical = self.git("commit-tree", tree, "-m", "noncanonical mode")
        self.assert_refused(noncanonical, "regular.py")
        self.assert_tree_refused(noncanonical)

    def test_test_tree_refuses_links_and_unsafe_paths(self):
        (self.repo / "fixture.py").write_text("pass\n")
        base = self.commit()
        link = self.repo / "linked.txt"
        link.symlink_to("fixture.py")
        self.assert_tree_refused(self.commit())
        link.unlink()
        self.git("add", "-u")
        self.git("update-index", "--add", "--cacheinfo", "160000," + base + ",module")
        self.assert_tree_refused(self.commit(stage=False))

        oid = bytes.fromhex(self.git("rev-parse", base + ":fixture.py"))
        tree_oid = bytes.fromhex(self.git("rev-parse", base + "^{tree}"))
        for entries in (
            b"40000 ..\0" + tree_oid,
            b"40000 .GiT\0" + tree_oid,
            b"100644 path\\file\0" + oid,
            b"100644 fixture.py\0" + oid + b"100644 fixture.py\0" + oid,
        ):
            with self.subTest(entry=entries.split(b"\0", 1)[0]):
                tree = self.git(
                    "hash-object",
                    "-w",
                    "-t",
                    "tree",
                    "--literally",
                    "--stdin",
                    data=entries,
                )
                self.assert_tree_refused(
                    self.git("commit-tree", tree, "-m", "unsafe tree")
                )

    def test_test_tree_preserves_files_and_attributes_instead_of_exporting(self):
        (self.repo / "fixture.py").write_text("pass\n")
        attributes = self.repo / ".gitattributes"
        for directive in ("export-ignore", "export-subst"):
            with self.subTest(directive=directive):
                attributes.write_text("*.py " + directive + "\n")
                base = self.commit()
                attributes.write_text("*.py text\n")
                bundle = self.worker.capture_test_tree(base)
                self.assertIn(("*.py " + directive + "\n").encode(), bundle)
                self.assertIn(b"pass\n", bundle)

    def test_test_tree_reads_bounded_worker_output(self):
        limit = native.factory_test_input._BUNDLE_LIMIT
        invalid_worker = f"import sys\nsys.stdout.buffer.write(b'x' * {limit + 1})"
        with patch.object(native, "_GIT_WORKER", invalid_worker):
            self.assert_tree_refused("a" * 40)

    def test_test_tree_enforces_file_count_across_cat_file_batches(self):
        oid = self.git("hash-object", "-w", "--stdin", data=b"")
        entries = [
            f"100644 blob {oid}\tfile{i:04d}".encode("ascii") for i in range(1025)
        ]
        for count in (1024, 1025):
            with self.subTest(count=count):
                tree = self.git(
                    "mktree", "-z", data=b"\0".join(entries[:count]) + b"\0"
                )
                base = self.git("commit-tree", tree, "-m", "file count")
                if count == 1024:
                    self.assertIsInstance(self.worker.capture_test_tree(base), bytes)
                else:
                    self.assert_tree_refused(base)

    def test_refuses_parent_repository_external_gitdir_and_alternates(self):
        (self.repo / "fixture.py").write_text("pass\n")
        base = self.commit()
        child = self.repo / "child"
        child.mkdir()
        self.worker._project = str(child)
        self.assert_refused(base, "fixture.py")
        external = self.repo / "external.git"
        self.git("init", "-q", "--separate-git-dir", str(external), str(child))
        self.git("--git-dir", str(external), "fetch", "-q", str(self.repo), base)
        self.assert_refused(base, "fixture.py")
        self.worker._project = str(self.repo)
        (self.repo / ".git/objects/info/alternates").write_text(
            str(external / "objects") + "\n"
        )
        self.assert_refused(base, "fixture.py")

    def test_bounds_path_and_source_bytes_and_requires_utf8_with_lf(self):
        boundary_path = "a" * 197 + ".py"
        boundary_text = "#" + "é" * 6143 + "\n"
        samples = {
            boundary_path: boundary_text.encode("utf-8"),
            "larger.py": boundary_text.encode("utf-8") + b"\n",
            "empty.py": b"",
            "no_eof_newline.py": b"pass",
            "invalid_encoding.py": b"# \xff\n",
            "nul.py": b"# \0\n",
            "crlf.py": b"pass\r\n",
        }
        for path, source in samples.items():
            (self.repo / path).write_bytes(source)
        base = self.commit()
        for path, text in (
            (boundary_path, boundary_text),
            ("empty.py", ""),
            ("no_eof_newline.py", "pass"),
        ):
            with self.subTest(path=path):
                self.assertEqual(self.worker.capture_file(base, path), text)
        for path in ("larger.py", "invalid_encoding.py", "nul.py", "crlf.py"):
            with self.subTest(path=path):
                self.assert_refused(base, path)

        self.worker._check.reset_mock()
        for path in (
            "a" + boundary_path,
            "/absolute.py",
            "./fixture.py",
            "../fixture.py",
            "src/../fixture.py",
            "src//fixture.py",
            ".hidden/fixture.py",
            "src/.py",
            "café.py",
            "fixture.PY",
            "wild*.py",
            ":(literal)fixture.py",
            "path\\file.py",
        ):
            with self.subTest(path=path):
                self.assert_refused(base, path)
        self.worker._check.assert_not_called()


if __name__ == "__main__":
    unittest.main()
