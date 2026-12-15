"""Offline tests of the installed Send fixture's preparation boundaries."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import signal
import sqlite3
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import run_studio_external_acceptance as runner
from tools import run_studio_read_only_podman as donor
from tools.studio_installed_fixture import workspace_setup as setup


_IMAGE = "a" * 64
_CONTAINER = "b" * 64
_WORKSPACE = "c" * 32
_NATIVE_SHA = "d" * 64
_STARTED = "2026-01-02T03:04:05.123456789Z"
_FINISHED = "2026-01-02T03:04:06.123456789Z"


class ImageInput(unittest.TestCase):
    def test_refuses_unsealed_entrypoint_before_checking_the_store(self):
        with patch.object(setup.stock, "verify_empty_stock_case") as store:
            with self.assertRaises(setup.WorkspaceSetupRefused):
                with setup.prepare_send_workspace(
                    object(), "brave", disk_mount=Mock(), deadline=monotonic() + 10
                ):
                    self.fail("loaded a checkout as installed fixture authority")
        store.assert_not_called()

    def test_oci_identity_comes_from_the_same_reviewed_load_bytes(self):
        with TemporaryDirectory() as root:
            path = Path(root) / "image.archive"
            config = b'{"architecture":"amd64","os":"linux"}'
            config_digest = sha256(config).hexdigest()
            manifest = json.dumps(
                {"schemaVersion": 2, "config": {"digest": f"sha256:{config_digest}"}}
            ).encode()
            manifest_digest = sha256(manifest).hexdigest()
            index = json.dumps(
                {
                    "schemaVersion": 2,
                    "manifests": [{"digest": f"sha256:{manifest_digest}"}],
                }
            ).encode()
            with tarfile.open(path, "w") as archive:
                for name, raw in (
                    ("index.json", index),
                    ("blobs/sha256/" + manifest_digest, manifest),
                    ("blobs/sha256/" + config_digest, config),
                ):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(raw)
                    archive.addfile(entry, BytesIO(raw))
            payload = path.read_bytes()
            path.chmod(0o400)
            handoff = SimpleNamespace(
                args=SimpleNamespace(image_archive=path),
                runner=runner,
                receipt={"image_archive_sha256": sha256(payload).hexdigest()},
            )
            deadline = monotonic() + 10
            with setup._offline_image(handoff, donor, deadline) as (
                selected,
                image,
                recheck,
            ):
                self.assertEqual(image, config_digest)
                self.assertEqual(os.read(selected.fileno(), len(payload)), payload)
                path.rename(path.with_suffix(".original"))
                path.write_bytes(payload)
                path.chmod(0o400)
                with self.assertRaises(setup.WorkspaceSetupRefused):
                    recheck()
            handoff.receipt["image_archive_sha256"] = "0" * 64
            with self.assertRaises(setup.WorkspaceSetupRefused):
                with setup._offline_image(handoff, donor, deadline):
                    self.fail("loaded unreviewed archive")


class StockCommands(unittest.TestCase):
    def setUp(self):
        self.deadline = monotonic() + 30
        self.handoff = SimpleNamespace(
            parent=os.getppid(), prerequisite=SimpleNamespace(_host_guard=Mock())
        )
        self.engine = SimpleNamespace(
            executable=object(),
            environment={"PATH": "/usr/bin"},
            recheck=Mock(),
            command_path=lambda: "/proc/100/fd/8",
        )
        self.check = Mock()
        self.store = setup._CaseStore(self.handoff, self.engine, self.check)

    def test_empty_admission_is_rechecked_before_loading_and_read_back_after(self):
        payload = BytesIO(b"reviewed OCI")
        with patch.object(setup.workspace_podman, "_capture_pinned") as capture:
            capture.side_effect = [(0, b""), (0, b"other-volume\n")]
            with self.assertRaises(setup.WorkspaceSetupRefused):
                self.store.load(payload, _IMAGE, Mock(), self.deadline)
            self.assertEqual(
                [call.args[1] for call in capture.call_args_list],
                [("--remote=false", *args) for args in setup.stock._INVENTORIES[:2]],
            )
            capture.reset_mock()
            image = json.dumps(
                [{"Id": "sha256:" + _IMAGE, "Architecture": "amd64", "Os": "linux"}]
            ).encode()
            capture.side_effect = [
                (0, item)
                for item in (
                    b"",
                    b"",
                    b"",
                    b"",
                    image,
                    b"",
                    b"",
                    b"",
                    _IMAGE.encode() + b"\n",
                )
            ]
            check_image = Mock()
            self.store.load(payload, _IMAGE, check_image, self.deadline)
            load = capture.call_args_list[3]
            self.assertEqual(
                load.args[:3],
                (
                    self.engine.executable,
                    ("--remote=false", "load"),
                    self.engine.environment,
                ),
            )
            self.assertEqual(
                capture.call_args_list[5].args[1],
                ("--remote=false", "tag", _IMAGE, setup.box.DISTROS["tumbleweed"][0]),
            )
            self.assertIs(load.kwargs["stdin"], payload)
            self.assertEqual(check_image.call_count, 2)

    def test_passive_boot_term_only_and_unconfirmed_stop_retention(self):
        for wait_error in (None, TimeoutError()):
            with self.subTest(unconfirmed=wait_error is not None), ExitStack() as stack:
                root = Path(stack.enter_context(TemporaryDirectory()))
                project, binary = root / "project", root / "native"
                binary.write_bytes(b"synthetic native fixture")
                data = {
                    "id": _WORKSPACE,
                    "project": str(project),
                    "home": "/var/lib/oc-box-studio-fixture/studio-brave",
                    "container": "oc-box-" + _WORKSPACE,
                    "home_volume": "oc-box-home-" + _WORKSPACE,
                    "image": _IMAGE,
                    "cpus": "4",
                    "memory": "8g",
                    "pids": 2048,
                }
                self.engine.profile = ("/graph", "/run", str(root / "volumes"))
                home = root / "volumes" / data["home_volume"] / "_data"
                home.mkdir(parents=True)
                mounts = str(project), str(project), str(home), data["home"]
                running = {
                    "Status": "running",
                    "Running": True,
                    "Pid": 441,
                    "StartedAt": _STARTED,
                }
                stopped = {
                    "Status": "exited",
                    "Running": False,
                    "Pid": 0,
                    "ExitCode": 143,
                    "StartedAt": _STARTED,
                    "FinishedAt": _FINISHED,
                    "OOMKilled": False,
                }
                initial = {
                    "Status": "configured",
                    "Running": False,
                    "Pid": 0,
                    "StartedAt": "0001-01-01T00:00:00Z",
                }
                init = SimpleNamespace(
                    _pidfd=91, current=Mock(), wait=Mock(side_effect=wait_error)
                )
                stop = stack.enter_context(
                    patch.object(setup.signal, "pidfd_send_signal")
                )
                stack.enter_context(
                    patch.object(setup.passive, "hold_running_init", return_value=init)
                )
                stack.enter_context(
                    patch.object(
                        setup.passive,
                        "qualified_catatonit",
                        return_value=nullcontext((None, None, object(), lambda: True)),
                    )
                )
                stack.enter_context(
                    patch.object(setup.workspace_podman, "_pin", return_value=Mock())
                )
                stack.enter_context(patch.object(self.store, "inventory"))
                stack.enter_context(patch.object(self.store, "_volume"))
                stack.enter_context(
                    patch.object(
                        self.store,
                        "_inspect",
                        side_effect=[
                            ({"State": state}, mounts)
                            for state in (initial, running, running, stopped)
                        ],
                    )
                )
                command = stack.enter_context(patch.object(self.store, "_command"))
                command.side_effect = [
                    data["home_volume"].encode() + b"\n",
                    _CONTAINER.encode() + b"\n",
                    b"",
                    b"",
                    f"{_NATIVE_SHA}  {setup._NATIVE}\n".encode(),
                    b"2.4.1\n",
                    b"",
                    b"",
                ]
                if wait_error is None:
                    case = self.store.provision(
                        stack, data, project, binary, _NATIVE_SHA, self.deadline
                    )
                    self.assertEqual(
                        (case[0], case[1], case[3], case[4]),
                        (_CONTAINER, home, mounts, stopped),
                    )
                else:
                    with self.assertRaises(TimeoutError):
                        self.store.provision(
                            stack, data, project, binary, _NATIVE_SHA, self.deadline
                        )
                    self.assertTrue(home.is_dir())
                stop.assert_called_once_with(91, signal.SIGTERM)
                calls = [call.args[0] for call in command.call_args_list]
                self.assertEqual(
                    [call[0] for call in calls],
                    [
                        "volume",
                        "create",
                        "start",
                        "exec",
                        "exec",
                        "exec",
                        "exec",
                        "exec",
                    ],
                )
                for arg in ("--pull=never", "--network=none", "--unsetenv-all", _IMAGE):
                    self.assertIn(arg, calls[1])
                self.assertNotIn("--add-host", calls[1])
                self.assertEqual(calls[2], ("start", "--", _CONTAINER))
                self.assertTrue(all(_CONTAINER in call for call in calls[3:]))
                self.assertEqual(
                    tuple(call[-1] for call in calls[-2:]), (mounts[1], mounts[3])
                )


class SeedReadback(unittest.TestCase):
    def test_only_a_clean_exact_source_readback_can_seed_the_case(self):
        for edit in (
            "no-change",
            "foreign-root",
            "wrong-transcript",
            "retirement",
            "preexisting",
        ):
            with self.subTest(edit=edit), ExitStack() as stack:
                root = Path(stack.enter_context(TemporaryDirectory()))
                project, home, binary = (
                    root / "project",
                    root / "volume",
                    root / "native",
                )
                project.mkdir()
                (home / ".local/share").mkdir(parents=True)
                binary.write_bytes(b"synthetic stock binary")
                seed = setup.profile.planned_seed(str(project), "synthetic-project")
                ident = seed["info"]["id"]
                posts = []

                def request(method, route, *body, **_):
                    if route == "/api/location":
                        return {
                            "directory": str(project),
                            "project": {
                                "directory": str(project),
                                "canonical": str(project),
                                "id": "synthetic-project",
                            },
                        }
                    if method == "POST":
                        self.assertEqual(route, "/api/experimental/session/import")
                        posts.append(body[0])
                        return {"data": {"id": ident}}
                    if route == "/api/session?limit=2":
                        return {
                            "data": [seed["info"]]
                            if posts or edit == "preexisting"
                            else []
                        }
                    if route == f"/api/session/{ident}":
                        row = deepcopy(seed["info"])
                        if edit == "foreign-root":
                            row["parentID"] = "ses_other"
                        return {"data": row}
                    self.assertEqual(route, f"/api/experimental/session/{ident}/export")
                    exported = deepcopy(seed)
                    if edit == "wrong-transcript":
                        exported["messages"][0]["text"] = "another prompt"
                    return {"data": exported}

                @contextmanager
                def server(_, *, exit_info, **options):
                    self.assertTrue(options["exact_history_source"])
                    self.assertEqual(Path.cwd(), project)
                    self.assertEqual(
                        os.environ["XDG_DATA_HOME"], str(home / ".local/share")
                    )
                    self.assertEqual(os.environ["OPENCODE_DB"], setup.prepared._DB)
                    self.assertNotIn("FIXTURE_AMBIENT_SECRET", os.environ)
                    try:
                        yield request
                    finally:
                        exit_info.update(code=0, forced=(edit == "retirement"))

                stack.enter_context(
                    patch.dict(os.environ, {"FIXTURE_AMBIENT_SECRET": "never sent"})
                )
                stack.enter_context(
                    patch.object(setup.history_reader, "_check_system_config")
                )
                stack.enter_context(
                    patch.object(setup.history_reader, "_check_24_host_service")
                )
                stack.enter_context(
                    patch.object(setup.native, "_history_source_24_identity")
                )
                stack.enter_context(patch.object(setup.native, "server", server))
                args = (
                    donor,
                    str(binary),
                    project,
                    home,
                    root / "scratch",
                    monotonic() + 15,
                )
                if edit == "no-change":
                    self.assertEqual(setup._seed(*args), ident)
                else:
                    with self.assertRaises(ValueError):
                        setup._seed(*args)
                self.assertEqual(posts, [] if edit == "preexisting" else [seed])
                self.assertEqual(os.environ["FIXTURE_AMBIENT_SECRET"], "never sent")


class PreparedLifetime(unittest.TestCase):
    def test_only_verified_seed_is_published_and_stage_stays_bound(self):
        from tools.studio_installed_fixture import (
            manager_archived_tree_stage as manager,
        )

        for mode in (
            "valid",
            "invalid-seed",
            "different-store",
            "firefox-drift",
            "stopped-refusal",
            "stopped-interrupt",
            "manager-stage",
            "fail-manager-stage",
            "manager-stop-race",
            "manager-owner-changed",
        ):
            with self.subTest(mode=mode), ExitStack() as stack:
                root = Path(stack.enter_context(TemporaryDirectory()))
                case, home = root / "send-workspace", root / "home"
                home.mkdir()
                database = home / ".local/share/opencode" / setup.prepared._DB
                registry = case / "registry"
                stack.enter_context(
                    patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(registry)})
                )
                deadline = monotonic() + 30
                handoff = SimpleNamespace(
                    mount=b"8",
                    prerequisite=SimpleNamespace(_native_digest=lambda _: _NATIVE_SHA),
                    receipt={
                        "native_sha256": _NATIVE_SHA,
                        "podman_executable_sha256": _IMAGE,
                    },
                    args=SimpleNamespace(
                        batch=root,
                        opencode_v2=root / "native",
                        brave=root / "brave",
                        firefox=root / "firefox",
                    ),
                )
                handoff.receipt["browsers"] = {
                    name: {"executable_sha256": _NATIVE_SHA}
                    for name in ("brave", "firefox")
                }
                store = Mock()
                state = {"Status": "exited", "Running": False, "Pid": 0}
                mounts = (
                    str(case / "project"),
                    str(case / "project"),
                    str(home),
                    "/home/studio",
                )
                store.provision.return_value = _CONTAINER, home, Mock(), mounts, state
                store._inspect.return_value = {"State": state}, mounts
                proof = SimpleNamespace(browser="brave", store_sha256="a" * 64)

                def seed(*_):
                    if mode == "invalid-seed":
                        raise ValueError("private diagnostic")
                    database.parent.mkdir()
                    with closing(sqlite3.connect(database)) as connection, connection:
                        connection.execute("CREATE TABLE fixture (id TEXT)")
                    return setup.profile._ROOT

                for module, name, value in (
                    (setup, "_admit", (case, donor)),
                    (setup, "_offline_image", nullcontext((object(), _IMAGE, Mock()))),
                    (
                        setup.native,
                        "_pinned_history_source_binary",
                        nullcontext(("native", Mock())),
                    ),
                    (
                        setup.stock,
                        "verify_empty_stock_case",
                        nullcontext((proof, Mock())),
                    ),
                    (
                        setup.history_overlap_engine,
                        "pin_local_witness_engine",
                        nullcontext(object()),
                    ),
                    (setup, "_require_engine", None),
                    (setup, "_CaseStore", store),
                ):
                    stack.enter_context(patch.object(module, name, return_value=value))
                preflight = stack.enter_context(
                    patch.object(setup.stock_browser, "verify_reviewed_inputs")
                )
                if mode == "firefox-drift":
                    preflight.side_effect = ValueError("Firefox runtime drifted")
                retain = Mock()
                stack.enter_context(patch.object(setup, "_seed", side_effect=seed))
                fixture = setup.prepare_send_workspace(
                    handoff,
                    "brave",
                    disk_mount=lambda _: handoff.mount,
                    deadline=deadline,
                    expected_store_sha256="b" * 64
                    if mode == "different-store"
                    else proof.store_sha256,
                    retain_unverified=retain,
                )
                if mode in ("different-store", "firefox-drift"):
                    with self.assertRaises(setup.WorkspaceSetupRefused), fixture:
                        self.fail(
                            "published a workspace from a different ordered store"
                        )
                    self.assertFalse(case.exists())
                    store.load.assert_not_called()
                    store.provision.assert_not_called()
                    if mode == "firefox-drift":
                        preflight.assert_called_once()
                    else:
                        preflight.assert_not_called()
                elif mode == "invalid-seed":
                    with self.assertRaisesRegex(
                        setup.WorkspaceSetupRefused,
                        "Studio stopped Send workspace was not verified",
                    ):
                        with fixture:
                            self.fail("published an unverified stopped workspace")
                    (metadata,) = registry.glob("workspaces/*/workspace.json")
                    self.assertNotIn("ready", json.loads(metadata.read_bytes()))
                    self.assertTrue(home.is_dir())
                elif mode in ("stopped-refusal", "stopped-interrupt"):
                    probe = (
                        KeyboardInterrupt if mode == "stopped-interrupt" else ValueError
                    )
                    prior = None

                    def retained():
                        self.assertIsNotNone(prior)
                        self.assertTrue(prior.staged._open)

                    retain.side_effect = retained
                    with self.assertRaises(
                        KeyboardInterrupt
                        if mode == "stopped-interrupt"
                        else setup.WorkspaceSetupRefused
                    ):
                        with fixture as prior:
                            store._inspect.side_effect = probe
                            raise ValueError("primary refused after provisioning")
                    retain.assert_called_once()
                else:
                    with fixture as selected:
                        self.assertEqual(
                            (selected.root, selected.container_id),
                            (setup.profile._ROOT, _CONTAINER),
                        )
                        self.assertTrue(json.loads(selected.path.read_bytes())["ready"])
                        self.assertEqual(selected.staged._image, _IMAGE)
                        selected.require_initial(deadline=deadline)
                        if mode in (
                            "manager-stage",
                            "fail-manager-stage",
                            "manager-stop-race",
                            "manager-owner-changed",
                        ):
                            request = Mock(
                                return_value={
                                    "directory": str(case / "project"),
                                    "project": {
                                        "id": manager.metadata.project_id(
                                            str(case / "project")
                                        ),
                                        "directory": str(case / "project"),
                                        "canonical": str(case / "project"),
                                    },
                                }
                            )

                            @contextmanager
                            def synthetic_native(
                                pinned, directory, environment, exit_info, until
                            ):
                                self.assertEqual(directory, str(case / "project"))
                                self.assertLessEqual(until, deadline)
                                self.assertEqual(
                                    environment["OPENCODE_DB"], setup.prepared._DB
                                )
                                if not selected.has_archived_tree:
                                    with self.assertRaises(setup.WorkspaceSetupRefused):
                                        selected.require_initial(deadline=deadline)
                                yield request
                                exit_info.update(code=0, forced=False)

                            def manager_write(
                                *args, archived_inspection=None, **kwargs
                            ):
                                self.assertIs(args[0], request)
                                self.assertIs(args[1], selected)
                                if archived_inspection is None:
                                    return [{"messages": []}, {"messages": []}]
                                with archived_inspection.admit_write(
                                    kwargs["verify_native"]
                                ):
                                    foreign = manager._ArchivedInspection(
                                        handoff, selected, deadline
                                    )
                                    foreign._lock = archived_inspection._lock
                                    with self.assertRaises(
                                        manager.seed.SessionTreeUnverified
                                    ):
                                        manager.seed.prepare_archived_inspection(
                                            handoff,
                                            selected,
                                            foreign,
                                            deadline=deadline,
                                        )
                                    with (
                                        closing(
                                            sqlite3.connect(database)
                                        ) as connection,
                                        connection,
                                    ):
                                        connection.execute(
                                            "INSERT INTO fixture(id) VALUES ('synthetic')"
                                        )
                                    if mode == "manager-stop-race":
                                        setup.workspace_control.request_stop(
                                            selected.path
                                        )
                                    if mode == "fail-manager-stage":
                                        raise manager.ArchivedTreeStageUnverified()
                                archived_inspection.spent = True
                                return [{"messages": []}, {"messages": []}]

                            def stopped_metadata(_):
                                with setup.prepared.pin(
                                    *selected.staged._paths, deadline=deadline
                                ) as pins:
                                    return setup.prepared._snapshot_sqlite(
                                        pins, deadline
                                    ).digests

                            with (
                                patch.object(
                                    handoff.prerequisite, "_host_guard", create=True
                                ),
                                patch.object(setup, "admit_manager_seed"),
                                patch.object(
                                    manager.seed.tui_operation_io,
                                    "protect_private_input",
                                ),
                                patch.object(
                                    manager.seed.history_reader,
                                    "fence_environment",
                                    side_effect=lambda env, **_: env,
                                ),
                                patch.object(
                                    manager.seed.history_reader, "_check_system_config"
                                ),
                                patch.object(
                                    manager.seed.history_reader,
                                    "_check_24_host_service",
                                ),
                                patch.object(
                                    manager.seed.native,
                                    "_pinned_history_source_binary",
                                    return_value=nullcontext((__file__, Mock())),
                                ),
                                patch.object(
                                    manager.seed.native, "_history_source_24_identity"
                                ),
                                patch.object(
                                    manager.seed,
                                    "_seed_server",
                                    side_effect=synthetic_native,
                                ) as server,
                                patch.object(
                                    manager.seed,
                                    "_seed_tree",
                                    side_effect=manager_write,
                                ) as write,
                                patch.object(manager.seed.session_backups, "_review"),
                                patch.object(
                                    manager._ArchivedInspection,
                                    "verify_stopped_metadata",
                                    stopped_metadata,
                                ),
                            ):
                                # Merely holding the workspace lock and
                                # pre-admitting a value-matching stage must
                                # not open the native entry point.
                                until = deadline
                                standalone = manager._ArchivedInspection(
                                    handoff, selected, until
                                )
                                with setup.box.workspace_lock(selected.path):
                                    standalone.admit()
                                    with self.assertRaises(
                                        manager.seed.SessionTreeUnverified
                                    ):
                                        manager.seed.prepare_archived_inspection(
                                            handoff,
                                            selected,
                                            standalone,
                                            deadline=until,
                                        )
                                    server.assert_not_called()
                                    write.assert_not_called()

                                def stage_once():
                                    return manager.prepare(
                                        handoff,
                                        selected,
                                        approved=True,
                                        deadline=deadline,
                                    )

                                if mode == "manager-owner-changed":
                                    store._inspect.return_value = (
                                        {"State": {**state, "Status": "running"}},
                                        mounts,
                                    )
                                    with self.assertRaises(
                                        manager.ArchivedTreeStageUnverified
                                    ):
                                        stage_once()
                                    server.assert_not_called()
                                    write.assert_not_called()
                                    store._inspect.return_value = (
                                        {"State": state},
                                        mounts,
                                    )
                                    selected.require_initial(deadline=deadline)
                                elif mode == "manager-stage":
                                    self.assertEqual(stage_once().chat, selected.root)
                                    self.assertTrue(selected.has_archived_tree)
                                    self.assertIsNotNone(
                                        setup.workspace_control.observe(selected.path)
                                    )
                                    selected.require_initial(deadline=deadline)
                                    selected.require_session_backup_seed(
                                        initial=False, deadline=deadline
                                    )
                                else:
                                    with self.assertRaises(
                                        manager.ArchivedTreeStageUnverified
                                    ):
                                        stage_once()
                                    self.assertFalse(selected.has_archived_tree)
                                    with self.assertRaises(setup.WorkspaceSetupRefused):
                                        selected.require_initial(deadline=deadline)
                                if mode != "manager-owner-changed":
                                    server.assert_called_once()
                                    write.assert_called_once()
                                    if mode == "manager-stage":
                                        with (
                                            patch.object(
                                                manager.seed.scope,
                                                "ROOT",
                                                "ses_studio_backup_root",
                                            ),
                                            patch.object(
                                                manager.seed.scope,
                                                "CHILD",
                                                "ses_studio_backup_child",
                                            ),
                                            patch.object(
                                                manager.seed.scope,
                                                "MEMBERS",
                                                (
                                                    "ses_studio_backup_root",
                                                    "ses_studio_backup_child",
                                                ),
                                            ),
                                        ):
                                            backup_seed = manager.seed.prepare(
                                                handoff,
                                                selected,
                                                deadline=deadline,
                                                send_evidence=(object(),),
                                            )
                                        self.assertEqual(
                                            backup_seed.members[0][0],
                                            "ses_studio_backup_root",
                                        )
                                        self.assertEqual(server.call_count, 2)
                                        self.assertEqual(write.call_count, 2)
                                    else:
                                        with self.assertRaises(
                                            manager.seed.SessionTreeUnverified
                                        ):
                                            manager.seed.prepare(
                                                handoff,
                                                selected,
                                                deadline=deadline,
                                                send_evidence=(object(),),
                                            )
                                        server.assert_called_once()
                                        write.assert_called_once()
                                    with self.assertRaises(
                                        manager.ArchivedTreeStageUnverified
                                    ):
                                        stage_once()
                                    self.assertEqual(
                                        server.call_count,
                                        2 if mode == "manager-stage" else 1,
                                    )
                                    self.assertEqual(
                                        write.call_count,
                                        2 if mode == "manager-stage" else 1,
                                    )
                                    if mode == "manager-stage":
                                        # A later stop intent invalidates initial admission.
                                        setup.workspace_control.request_stop(
                                            selected.path
                                        )
                                        with self.assertRaises(
                                            setup.WorkspaceSetupRefused
                                        ):
                                            selected.require_initial(deadline=deadline)
                        with database.open("ab") as stream:
                            stream.write(b"changed")
                        with self.assertRaises(setup.WorkspaceSetupRefused):
                            selected.require_initial(deadline=deadline)
                    self.assertFalse(selected.staged._open)
                    self.assertTrue(home.is_dir())
