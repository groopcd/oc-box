"""Unserved Settings worker with real synthetic registrations and file writes."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import tui_storage
from oc_box import web_manager_access as access
from oc_box import web_manager_operations as ops
from oc_box import web_manager_settings as settings
from oc_box import workspace_preferences as prefs
from oc_box.web_manager_access import GuestGrant
from fixture_context import ContextTestCase


WORKSPACE = "a" * 32
OTHER = "b" * 32
SAVE = ops.Operation.SAVE_WORKSPACE_PREFERENCES


class FixtureBox:
    def __init__(self, state, project):
        self.state = state
        self.project = project

    def state_root(self):
        return self.state

    def validate_project(self, project):
        if project != self.project:
            raise AssertionError("Unexpected project")

    def __getattr__(self, name):
        raise AssertionError(f"Unexpected launcher access: {name}")


class SettingsWorkerTests(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.root = Path(self.enter_context(TemporaryDirectory()))
        self.state = self.root / "state"
        self.path = self.registration(WORKSPACE)
        self.other = self.registration(OTHER)
        self.project = self.root / WORKSPACE
        self.file = self.path.with_name(prefs.FILE_NAME)
        self.lock = self.path.with_name(prefs.LOCK_NAME)
        self.box = FixtureBox(self.state, self.project)
        self.record = tui_storage.read_workspace_action(self.box, WORKSPACE)
        self.owner = access.ManagerScope(
            WORKSPACE,
            "c" * 32,
            "d" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.current_owner = self.owner
        self.browser = GuestGrant(monotonic() + 60)
        self.manager = access.ManagerAccess(
            self.owner,
            observe_owner=lambda: self.current_owner,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.manager.approve(
            self.browser, frozenset({access.Capability.WORKSPACE_PREFERENCES})
        )
        self.scope = ops.Scope(WORKSPACE, "local-manager", self.owner.owner_generation)
        self.worker = self.make_worker()
        self.changes = {"host_drop": False}
        self.coordinator = self.make_coordinator(self.worker)

    def registration(self, ident):
        path = self.state / "workspaces" / ident / "workspace.json"
        path.parent.mkdir(parents=True)
        project = self.root / ident
        project.mkdir()
        project_info = project.stat()
        (project / ".oc-box-id").write_text(ident + "\n")
        (project / "source.txt").write_text("unchanged synthetic project")
        path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "id": ident,
                    "project": str(project),
                    "project_identity": [project_info.st_dev, project_info.st_ino],
                    "container": "oc-box-" + ident,
                    "home_volume": "oc-box-home-" + ident,
                    "home": str(self.root / "synthetic-home"),
                    "image": "synthetic-image",
                    "distro": "synthetic-distro",
                }
            )
        )
        return path

    def make_worker(self, **kwargs):
        return settings.SettingsWorker(
            self.box,
            self.scope,
            **(
                {"access": self.manager, "grant": self.grant, "record": self.record}
                | kwargs
            ),
        )

    def make_coordinator(self, worker):
        return ops.OperationCoordinator(
            self.scope,
            operations=frozenset({SAVE}),
            prepare=lambda scope, operation: worker.prepare(
                scope, operation, changes=self.changes
            ),
            execute=worker.execute,
        )

    def review(self):
        receipt = self.coordinator.request(self.scope, SAVE)
        review = self.coordinator.review(self.scope, receipt)
        self.assertIsNotNone(review)
        return receipt, review

    def dispatch(self, review, *, revalidate=None):
        return self.coordinator.confirm_and_dispatch(
            review, revalidate=revalidate or self.worker.revalidate
        )

    def test_only_exact_finite_choices_are_saved_and_reread_without_owner_mutation(
        self,
    ):
        saved = {
            "version": 1,
            "workspace": WORKSPACE,
            "host_drop": True,
            "startup_logo": "ascii",
            "future": {"private": "retained but not reviewed"},
        }
        self.file.write_text(json.dumps(saved))
        self.file.chmod(0o600)
        self.changes = {
            "host_drop": False,
            "host_clipboard": True,
            "host_clipboard_symlinks": False,
            "host_file_open": True,
            "image_preview": True,
        }
        expected = saved | self.changes
        # A running owner's state is present but is never opened for mutation.
        owner_state = self.path.with_name("owner-fixture.json")
        owner_state.write_text("unchanged synthetic owner")
        owner_lock = self.path.with_name("lock")
        stream = self.enter_context(owner_lock.open("ab"))
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prior = {
            path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()
        }
        receipt, review = self.review()
        self.assertFalse(self.lock.exists())
        self.assertEqual(
            dict(review.plan.snapshot.saved),
            dict.fromkeys(prefs.BOOLEAN_FIELDS) | {"host_drop": True},
        )
        self.assertEqual(dict(review.plan.changes), self.changes)
        self.changes["host_drop"] = True  # Not the choice displayed for this review.

        # Observe the actual canonical file reader after an actual replacement.
        observing = False
        rereads = []
        replace_file = os.replace
        read_file = prefs._read_file

        def publish(*args, **kwargs):
            nonlocal observing
            replace_file(*args, **kwargs)
            observing = args[1] == prefs.FILE_NAME

        def read(directory, name, **kwargs):
            raw, info = read_file(directory, name, **kwargs)
            if observing and name == prefs.FILE_NAME:
                rereads.append(json.loads(raw))
            return raw, info

        with (
            patch("builtins.input", side_effect=AssertionError("unexpected prompt")),
            patch(
                "getpass.getpass",
                side_effect=AssertionError("unexpected secret prompt"),
            ),
            patch.object(prefs.os, "replace", side_effect=publish),
            patch.object(prefs, "_read_file", side_effect=read),
        ):
            result = self.dispatch(review)
        self.assertEqual(result, ops.Status(ops.State.COMPLETED, ops.Stage.VERIFYING))
        self.assertEqual(self.coordinator.status(self.scope, receipt), result)
        self.assertEqual(rereads, [expected])
        self.assertEqual(prefs.read(self.path, WORKSPACE), expected)
        self.assertIsNone(self.dispatch(review))
        self.assertEqual(
            {p for p in self.root.rglob("*") if p.is_file()}, {*prior, self.lock}
        )
        self.assertEqual(
            {path: path.read_bytes() for path in prior if path != self.file},
            {path: raw for path, raw in prior.items() if path != self.file},
        )
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.lock.stat().st_mode), 0o600)

    def test_pending_plan_and_default_choice_require_actual_local_approval(self):
        receipt, review = self.review()
        self.assertEqual(
            dict(review.plan.snapshot.saved), dict.fromkeys(prefs.BOOLEAN_FIELDS)
        )
        self.assertIsNone(self.dispatch(replace(review)))
        self.assertEqual(
            self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
        )
        self.assertIsNone(self.dispatch(review))
        self.assertFalse(self.file.exists())
        self.assertFalse(self.lock.exists())
        _, review = self.review()
        self.assertEqual(self.dispatch(review).state, ops.State.COMPLETED)
        self.assertIs(prefs.read(self.path, WORKSPACE)["host_drop"], False)
        self.assertFalse(self.other.with_name(prefs.FILE_NAME).exists())

    def test_bad_values_and_nonselected_scopes_refuse_before_write(self):
        for value in (
            {},
            {"startup_logo": True},
            {"workspace": OTHER},
            {"host_drop": 1},
            {"host_file_open": None},
            {"resource_limit": False},
        ):
            with self.subTest(value=value):
                self.changes = value
                receipt = self.coordinator.request(self.scope, SAVE)
                self.assertIsNone(self.coordinator.review(self.scope, receipt))
                self.assertEqual(
                    self.coordinator.status(self.scope, receipt).state,
                    ops.State.REFUSED,
                )
        self.changes = {"host_drop": False}
        for scope in (
            replace(self.scope, workspace=OTHER),
            replace(self.scope, manager_session="other-manager"),
            replace(self.scope, generation="other-generation"),
        ):
            with self.subTest(scope=scope), self.assertRaises(settings.SettingsError):
                self.worker.prepare(scope, SAVE, changes=self.changes)
        for mode in ({"read_only": True}, {"demo": True}):
            with self.assertRaises(settings.SettingsError):
                self.make_worker(**mode)
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            self.assertRaises(settings.SettingsError),
        ):
            self.make_worker()
        self.assertFalse(self.file.exists())
        self.assertFalse(self.lock.exists())
        self.assertFalse(self.other.with_name(prefs.FILE_NAME).exists())

    def test_settings_capability_cannot_be_substituted(self):
        other_browser = GuestGrant(monotonic() + 60)
        read_grant = self.manager.approve(
            other_browser, frozenset({access.Capability.STATUS})
        )
        coordinator = self.make_coordinator(self.make_worker(grant=read_grant))
        receipt = coordinator.request(self.scope, SAVE)
        with patch.object(tui_storage, "read_workspace_action") as read:
            self.assertIsNone(coordinator.review(self.scope, receipt))
        read.assert_not_called()
        self.assertEqual(
            coordinator.status(self.scope, receipt).state, ops.State.REFUSED
        )
        self.assertFalse(self.lock.exists())

    def test_substituted_payload_cannot_apply_different_choices(self):
        _, review = self.review()

        def revalidate(plan):
            confirmed = self.worker.revalidate(plan)
            self.assertIsNotNone(confirmed)
            other = replace(plan, changes=(("host_clipboard", True),))
            return ops.RevalidatedPlan(plan, other)

        self.assertEqual(
            self.dispatch(review, revalidate=revalidate).state, ops.State.REFUSED
        )
        self.assertFalse(self.file.exists())
        self.assertFalse(self.lock.exists())

    def test_byte_identical_preference_replacement_invalidates_review(self):
        prefs.set_preferences(self.path, WORKSPACE, host_clipboard=True)
        _, review = self.review()
        original = self.file.read_bytes()
        prefs.set_preferences(self.path, WORKSPACE, host_clipboard=True)
        self.assertEqual(self.file.read_bytes(), original)
        self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        self.assertEqual(self.file.read_bytes(), original)

    def test_changed_preferences_while_waiting_for_real_lock_refuse(self):
        receipt, review = self.review()
        incumbent_locked, contender_blocked, advance = Event(), Event(), Event()
        write = prefs._write
        flock = prefs.fcntl.flock

        def incumbent(directory, fd, value, previous, **kwargs):
            if kwargs.get("before_replace") is None:
                incumbent_locked.set()
                if not advance.wait(5):
                    raise TimeoutError("fixture did not release lock")
            return write(directory, fd, value, previous, **kwargs)

        def observe_lock(*args):
            try:
                return flock(*args)
            except BlockingIOError:
                contender_blocked.set()
                raise

        with (
            patch.object(prefs, "_write", side_effect=incumbent),
            patch.object(prefs.fcntl, "flock", side_effect=observe_lock),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            ordinary_save = pool.submit(
                prefs.set_preferences, self.path, WORKSPACE, host_clipboard=True
            )
            try:
                self.assertTrue(incumbent_locked.wait(5))
                reviewed_save = pool.submit(self.dispatch, review)
                self.assertTrue(contender_blocked.wait(5))
            finally:
                advance.set()
            self.assertIs(ordinary_save.result(5)["host_clipboard"], True)
            self.assertEqual(reviewed_save.result(5).state, ops.State.REFUSED)
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.REFUSED
        )
        stored = prefs.read(self.path, WORKSPACE)
        self.assertIs(stored["host_drop"], True)
        self.assertIs(stored["host_clipboard"], True)

    def test_same_id_registration_replacement_after_confirmation_refuses(self):
        _, review = self.review()
        same_id = self.path.with_name("substitute.json")
        same_id.write_bytes(self.path.read_bytes())

        def revalidate(plan):
            confirmed = self.worker.revalidate(plan)
            self.assertIsNotNone(confirmed)
            same_id.replace(self.path)
            return confirmed

        self.assertEqual(
            self.dispatch(review, revalidate=revalidate).state, ops.State.REFUSED
        )
        self.assertFalse(self.file.exists())
        self.assertFalse(self.lock.exists())

    def test_late_permission_or_target_change_refuses_before_replace(self):
        fsync = os.fsync
        for change in (
            "unsafe-registration",
            "project-marker",
            "owner-replacement",
            "grant-revoke",
        ):
            with self.subTest(change=change):
                _, review = self.review()
                marker = self.project / ".oc-box-id"

                def change_after_staging(fd):
                    fsync(fd)
                    if change == "unsafe-registration":
                        self.path.chmod(0o664)
                    elif change == "project-marker":
                        marker.write_text(OTHER + "\n")
                    elif change == "owner-replacement":
                        self.current_owner = replace(self.owner)
                    else:
                        self.manager.revoke(self.grant)

                with patch.object(prefs.os, "fsync", side_effect=change_after_staging):
                    self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
                self.assertFalse(self.file.exists())
                self.assertEqual(
                    list(self.file.parent.glob(".ui-preferences-*.tmp")), []
                )
                if change == "unsafe-registration":
                    self.path.chmod(0o644)
                    self.record = tui_storage.read_workspace_action(self.box, WORKSPACE)
                    self.worker = self.make_worker()
                    self.coordinator = self.make_coordinator(self.worker)
                elif change == "project-marker":
                    marker.write_text(WORKSPACE + "\n")
                elif change == "owner-replacement":
                    self.current_owner = self.owner
                    self.manager = access.ManagerAccess(
                        self.owner,
                        observe_owner=lambda: self.current_owner,
                        observe_browser=lambda browser: browser,
                    )
                    self.grant = self.manager.approve(
                        self.browser,
                        frozenset({access.Capability.WORKSPACE_PREFERENCES}),
                    )
                    self.worker = self.make_worker()
                    self.coordinator = self.make_coordinator(self.worker)

    def test_written_preferences_with_directory_sync_failure_are_uncertain(self):
        receipt, review = self.review()
        queued = self.coordinator.request(self.scope, SAVE)
        fsync = os.fsync

        def interrupted(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("private fault text")
            fsync(fd)

        with patch.object(prefs.os, "fsync", side_effect=interrupted):
            status = self.dispatch(review)
        self.assertEqual(status, ops.Status(ops.State.UNCERTAIN, ops.Stage.APPLYING))
        self.assertEqual(self.coordinator.status(self.scope, receipt), status)
        self.assertEqual(
            self.coordinator.status(self.scope, queued).state, ops.State.REFUSED
        )
        self.assertIsNone(self.coordinator.request(self.scope, SAVE))
        self.assertIs(prefs.read(self.path, WORKSPACE)["host_drop"], False)

    def test_post_publication_target_change_is_uncertain_without_rollback(self):
        _, review = self.review()
        replace_file = os.replace

        def publish_then_change_target(*args, **kwargs):
            replace_file(*args, **kwargs)
            if args[1] == prefs.FILE_NAME:
                self.path.write_bytes(self.path.read_bytes() + b"\n")

        with patch.object(prefs.os, "replace", side_effect=publish_then_change_target):
            self.assertEqual(self.dispatch(review).state, ops.State.UNCERTAIN)
        self.assertIs(prefs.read(self.path, WORKSPACE)["host_drop"], False)

    def test_unavailable_canonical_reread_is_not_acknowledged(self):
        _, review = self.review()
        replaced = False
        read_file, replace_file = prefs._read_file, os.replace

        def publish(*args, **kwargs):
            nonlocal replaced
            replace_file(*args, **kwargs)
            replaced = args[1] == prefs.FILE_NAME

        def read(directory, name, **kwargs):
            if replaced and name == prefs.FILE_NAME:
                raise OSError("private fault text")
            return read_file(directory, name, **kwargs)

        with (
            patch.object(prefs.os, "replace", side_effect=publish),
            patch.object(prefs, "_read_file", side_effect=read),
        ):
            self.assertEqual(self.dispatch(review).state, ops.State.UNCERTAIN)
        self.assertTrue(replaced)
        self.assertIs(prefs.read(self.path, WORKSPACE)["host_drop"], False)


if __name__ == "__main__":
    unittest.main()
