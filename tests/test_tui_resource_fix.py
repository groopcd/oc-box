"""Verify dashboard Fix dispatch against synthetic Podman and cgroup evidence."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from io import StringIO
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import ANY, Mock, patch

from oc_box import (
    oc_box as box,
    resource_fix,
    resource_monitor as monitor,
    tui_backend,
    tui_limit_apply,
    tui_limits,
    tui_resource_fix as host,
    workspace_control as control,
    workspace_identity,
    workspace_reset,
)

from test_tui_limit_apply import CONTAINER, GIB, STARTED, WORKSPACE, FixtureEngine


class ResourceFixTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        stack.enter_context(
            patch.object(box, "state_root", return_value=root / "state")
        )
        stack.enter_context(patch.object(box, "podman", side_effect=AssertionError))
        stack.enter_context(
            patch.object(box, "launch_credentials", side_effect=AssertionError)
        )
        stack.enter_context(
            patch.object(box, "create_container", side_effect=AssertionError)
        )
        self.owner = stack.enter_context(
            patch.object(
                host.workspace_service, "controller_running", return_value=True
            )
        )
        self.path = box.state_root() / "workspaces" / WORKSPACE / "workspace.json"
        self.path.parent.mkdir(parents=True)
        project = root / "project"
        project.mkdir()
        (project / box.MARKER).write_text(WORKSPACE + "\n")
        self.data = {
            "version": 2,
            "id": WORKSPACE,
            "project": str(project),
            "container_project": "/project",
            "home": "/home/fixture",
            "distro": "debian",
            "image": "fixture",
            "container": "oc-box-" + WORKSPACE,
            "home_volume": "oc-box-home-" + WORKSPACE,
            "pids": 1024,
            "cpus": "3",
            "memory": "6g",
            "ready": True,
            "opencode_version": "2.4.1",
        }
        workspace_identity.record(self.data, *workspace_identity.snapshot(project))
        box.atomic_json(self.path, self.data)
        self.saved = self.path.read_bytes()
        self.stop_token = control.capture(self.path)

        volume_root = root / "volumes"
        mount = volume_root / self.data["home_volume"] / "_data"
        mount.mkdir(parents=True)
        self.engine = FixtureEngine(self.data, volume=mount)
        self.monitor = monitor.Monitor(
            box,
            self.path,
            self.data,
            self.engine.container,
            {},
            -1,
            allow_updates=True,
            lifetime=stack.enter_context(self.path.with_name("lock").open("x+")),
            stop_token=self.stop_token,
        )
        self.monitor.owner = Mock(bound=True, closing=False)
        self.monitor.owner.child.poll.return_value = None
        self.monitor.active.set()
        self.engine.scope.return_value = ("graph", "run", str(volume_root), "overlay")
        state = self.engine.container["State"]
        self.kernel_identity = (state["Pid"], 123, state["CgroupPath"], (14, 1, 2))
        self.engine.observed = replace(
            self.engine.observed, identity=self.kernel_identity
        )
        self.open_engine = stack.enter_context(
            patch.object(tui_limit_apply, "_engine", side_effect=self.local_engine)
        )
        self.cgroup = stack.enter_context(
            patch.object(
                tui_limit_apply,
                "_cgroup",
                side_effect=lambda *a, **k: self.engine.observed,
            )
        )
        self.sample = stack.enter_context(
            patch.object(host.sampler, "sample", side_effect=AssertionError)
        )
        self.backend = tui_backend.DashboardBackend(box)

    @contextmanager
    def local_engine(self, box, deadline):
        yield self.engine, self.engine.scope()

    def stop(self):
        self.engine.container["State"].update(
            Status="exited", Running=False, Pid=0, ConmonPid=0, FinishedAt=STARTED
        )

    def prepare_saved(self, limits):
        selection = tui_limits.SavedLimitSelection.from_report(
            {
                "workspace_id": WORKSPACE,
                "project": self.data["project"],
                "project_status": "present",
                "container_id": CONTAINER,
                "state": "exited",
                "started_at": STARTED,
                "configured_limits": tui_backend.status_report.configured_limits(
                    self.data
                ),
            }
        )
        return self.backend.prepare_saved_limits(
            selection, limits, read_only=False, demo=False
        )

    def test_settings_preview_preserves_limits_until_confirmed(self):
        self.stop()
        limits = {"cpus": 2250, "memory": 5 * GIB, "pids": 512, "swap": 0}
        review = self.prepare_saved(limits)
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))
        self.assertEqual(self.engine.calls, [])
        self.backend.apply_saved_limits(review, read_only=False, demo=False)
        self.assertEqual(
            self.engine.calls,
            [
                (
                    CONTAINER,
                    (
                        "--pids-limit=512",
                        "--cpu-period=100000",
                        "--cpu-quota=225000",
                        f"--memory={5 * GIB}",
                        f"--memory-swap={5 * GIB}",
                    ),
                )
            ],
        )
        current = box.read_json(self.path)
        self.assertEqual(workspace_reset.saved_limits(current), limits)
        self.assertEqual(self.engine.container["State"]["Status"], "exited")
        self.assertIsNone(workspace_reset.pending(box, self.path, current))

    def test_settings_can_save_a_limit_already_persisted_by_podman(self):
        self.stop()
        review = self.prepare_saved({"cpus": 4000})
        self.backend.apply_saved_limits(review, read_only=False, demo=False)
        self.assertEqual(self.engine.calls, [])
        current = box.read_json(self.path)
        self.assertEqual(current, {**self.data, "cpus": "4"})
        self.assertIsNone(workspace_reset.pending(box, self.path, current))

    def test_settings_rechecks_the_entire_stopped_snapshot_before_dispatch(self):
        self.stop()
        review = self.prepare_saved({"cpus": 2500})
        self.engine.container["HostConfig"]["PidsLimit"] = 1024
        with self.assertRaisesRegex(tui_limits.SavedLimitError, "limits changed"):
            self.backend.apply_saved_limits(review, read_only=False, demo=False)
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))

    def test_settings_refuses_ram_incompatible_with_legacy_swap_at_recreation(self):
        self.stop()
        self.data["podman_args"] = ["--memory-swap=10g"]
        box.atomic_json(self.path, self.data)
        with self.assertRaisesRegex(tui_limits.SavedLimitError, "RAM-plus-swap"):
            self.prepare_saved({"memory": 12 * GIB})
        self.open_engine.assert_not_called()
        self.assertEqual(box.read_json(self.path), self.data)

    def test_settings_rechecks_stop_at_the_no_dispatch_registry_commit(self):
        self.stop()
        review = self.prepare_saved({"cpus": 4000})
        atomic = box._atomic_json_file

        @contextmanager
        def stop_before_publish(path, **kwargs):
            with atomic(path, **kwargs) as stream:
                yield stream
                if path == self.path:
                    control.request_stop(path)

        with patch.object(box, "_atomic_json_file", side_effect=stop_before_publish):
            with self.assertRaisesRegex(tui_limits.SavedLimitError, "--cpus 4"):
                self.backend.apply_saved_limits(review, read_only=False, demo=False)
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertIsNotNone(workspace_reset.pending(box, self.path, self.data))

    def test_settings_does_not_suggest_a_reset_when_intent_cleanup_is_uncertain(self):
        self.stop()
        review = self.prepare_saved({"cpus": 4000})
        remove = workspace_reset.workspace_preferences._OwnedIntent.remove

        def lose_cleanup_acknowledgement(owned, data):
            remove(owned, data)
            raise OSError("PRIVATE_DIAGNOSTIC")

        with patch.object(
            workspace_reset.workspace_preferences._OwnedIntent,
            "remove",
            lose_cleanup_acknowledgement,
        ):
            with self.assertRaises(tui_limits.SavedLimitError) as caught:
                self.backend.apply_saved_limits(review, read_only=False, demo=False)
        self.assertIn("could not be verified", str(caught.exception))
        self.assertNotIn("oc-box reset", str(caught.exception))
        self.assertNotIn("PRIVATE_DIAGNOSTIC", str(caught.exception))
        self.assertEqual(box.read_json(self.path)["cpus"], "4")
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))

    def review(self, resource="tasks", current=2048):
        self.resource = resource
        self.current = current
        state = self.engine.container["State"]["Status"]
        row = {
            "level": "critical",
            "limit_kind": "finite",
            "limit": current,
            "used": current,
            "increase_room": monitor._STEPS[resource],
        }
        pressure = {
            "version": 1,
            "container": CONTAINER,
            "started_at": STARTED,
            "observed_at": time.time(),
            "status": "critical",
            "resources": {resource: row},
        }
        if state == "running":
            self.monitor._publish_sample(pressure)
        else:
            monitor._publish(self.path, pressure)
        self.item = {
            "workspace_id": WORKSPACE,
            "project": self.data["project"],
            "container_id": CONTAINER,
            "started_at": STARTED,
            "state": state,
            "pressure" if state == "running" else "last_pressure": pressure,
        }
        self.collect()
        review = resource_fix.plan(self.item)
        [choice] = [proposal for proposal in review.proposals if proposal.available]
        return review, choice

    def collect(self):
        with patch.object(
            tui_backend.status_report,
            "collect_reports",
            return_value={"workspaces": [self.item]},
        ):
            self.backend.collect()

    def observation(self, *, room=5000, witness=None):
        pid, start, _, original_witness = self.kernel_identity
        witness = original_witness if witness is None else witness
        return {
            "state": {
                "identity": [pid, start, *witness],
                "monotonic_ns": time.monotonic_ns(),
            },
            "resources": {
                self.resource: {
                    "limit": self.current,
                    "limit_kind": "finite",
                    "increase_room": room,
                    "constrained": False,
                }
            },
        }

    def apply(self, review, choice, **mode):
        return self.backend.apply_fix(
            review, choice, **{"read_only": False, "demo": False, **mode}
        )

    def assert_refused(self, reason, review, choice, **mode):
        with self.assertRaises(resource_fix.FixError) as caught:
            self.apply(review, choice, **mode)
        self.assertEqual(caught.exception.reason, reason)
        self.assertNotIn("PRIVATE_DIAGNOSTIC", str(caught.exception))
        return str(caught.exception)

    def test_stop_after_review_stays_stale_after_same_observation_refresh(self):
        review, choice = self.review()
        control.request_stop(self.path)
        self.collect()
        self.assert_refused("stale", review, choice)
        self.owner.assert_not_called()
        self.open_engine.assert_not_called()
        self.assertFalse((box.state_root() / ".resource-budget.lock").exists())

    def test_stop_before_first_collection_does_not_authorize_owning_run(self):
        collect = self.collect
        with patch.object(self, "collect"):
            self.review()  # The owner's matching sample exists before the stop.
        original_pressure = self.path.with_name(monitor._PRESSURE).read_bytes()
        self.assertIn(self.stop_token.encode(), original_pressure)
        control.request_stop(self.path)
        collect()
        review = resource_fix.plan(self.item)
        self.assertIsNone(review.collection_epoch)
        choice = next(choice for choice in review.proposals if choice.available)
        self.assert_refused("stale", review, choice)
        self.owner.assert_not_called()
        self.open_engine.assert_not_called()
        self.assertNotIn(self.stop_token, repr(self.item))

    def test_live_issuance_requires_private_owner_evidence_on_the_same_generation(self):
        with patch.object(self, "collect"):
            self.review()
        observed = self.item["pressure"]
        scenarios = (
            observed,
            {
                **observed,
                "started_at": "2026-01-03T03:04:05Z",
                monitor._OWNER_STOP_TOKEN: self.stop_token,
            },
        )
        for pressure in scenarios:
            with self.subTest(pressure=pressure["started_at"]):
                monitor._publish(self.path, pressure)
                self.collect()
                review = resource_fix.plan(self.item)
                self.assertIsNone(review.collection_epoch)
                choice = next(choice for choice in review.proposals if choice.available)
                self.assert_refused("stale", review, choice)
        self.open_engine.assert_not_called()

    def test_approval_is_consumed_atomically_and_same_observation_cannot_reissue(self):
        review, choice = self.review()
        entered, release = threading.Event(), threading.Event()

        def apply(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(60))

        with patch.object(host, "apply", side_effect=apply) as action:
            with ThreadPoolExecutor(max_workers=1) as pool:
                running = pool.submit(self.apply, review, choice)
                try:
                    self.assertTrue(entered.wait(60))
                    self.collect()
                    self.assert_refused("stale", review, choice)
                    action.assert_called_once()
                finally:
                    release.set()
                self.assertIsNone(running.result(timeout=60))
            self.collect()
            self.assert_refused("stale", review, choice)

    def test_preview_cancel_and_mode_refusals_do_not_probe_or_write(self):
        review, choice = self.review()
        before = sorted(self.path.parent.iterdir())
        with patch.object(host, "apply") as apply:
            self.assert_refused("readonly", review, choice, read_only=True)
            self.assert_refused("readonly", review, choice, demo=True)
            self.assert_refused("unavailable", review, None)  # A dismissed review.
            forged = replace(choice, target=choice.current)
            self.assert_refused(
                "unavailable", replace(review, proposals=(forged,)), forged
            )
            self.assert_refused(
                "stale", replace(review, observed_at=review.observed_at - 1), choice
            )
            apply.assert_not_called()
        self.open_engine.assert_not_called()
        self.owner.assert_not_called()
        self.sample.assert_not_called()
        self.assertEqual(sorted(self.path.parent.iterdir()), before)
        self.assertFalse((box.state_root() / ".resource-budget.lock").exists())

    def test_live_cpu_refreshes_capacity_under_budget_and_does_not_save_settings(self):
        review, choice = self.review("cpu", 4000)
        newer, _ = self.review("cpu", 4000)
        self.assertNotEqual(review.observed_at, newer.observed_at)

        def sample(*args, **kwargs):
            self.assertEqual(
                args,
                (CONTAINER, STARTED, self.kernel_identity[0], self.kernel_identity[2]),
            )
            with monitor._budget(self.path) as admitted:
                self.assertFalse(admitted)
            return self.observation()

        self.sample.side_effect = sample
        with patch.object(host.time, "sleep") as sleep:
            self.assertIsNone(self.apply(review, choice))
            sleep.assert_called_once_with(host._CPU_SAMPLE_INTERVAL)
        self.assertEqual(self.sample.call_count, 2)
        self.assertIn("previous", self.sample.call_args.kwargs)
        self.assertEqual(
            self.engine.calls,
            [(CONTAINER, ("--cpu-period=100000", "--cpu-quota=450000"))],
        )
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def test_live_requires_current_sample_capacity_and_stop_epoch(self):
        approvals = [self.review() for _ in range(3)]
        self.sample.side_effect = [
            self.observation(room=0),
            self.observation(room=None),
            self.observation(witness=(99, 1, 2)),
        ]
        for reason, approval in zip(("reserve", "reserve", "stale"), approvals):
            self.assert_refused(reason, *approval)
        with monitor._budget(self.path) as admitted:
            self.assertTrue(admitted)
            self.assert_refused("busy", *self.review())

        def sample(*args):
            control.request_stop(self.path)
            return self.observation()

        self.sample.side_effect = sample
        self.assert_refused("stale", *self.review())
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def test_live_guarded_recovery_and_uncertain_dispatch(self):
        with patch.object(host.runtime_safeguard, "load", return_value=object()):
            self.assert_refused("unavailable", *self.review())
        self.owner.return_value = False
        self.assert_refused("busy", *self.review())
        self.owner.assert_called_once_with(box, self.data, create_runtime=False)
        self.open_engine.assert_not_called()
        self.owner.return_value = True
        self.sample.side_effect = lambda *args: self.observation()
        self.owner.side_effect = [True, False]
        self.assert_refused("busy", *self.review())
        self.assertEqual(self.engine.calls, [])
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))
        self.owner.side_effect = None
        review, choice = self.review()
        pressure = self.path.with_name(monitor._PRESSURE)
        before = pressure.read_bytes()

        def dispatch(*args):
            self.assertTrue(
                monitor.manual_update_pending(self.path, CONTAINER, STARTED)
            )
            raise OSError("PRIVATE_DIAGNOSTIC")

        with patch.object(self.engine, "update", side_effect=dispatch) as update:
            self.assertIn(
                "stop the workspace normally",
                self.assert_refused("unverified", review, choice),
            )
            update.assert_called_once_with(CONTAINER, ("--pids-limit=2560",))
        self.assertEqual(pressure.read_bytes(), before)
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertTrue(monitor.manual_update_pending(self.path, CONTAINER, STARTED))
        self.assertFalse(
            monitor.manual_update_pending(self.path, CONTAINER, "2026-01-03T03:04:05Z")
        )
        self.assert_refused("stale", review, choice)
        self.assert_refused("unverified", *self.review())

        worker = monitor.Monitor(
            box,
            self.path,
            self.data,
            self.engine.container,
            {},
            -1,
            allow_updates=True,
        )
        sample = self.observation()
        sample["resources"]["tasks"]["constrained"] = True
        read_pending = monitor.manual_update_pending

        def guarded_pending(*args):
            with monitor._budget(self.path) as admitted:
                self.assertFalse(admitted)
            return read_pending(*args)

        with (
            patch.object(worker, "_may_apply", return_value=True),
            patch.object(host.actuator, "live") as automatic,
            patch.object(
                monitor, "manual_update_pending", side_effect=guarded_pending
            ) as check,
        ):
            worker._apply(sample, {"tasks": 4096})
            check.assert_called_once_with(self.path, CONTAINER, STARTED)
            automatic.assert_not_called()

    def test_permanent_checks_and_updates_persisted_cap_then_publishes(self):
        self.stop()
        review, choice = self.review(current=1536)
        inspected = self.engine.container["HostConfig"]
        self.engine.persisted = {**inspected, "PidsLimit": 1536}
        update = self.engine.update

        def dispatch(ident, flags):
            intent = workspace_reset.pending(box, self.path, self.data)
            self.assertEqual(intent["witness"]["container"], CONTAINER)
            self.assertEqual(intent["limits"], {"pids": 2048})
            self.assertEqual(self.path.read_bytes(), self.saved)
            update(ident, flags)

        output = StringIO()
        with (
            patch.object(self.engine, "update", side_effect=dispatch),
            redirect_stdout(output),
        ):
            self.assertIsNone(self.apply(review, choice))
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=2048",))])
        self.assertEqual(box.read_json(self.path), {**self.data, "pids": 2048})
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))
        self.cgroup.assert_not_called()
        self.sample.assert_not_called()

    def test_permanent_rejects_replaced_restarted_or_changed_stopped_limit(self):
        self.stop()
        original = deepcopy(self.engine.container)
        for scenario in (
            "id",
            "started_at",
            "running",
            "new_cap",
            "saved_target",
            "higher_saved_cap",
        ):
            with self.subTest(scenario=scenario):
                self.engine.container = deepcopy(original)
                review, choice = self.review()
                if scenario == "id":
                    self.engine.container["Id"] = "c" * 64
                elif scenario == "started_at":
                    self.engine.container["State"]["StartedAt"] = "2026-01-03T03:04:05Z"
                elif scenario == "running":
                    self.engine.container["State"].update(
                        Status="running", Running=True
                    )
                elif scenario == "new_cap":
                    self.engine.persisted = {
                        **self.engine.container["HostConfig"],
                        "PidsLimit": 2300,
                    }
                else:
                    self.engine.persisted = None
                    saved = choice.target + (scenario == "higher_saved_cap")
                    box.atomic_json(self.path, {**self.data, "pids": saved})
                self.assert_refused("stale", review, choice)
                self.assertIsNone(workspace_reset.pending(box, self.path, self.data))
                self.assertEqual(self.engine.calls, [])

    def test_permanent_failure_retains_intent_and_never_redispatches(self):
        self.stop()
        with box.workspace_lock(self.path):
            self.assert_refused("busy", *self.review())
        review, choice = self.review()
        native_update = self.engine.update

        def lose_acknowledgement(ident, flags):
            native_update(ident, flags)
            raise OSError("PRIVATE_DIAGNOSTIC")

        with patch.object(
            self.engine, "update", side_effect=lose_acknowledgement
        ) as update:
            self.assertIn(
                "does not dispatch", self.assert_refused("unverified", review, choice)
            )
            self.assertEqual(self.path.read_bytes(), self.saved)
            self.assertIsNotNone(workspace_reset.pending(box, self.path, self.data))
            self.collect()
            self.assertIsNone(resource_fix.plan(self.item).collection_epoch)
            self.assert_refused("stale", review, choice)
            self.assert_refused("unverified", *self.review())
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(
                    box.main(
                        ["reset", "--workspace", WORKSPACE, "--pids-limit", "2560"]
                    ),
                    0,
                )
            update.assert_called_once_with(CONTAINER, ("--pids-limit=2560",))
        self.assertIn("Verified stopped container limits", output.getvalue())
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))
        self.assertEqual(box.read_json(self.path)["pids"], 2560)

    def test_stopped_busy_requires_a_new_collection_and_new_confirmation(self):
        self.stop()
        review, choice = self.review()
        entered, release = threading.Event(), threading.Event()

        def held_collection(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(60))
            return {"workspaces": [deepcopy(self.item)]}

        with (
            patch.object(
                tui_backend.status_report,
                "collect_reports",
                side_effect=held_collection,
            ),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            in_flight = pool.submit(self.backend.collect)
            try:
                self.assertTrue(entered.wait(60))
                with box.workspace_lock(self.path):
                    self.assert_refused("busy", review, choice)
                self.assert_refused("stale", review, choice)
            finally:
                release.set()
            prior_item = in_flight.result(timeout=60)["workspaces"][0]
            self.assertIsNone(resource_fix.plan(prior_item).collection_epoch)

        self.collect()
        rereview = resource_fix.plan(self.item)
        self.assertEqual(rereview.observed_at, review.observed_at)
        self.assertIsNotNone(rereview.collection_epoch)
        self.assertNotEqual(rereview.collection_epoch, review.collection_epoch)
        self.assert_refused("stale", review, choice)
        self.assertIsNone(self.apply(rereview, choice))
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=2560",))])
        self.collect()
        self.assertIsNone(resource_fix.plan(self.item).collection_epoch)
        self.assert_refused("stale", rereview, choice)

    def test_stopped_predispatch_stale_refusal_can_issue_under_a_fresh_stop_epoch(self):
        self.stop()
        review, choice = self.review()
        control.request_stop(self.path)
        self.collect()
        self.assertEqual(resource_fix.plan(self.item), review)
        self.assert_refused("stale", review, choice)
        self.assertEqual(self.engine.calls, [])
        self.collect()
        rereview = resource_fix.plan(self.item)
        self.assertEqual(rereview.observed_at, review.observed_at)
        self.assertNotEqual(rereview.collection_epoch, review.collection_epoch)
        self.assert_refused("stale", review, choice)
        self.assertIsNone(self.apply(rereview, choice))

    def test_permanent_predispatch_removes_only_the_owned_intent(self):
        self.stop()
        publish = host.workspace_preferences._OwnedIntent.publish
        intent = self.path.with_name(workspace_reset._PENDING_FILE)
        for scenario in ("own", "copied", "registry"):
            with self.subTest(scenario=scenario):
                review, choice = self.review()

                def stop_after_publish(owned, value):
                    publish(owned, value)
                    if scenario == "copied":
                        donor = intent.with_suffix(".donor")
                        donor.write_bytes(intent.read_bytes())
                        donor.chmod(0o600)
                        donor.replace(intent)
                    if scenario == "registry":
                        box.atomic_json(self.path, self.data)
                    control.request_stop(self.path)

                with patch.object(
                    host.workspace_preferences._OwnedIntent,
                    "publish",
                    stop_after_publish,
                ):
                    reason = "stale" if scenario == "own" else "unverified"
                    self.assert_refused(reason, review, choice)
                self.assertEqual(self.engine.calls, [])
                if scenario == "own":
                    self.assertFalse(intent.exists())
                else:
                    self.assertTrue(intent.exists())
                    intent.unlink()  # Discard synthetic donor evidence between cases.

    def test_permanent_registry_readback_is_required_before_success(self):
        self.stop()
        review, choice = self.review()
        with patch.object(box, "atomic_json") as publish:
            self.assert_refused("unverified", review, choice)
        publish.assert_called_once_with(
            self.path, {**self.data, "pids": 2560}, durable=True, publish_gate=ANY
        )
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=2560",))])
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertIsNotNone(workspace_reset.pending(box, self.path, self.data))
