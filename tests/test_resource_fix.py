"""Verify fix reviews from the same synthetic snapshots the demo renders."""

from dataclasses import replace
import unittest

from oc_box import resource_fix, tui_resource_fix
from oc_box.tui import PressureDemoBackend


class ResourceFixPlanTests(unittest.TestCase):
    def setUp(self):
        self.items = PressureDemoBackend().collect()["workspaces"]

    def test_running_pressure_only_offers_live_apply(self):
        review = resource_fix.plan(self.items[0])
        live, permanent = review.proposals
        self.assertEqual(
            (live.resource, live.current, live.target), ("tasks", 4096, 4608)
        )
        self.assertTrue(resource_fix.valid_choice(review, live))
        self.assertFalse(resource_fix.valid_choice(review, permanent))
        self.assertIn("only while stopped", permanent.reason)
        arbitrary = replace(live, target=live.maximum + 1)
        self.assertFalse(resource_fix.valid_choice(review, arbitrary))

    def test_stopped_history_offers_fixed_limit_not_live_apply(self):
        review = resource_fix.plan(self.items[-1])
        live, permanent = review.proposals
        self.assertEqual(
            (permanent.resource, permanent.target), ("memory", 9 * 1024**3)
        )
        self.assertFalse(resource_fix.valid_choice(review, live))
        self.assertTrue(resource_fix.valid_choice(review, permanent))

    def test_shared_parent_pressure_cannot_be_fixed_by_leaf_increase(self):
        item = self.items[0]
        tasks = item["pressure"]["resources"]["tasks"]
        tasks.update(used=800, headroom=0, new_denials=0, increase_room=1024)
        review = resource_fix.plan(item)
        for option in review.proposals:
            self.assertFalse(option.available)
            self.assertIn("shared parent", option.reason)

    def test_absent_or_mismatched_readings_do_not_show_fix(self):
        self.assertIsNone(resource_fix.plan(None))
        self.assertIsNone(resource_fix.plan(self.items[2]))
        self.assertIsNone(resource_fix.plan(self.items[3]))
        self.items[0]["pressure"]["container"] = "0" * 64
        self.assertIsNone(resource_fix.plan(self.items[0]))

    def test_unknown_reserve_keeps_review_informational(self):
        self.items[1]["pressure"]["resources"]["memory"]["increase_room"] = None
        live, _ = resource_fix.plan(self.items[1]).proposals
        self.assertFalse(live.available)
        self.assertIn("could not be verified", live.reason)

    def test_retained_warning_does_not_offer_an_already_saved_change(self):
        stopped = self.items[-1]
        stopped["configured_limits"]["memory_bytes"] = 9 * 1024**3
        _, permanent = resource_fix.plan(stopped).proposals
        self.assertFalse(permanent.available)
        self.assertIn("already saves", permanent.reason)

    def test_unlimited_resource_does_not_propose_a_new_finite_limit(self):
        tasks = self.items[0]["pressure"]["resources"]["tasks"]
        tasks.update(limit=None, limit_kind="unlimited")
        self.assertEqual(resource_fix.plan(self.items[0]).proposals, ())

    def test_fractional_millicore_quota_cannot_be_applied_from_a_rounded_review(self):
        resources = self.items[0]["pressure"]["resources"]
        resources["tasks"]["level"] = "healthy"
        resources["cpu"].update(level="critical", limit_exact=False, increase_room=2000)
        review = resource_fix.plan(self.items[0])
        self.assertEqual(len(review.proposals), 2)
        for option in review.proposals:
            self.assertFalse(option.available)
            self.assertIn("whole number of millicores", option.reason)

    def test_edit_keeps_live_target_within_reserve_and_builds_exact_command(self):
        review = resource_fix.plan(self.items[0])
        live, permanent = review.proposals
        edited = resource_fix.edit(review, live, "5000")
        self.assertTrue(resource_fix.valid_choice(review, edited))
        self.assertEqual(resource_fix.text_value(edited), "5000")
        self.assertEqual(
            resource_fix.command(review, edited),
            f"podman --remote=false update --pids-limit=5000 -- {review.container_id}",
        )
        for invalid in ("4096", "5121", "5000; exit", "5e3"):
            self.assertIsNone(resource_fix.edit(review, live, invalid))
        self.assertFalse(resource_fix.valid_choice(review, permanent))
        self.assertEqual(
            resource_fix.command(review, permanent),
            f"oc-box reset --workspace {review.workspace_id} --pids-limit 4608",
        )

    def test_live_and_permanent_memory_commands_use_correct_swap_semantics(self):
        gib = 1024**3
        live_review = resource_fix.plan(self.items[1])
        live, _ = live_review.proposals
        edited = resource_fix.edit(live_review, live, "9.5g")
        target = 19 * gib // 2
        self.assertEqual(edited.target, target)
        self.assertEqual(
            resource_fix.command(live_review, edited),
            f"podman --remote=false update --memory={target} "
            f"--memory-swap={target + 2 * gib} -- {live_review.container_id}",
        )
        self.assertIsNone(
            resource_fix.command(replace(live_review, swap_limit=None), edited)
        )
        self.assertIn(
            "--memory-swap=-1",
            resource_fix.command(
                replace(live_review, swap_limit=None, swap_unlimited=True), edited
            ),
        )
        stopped = resource_fix.plan(self.items[-1])
        _, permanent = stopped.proposals
        edited = resource_fix.edit(stopped, permanent, "10g")
        self.assertTrue(resource_fix.valid_choice(stopped, edited))
        self.assertEqual(
            resource_fix.command(stopped, edited),
            f"oc-box reset --workspace {stopped.workspace_id} --memory 10g",
        )

    def test_a_smaller_increase_is_offered_when_the_default_step_is_too_large(self):
        self.items[0]["pressure"]["resources"]["tasks"]["increase_room"] = 96
        review = resource_fix.plan(self.items[0])
        live, _ = review.proposals
        self.assertTrue(resource_fix.valid_choice(review, live))
        self.assertEqual((live.target, live.maximum), (4192, 4192))

    def test_cpu_cores_and_swap_only_edits_use_podmans_units(self):
        gib = 1024**3
        item = self.items[1]
        resources = item["pressure"]["resources"]
        resources["memory"]["level"] = "healthy"
        resources["cpu"].update(level="warning", increase_room=1000)
        cpu = resource_fix.plan(item)
        edited_cpu = resource_fix.edit(cpu, cpu.proposals[0], "4.750")
        self.assertEqual(
            resource_fix.command(cpu, edited_cpu),
            f"podman --remote=false update --cpus 4.75 -- {cpu.container_id}",
        )

        resources["cpu"]["level"] = "healthy"
        resources["swap"].update(level="warning", increase_room=3 * gib)
        swap = resource_fix.plan(item)
        edited_swap = resource_fix.edit(swap, swap.proposals[0], "4g")
        self.assertEqual(
            resource_fix.command(swap, edited_swap),
            f"podman --remote=false update --memory={8 * gib} "
            f"--memory-swap={12 * gib} -- {swap.container_id}",
        )
        self.assertIsNone(
            resource_fix.command(replace(swap, memory_limit=None), edited_swap)
        )

    def test_permanent_preview_cannot_lower_a_higher_saved_limit(self):
        stopped = self.items[-1]
        stopped["configured_limits"]["memory_bytes"] = 17 * 1024**3 // 2
        review = resource_fix.plan(stopped)
        _, permanent = review.proposals
        self.assertIsNone(resource_fix.edit(review, permanent, "8.25g"))
        self.assertIsNone(resource_fix.edit(review, permanent, "8.5g"))
        edited = resource_fix.edit(review, permanent, "8.75g")
        self.assertTrue(resource_fix.valid_choice(review, edited))
        self.assertTrue(resource_fix.command(review, edited).endswith("--memory 8960m"))

    def test_pending_guidance_uses_all_retained_values(self):
        intent = {"limits": {"cpus": 4500, "memory": 9 * 1024**3, "pids": 4608}}
        workspace = self.items[-1]["workspace_id"]
        error = tui_resource_fix._pending_stopped_error(workspace, intent)
        self.assertIn(
            f"oc-box reset --workspace {workspace} --pids-limit 4608 --cpus 4.5 --memory 9g",
            str(error),
        )
