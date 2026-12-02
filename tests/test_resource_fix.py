"""Verify fix reviews from the same synthetic snapshots the demo renders."""

from dataclasses import replace
import unittest

from oc_box import resource_fix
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
        arbitrary = replace(live, target=live.target + 1)
        self.assertFalse(
            resource_fix.valid_choice(
                replace(review, proposals=(arbitrary,)), arbitrary
            )
        )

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
