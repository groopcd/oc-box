"""Synthetic scope and ambiguity checks; no native, provider or Podman I/O."""

from dataclasses import replace
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_manager_stock_composer as composer
from oc_box import web_manager_stock_session as stock_session
from oc_box import web_studio_provider_metadata as metadata
from fixture_context import ContextTestCase


_REF = {"id": "reviewed-model", "providerID": "reviewed-provider", "variant": "v1"}
_PACKAGE = "@opencode/ai/providers/openai-compatible"
_PROVIDER = {
    "id": _REF["providerID"],
    "name": "Reviewed provider",
    "package": _PACKAGE,
    "activation": "enabled",
}
_MODEL = {
    "id": _REF["id"],
    "providerID": _REF["providerID"],
    "modelID": "upstream-model",
    "name": "Reviewed model",
    "type": "chat",
    "enabled": True,
    "status": "active",
    "capabilities": {"input": ["text"], "output": ["text"], "tools": True},
    "variants": [{"id": "v1"}],
    "cost": [],
    "time": {"released": 0},
    "limit": {"context": 4096, "output": 2048},
}


class ProjectedProviderMetadataTests(ContextTestCase):
    def setUp(self):
        self.identity = metadata.GuestOwnerIdentity(
            "f" * 32,
            "0" * 32,
            "a" * 64,
            "synthetic-start",
            "http://127.0.0.1:8765",
            4242,
            "2.4.1",
        )
        self.selected = stock_session.selected_session(
            "http://127.0.0.1:8765", "ses_synthetic_review", "/original project"
        )
        self.scope = metadata._Review(
            self.identity,
            self.selected,
            "original-project",
            _PROVIDER["id"],
            _PACKAGE,
            _MODEL["id"],
            _MODEL["modelID"],
            None,
            "v1",
        )
        self.custody = object.__new__(metadata.Custody)
        self.custody._fixture = None
        self.owner = metadata.HeldResidentOwner(
            SimpleNamespace(identity=self.identity), None, self.custody
        )
        self.transport = object.__new__(metadata.OriginalPairTransport)
        self.lease = metadata._ResidentLease(self.transport, self.owner, self.identity)
        self.transport._owner = self.owner
        self.transport._resident_lease = self.lease
        self.transport._resident_ready = self.identity
        self.transport._selected = self.selected
        self.enter_context(patch.object(metadata, "monotonic", return_value=100.0))
        self.enter_context(
            patch.object(
                metadata.HeldResidentOwner, "_in_original_scope", return_value=True
            )
        )
        self.borrow = self.enter_context(
            patch.object(
                metadata.HeldResidentOwner, "_borrow", return_value=self.identity
            )
        )

    def catalog(self, kind, rows):
        body = json.dumps(
            {
                "location": {"directory": self.selected.directory},
                "data": rows,
            }
        ).encode("ascii")
        raw = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        return composer.catalog(raw, self.selected, kind)

    def reads(self):
        location = {"directory": self.selected.directory}

        def root():
            return {
                "id": self.selected.session,
                "projectID": self.scope.project,
                "location": dict(location),
                "model": dict(_REF),
                "time": {"created": 10, "updated": 20},
            }

        return tuple(
            metadata._ProjectedRead(self.lease, self.scope, path, stamp, value)
            for path, stamp, value in (
                (self.selected.detail, 99.0, root()),
                (
                    composer.target(self.selected, "provider"),
                    99.1,
                    self.catalog("provider", [_PROVIDER]),
                ),
                (
                    composer.target(self.selected, "model"),
                    99.2,
                    self.catalog("model", [_MODEL]),
                ),
                (self.selected.detail, 99.3, root()),
            )
        )

    def compare(self, reads, review=None, lease=None):
        return metadata._compare_projected_reads(
            self.scope if review is None else review,
            self.lease if lease is None else lease,
            reads,
            deadline=101.0,
        )

    def test_exact_review_reports_unsupported_endpoint_not_a_grant(self):
        self.assertIs(
            self.compare(self.reads()), metadata.Observation.ENDPOINT_UNSUPPORTED
        )
        self.assertEqual(self.borrow.call_count, 2)

    def test_lookalike_identity_lease_and_selected_profile_do_not_transfer(self):
        reads = self.reads()
        forged_identity = replace(self.identity)
        other_lease = replace(self.lease)
        other_selected = replace(self.selected)
        self.assertEqual(forged_identity, self.identity)
        self.assertIs(
            self.compare(reads, review=replace(self.scope, identity=forged_identity)),
            metadata.Observation.UNVERIFIED,
        )
        self.assertIs(
            self.compare(reads, lease=other_lease), metadata.Observation.UNVERIFIED
        )
        self.assertIs(
            self.compare(reads, review=replace(self.scope, selected=other_selected)),
            metadata.Observation.UNVERIFIED,
        )
        other_read = replace(reads[1], lease=other_lease)
        self.assertIs(
            self.compare((reads[0], other_read, *reads[2:])),
            metadata.Observation.UNVERIFIED,
        )
        other_read = replace(reads[1], review=replace(self.scope))
        self.assertIs(
            self.compare((reads[0], other_read, *reads[2:])),
            metadata.Observation.UNVERIFIED,
        )

    def test_retained_fixture_custody_is_not_production_metadata(self):
        self.custody._fixture = object()
        self.assertIs(self.compare(self.reads()), metadata.Observation.UNVERIFIED)
        self.borrow.assert_not_called()

    def test_path_directory_project_root_and_time_are_not_substitutable(self):
        def changes(reads):
            reads[1].value["location"] = {"directory": "/substitute"}

        def shifted_root(reads):
            reads[-1].value["id"] = "ses_substitute"

        def shifted_project(reads):
            reads[0].value["projectID"] = "substitute"

        def shifted_update(reads):
            reads[-1].value["time"]["updated"] += 1

        for change in (changes, shifted_root, shifted_project, shifted_update):
            with self.subTest(change=change.__name__):
                reads = self.reads()
                change(reads)
                self.assertIs(self.compare(reads), metadata.Observation.UNVERIFIED)
        reads = self.reads()
        for altered in (
            {"path": b"/api/provider"},
            {"observed_at": 95.0},
            {"observed_at": 99.0},
            {"observed_at": 101.0},
        ):
            with self.subTest(altered=altered):
                self.assertIs(
                    self.compare((reads[0], replace(reads[1], **altered), *reads[2:])),
                    metadata.Observation.UNVERIFIED,
                )

    def test_explicit_native_selection_and_unique_catalog_match_required(self):
        for key, value in (
            ("model", {}),
            ("model", {"id": _REF["id"], "providerID": _REF["providerID"]}),
            ("parentID", "ses_other"),
            ("revert", {}),
            ("time", {"created": 10, "updated": 20, "archived": 30}),
        ):
            with self.subTest(key=key, value=value):
                reads = self.reads()
                reads[0].value[key] = value
                self.assertIs(self.compare(reads), metadata.Observation.UNVERIFIED)
        for index in (1, 2):
            with self.subTest(index=index):
                reads = self.reads()
                rows = reads[index].value["data"]
                rows.append(dict(rows[0]))
                self.assertIs(self.compare(reads), metadata.Observation.UNVERIFIED)
        for index, key, value in (
            (1, "canonical", "other-provider"),
            (1, "integrationID", "other-account"),
            (1, "activation", "auto"),
            (1, "package", "@other/package"),
            (2, "enabled", False),
            (2, "providerID", "other-provider"),
            (2, "modelID", "other-upstream-model"),
            (2, "package", _PACKAGE),  # absent override and explicit override differ
            (2, "variants", [{"id": "unknown"}]),
            (2, "variants", [{"id": "v1"}, {"id": "v1"}]),
        ):
            with self.subTest(key=key, value=value):
                reads = self.reads()
                reads[index].value["data"][0][key] = value
                self.assertIs(self.compare(reads), metadata.Observation.UNVERIFIED)

    def test_credential_bearing_shape_is_refused_without_inspecting_its_values(self):
        used = []

        class NoUse:
            def __repr__(self):
                used.append("repr")
                raise AssertionError("Unexpected rendering")

            def __eq__(self, _other):
                used.append("eq")
                raise AssertionError("Unexpected value comparison")

        for index, key in (
            (1, "settings"),
            (1, "endpoint"),
            (2, "headers"),
            (2, "body"),
        ):
            with self.subTest(key=key):
                reads = self.reads()
                reads[index].value["data"][0][key] = NoUse()
                self.assertIs(self.compare(reads), metadata.Observation.UNVERIFIED)
                self.assertEqual(self.borrow.call_count, 1)
                self.borrow.reset_mock()
        self.assertEqual(used, [])

    def test_lease_loss_after_metadata_comparison_cannot_be_ignored(self):
        self.borrow.side_effect = (self.identity, replace(self.identity))
        self.assertIs(self.compare(self.reads()), metadata.Observation.UNVERIFIED)
        self.assertEqual(self.borrow.call_count, 2)


if __name__ == "__main__":
    unittest.main()
