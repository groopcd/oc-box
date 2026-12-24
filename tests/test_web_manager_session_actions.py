"""Unserved session reviews on an original counted synthetic native source."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import base64
import json
import os
from threading import Event, current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from oc_box import tui_backend, tui_sessions, workspace_service
from oc_box import web_manager_access as access
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_native_pair as paired
from oc_box import web_manager_operations as ops
from oc_box import web_manager_resident_sessions as resident
from oc_box import web_manager_session_actions as actions
from oc_box import web_manager_session_proposals as proposals
from oc_box import web_studio_attach as attach
from oc_box.web_studio_guest import GuestGrant
from fixture_context import ContextTestCase
from test_tui_sessions import NativeFixture, page, session


WORKSPACE = "a" * 32
DIRECTORY = "/synthetic-project"
ROOT = "ses_root"
CHILD = "ses_child"
ARCHIVE = ops.Operation.SESSION_ARCHIVE
UNARCHIVE = ops.Operation.SESSION_UNARCHIVE
DELETE = ops.Operation.SESSION_DELETE_TREE


class _SessionActionsFixture:
    capabilities = (access.Capability.SESSION_ARCHIVE,)
    operations = frozenset({ARCHIVE, UNARCHIVE})

    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.native = NativeFixture(
            session(ROOT, DIRECTORY),
            session(CHILD, DIRECTORY, parentID=ROOT),
            session("ses_outside", "/elsewhere", parentID=ROOT),
        )
        self.pid = 113
        self.calls = []
        self.live = False
        self.attachment = object()
        self.registration = {"id": WORKSPACE, "opencode_version": "2.4.1"}
        self.backend = tui_backend.DashboardBackend(object())
        self.enter_context(
            patch.object(
                self.backend, "selected", return_value=(object(), self.registration)
            )
        )
        self.attach = self.enter_context(
            patch.object(workspace_service, "attach", side_effect=self.lease)
        )
        self.enter_context(patch.object(workspace_service, "api", side_effect=self.api))
        self.connection = self.backend.session_connection(WORKSPACE)
        self.addCleanup(self.connection.close)
        self.catalog = tui_sessions.SessionCatalog(
            self.connection.request,
            self.connection.origin,
            self.connection.store,
            ownership=self.connection.ownership,
        )
        self.catalog.list(DIRECTORY)
        self.owner = access.ManagerScope(
            WORKSPACE,
            "b" * 32,
            "c" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.current_owner = self.owner
        self.manager = access.ManagerAccess(
            self.owner,
            observe_owner=lambda: self.current_owner if self.live else None,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.approve(*self.capabilities)
        self.scope = ops.Scope(WORKSPACE, "local-manager", self.owner.owner_generation)
        self.after_patch = None
        self.after_delete = None
        self.readback = None
        self.open_worker()

    @contextmanager
    def lease(self, _box, _path, registration):
        self.assertIs(registration, self.registration)
        self.assertFalse(self.live)
        self.live = True
        try:
            yield self.attachment
        finally:
            self.live = False

    def api(self, box, registration, connection, method, path, body, *, timeout):
        self.assertIs(box, self.backend.box)
        self.assertIs(registration, self.registration)
        self.assertIs(connection, self.attachment)
        self.assertTrue(self.live)
        self.assertEqual(timeout, 30)
        self.calls.append((method, path, deepcopy(body)))
        if (method, path) == ("GET", "/api/info"):
            return {"data": {"pid": self.pid, "version": "2.4.1"}}
        if method == "GET" and self.native.mutations() and self.readback is not None:
            return self.readback(method, path, body)
        result = self.native(method, path, body)
        if method == "PATCH" and self.after_patch is not None:
            return self.after_patch()
        if method == "DELETE" and self.after_delete is not None:
            return self.after_delete()
        return result

    def approve(self, *capabilities):
        return self.manager.approve(
            GuestGrant(monotonic() + 60), frozenset(capabilities)
        )

    def selection(self, **kwargs):
        return actions.SessionSelection(
            **(
                {
                    "grant": self.grant,
                    "catalog": self.catalog,
                    "directory": DIRECTORY,
                    "session_id": ROOT,
                    "generation": 1,
                }
                | kwargs
            )
        )

    def make_worker(self, **kwargs):
        return actions.SessionActionsWorker(
            self.scope,
            **(
                {
                    "access": self.manager,
                    "selection": self.selected,
                    "observe_selection": lambda: self.current_selection,
                }
                | kwargs
            ),
        )

    def open_worker(self, **kwargs):
        self.selected = self.current_selection = self.selection(**kwargs)
        self.worker = self.make_worker()
        self.coordinator = ops.OperationCoordinator(
            self.scope,
            operations=self.operations,
            prepare=self.worker.prepare,
            execute=self.worker.execute,
        )

    def review(self, operation=ARCHIVE):
        receipt = self.coordinator.request(self.scope, operation)
        review = self.coordinator.review(self.scope, receipt)
        self.assertIsNotNone(review)
        return receipt, review

    def dispatch(self, review, *, approve=True, revalidate=None):
        return self.coordinator.confirm_and_dispatch(
            review,
            revalidate=revalidate
            or (lambda plan: self.worker.revalidate(plan, approved=approve)),
        )


class SessionActionsTests(_SessionActionsFixture, ContextTestCase):
    def test_archive_then_explicitly_reselect_and_unarchive_in_same_catalog(self):
        untouched = {
            ident: deepcopy(self.native.values[ident])
            for ident in (ROOT, "ses_outside")
        }
        self.open_worker(session_id=CHILD)
        target = "/api/session/" + CHILD
        for operation, was_archived in [(ARCHIVE, False), (UNARCHIVE, True)]:
            with self.subTest(operation=operation):
                prior = len(self.calls)
                receipt, review = self.review(operation)
                self.assertIs(review.plan.selection, self.selected)
                self.assertEqual(review.plan.affected_ids, (CHILD,))
                self.assertIs(review.plan.was_archived, was_archived)
                self.assertIs(review.plan.archived, not was_archived)
                self.assertTrue(all(call[0] == "GET" for call in self.calls[prior:]))
                status = self.dispatch(review)
                self.assertEqual(
                    status, ops.Status(ops.State.COMPLETED, ops.Stage.VERIFYING)
                )
                self.assertEqual(self.coordinator.status(self.scope, receipt), status)
                self.assertIsNone(self.dispatch(review))
                self.assertEqual(
                    self.calls[-3:],
                    [
                        ("PATCH", target, {"archived": not was_archived}),
                        ("GET", target, None),
                        ("GET", "/api/info", None),
                    ],
                )
                self.assertNotIn(
                    "/api/session?", " ".join(path for _, path, _ in self.calls[prior:])
                )
                self.assertEqual(
                    "archived" in self.native.values[CHILD]["time"], not was_archived
                )
                self.coordinator.revoke()
                self.catalog.list(DIRECTORY)
                self.open_worker(session_id=CHILD, generation=2)
        self.assertEqual(
            self.native.mutations(),
            [
                ("PATCH", target, {"archived": True}),
                ("PATCH", target, {"archived": False}),
            ],
        )
        self.assertEqual(
            {ident: self.native.values[ident] for ident in untouched}, untouched
        )
        self.assertEqual(self.attach.call_count, 1)
        self.assertTrue(self.live)

    def test_local_approval_and_single_use_exact_plan_required(self):
        for approval in (False, 1):
            with self.subTest(approval=approval):
                _, review = self.review()
                self.assertEqual(
                    self.dispatch(review, approve=approval).state, ops.State.REFUSED
                )
        receipt, review = self.review()
        self.assertIsNone(self.dispatch(replace(review)))
        self.assertEqual(
            self.worker.execute(self.scope, ARCHIVE, review.plan, lambda _: None),
            ops.Outcome.REFUSED,
        )
        self.assertEqual(
            self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
        )
        _, review = self.review()

        def substitute(plan):
            self.assertIsNotNone(self.worker.revalidate(plan, approved=True))
            return ops.RevalidatedPlan(plan, replace(plan, affected_ids=(ROOT, CHILD)))

        self.assertEqual(
            self.dispatch(review, revalidate=substitute).state, ops.State.REFUSED
        )
        self.assertEqual(self.native.mutations(), [])

    def test_addressed_ids_must_match_local_plan_before_patch(self):
        _, review = self.review()
        archive = self.catalog.archive_reviewed

        def incorrect_ids(session_id, archived, *, authorize):
            return archive(
                session_id,
                archived,
                authorize=lambda expected, _ids, ownership: authorize(
                    expected, (ROOT, CHILD), ownership
                ),
            )

        with patch.object(self.catalog, "archive_reviewed", side_effect=incorrect_ids):
            result = self.dispatch(review)
        self.assertEqual(result, ops.Status(ops.State.REFUSED, ops.Stage.PREPARING))
        self.assertEqual(self.native.mutations(), [])

    def test_cancelled_review_no_delete_noop_or_browser_target_substitution(self):
        self.assertIsNone(self.coordinator.request(self.scope, DELETE))
        with self.assertRaises(access.ManagerAccessError):
            self.worker.prepare(self.scope, DELETE)
        self.assertIsNone(self.worker.prepare(self.scope, UNARCHIVE))
        receipt, review = self.review()
        self.assertEqual(
            self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
        )
        self.assertIsNone(self.dispatch(review))
        with self.assertRaises(TypeError):
            self.coordinator.request(self.scope, ARCHIVE, session_id=CHILD)
        self.assertEqual(self.native.mutations(), [])

    def test_scope_and_capability_fences_precede_native_reads(self):
        prior = list(self.calls)
        for mode in ({"read_only": True}, {"demo": True}, {"selection": {"id": ROOT}}):
            with self.subTest(mode=mode), self.assertRaises(actions.SessionActionError):
                self.make_worker(**mode)
        for scope in (
            replace(self.scope, workspace="d" * 32),
            replace(self.scope, generation="e" * 32),
            replace(self.scope, manager_session="other-manager"),
        ):
            with (
                self.subTest(scope=scope),
                self.assertRaises(actions.SessionActionError),
            ):
                self.worker.prepare(scope, ARCHIVE)
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            self.assertRaises(actions.SessionActionError),
        ):
            self.make_worker()
        self.open_worker(
            grant=self.approve(
                access.Capability.SESSIONS, access.Capability.SESSION_DELETE
            )
        )
        receipt = self.coordinator.request(self.scope, ARCHIVE)
        self.assertIsNone(self.coordinator.review(self.scope, receipt))
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.REFUSED
        )
        self.assertEqual(self.calls, prior)

    def test_scope_requires_a_retained_row_in_exact_native_workspace_source(self):
        for fields in (
            {"directory": "/elsewhere"},
            {"session_id": "ses_outside"},
            {"session_id": "ses_root/../../other"},
            {"generation": True},
            {"generation": 0},
            {"catalog": tui_sessions.SessionCatalog(self.native, "host", WORKSPACE)},
            {
                "catalog": tui_sessions.SessionCatalog(
                    self.native, "workspace", "d" * 32
                )
            },
        ):
            with (
                self.subTest(fields=fields),
                self.assertRaises(actions.SessionActionError),
            ):
                self.selection(**fields)
        self.catalog.list()  # An unscoped inventory cannot authorize this worker.
        with self.assertRaises(actions.SessionActionError):
            self.selection()
        self.assertEqual(self.native.mutations(), [])

    def test_changed_metadata_refuses_even_if_catalog_refreshed_during_review(self):
        _, review = self.review()
        self.native.values[ROOT]["title"] = "Not the displayed selection"
        self.catalog.list(DIRECTORY)
        self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        self.assertEqual(self.native.mutations(), [])

    def test_same_id_reselection_with_new_generation_refuses(self):
        _, review = self.review()
        self.current_selection = self.selection(generation=2)
        self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        self.assertEqual(self.native.mutations(), [])
        self.assertEqual(self.attach.call_count, 1)

    def test_process_change_and_store_wide_activity_prevent_patch(self):
        for live_change in ("pid", "active", "completed-job"):
            with self.subTest(live_change=live_change):
                _, review = self.review()

                def change(plan):
                    confirmed = self.worker.revalidate(plan, approved=True)
                    if live_change == "pid":
                        self.pid += 1
                    elif live_change == "active":
                        self.native.active["ses_outside"] = {"type": "running"}
                    else:
                        self.native.jobs.append(
                            {
                                "id": "job_synthetic",
                                "sessionID": CHILD,
                                "kind": "shell",
                                "status": "completed",
                            }
                        )
                    return confirmed

                self.assertEqual(
                    self.dispatch(review, revalidate=change).state, ops.State.REFUSED
                )
                self.assertEqual(self.native.mutations(), [])
                self.pid = 113
                self.native.active.clear()
                self.native.jobs.clear()

    def test_grant_revoke_during_final_native_read_prevents_patch(self):
        _, review = self.review()
        after_checks = False

        def revoke(method, path, _body):
            nonlocal after_checks
            if path == "/api/experimental/job":
                after_checks = True
            if after_checks and (method, path) == ("GET", "/api/session/" + ROOT):
                self.assertTrue(self.manager.revoke(self.grant))

        self.native.hook = revoke
        self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        self.assertEqual(self.native.mutations(), [])

    def test_lost_counted_source_does_not_open_another_connection(self):
        _, review = self.review()
        self.connection.close()
        self.assertFalse(self.live)
        self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        self.assertEqual(self.native.mutations(), [])
        self.assertEqual(self.attach.call_count, 1)

    def test_lost_patch_ack_after_effect_is_uncertain_and_fences_pending_reviews(self):
        receipt, review = self.review()
        waiting = self.coordinator.request(self.scope, UNARCHIVE)

        def lose_reply():
            raise OSError("Private failure after effect")

        self.after_patch = lose_reply
        status = self.dispatch(review)
        self.assertEqual(status, ops.Status(ops.State.UNCERTAIN, ops.Stage.APPLYING))
        self.assertEqual(self.coordinator.status(self.scope, receipt), status)
        self.assertEqual(
            self.coordinator.status(self.scope, waiting).state, ops.State.REFUSED
        )
        self.assertIsNone(self.coordinator.request(self.scope, ARCHIVE))
        self.assertIn("archived", self.native.values[ROOT]["time"])
        self.assertEqual(len(self.native.mutations()), 1)
        with self.assertRaises(tui_sessions.CatalogError):
            self.catalog.retained_session(ROOT, directory=DIRECTORY)

    def test_nonempty_ack_and_unconfirmed_readbacks_are_never_success(self):
        for fault in (
            "nonempty-ack",
            "unavailable",
            "wrong-id",
            "wrong-project",
            "old-state",
            "source-rebound",
            "pid-replaced",
            "owner-lost",
        ):
            with self.subTest(fault=fault):
                self.native.calls.clear()
                self.native.values[ROOT] = session(ROOT, DIRECTORY)
                self.catalog.list(DIRECTORY)
                self.open_worker(grant=self.approve(access.Capability.SESSION_ARCHIVE))
                _, review = self.review()

                def patch_result():
                    if fault == "nonempty-ack":
                        return {"data": {"private": "Not a native 204"}}
                    if fault == "owner-lost":
                        self.current_owner = replace(self.owner)
                    if fault == "pid-replaced":
                        self.pid += 1
                    return None

                def bad_readback(method, path, body):
                    self.assertEqual(
                        (method, path, body), ("GET", "/api/session/" + ROOT, None)
                    )
                    if fault == "unavailable":
                        raise OSError("Private GET failure")
                    row = deepcopy(self.native.values[ROOT])
                    if fault == "wrong-id":
                        row["id"] = CHILD
                    elif fault == "wrong-project":
                        row["projectID"] = "replaced"
                    elif fault == "old-state":
                        row["time"].pop("archived")
                    elif fault == "source-rebound":
                        self.catalog.request = NativeFixture(row)
                    return {"data": row}

                self.after_patch = patch_result
                self.readback = bad_readback
                result = self.dispatch(review)
                self.assertEqual(result.state, ops.State.UNCERTAIN)
                self.assertEqual(
                    result.stage,
                    ops.Stage.APPLYING
                    if fault == "nonempty-ack"
                    else ops.Stage.VERIFYING,
                )
                self.assertEqual(len(self.native.mutations()), 1)
                self.assertIn("archived", self.native.values[ROOT]["time"])
                self.after_patch = self.readback = None
                self.catalog.request = self.connection.request
                self.pid = 113


class SessionTreeDeleteTests(_SessionActionsFixture, ContextTestCase):
    capabilities = (access.Capability.SESSION_DELETE,)
    operations = frozenset({DELETE})
    grandchild = "ses_grandchild"
    outsider = "ses_outside"

    def setUp(self):
        super().setUp()
        self.native.values[self.outsider].pop("parentID")
        self.native.values[self.grandchild] = session(
            self.grandchild,
            DIRECTORY,
            parentID=CHILD,
            time={"created": 3, "updated": 4, "archived": 5},
        )
        self.catalog.list(DIRECTORY)

    def accept(self, plan):
        return self.worker.revalidate(plan, typed_confirmation=plan.confirmation_phrase)

    def test_exact_typed_tree_review_then_one_cascade_and_fresh_complete_read(self):
        receipt, review = self.review(DELETE)
        plan = review.plan
        self.assertIsInstance(plan, actions.SessionDeletePlan)
        self.assertIs(plan.selection, self.selected)
        self.assertRegex(
            plan.confirmation_phrase, rf"^DELETE {WORKSPACE} {ROOT} [0-9a-f]{{16}}$"
        )
        self.assertEqual(plan.ownership, "process-local")
        rows = (ROOT, CHILD, self.grandchild)
        self.assertEqual(plan.affected_ids, rows)
        for index, row in enumerate(plan.tree):
            self.assertIs(type(row), actions.SessionDeleteRow)
            self.assertEqual(row.session_id, rows[index])
            self.assertEqual(row.parent_id, rows[index - 1] if index else None)
            self.assertEqual(row.directory, DIRECTORY)
            self.assertEqual(row.project_id, "project_synthetic")
            self.assertIs(row.archived, index == 2)
        self.assertEqual(self.native.mutations(), [])
        before = deepcopy(self.native.values)
        self.native.values["ses_other"] = session("ses_other", DIRECTORY)
        survivor = deepcopy(self.native.values[self.outsider])
        other = deepcopy(self.native.values["ses_other"])
        observed = []

        def verify_pages(method, path, body):
            query = parse_qs(urlsplit(path).query)
            self.assertEqual(urlsplit(path).path, "/api/session")
            self.assertEqual((method, body), ("GET", None))
            self.assertNotIn("directory", query)
            self.assertNotIn("archived", query)
            self.assertNotIn("parentID", query)
            cursor = query.get("cursor")
            observed.append(cursor)
            if cursor is None:
                return page([survivor], "short+cursor")
            if cursor == ["short+cursor"]:
                return page([], "empty-page")
            if cursor == ["empty-page"]:
                return page([other], "after-last-row")
            self.assertEqual(cursor, ["after-last-row"])
            return {"data": [], "cursor": {}}

        self.readback = verify_pages
        status = self.dispatch(review, revalidate=self.accept)
        self.assertEqual(status, ops.Status(ops.State.COMPLETED, ops.Stage.VERIFYING))
        self.assertEqual(self.coordinator.status(self.scope, receipt), status)
        self.assertEqual(
            observed, [None, ["short+cursor"], ["empty-page"], ["after-last-row"]]
        )
        self.assertEqual(
            self.native.values, {self.outsider: survivor, "ses_other": other}
        )
        self.assertIs(self.current_selection, self.selected)
        self.assertIsNone(self.dispatch(review, revalidate=self.accept))
        with self.assertRaises(tui_sessions.CatalogError):
            self.catalog.retained_session(ROOT, directory=DIRECTORY)
        # A repeated receipt or a refreshed, reused ID isn't a substitute for
        # a new selection and independently reviewed authority.
        self.readback = None
        self.native.values.update(before)
        self.catalog.list(DIRECTORY)
        retry = self.coordinator.request(self.scope, DELETE)
        self.assertIsNone(self.coordinator.review(self.scope, retry))
        self.assertEqual(
            self.coordinator.status(self.scope, retry).state, ops.State.REFUSED
        )
        self.assertEqual(
            self.native.mutations(), [("DELETE", "/api/session/" + ROOT, None)]
        )
        self.assertEqual(self.attach.call_count, 1)

    def test_delete_requires_its_capability_and_exact_independently_typed_text(self):
        self.open_worker(grant=self.approve(access.Capability.SESSION_ARCHIVE))
        receipt = self.coordinator.request(self.scope, DELETE)
        prior = list(self.calls)
        self.assertIsNone(self.coordinator.review(self.scope, receipt))
        self.assertEqual(self.calls, prior)
        self.open_worker()
        for fault in (
            "missing",
            "boolean",
            "bare",
            "workspace",
            "session",
            "newline",
            "code",
        ):
            with self.subTest(fault=fault):
                _, review = self.review(DELETE)
                phrase = review.plan.confirmation_phrase
                text = {
                    "missing": None,
                    "boolean": True,
                    "bare": "DELETE",
                    "workspace": phrase.replace(WORKSPACE, "d" * 32),
                    "session": phrase.replace(ROOT, CHILD),
                    "newline": phrase + "\n",
                    "code": phrase.rsplit(" ", 1)[0],
                }[fault]
                self.assertEqual(
                    self.dispatch(
                        review,
                        revalidate=lambda plan: self.worker.revalidate(
                            plan, approved=True, typed_confirmation=text
                        ),
                    ).state,
                    ops.State.REFUSED,
                )
        self.assertEqual(self.native.mutations(), [])

    def test_selected_child_deletes_only_its_subtree_not_the_parent(self):
        self.open_worker(session_id=CHILD, generation=2)
        _, review = self.review(DELETE)
        self.assertEqual(review.plan.affected_ids, (CHILD, self.grandchild))
        self.assertEqual(review.plan.tree[0].parent_id, ROOT)
        untouched = {
            ident: deepcopy(self.native.values[ident])
            for ident in (ROOT, self.outsider)
        }
        self.assertEqual(
            self.dispatch(review, revalidate=self.accept).state, ops.State.COMPLETED
        )
        self.assertEqual(self.native.values, untouched)
        self.assertEqual(
            self.native.mutations(), [("DELETE", "/api/session/" + CHILD, None)]
        )

    def test_typed_text_from_cancelled_review_is_not_valid_on_new_review(self):
        receipt, first = self.review(DELETE)
        previous = first.plan.confirmation_phrase
        self.assertEqual(
            self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
        )
        _, second = self.review(DELETE)
        self.assertNotEqual(second.plan.confirmation_phrase, previous)
        self.assertEqual(
            self.dispatch(
                second,
                revalidate=lambda plan: self.worker.revalidate(
                    plan, typed_confirmation=previous
                ),
            ).state,
            ops.State.REFUSED,
        )
        self.assertEqual(self.native.mutations(), [])

    def test_approval_is_not_transferrable_to_a_substituted_plan(self):
        _, review = self.review(DELETE)

        def substitute(plan):
            self.assertIsNotNone(self.accept(plan))
            forged = replace(plan, tree=plan.tree[:-1])
            return ops.RevalidatedPlan(plan, forged)

        self.assertEqual(
            self.dispatch(review, revalidate=substitute).state, ops.State.REFUSED
        )
        self.assertEqual(self.native.mutations(), [])

    def test_out_of_scope_and_over_limit_trees_stop_before_probing_members(self):
        original = deepcopy(self.native.values[CHILD])
        for fault in ("foreign-directory", "foreign-project", "over-review-limit"):
            with self.subTest(fault=fault):
                if fault == "foreign-directory":
                    self.native.values[CHILD]["location"]["directory"] = "/foreign"
                elif fault == "foreign-project":
                    self.native.values[CHILD]["projectID"] = "foreign-project"
                else:
                    for index in range(actions.MAX_DELETE_ROWS):
                        ident = f"ses_extra_{index}"
                        self.native.values[ident] = session(
                            ident, DIRECTORY, parentID=ROOT
                        )
                prior = len(self.calls)
                receipt = self.coordinator.request(self.scope, DELETE)
                self.assertIsNone(self.coordinator.review(self.scope, receipt))
                self.assertEqual(
                    self.coordinator.status(self.scope, receipt).state,
                    ops.State.REFUSED,
                )
                self.assertEqual(
                    self.calls[prior:],
                    [("GET", "/api/session?order=asc&limit=100", None)],
                )
                self.native.values[CHILD] = deepcopy(original)
        self.assertEqual(self.native.mutations(), [])

    def test_reselection_metadata_change_and_live_terminal_each_refuse(self):
        for fault in ("reselection", "metadata", "terminal"):
            with self.subTest(fault=fault):
                _, review = self.review(DELETE)

                def change(plan):
                    confirmed = self.accept(plan)
                    if fault == "reselection":
                        self.current_selection = self.selection(generation=2)
                    elif fault == "metadata":
                        self.native.values[self.grandchild]["time"]["updated"] += 1
                    else:
                        self.native.terminals[self.grandchild] = [
                            {"sessionID": self.grandchild, "status": "running"}
                        ]
                    return confirmed

                self.assertEqual(
                    self.dispatch(review, revalidate=change).state, ops.State.REFUSED
                )
                self.current_selection = self.selected
                self.native.terminals.clear()
        self.assertEqual(self.native.mutations(), [])

    def test_child_linked_during_last_terminal_check_is_not_deleted(self):
        _, review = self.review(DELETE)
        terminal_reads = 0

        def link(method, path, _body):
            nonlocal terminal_reads
            if path == f"/api/experimental/session/{self.grandchild}/terminal":
                terminal_reads += 1
                if terminal_reads == 2:
                    self.native.values[self.outsider]["parentID"] = self.grandchild

        def after_confirmation(plan):
            confirmed = self.accept(plan)
            self.native.hook = link
            return confirmed

        status = self.dispatch(review, revalidate=after_confirmation)
        self.assertEqual(status, ops.Status(ops.State.REFUSED, ops.Stage.PREPARING))
        self.assertEqual(terminal_reads, 2)
        self.assertNotIn(("GET", f"/api/session/{self.outsider}", None), self.calls)
        self.assertEqual(self.native.mutations(), [])

    def test_lost_reply_is_uncertain_and_never_tries_another_delete(self):
        receipt, review = self.review(DELETE)
        pending = self.coordinator.request(self.scope, DELETE)

        def lost_reply():
            raise OSError("private acknowledgment fault")

        self.after_delete = lost_reply
        self.assertEqual(
            self.dispatch(review, revalidate=self.accept),
            ops.Status(ops.State.UNCERTAIN, ops.Stage.APPLYING),
        )
        self.assertEqual(
            self.coordinator.status(self.scope, receipt).state, ops.State.UNCERTAIN
        )
        self.assertEqual(
            self.coordinator.status(self.scope, pending).state, ops.State.REFUSED
        )
        self.assertIsNone(self.coordinator.request(self.scope, DELETE))
        self.assertEqual(
            self.native.mutations(), [("DELETE", "/api/session/" + ROOT, None)]
        )
        self.assertEqual(set(self.native.values), {self.outsider})
        with self.assertRaises(tui_sessions.CatalogError):
            self.catalog.retained_session(ROOT, directory=DIRECTORY)

    def test_unverified_cascade_and_process_changes_are_uncertain(self):
        cases = (
            "child-present-on-second-page",
            "extra-deletion",
            "dangling-child",
            "bad-final-page",
            "native-pid-changed",
            "authority-revoked",
        )
        original = deepcopy(self.native.values)
        for fault in cases:
            with self.subTest(fault=fault):
                self.native.calls.clear()
                self.native.values = deepcopy(original)
                self.catalog.list(DIRECTORY)
                self.open_worker(grant=self.approve(*self.capabilities))
                _, review = self.review(DELETE)

                def effect():
                    if fault == "extra-deletion":
                        self.native.values.pop(self.outsider)
                    elif fault == "dangling-child":
                        self.native.values[self.outsider]["parentID"] = CHILD
                    elif fault == "native-pid-changed":
                        self.pid += 1
                    elif fault == "authority-revoked":
                        self.manager.revoke(self.selected.grant)
                    return None

                def readback(_method, path, _body):
                    cursor = parse_qs(urlsplit(path).query).get("cursor")
                    if cursor is None:
                        return page([self.native.values[self.outsider]], "later")
                    self.assertEqual(cursor, ["later"])
                    if fault == "bad-final-page":
                        return {"data": [], "cursor": {"previous": "later"}}
                    return page([original[self.grandchild]])

                self.after_delete = effect
                if fault in ("child-present-on-second-page", "bad-final-page"):
                    self.readback = readback
                self.assertEqual(
                    self.dispatch(review, revalidate=self.accept),
                    ops.Status(ops.State.UNCERTAIN, ops.Stage.VERIFYING),
                )
                self.assertEqual(len(self.native.mutations()), 1)
                self.assertIsNone(self.coordinator.request(self.scope, DELETE))
                self.pid = 113
                self.readback = self.after_delete = None


class PairedArchiveEffectTests(unittest.TestCase):
    def test_exact_paired_archive_and_unarchive_readback_and_no_replay(self):
        identity = SimpleNamespace(endpoint="http://127.0.0.1:8123", version="2.4.1")
        route = f"/api/session/{ROOT}".encode()
        row = session(ROOT, DIRECTORY)
        detected = {
            "directory": DIRECTORY,
            "project": {
                "id": row["projectID"],
                "directory": DIRECTORY,
                "canonical": DIRECTORY,
            },
        }
        project = resident.web_history._manager_location(detected, DIRECTORY)
        owner = attach.AttachedStudioOwner.__new__(attach.AttachedStudioOwner)
        owner._identity = identity
        owner._ready = SimpleNamespace(password="synthetic-native-auth")
        owner._retired, owner._control_socket, owner._live_owner = False, None, None
        owner.data, owner.stop_token = {}, object()
        owner.owner = SimpleNamespace(
            path=object(),
            box=SimpleNamespace(container_project=lambda _data: DIRECTORY),
        )
        source = paired.OriginalPairTransport.__new__(paired.OriginalPairTransport)
        source._owner = owner
        source._allocation = SimpleNamespace(_foreground=current_thread())
        source._pair = object()
        source._listening = SimpleNamespace(_scope=identity, prelisten=source._pair)
        source._coordinator = SimpleNamespace(
            _listening=source._listening,
            _started=True,
            _owns=lambda: True,
            _live=lambda: True,
            _scope_current=lambda **_: True,
            fence=lambda: self.fail("A retired borrow was fenced."),
        )
        binding = source._attached_scope = paired._Scope(owner, identity)
        source._mint_count = source._send_observer = None
        requests, writes = [], []
        stop, wrong_readback = False, False
        held = False
        test = self

        class Borrow:
            _native_identity = identity
            _native_borrow_available = True
            ended = False
            _queued_data = _rx_credit = _header = _input = reply = None

            def start(self, bound, *, deadline, current):
                test.assertIs(source._mint_count.process, self)
                test.assertIs(bound, binding)
                test.assertTrue(current(deadline))
                return self

            def open(self):
                test.assertTrue(self._native_borrow_available)
                self._native_borrow_available = False

            def send(self, raw):
                test.assertFalse(self._native_borrow_available)
                head, _, body = raw.partition(b"\r\n\r\n")
                method, path, _ = head.split(b"\r\n")[0].split(b" ")
                requests.append((self, method, path))
                test.assertIn(b"\r\nAuthorization: Basic ", head)
                if method == b"PATCH":
                    test.assertTrue(held and not stop)
                    test.assertEqual(path, route)
                    archive = json.loads(body)["archived"]
                    test.assertIn(body, (b'{"archived":true}', b'{"archived":false}'))
                    writes.append(archive)
                    row["time"]["updated"] += 1
                    if archive:
                        row["time"]["archived"] = row["time"]["updated"]
                    else:
                        row["time"].pop("archived")
                    if wrong_readback:
                        row["title"] = "Concurrent revision"
                    self.reply = (
                        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
                    )
                else:
                    test.assertEqual(method, b"GET")
                    test.assertFalse(body)
                    data = json.dumps(
                        {
                            b"/api/location": detected,
                            b"/api/session/active": {"data": {}},
                            b"/api/experimental/job": {"data": []},
                            route + b"/inbox": {"data": []},
                            route: {"data": row},
                        }[path]
                    ).encode()
                    self.reply = (
                        b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"
                        b"Content-Type: application/json\r\nContent-Length: "
                        + str(len(data)).encode()
                        + b"\r\n\r\n"
                        + data
                    )
                return True

            def receive(self):
                return self.reply

            def consumed(self):
                self.reply = None

            def advance(self, *, milliseconds):
                pass

            def retire(self):
                test.assertIs(source._mint_count.process, self)
                return True

        @contextmanager
        def admission(path, *, timeout):
            nonlocal held
            self.assertIs(path, owner.owner.path)
            self.assertFalse(held)
            held = True
            try:
                yield
            finally:
                held = False

        def unchanged(path, baseline):
            self.assertIs(path, owner.owner.path)
            self.assertIs(baseline, owner.stop_token)
            return not stop

        def selection():
            listed = tui_sessions.normalize_session(row)
            choice = resident._CatalogChoice(
                identity,
                ROOT,
                project,
                "archived" in listed["time"],
                resident._revision(listed),
            )
            return resident.review_target(
                source,
                ROOT,
                choice=choice,
                confirm_local=lambda target, **_: target,
                deadline=deadline,
            )

        def accept(review, *, cancelled, **_):
            self.assertFalse(cancelled())
            self.assertEqual(review.target.session_id, ROOT)
            self.assertEqual(review.target.directory, DIRECTORY)
            self.assertIs(review.target.archived, "archived" in row["time"])
            self.assertEqual(len(review.revision), 64)
            self.assertIn("conditional", review.warning)
            return review

        def act(target, operation, confirm=accept):
            return resident.review_archive(
                target, operation, confirm_local=confirm, deadline=deadline
            )

        with (
            # The same-connection native proof has its own real relay test.
            patch.object(resident.duplex, "_observe_native"),
            patch.object(resident.duplex, "_DuplexProcess", side_effect=Borrow),
            patch.object(
                resident.workspace_control, "admission", side_effect=admission
            ),
            patch.object(
                resident.workspace_control, "unchanged", side_effect=unchanged
            ),
        ):
            deadline = monotonic() + 10
            target = selection()
            self.assertIsNotNone(target)
            self.assertIs(act(target, DELETE), ops.Outcome.REFUSED)
            self.assertIs(act(target, ARCHIVE), ops.Outcome.COMPLETED)
            self.assertIs(act(target, UNARCHIVE), ops.Outcome.REFUSED)
            self.assertIs(act(selection(), UNARCHIVE), ops.Outcome.COMPLETED)

            def stop_before_patch(review, **_):
                nonlocal stop
                stop = True
                return review

            self.assertIs(
                act(selection(), ARCHIVE, stop_before_patch), ops.Outcome.REFUSED
            )
            stop = False

            def drift_before_patch(review, **_):
                row["title"] = "Changed during review"
                return review

            self.assertIs(
                act(selection(), ARCHIVE, drift_before_patch), ops.Outcome.REFUSED
            )
            wrong_readback = True
            self.assertIs(act(selection(), ARCHIVE), ops.Outcome.UNCERTAIN)
            self.assertIs(act(selection(), UNARCHIVE), ops.Outcome.REFUSED)
            self.assertEqual(writes, [True, False, True])
            self.assertTrue(source.mint_retired)
            for peer, method, _ in requests:
                if method == b"PATCH":
                    self.assertEqual(
                        [(op, path) for borrow, op, path in requests if borrow is peer][
                            -5:
                        ],
                        [
                            (b"GET", b"/api/location"),
                            (b"PATCH", route),
                            (b"GET", b"/api/location"),
                            (b"GET", route),
                            (b"GET", b"/api/location"),
                        ],
                    )


class SessionPanelProposalTests(unittest.TestCase):
    def test_exact_signed_catalog_selection_waits_for_foreground_and_reports_effect(
        self,
    ):
        manager = SimpleNamespace(
            role=ingress.ports.Role.MANAGER,
            origin="http://manager.localhost:40001",
            authority="manager.localhost:40001",
        )
        identity = SimpleNamespace(workspace_id=WORKSPACE)
        nonce, read_key = b"c" * 32, b"k" * 32
        deadline = monotonic() + 10
        retirements, replies = [], []
        key = proposals._mac(read_key, b"key")
        coord = SimpleNamespace(
            _manager=manager,
            _active=SimpleNamespace(registration=(manager, None, object())),
            _live=lambda: True,
            _workers=SimpleNamespace(
                on_retirement=lambda _, retired: retirements.append(retired) is None
            ),
        )
        source = object()
        document = SimpleNamespace(
            _owner=SimpleNamespace(_producer=SimpleNamespace(_reviewed_gateway=source)),
            _coordinator=coord,
            _snapshot=object(),
            _closed=Event(),
            _observe_grant=lambda *_args, **_kw: True,
        )
        grant = SimpleNamespace(
            scope=SimpleNamespace(manager_origin=manager.origin),
            expires_at=deadline,
        )
        broker = proposals.SessionProposals(document, grant, read_key)
        choices = (
            resident._CatalogChoice(identity, ROOT, ("project",), False, b"0" * 32),
            resident._CatalogChoice(identity, CHILD, ("project",), True, b"1" * 32),
        )
        exchange = ingress._RequestExchange(
            document._snapshot,
            object(),
            deadline,
            lambda _: True,
            lambda _: True,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            _write_session_action=lambda _, body, __: replies.append(body) is None,
        )
        coord._active.exchange = exchange

        def dispatch(stage, word, signer=key):
            route = (
                ingress.SESSION_ACTION_PROPOSE_PATH
                if stage == b"propose"
                else ingress.SESSION_ACTION_STATUS_PATH
            )
            encode = lambda word: base64.urlsafe_b64encode(word).rstrip(b"=")
            body = (
                b"catalog="
                + encode(nonce)
                + b"&word="
                + encode(word)
                + b"&proof="
                + encode(proposals._mac(signer, stage, nonce + word))
            )
            head = (
                b"POST "
                + route
                + b" HTTP/1.1\r\nHost: "
                + manager.authority.encode()
                + b"\r\nOrigin: "
                + manager.origin.encode()
                + b"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
                + str(len(body)).encode()
            )
            operation, phases, names, size, *_ = ingress._head(
                head, manager, manager_reads=True
            )
            self.assertEqual(phases, (ingress.Phase.MANAGER_READS,))
            self.assertEqual(size, len(body))
            broker.dispatch(
                ingress.Request(
                    operation,
                    manager.role,
                    manager.origin,
                    ingress._form(body, names),
                    exchange,
                )
            )

        terminal = SimpleNamespace(
            discard_typeahead=lambda: None,
            write=lambda *_args, **_kw: None,
            line=lambda **_: b"UNARCHIVE SESSION\n",
        )
        choice = b"u\x01" + bytes(30)
        dispatch(b"propose", choice)  # No approved catalog yet.
        broker.offer_catalog(nonce, choices, deadline=deadline)
        dispatch(b"propose", choice, read_key)  # Read proof authority is insufficient.
        dispatch(b"propose", b"u\x02" + bytes(30))  # Not an offered row.
        self.assertEqual(replies, [])
        target = resident.ResidentSessionTarget(
            identity, DIRECTORY, "project", CHILD, True, True
        )

        def review_target(bound, session, *, confirm_local, choice, selected, **_):
            self.assertIs(bound, source)
            self.assertEqual(session, CHILD)
            self.assertIs(choice, choices[1])
            self.assertTrue(selected())
            self.assertIs(confirm_local(target), target)
            return target

        def archive(bound, operation, *, confirm_local, deadline):
            self.assertIs(bound, target)
            self.assertIs(operation, UNARCHIVE)
            plan = resident.ResidentArchiveReview(target, operation, "b" * 64)
            self.assertIs(
                confirm_local(plan, deadline=deadline, cancelled=lambda: False), plan
            )
            return ops.Outcome.COMPLETED

        with (
            patch.object(proposals.owners, "_foreground", return_value=True),
            patch.object(resident, "review_target", side_effect=review_target),
            patch.object(resident, "review_archive", side_effect=archive) as effect,
        ):
            dispatch(b"propose", choice)
            self.assertEqual(replies, [None])  # Acknowledged, not applied.
            broker.service(terminal, held=lambda: True)
            effect.assert_not_called()
            self.assertTrue(retirements[0](True))
            status_nonce = b"p" * 32
            dispatch(b"status", status_nonce)
            self.assertEqual(replies[-1][:1], b"p")
            broker.service(terminal, held=lambda: True)
            effect.assert_called_once()
            status_nonce = b"s" * 32
            dispatch(b"status", status_nonce)
            expected = proposals._mac(key, b"result", b"s" + nonce + status_nonce)
            self.assertEqual(
                replies[-1], b"s" + base64.urlsafe_b64encode(expected).rstrip(b"=")
            )
            dispatch(b"status", status_nonce)
            dispatch(b"propose", choice)
            document._closed.set()
            dispatch(b"status", b"x" * 32)
            self.assertEqual(len(replies), 3)


if __name__ == "__main__":
    unittest.main()
