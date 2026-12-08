"""Explicit, pre-primary staging for the exact synthetic Sessions inspection tree."""

from time import monotonic

from oc_box import opencode_v2_io as native
from oc_box import session_backups
from oc_box import web_studio_guest_host_history as host_history
from oc_box import workspace_control, workspace_service

from . import archive_session_seed as seed, session_tree_target as target
from . import manager_session_metadata as metadata
from . import workspace_setup


class ArchivedTreeStageUnverified(ValueError):
    def __init__(self):
        super().__init__("stock-sessions-archived-tree-stage-unverified")


def _require(ok):
    if not ok:
        raise ArchivedTreeStageUnverified()


class _ArchivedInspection:
    """Closed action admitted only by the manager staging entry point."""

    def __init__(self, handoff, original, deadline):
        self.handoff = handoff
        self.original, self.deadline = original, deadline
        self.spent = False
        self._lock = None

    def admit(self):
        workspace_setup.admit_manager_seed(self.handoff, self.original)
        lock = workspace_service.LIFECYCLE_LOCK.get()
        _require(
            self._lock is None and type(lock) is tuple and lock[0] == self.original.path
        )
        self.original.require_initial(deadline=self.deadline)
        self._lock = lock
        self.current()

    def require_enrolled(self):
        seed_stage = self.original._manager_seed
        _require(
            self._lock is not None
            and workspace_service.LIFECYCLE_LOCK.get() is self._lock
            and seed_stage.enrollment_is_current(self) is True
        )

    def run(self):
        result = seed.prepare_archived_inspection(
            self.handoff,
            self.original,
            self,
            deadline=self.deadline,
        )
        _require(self.spent and result.chat == self.original.root)
        return result

    def verify_chat(self, exported, project):
        directory = self.original.staged._paths[0]
        expected = metadata.profile.planned_seed(directory, project)
        host_history._verify_archive(
            expected,
            exported,
            directory,
            equal=host_history._exact_json,
        )
        _require(
            exported["info"]["projectID"] == project
            and exported["info"]["id"] == self.original.root
            and exported["info"]["location"] == expected["info"]["location"]
        )

    def current(self):
        original = self.original
        _require(
            monotonic() < self.deadline
            and self._lock is not None
            and workspace_service.LIFECYCLE_LOCK.get() is self._lock
            and original.staged._unused_case
            and workspace_control.observe(original.path) is None
        )
        original.require_stopped(deadline=self.deadline)
        _require(monotonic() < self.deadline)

    def before_write(self, verify_native):
        # The outer workspace lock and stopped checks stay active throughout
        # the seed launch. The native helper uses its own fenced cwd and env.
        self.require_enrolled()
        _require(
            monotonic() < self.deadline
            and self.original.staged._unused_case
            and workspace_control.observe(self.original.path) is None
        )
        verify_native()
        # The independent stop writer can still publish between this sample
        # and native dispatch. Never hold its gate across a native request.
        _require(
            monotonic() < self.deadline
            and workspace_control.observe(self.original.path) is None
        )

    def verify_remaining_chat(self, get, inventory, chat, deadline):
        _require(
            inventory()[self.original.root]["time"].get("archived") is None
            and get("GET", f"/api/session/{self.original.root}/inbox") == {"data": []}
            and get("GET", f"/api/experimental/session/{self.original.root}/terminal")
            == {"data": []}
            and session_backups._json(native.checked_export(get, self.original.root))
            == session_backups._json(chat)
        )
        native.history_source_quiet(get, deadline=deadline, exact=True)

    def archive(
        self, request, get, inventory, chat, selected, deadline, *, verify_native
    ):
        _require(not self.spent)
        self.spent = True
        _require(
            tuple(row["info"]["id"] for row in selected) == (target.ROOT, target.CHILD)
        )
        initial = inventory()
        expected = {self.original.root, target.ROOT, target.CHILD}
        _require(set(initial) == expected)
        by_id = {row["info"]["id"]: row for row in selected}
        for ident, parent, title in (
            (target.ROOT, None, target.TITLE),
            (target.CHILD, target.ROOT, target.TITLE + " child"),
        ):
            row = initial[ident]
            _require(
                row["id"] == ident
                and row["title"] == title
                and row.get("parentID") == parent
                and "archived" not in row["time"]
            )
        _require("archived" not in initial[self.original.root]["time"])
        for ident in (target.ROOT, target.CHILD):
            native.history_source_quiet(get, deadline=deadline, exact=True)
            route = f"/api/session/{ident}"
            _require(
                inventory() == initial
                and get("GET", route)["data"] == initial[ident]
                and get("GET", route + "/inbox") == {"data": []}
                and get("GET", f"/api/experimental/session/{ident}/terminal")
                == {"data": []}
            )
            self.before_write(verify_native)
            # This is the stock manager's native archive operation, never
            # an import-time archive timestamp or an SQLite write.
            request(
                "PATCH",
                route,
                {"archived": True},
                deadline=min(deadline, monotonic() + 8),
                max_body=8192,
            )
            after = inventory()
            _require(
                set(after) == expected
                and all(
                    host_history._exact_json(after[other], initial[other])
                    for other in expected - {ident}
                )
                and _archived(after[ident], initial[ident])
                and get("GET", route)["data"] == after[ident]
            )
            initial = after
        archived = []
        for ident in (target.ROOT, target.CHILD):
            reread = native.checked_export(get, ident)
            _require(
                _archived(reread["info"], by_id[ident]["info"])
                and reread["info"]["time"]["archived"]
                == initial[ident]["time"]["archived"]
                and session_backups._json(reread["messages"])
                == session_backups._json(by_id[ident]["messages"])
            )
            archived.append(reread)
        _require(inventory() == initial)
        self.verify_remaining_chat(get, inventory, chat, deadline)
        return archived

    def verify_stopped_metadata(self):
        from oc_box import web_studio_guest_prepared_profile as prepared
        from oc_box import web_studio_guest_root_preflight as preflight
        from .manager_session_tree import members

        original = self.original
        directory, home = original.staged._paths
        deadline = min(self.deadline, monotonic() + 8)
        with prepared.pin(directory, home, deadline=deadline) as pins:
            _require(pins.evidence.roots[:2] == original.staged._roots)
            rows = metadata._rows(
                preflight._image(pins, deadline),
                metadata.project_id(directory),
                directory,
                original.root,
                deadline,
            )
            members(metadata.Snapshot(("stopped", 0), rows), original.root)
            pins.check(deadline)
            captured = prepared._snapshot_sqlite(pins, deadline).digests
        self.current()
        return captured


def _archived(after, before):
    stamp = after["time"].get("archived")
    if type(stamp) is not int or not 0 < stamp < 2**53:
        return False

    def stable(row):
        return {
            **row,
            "time": {
                key: value
                for key, value in row["time"].items()
                if key not in ("archived", "updated")
            },
        }

    updated = after["time"].get("updated")
    return (
        type(updated) is int
        and before["time"]["updated"] <= updated < 2**53
        and host_history._exact_json(stable(after), stable(before))
    )


def prepare(handoff, original, *, approved, deadline):
    """Build the archived tree only in the untouched, held disposable case."""
    try:
        _require(
            approved is True
            and type(original) is workspace_setup.PreparedSendWorkspace
            and callable(original._manager_seed)
            and original.root == metadata.profile._ROOT
            and original.root not in (target.ROOT, target.CHILD)
            and type(deadline) in (float, int)
            and 0 < deadline - monotonic() <= 90
        )
        return original._manager_seed(
            original,
            _ArchivedInspection(handoff, original, deadline),
            deadline,
        )
    except Exception:
        raise ArchivedTreeStageUnverified() from None
