"""Metadata-only Factory view for an existing workspace service."""

from __future__ import annotations

import re
import time

from textual import work
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Input,
    Label,
    Select,
    Static,
    TabbedContent,
)

if __package__:
    from .tui_backend import plain
    from .tui_sessions import _session_id
else:
    from tui_backend import plain
    from tui_sessions import _session_id


def _client():
    if __package__:
        from . import factory_client
    else:
        import factory_client
    return factory_client


def _records(snapshot, key):
    values = snapshot.get(key)
    if isinstance(values, list):
        return [value for value in values if isinstance(value, dict)]
    return []


def _field(record, key, default="—"):
    value = record.get(key)
    return plain(value, limit=256) if isinstance(value, str) and value else default


def _generation(snapshot):
    value = snapshot.get("generation") if snapshot is not None else None
    return (
        value
        if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value)
        else None
    )


_FORMS = {
    "start_review": (
        "Start review",
        (("base", "Base reference"), ("head", "Head reference")),
    ),
    "configure_review": (
        "Save review models",
        (
            ("coder", "Coder (provider/model#variant)"),
            ("reviewer", "Reviewer (provider/model#variant)"),
        ),
    ),
}


_RUN_ACTIONS = ("cancel_run", "reconcile_run")
_OFFLINE = "Factory is offline for the selected workspace."
_RUN_REASONS = {
    "admission": "Review could not be submitted",
    "capture": "Diff could not be captured",
    "interrupted": "Review work was interrupted",
    "outcome": "Review result could not be verified",
    "deadline": "Review exceeded its deadline",
}
_ACTION_MESSAGES = {
    "confirmed": "Factory action acknowledged.",
    "busy": "The Factory queue is full.",
    "invalid": "Factory rejected the requested values.",
    "models-required": "Choose two different provider/model IDs in Review models first.",
    "models-changed": "The Factory models changed. Review the current choices before queuing again.",
    "not-cancellable": "This Factory run is no longer cancellable.",
    "not-reconcilable": "This Factory run has no pending outcome to verify.",
    "not-found": "This Factory run is no longer available.",
    "unavailable": "Factory is no longer available for this action.",
}


class _FactoryForm(ModalScreen):
    AUTO_FOCUS = "Input"
    DEFAULT_CSS = """
    _FactoryForm { align: center middle; }
    _FactoryForm > Vertical {
        width: 64; max-width: 100%; max-height: 100%; height: auto;
        border: round $primary; background: $surface; padding: 0 1;
        overflow-y: auto;
    }
    _FactoryForm Horizontal { height: 3; }
    _FactoryForm Button { width: auto; margin-right: 1; }
    """
    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, action, values, review_models=None):
        super().__init__()
        self.title, self.fields = _FORMS[action]
        self.values = values
        self.review_models = review_models
        self._expired = False

    def compose(self):
        with Vertical():
            if self.review_models is not None:
                yield Static(
                    f"Coder: {self.review_models['coder']}\nReviewer: {self.review_models['reviewer']}",
                    id="factory-approved-models",
                    markup=False,
                )
            for key, label in self.fields:
                yield Label(label)
                yield Input(
                    self.values.get(key, ""), max_length=512, id=f"factory-{key}"
                )
            yield Static("", id="factory-form-status", markup=False)
            with Horizontal():
                yield Button(self.title, id="factory-form-submit", variant="primary")
                yield Button("Cancel", id="factory-form-cancel")

    def action_cancel(self):
        self.dismiss(None)

    def expire(self):
        self._expired = True
        if self.is_active:
            self.action_cancel()
        else:
            # A help screen can cover this form. Hide the old values until the
            # form resumes and can be dismissed safely.
            self.display = False

    def on_screen_resume(self):
        if self._expired:
            self.action_cancel()

    def on_button_pressed(self, event):
        event.stop()
        if self._expired:
            return
        if event.button.id == "factory-form-cancel":
            self.action_cancel()
        elif event.button.id == "factory-form-submit":
            values = {
                key: self.query_one(f"#factory-{key}", Input).value.strip()
                for key, _ in self.fields
            }
            if all(value and value.isprintable() for value in values.values()):
                if self.review_models is not None:
                    values.update(self.review_models, source="textual")
                self.dismiss(values)
            else:
                self.query_one("#factory-form-status", Static).update(
                    "Enter both values."
                )


class _FactoryAction(Button):
    request = None

    def post_message(self, message):
        if isinstance(message, Button.Pressed):
            # Bind to the visible workspace and run before the event queues.
            message.factory_request = self.request
        return super().post_message(message)


class FactoryPanel(Vertical, can_focus=True):
    DEFAULT_CSS = """
    FactoryPanel { height: auto; }
    FactoryPanel Static { height: auto; }
    #factory-summary { color: $text-muted; }
    #factory-workflows, #factory-run-details { padding: 0 1; }
    #factory-runs { height: 9; margin: 0 0 1 0; }
    #factory-actions { height: 3; overflow-x: auto; }
    #factory-actions Button { width: auto; margin-right: 1; }
    """

    def __init__(self):
        super().__init__()
        self._scope = None
        self._ready = None
        self._snapshot = None
        self._runs = {}
        self._reading = False
        self._last_read = 0
        self._read_revision = 0
        self._mutating = False
        self._awaiting_refresh = False

    def compose(self):
        yield Static(_OFFLINE, id="factory-summary", markup=False)
        yield Static("", id="factory-workflows", markup=False)
        with Horizontal(id="factory-actions"):
            for action, label in (
                ("start_review", "Start review"),
                ("configure_review", "Review models"),
                ("pause_queue", "Pause queue"),
                ("resume_queue", "Resume queue"),
                ("cancel_run", "Cancel run"),
                ("reconcile_run", "Reconcile run"),
            ):
                button = _FactoryAction(label, id=f"factory-{action}", disabled=True)
                button.display = False
                yield button
        yield DataTable(id="factory-runs", cursor_type="row", zebra_stripes=True)
        yield Static("", id="factory-run-details", markup=False)

    def on_mount(self):
        self.query_one(DataTable).add_columns("Run", "State", "Workflow")
        for selector in (
            "#factory-workflows",
            "#factory-actions",
            "#factory-runs",
            "#factory-run-details",
        ):
            self.query_one(selector).display = False

    def track_workspace(self, item):
        scope = None
        if (
            self.app.backend.box is not None
            and not self.app.demo
            and item is not None
            and item.get("state") == "running"
        ):
            scope = (
                item["workspace_id"],
                item.get("container_id"),
                item.get("started_at"),
            )
        if scope == self._scope:
            return
        self._scope = scope
        self._awaiting_refresh = False
        self._apply_snapshot(None)
        self.refresh_snapshot()

    def refresh_snapshot(self, interval=0):
        if (
            self._scope is None
            or self._reading
            or self._mutating
            or time.monotonic() - self._last_read < interval
        ):
            return
        self._reading = True
        self._last_read = time.monotonic()
        self._read_snapshot(self._scope, self._read_revision)

    @work(thread=True, group="factory-snapshot", exit_on_error=False)
    def _read_snapshot(self, scope, revision):
        app = self.app
        try:
            snapshot = _client().snapshot(
                scope[0], state_root=app.backend.box.state_root()
            )
        except Exception:
            # Optional client unavailable or state could not be verified.
            snapshot = None
        if app.is_running:
            app.call_from_thread(self._finish_read, scope, revision, snapshot)

    def _finish_read(self, scope, revision, snapshot):
        self._reading = False
        if not self.is_attached:
            return
        if scope is not self._scope or revision != self._read_revision:
            self.refresh_snapshot()
            return
        awaited = self._awaiting_refresh
        self._awaiting_refresh = False
        if (
            not isinstance(snapshot, dict)
            or snapshot.get("workspace_id") != scope[0]
            or snapshot.get("ready") is not True
        ):
            snapshot = None
        if awaited and snapshot == self._snapshot:
            self._render_controls(self._current_run())
        else:
            self._apply_snapshot(snapshot)

    def _apply_snapshot(self, snapshot):
        if snapshot == self._snapshot:
            return
        generation = _generation(snapshot)
        replaced = self._ready is not None and generation != _generation(self._snapshot)
        if snapshot is None:
            self._ready = None
        elif self._ready is None or replaced:
            self._ready = object()
        if snapshot is None or replaced:
            self._retire_view()
        self._snapshot = snapshot
        view = snapshot or {}
        self._runs = {
            run["id"]: run
            for run in _records(view, "runs")
            if isinstance(run.get("id"), str)
            and 0 < len(run["id"]) <= 256
            and run["id"].isprintable()
        }
        self.app._update_table(
            "#factory-runs",
            tuple(
                (key, (key, _field(run, "state"), _field(run, "label")))
                for key, run in self._runs.items()
            ),
            source=self._ready,
        )
        table = self.query_one(DataTable)
        if not self._runs and self.screen.focused is table and self._pane_active():
            self.screen.set_focus(self)
        table.display = bool(self._runs)
        queue = "unavailable"
        if view.get("paused") is True:
            queue = "paused"
        elif view.get("paused") is False:
            queue = "running"
        count = len(self._runs)
        summary = _OFFLINE
        if snapshot is not None:
            summary = f"Queue: {queue} · {count} {'run' if count == 1 else 'runs'}"
            if self.app.read_only:
                summary += " · read only"
            elif generation is None:
                summary += " · service identity unavailable"
        self.app._update_text("#factory-summary", summary)
        workflows = []
        for flow in _records(view, "workflows"):
            models = flow.get("models")
            if isinstance(models, dict):
                workflows.append(
                    f"{_field(flow, 'label', 'Review')} · Coder: {_field(models, 'coder')}"
                    f" · Reviewer: {_field(models, 'reviewer')}"
                )
        self.app._update_text("#factory-workflows", "\n".join(workflows))
        self.query_one("#factory-workflows").display = bool(workflows)
        self.query_one("#factory-run-details").display = snapshot is not None
        self._render_run()

    def _retire_view(self):
        focused = self.screen.focused
        if focused is not None and self in focused.ancestors and self._pane_active():
            self.screen.set_focus(self)
        if any(self in widget.ancestors for widget in self.screen.selections):
            self.screen.clear_selection()
        for screen in self.app.screen_stack:
            if isinstance(screen, _FactoryForm):
                screen.expire()

    def _current_run(self):
        table = self.query_one(DataTable)
        if table.is_valid_coordinate(table.cursor_coordinate):
            key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
            return self._runs.get(key)
        return None

    def on_data_table_row_highlighted(self, event):
        if event.data_table.id == "factory-runs" and self.is_attached:
            self._render_run()

    def _render_run(self):
        run = self._current_run()
        lines = ["No Factory runs."]
        if run is not None:
            heading = f"{_field(run, 'label', run['id'])} · {_field(run, 'state')}"
            proposal = run.get("workflow") == "patch-proposal"
            if proposal and run.get("base"):
                heading += f" · Base: {_field(run, 'base')}"
            elif run.get("base") and run.get("head"):
                heading += f" · {_field(run, 'base')} → {_field(run, 'head')}"
            lines = [heading]
            if run.get("cancel_requested") is True:
                lines.append("Cancellation requested.")
            if proposal:
                lines.extend(self._proposal_details(run))
            elif reason := _RUN_REASONS.get(_field(run, "reason", "")):
                lines.append(reason)
            for step in _records(run, "steps"):
                lines.append(
                    f"{_field(step, 'label', _field(step, 'id', 'Stage'))} · "
                    f"{_field(step, 'model')} · {_field(step, 'state')}"
                )
                if activity := _field(step, "activity", ""):
                    lines.append(f"  {activity}")
                session = step.get("session_id")
                if _session_id(session) and len(session) <= 203:
                    lines.append(f"  Session: {session}")
        self.app._update_text("#factory-run-details", "\n".join(lines))
        self._render_controls(run)

    @staticmethod
    def _proposal_details(run):
        digest = run.get("digest")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            digest = ""
        image = run.get("test_image")
        if not isinstance(image, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", image
        ):
            image = ""
        result = run.get("test_result")
        if result not in (
            "queued",
            "running",
            "passed",
            "failed",
            "unverified",
            "cancelled",
        ):
            result = ""
        lines = [
            f"Path: {_field(run, 'path')}",
            f"Bound candidate digest: {digest or '—'}",
            f"Isolated test: {result or '—'}",
            f"Test image: {image or '—'}",
        ]
        run_id = run["id"]
        if not re.fullmatch(r"F-[0-9a-f]{16}", run_id):
            return lines
        state = run.get("state")
        if state == "uncertain":
            lines.append(
                f"To retire the record from the host: oc-box factory retire-edit {run_id}"
            )
        if run.get("patch_available") is True:
            lines.append(
                f"From the project directory on the host: oc-box factory inspect-edit {run_id}"
            )
            if digest and state in ("awaiting_test", "test_failed"):
                lines.append(
                    "From the project directory on the host: "
                    f"oc-box factory test-edit {run_id} --digest {digest} --image sha256:IMAGE_ID"
                )
            if digest and state == "awaiting_approval" and result == "passed":
                lines.append(
                    f"After review: oc-box factory approve-edit {run_id} --digest {digest}"
                )
        return lines

    def _supports(self, action):
        app = self.app
        if (
            self._ready is None
            or app.demo
            or app.read_only
            or _generation(self._snapshot) is None
        ):
            return False
        capabilities = self._snapshot.get("capabilities")
        if not isinstance(capabilities, list) or action not in capabilities:
            return False
        if action == "pause_queue":
            return self._snapshot.get("paused") is False
        if action == "resume_queue":
            return self._snapshot.get("paused") is True
        return True

    def _review_models(self):
        flows = _records(self._snapshot or {}, "workflows")
        review = next((flow for flow in flows if flow.get("id") == "diff-review"), {})
        models = review.get("models")
        return {
            key: _field(models if isinstance(models, dict) else {}, key, "")
            for key in ("coder", "reviewer")
        }

    @staticmethod
    def _run_supports(action, run):
        if action not in _RUN_ACTIONS:
            return True
        if run is None:
            return False
        if action == "cancel_run":
            return (
                run.get("state") in ("queued", "running")
                and run.get("cancel_requested") is not True
            )
        return (
            run.get("workflow") != "patch-proposal"
            and run.get("state") == "uncertain"
            and any(
                step.get("state") in ("submitting", "running", "uncertain")
                for step in _records(run, "steps")
            )
        )

    def _render_controls(self, run):
        actions = self.query_one("#factory-actions")
        visible = False
        for button in actions.query(_FactoryAction):
            action = button.id.removeprefix("factory-")
            offered = self._supports(action) and not (
                action == "reconcile_run"
                and run is not None
                and run.get("workflow") == "patch-proposal"
            )
            run_id = run["id"] if action in _RUN_ACTIONS and run else None
            button.request = (self._ready, action, run_id)
            disabled = (
                not offered
                or self._mutating
                or self._awaiting_refresh
                or (
                    action == "start_review" and not all(self._review_models().values())
                )
                or not self._run_supports(action, run)
            )
            if disabled and self.screen.focused is button and self._pane_active():
                # Preserve the Factory pane when modal dismissal or a capability
                # change disables its focused action. Screen autofocus is Status.
                table = self.query_one(DataTable)
                self.screen.set_focus(table if table.display else self)
            button.disabled = disabled
            button.display = offered
            visible |= offered
        actions.display = visible

    def _pane_active(self):
        return self.app.query_one("#content", TabbedContent).active == "factory"

    def _can_dispatch(self, request):
        ready, action, run_id = request
        app = self.app
        return (
            self.is_attached
            and not app._clipboard_private()
            and not app._maintenance_busy
            and app.screen is self.screen
            and self._pane_active()
            and ready is self._ready
            and self._scope is not None
            and self._scope[0] == app.selected
            and app.query_one("#workspace-picker", Select).value == app.selected
            and self._supports(action)
            and self._run_supports(action, self._runs.get(run_id))
        )

    def on_button_pressed(self, event):
        if not isinstance(event.button, _FactoryAction):
            return
        event.stop()
        request = getattr(event, "factory_request", None)
        if request is None or not self._can_submit(request):
            return
        _, action, run_id = request
        if action in _FORMS:
            models = self._review_models()
            if action == "start_review" and not all(models.values()):
                return
            self.app.push_screen(
                _FactoryForm(
                    action,
                    models if action == "configure_review" else {},
                    review_models=models if action == "start_review" else None,
                ),
                lambda payload: self._submit(request, payload),
            )
        else:
            self._submit(request, {"run_id": run_id} if action in _RUN_ACTIONS else {})

    def _can_submit(self, request):
        return (
            not self._mutating
            and not self._awaiting_refresh
            and self._can_dispatch(request)
        )

    def _submit(self, request, payload):
        if payload is None or not self._can_submit(request):
            return
        generation = _generation(self._snapshot)
        self._mutating = True
        self._read_revision += 1
        self._render_controls(self._current_run())
        self._call_action(self._scope, request, payload, generation)

    @work(thread=True, group="factory-action", exit_on_error=False)
    def _call_action(self, scope, request, payload, generation):
        app = self.app
        outcome = "unavailable"
        try:
            client = _client()
            state_root = app.backend.box.state_root()
            if app.is_running and app.call_from_thread(self._can_dispatch, request):
                outcome = "unverified"
                try:
                    reply = client.call(
                        scope[0],
                        request[1],
                        payload,
                        state_root=state_root,
                        expected_generation=generation,
                    )
                    if isinstance(reply, dict):
                        outcome = "confirmed"
                except client.FactoryError as error:
                    outcome = getattr(error, "code", "unverified")
        except Exception:
            pass
        if app.is_running:
            app.call_from_thread(self._finish_action, scope, outcome)

    def _finish_action(self, scope, outcome):
        self._mutating = False
        if not self.is_attached:
            return
        if scope is self._scope:
            self._awaiting_refresh = True
            self.app._message(
                _ACTION_MESSAGES.get(
                    outcome,
                    "Factory action could not be confirmed. Check the queue before trying again.",
                )
            )
        self.refresh_snapshot()
