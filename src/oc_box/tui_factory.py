"""Factory runs and verified findings for an existing workspace service."""

from __future__ import annotations

from dataclasses import dataclass
import inspect
from fractions import Fraction
import re
import time

from textual import constants, work
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.geometry import NULL_OFFSET, Region, Spacing
from textual.layout import Layout, WidgetPlacement
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Input,
    Label,
    Select,
    Static,
    TabbedContent,
    TextArea,
    Collapsible,
)
from textual.widget import Widget

if __package__:
    from .factory_cli import _IMPLEMENTATION_REASONS, _RUN_REASONS, _SELF_REPORTED
    from .tui_backend import plain
    from .tui_sessions import _session_id
else:
    from factory_cli import _IMPLEMENTATION_REASONS, _RUN_REASONS, _SELF_REPORTED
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


def _valid_run_id(value):
    return isinstance(value, str) and re.fullmatch(r"F-[0-9a-f]{16}", value)


_IMPLEMENTATION_START = "start_implementation"
_FORMS = {
    "start_review": (
        "Start review",
        (("base", "Base reference"), ("head", "Head reference")),
    ),
    "configure_review": (
        "Save review models",
        (
            ("coder", "Implementation reviewer (provider/model#variant)"),
            ("reviewer", "Independent reviewer (provider/model#variant)"),
        ),
    ),
    _IMPLEMENTATION_START: ("Start Python implementation", ()),
}


_RUN_ACTIONS = ("cancel_run", "reconcile_run")
_CATALOG_REVIEW = "start_catalog_review"
_START_ACTIONS = ("start_review", "start_workflow", _CATALOG_REVIEW)
_IMPLEMENTATION = "python-implementation"
_IMPLEMENTATION_MODELS = ("implementer", "reviewer", "independent_reviewer")
_STAGE_IDS = {
    "diff-review": ("pin-diff", "coder", "reviewer", "collect-findings"),
    _IMPLEMENTATION: (
        "plan",
        "implement",
        "reviewer",
        "independent_reviewer",
        "test",
        "approve",
    ),
}
# Role names as the coordinator's stage lists show them.
_FINDINGS_ROLES = {
    "diff-review": {
        "coder": "Implementation reviewer",
        "reviewer": "Independent reviewer",
    },
    _IMPLEMENTATION: {
        "reviewer": "Correctness reviewer",
        "independent_reviewer": "Independent regression reviewer",
    },
}
_IMPLEMENTATION_FIELDS = (
    ("base", "Full Git commit ID", 64),
    ("path", "Repository-relative Python file (.py)", 200),
    ("image", "Trusted local image content ID (sha256:…)", 71),
    ("implementer", "Implementer (provider/model#variant)", 255),
    ("reviewer", "Correctness reviewer (provider/model#variant)", 255),
    (
        "independent_reviewer",
        "Independent regression reviewer (provider/model#variant)",
        255,
    ),
)
_GOAL_LIMIT = 1024
_CATALOG_CAPABILITY = "model_catalog"
_CATALOG_UNAVAILABLE = "The live model list is unavailable. Reopen Start to try again."
_OFFLINE = "Factory is offline for the selected workspace."
_STATUS_LOST = "Factory status is unavailable. Your input is kept; starting is disabled until status returns."
_STATUS_CLOSED = (
    "Factory form closed because status became unavailable. Nothing was sent."
)
_WORKSPACE_CHANGED = (
    "Factory form closed because the workspace changed. Nothing was sent."
)
_COORDINATOR_CHANGED = (
    "Factory form closed because the coordinator changed. Nothing was sent."
)
_NOT_OFFERED = (
    "Factory form closed because this action is no longer offered. Nothing was sent."
)
_ACTION_MESSAGES = {
    "confirmed": "Factory action acknowledged.",
    "busy": "The Factory queue is full.",
    "invalid": "Factory rejected the requested values.",
    "models-required": "Choose a provider/model for each Factory role first.",
    "implementation-models-required": "Choose a provider/model for implementation and each review role.",
    "models-changed": "The Factory models changed. Review the current choices before queuing again.",
    "not-cancellable": "This Factory run is no longer cancellable.",
    "not-reconcilable": "This Factory run has no pending outcome to verify.",
    "not-found": "This Factory run is no longer available.",
    "unavailable": "Factory is no longer available for this action.",
    "owner-gone": "A Factory coordinator still serves this workspace, but the window that started it is closed or not answering, so this is unavailable. See 'oc-box factory status'.",
    "request-conflict": "The start receipt did not match the approved review. Check the run list.",
    "receipt-expired": "The start receipt is no longer available. Check the run list before starting another review.",
    "receipt-capacity": "Factory has reached its start receipt limit. Check the run list.",
}


class _FactoryForm(ModalScreen):
    AUTO_FOCUS = ""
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

    def __init__(self, action, values, review_models=None, model_roles=()):
        super().__init__()
        self.form_action = action
        self.title, self.fields = _FORMS[action]
        self.values = values
        self.review_models = review_models
        self._expired = False
        self.model_roles = model_roles
        self.saved_models = {}
        # The panel binds what this form may submit, and the view it came from.
        self.request = self.scope = self.generation = None
        self.unavailable = ""

    def on_mount(self):
        # Scrolling to the focused field would push its label out of view.
        self.query_one(Input).focus(scroll_visible=False)
        # Status can be lost between opening the form and mounting it.
        if self.unavailable:
            self.set_unavailable(self.unavailable)

    def compose(self):
        with Vertical():
            if self.review_models is not None:
                yield Static(
                    f"Implementation reviewer: {self.review_models['coder']}\n"
                    f"Independent reviewer: {self.review_models['reviewer']}",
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

    def set_unavailable(self, reason):
        self.unavailable = reason
        for status in self.query("#factory-form-status"):
            status.update(reason)
        self.sync_submit()

    def sync_submit(self):
        incomplete = any(
            selection.assignments() is None
            for selection in self.query(_ModelSelection)
        )
        for button in self.query("#factory-form-submit"):
            button.disabled = bool(self.unavailable) or incomplete

    def on_button_pressed(self, event):
        event.stop()
        if self._expired:
            return
        if event.button.id == "factory-form-cancel":
            self.action_cancel()
        elif event.button.id == "factory-form-submit" and not self.unavailable:
            self.submit()

    def submit(self):
        values = {
            key: self.query_one(f"#factory-{key}", Input).value.strip()
            for key, _ in self.fields
        }
        if all(value and value.isprintable() for value in values.values()):
            if self.model_roles:
                models = self.query_one(_ModelSelection).assignments()
                if models is None:
                    return
                values.update(models, source="textual")
            elif self.review_models is not None:
                values.update(self.review_models, source="textual")
            self.dismiss(values)
        else:
            self.query_one("#factory-form-status", Static).update("Enter both values.")


def _implementation_form_error(values, goal):
    if __package__:
        from . import factory_client, factory_edit
    else:
        import factory_client
        import factory_edit

    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", values["base"]):
        return "Enter a full lowercase Git commit ID (40 or 64 hex characters)."
    if not factory_edit.valid_path(values["path"]):
        return (
            "Enter a normalized repository-relative Python path (up to 200 characters)."
        )
    if not factory_client.TEST_IMAGE.fullmatch(values["image"]):
        return "Enter the trusted local image content ID: sha256: and 64 lowercase hex characters."
    if not all(
        factory_client.MODEL.fullmatch(values[role]) for role in _IMPLEMENTATION_MODELS
    ):
        return "Choose a valid model for each role."
    if not factory_edit.valid_goal(goal):
        return "Enter a printable implementation goal of up to 1024 UTF-8 bytes."
    return ""


def _catalog_rows(result, workspace, generation, saved=()):
    if (
        not isinstance(result, dict)
        or result.get("workspace_id") != workspace
        or result.get("generation") != generation
    ):
        return []
    if __package__:
        from .factory_client import MODEL
    else:
        from factory_client import MODEL

    rows, variants = {}, {}
    for model in _records(result, "models"):
        ref = model.get("model")
        if isinstance(ref, str) and "#" not in ref and MODEL.fullmatch(ref):
            name = _field(model, "label", ref)
            rows.setdefault(ref, ref if name == ref else f"{name} · {ref}")
            if isinstance(listed := model.get("variants"), list):
                variants.setdefault(ref, listed)
    for ref in saved:
        base, separator, variant = ref.partition("#")
        if separator and variant in variants.get(base, ()) and MODEL.fullmatch(ref):
            rows[ref] = f"{rows[base]} #{variant}"
    return [(label, ref) for ref, label in rows.items()]


class _ModelSelection(Vertical):
    DEFAULT_CSS = """
    _ModelSelection { height: auto; }
    _ModelSelection Static { height: auto; }
    """

    def __init__(self, roles):
        super().__init__()
        self.roles = roles
        self._refs = frozenset()

    def compose(self):
        yield Static(
            "Loading enabled models…", id="factory-catalog-status", markup=False
        )
        yield Label("Default model for all roles")
        yield Select(
            (), disabled=True, prompt="Choose a model", id="factory-model-default"
        )
        names = _FINDINGS_ROLES[
            _IMPLEMENTATION if "implementer" in self.roles else "diff-review"
        ]
        for role in self.roles:
            yield Label(f"{names.get(role, 'Implementer')} override (optional)")
            yield Select(
                (), disabled=True, prompt="Use default", id=f"factory-model-{role}"
            )

    @property
    def loaded(self):
        return bool(self._refs)

    def loading(self):
        self.query_one("#factory-catalog-status", Static).update(
            "Loading enabled models…"
        )

    def show_catalog(self, rows, saved):
        status = self.query_one("#factory-catalog-status", Static)
        if not rows:
            status.update(_CATALOG_UNAVAILABLE)
            return
        self._refs = frozenset(ref for _, ref in rows)
        options = [(Content(label), ref) for label, ref in rows]
        for select in self.query(Select):
            select.set_options(options)
            select.disabled = False
        if any(saved.values()):
            status.update(self._preselect(saved))
        else:
            status.update("Choose a default model. Override any role if needed.")

    def _preselect(self, saved):
        """Select the saved models that are listed; never substitute another."""
        listed = {role: model for role, model in saved.items() if model in self._refs}
        complete = listed.keys() == set(self.roles)
        if complete:
            default = listed[self.roles[0]]
            self.query_one("#factory-model-default", Select).value = default
            listed = {
                role: model for role, model in listed.items() if model != default
            }
        for role, model in listed.items():
            self.query_one(f"#factory-model-{role}", Select).value = model
        if complete:
            return "Saved review models selected. Change them for this run if needed."
        return "A saved review model is not in the live list. Choose a default model to fill that role."

    def assignments(self):
        default = self.query_one("#factory-model-default", Select).value
        if default not in self._refs:
            return None
        models = {
            role: self.query_one(f"#factory-model-{role}", Select).value
            for role in self.roles
        }
        if any(
            value is not Select.NULL and value not in self._refs
            for value in models.values()
        ):
            return None
        return {
            role: default if value is Select.NULL else value
            for role, value in models.items()
        }

    def on_select_changed(self):
        self.screen.sync_submit()


class _CatalogReviewForm(_FactoryForm):
    DEFAULT_CSS = """
    _CatalogReviewForm VerticalScroll { height: 55vh; }
    """

    def __init__(self, saved_models):
        super().__init__("start_review", {}, model_roles=("coder", "reviewer"))
        self.saved_models = saved_models

    def compose(self):
        with Vertical():
            yield Label(self.title)
            with VerticalScroll():
                for key, label in self.fields:
                    yield Label(label)
                    yield Input(max_length=512, id=f"factory-{key}")
                yield _ModelSelection(self.model_roles)
            yield Static("", id="factory-form-status", markup=False)
            with Horizontal():
                yield Button(
                    self.title,
                    id="factory-form-submit",
                    variant="primary",
                    disabled=True,
                )
                yield Button("Cancel", id="factory-form-cancel")


class _ImplementationGoal(TextArea):
    PRIVATE_INPUT = True

    def _replace_via_keyboard(self, insert, start, end):
        if len(insert) > _GOAL_LIMIT:
            return None
        try:
            selected = self.document.get_text_range(*sorted((start, end)))
            size = (
                len(self.text.encode("utf-8"))
                - len(selected.encode("utf-8"))
                + len(insert.encode("utf-8"))
            )
        except UnicodeError:
            return None
        if size <= _GOAL_LIMIT:
            return super()._replace_via_keyboard(insert, start, end)
        return None


class _ImplementationForm(_FactoryForm):
    DEFAULT_CSS = """
    #factory-implementation-fields { height: 55vh; }
    #factory-implementation-goal { height: 4; }
    """

    def __init__(self, *, catalog=False):
        super().__init__(
            _IMPLEMENTATION_START,
            {},
            model_roles=_IMPLEMENTATION_MODELS if catalog else (),
        )
        self.input_fields = tuple(
            field
            for field in _IMPLEMENTATION_FIELDS
            if field[0] not in self.model_roles
        )

    def compose(self):
        with Vertical():
            yield Label(self.title)
            with VerticalScroll(id="factory-implementation-fields"):
                for key, label, limit in self.input_fields:
                    yield Label(label)
                    yield Input(max_length=limit, id=f"factory-implementation-{key}")
                if self.model_roles:
                    yield _ModelSelection(self.model_roles)
                yield Label("Implementation goal (up to 1024 UTF-8 bytes)")
                yield _ImplementationGoal(id="factory-implementation-goal")
            yield Static("", id="factory-form-status", markup=False)
            with Horizontal():
                yield Button(
                    "Start implementation",
                    id="factory-form-submit",
                    variant="primary",
                    disabled=bool(self.model_roles),
                )
                yield Button("Cancel", id="factory-form-cancel")

    def _clear_goal(self):
        for goal in self.query(_ImplementationGoal):
            goal.load_text("")
        self.clear_selection()

    def action_cancel(self):
        self._clear_goal()
        super().action_cancel()

    def expire(self):
        self._clear_goal()
        super().expire()

    def submit(self):
        values = {
            key: self.query_one(f"#factory-implementation-{key}", Input).value.strip()
            for key, _, _ in self.input_fields
        }
        if self.model_roles:
            models = self.query_one(_ModelSelection).assignments()
            if models is None:
                return
            values.update(models)
        goal = self.query_one(_ImplementationGoal).text
        error = _implementation_form_error(values, goal)
        if error:
            self.query_one("#factory-form-status", Static).update(error)
            return
        self._clear_goal()
        self.dismiss({**values, "goal": goal})


class _WrapLayout(Layout):
    """Natural-width children from the left, continuing on a new row when full."""

    name = "factory-wrap"

    def arrange(self, parent, children, size, greedy=True):
        parent.pre_layout(self)
        viewport = parent.app.viewport_size
        placements = []
        x = y = row = 0
        for child in children:
            box = child._get_box_model(
                size,
                viewport,
                Fraction(size.width),
                Fraction(size.height),
                greedy=greedy,
            )
            width, height, margin = int(box.width), int(box.height), box.margin
            if x and x + width > size.width:
                x, y, row = 0, y + row, 0
            region = Region(x, y + margin.top, width, height)
            placements.append(
                WidgetPlacement(
                    region, NULL_OFFSET, margin, child, 0, False, False, False
                )
            )
            x += width + margin.right
            row = max(row, margin.top + height + margin.bottom)
        return placements


def _wrap_supported():
    """Whether this Textual release still has the internals wrapping relies on."""
    try:
        inspect.signature(Widget._get_box_model).bind(
            None, None, None, None, None, greedy=True
        )
        WidgetPlacement(Region(), NULL_OFFSET, Spacing(), None, 0, False, False, False)
    except (AttributeError, TypeError):
        return False
    return True


_CAN_WRAP = _wrap_supported()


class _WrapRow(Widget):
    DEFAULT_CSS = "_WrapRow { height: auto; }"

    @property
    def layout(self):
        # Without wrapping, stack the buttons so none is lost off screen.
        return _WrapLayout() if _CAN_WRAP else super().layout


class _FactoryAction(Button):
    request = None

    def post_message(self, message):
        if isinstance(message, Button.Pressed):
            # Bind to the visible workspace and run before the event queues.
            message.factory_request = self.request
        return super().post_message(message)


@dataclass(frozen=True)
class _ReviewStart:
    request_key: str
    base: str
    head: str
    coder: str
    reviewer: str

    def send(self, client, workspace, *, generation, state_root):
        return client.start_review_workflow(
            workspace,
            base=self.base,
            head=self.head,
            coder=self.coder,
            reviewer=self.reviewer,
            source="textual",
            request_key=self.request_key,
            expected_generation=generation,
            state_root=state_root,
        )


@dataclass(frozen=True)
class _FindingRequest:
    ready: object
    run_id: str
    role: str
    label: str
    session_id: str
    model: str

    def matches(self, finding):
        return (
            isinstance(finding, dict)
            and finding.get("run_id") == self.run_id
            and finding.get("role") == self.role
            and finding.get("session_id") == self.session_id
            and finding.get("model") == self.model
            and isinstance(finding.get("text"), str)
            and bool(finding["text"].strip())
            and isinstance(finding.get("truncated"), bool)
        )


class _FactoryFindings(ModalScreen):
    AUTO_FOCUS = "#factory-findings-scroll"
    DEFAULT_CSS = """
    _FactoryFindings { align: center middle; }
    _FactoryFindings > Vertical {
        width: 96; max-width: 95%; height: 85%; max-height: 40;
        padding: 0 1; border: round $primary; background: $surface;
    }
    #factory-findings-scroll { height: 1fr; }
    """
    BINDINGS = [("escape", "close", "Close")]

    def __init__(self, request):
        super().__init__()
        self.request = request
        self.expired = False

    def compose(self):
        with Vertical():
            yield Label(f"{self.request.label} findings · {self.request.run_id}")
            with VerticalScroll(id="factory-findings-scroll"):
                yield Static(
                    "Loading verified findings…",
                    id="factory-findings-text",
                    markup=False,
                )
            yield Button("Close", id="factory-findings-close")

    def show_findings(self, finding):
        message = "Verified findings are unavailable for this step."
        if self.request.matches(finding):
            text = "".join(
                char if char in "\n\t" or char.isprintable() else " "
                for char in finding["text"]
            )
            note = "\n\nPreview truncated." if finding["truncated"] else ""
            message = (
                f"Model: {plain(self.request.model, 256)}\n"
                f"Native session: {self.request.session_id}\n"
                "From this workspace's project directory:\n"
                f"oc-box web --read-only --session {self.request.session_id}{note}\n\n{text}"
            )
        self.query_one("#factory-findings-text", Static).update(message)

    def expire(self):
        if self.expired:
            return
        self.expired = True
        for content in self.query("#factory-findings-text"):
            content.update("")
        self.clear_selection()
        if self.is_active:
            self.dismiss()
        else:
            self.display = False

    def on_screen_resume(self):
        if self.expired:
            self.dismiss()

    def action_close(self):
        self.expire()

    def on_button_pressed(self, event):
        event.stop()
        self.action_close()


class FactoryPanel(Vertical, can_focus=True):
    DEFAULT_CSS = """
    FactoryPanel { height: auto; }
    FactoryPanel Static { height: auto; }
    #factory-summary { color: $text-muted; }
    #factory-workflows, #factory-run-details { padding: 0 1; }
    #factory-details-scroll { height: auto; max-height: 45vh; }
    #factory-details-scroll:focus { background: $surface; }
    #factory-runs { height: 9; margin: 0 0 1 0; }
    #factory-actions Button, #factory-findings Button { width: auto; margin-right: 1; }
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
        self._started_run = None
        self._details_target = None
        self._folded = True  # the section's state as last set by this panel
        # A receipt is specific to one registration. Keep it through service
        # replacement or navigation in this dashboard, never in user files.
        self._pending_reviews = {}

    def compose(self):
        yield Static(_OFFLINE, id="factory-summary", markup=False)
        yield Static("", id="factory-workflows", markup=False)
        with _WrapRow(id="factory-actions"):
            for action, label in (
                ("start_review", "Start review"),
                ("verify_review", "Verify start"),
                (_IMPLEMENTATION_START, _FORMS[_IMPLEMENTATION_START][0]),
                ("configure_review", "Review models"),
                ("pause_queue", "Pause queue"),
                ("resume_queue", "Resume queue"),
                ("cancel_run", "Cancel run"),
                ("reconcile_run", "Reconcile run"),
            ):
                button = _FactoryAction(label, id=f"factory-{action}", disabled=True)
                button.display = False
                yield button
        yield Static("", id="factory-start-status", markup=False)
        yield DataTable(id="factory-runs", cursor_type="row", zebra_stripes=True)
        with _WrapRow(id="factory-findings"):
            for role in ("coder", "reviewer", "independent_reviewer"):
                yield _FactoryAction("Findings", id=f"factory-findings-{role}")
        with VerticalScroll(id="factory-details-scroll"):
            yield Static("", id="factory-run-details", markup=False)

    def on_mount(self):
        self.query_one(DataTable).add_columns("Run", "State", "Workflow")
        for selector in (
            "#factory-workflows",
            "#factory-actions",
            "#factory-start-status",
            "#factory-runs",
            "#factory-findings",
            "#factory-details-scroll",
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
        # An unreadable container is not a changed one, so its forms can wait.
        unreadable = item is not None and item.get("state") == "unavailable"
        for screen in self._forms():
            if (
                item is None
                or item["workspace_id"] != screen.scope[0]
                or not (unreadable or scope == screen.scope)
            ):
                self._close_form(screen, _WORKSPACE_CHANGED)
        if scope == self._scope:
            return
        self._scope = scope
        self._awaiting_refresh = False
        self._apply_snapshot(None)
        # Not the previous workspace's reason.
        self.app._update_text("#factory-summary", _OFFLINE)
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
        offline = _OFFLINE
        try:
            client = _client()
            state_root = app.backend.box.state_root()
            snapshot = client.snapshot(scope[0], state_root=state_root)
            if snapshot is None:
                why = client.why_unavailable(scope[0], state_root=state_root)
                if why.code == "owner-gone":
                    offline = str(why)
        except Exception:
            # Optional client unavailable or state could not be verified.
            snapshot = None
        if app.is_running:
            app.call_from_thread(
                self._finish_read, scope, revision, snapshot, offline
            )

    def _finish_read(self, scope, revision, snapshot, offline):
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
        if snapshot is None:  # the reason can change while there is no view
            self.app._update_text("#factory-summary", offline)
        # Auto refresh can be off; a waiting form still needs a later read.
        if not self.app._monitoring_settings["auto_refresh"] and any(
            screen.unavailable for screen in self._forms()
        ):
            self.set_timer(
                self.app._monitoring_settings["interval"], self.refresh_snapshot
            )
        if self._started_run is not None:
            run_id, workflow = self._started_run
            started = self._runs.get(run_id)
            if started is not None:
                self._started_run = None
                if started.get("workflow") == workflow:
                    table = self.query_one(DataTable)
                    table.move_cursor(row=table.get_row_index(run_id))
                    self._render_run()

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
            self._retire_view(lost=snapshot is None)
        self._snapshot = snapshot
        if snapshot is not None and not replaced:
            self._review_forms()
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
            if flow.get("id") == _IMPLEMENTATION:
                if self._v1(flow.get("version")):
                    workflows.append(
                        "Python implementation · Models chosen per run"
                    )
                continue
            if flow.get("id") == "diff-review" and self._has_capability(
                _CATALOG_CAPABILITY
            ):
                workflows.append("Diff review · Models chosen per run")
                continue
            models = flow.get("models")
            if isinstance(models, dict):
                workflows.append(
                    f"{_field(flow, 'label', 'Review')}"
                    f" · Implementation reviewer: {_field(models, 'coder')}"
                    f" · Independent reviewer: {_field(models, 'reviewer')}"
                )
        self.app._update_text("#factory-workflows", "\n".join(workflows))
        self.query_one("#factory-workflows").display = bool(workflows)
        self.query_one("#factory-details-scroll").display = snapshot is not None
        self.query_one("#factory-run-details").display = snapshot is not None
        self._render_run()
        self._sync_section()

    def _sync_section(self):
        """Fold these workflows away only while the orchestrator is offered.

        A coordinator without it leaves them as the tab's only controls. After the
        user folds or unfolds the section themselves, it is left alone.
        """
        if self._snapshot is None:
            return
        section = next(
            (node for node in self.ancestors if isinstance(node, Collapsible)), None
        )
        if section is None or section.collapsed != self._folded:
            return
        capabilities = self._snapshot.get("capabilities")
        self._folded = isinstance(capabilities, list) and "orchestrate" in capabilities
        section.collapsed = self._folded

    def _forms(self):
        return [
            screen
            for screen in self.app.screen_stack
            if isinstance(screen, _FactoryForm) and not screen._expired
        ]

    def _close_form(self, screen, reason):
        screen.expire()
        self.app._message(reason)
        self.app.notify(reason, severity="warning", markup=False)

    def _retire_view(self, *, lost):
        self._started_run = None
        focused = self.screen.focused
        if focused is not None and self in focused.ancestors and self._pane_active():
            self.screen.set_focus(self)
        if any(self in widget.ancestors for widget in self.screen.selections):
            self.screen.clear_selection()
        for screen in self._forms():
            if not lost:
                self._close_form(screen, _COORDINATOR_CHANGED)
            elif screen.form_action == "configure_review":
                self._close_form(screen, _STATUS_CLOSED)
            else:
                # One failed read must not discard what the user typed.
                screen.set_unavailable(_STATUS_LOST)

    def _review_forms(self):
        """Close forms this view no longer backs and resume those still waiting."""
        generation = _generation(self._snapshot)
        for screen in self._forms():
            _, action, target = screen.request
            if screen.generation != generation:
                self._close_form(screen, _COORDINATOR_CHANGED)
            elif not self._supports(action) or (
                action == _IMPLEMENTATION_START
                and self._has_capability(_CATALOG_CAPABILITY) != target
            ):
                self._close_form(screen, _NOT_OFFERED)
            elif screen.unavailable:
                screen.request = (self._ready, action, target)
                screen.set_unavailable("")
                for selection in screen.query(_ModelSelection):
                    if not selection.loaded:
                        selection.loading()
                        self._read_catalog(screen, self._scope, self._ready, generation)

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
            workflow = run.get("workflow")
            proposal = workflow == "patch-proposal"
            implementation = workflow == _IMPLEMENTATION
            if (proposal or implementation) and run.get("base"):
                heading += f" · Base: {_field(run, 'base')}"
            elif run.get("base") and run.get("head"):
                heading += f" · {_field(run, 'base')} → {_field(run, 'head')}"
            lines = [heading]
            if run.get("cancel_requested") is True:
                lines.append("Cancellation requested.")
            if proposal or implementation:
                lines.extend(self._proposal_details(run, implementation=implementation))
                if implementation and (
                    reason := _IMPLEMENTATION_REASONS.get(_field(run, "reason", ""))
                ):
                    lines.append(reason)
            elif reason := _RUN_REASONS.get(_field(run, "reason", "")):
                lines.append(reason)
            steps = _records(run, "steps")
            stages = None
            if (
                isinstance(workflow, str)
                and workflow in _STAGE_IDS
                and "workflow_version" in run
            ):
                stages = self._stage_details(run, steps, workflow)
                if stages is None:
                    lines.append("Versioned workflow stages unavailable.")
            if stages is not None:
                lines.extend(stages)
            else:
                for step in steps:
                    lines.append(
                        f"{_field(step, 'label', _field(step, 'id', 'Stage'))} · "
                        f"{_field(step, 'model')} · {_field(step, 'state')}"
                    )
                    lines.extend(self._step_context(step))
        self.app._update_text("#factory-run-details", "\n".join(lines))
        target = (self._ready, run["id"]) if run is not None else None
        if target != self._details_target:
            self._details_target = target
            self.query_one("#factory-details-scroll", VerticalScroll).scroll_home(
                animate=False, immediate=True
            )
        self._render_controls(run)
        self._render_findings(run)

    @staticmethod
    def _step_context(step):
        lines = []
        if activity := _field(step, "activity", ""):
            lines.append(f"  {activity}")
        session = step.get("session_id")
        if _session_id(session) and len(session) <= 203:
            lines.append(f"  Session: {session}")
        return lines

    @staticmethod
    def _v1(version):
        return type(version) is int and version == 1

    def _workflow_stages(self, run, workflow):
        version = run.get("workflow_version")
        stages = _records(run, "stages")
        if (
            not self._v1(version)
            or tuple(stage.get("id") for stage in stages) != _STAGE_IDS[workflow]
        ):
            return None
        return stages

    def _stage_details(self, run, steps, workflow):
        stages = self._workflow_stages(run, workflow)
        if stages is None:
            return None
        labels = {stage["id"]: _field(stage, "label", stage["id"]) for stage in stages}
        roles = {
            step["id"]: step
            for step in steps
            if isinstance(step.get("id"), str) and step["id"] in labels
        }
        name = "Implementation" if workflow == _IMPLEMENTATION else "Review"
        lines = [f"{name} stages · workflow v{run['workflow_version']}"]
        for stage in stages:
            stage_id = stage["id"]
            line = f"{labels[stage_id]} · {_field(stage, 'state', 'Unknown').replace('_', ' ').capitalize()}"
            step = roles.get(stage_id)
            if step is not None:
                line += f" · {_field(step, 'model')}"
            outcome = stage.get("outcome")
            if outcome in (
                "accepted",
                "changes_requested",
                "passed",
                "failed",
                "unverified",
                "cancelled",
            ):
                line += f" · {outcome.replace('_', ' ').capitalize()}"
            lines.append(line)
            dependencies = stage.get("depends_on")
            if not isinstance(dependencies, list) or not all(
                isinstance(key, str) and key in labels for key in dependencies
            ):
                lines.append("  Dependencies unavailable")
            elif dependencies:
                lines.append(
                    "  Depends on: " + ", ".join(labels[key] for key in dependencies)
                )
            if step is not None:
                lines.extend(self._step_context(step))
        return lines

    def _proposal_details(self, run, *, implementation=False):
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
        if not _valid_run_id(run_id):
            return lines
        state = run.get("state")
        if state == "uncertain":
            lines.append(
                f"To retire the record from the host: oc-box factory retire-edit {run_id}"
            )
        if implementation:
            if (
                digest
                and image
                and result == "passed"
                and run.get("patch_available") is True
            ):
                lines.extend(self._implementation_host_actions(run, digest))
            return lines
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
                lines.append(f"{_SELF_REPORTED}.")
                lines.append(
                    f"After review: oc-box factory approve-edit {run_id} --digest {digest}"
                )
        return lines

    def _implementation_host_actions(self, run, digest):
        stages = self._workflow_stages(run, _IMPLEMENTATION)
        state = run.get("state")
        if (
            stages is None
            or state not in ("awaiting_approval", "approved")
            or not all(stage.get("state") == "complete" for stage in stages[:-1])
        ):
            return []
        outcomes = {stage["id"]: stage.get("outcome") for stage in stages}
        if (
            outcomes["reviewer"] != "accepted"
            or outcomes["independent_reviewer"] != "accepted"
            or outcomes["test"] != "passed"
        ):
            return []
        run_id = run["id"]
        lines = [
            "From the project directory on the host:",
            f"  oc-box factory inspect-edit {run_id}",
        ]
        if (
            state == "awaiting_approval"
            and stages[-1].get("state") == "awaiting_approval"
        ):
            lines.extend(
                [
                    f"{_SELF_REPORTED}.",
                    "After inspecting and matching the displayed digest:",
                    f"  oc-box factory approve-edit {run_id} --digest {digest}",
                ]
            )
        return lines

    def _has_capability(self, action):
        if self._ready is None or self.app.demo or _generation(self._snapshot) is None:
            return False
        capabilities = self._snapshot.get("capabilities")
        return isinstance(capabilities, list) and action in capabilities

    def _supports(self, action):
        if self.app.read_only:
            return False
        if action == _IMPLEMENTATION_START:
            return self._has_capability("start_workflow") and any(
                flow.get("id") == _IMPLEMENTATION and self._v1(flow.get("version"))
                for flow in _records(self._snapshot or {}, "workflows")
            )
        if action == "verify_review":
            return self._pending_review() is not None and self._has_capability(
                "start_workflow"
            )
        if action == _CATALOG_REVIEW:
            return self._has_capability("start_workflow") and self._has_capability(
                _CATALOG_CAPABILITY
            )
        if action == "start_workflow" and self._has_capability(_CATALOG_CAPABILITY):
            return False
        if action == "start_review" and self._has_capability("start_workflow"):
            return False
        if not self._has_capability(action):
            return False
        if action == "pause_queue":
            return self._snapshot.get("paused") is False
        if action == "resume_queue":
            return self._snapshot.get("paused") is True
        return True

    def _pending_review(self):
        return self._pending_reviews.get(self._scope[0]) if self._scope else None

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
                or (
                    run.get("workflow") == _IMPLEMENTATION
                    and run.get("state") == "awaiting_approval"
                )
            ) and run.get("cancel_requested") is not True
        return (
            run.get("workflow") not in ("patch-proposal", _IMPLEMENTATION)
            and run.get("state") == "uncertain"
            and any(
                step.get("state") in ("submitting", "running", "uncertain")
                for step in _records(run, "steps")
            )
        )

    def _render_controls(self, run):
        actions = self.query_one("#factory-actions")
        pending = self._pending_review()
        visible = False
        for button in actions.query(_FactoryAction):
            action = button.id.removeprefix("factory-")
            if action == "start_review" and self._has_capability(_CATALOG_CAPABILITY):
                action = _CATALOG_REVIEW
            elif action == "start_review" and self._has_capability("start_workflow"):
                action = "start_workflow"
            offered = self._supports(action) and not (
                action == "reconcile_run"
                and run is not None
                and run.get("workflow") in ("patch-proposal", _IMPLEMENTATION)
            )
            target = run["id"] if action in _RUN_ACTIONS and run else None
            if action == _IMPLEMENTATION_START:
                target = self._has_capability(_CATALOG_CAPABILITY)
            elif action == "verify_review":
                target = pending
            button.request = (self._ready, action, target) if offered else None
            disabled = (
                not offered
                or self._mutating
                or self._awaiting_refresh
                or (
                    action in _START_ACTIONS
                    and (
                        pending is not None
                        or (
                            action != _CATALOG_REVIEW
                            and not all(self._review_models().values())
                        )
                    )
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
        status = ""
        if pending is not None and self._snapshot is not None:
            if self._supports("verify_review"):
                if pending.request_key.partition(".")[0] == _generation(self._snapshot):
                    status = (
                        "Review start unconfirmed. Verify start checks the receipt "
                        "or finishes the original submission if it did not arrive."
                    )
                else:
                    status = (
                        "Review start unconfirmed. The coordinator changed; "
                        "Verify start can only look up the retained receipt."
                    )
            else:
                status = (
                    "Review start unconfirmed. Receipt verification is unavailable."
                )
        self.app._update_text("#factory-start-status", status)
        self.query_one("#factory-start-status").display = bool(status)

    def _pane_active(self):
        return self.app.query_one("#content", TabbedContent).active == "factory"

    def _workspace_current(self):
        app = self.app
        return (
            self._scope is not None
            and self._scope[0] == app.selected
            and app.query_one("#workspace-picker", Select).value == app.selected
        )

    def _view_current(self, ready):
        app = self.app
        return (
            self.is_attached
            and not app._clipboard_private()
            and not app._maintenance_busy
            and self._pane_active()
            and ready is self._ready
            and self._workspace_current()
        )

    def _can_dispatch(self, request):
        ready, action, target = request
        if not (
            self._view_current(ready)
            and self.app.screen is self.screen
            and self._supports(action)
        ):
            return False
        if action in _START_ACTIONS:
            return self._pending_review() is None
        if action == _IMPLEMENTATION_START:
            return self._has_capability(_CATALOG_CAPABILITY) == target
        if action == "verify_review":
            return target is self._pending_review()
        if action in _RUN_ACTIONS:
            run = self._current_run()
            return (
                run is not None
                and run["id"] == target
                and self._run_supports(action, run)
            )
        return True

    def _finding_request(self, run, role):
        if (
            not self._has_capability("finding_target")
            or run is None
            or not _valid_run_id(run.get("id"))
        ):
            return None
        workflow = run.get("workflow")
        if not isinstance(workflow, str) or role not in _FINDINGS_ROLES.get(
            workflow, {}
        ):
            return None
        if workflow == _IMPLEMENTATION and not self._v1(run.get("workflow_version")):
            return None
        steps = [step for step in _records(run, "steps") if step.get("id") == role]
        if len(steps) != 1 or steps[0].get("state") != "complete":
            return None
        session_id, model = steps[0].get("session_id"), steps[0].get("model")
        if (
            _session_id(session_id)
            and len(session_id) <= 203
            and isinstance(model, str)
            and model
        ):
            return _FindingRequest(
                self._ready,
                run["id"],
                role,
                _FINDINGS_ROLES[workflow][role],
                session_id,
                model,
            )
        return None

    def _render_findings(self, run):
        actions = self.query_one("#factory-findings")
        requests = {}
        for button in actions.query(_FactoryAction):
            role = button.id.removeprefix("factory-findings-")
            request = self._finding_request(run, role)
            requests[role] = request
            if (
                request is None
                and self.screen.focused is button
                and self._pane_active()
            ):
                table = self.query_one(DataTable)
                self.screen.set_focus(table if table.display else self)
            button.request = request
            button.display = request is not None
            if request is not None:
                button.label = f"{request.label} findings"
        actions.display = any(requests.values())
        for screen in self.app.screen_stack:
            if isinstance(screen, _FactoryFindings) and (
                screen.request != requests[screen.request.role]
            ):
                screen.expire()

    def _can_show_findings(self, request):
        return (
            self._view_current(request.ready)
            and self._finding_request(self._current_run(), request.role) == request
        )

    def _can_update_findings(self, screen):
        return (
            screen.is_attached
            and not screen.expired
            and screen in self.app.screen_stack
            and self._can_show_findings(screen.request)
        )

    async def on_button_pressed(self, event):
        if not isinstance(event.button, _FactoryAction):
            return
        event.stop()
        request = getattr(event, "factory_request", None)
        if isinstance(request, _FindingRequest):
            if self.app.screen is self.screen and self._can_show_findings(request):
                screen = _FactoryFindings(request)
                scope, generation = self._scope, _generation(self._snapshot)
                await self.app.push_screen(screen)
                self._read_findings(screen, scope, generation)
            return
        if request is None or not self._can_submit(request):
            return
        _, action, target = request
        form = "start_review" if action in _START_ACTIONS else action
        if action == _IMPLEMENTATION_START:
            # Framework input events are visible to Textual developer logging.
            if constants.LOG_FILE or constants.DEBUG or self.app.devtools is not None:
                self.app._message(
                    "Python implementation input is unavailable while Textual developer logging is enabled."
                )
                return
            screen = _ImplementationForm(catalog=bool(target))
        elif action == _CATALOG_REVIEW:
            screen = _CatalogReviewForm(self._review_models())
        elif form in _FORMS:
            models = self._review_models()
            if form == "start_review" and not all(models.values()):
                return
            screen = _FactoryForm(
                form,
                models if form == "configure_review" else {},
                review_models=models if form == "start_review" else None,
            )
        else:
            self._submit(request, {"run_id": target} if action in _RUN_ACTIONS else {})
            return
        screen.request = request
        screen.scope, screen.generation = self._scope, _generation(self._snapshot)
        await self.app.push_screen(
            screen, lambda payload: self._submit(screen.request, payload)
        )
        if screen.model_roles:
            self._read_catalog(screen, screen.scope, request[0], screen.generation)

    def _can_update_catalog(self, screen, scope, ready, generation):
        app = self.app
        action = (
            _CATALOG_REVIEW
            if screen.form_action == "start_review"
            else _IMPLEMENTATION_START
        )
        return (
            self.is_attached
            and screen.is_attached
            and not screen._expired
            and screen in app.screen_stack
            and self._pane_active()
            and self._workspace_current()
            and self._scope is scope
            and self._ready is ready
            and _generation(self._snapshot) == generation
            and self._has_capability(_CATALOG_CAPABILITY)
            and self._supports(action)
        )

    @work(
        thread=True,
        group="factory-catalog",
        exit_on_error=False,
        description="Read Factory model catalog",
    )
    def _read_catalog(self, screen, scope, ready, generation):
        app = self.app
        binding = (screen, scope, ready, generation)
        if not app.is_running or not app.call_from_thread(
            self._can_update_catalog, *binding
        ):
            return
        rows = []
        try:
            box = app.backend.box
            path, data = box.find_workspace(workspace_id=scope[0])
            if (
                path is not None
                and isinstance(data, dict)
                and data.get("id") == scope[0]
                and app.is_running
                and app.call_from_thread(self._can_update_catalog, *binding)
            ):
                result = _client().read_models(
                    box, path, data, expected_generation=generation
                )
                saved = screen.saved_models.values()
                rows = _catalog_rows(result, scope[0], generation, saved)
        except Exception:
            pass
        if app.is_running:
            app.call_from_thread(self._finish_catalog, binding, rows)

    def _finish_catalog(self, binding, rows):
        if self._can_update_catalog(*binding):
            screen = binding[0]
            screen.query_one(_ModelSelection).show_catalog(rows, screen.saved_models)

    @work(thread=True, group="factory-findings", exit_on_error=False)
    def _read_findings(self, screen, scope, generation):
        app = self.app
        if not app.is_running or not app.call_from_thread(
            self._can_update_findings, screen
        ):
            return
        finding = None
        try:
            box = app.backend.box
            path, data = box.find_workspace(workspace_id=scope[0])
            if (
                path is not None
                and isinstance(data, dict)
                and data.get("id") == scope[0]
                and app.is_running
                and app.call_from_thread(self._can_update_findings, screen)
            ):
                finding = _client().read_findings(
                    box,
                    path,
                    data,
                    screen.request.run_id,
                    screen.request.role,
                    expected_generation=generation,
                )
        except Exception:
            # Registry or native verification failed; never show raw errors.
            pass
        if app.is_running:
            app.call_from_thread(self._finish_findings, screen, finding)

    def _finish_findings(self, screen, finding):
        if self._can_update_findings(screen):
            screen.show_findings(finding)

    def _can_submit(self, request):
        return (
            not self._mutating
            and not self._awaiting_refresh
            and self._can_dispatch(request)
        )

    def _submit(self, request, payload):
        if payload is None:
            return
        if not self._can_submit(request):
            payload.pop("goal", None)
            return
        generation = _generation(self._snapshot)
        self._started_run = None
        self._mutating = True
        self._read_revision += 1
        self._render_controls(self._current_run())
        self._call_action(self._scope, request, payload, generation)

    @work(
        thread=True,
        group="factory-action",
        exit_on_error=False,
        description="Factory action",
    )
    def _call_action(self, scope, request, payload, generation):
        app = self.app
        ready, action, target = request
        outcome = "unavailable"
        run_id = None
        approval = target if action == "verify_review" else None
        try:
            client = _client()
            state_root = app.backend.box.state_root()
            if app.is_running and app.call_from_thread(self._can_dispatch, request):
                try:
                    if action in ("start_workflow", _CATALOG_REVIEW):
                        approval = _ReviewStart(
                            client.new_review_request_key(generation),
                            payload["base"],
                            payload["head"],
                            payload["coder"],
                            payload["reviewer"],
                        )
                    outcome = "unverified"
                    if approval is not None:
                        reply = approval.send(
                            client,
                            scope[0],
                            generation=generation,
                            state_root=state_root,
                        )
                    elif action == _IMPLEMENTATION_START:
                        reply = client.start_implementation_workflow(
                            scope[0],
                            **payload,
                            source="textual",
                            request_key=client.new_review_request_key(generation),
                            expected_generation=generation,
                            state_root=state_root,
                        )
                    else:
                        reply = client.call(
                            scope[0],
                            action,
                            payload,
                            state_root=state_root,
                            expected_generation=generation,
                        )
                    if isinstance(reply, dict):
                        if action in _START_ACTIONS or action in (
                            "verify_review",
                            _IMPLEMENTATION_START,
                        ):
                            candidate = reply.get("run_id")
                            if _valid_run_id(candidate):
                                run_id = candidate
                                outcome = "confirmed"
                        else:
                            outcome = "confirmed"
                except client.FactoryError as error:
                    outcome = getattr(error, "code", "unverified")
        except Exception:
            pass
        finally:
            if action == _IMPLEMENTATION_START:
                payload.pop("goal", None)
        if app.is_running:
            app.call_from_thread(
                self._finish_action, scope, ready, action, approval, outcome, run_id
            )

    def _finish_action(self, scope, ready, action, approval, outcome, run_id):
        self._mutating = False
        if not self.is_attached:
            return
        same_view = scope is self._scope and ready is self._ready
        current = same_view and self._workspace_current()
        if approval is not None:
            if outcome in ("unverified", "storage") or (
                not current and outcome == "confirmed"
            ):
                self._pending_reviews[scope[0]] = approval
            elif action == "verify_review" and outcome not in (
                "unavailable",
                "owner-gone",
            ):
                self._pending_reviews.pop(scope[0], None)
        if same_view:
            self._awaiting_refresh = True
        if current:
            implementation = action == _IMPLEMENTATION_START
            workflow = _IMPLEMENTATION if implementation else "diff-review"
            self._started_run = (run_id, workflow) if run_id is not None else None
            if run_id is not None:
                name = "Implementation" if implementation else "Review"
                message = f"{name} start confirmed: {run_id}."
            elif implementation and outcome in ("unverified", "storage"):
                message = "Implementation start unconfirmed. Check the run list before starting again."
            elif (
                approval is not None
                and outcome != "owner-gone"
                and self._pending_review() is approval
            ):
                message = "Review start unconfirmed; its approved request is retained."
            else:
                message = _ACTION_MESSAGES.get(
                    outcome,
                    "Factory action could not be confirmed. Check the queue before trying again.",
                )
            self.app._message(message)
        self.refresh_snapshot()
