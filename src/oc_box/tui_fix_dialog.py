"""Explicit review of one selected Status pressure fix."""

from datetime import datetime, timezone

from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

if __package__:
    from . import resource_fix, status_report
else:
    import resource_fix
    import status_report


RESOURCE_LABELS = {
    "tasks": "Tasks",
    "cpu": "CPU",
    "memory": "Memory",
    "swap": "Swap",
}
_TARGET_HINTS = {
    "tasks": "whole task count",
    "cpu": "cores, up to 3 decimal places",
    "memory": "e.g. 9g or 4 KiB-aligned bytes",
    "swap": "e.g. 2g or 4 KiB-aligned bytes",
}


def _quantity(resource, value):
    if resource == "cpu":
        return f"{value} mCPU"
    if resource == "tasks":
        return f"{value} tasks"
    return status_report.byte_size(value)


def _proposal_label(proposal):
    return f"{proposal.kind.title()} · {RESOURCE_LABELS[proposal.resource]}"


class _CommandPreview(Static):
    # Keep the display out of the dashboard's automatic selection copying.
    PRIVATE_INPUT = True
    ALLOW_SELECT = False


class FixReviewDialog(ModalScreen):
    AUTO_FOCUS = "#fix-cancel"
    BINDINGS = [("escape", "cancel", "Cancel")]
    CSS = """
    FixReviewDialog { align: center middle; }
    FixReviewDialog > Vertical { width: 76; max-width: 95%; height: 95%; max-height: 36;
      padding: 0 2; border: round $warning; background: $surface; }
    FixReviewDialog VerticalScroll { height: 1fr; }
    FixReviewDialog Static { height: auto; }
    FixReviewDialog .fix-option { margin-bottom: 1; }
    FixReviewDialog .fix-unavailable { color: $text-muted; }
    FixReviewDialog Select { width: 1fr; }
    #fix-edit { height: auto; margin-bottom: 1; }
    #fix-value-label { height: auto; }
    FixReviewDialog Horizontal { height: 3; }
    FixReviewDialog Button { margin-right: 1; }
    """

    def __init__(self, review, *, blocked=None):
        super().__init__()
        self.review = review
        self.blocked = blocked
        self._edit_index = None
        self._previewed_proposal = None
        self._review_finished = False

    def compose(self):
        review = self.review
        try:
            stamp = datetime.fromtimestamp(review.observed_at, timezone.utc)
            observed = f"Observed {stamp:%Y-%m-%d %H:%M:%S} UTC"
        except (OverflowError, OSError, ValueError):
            observed = "Observation time unavailable"
        reading = (
            "Running"
            if review.state == "running"
            else "Stopped · last recorded pressure"
        )
        choices = [
            (_proposal_label(proposal), index)
            for index, proposal in enumerate(review.proposals)
        ]
        with Vertical():
            yield Label("Review pressure fixes")
            if choices:
                yield Select(choices, prompt="Choose one fix", id="fix-choice")
            with VerticalScroll(id="fix-review-details"):
                yield Static(
                    f"{review.project}\n{reading} · {observed}",
                    markup=False,
                )
                if self.blocked:
                    yield Static(self.blocked, markup=False)
                if not review.proposals:
                    yield Static(
                        "No supported increase is available for this reading.",
                        markup=False,
                    )
                if choices:
                    with Vertical(id="fix-edit") as editor:
                        editor.display = False
                        yield Label("", id="fix-value-label", markup=False)
                        yield Input(id="fix-value", max_length=40)
                        yield Static("", id="fix-proposed", markup=False)
                        yield _CommandPreview("", id="fix-command", markup=False)
                    yield Label("Recommended changes")
                for proposal in review.proposals:
                    current = _quantity(proposal.resource, proposal.current)
                    target = _quantity(proposal.resource, proposal.target)
                    available = resource_fix.valid_choice(review, proposal)
                    availability = "" if available else " · unavailable"
                    classes = (
                        "fix-option" if available else "fix-option fix-unavailable"
                    )
                    yield Static(
                        f"{_proposal_label(proposal)}: {current} → {target}{availability}\n"
                        f"{proposal.reason}",
                        classes=classes,
                        markup=False,
                    )
            with Horizontal():
                yield Button("Cancel", id="fix-cancel")
                yield Button("Apply", id="fix-apply", variant="primary", disabled=True)

    def _edited_proposal(self):
        if self._edit_index is None:
            return None
        if self.query_one("#fix-choice", Select).value != self._edit_index:
            return None
        base = self.review.proposals[self._edit_index]
        value = self.query_one("#fix-value", Input).value
        return resource_fix.edit(self.review, base, value)

    def on_select_changed(self, event):
        if event.select.id != "fix-choice":
            return
        event.stop()
        index = event.select.value
        if event.value != index:
            return
        self._edit_index = (
            index
            if type(index) is int and 0 <= index < len(self.review.proposals)
            else None
        )
        editor = self.query_one("#fix-edit", Vertical)
        editor.display = self._edit_index is not None
        if self._edit_index is not None:
            base = self.review.proposals[self._edit_index]
            resource = base.resource
            hint = f"{RESOURCE_LABELS[resource]} target ({_TARGET_HINTS[resource]})"
            maximum = getattr(base, "maximum", None)
            minimum = getattr(base, "minimum", None)
            if type(minimum) is int and minimum > base.current:
                hint += f" · above saved {_quantity(resource, minimum)}"
            if type(maximum) is int and maximum > base.current:
                hint += f" · max {_quantity(resource, maximum)}"
            self.query_one("#fix-value-label", Label).update(hint)
            self.query_one("#fix-value", Input).value = resource_fix.text_value(base)
        self._render_preview()

    def on_input_changed(self, event):
        if event.input.id == "fix-value":
            event.stop()
            self._render_preview()

    def _render_preview(self):
        proposal = self._previewed_proposal = self._edited_proposal()
        self.query_one("#fix-apply", Button).disabled = (
            self.blocked is not None
            or not resource_fix.valid_choice(self.review, proposal)
        )
        if self._edit_index is None:
            return
        preview = self.query_one("#fix-proposed", Static)
        command = self.query_one("#fix-command", Static)
        if proposal is None:
            preview.update("Enter a valid increase using the format shown above.")
            command.update("")
            command.display = False
            return
        resource = proposal.resource
        current = _quantity(resource, proposal.current)
        target = _quantity(resource, proposal.target)
        availability = "" if proposal.available else " · unavailable"
        preview.update(
            f"{_proposal_label(proposal)}: {current} → {target}{availability}\n"
            f"{proposal.reason}"
        )
        text = resource_fix.command(self.review, proposal)
        caption = "Command preview"
        if text and proposal.kind == "permanent" and self.review.state == "running":
            caption += " (after stopping the workspace normally)"
        command.update(f"{caption}\n{text}" if text else "Command unavailable.")
        command.display = True

    def action_cancel(self):
        if self.is_current and not self._review_finished:
            self._review_finished = True
            self.dismiss()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "fix-cancel":
            self.action_cancel()
        elif (
            event.button.id == "fix-apply"
            and not event.button.disabled
            and self.is_current
            and not self._review_finished
        ):
            # A queued click must still match the value shown in the preview.
            proposal = self._edited_proposal()
            if (
                self.blocked is None
                and proposal == self._previewed_proposal
                and resource_fix.valid_choice(self.review, proposal)
            ):
                self._review_finished = True
                self.dismiss(proposal)
