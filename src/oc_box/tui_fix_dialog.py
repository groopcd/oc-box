"""Explicit review of one selected Status pressure fix."""

from datetime import datetime, timezone

from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Select, Static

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


def _quantity(resource, value):
    if resource == "cpu":
        return f"{value} mCPU"
    if resource == "tasks":
        return f"{value} tasks"
    return status_report.byte_size(value)


def _proposal_label(proposal):
    return f"{proposal.kind.title()} · {RESOURCE_LABELS[proposal.resource]}"


class FixReviewDialog(ModalScreen):
    AUTO_FOCUS = "#fix-cancel"
    BINDINGS = [("escape", "cancel", "Cancel")]
    CSS = """
    FixReviewDialog { align: center middle; }
    FixReviewDialog > Vertical { width: 76; max-width: 95%; height: 85%; max-height: 36;
      padding: 1 2; border: round $warning; background: $surface; }
    FixReviewDialog VerticalScroll { height: 1fr; }
    FixReviewDialog Static { height: auto; }
    FixReviewDialog .fix-option { margin-bottom: 1; }
    FixReviewDialog .fix-unavailable { color: $text-muted; }
    FixReviewDialog Select { width: 1fr; }
    FixReviewDialog Horizontal { height: 3; }
    FixReviewDialog Button { margin-right: 1; }
    """

    def __init__(self, review, *, blocked=None):
        super().__init__()
        self.review = review
        self.blocked = blocked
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
            if resource_fix.valid_choice(review, proposal)
        ]
        with Vertical():
            yield Label("Review pressure fixes")
            with VerticalScroll():
                yield Static(
                    f"{review.project}\n{reading} · {observed}",
                    classes="fix-option",
                    markup=False,
                )
                if self.blocked:
                    yield Static(self.blocked, classes="fix-option", markup=False)
                if not review.proposals:
                    yield Static(
                        "No supported increase is available for this reading.",
                        markup=False,
                    )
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
            if choices and not self.blocked:
                yield Select(choices, prompt="Choose one fix", id="fix-choice")
            with Horizontal():
                yield Button("Cancel", id="fix-cancel")
                yield Button("Apply", id="fix-apply", variant="primary", disabled=True)

    def _choice(self):
        if self.blocked or not (selects := self.query("#fix-choice")):
            return None
        index = selects.first(Select).value
        if type(index) is int and 0 <= index < len(self.review.proposals):
            proposal = self.review.proposals[index]
            if resource_fix.valid_choice(self.review, proposal):
                return proposal
        return None

    def on_select_changed(self, event):
        event.stop()
        self.query_one("#fix-apply", Button).disabled = self._choice() is None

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
            proposal = self._choice()
            if proposal is not None:
                self._review_finished = True
                self.dismiss(proposal)
