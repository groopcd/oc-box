"""Textual view of the Factory orchestrator: goals, agents, questions and results.

Every string from the coordinator is untrusted model, agent or project text. It is
shown only through ``Content``, ``Text`` or ``markup=False`` widgets, and typed
input is kept in this process's memory, never in files or logs.
"""

from __future__ import annotations

from fractions import Fraction
import inspect
import textwrap
import time

from rich.cells import set_cell_size
from rich.text import Text
from textual import constants, work
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.geometry import NULL_OFFSET, Region, Spacing
from textual.layout import Layout, WidgetPlacement
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Input,
    Label,
    OptionList,
    Select,
    Static,
    TabbedContent,
    TextArea,
)
from textual.widget import Widget
from textual.widgets.option_list import Option

if __package__:
    from . import factory_orch_protocol as protocol
    from .factory_text import visible
    from .factory_terminal_orch import (
        FLAG_WORDS,
        STAGE_NAMES,
        _rows,
        blocker_notes,
        checks_with_output,
        command_text,
        error_text,
        loading,
        replaced_lines,
        stage_detail,
        state_text,
    )
    from .tui_settings import RoundedSwitch
else:
    import factory_orch_protocol as protocol
    from factory_text import visible
    from factory_terminal_orch import (
        FLAG_WORDS,
        STAGE_NAMES,
        _rows,
        blocker_notes,
        checks_with_output,
        command_text,
        error_text,
        loading,
        replaced_lines,
        stage_detail,
        state_text,
    )
    from tui_settings import RoundedSwitch


def _client():
    if __package__:
        from . import factory_client
    else:
        import factory_client
    return factory_client


def _daemon():
    if __package__:
        from . import factory_orch_daemon
    else:
        import factory_orch_daemon
    return factory_orch_daemon


def _sandbox_text(code):
    if __package__:
        from .factory_sandbox import REASONS
    else:
        from factory_sandbox import REASONS
    return REASONS.get(code, REASONS["setup"])


_ARM_SECONDS = 0.8  # before a question that changed by itself can be allowed
_GROUPS = (
    ("needs_you", "NEEDS YOU", "$warning"),
    ("working", "WORKING", "$primary"),
    ("done", "DONE", "$success"),
    ("failed", "FAILED", "$error"),
)
# The short forms of the stage names, where the long ones do not fit.
_SHORT_STAGES = {**STAGE_NAMES, "build": "Build"}
_STAGE_MARKS = {
    "done": (" ✓", "$success"),
    "active": (" ●", "$primary"),
    "failed": (" ✗", "$error"),
    "waiting": ("", "$text-muted"),
}
_AGENT_WORDS = {
    "queued": "Queued",
    "preparing": "Preparing",
    "working": "Working",
    "asking": "Needs you",
    "finishing": "Finishing",
    "done": "Done",
    "failed": "Failed",
    "stopped": "Stopped",
}
_PERMISSION_WORDS = {"ask": "ask before commands", "auto": "auto"}
_DECISIONS = {
    "pending": ("Pending", "$text-muted"),
    "approve": ("Approves", "$success"),
    "changes-requested": ("Requests changes", "$warning"),
    "invalid": ("Unreadable review", "$error"),
}
_NOTE_COLOURS = {
    "interface": "$warning",
    "blocker": "$error",
    "question": "$warning",
    "message": "$primary",
    "finding": "$text-muted",
}
_KIND_WORDS = {
    "prompt": "Prompt",
    "reply": "Agent",
    "tool": "Tool",
    "note": "Note",
    "status": "Status",
}
_ANSWERED = {"once": "Allowed once.", "run": "Allowed for this run.", "deny": "Denied."}


def _asked(request):
    """Whether the agent asked for a package or service with its request tool."""
    return request["kind"] in protocol.ASKED_KINDS


def _question(request):
    """Whether the planner asked it, to be answered in words or skipped."""
    return request["kind"] == "question"


def _limited(request):
    """Whether its message says why some answers are missing."""
    if _asked(request) or _question(request):
        return False
    return protocol.request_answers(request) != protocol.ANSWERS


def _answered(request, answer):
    if _question(request):
        return "Question skipped." if answer == "deny" else "Answer sent."
    return "Approved." if _asked(request) and answer == "once" else _ANSWERED[answer]


_UNCONFIRMED = "Not confirmed: check the run before trying again. Nothing was retried."
_STATUS_LOST = (
    "Factory status is unavailable. Your input is kept; this action is disabled "
    "until status returns."
)
_WORKSPACE_CHANGED = "Factory window closed because the workspace changed."
_COORDINATOR_CHANGED = "Factory window closed because the coordinator changed."
_LOGGING = (
    "Factory text input is unavailable while Textual developer logging is enabled."
)


def _line(value):
    # The coordinator already escaped its text; prose mode changes none of that,
    # keeps right-to-left letters it kept and still catches anything else.
    return visible(str(value), prose=True).replace("\n", " ")


def _block(value, prefix="  "):
    """Indented lines, so untrusted text cannot pose as this screen's own rows."""
    return "\n".join(prefix + _line(part) for part in str(value).split("\n"))


def _count(number, word):
    return f"{number} {word}{'s' * (number != 1)}"


def _finished(agent):
    return agent["state"] in protocol.FINISHED_AGENT_STATES


def _round_number(run):
    return (run.get("round") or {}).get("number", 0)


def _round_offered(run, kind, head, number):
    """Whether round ``number`` of ``kind`` can still start on ``head``."""
    return (
        run is not None
        and protocol.offered(run, kind) is not None
        and run["result"] is not None
        and run["result"]["head"] == head
        and _round_number(run) + 1 == number
    )


def _offer(run, action, agent_id):
    """Whether the coordinator offers it; an older one offers nothing."""
    offer = {"action": action, "agent_id": agent_id}
    return run is not None and offer in run.get("offers", ())


def _active(run):
    """Stop and pause apply to runs not finished, ready or being applied."""
    return run["state"] not in (*protocol.FINISHED_STATES, "ready", "applying")


def default_run(runs):
    for group, _, _ in _GROUPS:
        for row in runs:
            if row["group"] == group:
                return row["id"]
    return None


def stage_line(stages, width):
    """The longest form of the five stages that fits ``width`` cells."""
    for short, joiner in ((False, " ── "), (False, " · "), (True, " ")):
        parts = []
        for stage in stages:
            mark, colour = _STAGE_MARKS[stage["state"]]
            if parts:
                parts.append((joiner, "$text-muted"))
            names = _SHORT_STAGES if short else STAGE_NAMES
            parts.append((names[stage["id"]] + mark, colour))
        line = Content.assemble(*parts)
        if line.cell_length <= width:
            break
    return line


def _names(run):
    names = {agent["id"]: _line(agent["name"]) for agent in run["agents"]}
    names.update(you="You", coordinator="coordinator", all="all")
    return names


def request_parts(request, agent):
    """Heading, wanted target and what an "allow for this run" would cover."""
    name = _line(agent["name"]) if agent else request["agent_id"]
    who = f"{name} agent" if agent is None or agent["role"] == "builder" else name
    if _question(request):
        return f"{who} asks:", request["message"], ""
    if request["kind"] == "network":
        host = _line(request["host"])
        grant = (
            f"Once: {host} for this agent until it finishes. "
            f"This run: {host} for every builder."
        )
        return f"{who} asks to reach:", host, grant
    if _asked(request):
        words = protocol.REQUEST_WORDS.get(request["action"], "asks for something")
        return f"{who} {words}:", "\n".join(request["resources"]), ""
    action = _line(request["action"])
    verb = "run" if action in ("bash", "shell") else f"use {action or 'a tool'} on"
    if "run" not in protocol.request_answers(request):
        return f"{who} asks to {verb}:", "\n".join(request["resources"]), ""
    covered = request["patterns"] or request["resources"]
    if len(covered) == 1 and "\n" not in covered[0] and len(covered[0]) <= 48:
        grant = f"For this run: {_line(covered[0])}"
    else:
        grant = "For this run:\n" + "\n".join(_block(item) for item in covered)
    return f"{who} asks to {verb}:", "\n".join(request["resources"]), grant


def question_content(request, agent):
    """Everything a yes or no would cover."""
    heading, wanted, grant = request_parts(request, agent)
    parts = []
    if _limited(request):
        # First, so a long command cannot push the reason out of sight.
        parts.append((_line(request["message"]) + "\n", "bold $error"))
    parts.append((heading, "bold $warning"))
    if "\n" not in wanted and len(wanted) < 60:
        parts.append(f" {_line(wanted)}\n")
    else:
        parts.append("\n" + _block(wanted, "  ") + "\n")
    parts.extend(request_details(request))
    parts.append((grant, "$text-muted"))
    return Content.assemble(*parts)


def request_details(request):
    if _question(request):
        return [("Answer it, or skip it. The plan follows.\n", "$text-muted")]
    lines = []
    if _asked(request):
        lines.append((f"Reason: {_line(request['message'])}\n", "$text-muted"))
        if warning := protocol.REQUEST_WARNINGS.get(request["action"]):
            lines.append((warning + "\n", "$warning"))
    elif _limited(request):
        pass  # its message is the reason, shown above the request
    elif request["message"]:
        lines.append((_block(request["message"], "") + "\n", "$text-muted"))
    elif request["held"]:
        lines.append(("The agent waits until you answer.\n", "$text-muted"))
    if not request["held"]:
        lines.append(
            (
                "No longer waiting: it was refused for now. Allowing lets it retry.\n",
                "$text-muted",
            )
        )
    if request["kind"] == "network":
        lines.append((protocol.NETWORK_WARNING + "\n", "$warning"))
    return lines


def plan_content(run):
    plan = run["plan"]
    parts = [(f"Plan · revision {plan['revision']}\n", "bold")]
    if plan["summary"]:
        parts.append(_block(plan["summary"], "") + "\n")
    for number, task in enumerate(plan["tasks"], 1):
        parts.append((f"\n{number}. {_line(task['name'])}\n", "bold"))
        parts.append(_block(task["goal"], "   ") + "\n")
        if task["paths"]:
            paths = ", ".join(map(_line, task["paths"]))
            parts.append((f"   Paths: {paths}\n", "$text-muted"))
    parts.append(("\nChecks, run offline on the combined changes\n", "bold"))
    for check in plan["checks"]:
        tried = check.get("baseline")
        name = _line(protocol.check_name(check))
        if note := protocol.BASELINE_TEXT.get(tried):
            name += f" ({note})"
        row = f"  {name}: {_line(command_text(check['argv']))}\n"
        parts.append((row, "$warning") if tried == "failed" else row)
        if check.get("required") and tried == "failed":
            parts.append((f"    {protocol.REQUIRED_FAILS_TEXT}\n", "$warning"))
        if "replaced" in check:
            before = _line(command_text(check["replaced"]))
            row = f"    {protocol.CHECK_REPLACED_TEXT}: {before}\n"
            parts.append((row, "$warning"))
        if check.get("restored"):
            parts.append((f"    {protocol.CHECK_RESTORED_TEXT}\n", "$warning"))
    if not plan["checks"]:
        parts.append(("  None: the result will not be tested.\n", "$warning"))
    for check in plan.get("dropped", ()):
        removed = f"{_line(check['name'])}: {_line(command_text(check['argv']))}"
        parts.append((f"  {protocol.CHECK_DROPPED_TEXT}: {removed}\n", "$warning"))
    if plan["prepare"]:
        parts.append(("\nPrepare, reaching package registries only\n", "bold"))
        for argv in plan["prepare"]:
            parts.append(f"  {_line(command_text(argv))}\n")
    if setup := plan.get("setup"):
        for title, lines, warning in protocol.setup_sections(setup):
            parts.append((f"\n{title}\n", "bold"))
            parts += [f"  {_line(line)}\n" for line in lines]
            if warning:
                parts.append((f"  {warning}\n", "$warning"))
    models = run["models"]
    if run.get("system_installs"):
        parts.append((f"\n{protocol.SYSTEM_INSTALLS_TEXT}", "$warning"))
    if run.get("reviewer_web"):
        parts.append((f"\n{protocol.REVIEWER_WEB_TEXT}", "$warning"))
    reviewers = f"reviewers {models['reviewer']}"
    if second := models.get("reviewer2"):
        reviewers = f"reviewer 1 {models['reviewer']} · reviewer 2 {second}"
    parts.append(
        (
            f"\nUp to {_count(run['max_agents'], 'agent')} · permissions: "
            f"{_PERMISSION_WORDS[run['permissions']]}\n"
            f"Planner {models['planner']} · builders {models['builder']} · "
            f"{reviewers}",
            "$text-muted",
        )
    )
    return Content.assemble(*parts)


def _delta(record):
    if record["added"] is None or record["removed"] is None:
        return [("  binary", "$text-muted")]
    return [
        (f"  +{record['added']}", "$success"),
        (f" −{record['removed']}", "$error"),
    ]


def result_content(run, width=40):
    """The results; ``width`` is what an agent's reply is wrapped to."""
    result = run["result"]
    parts = []

    def head(text):
        parts.append((("\n" if parts else "") + text + "\n", "bold"))

    def more(total, shown):
        if total > shown:
            parts.append((f"  … {total - shown} more not shown\n", "$text-muted"))

    head(f"Changes · {_count(result['files_total'], 'file')}")
    if old := result.get("moved_from"):
        parts.append((f"  {protocol.moved_text(old, run['base'])}\n", "$text-muted"))
    for item in result["files"]:
        parts.append(f"  {item['status']} {_line(item['path'])}")
        parts.extend(_delta(item))
        parts.append("\n")
    more(result["files_total"], len(result["files"]))
    if endings := result.get("crlf"):
        parts.append((f"  {protocol.CRLF_TEXT}\n", "$warning"))
        parts.extend(f"    {_line(path)}\n" for path in endings)
        more(result["crlf_total"], len(endings))
    if result["flags"]:
        head("Flagged files · read these before applying")
        for flag in result["flags"]:
            category = _line(flag["category"])
            parts.append(
                (
                    f"  ! {_line(flag['path'])} · "
                    f"{FLAG_WORDS.get(category, category)}\n",
                    "$warning",
                )
            )
        more(result["flags_total"], len(result["flags"]))
    if result["conflicts"]:
        head(f"Conflicts, {protocol.conflict_outcome(run)}")
        for path in result["conflicts"]:
            parts.append((f"  {_line(path)}\n", "$error"))
    if dropped := result.get("dropped"):
        head(protocol.DROPPED_TEXT)
        for task in dropped:
            parts.append((f"  {task['id']} {_line(task['name'])}\n", "$warning"))
    head("Checks")
    if result["details_lost"]:
        parts.append((f"  {protocol.DETAILS_LOST_TEXT}\n", "$warning"))
    if result.get("from_report"):
        parts.append((f"  {protocol.FROM_REPORT_TEXT}\n", "$warning"))
    if not result["checks"]:
        parts.append((f"  {protocol.NOT_TESTED_TEXT}\n", "$warning"))
    for check in result["checks"]:
        state = check["state"]
        colour = {"passed": "$success", "failed": "$error", "timeout": "$error"}
        text = f"  {_line(protocol.check_name(check))}: {state}"
        if check["exit"] not in (None, 0):
            text += f" (exit {check['exit']})"
        if check["baseline"] != "not-run":
            text += f" · on the base commit: {check['baseline']}"
        parts.append((text + "\n", colour.get(state, "$text-muted")))
        if "replaced" in check:  # with the command that runs
            for line in replaced_lines(check):
                parts.append((f"{_line(line)}\n", "$warning"))
        elif check["argv"]:
            command = _line(command_text(check["argv"]))
            parts.append((f"    {command}\n", "$text-muted"))

    def reviewed(review):
        word, colour = _DECISIONS[review["decision"]]
        parts.append(f"  Reviewer {review['agent_id'][1:]}: ")
        parts.append((word + "\n", colour))
        if review["notes"]:
            parts.append((_block(review["notes"], "    ") + "\n", "$text-muted"))
        for finding in review["findings"]:
            where = _line(finding["path"])
            if finding["line"]:
                where += f":{finding['line']}"
            parts.append((f"    {where}\n", "$warning"))
            parts.append(_block(finding["text"], "      ") + "\n")

    head("Reviews")
    for review in result["reviews"]:
        reviewed(review)
    if told := result.get("said"):
        head(protocol.SAID_TEXT)
        for text in told:
            parts.append((_block(text, "  ") + "\n", "$warning"))
    if asked := result.get("asked"):
        head(protocol.ASKED_TEXT)
        for message in asked:
            parts.append((_block(message, "  ") + "\n", "$text-muted"))
    unused = [result.get("unused_message", "")]
    unused += map(protocol.comment_line, result.get("unused_comments", ()))
    unused += (
        f"Finding {pick['agent_id']}:{pick['number']}"
        for pick in result.get("unused_findings", ())
    )
    if said := [text for text in unused if text]:
        head(protocol.UNUSED_TEXT)
        for text in said:
            parts.append((_block(text, "  ") + "\n", "$warning"))
    if files := result.get("round_files"):
        head("Changed by the fix rounds' last result")
        for path in files:
            parts.append(f"  {_line(path)}\n")
        more(result["round_files_total"], len(files))
    if objected := [
        (entry["round"], review)
        for entry in result.get("earlier", [])
        for review in entry["reviews"]
        if review["decision"] == "changes-requested"
    ]:
        head("Earlier objections · they still need acknowledging")
        for number, review in objected:
            judged = "an earlier result" if number else "the first result"
            parts.append((f"  On {judged}:\n", "$text-muted"))
            reviewed(review)
    if replies := result.get("replies"):
        head(protocol.REPLIES_TEXT)
        for reply in replies:
            parts.append(f"  {reply['agent_id']} {_line(reply['name'])}\n")
            parts.append((_quoted(reply["text"], width) + "\n", "$text-muted"))
    apply = result["apply"]
    if run["state"] == "ready":
        head("Apply")
        for severe, text in blocker_notes(run):
            parts.append((f"  {text}\n", "$error" if severe else "$warning"))
        if apply["allowed"]:
            parts.append(
                (
                    "  Changes your working tree only; nothing is committed.\n",
                    "$text-muted",
                )
            )
    return Content.assemble(*parts)


def _quoted(text, width):
    """Each line of ``text`` behind a bar, wrapped here so that no row of a long
    line starts where a note's own heading does."""
    rows = []
    for line in str(text).split("\n"):
        pieces = textwrap.wrap(
            _line(line), width, replace_whitespace=False, drop_whitespace=False
        )
        for piece in pieces or [""]:
            rows.extend(_rows(piece, width + 1))  # wide characters
    return "\n".join(f"  │ {row}" for row in rows)


def notes_content(run, width):
    if not run["notes"]:
        return Content.styled("No notes yet.", "$text-muted")
    names = _names(run)
    parts = []
    for note in run["notes"]:
        stamp = time.strftime("%H:%M", time.localtime(min(note["time"], 2**32)))
        route = (
            f"{names.get(note['from'], note['from'])} → "
            f"{names.get(note['to'], note['to'])}"
        )
        kind = note["kind"]
        state = ""
        if note["delivery"] not in ("delivered", "timeline"):
            state = f" ({note['delivery']})"
        if parts:
            parts.append("\n")
        parts.append((stamp + "  ", "$text-muted"))
        if width >= 66:
            parts.append(set_cell_size(route, 24))
        else:
            parts.append(route + " · ")
        parts.append((kind + state + "\n", _NOTE_COLOURS[kind]))
        parts.append(_quoted(note["text"], max(16, width - 4)))
    return Content.assemble(*parts)


def _diff_content(text):
    parts = []
    for line in text.split("\n"):
        style = ""
        if line.startswith(("diff ", "--- ", "+++ ")):
            style = "bold"
        elif line.startswith("@@"):
            style = "$primary"
        elif line.startswith("+"):
            style = "$success"
        elif line.startswith("-"):
            style = "$error"
        parts.append((_line(line) + "\n", style))
    return Content.assemble(*parts)


def _key_label(key, label):
    return Content.assemble((key, "bold $primary"), " ", label)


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


class _Action(Button):
    """A visible key hint. It acts on the target shown when it was pressed."""

    def __init__(self, action, key, label, **kwargs):
        super().__init__(_key_label(key, label), compact=True, **kwargs)
        self.orch_action = action
        self.target = None
        # Keys reach every action; Tab moves between the lists and the text.
        self.can_focus = False

    def post_message(self, message):
        if isinstance(message, Button.Pressed):
            message.orch_target = self.target
        return super().post_message(message)


class _ReadScroll(VerticalScroll):
    """Moves at once, without animation, so rows that only flash by do not count."""

    DEFAULT_CSS = "_ReadScroll { scrollbar-gutter: stable; }"
    BINDINGS = [
        Binding("up", "move(-1)", show=False),
        Binding("down", "move(1)", show=False),
        Binding("pageup", "page(-1)", show=False),
        Binding("pagedown,space", "page(1)", show=False),
        Binding("home", "edge(0)", show=False),
        Binding("end", "edge(1)", show=False),
    ]

    def _go_to(self, row):
        row = max(0, min(self.max_scroll_y, row))
        self.scroll_to(y=row, animate=False, force=True)

    def action_move(self, rows):
        self._go_to(self.scroll_y + rows)

    def action_page(self, pages):
        step = max(1, self.scrollable_content_region.height - 1)
        row = self.scroll_y + pages * step
        if pages > 0 and self.scroll_y >= self.max_scroll_y:
            # At the end, go back to whatever a jump left unread.
            missed = self.screen.first_unread()
            row = row if missed is None else missed
        self._go_to(row)

    def action_edge(self, end):
        self._go_to(self.max_scroll_y if end else 0)


class _OrchModal(ModalScreen):
    """A window bound to one workspace, coordinator generation and run."""

    DEFAULT_CSS = """
    _OrchModal { align: center middle; }
    _OrchModal > Vertical {
        width: 100; max-width: 96%; height: 90%; max-height: 44;
        padding: 0 1; border: round $primary; background: $surface;
    }
    _OrchModal .orch-modal-title { text-style: bold; height: auto; }
    _OrchModal .orch-modal-body { height: 1fr; }
    _OrchModal .orch-modal-status { height: auto; max-height: 3; color: $warning; }
    _OrchModal .orch-modal-body Static { height: auto; }
    _OrchModal .orch-modal-buttons { height: auto; }
    _OrchModal .orch-modal-buttons Button { width: auto; margin-right: 1; }
    """
    BINDINGS = [("escape", "close", "Close")]
    submit_id = None
    armed_at = 0.0
    read_id = None  # a _ReadScroll whose every row must be shown before submitting
    read_all = True

    def __init__(self, scope, generation, run_id=None):
        super().__init__()
        self.scope, self.generation, self.run_id = scope, generation, run_id
        self.busy = False
        self.closed = False
        self.outcome = ""  # about the last write or read
        self.problem = ""  # why submitting is disabled now
        self.hint = ""  # what is still to be done before submitting
        self.read_rows, self.read_size = set(), None

    def status(self, text):
        self.outcome = text
        self._show_status()

    def _show_status(self):
        text = "\n".join(filter(None, (self.outcome, self.problem, self.hint)))
        for widget in self.query(".orch-modal-status"):
            widget.update(Content(text))

    def hold(self, problem):
        """Disable submitting while ``problem`` holds; typed input stays."""
        self.problem = problem
        self._show_status()
        self.refresh_submit()

    def ready(self):
        return True

    def refresh_submit(self):
        if self.submit_id is not None:
            for button in self.query(f"#{self.submit_id}"):
                button.disabled = (
                    bool(self.problem)
                    or self.busy
                    or not self.ready()
                    or not self.armed()
                    or not self.read_all
                )

    def arm(self):
        """Accept changes only once this has been on screen for a moment.

        A repeated key or a double click must not answer what was not read.
        """
        seconds = self.panel.arm_seconds
        self.armed_at = time.monotonic() + seconds
        if seconds > 0:
            self.set_timer(seconds + 0.02, self.refresh_submit)

    def armed(self):
        return time.monotonic() >= self.armed_at

    def sync(self, panel):
        """Re-check this window against the newest state."""
        self.hold("" if panel.writable(self.generation) else _STATUS_LOST)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.is_current:
            self.dismiss()

    def on_screen_resume(self):
        if self.closed:
            self.dismiss()
        elif self.read_id is not None and not self.read_all:
            self.queue_read()

    def action_close(self):
        self.close()

    def on_mount(self):
        if self.read_id is not None and self.must_read():
            self.read_all = False
            scroll = self.query_one(self.read_id)
            for name in ("scroll_y", "virtual_size"):
                self.watch(scroll, name, self.queue_read, init=False)
            self.queue_read()
        self.arm()
        self.refresh_submit()

    def first_unread(self):
        if self.read_all or self.read_size is None:
            return None
        rows = range(self.read_size.height)
        return next((row for row in rows if row not in self.read_rows), None)

    def must_read(self):
        """Whether anything here depends on the text having been read."""
        return bool(self.query(f"#{self.submit_id}"))

    def queue_read(self):
        # Only what has been painted counts, so look after the next refresh.
        self.call_after_refresh(self.note_read)

    def note_read(self):
        if self.closed or not self.is_current or self.read_id is None:
            return
        scroll = self.query_one(self.read_id)
        view, size = scroll.scrollable_content_region.height, scroll.virtual_size
        if view <= 0 or size.height <= 0:
            return
        if size != self.read_size:  # laid out anew: the rows are other rows
            self.read_size, self.read_rows = size, set()
        top = int(scroll.scroll_y)
        self.read_rows.update(range(top, min(size.height, top + view)))
        unread = [row for row in range(size.height) if row not in self.read_rows]
        was, self.read_all = self.read_all, not unread
        hint = ""
        if unread:
            last = unread[0]
            while last + 1 < size.height and last + 1 not in self.read_rows:
                last += 1
            more = " and more" if last - unread[0] + 1 < len(unread) else ""
            hint = (
                f"Not shown yet: lines {unread[0] + 1}-{last + 1}{more} of "
                f"{size.height}. PageDown continues."
            )
        if self.read_all and not was:
            self.arm()  # from when the last of it is on screen
        if hint != self.hint:
            self.hint = hint
            self._show_status()
        self.refresh_submit()

    def on_resize(self):
        # One-row controls where a short terminal has no room for borders.
        self.set_class(self.app.size.height < 32, "-short")
        if self.read_id is not None and self.is_mounted:
            self.queue_read()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "orch-cancel":
            self.action_close()
        elif event.button.id == self.submit_id and not event.button.disabled:
            self.submit()

    def finished(self, code):
        """The coordinator answered this window's write."""
        self.busy = False
        if code is None:
            self.close()
        else:
            self.status(_UNCONFIRMED if code == "unverified" else error_text(code))
            self.refresh_submit()

    def write(self, action, payload, success=""):
        panel = self.panel
        if panel.write(
            action, payload, self.generation, done=self.finished, success=success
        ):
            self.busy = True
            self.status("Sending…")
            self.refresh_submit()


class _Confirm(_OrchModal):
    DEFAULT_CSS = """
    _Confirm > Vertical { width: 70; height: auto; }
    _Confirm .orch-modal-body { height: auto; max-height: 8; }
    """
    AUTO_FOCUS = "#orch-cancel"
    submit_id = "orch-confirm"

    def __init__(
        self,
        scope,
        generation,
        run_id,
        *,
        title,
        text,
        label,
        action,
        payload,
        check,
        keep="Keep",
        success=None,
        then=None,
    ):
        super().__init__(scope, generation, run_id)
        self.title_text, self.text, self.label = title, text, label
        self.action_name, self.payload, self.check = action, payload, check
        self.keep = keep
        self.success = success or f"{label}: requested."
        self.then = then

    def compose(self):
        with Vertical():
            yield Static(Content(self.title_text), classes="orch-modal-title")
            with VerticalScroll(classes="orch-modal-body"):
                yield Static(Content(self.text), markup=False)
            yield Static("", classes="orch-modal-status", markup=False)
            with Horizontal(classes="orch-modal-buttons"):
                yield Button(self.label, id="orch-confirm", variant="error")
                yield Button(self.keep, id="orch-cancel")

    def sync(self, panel):
        problem = ""
        if not panel.writable(self.generation):
            problem = _STATUS_LOST
        elif not self.check(panel.run_view(self.run_id)):
            problem = "This is no longer possible. Close and look again."
        self.hold(problem)

    def submit(self):
        self.write(self.action_name, self.payload, self.success)

    def finished(self, code):
        super().finished(code)
        if code is None and self.then is not None:
            self.then()


class _PlanReview(_OrchModal):
    AUTO_FOCUS = "#orch-plan-scroll"
    submit_id = "orch-approve"
    read_id = "#orch-plan-scroll"

    def __init__(self, scope, generation, run):
        super().__init__(scope, generation, run["id"])
        self.run = run
        self.revision = run["plan"]["revision"]

    def compose(self):
        with Vertical():
            yield Static(Content(_line(self.run["title"])), classes="orch-modal-title")
            with _ReadScroll(classes="orch-modal-body", id="orch-plan-scroll"):
                yield Static(plan_content(self.run), markup=False)
            yield Static("", classes="orch-modal-status", markup=False)
            with _WrapRow(classes="orch-modal-buttons"):
                if self.run["state"] == "awaiting_plan":
                    yield Button(
                        "Approve and start agents",
                        id="orch-approve",
                        variant="primary",
                    )
                    yield Button("Ask for changes", id="orch-revise")
                yield Button("Close", id="orch-cancel")

    def refresh_submit(self):
        super().refresh_submit()
        # It approves nothing, so it needs no reading first.
        for button in self.query("#orch-revise"):
            button.disabled = bool(self.problem) or self.busy

    def on_button_pressed(self, event):
        if event.button.id == "orch-revise" and not event.button.disabled:
            self.panel.revise_plan(self)

    def sync(self, panel):
        if not self.query("#orch-approve"):
            return
        run = panel.run_view(self.run_id)
        problem = ""
        if not panel.writable(self.generation):
            problem = _STATUS_LOST
        elif (
            run is None
            or run["state"] != "awaiting_plan"
            or run["plan"]["revision"] != self.revision
        ):
            problem = "The plan changed or no longer waits. Close and read it again."
        self.hold(problem)

    def submit(self):
        self.write(
            "orch_approve",
            {"run_id": self.run_id, "plan_revision": self.revision},
            "Plan approved.",
        )


class _ApplyReview(_OrchModal):
    DEFAULT_CSS = "_ApplyReview Checkbox { height: auto; width: 1fr; }"
    AUTO_FOCUS = "#orch-apply-scroll"
    submit_id = "orch-apply-confirm"
    read_id = "#orch-apply-scroll"

    def __init__(self, scope, generation, run):
        super().__init__(scope, generation, run["id"])
        self.run = run
        self.head = run["result"]["head"]
        self.needs = run["result"]["apply"]["needs"]

    def _results(self):
        # Narrower than the window's text, so the screen never wraps a reply.
        width = min(100, self.app.size.width * 96 // 100) - 12
        return result_content(self.run, max(16, width))

    def on_resize(self):
        for widget in self.query("#orch-apply-result"):
            widget.update(self._results())

    def compose(self):
        with Vertical():
            yield Static(
                Content(f"Apply to your checkout · {_line(self.run['title'])}"),
                classes="orch-modal-title",
            )
            # The confirmations follow the results, so the flagged files and
            # objections are passed on the way to them.
            with _ReadScroll(classes="orch-modal-body", id="orch-apply-scroll"):
                yield Static(self._results(), markup=False, id="orch-apply-result")
                if self.run["result"]["details_lost"]:  # next to what is confirmed
                    yield Static(Content.styled(protocol.DETAILS_LOST_TEXT, "$warning"))
                if not self.run["result"]["checks"]:
                    yield Static(Content.styled(protocol.NOT_TESTED_TEXT, "$warning"))
                if "ssh-answer" in self.run["warnings"]:
                    said = protocol.WARNING_TEXT["ssh-answer"]
                    yield Static(Content.styled(said, "$warning"))
                if "flags" in self.needs:
                    yield Checkbox("I checked the flagged files", id="orch-ack-flags")
                if "replaced" in self.needs:
                    yield Checkbox(
                        "I compared the replaced checks", id="orch-ack-replaced"
                    )
                if "findings" in self.needs:
                    yield Checkbox(
                        "Apply despite the reviewers' objections",
                        id="orch-ack-findings",
                    )
                if "unprotected" in self.needs:
                    warning = protocol.NEEDS_TEXT["unprotected"]
                    yield Static(Content.styled(warning, "$warning"))
                    yield Checkbox(
                        "Apply without your computer's protection",
                        id="orch-ack-unprotected",
                    )
            yield Static("", classes="orch-modal-status", markup=False)
            with Horizontal(classes="orch-modal-buttons"):
                yield Button(
                    "Apply to my checkout", id="orch-apply-confirm", variant="primary"
                )
                yield Button("Close", id="orch-cancel")

    def _ack(self, need):
        boxes = self.query(f"#orch-ack-{need}")
        return bool(boxes) and boxes.first().value

    def ready(self):
        return all(self._ack(need) for need in self.needs)

    def refresh_submit(self):
        super().refresh_submit()
        for box in self.query(Checkbox):
            # Also keeps Tab from scrolling straight past what they confirm.
            box.disabled = not self.read_all

    def on_checkbox_changed(self):
        self.refresh_submit()

    def sync(self, panel):
        run = panel.run_view(self.run_id)
        problem = ""
        if not panel.writable(self.generation):
            problem = _STATUS_LOST
        elif (
            run is None
            or run["state"] != "ready"
            or run["result"] is None
            or run["result"]["head"] != self.head
            or _round_number(run) != _round_number(self.run)
            or run["result"].get("write_set") != self.run["result"].get("write_set")
        ):
            problem = "These results changed. Close and read them again."
        elif "write_set" not in run["result"]:
            problem = protocol.OUTDATED_TEXT
        elif not run["result"]["apply"]["allowed"]:
            blockers = run["result"]["apply"]["blockers"]
            problem = " ".join(protocol.BLOCKER_TEXT[item] for item in blockers)
            problem = problem or error_text("not-appliable")
        self.hold(problem)

    def submit(self):
        payload = {
            "run_id": self.run_id,
            "head": self.head,
            "write_set": self.run["result"]["write_set"],
            "ack_flags": self._ack("flags"),
            "ack_findings": self._ack("findings"),
        }
        for need in ("replaced", "unprotected"):  # an older one takes neither
            if need in self.needs:
                payload[f"ack_{need}"] = self._ack(need)
        if latest := self.run.get("round"):  # the rounds that were read here
            payload["result_round"] = latest["number"]
        self.write("orch_apply", payload, "Apply requested.")


class _AnswerReview(_OrchModal):
    """The whole question, when it did not fit on screen."""

    AUTO_FOCUS = "#orch-question-scroll"
    read_id = "#orch-question-scroll"
    BINDINGS = [
        ("escape", "close", "Close"),
        ("y", "answer('once')", "Allow once"),
        ("Y", "answer('run')", "Allow for this run"),
        ("d", "answer('deny')", "Deny"),
    ]
    ANSWERS = (
        ("once", "Allow once"),
        ("run", "Allow for this run"),
        ("deny", "Deny"),
    )

    def __init__(self, scope, generation, run_id, request, content):
        super().__init__(scope, generation, run_id)
        self.request_id, self.content = request["id"], content
        self.request = request
        self.answers = protocol.request_answers(request)

    def compose(self):
        with Vertical():
            yield Static(
                "Read it all, then answer", classes="orch-modal-title", markup=False
            )
            with _ReadScroll(classes="orch-modal-body", id="orch-question-scroll"):
                yield Static(self.content, markup=False)
            yield Static("", classes="orch-modal-status", markup=False)
            with _WrapRow(classes="orch-modal-buttons"):
                for answer, label in self.ANSWERS:
                    if answer in self.answers:
                        if answer == "once" and _asked(self.request):
                            label = "Approve"
                        yield Button(label, id=f"orch-answer-{answer}")
                yield Button("Close", id="orch-cancel")

    def must_read(self):
        return self.answers != ("deny",)

    def refresh_submit(self):
        for answer, _ in self.ANSWERS:
            for button in self.query(f"#orch-answer-{answer}"):
                button.disabled = not self._possible(answer)

    def _possible(self, answer):
        return (
            answer in self.answers
            and not self.problem
            and not self.busy
            and self.armed()
            and (answer == "deny" or self.read_all)
        )

    def sync(self, panel):
        run = panel.run_view(self.run_id)
        request = next(
            (
                item
                for item in (run["requests"] if run else ())
                if item["id"] == self.request_id
            ),
            None,
        )
        problem = ""
        if not panel.writable(self.generation):
            problem = _STATUS_LOST
        elif request is None:
            problem = error_text("request-gone")
        elif protocol.request_answers(request) != self.answers:
            problem = "This question changed. Close and read it again."
        self.hold(problem)

    def action_answer(self, answer):
        if self._possible(answer):
            self.write(
                "orch_answer",
                {
                    "run_id": self.run_id,
                    "request_id": self.request_id,
                    "answer": answer,
                    "message": "",
                },
                _answered(self.request, answer),
            )

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "orch-cancel":
            self.action_close()
        elif not event.button.disabled:
            self.action_answer(event.button.id.removeprefix("orch-answer-"))


class _TextInput(_OrchModal):
    """A reply to a question, or a message to a builder."""

    DEFAULT_CSS = """
    _TextInput > Vertical { height: auto; }
    _TextInput .orch-modal-body { height: auto; max-height: 6; }
    _TextInput TextArea { height: 6; }
    """
    AUTO_FOCUS = "#orch-text"
    submit_id = "orch-send"

    def __init__(
        self,
        scope,
        generation,
        run_id,
        *,
        title,
        context,
        label,
        limit,
        build,
        check,
        gone,
        optional=False,
        initial="",
    ):
        super().__init__(scope, generation, run_id)
        self.title_text, self.context, self.label = title, context, label
        self.limit, self.build, self.check, self.gone = limit, build, check, gone
        self.optional, self.initial = optional, initial

    def compose(self):
        with Vertical():
            yield Static(Content(self.title_text), classes="orch-modal-title")
            with VerticalScroll(classes="orch-modal-body"):
                yield Static(Content(self.context), markup=False)
            yield TextArea(self.initial, id="orch-text")
            yield Static("", classes="orch-modal-status", markup=False)
            with Horizontal(classes="orch-modal-buttons"):
                yield Button(self.label, id="orch-send", variant="primary")
                yield Button("Cancel", id="orch-cancel")

    def _text(self):
        return protocol.normalize(self.query_one("#orch-text", TextArea).text)

    def ready(self):
        text = self.query("#orch-text")
        return bool(text) and protocol.is_text(
            self._text(), self.limit, lines=True, empty=self.optional
        )

    def _fault(self):
        """Why what was typed cannot be sent, where that needs saying."""
        over = len(self._text().encode("utf-8", "replace")) > self.limit
        return f"Too long: {self.limit} bytes at most." if over else ""

    def on_text_area_changed(self):
        self.status(self._fault())
        self.refresh_submit()

    def sync(self, panel):
        problem = ""
        if not panel.writable(self.generation):
            problem = _STATUS_LOST
        elif not self.check(panel.run_view(self.run_id)):
            problem = self.gone
        self.hold(problem)

    def submit(self):
        action, payload, success = self.build(self._text())
        self.write(action, payload, success)


class _QuestionAnswer(_TextInput):
    """The planner's question, shown whole: answer it in words, or skip it."""

    DEFAULT_CSS = """
    _QuestionAnswer .orch-modal-body { max-height: 10; }
    _QuestionAnswer TextArea { height: 4; }
    """
    read_id = "#orch-question-scroll"

    def __init__(self, scope, generation, run_id, request, content):
        self.request_id = request["id"]
        super().__init__(
            scope,
            generation,
            run_id,
            title="Answer the planner",
            context=content,
            label="Send answer",
            limit=protocol.ANSWER_BYTES,
            build=lambda text: (
                "orch_answer",
                self._reply("once", text),
                "Answer sent.",
            ),
            check=lambda run: (
                run is not None
                and any(item["id"] == self.request_id for item in run["requests"])
            ),
            gone=error_text("request-gone"),
        )

    def _reply(self, answer, message):
        return {
            "run_id": self.run_id,
            "request_id": self.request_id,
            "answer": answer,
            "message": message,
        }

    def compose(self):
        with Vertical():
            yield Static(Content(self.title_text), classes="orch-modal-title")
            with _ReadScroll(classes="orch-modal-body", id="orch-question-scroll"):
                yield Static(self.context, markup=False)
            yield TextArea(id="orch-text")
            yield Static("", classes="orch-modal-status", markup=False)
            with _WrapRow(classes="orch-modal-buttons"):
                yield Button(self.label, id="orch-send", variant="primary")
                yield Button("Skip question", id="orch-skip")
                yield Button("Cancel", id="orch-cancel")

    def refresh_submit(self):
        super().refresh_submit()
        # Skipping allows nothing, so only a repeated key must not do it.
        for button in self.query("#orch-skip"):
            button.disabled = bool(self.problem) or self.busy or not self.armed()

    def on_button_pressed(self, event):
        if event.button.id == "orch-skip" and not event.button.disabled:
            self.write("orch_answer", self._reply("deny", ""), "Question skipped.")


class _FixForm(_TextInput):
    """A fix round: a message, comments on the diff and picked findings."""

    DEFAULT_CSS = """
    _FixForm > Vertical { height: 90%; }
    _FixForm .orch-modal-body { height: 1fr; max-height: 100%; }
    _FixForm TextArea { height: 4; }
    _FixForm Label { margin-top: 1; }
    _FixForm Checkbox { width: 1fr; height: auto; }
    """

    def __init__(self, scope, generation, run):
        result = run["result"]
        self.head, self.number = result["head"], _round_number(run) + 1
        self.fix = (run.get("round") or {}).get("fixes", 0) + 1  # of fix rounds
        self.needed = protocol.offered(run, "fix").get("needs_message", False)
        self.reviews = result["reviews"]
        # Of the last fix round, where it was not adopted.
        self.unused = result.get("unused_comments", [])
        self.restored = "\n".join(map(protocol.comment_line, self.unused))
        self.picked = {
            (pick["agent_id"], pick["number"])
            for pick in result.get("unused_findings", ())
        }
        message = result.get("unused_message", "")
        asked = "A message for the fixer is optional."
        if self.needed:
            asked = (
                "Nothing was found to fix, so say what to change: in a message, a "
                "comment or by ticking a finding."
            )
        if message or self.unused or self.picked:
            asked = (
                "What the last fix round was asked, which was not adopted, is "
                "filled in below."
            )
        super().__init__(
            scope,
            generation,
            run["id"],
            title=f"Start fix round {self.fix} of {protocol.ROUNDS}?",
            context=f"{protocol.FIX_TEXT}\n{asked}",
            label="Start fix round",
            limit=protocol.MESSAGE_BYTES,
            build=None,
            check=lambda run: _round_offered(run, "fix", self.head, self.number),
            gone=error_text("not-offered"),
            initial=message,
        )

    def compose(self):
        with Vertical():
            yield Static(Content(self.title_text), classes="orch-modal-title")
            with VerticalScroll(classes="orch-modal-body"):
                yield Static(Content(self.context), markup=False)
                if any(review["findings"] for review in self.reviews):
                    yield Label("Reviewer findings to settle (optional)")
                    yield Static(
                        "With comments or ticked findings, the fixer gets only the "
                        "ticked findings, not every requested change.",
                        markup=False,
                    )
                for review in self.reviews:
                    agent = review["agent_id"]
                    for number, finding in enumerate(review["findings"], 1):
                        yield Checkbox(
                            f"Reviewer {agent[1:]} · finding {number}",
                            (agent, number) in self.picked,
                            id=f"orch-pick-{agent}-{number}",
                        )
                        where = _line(finding["path"])
                        if finding["line"]:
                            where += f":{finding['line']}"
                        said = f"  {where}\n{_block(finding['text'], '    ')}"
                        yield Static(Content(said), markup=False)
                yield Label("Comments on the diff (optional), one per line")
                yield Static(Content(protocol.COMMENT_FORMAT), markup=False)
                lines = map(protocol.comment_line, self.unused)
                yield TextArea("\n".join(map(_line, lines)), id="orch-comments")
            yield Label("Message")
            yield TextArea(self.initial, id="orch-text")
            yield Static("", classes="orch-modal-status", markup=False)
            with _WrapRow(classes="orch-modal-buttons"):
                yield Button(self.label, id="orch-send", variant="primary")
                yield Button("Cancel", id="orch-cancel")

    def _comments(self):
        """``(comments, "")`` as typed, or ``([], problem)``."""
        text = protocol.normalize(self.query_one("#orch-comments", TextArea).text)
        if not text.strip():
            return [], ""
        if text == self.restored:  # a ":" in a path would not be read back
            return self.unused, ""
        comments, problem = protocol.parse_comments(text)
        return comments or [], problem

    def _picks(self):
        return [
            {"agent_id": review["agent_id"], "number": number}
            for review in self.reviews
            for number in range(1, len(review["findings"]) + 1)
            if self.query_one(
                f"#orch-pick-{review['agent_id']}-{number}", Checkbox
            ).value
        ]

    def _fault(self):
        problem = self._comments()[1]
        if len(self._picks()) > protocol.PICKED:
            problem = f"Tick at most {protocol.PICKED} findings."
        return super()._fault() or problem

    def ready(self):
        if not self.query("#orch-text") or self._fault():
            return False
        said = self._text().strip() or self._comments()[0] or self._picks()
        return bool(said) or not self.needed

    def on_mount(self):
        self.status(self._fault())

    def on_checkbox_changed(self):
        self.on_text_area_changed()

    def submit(self):
        payload = {
            "run_id": self.run_id,
            "head": self.head,
            "round": self.number,
            "message": self._text(),
        }
        if comments := self._comments()[0]:
            payload["comments"] = comments
        if picks := self._picks():
            payload["findings"] = picks
        self.write("orch_fix", payload, f"Fix round {self.fix} requested.")


class _PagedText(_OrchModal):
    """Read-only pages: the diff, a check's output or an agent's transcript."""

    AUTO_FOCUS = "#orch-pages"
    BINDINGS = [
        ("escape", "close", "Close"),
        ("space", "more", "Load more"),
        ("o", "next_check", "Next check"),
    ]
    following = None  # the check that "o" opens next

    def __init__(self, scope, generation, run_id, *, title, action, payload, follow):
        super().__init__(scope, generation, run_id)
        self.title_text, self.action_name, self.payload = title, action, payload
        self.follow = follow  # a transcript keeps being read
        self.head = None  # the diff's commit
        self.partial = ""  # an unfinished line, shown with the next page
        self.position = 0
        self.reading = False
        self.lost = False
        self.shown = 0

    def compose(self):
        with Vertical():
            yield Static(Content(self.title_text), classes="orch-modal-title")
            yield VerticalScroll(classes="orch-modal-body", id="orch-pages")
            yield Static("Loading…", classes="orch-modal-status", markup=False)
            with _WrapRow(classes="orch-modal-buttons"):
                yield Button("Load more", id="orch-more", disabled=True)
                if self.following is not None:
                    yield Button(
                        Content(f"Next check: {self.following} (o)"), id="orch-next"
                    )
                yield Button("Close", id="orch-cancel")

    def on_mount(self):
        self.read()
        if self.follow:
            self.set_interval(1, self.read)

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "orch-cancel":
            self.action_close()
        elif event.button.id == "orch-next":
            self.action_next_check()
        else:
            self.action_more()

    def action_next_check(self):
        if self.following is not None and not self.closed:
            self.close()
            self.panel.action_output(1)

    def action_more(self):
        if not self.query_one("#orch-more", Button).disabled:
            self.read(force=True)

    def read(self, force=False):
        if self.reading or self.closed or self.lost or self.position is None:
            return
        if not force and not self.follow and self.shown:
            return
        self.reading = True
        self.query_one("#orch-more", Button).disabled = True
        self.panel.read_page(self)

    def add(self, data, code):
        self.reading = False
        if self.closed or self.lost:
            return
        more = self.query_one("#orch-more", Button)
        if code == "results-loading":  # refused before anything was read
            self.status(error_text(code))
            self.set_timer(1, lambda: self.read(force=True))
            return
        if code is not None:
            self.status(error_text(code))
            more.disabled = False
            return
        pages = self.query_one("#orch-pages", VerticalScroll)
        at_end = pages.scroll_y >= pages.max_scroll_y
        if self.action_name == "orch_transcript":
            entries = data["entries"]
            if entries:
                parts = []
                for entry in entries:
                    kind = _KIND_WORDS[entry["kind"]]
                    parts.append((f"{kind}\n", "bold $primary"))
                    parts.append(_block(entry["text"]) + "\n")
                pages.mount(Static(Content.assemble(*parts), markup=False))
                self.shown += len(entries)
                self.position = data["next"] or entries[-1]["seq"] + 1
                if at_end:
                    self.call_after_refresh(pages.scroll_end, animate=False)
            more.disabled = data["next"] is None
            self.status(
                "Read-only transcript." if self.shown else "Nothing recorded yet."
            )
        else:
            # A page can end inside a line, whose rest would then look like a
            # line of its own: hold it for the next page.
            text, self.partial = self.partial + data["text"], ""
            if data["next"] is not None:
                end = text.rfind("\n") + 1
                text, self.partial = text[:end], text[end:]
            if text:
                text = text.removesuffix("\n")
                content = (
                    _diff_content(text)
                    if self.action_name == "orch_diff"
                    else Content("\n".join(map(_line, text.split("\n"))))
                )
                pages.mount(Static(content, markup=False))
                self.shown += 1
            self.position = data["next"]
            more.disabled = self.position is None
            end = "End." if self.shown else "Empty."
            self.status(
                end if self.position is None else "More below: press Load more."
            )
        more.display = self.action_name != "orch_transcript" or not more.disabled

    def sync(self, panel):
        lost = not panel.online(self.generation)
        if not lost and self.action_name == "orch_diff":
            run = panel.run_view(self.run_id)
            lost = run is not None and (
                run["result"] is None or run["result"]["head"] != self.head
            )
        if lost and not self.lost:
            # Stale text is removed rather than left looking current.
            self.lost = True
            self.query_one("#orch-pages", VerticalScroll).remove_children()
            self.query_one("#orch-more", Button).disabled = True
            self.status("These are no longer current. Close and open them again.")


class _GoalForm(_OrchModal):
    DEFAULT_CSS = """
    _GoalForm .orch-modal-body TextArea { height: 5; }
    _GoalForm Label { margin-top: 1; }
    _GoalForm #orch-overrides { height: auto; }
    _GoalForm .orch-switch { height: auto; margin-top: 1; }
    _GoalForm .orch-switch Label { width: 1fr; margin: 1 0 0 1; }
    """
    AUTO_FOCUS = "#orch-goal"
    submit_id = "orch-start"
    ROLES = (("planner", "Planner"), ("builder", "Builders"), ("reviewer", "Reviewers"))

    def __init__(self, scope, generation, *, goal, permissions, receipt, newest):
        super().__init__(scope, generation)
        self.goal, self.permissions = goal, permissions
        self.again = receipt  # an earlier start was not confirmed
        self.newest = newest
        self.models = frozenset()
        self.snapshot = None

    def compose(self):
        with Vertical():
            yield Static("New goal", classes="orch-modal-title", markup=False)
            with VerticalScroll(classes="orch-modal-body"):
                yield Static(
                    "Agents work in private copies of your committed files. Your "
                    "checkout is unchanged until you apply.",
                    markup=False,
                )
                yield Label(f"Goal (up to {protocol.GOAL_BYTES} bytes)")
                yield TextArea(self.goal, id="orch-goal")
                yield Label("Model")
                yield Select(
                    (),
                    disabled=True,
                    prompt="Loading enabled models…",
                    id="orch-model",
                )
                with Vertical(id="orch-overrides"):
                    for role, name in self.ROLES:
                        yield Label(f"{name} (optional)")
                        yield Select(
                            (),
                            disabled=True,
                            prompt="Same as Model",
                            id=f"orch-model-{role}",
                        )
                    yield Label("Second reviewer model (optional)")
                    yield Select(
                        (),
                        disabled=True,
                        prompt="Same as the first",
                        id="orch-model-reviewer2",
                    )
                    yield Static(protocol.REVIEWER2_TEXT, markup=False)
                with Horizontal(classes="orch-switch"):
                    yield RoundedSwitch(id="orch-reviewer-web")
                    yield Label("Reviewer 2 web access")
                yield Static(protocol.REVIEWER_WEB_TEXT, markup=False)
                yield Label("Agents at once")
                yield Select(
                    [(f"Up to {number}", number) for number in range(1, 5)],
                    value=protocol.DEFAULT_AGENTS,
                    allow_blank=False,
                    id="orch-agents-limit",
                )
                yield Label("Approval")
                yield Select(
                    [
                        ("Approve the plan first", "ask"),
                        ("Start right away", "start"),
                    ],
                    value="ask",
                    allow_blank=False,
                    id="orch-approval",
                )
                with Horizontal(classes="orch-switch"):
                    yield RoundedSwitch(id="orch-ask-first")
                    yield Label("Ask me questions first")
                yield Label("Permissions")
                yield Select(
                    [("Ask before commands", "ask"), ("Auto", "auto")],
                    value=self.permissions,
                    allow_blank=False,
                    id="orch-permissions",
                )
                yield Label("Base commit (HEAD or a full commit ID)")
                yield Input("HEAD", max_length=64, id="orch-base")
                yield Static(
                    "OpenCode's permission questions are not a security boundary; "
                    "the sandbox is. Auto never widens it.",
                    markup=False,
                )
            yield Static("", classes="orch-modal-status", markup=False)
            with Horizontal(classes="orch-modal-buttons"):
                yield Button(
                    "Start again" if self.again else "Start agents",
                    id="orch-start",
                    variant="primary",
                )
                yield Button("Cancel", id="orch-cancel")

    def on_mount(self):
        if self.again:
            self.status(self._unconfirmed())
        self.arm()
        self.refresh_submit()
        self.panel.read_models(self)

    def _unconfirmed(self):
        newest = f" Newest run listed: {_line(self.newest)}." if self.newest else ""
        return (
            "An earlier start was not confirmed. Check the run list before starting "
            f"again.{newest}"
        )

    def show_models(self, data, code):
        if self.closed:
            return
        if data:
            self.panel.keep_labels(data["models"])
        rows = [
            (item["label"] or item["model"], item["model"])
            for item in (data["models"] if data else ())
            if item["supported"]
        ]
        if not rows:
            self.status(
                error_text(code or "orch-models")
                if code or data["state"] == "failed"
                else "No enabled model with an API key was found."
            )
            return
        self.models = frozenset(ref for _, ref in rows)
        options = [
            (Content(f"{_line(label)} · {ref}" if label != ref else ref), ref)
            for label, ref in rows
        ]
        selects = [self.query_one("#orch-model", Select)] + [
            self.query_one(f"#orch-model-{role}", Select)
            for role in (*(role for role, _ in self.ROLES), "reviewer2")
        ]
        for select in selects:
            select.set_options(options)
            select.disabled = False
        selects[0].prompt = "Choose a model"
        hidden = len(data["models"]) - len(rows)
        if not self.problem and not self.again:
            self.status(
                f"{_count(hidden, 'model')} without a usable API key not listed."
                if hidden
                else ""
            )
        self.refresh_submit()

    def payload(self):
        """The start inputs, or None with a message while they are incomplete."""
        goal = protocol.normalize(self.query_one("#orch-goal", TextArea).text).strip()
        if not protocol.is_text(goal, protocol.GOAL_BYTES, lines=True, empty=False):
            self.status(f"Describe the goal in up to {protocol.GOAL_BYTES} bytes.")
            return None
        base = self.query_one("#orch-base", Input).value.strip() or "HEAD"
        if base != "HEAD" and not protocol.OBJECT_ID.fullmatch(base):
            self.status("Base must be HEAD or a full commit ID.")
            return None
        default = self.query_one("#orch-model", Select).value
        models = {}
        for role, _ in self.ROLES:
            value = self.query_one(f"#orch-model-{role}", Select).value
            models[f"{role}_model"] = default if value is Select.NULL else value
        if not self.models.issuperset(models.values()):
            self.status("Choose a model.")
            return None
        # Sent only when asked for, as an older coordinator takes no such key.
        options = {}
        second = self.query_one("#orch-model-reviewer2", Select).value
        if second is not Select.NULL and second != models["reviewer_model"]:
            options["reviewer2_model"] = second
        if self.query_one("#orch-reviewer-web", RoundedSwitch).value:
            options["reviewer_web"] = True
        if self.query_one("#orch-ask-first", RoundedSwitch).value:
            options["ask_first"] = True
        return {
            "base": base,
            "goal": goal,
            "approval": self.query_one("#orch-approval", Select).value,
            "permissions": self.query_one("#orch-permissions", Select).value,
            "max_agents": self.query_one("#orch-agents-limit", Select).value,
            "source": "textual",
            **models,
            **options,
        }

    def ready(self):
        return bool(self.models)

    def sync(self, panel):
        snapshot = panel.snapshot
        problem = ""
        if snapshot is None:
            problem = (
                "Factory status is unavailable. Your input is kept; starting is "
                "disabled until status returns. Cancel and press n to reconnect."
            )
        elif snapshot["unavailable"] is not None:
            problem = _sandbox_text(snapshot["unavailable"])
        elif not snapshot["owner"]:
            problem = error_text("owner-required")
        elif self.again and panel.awaiting_refresh:
            problem = "Reading the run list again…"
        self.hold(problem)

    def on_text_area_changed(self):
        self.panel.keep_draft(self.scope, self.query_one("#orch-goal", TextArea).text)

    def submit(self):
        payload = self.payload()
        if payload is not None and self.panel.start(self, payload):
            self.busy = True
            self.status("Starting…")
            self.refresh_submit()

    def started(self, code):
        self.busy = False
        if code is None:
            self.close()
            return
        if code == "unverified":
            self.again = True
            self.query_one("#orch-start", Button).label = "Start again"
            self.status(
                "Start was not confirmed and was not resent. Check the run list "
                "before starting again."
            )
        else:
            self.status(error_text(code))
        self.refresh_submit()


class OrchPanel(Vertical, can_focus=True):
    DEFAULT_CSS = """
    OrchPanel { height: 1fr; min-height: 12; }
    OrchPanel.-idle { height: auto; min-height: 1; }
    OrchPanel.-idle > #orch-body, OrchPanel.-idle > #orch-keys { display: none; }
    OrchPanel Static { height: auto; }
    OrchPanel _WrapRow { height: auto; }
    #orch-bar { background: $surface; }
    #orch-summary { width: auto; margin: 0 1; }
    #orch-body { height: 1fr; }
    #orch-runs {
        width: 30; height: 1fr; padding: 0; border: round $primary 25%;
        background: $surface; text-wrap: nowrap; text-overflow: ellipsis;
    }
    #orch-runs:focus { border: round $accent; }
    #orch-runs > .option-list--option-highlighted,
    #orch-runs:focus > .option-list--option-highlighted {
        background: $primary 22%; color: $text; text-style: none;
    }
    #orch-main { width: 1fr; height: 1fr; border: round $primary 45%; }
    #orch-scroll { height: 1fr; padding: 0 1; scrollbar-gutter: stable; }
    #orch-head, #orch-plan, #orch-result, #orch-notes { margin-bottom: 1; }
    #orch-agents { height: auto; max-height: 13; margin-bottom: 1; }
    #orch-card {
        height: auto; margin-bottom: 1; padding: 0 1;
        border: round $warning 60%; background: $warning 8%;
    }
    #orch-card-scroll { height: auto; max-height: 9; }
    OrchPanel.-medium #orch-runs { width: 24; }
    OrchPanel.-short #orch-runs, OrchPanel.-short #orch-main { border: none; }
    OrchPanel.-short #orch-main { border-left: solid $primary 25%; }
    OrchPanel.-short #orch-head { margin-bottom: 0; }
    OrchPanel.-short #orch-card {
        dock: bottom; margin: 0; border: none; border-top: solid $warning 60%;
        background: $surface;
    }
    OrchPanel.-short #orch-card-scroll { max-height: 6; }
    OrchPanel.-narrow #orch-runs { width: 1fr; }
    OrchPanel.-narrow #orch-main { display: none; border: none; }
    OrchPanel.-narrow.-detail #orch-main { display: block; }
    OrchPanel.-narrow.-detail #orch-runs { display: none; }
    """
    BINDINGS = [
        Binding("n", "new_goal", "New goal", show=False),
        Binding("g", "start_factory", "Start Factory", show=False),
        Binding("P", "permissions", "Permissions", show=False),
        Binding("space", "pause", "Pause", show=False),
        Binding("X", "stop_run", "Stop run", show=False),
        Binding("y", "answer('once')", "Allow once", show=False),
        Binding("Y", "answer('run')", "Allow for this run", show=False),
        Binding("d", "answer('deny')", "Deny", show=False),
        Binding("r", "reply", "Reply", show=False),
        Binding("right_square_bracket", "next_request", "Next question", show=False),
        Binding("m", "message", "Message", show=False),
        Binding("e", "retry", "Retry", show=False),
        Binding("x", "stop_agent", "Stop agent", show=False),
        Binding("t", "transcript", "Transcript", show=False),
        Binding("p", "plan", "Plan", show=False),
        Binding("v", "diff", "Diff", show=False),
        Binding("o", "output", "Check output", show=False),
        Binding("a", "apply", "Apply", show=False),
        Binding("f", "fix", "Fix", show=False),
        Binding("M", "move_onto", "Move", show=False),
        Binding("V", "verify", "Verify again", show=False),
        Binding("R", "recover", "Recover apply", show=False),
        Binding("D", "discard", "Discard", show=False),
        Binding("delete", "delete_run", "Delete run", show=False),
        Binding("escape", "back", "Runs", show=False),
    ]

    def __init__(self):
        super().__init__(classes="-idle")
        self._scope = None
        self.snapshot = None  # the last good orch_snapshot; None while offline
        self._workspace = None  # selected, running or not
        self._saved = []  # its saved runs while no coordinator serves them
        self._run = None  # the selected run's view
        self._run_error = None  # (run ID, code) when its last read failed
        self._selected = None
        self._offline = "unavailable"
        self._reading = False
        self._last_read = 0
        self._read_revision = 0
        self.mutating = False
        self.awaiting_refresh = False
        self._agent = None
        self._request = None
        self._answers = ()  # what the shown question can be answered with
        self._request_picked = None
        self._armed_at = 0
        self.arm_seconds = _ARM_SECONDS
        self._labels = {}  # model names, once the start form has loaded them
        self._drafts = {}
        self._receipts = {}  # workspace: (inputs, request key) of an unsure start
        self.permissions = "ask"
        self._output = (None, 0)  # the check whose output was last opened
        self._rows = None
        self._columns = None
        self._opening = False

    # ---- layout -------------------------------------------------------------
    def compose(self):
        with _WrapRow(id="orch-bar"):
            yield Static("", id="orch-summary", markup=False)
            yield _Action("new_goal", "n", "New goal", id="orch-do-new_goal")
            yield _Action("permissions", "P", "Ask", id="orch-do-permissions")
            yield _Action("pause", "Space", "Pause", id="orch-do-pause")
            yield _Action("stop_run", "X", "Stop run", id="orch-do-stop_run")
        yield Static("", id="orch-notice", markup=False)
        with Horizontal(id="orch-body"):
            yield OptionList(id="orch-runs")
            with Vertical(id="orch-main"):
                with VerticalScroll(id="orch-scroll"):
                    yield Static("", id="orch-head", markup=False)
                    yield Static("", id="orch-plan", markup=False)
                    yield DataTable(
                        id="orch-agents", cursor_type="row", zebra_stripes=True
                    )
                    with Vertical(id="orch-card"):
                        with VerticalScroll(id="orch-card-scroll"):
                            yield Static("", id="orch-question", markup=False)
                        with _WrapRow(id="orch-answers"):
                            for action, key, label in (
                                ("answer('once')", "y", "Allow once"),
                                ("answer('run')", "Y", "Allow for this run"),
                                ("answer('deny')", "d", "Deny"),
                                ("reply", "r", "Reply"),
                                ("next_request", "]", "Next"),
                            ):
                                name = action.partition("(")[0]
                                if "'" in action:
                                    name += "-" + action.split("'")[1]
                                yield _Action(action, key, label, id=f"orch-do-{name}")
                    yield Static("", id="orch-result", markup=False)
                    yield Static("", id="orch-notes-title", markup=False)
                    yield Static("", id="orch-notes", markup=False)
                    yield Static("", id="orch-agent", markup=False)
        with _WrapRow(id="orch-keys"):
            for action, key, label in (
                ("back", "Esc", "Runs"),
                ("open", "Enter", "Open run"),
                ("start_factory", "g", "Start Factory"),
                ("recover", "R", "Recover apply"),
                ("apply", "a", "Apply"),
                ("fix", "f", "Fix"),
                ("move_onto", "M", "Move"),
                ("verify", "V", "Verify again"),
                ("plan", "p", "Plan"),
                ("transcript", "t", "Transcript"),
                ("message", "m", "Message"),
                ("retry", "e", "Retry"),
                ("stop_agent", "x", "Stop agent"),
                ("diff", "v", "Diff"),
                ("output", "o", "Check output"),
                ("discard", "D", "Discard"),
                ("delete_run", "Del", "Delete run"),
            ):
                yield _Action(action, key, label, id=f"orch-do-{action}")

    def on_mount(self):
        self.query_one("#orch-card").display = False
        self._render_all()

    def on_resize(self, event):
        width, short = event.size.width, self.app.size.height < 32
        self.set_class(width < 64, "-narrow")
        self.set_class(64 <= width < 90, "-medium")
        if short != self.has_class("-short"):
            self.set_class(short, "-short")
        self.call_after_refresh(self._resized)

    def _resized(self):
        if self.is_attached:
            self._render_bar()
        if self.is_attached and self._run is not None:
            self._render_main()
            self._render_controls()

    # ---- state --------------------------------------------------------------
    def activate(self):
        """The Factory tab was opened: take the keys and read at once."""
        focused = self.screen.focused
        pane = self.app.query_one("#factory")
        # Not "is it still visible": the old tab's widget looks so until the
        # next refresh, and is only blurred after that.
        if focused is None or pane not in focused.ancestors_with_self:
            # The picker takes its focus back after a choice; go after it.
            self.call_after_refresh(self._take_focus)
        self._last_read = 0
        self.refresh_snapshot()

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
        # An unreadable container is not a changed one, so windows can wait.
        unreadable = item is not None and item.get("state") == "unavailable"
        for screen in self._modals():
            if (
                item is None
                or item["workspace_id"] != screen.scope[0]
                or not (unreadable or scope == screen.scope)
            ):
                self._close(screen, _WORKSPACE_CHANGED)
        workspace = None
        if self.app.backend.box is not None and not self.app.demo and item:
            workspace = item["workspace_id"]
        if scope == self._scope and workspace == self._workspace:
            return
        self._scope, self._workspace = scope, workspace
        self._selected = None
        self._labels = {}
        self.awaiting_refresh = False
        self._go_offline("unavailable", force=True)
        self._last_read = 0
        self.refresh_snapshot()

    def _modals(self):
        return [
            screen
            for screen in self.app.screen_stack
            if isinstance(screen, _OrchModal) and not screen.closed
        ]

    def _close(self, screen, reason):
        screen.close()
        self.app._message(reason)
        self.app.notify(reason, severity="warning", markup=False)

    def _pane_active(self):
        return self.app.query_one("#content", TabbedContent).active == "factory"

    def _current(self):
        app = self.app
        return (
            self._scope is not None
            and self._scope[0] == app.selected
            and not app._clipboard_private()
            and not app._maintenance_busy
        )

    def online(self, generation):
        return (
            self.snapshot is not None
            and self.snapshot["generation"] == generation
            and self._current()
        )

    def writable(self, generation):
        return (
            self.online(generation)
            and not self.app.read_only
            and not self.mutating
            and not self.awaiting_refresh
        )

    def run_view(self, run_id):
        """The held view of ``run_id``, or None when it is not the shown run."""
        if self._run is not None and self._run["id"] == run_id:
            return self._run
        return None

    def _take_focus(self):
        """Focus the run list, or the panel while there is no list to focus."""
        runs = self.query_one("#orch-runs")
        rows = self.snapshot["runs"] if self.snapshot else self._saved
        listed = rows and runs.display
        if self._pane_active() and self.app.screen is self.screen:
            # Set at once, so a read that lands next sees where the focus is.
            self.screen.set_focus(runs if listed else self)

    def _focus_run(self):
        table = self.query_one("#orch-agents")
        self.screen.set_focus(table if table.display else self)

    def keep_draft(self, scope, text):
        self._drafts[scope[0]] = text

    def _go_offline(self, code, saved=(), *, force=False):
        """Drop everything read earlier, so nothing stale looks current."""
        saved = list(saved)
        if (
            not force
            and self.snapshot is None
            and self._run is None
            and code == self._offline
            and saved == self._saved
        ):
            return  # nothing changed, so keep the user's text selection
        self.snapshot = self._run = self._request = None
        self._offline, self._saved = code, saved
        if saved and self._selected not in [row["id"] for row in saved]:
            self._selected = default_run(saved)
        if not self.is_attached:
            return
        if any(self in widget.ancestors for widget in self.screen.selections):
            self.screen.clear_selection()
        self._render_all()
        self._review_modals()

    def refresh_snapshot(self, interval=0):
        if (
            self._workspace is None
            or self._reading
            or self.mutating
            or time.monotonic() - self._last_read < interval
        ):
            return
        self._reading = True
        self._last_read = time.monotonic()
        if self._scope is None:
            self._read_saved(self._workspace, self._read_revision)
            return
        held = None
        if self._run and not loading(self._run):
            # A run still loading its saved results is read again until it has them.
            held = (self._run["id"], self._run["revision"])
        self._read(
            self._scope,
            self._read_revision,
            self._selected,
            held,
            self._pane_active(),
        )

    def _saved_rows(self, workspace):
        """The saved runs, read from private state; nothing is started. Off-loop."""
        try:
            path, _ = self.app.backend.box.find_workspace(workspace_id=workspace)
            return ([] if path is None else _daemon().saved_runs(path)), None
        except Exception as error:
            return [], getattr(error, "code", None)

    @work(thread=True, group="factory-orch", exit_on_error=False)
    def _read_saved(self, workspace, revision):
        rows, code = self._saved_rows(workspace)
        if self.app.is_running:
            self.app.call_from_thread(
                self._finish_saved, workspace, revision, rows, code
            )

    def _finish_saved(self, workspace, revision, rows, code):
        self._reading = False
        if not self.is_attached:
            return
        if (
            workspace != self._workspace
            or self._scope is not None
            or revision != self._read_revision
        ):
            self._last_read = 0
            self.refresh_snapshot()
            return
        self._go_offline(code or "unavailable", rows)

    @work(thread=True, group="factory-orch", exit_on_error=False)
    def _read(self, scope, revision, selected, held, wanted):
        app = self.app
        snapshot = run = None
        code = failed = None
        saved = []
        try:
            client = _client()
            options = {"state_root": app.backend.box.state_root()}
            snapshot = client.orch(scope[0], "orch_snapshot", **options)
            options["generation"] = snapshot["generation"]
            rows = {row["id"]: row for row in snapshot["runs"]}
            target = selected if selected in rows else default_run(snapshot["runs"])
            if (
                wanted
                and target is not None
                and held != (target, rows[target]["revision"])
            ):
                try:
                    run = client.orch(
                        scope[0],
                        "orch_run",
                        {
                            "run_id": target,
                            "extras": True,
                            "rounds": True,
                            "replies": True,
                            "said": True,
                            "messages": True,
                            "writes": True,
                        },
                        **options,
                    )["run"]
                except client.FactoryError as error:
                    # One unreadable run must not take the whole list away.
                    if error.code == "unavailable":
                        raise
                    failed = (target, error.code)
        except Exception as error:
            code = getattr(error, "code", "unavailable")
            snapshot = None
            if code == "unavailable":  # no coordinator answers
                saved, failure = self._saved_rows(scope[0])
                code = failure or code
        if app.is_running:
            app.call_from_thread(
                self._finish_read,
                scope,
                revision,
                snapshot,
                run,
                code or failed,
                saved,
            )

    def _finish_read(self, scope, revision, snapshot, run, code, saved=()):
        self._reading = False
        if not self.is_attached:
            return
        if scope != self._scope or revision != self._read_revision:
            self._last_read = 0
            self.refresh_snapshot()
            return
        if snapshot is None:
            self.awaiting_refresh = False
            self._go_offline(code or "unavailable", saved)
            return
        replaced = (
            self.snapshot is not None
            and self.snapshot["generation"] != snapshot["generation"]
        )
        if replaced:
            self._run = self._request = None
            self._labels = {}
            for screen in self._modals():
                if isinstance(screen, _GoalForm):
                    screen.generation = snapshot["generation"]
                else:
                    self._close(screen, _COORDINATOR_CHANGED)
        error, self._run_error = self._run_error, code
        if code is not None:
            self._run = None
        unchanged = (
            snapshot == self.snapshot
            and run is None
            and error == code
            and not self.awaiting_refresh
        )
        self.snapshot, self._offline, self._saved = snapshot, None, []
        self.awaiting_refresh = False
        ids = [row["id"] for row in snapshot["runs"]]
        if self._selected not in ids:
            self._selected = default_run(snapshot["runs"])
        if run is not None and run["id"] == self._selected:
            self._run = run
        if self._run is not None and self._run["id"] != self._selected:
            self._run = None
        if unchanged:
            return
        self._render_all()
        self._review_modals()
        if (
            self._run is None
            and code is None
            and self._selected is not None
            and self._pane_active()
        ):
            self._last_read = 0
            self.refresh_snapshot()

    def _review_modals(self):
        for screen in self._modals():
            if screen.is_mounted:
                screen.sync(self)

    # ---- rendering ------------------------------------------------------------
    def _render_all(self):
        if not self.is_attached or not self.query("#orch-summary"):
            return
        self.set_class(self.snapshot is None and not self._saved, "-idle")
        self._render_bar()
        self._render_runs()
        self._render_main()
        self._render_controls()
        self._render_badge()

    def _render_bar(self):
        snapshot = self.snapshot
        notice = ""
        if snapshot is None:
            if self.app.demo:
                text = "Factory is not part of the synthetic demo."
            elif self._saved:
                text = (
                    f"Factory is not running · {_count(len(self._saved), 'saved run')}."
                )
                if self._offline == "storage":
                    notice = error_text(self._offline)
            elif self._scope is None:
                text = "Factory offline: the workspace is not running."
            else:
                text = "Factory offline."
                if self._offline in ("orch-unsupported", "storage"):
                    notice = error_text(self._offline)
            summary = Content.assemble(("Goals and agents · ", "bold"), text)
        else:
            working = sum(row["group"] == "working" for row in snapshot["runs"])
            slots = snapshot["slots"]
            summary = Content.assemble(
                ("Factory  " if self.size.width >= 110 else "", "bold $primary"),
                (f"{snapshot['attention']} need you  ", "$warning"),
                (f"{working} working  ", "$primary"),
                (f"{slots['used']}/{slots['total']} agent slots", "$text-muted"),
                (" · read only" if self.app.read_only else "", "$text-muted"),
            )
            if snapshot["unavailable"] is not None:
                notice = _sandbox_text(snapshot["unavailable"])
            elif not snapshot["runs"]:
                notice = "No runs yet. Press n to describe a goal."
        self.query_one("#orch-summary", Static).update(summary)
        widget = self.query_one("#orch-notice", Static)
        widget.update(Content(notice))
        widget.display = bool(notice)

    def _render_runs(self):
        runs = self.query_one("#orch-runs", OptionList)
        rows = self.snapshot["runs"] if self.snapshot else self._saved
        keys = [
            (
                row["id"],
                row["group"],
                row["title"],
                row["summary"],
                row["paused"],
                row.get("recoverable"),
            )
            for row in rows
        ]
        if keys != self._rows:
            self._rows = keys
            options = []
            for group, heading, colour in _GROUPS:
                members = [row for row in rows if row["group"] == group]
                if not members:
                    continue
                options.append(
                    Option(
                        Content.styled(
                            f"{heading} ({len(members)})", "bold $text-muted"
                        ),
                        disabled=True,
                    )
                )
                for row in members:
                    summary = row["summary"] or row["state"].replace("_", " ")
                    if row["paused"]:
                        summary = f"paused · {summary}"
                    if row.get("recoverable"):
                        summary = f"recover · {summary}"
                    options.append(
                        Option(
                            Content.assemble(
                                ("  " + _line(row["title"] or row["id"]), "bold"),
                                "\n  ",
                                (_line(summary), colour),
                            ),
                            id=row["id"],
                        )
                    )
            with runs.prevent(OptionList.OptionHighlighted):
                scroll = runs.scroll_y
                runs.clear_options()
                runs.add_options(options)
                runs.scroll_y = scroll
        if any(row["id"] == self._selected for row in rows):
            index = runs.get_option_index(self._selected)
            if runs.highlighted != index:
                with runs.prevent(OptionList.OptionHighlighted):
                    runs.highlighted = index
        if self.screen.focused is self and rows and self._pane_active():
            runs.focus()

    def _render_main(self):
        run = self._run
        head = self.query_one("#orch-head", Static)
        for selector in (
            "#orch-plan",
            "#orch-agents",
            "#orch-result",
            "#orch-notes-title",
            "#orch-notes",
            "#orch-agent",
        ):
            self.query_one(selector).display = run is not None
        if run is None:
            self.query_one("#orch-card").display = False
            self._request = None
            text = "Loading the run…" if self._selected else "No run selected."
            if self._run_error and self._run_error[0] == self._selected:
                text = f"This run could not be read. {error_text(self._run_error[1])}"
            saved = next(
                (row for row in self._saved if row["id"] == self._selected), None
            )
            head.update(Content(text) if saved is None else self._saved_content(saved))
            return
        # Room for the scrollbar, which appears once the run is longer than the pane.
        width = self.query_one("#orch-scroll").content_size.width - 2
        waiting = loading(run) and not self.snapshot["owner"]
        parts = [
            Content.styled(_line(run["title"] or run["id"]), "bold"),
            stage_line(run["stages"], width if width > 0 else 40),
            Content.styled(
                f"{state_text(run, '(R)')} Permissions: "
                f"{_PERMISSION_WORDS[run['permissions']]}.",
                "$warning" if run.get("recoverable") else "$text-muted",
            ),
        ]
        if run.get("system_installs"):
            parts.append(Content.styled(protocol.SYSTEM_INSTALLS_TEXT, "$warning"))
        if second := run["models"].get("reviewer2"):
            words = f"Second reviewer: {second}. {protocol.REVIEWER2_TEXT}"
            parts.append(Content.styled(words, "$text-muted"))
        if run.get("reviewer_web"):
            parts.append(Content.styled(protocol.REVIEWER_WEB_TEXT, "$warning"))
        if usage := run.get("usage"):
            parts.append(Content.styled(f"Used: {usage['text']}", "$text-muted"))
        if latest := run.get("round"):
            parts.append(Content.styled(_line(latest["text"]), "$warning"))
        if detail := stage_detail(run):
            parts.append(Content.styled(_line(detail), "$warning"))
        if notes := protocol.unrestored_notes(run):
            heading, left, remedy = notes
            paths = [f"  {_line(path)}" for path in run["unrestored"]["paths"]]
            lines = "\n".join(filter(None, [heading, *paths, left, remedy]))
            parts.append(Content.styled(lines, "$warning"))
        if waiting:
            parts.append(Content.styled(error_text("owner-required"), "$warning"))
        for warning in run["warnings"]:
            parts.append(Content.styled(protocol.WARNING_TEXT[warning], "$warning"))
        if run["truncated"]:
            parts.append(
                Content.styled("Too large: some detail is not shown.", "$warning")
            )
        head.update(Content("\n").join(parts))
        self._render_agents()
        self._render_card()
        plan = self.query_one("#orch-plan", Static)
        plan.display = run["state"] == "awaiting_plan" and run["plan"] is not None
        if plan.display:
            plan.update(plan_content(run))
        result = self.query_one("#orch-result", Static)
        result.display = run["result"] is not None
        if result.display:
            # Room for the bar before a reply.
            wrap = max(16, width - 4) if width > 0 else 40
            result.update(result_content(run, wrap))
        self._render_notes()

    def _saved_content(self, row):
        """All that is known of a run while no coordinator serves it."""
        parts = [
            (_line(row["id"]) + "\n", "bold"),
            f"State: {row['state']} · {_line(row['summary'])}\n",
            (
                "Factory is not running, so only these saved facts are shown.\n",
                "$text-muted",
            ),
        ]
        if row["recoverable"]:
            parts.append(
                (
                    "An apply did not finish cleanly; recover it once it runs.\n",
                    "$warning",
                )
            )
        if self._scope is None:
            parts.append(("Open the workspace with 'oc-box start' first.", "$warning"))
        elif not self.app.read_only:
            parts.append(("Press g to start Factory and open this run.", "$warning"))
        return Content.assemble(*parts)

    def _agent_rows(self):
        """Agent table rows; two queued reviewers share one, as they start together."""
        agents = list(self._run["agents"])
        queued = [
            agent
            for agent in agents
            if agent["role"] == "reviewer" and agent["state"] == "queued"
        ]
        if len(queued) == 2 and queued[0]["model"] == queued[1]["model"]:
            index = agents.index(queued[0])
            agents.remove(queued[1])
            agents[index] = {**queued[0], "name": "2 reviewers"}
        return agents

    def keep_labels(self, models):
        """Model names from the catalog the start form asked for."""
        self._labels = {item["model"]: item["label"] for item in models}
        if self._run is not None:
            self._render_agents()

    def _model_name(self, ref):
        return _line(self._labels.get(ref) or ref.partition("/")[2] or ref)

    def _render_agents(self):
        table = self.query_one("#orch-agents", DataTable)
        width = self.query_one("#orch-scroll").size.width - 2
        if width <= 0:
            width = max(30, self.size.width - 34)
        wide = width >= 60
        columns = (
            (("Agent", 12), ("Model", 18), ("State", 10))
            if wide
            else (("Agent", 11), ("State", 9))
        )
        used = sum(size for _, size in columns) + 2 * (len(columns) + 1)
        columns = (*columns, ("Latest", max(12, width - used)))
        if columns != self._columns:
            self._columns = columns
            table.clear(columns=True)
            for label, size in columns:
                table.add_column(label, width=size)
        variables = self.app.get_css_variables()
        rows = []
        for agent in self._agent_rows():
            group = agent["group"]
            word = _AGENT_WORDS[agent["state"]]
            colour = "warning" if group == "needs_you" else None
            if group == "needs_you":
                word = "Needs you"
            elif agent["state"] == "done":
                colour = "success"
            elif agent["state"] in ("working", "preparing", "finishing"):
                colour = "primary"
            elif agent["state"] in ("failed", "stopped"):
                colour = "error"
            style = variables.get(colour, "") if colour else "dim"
            cells = [Text(_line(agent["name"]), no_wrap=True, overflow="ellipsis")]
            if wide:
                cells.append(
                    Text(
                        self._model_name(agent["model"]),
                        no_wrap=True,
                        overflow="ellipsis",
                    )
                )
            cells.append(Text(word, style=style, no_wrap=True))
            cells.append(
                Text(_line(agent["latest"]), no_wrap=True, overflow="ellipsis")
            )
            rows.append((agent["id"], cells))
        ids = [key for key, _ in rows]
        table.display = bool(rows)  # no lone header for a run without agents
        if self._agent not in ids:
            waiting = [
                request["agent_id"]
                for request in self._run["requests"]
                if request["agent_id"] in ids
            ]
            self._agent = waiting[0] if waiting else (ids[0] if ids else None)
        scroll = table.scroll_offset
        with table.prevent(DataTable.RowHighlighted):
            table.clear()
            for key, cells in rows:
                table.add_row(*cells, key=key)
            if self._agent in ids:
                table.move_cursor(row=ids.index(self._agent), scroll=False)
        table.scroll_to(y=scroll.y, animate=False, force=True)
        self._render_agent()

    def _agent_record(self, agent_id=None):
        agent_id = agent_id or self._agent
        if self._run is None:
            return None
        return next(
            (agent for agent in self._run["agents"] if agent["id"] == agent_id), None
        )

    def _render_agent(self):
        widget = self.query_one("#orch-agent", Static)
        agent = self._agent_record()
        failure = agent and agent.get("failure")
        usage = agent and agent.get("usage")
        if agent is None or not (agent["task"] or agent["changes"] or failure or usage):
            widget.display = False
            return
        widget.display = True
        parts = []
        if usage:
            parts.append(f"{_line(agent['name'])} used {usage['text']}\n")
        if failure:
            attempt = f"attempt {agent['attempt']} of {protocol.ATTEMPTS}"
            words = f"Failed ({attempt}): {failure['text']} {failure['no_retry']}"
            parts.append((_line(words.strip()) + "\n", "$error"))
        if agent["task"]:
            parts.append((f"{_line(agent['name'])}: ", "bold"))
            parts.append((_line(agent["task"]), "$text-muted"))
        if agent["changes"]:
            if agent["task"]:
                parts.append("\n")
            parts.append(f"Changes so far · {_count(agent['changes_total'], 'file')}")
            for change in agent["changes"]:
                parts.append(f"\n  {_line(change['path'])}")
                parts.extend(_delta(change))
        widget.update(Content.assemble(*parts))

    def _shown_request(self):
        """The picked question, else the selected agent's, else the oldest."""
        requests = self._run["requests"] if self._run else []
        for wanted, value in (("id", self._request_picked), ("agent_id", self._agent)):
            for request in requests:
                if request[wanted] == value:
                    return request
        return requests[0] if requests else None

    def _render_card(self):
        card = self.query_one("#orch-card")
        request = self._shown_request()
        card.display = request is not None
        if request is None:
            self._request = None
            return
        # A planner's question is answered in its own window, so only "d" is here.
        self._answers = (
            ("deny",) if _question(request) else protocol.request_answers(request)
        )
        shown = (self._run["id"], request["id"])
        if shown != self._request:
            self._request = shown
            # Whatever changed it, even "]", an answer waits until it was shown:
            # a fast second key would act on text not yet laid out.
            self._armed_at = time.monotonic() + self.arm_seconds
            self.query_one("#orch-card-scroll", VerticalScroll).scroll_home(
                animate=False
            )
        total = len(self._run["requests"])
        self.query_one("#orch-question", Static).update(
            question_content(request, self._agent_record(request["agent_id"]))
        )
        if total > 1:
            number = self._run["requests"].index(request) + 1
            self.query_one("#orch-do-next_request", _Action).label = _key_label(
                "]", f"{number} of {total}"
            )

    def _render_notes(self):
        width = self.query_one("#orch-scroll").scrollable_content_region.width or 60
        self.query_one("#orch-notes-title", Static).update(
            Content.assemble(
                ("Notes", "bold"),
                (
                    "  delivered by the coordinator · reviewers get none",
                    "$text-muted",
                ),
            )
        )
        self.query_one("#orch-notes", Static).update(notes_content(self._run, width))

    def _render_badge(self):
        count = self.snapshot["attention"] if self.snapshot else 0
        number = [key for _, key in self.app.SECTIONS].index("factory") + 1
        label = f"{number} Factory"
        try:
            button = self.app.screen_stack[0].query_one("#nav-factory", Button)
        except NoMatches:
            return
        wanted = (
            Content.assemble(label, " ", (f" {count} ", "bold reverse $warning"))
            if count
            else Content(label)
        )
        if str(button.label) != str(wanted):
            button.label = wanted

    def _render_controls(self):
        snapshot, run = self.snapshot, self._run
        permissions = self.query_one("#orch-do-permissions", _Action)
        permissions.label = _key_label("P", f"New goals: {self.permissions}")
        pause = self.query_one("#orch-do-pause", _Action)
        pause.label = _key_label(
            "Space", "Resume" if run and run["paused"] else "Pause"
        )
        apply = self.query_one("#orch-do-apply", _Action)
        apply.label = _key_label(
            "a",
            "Approve plan" if run and run["state"] == "awaiting_plan" else "Apply",
        )
        short = self.has_class("-short") or self.has_class("-medium")
        shown = next(
            (
                item
                for item in (run["requests"] if run else ())
                if (run["id"], item["id"]) == self._request
            ),
            None,
        )
        asked = shown is not None and _asked(shown)
        question = shown is not None and _question(shown)
        for name, key, label in (
            ("answer-deny", "d", "Skip" if question else "Deny"),
            ("reply", "r", "Answer" if question else "Reply"),
        ):
            self.query_one(f"#orch-do-{name}", _Action).label = _key_label(key, label)
        for name, key, label, brief in (
            ("once", "y", "Approve", "Approve")
            if asked
            else ("once", "y", "Allow once", "Once"),
            ("run", "Y", "Allow for this run", "This run"),
        ):
            self.query_one(f"#orch-do-answer-{name}", _Action).label = _key_label(
                key, brief if short else label
            )
        drops = _offer(run, "drop", self._agent)
        self.query_one("#orch-do-stop_agent", _Action).label = _key_label(
            "x", "Drop task" if drops else "Stop agent"
        )
        busy = self.mutating or self.awaiting_refresh
        for button in self.query(_Action):
            action, _, argument = button.orch_action.partition("(")
            arguments = (argument.strip("')"),) if argument else ()
            offered = self._offered(action, arguments)
            button.display = offered
            button.disabled = busy and action not in (
                "back",
                "open",
                "plan",
                "transcript",
                "diff",
                "output",
                "next_request",
                "permissions",
            )
            button.target = (
                self._request
                if action in ("answer", "reply")
                else ((run["id"], self._agent) if run else None)
            )
        if snapshot is None:
            self.query_one("#orch-do-new_goal").display = self._offered("new_goal", ())
        self.refresh_bindings()

    # ---- what can be done ----------------------------------------------------
    def _offered(self, action, parameters):
        """Whether an action applies now, apart from a write being in flight."""
        app = self.app
        if not self._current():
            return False
        writer = not app.read_only
        if action == "new_goal":
            # The one action offered offline: it may start the coordinator.
            return writer and self._offline != "orch-unsupported"
        if action == "permissions":
            return writer and self.snapshot is not None
        listing = self.has_class("-narrow") and not self.has_class("-detail")
        if action == "back":
            return self.has_class("-narrow") and self.has_class("-detail")
        if action == "open":
            return listing and self._selected is not None
        if action == "start_factory":
            return writer and bool(self._saved) and self.snapshot is None
        if listing and action in (
            "message",
            "stop_agent",
            "retry",
            "transcript",
            "fix",
            "move_onto",
            "verify",
        ):
            return False
        run = self._run
        if run is None or self.snapshot is None:
            return False
        if action == "pause" or action == "stop_run":
            return writer and _active(run)
        if action == "answer":
            return (
                writer and self._request is not None and parameters[0] in self._answers
            )
        if action == "reply":
            return writer and self._request is not None
        if action == "next_request":
            return len(run["requests"]) > 1
        agent = self._agent_record()
        if action == "retry":
            return writer and agent is not None and _offer(run, "retry", agent["id"])
        if action == "stop_agent" and agent and _offer(run, "drop", agent["id"]):
            return writer
        if action in ("message", "stop_agent"):
            return (
                writer
                and agent is not None
                and agent["role"] == "builder"
                and not _finished(agent)
            )
        if action == "transcript":
            return agent is not None
        if action in ("fix", "move_onto", "verify"):
            kind = "move" if action == "move_onto" else action
            return writer and protocol.offered(run, kind) is not None
        if action == "plan":
            return run["plan"] is not None
        if action == "diff":
            return run["result"] is not None and bool(run["result"]["files"])
        if action == "output":
            return bool(checks_with_output(run))
        if action == "apply":
            if run["state"] == "awaiting_plan":
                return writer and run["plan"] is not None
            return writer and run["state"] == "ready" and run["result"] is not None
        if action == "recover":
            return writer and bool(run.get("recoverable"))
        if action == "discard":
            return (
                writer
                and run["state"] != "discarded"
                and not run.get("recoverable")
                and not _active(run)
                and (run["result"] is not None or protocol.keeps_work(run))
            )
        if action == "delete_run":
            return writer and protocol.removable(run)
        return False

    def check_action(self, action, parameters):
        if action in (
            "open",
            "start_factory",
            "new_goal",
            "permissions",
            "pause",
            "stop_run",
            "answer",
            "reply",
            "next_request",
            "message",
            "retry",
            "stop_agent",
            "transcript",
            "plan",
            "diff",
            "output",
            "apply",
            "fix",
            "move_onto",
            "verify",
            "recover",
            "discard",
            "delete_run",
            "back",
        ):
            # False passes the key on, so e.g. r still refreshes elsewhere.
            return self.is_attached and self._offered(action, parameters)
        return True

    def _writing(self):
        if self.mutating or self.awaiting_refresh:
            self.app._message("Factory is still reading the last change.")
            return True
        return False

    async def on_button_pressed(self, event):
        button = event.button
        if not isinstance(button, _Action):
            return
        event.stop()
        target = getattr(event, "orch_target", None)
        action = button.orch_action.partition("(")[0]
        current = (
            self._request
            if action in ("answer", "reply")
            else ((self._run["id"], self._agent) if self._run else None)
        )
        if action not in (
            "new_goal",
            "start_factory",
            "permissions",
            "back",
            "open",
        ) and (target != current):
            return
        await self.run_action(button.orch_action)

    # ---- selection -----------------------------------------------------------
    def on_option_list_option_highlighted(self, event):
        run_id = event.option.id
        if run_id is None or run_id == self._selected:
            return
        self._selected = run_id
        self._run = self._request = self._request_picked = self._agent = None
        self._read_revision += 1
        self._last_read = 0
        self.query_one("#orch-scroll", VerticalScroll).scroll_home(animate=False)
        self._render_main()
        self._render_controls()
        self.refresh_snapshot()

    def action_open(self):
        self.add_class("-detail")
        if self.has_class("-narrow"):
            # The run becomes visible only after the next refresh.
            self.call_after_refresh(self._focus_run)
            self.call_after_refresh(self._resized)
        else:
            self._focus_run()
        self._render_controls()

    def on_option_list_option_selected(self, event):
        self.action_open()

    def on_data_table_row_highlighted(self, event):
        if event.data_table.id != "orch-agents" or self._run is None:
            return
        key = event.row_key.value if event.row_key is not None else None
        if key is not None and key != self._agent:
            self._agent = key
            self._request_picked = None
            self._render_agent()
            self._render_card()
            self._render_controls()

    def on_data_table_row_selected(self, event):
        if event.data_table.id == "orch-agents":
            event.stop()
            self.action_transcript()

    # ---- actions ---------------------------------------------------------------
    def action_back(self):
        self.remove_class("-detail")
        self.query_one("#orch-runs").focus()
        self._render_controls()

    def action_permissions(self):
        self.permissions = "auto" if self.permissions == "ask" else "ask"
        self.app._message(
            "New goals run agents without asking."
            if self.permissions == "auto"
            else "New goals ask before agents run commands."
        )
        self._render_controls()

    def action_next_request(self):
        requests = self._run["requests"]
        shown = self._shown_request()
        index = (requests.index(shown) + 1) % len(requests)
        self._request_picked = requests[index]["id"]
        self._render_card()
        self._render_controls()

    def _seen(self):
        """Whether the whole question, and what a run grant covers, is on screen."""
        card = self.query_one("#orch-card")
        view = self.query_one("#orch-scroll")
        return (
            card.display
            and card.region.area > 0
            and view.region.contains_region(card.region)
            and self.query_one("#orch-card-scroll").max_scroll_y == 0
        )

    def action_answer(self, answer):
        if self._writing() or self._request is None or answer not in self._answers:
            return
        seen = self._seen()
        if seen and time.monotonic() < self._armed_at:
            self.app._message("The question just changed: read it, then answer.")
            return
        run_id, request_id = self._request
        request = self._shown_request()
        if not seen and _question(request):
            self._answer_question(request)
            return
        if not seen:
            self._push(
                _AnswerReview(
                    self._scope,
                    self.snapshot["generation"],
                    run_id,
                    request,
                    question_content(request, self._agent_record(request["agent_id"])),
                )
            )
            return
        self.write(
            "orch_answer",
            {
                "run_id": run_id,
                "request_id": request_id,
                "answer": answer,
                "message": "",
            },
            self.snapshot["generation"],
            success=_answered(request, answer),
        )

    def _logged(self):
        if constants.LOG_FILE or constants.DEBUG or self.app.devtools is not None:
            self.app._message(_LOGGING)
            return True
        return False

    def _push(self, screen):
        screen.panel = self
        self.app.push_screen(screen)
        self.call_after_refresh(self._review_modals)

    def action_reply(self):
        if self._writing() or self._request is None or self._logged():
            return
        run_id, request_id = self._request
        request = self._shown_request()
        if _question(request):
            self._answer_question(request)
            return
        heading, wanted, _ = request_parts(
            request, self._agent_record(request["agent_id"])
        )

        def build(text):
            return (
                "orch_answer",
                {
                    "run_id": run_id,
                    "request_id": request_id,
                    "answer": "deny",
                    "message": text,
                },
                "Denied with your reply.",
            )

        self._push(
            _TextInput(
                self._scope,
                self.snapshot["generation"],
                run_id,
                title="Deny and reply",
                context=f"{heading}\n{_block(wanted)}",
                label="Deny and send reply",
                limit=protocol.ANSWER_BYTES,
                build=build,
                check=lambda run: (
                    run is not None
                    and any(item["id"] == request_id for item in run["requests"])
                ),
                gone=error_text("request-gone"),
            )
        )

    def _answer_question(self, request):
        if self._logged():
            return
        self._push(
            _QuestionAnswer(
                self._scope,
                self.snapshot["generation"],
                self._run["id"],
                request,
                question_content(request, self._agent_record(request["agent_id"])),
            )
        )

    def revise_plan(self, review):
        """Replace the plan window with one for what to change in that plan."""
        if self._writing() or self._logged():
            return
        review.close()
        run_id, revision = review.run_id, review.revision

        def build(text):
            return (
                "orch_revise",
                {"run_id": run_id, "plan_revision": revision, "comment": text},
                "Asked the planner to revise the plan.",
            )

        def still(run):
            return (
                run is not None
                and run["state"] == "awaiting_plan"
                and run["plan"]["revision"] == revision
            )

        self._push(
            _TextInput(
                review.scope,
                review.generation,
                run_id,
                title="Ask for changes to the plan",
                context="The planner revises the plan from your comment, and you read "
                "and approve it again. A plan can be revised "
                f"{protocol.REVISIONS} times.",
                label="Ask for changes",
                limit=protocol.MESSAGE_BYTES,
                build=build,
                check=still,
                gone=error_text("plan-changed"),
            )
        )

    def action_message(self):
        if self._writing() or self._logged():
            return
        run_id, agent_id = self._run["id"], self._agent

        def build(text):
            return (
                "orch_message",
                {"run_id": run_id, "agent_id": agent_id, "text": text},
                "Message sent.",
            )

        name = _line(self._agent_record()["name"])
        self._push(
            _TextInput(
                self._scope,
                self.snapshot["generation"],
                run_id,
                title=f"Message the {name} agent",
                context="It is added to the agent's current work.",
                label="Send",
                limit=protocol.MESSAGE_BYTES,
                build=build,
                check=lambda run: (
                    run is not None
                    and any(
                        agent["id"] == agent_id and not _finished(agent)
                        for agent in run["agents"]
                    )
                ),
                gone=error_text("agent-finished"),
            )
        )

    def _confirm(self, *, title, text, label, action, payload, check, **options):
        self._push(
            _Confirm(
                self._scope,
                self.snapshot["generation"],
                self._run["id"],
                title=title,
                text=text,
                label=label,
                action=action,
                payload=payload,
                check=check,
                **options,
            )
        )

    def action_retry(self):
        if self._writing():
            return
        run_id, agent_id = self._run["id"], self._agent
        agent = self._agent_record()
        attempt = agent["attempt"] + 1

        def build(text):
            return (
                "orch_retry_agent",
                {
                    "run_id": run_id,
                    "agent_id": agent_id,
                    "attempt": attempt,
                    "message": text,
                },
                f"Attempt {attempt} requested.",
            )

        def still(run):
            return _offer(run, "retry", agent_id) and any(
                item["id"] == agent_id and item["attempt"] + 1 == attempt
                for item in run["agents"]
            )

        why = _line(agent["failure"]["text"])
        self._push(
            _TextInput(
                self._scope,
                self.snapshot["generation"],
                run_id,
                title=f"Retry the {_line(agent['name'])} agent?",
                context=f"{why}\n\n{protocol.RETRY_WARNING}\n"
                "A message for it is optional.",
                label="Retry",
                limit=protocol.MESSAGE_BYTES,
                build=build,
                check=still,
                gone=error_text("not-retryable"),
                optional=True,
            )
        )

    def action_stop_agent(self):
        if self._writing():
            return
        run_id, agent_id = self._run["id"], self._agent
        name = _line(self._agent_record()["name"])
        if _offer(self._run, "drop", agent_id):
            self._confirm(
                title=f"Drop the {name} task?",
                text="It is skipped, and the run goes on without its changes.",
                label="Drop task",
                action="orch_stop_agent",
                payload={"run_id": run_id, "agent_id": agent_id},
                check=lambda run: _offer(run, "drop", agent_id),
            )
            return
        self._confirm(
            title=f"Stop the {name} agent?",
            text="Its task is skipped and its changes are not used.",
            label="Stop agent",
            action="orch_stop_agent",
            payload={"run_id": run_id, "agent_id": agent_id},
            check=lambda run: (
                run is not None
                and any(
                    agent["id"] == agent_id and not _finished(agent)
                    for agent in run["agents"]
                )
            ),
        )

    def action_move_onto(self):
        self._confirm_round(
            "move",
            title="Move onto your newer commit?",
            text=protocol.MOVE_TEXT,
            label="Move",
        )

    def action_verify(self):
        self._confirm_round(
            "verify",
            title="Verify this result again?",
            text=protocol.VERIFY_TEXT,
            label="Verify again",
        )

    def _confirm_round(self, kind, **words):
        if self._writing():
            return
        run_id, head = self._run["id"], self._run["result"]["head"]
        number = _round_number(self._run) + 1
        self._confirm(
            action=f"orch_{kind}",
            payload={"run_id": run_id, "head": head, "round": number},
            keep="Not now",
            check=lambda run: _round_offered(run, kind, head, number),
            **words,
        )

    def action_fix(self):
        if self._writing() or self._logged():
            return
        self._push(_FixForm(self._scope, self.snapshot["generation"], self._run))

    def action_stop_run(self):
        if self._writing():
            return
        latest = self._run.get("round")
        if latest and latest["outcome"] is None:
            counts = " The fix round still counts." * (latest["kind"] == "fix")
            self._confirm(
                title="Stop this round?",
                text=f"Its agents end, and the previous result is kept.{counts}",
                label="Stop round",
                action="orch_stop",
                payload={"run_id": self._run["id"]},
                check=lambda run: run is not None and _active(run),
            )
            return
        self._confirm(
            title="Stop this run?",
            text=f"{_line(self._run['title'])}\n\nEvery agent ends and the run's "
            "results are removed. Your checkout is not changed.",
            label="Stop run",
            action="orch_stop",
            payload={"run_id": self._run["id"]},
            check=lambda run: run is not None and _active(run),
        )

    def action_discard(self):
        if self._writing():
            return
        lost = "The combined changes are removed and cannot be applied afterwards."
        if protocol.keeps_work(self._run):
            lost = "The kept changes, check output and reviews are removed for good."
        self._confirm(
            title="Discard this run's results?",
            text=f"{_line(self._run['title'])}\n\n{lost} Your checkout is not changed.",
            label="Discard",
            action="orch_discard",
            payload={"run_id": self._run["id"]},
            check=lambda run: (
                run is not None
                and (run["result"] is not None or protocol.keeps_work(run))
                and not run.get("recoverable")
            ),
        )

    def action_delete_run(self):
        if self._writing():
            return
        kept = protocol.keeps_work(self._run)
        self._confirm(
            title="Delete this run?",
            text=f"{_line(self._run['title'])}\n\n{protocol.delete_text(self._run)}",
            label="Delete run",
            action="orch_delete",
            payload={"run_id": self._run["id"], "kept": kept},
            # Never more than was said: work may have been kept meanwhile.
            check=lambda run: (
                run is not None
                and protocol.removable(run)
                and (kept or not protocol.keeps_work(run))
            ),
            success="Removed from the list.",
            then=self.action_back,
        )

    def action_recover(self):
        if self._writing():
            return
        self._confirm(
            title="Recover the unfinished apply?",
            text=f"{_line(self._run['title'])}\n\nRecovery puts your original files "
            "back where an apply did not finish, or confirms that it had. Files you "
            "changed since are kept. The outcome appears under Apply.",
            label="Recover",
            keep="Not now",
            action="orch_recover",
            payload={"run_id": self._run["id"]},
            check=lambda run: run is not None and bool(run.get("recoverable")),
        )

    def action_pause(self):
        if self._writing():
            return
        action = "orch_resume" if self._run["paused"] else "orch_pause"
        self.write(
            action,
            {"run_id": self._run["id"]},
            self.snapshot["generation"],
            success="Resumed." if self._run["paused"] else "Paused.",
        )

    def action_plan(self):
        self._push(_PlanReview(self._scope, self.snapshot["generation"], self._run))

    def action_apply(self):
        if self._writing():
            return
        if self._run["state"] == "awaiting_plan":
            self.action_plan()
        else:
            self._push(
                _ApplyReview(self._scope, self.snapshot["generation"], self._run)
            )

    def _pages(
        self, *, title, action, payload, follow=False, head=None, following=None
    ):
        screen = _PagedText(
            self._scope,
            self.snapshot["generation"],
            payload["run_id"],
            title=title,
            action=action,
            payload=payload,
            follow=follow,
        )
        screen.head, screen.following = head, following
        self._push(screen)

    def action_diff(self):
        self._pages(
            title=f"Combined diff · {_line(self._run['title'])}",
            action="orch_diff",
            payload={"run_id": self._run["id"]},
            head=self._run["result"]["head"],
        )

    def action_output(self, step=0):
        """Open the output last read, or ``step`` checks on from it."""
        checks = checks_with_output(self._run)
        if not checks:
            return
        run_id, index = self._output
        index = (index + step) % len(checks) if run_id == self._run["id"] else 0
        self._output = (self._run["id"], index)
        check = checks[index]
        name = _line(protocol.check_name(check))
        title = f"Check output · {name}: {check['state']}"
        following = None
        if len(checks) > 1:
            title += f" ({index + 1} of {len(checks)})"
            following = _line(protocol.check_name(checks[(index + 1) % len(checks)]))
        self._pages(
            title=title,
            action="orch_output",
            payload={"run_id": self._run["id"], "check": check["name"]},
            following=following,
        )

    def action_transcript(self):
        agent = self._agent_record()
        if agent is None or self.snapshot is None:
            return
        self._pages(
            title=f"{_line(agent['name'])} · transcript · {_line(self._run['title'])}",
            action="orch_transcript",
            payload={"run_id": self._run["id"], "agent_id": agent["id"]},
            follow=True,
        )

    def action_new_goal(self):
        if self._opening or self._logged():
            return
        if any(isinstance(screen, _GoalForm) for screen in self._modals()):
            return
        self._opening = True
        self._connect(self._scope, True)

    def action_start_factory(self):
        if not self._opening:
            self._opening = True
            self._connect(self._scope, False)

    @work(thread=True, group="factory-orch-connect", exit_on_error=False)
    def _connect(self, scope, form):
        """Start the coordinator if needed: the user asked for it or a new goal."""
        app = self.app
        snapshot, code = None, None
        try:
            box = app.backend.box
            path, data = box.find_workspace(workspace_id=scope[0])
            if path is None or not data or data.get("id") != scope[0]:
                raise _client().FactoryError("unavailable")
            _daemon().ensure(box, path, data)
            snapshot = _client().orch(
                scope[0], "orch_snapshot", state_root=box.state_root()
            )
        except Exception as error:
            code = getattr(error, "code", "unavailable")
        if app.is_running:
            app.call_from_thread(self._connected, scope, snapshot, code, form)

    def _connected(self, scope, snapshot, code, form):
        self._opening = False
        if not self.is_attached or scope != self._scope or not self._current():
            return
        if snapshot is None:
            message = error_text(code)
            self.app._message(message)
            self.app.notify(message, severity="warning", markup=False)
            return
        if not form:
            self.app._message("Factory started.")
            self._last_read = 0
            self.refresh_snapshot()
            return
        if self.app.screen is not self.screen or not self._pane_active():
            return
        if self.snapshot is None:
            self.snapshot, self._offline = snapshot, None
            self._selected = default_run(snapshot["runs"])
            self._render_all()
        receipt = self._receipts.get(scope[0])
        newest = snapshot["runs"][0] if snapshot["runs"] else None
        self._push(
            _GoalForm(
                scope,
                snapshot["generation"],
                goal=self._drafts.get(scope[0], ""),
                permissions=self.permissions,
                receipt=receipt is not None,
                newest=f"{newest['title']} ({newest['summary']})" if newest else "",
            )
        )
        self._last_read = 0
        self.refresh_snapshot()

    # ---- requests that run off the UI thread ----------------------------------------
    @work(thread=True, group="factory-orch-models", exit_on_error=False)
    def read_models(self, form):
        app = self.app
        for _ in range(30):
            data, code = None, None
            try:
                data = _client().orch(
                    form.scope[0],
                    "orch_models",
                    state_root=app.backend.box.state_root(),
                )
            except Exception as error:
                code = getattr(error, "code", "unavailable")
            if form.closed or not app.is_running:
                return
            if data is None or data["state"] != "loading":
                break
            time.sleep(1)
        if data is not None and data["state"] == "loading":
            data, code = None, "orch-models"
        app.call_from_thread(form.show_models, data, code)

    def read_page(self, screen):
        self._read_page(screen, screen.position)

    @work(thread=True, group="factory-orch-page", exit_on_error=False)
    def _read_page(self, screen, offset):
        app = self.app
        data, code = None, None
        try:
            data = _client().orch(
                screen.scope[0],
                screen.action_name,
                {**screen.payload, "offset": offset},
                state_root=app.backend.box.state_root(),
                generation=screen.generation,
            )
            if screen.action_name == "orch_diff" and data["head"] != screen.head:
                data, code = None, "digest-mismatch"
        except Exception as error:
            code = getattr(error, "code", "unavailable")
        if app.is_running:
            app.call_from_thread(screen.add, data, code)

    def write(self, action, payload, generation, *, done=None, success=""):
        """Send one change the user just asked for. It is never sent again."""
        if not self.writable(generation):
            return False
        self.mutating = True
        self._read_revision += 1
        self._render_controls()
        self._send(self._scope, action, payload, generation, done, success)
        return True

    @work(thread=True, group="factory-orch-write", exit_on_error=False)
    def _send(self, scope, action, payload, generation, done, success):
        app = self.app
        code = None
        try:
            client = _client()
            box = app.backend.box
            path, data = box.find_workspace(workspace_id=scope[0])
            if path is None or not data or data.get("id") != scope[0]:
                raise client.FactoryError("unavailable")
            _daemon().ensure(box, path, data)
        except Exception as error:
            code = getattr(error, "code", "unavailable")  # nothing was sent
        else:
            try:
                client.orch(
                    scope[0],
                    action,
                    payload,
                    state_root=box.state_root(),
                    generation=generation,
                )
            except Exception as error:
                code = getattr(error, "code", "unverified")
        if app.is_running:
            app.call_from_thread(self._sent, scope, done, success, code)

    def _sent(self, scope, done, success, code):
        self.mutating = False
        if not self.is_attached:
            return
        if scope == self._scope:
            self.awaiting_refresh = True
            message = success
            if code is not None:
                message = _UNCONFIRMED if code == "unverified" else error_text(code)
                self.app.notify(message, severity="warning", markup=False)
            self.app._message(message)
            self._render_controls()
        if done is not None:
            done(code)
        self._last_read = 0
        self.refresh_snapshot()

    def start(self, form, inputs):
        if (
            self.mutating
            or self.awaiting_refresh
            or self.app.read_only
            or not self._current()
            or form.scope != self._scope
        ):
            return False
        self.mutating = True
        self._read_revision += 1
        self._render_controls()
        self._start(form, self._scope, inputs, self._receipts.get(self._scope[0]))
        return True

    @work(thread=True, group="factory-orch-write", exit_on_error=False)
    def _start(self, form, scope, inputs, receipt):
        app = self.app
        code = run_id = key = None
        try:
            client = _client()
            box = app.backend.box
            path, data = box.find_workspace(workspace_id=scope[0])
            if path is None or not data or data.get("id") != scope[0]:
                raise client.FactoryError("unavailable")
            _daemon().ensure(box, path, data)
            snapshot = client.orch(
                scope[0], "orch_snapshot", state_root=box.state_root()
            )
            generation = snapshot["generation"]
            # The same inputs keep their key, so a lost reply cannot start twice.
            if (
                receipt is not None
                and receipt[0] == inputs
                and receipt[1].partition(".")[0] == generation
            ):
                key = receipt[1]
            else:
                key = client.new_review_request_key(generation)
            run_id = client.orch(
                scope[0],
                "orch_start",
                {"request_key": key, **inputs},
                state_root=box.state_root(),
                generation=generation,
            )["run_id"]
        except Exception as error:
            code = getattr(error, "code", "unverified")
        if app.is_running:
            app.call_from_thread(self._started, form, scope, inputs, key, run_id, code)

    def _started(self, form, scope, inputs, key, run_id, code):
        self.mutating = False
        if not self.is_attached:
            return
        if code == "unverified" and key is not None:
            self._receipts[scope[0]] = (inputs, key)
        elif code is None:
            self._receipts.pop(scope[0], None)
            self._drafts.pop(scope[0], None)
        if scope == self._scope:
            self.awaiting_refresh = True
            if code is None:
                self._selected, self._run, self._agent = run_id, None, None
                self.add_class("-detail")
                self.app._message(f"Run started: {run_id}")
            self._render_controls()
        if not form.closed:
            form.started(code)
        elif code is not None:
            message = (
                "A Factory start was not confirmed. Check the run list."
                if code == "unverified"
                else error_text(code)
            )
            self.app._message(message)
            self.app.notify(message, severity="warning", markup=False)
        self._last_read = 0
        self.refresh_snapshot()
