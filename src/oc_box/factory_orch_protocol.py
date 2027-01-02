"""Constants and validators for the Factory orchestrator protocol.

Shared by the coordinator, every client surface and the test fixture. Of oc-box
it imports only ``factory_text``. Sizes are UTF-8 bytes unless a name says
otherwise.

Text in a view comes from models, agents and project files: render it as plain
text and never as markup or terminal control sequences. The coordinator already
passed it through ``visible``; do the same with any other untrusted text.
"""

import copy
import json
import re
import unicodedata
from typing import NamedTuple

if __package__:
    from .factory_text import visible
else:
    from factory_text import visible


# ---- transport ----------------------------------------------------------------
CAPABILITY = "orchestrate"  # in the snapshot's capabilities
# What else the snapshot's capabilities name, for options an older coordinator
# would ignore rather than refuse.
FEATURES = (
    "required-checks",
    "reviewer2",
    "reviewer-web",
    "reports",
    "ask-first",
    "revise",
    "fix",
)
REQUEST_LIMIT = 16384
REPLY_LIMIT = 64 * 1024
LARGE_REPLY_LIMIT = 256 * 1024
PAGE_BYTES = 48 * 1024
READ_ACTIONS = (
    "orch_snapshot",
    "orch_run",
    "orch_models",
    "orch_diff",
    "orch_output",
    "orch_transcript",
    "orch_alerts",
    "orch_shot",
)
WRITE_ACTIONS = (
    "orch_start",
    "orch_approve",
    "orch_revise",
    "orch_answer",
    "orch_message",
    "orch_stop_agent",
    "orch_retry_agent",
    "orch_fix",
    "orch_move",
    "orch_verify",
    "orch_stop",
    "orch_pause",
    "orch_resume",
    "orch_discard",
    "orch_apply",
    "orch_recover",
    "orch_delete",
    "orch_clear",
    "orch_shutdown",
)
ACTIONS = READ_ACTIONS + WRITE_ACTIONS
ALERT_KINDS = ("waiting", "ready", "failed", "uncertain")  # see ``factory_alerts``
LARGE_ACTIONS = ("orch_run", "orch_diff", "orch_output", "orch_transcript")

# ---- counts -------------------------------------------------------------------
SLOTS = 4  # agents at once in one workspace, all roles
MIN_AGENTS, DEFAULT_AGENTS, MAX_AGENTS = 1, 3, 4
UNFINISHED_RUNS = 4
ATTEMPTS = 3  # of a builder's or the resolver's task, the first included
ROUNDS = 2  # fix rounds a run may have
RUN_ROUNDS = 6  # rounds of every kind, fix rounds included
COMMENTS = 12  # on diff lines and files, in one fix round
PICKED = 10  # reviewer findings a fix round may be limited to
EARLIER = 6  # earlier results whose objections are kept to be read
REPLIES = 10  # final answers of a result's builders, resolver and fixers
ROUND_REQUESTS, ROUND_TOKENS = 150, 4_000_000  # each round's own allowance
KEPT_RUNS = 12
RUN_AGENTS = 10
TASKS = 6
TASK_PATHS = 16
CHECKS = 4
REVISIONS = 5  # of a plan, at the user's comments
DROPPED = 16  # commands of the planner's checks that revisions removed
QUESTIONS = 4  # the planner may ask before its plan, shown as pending requests
MESSAGES = 32  # to builders, the newest listed with a result
ARGS = 16
PREPARE_COMMANDS = 4
PENDING_REQUESTS = 4  # shown at once; more wait their turn
REQUEST_ITEMS = 8  # patterns, and what a question that cannot be shown lists
COMMAND_PARTS = 64  # commands of one question, as OpenCode splits a shell line
NOTES_SHOWN = 30
NOTES_PER_AGENT = 10
NOTES_PER_RUN = 40
CHANGES = 20
FILES = 200
MAX_UNRESTORED = 40000  # paths a recovery can name; a result has at most 20,000
# Those names are shown whole, as each may have to be restored: a path with the
# most escapes fits, and a view holds what fits in a page.
UNRESTORED_BYTES, UNRESTORED_PAGE_BYTES = 16 * 1024, 64 * 1024
FLAGS = 100
CONFLICTS = 20
FINDINGS = 10
MODELS = 256
TRANSCRIPT_ENTRIES = 500

# ---- text sizes ---------------------------------------------------------------
GOAL_BYTES = 4000
ANSWER_BYTES = 1000
MESSAGE_BYTES = 2000
# ``visible`` makes at most this many bytes of one that a request may hold: two,
# such as U+00A0, become twelve.
SHOWN_GROWTH = 6
TOLD_BYTES = SHOWN_GROWTH * MESSAGE_BYTES + 100  # of one listed, which is whole
TOLD_TOTAL = 70_000  # of all listed messages, so that they fit a reply
NOTE_BYTES = 500
TITLE_BYTES = 80
SUMMARY_BYTES = 80  # one line about a run
PLAN_SUMMARY_BYTES = 400
NAME_BYTES = 32
TASK_BYTES = 1500
PATH_BYTES = 200
ARG_BYTES = 200
ACTION_BYTES = 64
HOST_BYTES = 253
RESOURCE_BYTES = 1000
COMMAND_BYTES = 32 * 1024  # all commands of one question, as shown
QUESTION_BYTES = 48 * 1024  # commands and patterns of the questions shown at once
PROMPT_BYTES = 300  # the text of a pending request
LATEST_BYTES = 120
DETAIL_BYTES = 80
FINDING_BYTES = 400
REVIEW_NOTES_BYTES = 1000
REPLY_SHOWN_BYTES = 2000  # of an agent's final answer in a result
COMMENT_BYTES = 500  # of one comment on a diff line or file
INSTRUCTION_BYTES = 16 * 1024  # what a fix round was asked, comments included
LABEL_BYTES = 80
FAILURE_BYTES = 200  # why an agent failed, or cannot be retried
USAGE_BYTES = 100  # what an agent or a run used, in words
ENTRY_BYTES = 8192  # one transcript entry
PLAN_REPLY_BYTES = 128 * 1024

# ---- run limits ---------------------------------------------------------------
STATE_FILE = "orch-v1.json"
# MCP servers whose keys the user lets agents have; only the CLI changes it.
TOOL_SERVERS_FILE = "tool-keys.json"
TOOL_SERVERS, _SERVER_NAME = 32, 100
# What a plan lists of the MCP servers of the agents that build.
SERVER_TYPES = ("local", "remote")
SETUP_BYTES = 16 * 1024  # the whole list; what does not fit is counted
SERVER_VARIABLES = 32
VARIABLE_BYTES, PROGRAM_BYTES, LEFT_OUT_BYTES = 64, 100, 300
# Local services the run's supervisor may open; only the CLI changes it.
SERVICES_FILE = "services.json"
# The runs whose checks the planner replaced, which ``STATE_FILE`` cannot say.
REPLACED_FILE = "replaced-v1.json"
ROUNDS_FILE = "rounds-v1.json"
# The runs a planner's question of which was answered in the SSH view.
SSH_ANSWERED_FILE = "ssh-answered-v1.json"
SERVICES = 32
# Checks the user requires of every run; only the CLI changes it.
REQUIRED_FILE = "required-checks.json"
# Which of them each run's result passed, on which commit.
VERIFIED_FILE = "required-verified.json"
PROTECT = 8  # path globs of one required check
STATE_LIMIT = 64 * 1024
INLINE_DIFF_LIMIT = 128 * 1024
OUTPUT_TAIL = 64 * 1024
TRANSCRIPT_LIMIT = 256 * 1024  # per agent, in coordinator memory
SHOTS = 3  # screenshots of one check
SHOT_BYTES = 1024 * 1024  # of one, normalized PNG
RUN_SHOT_BYTES = 4 * 1024 * 1024  # per run, in coordinator memory
SHOT_PAGE = 48 * 1024  # base64 characters of one reply
ROLE_SECONDS = {"planner": 15 * 60, "builder": 45 * 60, "reviewer": 15 * 60}
STEP_SECONDS = 15 * 60  # each prepare or check command
SUPERVISE_SECONDS = 5 * 60  # each decision of the run's supervisor
INSTALL_SECONDS = 30 * 60  # before a system install counts as unconfirmed
VERDICT_BYTES = 400  # what the supervisor tells the agent
IDLE_SECONDS = 30 * 60
GRACE_SECONDS = 60  # without its window, after the last run: time to read it
ENGINE_LINE_LIMIT = 1024 * 1024

# ---- closed sets --------------------------------------------------------------
SOURCES = ("cli", "terminal", "textual", "studio")
APPROVALS = ("ask", "start")
PERMISSIONS = ("ask", "auto")
ANSWERS = ("once", "run", "deny")
GROUPS = ("needs_you", "working", "done", "failed")
RUN_GROUPS = {
    "awaiting_plan": "needs_you",
    "ready": "needs_you",
    "planning": "working",
    "preparing": "working",
    "building": "working",
    "combining": "working",
    "verifying": "working",
    "applying": "working",
    "applied": "done",
    "discarded": "done",
    "failed": "failed",
    "stopped": "failed",
    "uncertain": "failed",
}
RUN_STATES = tuple(RUN_GROUPS)
FINISHED_STATES = ("applied", "discarded", "failed", "stopped", "uncertain")
# Only these may be removed from the run list; "uncertain" still needs recovery.
REMOVABLE_STATES = ("applied", "discarded", "failed", "stopped")
AGENT_GROUPS = {
    "queued": "working",
    "preparing": "working",
    "working": "working",
    "asking": "needs_you",
    "finishing": "working",
    "done": "done",
    "failed": "failed",
    "stopped": "failed",
}
AGENT_STATES = tuple(AGENT_GROUPS)
SLOT_STATES = ("preparing", "working", "asking", "finishing")
FINISHED_AGENT_STATES = ("done", "failed", "stopped")
ROLES = ("planner", "builder", "reviewer")
TASK_IDS = tuple(f"t{number}" for number in range(1, TASKS + 1))
REVIEWER_IDS = ("r1", "r2")
AGENT_IDS = ("planner", *TASK_IDS, "resolver", *REVIEWER_IDS)
REASONS = (
    "plan",
    "model",
    "sandbox",
    "server",
    "agent",
    "blocked",
    "no-changes",
    "conflicts",
    "checks",
    "artifact",
    "deadline",
    "interrupted",
    "container",
    "engine",
    "uncertain",
    "budget",
    "project",
)
STAGES = ("plan", "build", "combine", "verify", "apply")
STAGE_STATES = ("waiting", "active", "done", "failed")
WARNINGS = (
    "uncommitted",
    "prepare",
    "skipped",
    "tools",
    "sockets",
    "web",
    "ssh-answer",
)
_RULES, _RULE_BYTES = 500, 1000
# The codes of factory_sandbox.REASONS, which also holds their text.
UNAVAILABLE = (
    "platform",
    "kernel",
    "landlock",
    "userns",
    "mounts",
    "network",
    "seccomp",
    "layout",
    "setup",
)
REQUEST_KINDS = ("permission", "network", "package", "service", "question")
ASKED_KINDS = ("package", "service")  # what an agent asked for with its tool
NOTE_KINDS = ("finding", "interface", "blocker", "question")  # from an agent
MESSAGE_KIND = "message"  # from the user
NOTE_TARGETS = ("coordinator", "all", *TASK_IDS)  # an agent's choices
SENDERS = (*AGENT_IDS, "you", "coordinator")
RECIPIENTS = (*SENDERS, "all")
DELIVERIES = ("queued", "delivered", "timeline", "undelivered", "unverified")
FILE_STATUSES = ("A", "M", "D", "T")
FLAG_CATEGORIES = (
    "symlink",
    "submodule",
    "opencode",
    "git-hook",
    "ci",
    "tooling",
    "build",
    "script",
    "executable",
    "ignore-rules",
    "not-shown",
    "ignored",
    "required-check",
)
CHECK_STATES = ("waiting", "running", "passed", "failed", "timeout")
BASELINES = ("not-run", "passed", "failed")
DECISIONS = ("pending", "approve", "changes-requested", "invalid")
APPLY_NEEDS = ("flags", "replaced", "findings", "unprotected")
APPLY_BLOCKERS = ("checks", "review", "state", "checkout")
CATALOG_STATES = ("loading", "ready", "failed")
TRANSCRIPT_KINDS = ("prompt", "reply", "tool", "note", "status")

# ---- fixed wording shared by the surfaces -------------------------------------
# Which limit a result is over, by the engine's word for it.
RESULT_LIMITS = {
    "files": "The changes touch more than 20,000 files.",
    "content": "The changed files hold more than 128 MiB, before or after.",
    "diff": "The diff of the changes is over 8 MiB, too large to show.",
    "bundle": "The builders' commits are over 256 MiB as Git data.",
    "unpacked": "The agents' commits hold more than 512 MiB unpacked.",
    "objects": "The agents' commits hold more than 400,000 Git objects.",
    "folders": "The changes touch more than 100,000 folders.",
    "path": "A changed path is over 256 folders deep or 4,096 bytes long.",
    "history": "The agents' commit history lists more than 400,000 changes.",
    "memory": "Git needed more than 2 GiB of memory on the agents' work.",
    "time": "Reading the agents' work took longer than Factory allows.",
    "status": "The agents' uncommitted changes list more than 64 MiB of file names.",
}
REASON_TEXT = {
    "plan": "The planner did not return a usable plan.",
    "model": "The chosen model could not be used.",
    "sandbox": "The agent sandbox could not start.",
    "server": "An agent's OpenCode server stopped.",
    "agent": "An agent did not finish its turn.",
    "blocked": "A builder reported that it is blocked and made no changes.",
    "no-changes": "The builders made no changes.",
    "conflicts": "The builders' changes could not be combined.",
    "checks": "A check failed on the combined changes.",
    "artifact": "The results are missing or too large to verify.",
    "deadline": "The time limit was reached.",
    "interrupted": "The run was interrupted.",
    "container": "The workspace container stopped or changed.",
    "engine": "The run engine stopped unexpectedly.",
    "uncertain": "The outcome could not be confirmed. Check your checkout.",
    "budget": "The model spending limit of an agent or of the run was reached.",
    "project": "Factory needs the project to be a Git repository with that commit.",
}
# The stage detail when an agent's server would not block unlisted MCP servers.
GUARD_TEXT = "OpenCode did not load the block on unlisted MCP servers."
WARNING_TEXT = {
    "uncommitted": "Agents do not see the uncommitted changes in your checkout.",
    "prepare": "Installing dependencies failed; packages may be missing.",
    "skipped": "A task was skipped because its agent was stopped.",
    "tools": "Agents lack some of your tools; their timelines say which.",
    "sockets": "Linux here is older than 7.1: agents and checks cannot listen or "
    "connect on Unix sockets, so what needs that fails, even if the code is right.",
    "web": "Reviewer 2 has no web access: your rules refuse webfetch, or this "
    "OpenCode has no webfetch tool.",
    "ssh-answer": "A planner's question was answered in the SSH view; the answer "
    "is part of the goal.",
}
BLOCKER_TEXT = {
    "checks": "A check failed.",
    "review": "A review is missing or unreadable.",
    "state": "The run is not ready to apply.",
    "checkout": "Your checkout no longer fits: HEAD moved, a merge or rebase is "
    "in progress, or you changed the same files.",
}
NEEDS_TEXT = {
    "flags": "Confirm the flagged files.",
    "replaced": "Confirm the replaced checks.",
    "findings": "Confirm the reviewers' objections.",
    "unprotected": "Warning: this folder's filesystem cannot take the protected "
    "apply. The workspace writes the files itself, so your computer cannot "
    "ensure that only the changes shown are written.",
}
# Said where a result is confirmed, above the files it is true of.
CRLF_TEXT = (
    "Written with CRLF line endings, as your checkout holds them (the diff shows LF):"
)
# A coordinator from before the host wrote results cannot name what it would write.
OUTDATED_TEXT = (
    "This Factory was started by an earlier oc-box. Stop the workspace, start it "
    "again, then apply."
)
NETWORK_WARNING = "The agent can send data to this site."
# What an agent asks for and what approving it does, by the request's action.
REQUEST_WORDS = {
    "python": "asks for Python packages",
    "npm": "asks for npm packages",
    "system": "asks for system packages",
    "service": "asks to reach a local service",
}
_PACKAGE_WARNING = "It also goes into the check copies and into agents started later."
REQUEST_WARNINGS = {
    "python": _PACKAGE_WARNING,
    "npm": _PACKAGE_WARNING,
    "system": "Root installs it and runs its scripts in your workspace container, "
    "where it stays until 'oc-box reset'.",
    "service": "Opens it to the whole run. A service that runs commands lets agents "
    "leave their sandbox.",
}
# What the form for a second reviewer model says.
REVIEWER2_TEXT = "Its provider receives the changes and the project files it reads."
# What the form and the run say where reviewer 2 has web access.
REVIEWER_WEB_TEXT = (
    "Reviewer 2 can fetch web pages where OpenCode has a webfetch tool. A page can "
    "mislead it, and it can send out what it reads."
)
# The plan stage's detail while there is nothing else to say about the plan.
PLAN_WAITS_TEXT = "Your approval"
# Said where runs are removed from the list.
REPORTS_KEPT_TEXT = "Saved run reports are kept."
# How the notes of a review that had it start.
HAD_WEB_TEXT = "Had web access."
# Shown where the run was started with it.
SYSTEM_INSTALLS_TEXT = "The supervisor may install system packages."
KEPT_SUFFIX = "; changes kept"  # ends the summary of a run keeping failed work
KEPT_TEXT = "They cannot be applied. Discard them when you are done."
UNVERIFIED_TEXT = "They cannot be applied until they are verified."
# A check whose end nothing confirmed; a round would run it again.
UNSTOPPED_TEXT = "A check may still be running, so no round is offered."
# The same for an engine operation that changes the stored results.
UNWRITTEN_TEXT = (
    "The engine may still be changing the stored results, so no round is offered."
)
# Said wherever a result without a single check is shown or applied.
NOT_TESTED_TEXT = "Not tested: no check ran on these changes."
# Over what the agents that wrote the changes said when they finished.
REPLIES_TEXT = "Final replies of the agents: their own claims, not checked"
# Over the messages of fix rounds, which the reviewers were given too.
ASKED_TEXT = "Instructions given to the fixer and reviewers"
# Over what the planner was told and passed on: the workspace can send it too.
SAID_TEXT = "Comments, answers and messages the agents took as yours"
# Said above the paths a recovery named, and how to get them back.
UNRESTORED_TEXT = "Files that do not hold what they held before the apply"
RESTORE_TEXT = (
    "Restore each with 'git checkout HEAD -- FILE', then recover again. A copy "
    "that was set aside is then kept in oc-box-saved in the Git folder."
)
# Over the message of a fix round that was not adopted, to be sent again.
UNUSED_TEXT = "Asked of a fix round that was not adopted, so not in these changes"
# How a plan's check did when it was tried before the plan was offered.
BASELINE_TEXT = {
    "passed": "passes on the unchanged code",
    "failed": "fails on the unchanged code",
}
# For a check the planner changed or tried to drop after seeing it fail there.
CHECK_REPLACED_TEXT = "The planner replaced"
CHECK_RESTORED_TEXT = "The planner tried to drop this check, so it stays."
# Before each check of an earlier plan that a revision removed.
CHECK_DROPPED_TEXT = "Removed by a revision"
# For a result's replaced check whose commands a restart lost.
CHECK_LOST_TEXT = "The planner replaced a check; its commands were not kept."
# Marks a check the user requires of every run.
REQUIRED_TEXT = "yours"
# Under one of those in a plan that fails on the unchanged code.
REQUIRED_FAILS_TEXT = (
    "The result can only be applied if the agents make your check pass, so the "
    "run waits for your approval."
)
# A plan's list of the MCP servers builders get (``setup``).
SERVERS_TITLE = "MCP servers for builders"
SERVERS_WARNING = (
    "Tools your permission rules allow run without asking, "
    "also ones that post or delete."
)
NO_SERVERS_TEXT = "None."
RELAYED_TEXT = "remote, through Factory's relay"
PROJECT_REMOTE_TEXT = "remote, from the project's config"
PROJECT_LOCAL_TEXT = ", from the project's config"
LEFT_OUT_TITLE = "Not given to agents (a change needs a new run)"
# For a result with ``details_lost``, reopened after a restart.
DETAILS_LOST_TEXT = (
    "Review and check details, and any fix instructions, were not kept after a "
    "restart, and nothing can be fixed, moved or verified again; read the diff."
)
# For a reopened result whose details its saved run report still held.
FROM_REPORT_TEXT = (
    "Review notes, findings, check output and fix instructions are from this run's "
    "report, saved before Factory restarted. Agents' final replies were not kept, "
    "and nothing can be fixed, moved or verified again."
)
# A builder or resolver that failed with one of these waits for the user; any
# other reason ends the run.
RETRYABLE = (
    "agent",
    "server",
    "deadline",
    "budget",
    "blocked",
    "model",
    "artifact",
    "engine",
    "conflicts",
)
# A round works on a finished result: fixing it, moving it onto a newer
# commit, or running what of its verification is missing.
ROUND_KINDS = ("fix", "move", "verify")
# How a round ended. Only "adopted" replaced the previous result.
ROUND_OUTCOMES = (
    "adopted",
    "unchanged",
    "incomplete",
    "worse",
    "conflicts",
    "unmoved",
    "held",
    "gone",
    "empty",
    "stopped",
)
# What a run view's ``offers`` may name. A surface shows exactly these.
OFFERS = ("retry", "drop", *ROUND_KINDS)
# Followed by why, where that is known.
ROUND_TEXT = {
    "adopted": "updated the result",
    "unchanged": "changed nothing, so the previous result is kept",
    "incomplete": "could not be verified, so the previous result is kept",
    "worse": "broke a check that passed, so the previous result is kept",
    "conflicts": "met conflicts it could not settle, so the previous result is kept",
    "unmoved": "found HEAD where the agents started, so nothing changed",
    "held": "found your commit already holds these changes; discard the result",
    "gone": "could not find the commit the agents started from, so the previous "
    "result is kept",
    "empty": "removed every change, so the previous result is kept",
    "stopped": "was stopped, so the previous result is kept",
}
_ROUND_NAMES = {"move": "The move", "verify": "The new verification"}
# What a fix round's confirmation says; the short one is for a narrow dialog.
FIX_TEXT = (
    "A fix round runs a fixer and both reviewers on an allowance of its own: "
    f"{ROUND_REQUESTS} model requests and {ROUND_TOKENS // 1_000_000}M tokens. What "
    "the fixer does outside its copy, such as posts through tools or installed "
    "packages, is not undone. The previous result stays unless the new one is "
    "complete and breaks no check."
)
FIX_SHORT = (  # for a dialog, which cuts a longer line
    f"{ROUND_REQUESTS} requests, {ROUND_TOKENS // 1_000_000}M tokens; posts are not undone"
)
MOVE_TEXT = (
    "Moving merges these changes onto your newer HEAD, then runs the checks and "
    "both reviewers again, and a resolver if they collide, on an allowance of its "
    f"own: {ROUND_REQUESTS} model requests and {ROUND_TOKENS // 1_000_000}M tokens. "
    "What the resolver does outside its copy, such as posts through tools or "
    "installed packages, is not undone. Applying needs your confirmation again."
)
VERIFY_TEXT = (
    "Verifying again runs the checks without a result and the reviewers without a "
    f"readable verdict, on an allowance of its own: {ROUND_REQUESTS} model requests "
    f"and {ROUND_TOKENS // 1_000_000}M tokens. Verdicts already given are kept."
)
VERIFY_SHORT = (
    f"{ROUND_REQUESTS} requests, {ROUND_TOKENS // 1_000_000}M tokens of its own"
)
NO_RETRY_TEXT = {
    "stopping": "Retry is offered once the old attempt is confirmed stopped.",
    "unconfirmed": "The old attempt is not confirmed stopped, so no retry is offered.",
    "budget": "The run's spending limit is used up, so no retry is offered.",
    "attempts": f"It has had all {ATTEMPTS} attempts.",
}
RETRY_WARNING = (
    "It starts over in a fresh copy. What the last attempt did outside its copy, "
    "such as posts through tools or installed packages, is not undone."
)
DROPPED_TEXT = "Dropped tasks, not in these changes"
# A request that does not fit a view says so in its message.
HIDDEN_NOTICE = "Not all of this request can be shown, so it can only be denied."
HIDDEN_PATTERNS_NOTICE = (
    "Not all that 'run' would allow can be shown; answer 'once' or 'deny'."
)
LONG_NOTICE = "A long request is only allowed once; answer 'once' or 'deny'."
# What a model refused for the project's config shows as its stage's detail.
PROJECT_MODEL_TEXT = (
    "The project's config defines or changes this model's endpoint or key."
)

# ---- identifiers --------------------------------------------------------------
RUN_ID = re.compile(r"F-[0-9a-f]{16}")
WORKSPACE_ID = re.compile(r"[0-9a-f]{32}")
GENERATION = re.compile(r"[0-9a-f]{32}")
REQUEST_KEY = re.compile(r"[0-9a-f]{32}\.[0-9a-f]{32}")
MODEL = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}/[A-Za-z0-9][A-Za-z0-9_./:-]{0,126}(?:#[A-Za-z0-9][A-Za-z0-9_.-]{0,62})?"
)
OBJECT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
WRITE_SET = re.compile(r"[0-9a-f]{64}")
PENDING_ID = re.compile(r"q[1-9][0-9]{0,8}")
SHOT_SIZE = re.compile(r"[1-9][0-9]{2,3}x[1-9][0-9]{2,3}")


# ---- the seam between the coordinator and the combine and apply stages --------
class Outcome(NamedTuple):
    state: str
    reason: str | None = None
    head: str | None = None


class EngineError(Exception):
    """An engine operation failed. ``uncertain`` means it may have taken effect."""

    def __init__(self, code, uncertain=False):
        self.code, self.uncertain = code, bool(uncertain)
        super().__init__(code)


# ---- text ---------------------------------------------------------------------
# Control, bidirectional and other format characters, surrogates, line breaks
# other than LF. Tabs are controls too.
_UNPRINTABLE = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _allowed(char):
    return char == "\n" or unicodedata.category(char) not in _UNPRINTABLE


def _printable(value):
    return value.replace("\n", " ").isprintable() or all(map(_allowed, value))


def is_text(value, limit, *, lines=False, empty=True):
    """Printable text of at most ``limit`` bytes; newlines only with ``lines``."""
    return (
        isinstance(value, str)
        and len(value) <= limit
        and (empty or bool(value.strip()))
        and (lines or "\n" not in value)
        and _printable(value)
        and len(value.encode()) <= limit
    )


def normalize(value):
    """Tidy typed or pasted input before it is validated. Nothing is cut."""
    value = value.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return value if _printable(value) else "".join(filter(_allowed, value))


def clip(value, limit, *, lines=False, prose=False, shown=False):
    """Make untrusted text safe for a view: ``visible``, as ``prose`` or not, and
    a cut value ends with an ellipsis. ``shown`` text went through it before."""
    value = str(value)[: limit + 1].replace("\r\n", "\n")
    if not lines:
        value = value.replace("\n", " ")
    value = visible(value, prose=prose, raw=not shown)
    data = value.encode()
    if len(data) <= limit:
        return value
    mark = "\u2026" if limit >= 3 else ""
    return data[: limit - len(mark.encode())].decode("utf-8", "ignore") + mark


def page(text, offset, limit=PAGE_BYTES):
    """One page of already safe text and the next offset, or None at the end."""
    chunk = text[offset : offset + limit]
    if len(chunk.encode()) > limit:
        chunk = chunk.encode()[:limit].decode("utf-8", "ignore")
    end = offset + len(chunk)
    return chunk, end if end < len(text) else None


def page_entries(entries, offset):
    """Transcript entries from sequence number ``offset``, and the next one."""
    chosen, used = [], 0
    for entry in entries:
        if entry["seq"] < offset:
            continue
        size = len(entry["text"].encode())
        if chosen and (used + size > PAGE_BYTES or len(chosen) == TRANSCRIPT_ENTRIES):
            return chosen, entry["seq"]
        chosen.append(entry)
        used += size
    return chosen, None


def removable(run):
    """Whether a run, as a view or row shows it, may be removed from the list."""
    return run["state"] in REMOVABLE_STATES and not run["recoverable"]


def unrestored_page(names, offset):
    """``(names, next)``: those from ``offset`` that go into one view, and where
    the next page starts, or None."""
    page, room = [], UNRESTORED_PAGE_BYTES
    for name in names[offset : offset + FILES]:
        room -= len(name.encode())
        if page and room < 0:
            break
        page.append(name)
    after = offset + len(page)
    return page, after if after < len(names) else None


def unrestored_notes(run):
    """``(heading, what this page leaves out, what to do)`` for a run view's
    ``unrestored``; None without one, empty where there is nothing to say."""
    page = run.get("unrestored")
    if not page:
        return None
    heading = f"{UNRESTORED_TEXT} ({page['total']}):"
    more = page["total"] - len(page["paths"])
    command = f"oc-box factory show {run['id']}"
    left = f"… and {more} more: '{command}' lists them all" if more else ""
    return heading, left, RESTORE_TEXT if run["recoverable"] else ""


def keeps_work(run):
    """Whether a view or row shows a failed run whose work stays until discarded:
    its checks failed, or its verification did not finish."""
    kept = str(run.get("summary", "")).endswith(KEPT_SUFFIX)
    return run.get("state") == "failed" and kept


def delete_text(run):
    """What deleting a removable run loses and leaves, before it is confirmed."""
    kept = "Record and kept changes go" if keeps_work(run) else "Its record goes"
    return f"{kept} for good. Your checkout is not changed. {REPORTS_KEPT_TEXT}"


def kept_text(run):
    """What can be done with work a failed run keeps."""
    return KEPT_TEXT if run.get("reason") == "checks" else UNVERIFIED_TEXT


def own_title(run):
    """A run's title; "" where it has none, as after a restart, and shows its ID."""
    return "" if run["title"] == run["id"] else run["title"]


def conflict_outcome(run):
    """What became of a result's conflicts. The changed files are listed only
    once every conflict was resolved."""
    if run["result"]["files_total"]:
        return "resolved"
    return "being resolved" if run["state"] == "combining" else "not resolved"


def run_group(state, waiting=False):
    """``waiting`` is True while the run has a pending request."""
    return "needs_you" if waiting else RUN_GROUPS[state]


def agent_group(state, waiting=False):
    return "needs_you" if waiting else AGENT_GROUPS[state]


def _about(tokens):
    if tokens < 1000:
        return str(tokens)
    if tokens < 999_500:
        return f"{round(tokens / 1000)}k"
    return f"{tokens / 1_000_000:.1f}".removesuffix(".0") + "M"


def round_text(kind, fixes, outcome, why=""):
    """One line about the latest round, of which ``fixes`` were fix rounds;
    ``outcome`` is None while it runs."""
    named = f"Fix round {fixes} of {ROUNDS}" if kind == "fix" else _ROUND_NAMES[kind]
    if outcome is None:
        return f"{named} is running. Stopping it keeps the previous result."
    text = ROUND_TEXT[outcome]
    if kind == "verify" and outcome == "incomplete":
        text = "did not finish, so the previous result is kept"
    text = f"{named} {text}."
    return f"{text} {why}" if why else text


def check_name(check):
    """A check's name as screens show it, marking the user's own."""
    mark = f" ({REQUIRED_TEXT})" if check.get("required") else ""
    return check["name"] + mark


def offered(run, kind):
    """The offer of a round of ``kind`` in a run view, or None."""
    return next((o for o in run.get("offers", ()) if o["action"] == kind), None)


def used_up_text(rounds, fixes):
    """What the round's line adds once a limit is reached; "" before."""
    if rounds >= RUN_ROUNDS:
        return (
            f" All {RUN_ROUNDS} rounds of this run are used, so no more can be "
            "started."
        )
    return " Both fix rounds are used." if fixes >= ROUNDS else ""


def moved_text(old, new):
    """What a moved result says under its changes."""
    return f"Moved from commit {old[:12]} to {new[:12]}."


def usage_text(requests, tokens, max_requests=None, max_tokens=None):
    """What was used, for every surface. Tokens are "about": a request of unknown
    size counts as what was reserved for it."""
    if max_requests is None:
        plural = "s" * (requests != 1)
        return f"{requests} request{plural} \u00b7 about {_about(tokens)} tokens"
    return (
        f"{requests} of {max_requests} requests \u00b7 about {_about(tokens)} of "
        f"{_about(max_tokens)} tokens"
    )


# ---- schema -------------------------------------------------------------------
def _text(limit, *, lines=False, empty=True):
    return lambda value: is_text(value, limit, lines=lines, empty=empty)


def _int(low=0, high=2**53):
    return lambda value: type(value) is int and low <= value <= high


def _choice(values):
    return lambda value: isinstance(value, str) and value in values


def _match(pattern):
    return lambda value: isinstance(value, str) and bool(pattern.fullmatch(value))


def _bool(value):
    return type(value) is bool


def _yes(value):
    return value is True


def _null_or(check):
    return lambda value: value is None or check(value)


def _list(check, limit, *, least=0, unique=()):
    """``unique`` names fields that may not repeat; True compares whole items."""

    def valid(value):
        if not (
            type(value) is list
            and least <= len(value) <= limit
            and all(map(check, value))
        ):
            return False
        if unique is True:
            return len(set(value)) == len(value)
        return all(len({item[key] for item in value}) == len(value) for key in unique)

    return valid


def _object(fields, rule=None, *, optional=None):
    def valid(value):
        if type(value) is not dict:
            return False
        wanted = fields
        if optional:  # keys that are sent only sometimes
            present = {key: optional[key] for key in optional if key in value}
            wanted = {**fields, **present}
        return (
            value.keys() == wanted.keys()
            and all(check(value[key]) for key, check in wanted.items())
            and (rule is None or rule(value))
        )

    return valid


def _base(value):
    return value == "HEAD" or _match(OBJECT_ID)(value)


_ARGV = _list(_text(ARG_BYTES), ARGS, least=1)
_SIDES = ("new", "old")  # of a diff: "old" names a line that was removed
_COMMENTS = _list(
    _object(
        {
            "path": _text(PATH_BYTES, empty=False),
            "side": _choice(_SIDES),
            "line": _null_or(_int(1, 10**9)),  # None: about the whole file
            "text": _text(COMMENT_BYTES, empty=False),
        },
        lambda comment: comment["line"] is not None or comment["side"] == "new",
    ),
    COMMENTS,
    least=1,
)
# One finding of the result's reviews, numbered from 1 as shown.
_FINDING_PICK = _object(
    {"agent_id": _choice(REVIEWER_IDS), "number": _int(1, FINDINGS)}
)
_PICKS = _list(_FINDING_PICK, PICKED, least=1)
_RUN_REQUEST = {"run_id": _match(RUN_ID)}
_AGENT_REQUEST = {**_RUN_REQUEST, "agent_id": _choice(AGENT_IDS)}
_OFFSET = {"offset": _int()}
_REQUESTS = {
    "orch_snapshot": {},
    "orch_alerts": {},
    "orch_run": _RUN_REQUEST,
    "orch_models": {},
    "orch_diff": {**_RUN_REQUEST, **_OFFSET},
    "orch_output": {
        **_RUN_REQUEST,
        "check": _text(NAME_BYTES, empty=False),
        **_OFFSET,
    },
    "orch_transcript": {**_AGENT_REQUEST, **_OFFSET},
    "orch_shot": {
        **_RUN_REQUEST,
        "check": _text(NAME_BYTES, empty=False),
        "number": _int(0, SHOTS - 1),
        **_OFFSET,
    },
    "orch_start": {
        "request_key": _match(REQUEST_KEY),
        "base": _base,
        "goal": _text(GOAL_BYTES, lines=True, empty=False),
        "approval": _choice(APPROVALS),
        "permissions": _choice(PERMISSIONS),
        "max_agents": _int(MIN_AGENTS, MAX_AGENTS),
        "planner_model": _match(MODEL),
        "builder_model": _match(MODEL),
        "reviewer_model": _match(MODEL),
        "source": _choice(SOURCES),
    },
    "orch_approve": {**_RUN_REQUEST, "plan_revision": _int(1)},
    "orch_revise": {
        **_RUN_REQUEST,
        "plan_revision": _int(1),
        "comment": _text(MESSAGE_BYTES, lines=True, empty=False),
    },
    "orch_answer": {
        **_RUN_REQUEST,
        "request_id": _match(PENDING_ID),
        "answer": _choice(ANSWERS),
        "message": _text(ANSWER_BYTES, lines=True),
    },
    "orch_message": {
        **_AGENT_REQUEST,
        "text": _text(MESSAGE_BYTES, lines=True, empty=False),
    },
    "orch_stop_agent": _AGENT_REQUEST,
    # ``attempt`` is the one to start, so that a repeated request starts no other.
    "orch_retry_agent": {
        **_AGENT_REQUEST,
        "attempt": _int(2, ATTEMPTS),
        "message": _text(MESSAGE_BYTES, lines=True),
    },
    # ``head`` is the result read and ``round`` the one to start, so that a
    # repeated request starts no other.
    # One more than there are, so that asking for it is refused in plain words.
    "orch_fix": {
        **_RUN_REQUEST,
        "head": _match(OBJECT_ID),
        "round": _int(1, RUN_ROUNDS + 1),
        "message": _text(MESSAGE_BYTES, lines=True),
    },
    "orch_move": {
        **_RUN_REQUEST,
        "head": _match(OBJECT_ID),
        "round": _int(1, RUN_ROUNDS + 1),
    },
    "orch_verify": {
        **_RUN_REQUEST,
        "head": _match(OBJECT_ID),
        "round": _int(1, RUN_ROUNDS + 1),
    },
    "orch_stop": _RUN_REQUEST,
    "orch_pause": _RUN_REQUEST,
    "orch_resume": _RUN_REQUEST,
    "orch_discard": _RUN_REQUEST,
    "orch_delete": _RUN_REQUEST,
    # The runs the user was shown, so that none that finished since goes unseen.
    "orch_clear": {"run_ids": _list(_match(RUN_ID), KEPT_RUNS, unique=True)},
    "orch_recover": _RUN_REQUEST,
    "orch_apply": {
        **_RUN_REQUEST,
        "head": _match(OBJECT_ID),
        "ack_flags": _bool,
        "ack_findings": _bool,
    },
    "orch_shutdown": {},
}


# (action, key, check) of the keys a request may leave out, so that older clients
# need not send them.
OPTIONAL = (
    ("orch_start", "system_installs", _bool),
    # Sent only for another model than the first reviewer's.
    ("orch_start", "reviewer2_model", _match(MODEL)),
    ("orch_start", "reviewer_web", _yes),
    ("orch_start", "ask_first", _yes),
    # Whether the user was told that kept changes go with the run.
    ("orch_delete", "kept", _bool),
    # Where an answer came from, set by the launch that sends it on.
    ("orch_answer", "via", _choice(("ssh",))),
    ("orch_message", "via", _choice(("ssh",))),
    ("orch_fix", "comments", _COMMENTS),
    ("orch_fix", "findings", _PICKS),
    ("orch_apply", "ack_replaced", _bool),
    ("orch_apply", "ack_unprotected", _bool),
    # The rounds the result was read with, once the run has had any.
    ("orch_apply", "result_round", _int(0, RUN_ROUNDS)),
    # Names the exact changes confirmed. Required to apply, optional here so
    # that an older client is told why it was refused.
    ("orch_apply", "write_set", _match(WRITE_SET)),
    # Ask for newer keys of a run view, which an older client would refuse.
    ("orch_run", "extras", _yes),
    ("orch_run", "rounds", _yes),
    ("orch_run", "replies", _yes),
    ("orch_run", "said", _yes),
    ("orch_run", "messages", _yes),  # those to builders, in ``said`` too
    ("orch_run", "writes", _yes),
    # The page of the paths a recovery named, from this one on.
    ("orch_run", "unrestored", _int(0, MAX_UNRESTORED)),
)


def valid_request(action, payload):
    if not isinstance(action, str) or action not in _REQUESTS:
        return False
    fields = _REQUESTS[action]
    if action == "orch_models" and type(payload) is dict and "model" in payload:
        fields = {"model": _match(MODEL)}  # one model's entries, variants included
    if type(payload) is dict:
        for name, key, check in OPTIONAL:
            if action == name and key in payload:
                fields = {**fields, key: check}
    return _object(fields)(payload)


# Fields a snapshot row and a full run view share.
_ROW = {
    "id": _match(RUN_ID),
    "title": _text(TITLE_BYTES),
    "group": _choice(GROUPS),
    "state": _choice(RUN_STATES),
    "reason": _null_or(_choice(REASONS)),
    "paused": _bool,
    "summary": _text(SUMMARY_BYTES),
    "attention": _int(),
    "revision": _int(),
    "created_at": _int(),
    # Offer "Recover the unfinished apply" (orch_recover) for this run.
    "recoverable": _bool,
}


def _run_grouped(run):
    return run["group"] in (RUN_GROUPS[run["state"]], "needs_you")


_USED = {
    "requests": _int(),
    "tokens": _int(),
    "text": _text(USAGE_BYTES, empty=False),
}


def _agent_grouped(agent):
    return agent["group"] in (AGENT_GROUPS[agent["state"]], "needs_you")


_SNAPSHOT = _object(
    {
        "workspace_id": _match(WORKSPACE_ID),
        "generation": _match(GENERATION),
        "revision": _int(),
        "available": _bool,
        "unavailable": _null_or(_choice(UNAVAILABLE)),
        "owner": _bool,
        "slots": _object(
            {"used": _int(0, SLOTS), "total": _int(0, SLOTS)},
            lambda slots: slots["used"] <= slots["total"],
        ),
        "attention": _int(),
        "runs": _list(_object(_ROW, _run_grouped), KEPT_RUNS, unique=("id",)),
    },
    lambda view: not view["available"] or view["unavailable"] is None,
)

_COUNT = _null_or(_int())  # None: a binary file
_PATH = _text(PATH_BYTES, empty=False)

_TASK_FIELDS = {
    "id": _choice(TASK_IDS),
    "name": _text(NAME_BYTES, empty=False),
    "goal": _text(TASK_BYTES, lines=True, empty=False),
    "paths": _list(_PATH, TASK_PATHS, unique=True),
}
_TASKS = _list(_object(_TASK_FIELDS), TASKS, least=1, unique=("id", "name"))
_CHECK_FIELDS = {"name": _text(NAME_BYTES, empty=False), "argv": _ARGV}


def _has_command(check):
    return bool(check["argv"][0])


_PLAN_CHECKS = _list(_object(_CHECK_FIELDS, _has_command), CHECKS, unique=("name",))


_REQUIRED = _object(
    {**_CHECK_FIELDS, "protect": _list(_PATH, PROTECT, unique=True)}, _has_command
)


def required_check(value):
    """Whether ``value`` is a check the user requires, as saved. It is shown as
    written: nothing in it may need an escape."""
    return _REQUIRED(value) and all(
        visible(text, raw=True) == text
        for text in (value["name"], *value["argv"], *value["protect"])
    )


def _viewed_check(value):
    # ``baseline`` says how it did on the unchanged code; an older coordinator
    # sends none. ``replaced`` is the command the planner changed,
    # ``restored`` marks one it left out of its revision and ``required`` one of
    # the user's own.
    optional = {
        "baseline": _choice(BASELINES),
        "replaced": _ARGV,
        "restored": _bool,
        "required": _yes,
    }
    fields = _CHECK_FIELDS
    if type(value) is dict:
        fields = {**fields, **{key: optional[key] for key in optional if key in value}}
    return _object(fields, _has_command)(value)


_SERVER = _object(
    {
        "name": _text(_SERVER_NAME),
        "type": _choice(SERVER_TYPES),
        "program": _text(PROGRAM_BYTES),
        "variables": _list(_text(VARIABLE_BYTES), SERVER_VARIABLES),
        "project": _bool,  # defined by the committed project config
    }
)
_SETUP = _object(
    {
        "servers": _list(_SERVER, SETUP_BYTES),
        "left_out": _list(_text(LEFT_OUT_BYTES), SETUP_BYTES),
        "more": _int(),
    }
)
_PLAN_FIELDS = {
    "revision": _int(1),
    "summary": _text(PLAN_SUMMARY_BYTES, lines=True),
    "tasks": _TASKS,
    "checks": _list(_viewed_check, CHECKS, unique=("name",)),
    "prepare": _list(_ARGV, PREPARE_COMMANDS),
}


def _PLAN_VIEW(value):
    # ``setup`` lists the builders' MCP servers; an older coordinator sends none.
    # ``dropped`` are checks that a revision removed, sent once there are any.
    fields = _PLAN_FIELDS
    if type(value) is dict:
        optional = {
            "setup": _SETUP,
            "dropped": _list(_object(_CHECK_FIELDS, _has_command), DROPPED, least=1),
        }
        fields = fields | {key: optional[key] for key in optional if key in value}
    return _object(fields)(value)


_AGENT = _object(
    {
        "id": _choice(AGENT_IDS),
        "role": _choice(ROLES),
        "name": _text(NAME_BYTES, empty=False),
        "model": _match(MODEL),
        "state": _choice(AGENT_STATES),
        "group": _choice(GROUPS),
        "task": _text(TASK_BYTES, lines=True),
        "latest": _text(LATEST_BYTES),
        "changes": _list(
            _object({"path": _PATH, "added": _COUNT, "removed": _COUNT}), CHANGES
        ),
        "changes_total": _int(),
    },
    _agent_grouped,
    optional={
        "usage": _null_or(_object(_USED)),
        "attempt": _int(1, ATTEMPTS),
        "failure": _null_or(
            _object(
                {
                    "reason": _choice(REASONS),
                    "text": _text(FAILURE_BYTES, empty=False),
                    "no_retry": _text(FAILURE_BYTES),
                }
            )
        ),
    },
)

_ITEMS = _list(_text(RESOURCE_BYTES, lines=True), REQUEST_ITEMS)
_PENDING = _object(
    {
        "id": _match(PENDING_ID),
        "agent_id": _choice(AGENT_IDS),
        "kind": _choice(REQUEST_KINDS),
        "action": _text(ACTION_BYTES),
        "resources": _list(_text(COMMAND_BYTES, lines=True), COMMAND_PARTS),
        "patterns": _ITEMS,
        "host": _text(HOST_BYTES),
        "message": _text(PROMPT_BYTES, lines=True),
        "held": _bool,
        "created_at": _int(),
    },
    lambda request: (
        (request["kind"] != "network" or bool(request["host"]))
        and sum(len(item.encode()) for item in request["resources"]) <= COMMAND_BYTES
    ),
)

_NOTE = _object(
    {
        "seq": _int(1),
        "time": _int(),
        "from": _choice(SENDERS),
        "to": _choice(RECIPIENTS),
        "kind": _choice((*NOTE_KINDS, MESSAGE_KIND)),
        "text": _text(MESSAGE_BYTES, lines=True),
        "delivery": _choice(DELIVERIES),
    },
    lambda note: (
        note["kind"] == MESSAGE_KIND or len(note["text"].encode()) <= NOTE_BYTES
    ),
)


def _result_check(value):
    # ``replaced`` is the command the planner changed; empty once a restart lost
    # it. ``required`` marks one of the user's own.
    fields = {
        "name": _text(NAME_BYTES, empty=False),
        "argv": _list(_text(ARG_BYTES), ARGS),
        "state": _choice(CHECK_STATES),
        "baseline": _choice(BASELINES),
        "exit": _null_or(_int(-255, 255)),
    }
    if type(value) is dict:
        optional = {"replaced": _list(_text(ARG_BYTES), ARGS), "required": _yes}
        fields |= {key: optional[key] for key in optional if key in value}
    return _object(fields)(value)


_RESULT_FIELDS = {
    "head": _match(OBJECT_ID),
    "files": _list(
        _object(
            {
                "path": _PATH,
                "status": _choice(FILE_STATUSES),
                "added": _COUNT,
                "removed": _COUNT,
            }
        ),
        FILES,
    ),
    "files_total": _int(),
    "flags": _list(
        _object({"path": _PATH, "category": _choice(FLAG_CATEGORIES)}), FLAGS
    ),
    "flags_total": _int(),
    "conflicts": _list(_PATH, CONFLICTS),
    "checks": _list(_result_check, CHECKS, unique=("name",)),
    "reviews": _list(
        _object(
            {
                "agent_id": _choice(REVIEWER_IDS),
                "decision": _choice(DECISIONS),
                "findings": _list(
                    _object(
                        {
                            "path": _text(PATH_BYTES),
                            "line": _null_or(_int()),  # None or 0: no line
                            "text": _text(FINDING_BYTES, lines=True),
                        }
                    ),
                    FINDINGS,
                ),
                "notes": _text(REVIEW_NOTES_BYTES, lines=True),
            }
        ),
        len(REVIEWER_IDS),
        unique=("agent_id",),
    ),
    # Findings, notes and what the checks ran and printed are only in memory.
    "details_lost": _bool,
    "apply": _object(
        {
            "allowed": _bool,
            "needs": _list(_choice(APPLY_NEEDS), len(APPLY_NEEDS), unique=True),
            "blockers": _list(
                _choice(APPLY_BLOCKERS), len(APPLY_BLOCKERS), unique=True
            ),
        }
    ),
}
_RESULT = _object(_RESULT_FIELDS)


def _offer(value):
    # A round is of the whole result; the others are of one agent. A fix round of
    # a result nothing was found in needs to be told what to change.
    fields, optional = {"action": _choice(ROUND_KINDS)}, {}
    if type(value) is dict and value.get("action") == "fix":
        optional = {"needs_message": _yes}
    elif type(value) is dict and value.get("action") not in ROUND_KINDS:
        fields = {"action": _choice(OFFERS), "agent_id": _choice(AGENT_IDS)}
    return _object(fields, optional=optional)(value)


# Reviews of results a round replaced, and of rounds not adopted.
_EARLIER = _list(
    _object({"round": _int(0, RUN_ROUNDS), "reviews": _RESULT_FIELDS["reviews"]}),
    EARLIER,
)
_WARNING_CODES = _list(_choice(WARNINGS), len(WARNINGS), unique=True)
# What a result says about its rounds besides its reviews. After a restart
# these come from the run's saved report.
_HISTORY_FIELDS = {
    # The commit the agents started from, once the result was moved.
    "moved_from": _null_or(_match(OBJECT_ID)),
    # What the fix rounds behind this result were asked, in order.
    "asked": _list(_text(INSTRUCTION_BYTES, lines=True), ROUNDS),
    # Of the last fix round, where it was not adopted: "" otherwise, and
    # its comments and picked findings only where it had them.
    "unused_message": _text(MESSAGE_BYTES, lines=True),
    "unused_comments": _COMMENTS,
    "unused_findings": _PICKS,
    # What the last adopted fix round changed.
    "round_files": _list(_PATH, FILES),
    "round_files_total": _int(),
}
_HISTORY = _object(
    # Why the latest round kept the previous result, and the run's warnings.
    {"why": _text(FAILURE_BYTES), "warnings": _WARNING_CODES},
    optional=_HISTORY_FIELDS,
)
_VIEWED_RESULT = _object(
    _RESULT_FIELDS,
    optional={
        "earlier": _EARLIER,
        # Details read back from the run's saved report, after a restart.
        "from_report": _yes,
        **_HISTORY_FIELDS,
        "replies": _list(
            _object(
                {
                    "agent_id": _choice(AGENT_IDS),
                    "name": _text(NAME_BYTES, empty=False),
                    "text": _text(REPLY_SHOWN_BYTES, lines=True, empty=False),
                }
            ),
            REPLIES,
        ),
        # The digest of the changes the host verified, which apply names.
        "write_set": _match(WRITE_SET),
        # Where the bytes written differ from the diff's by their line endings.
        "crlf": _list(_PATH, FILES),
        "crlf_total": _int(),
        "dropped": _list(
            _object({"id": _choice(TASK_IDS), "name": _text(NAME_BYTES, empty=False)}),
            TASKS,
            unique=("id",),
        ),
        # What builders and reviewers were told as the user's words.
        "said": _list(
            _text(INSTRUCTION_BYTES, lines=True, empty=False),
            QUESTIONS + REVISIONS + MESSAGES + 1,  # and how many are left out
        ),
    },
)

_RUN_FIELDS = {
    **_ROW,
    "source": _choice(SOURCES),
    "base": _base,  # "HEAD" until the commit is known
    "approval": _choice(APPROVALS),
    "permissions": _choice(PERMISSIONS),
    "max_agents": _int(MIN_AGENTS, MAX_AGENTS),
    # ``reviewer2`` only where the second reviewer has a model of its own.
    "models": _object(
        {role: _match(MODEL) for role in ROLES},
        optional={"reviewer2": _match(MODEL)},
    ),
    "warnings": _WARNING_CODES,
    "truncated": _bool,
    "stages": _list(
        _object(
            {
                "id": _choice(STAGES),
                "state": _choice(STAGE_STATES),
                "detail": _text(DETAIL_BYTES),
            }
        ),
        len(STAGES),
    ),
    "plan": _null_or(_PLAN_VIEW),
    "agents": _list(_AGENT, RUN_AGENTS, unique=("id",)),
    "requests": _list(_PENDING, PENDING_REQUESTS, unique=("id",)),
    "notes": _list(_NOTE, NOTES_SHOWN, unique=("seq",)),
    "result": _null_or(_VIEWED_RESULT),
}
_viewed_run = _object(
    _RUN_FIELDS,
    lambda run: (
        _run_grouped(run) and tuple(stage["id"] for stage in run["stages"]) == STAGES
    ),
    optional={
        # Present only in a run started with it.
        "system_installs": _bool,
        "reviewer_web": _yes,
        # Where asked with ``writes`` after a recovery: the paths that do not
        # hold what they held before the apply.
        "unrestored": _object(
            {
                "paths": _list(_text(UNRESTORED_BYTES, empty=False), FILES),
                "total": _int(),
                "next": _null_or(_int(1)),
            }
        ),
        "usage": _null_or(
            _object({**_USED, "max_requests": _int(), "max_tokens": _int()})
        ),
        "offers": _list(_offer, len(OFFERS) * RUN_AGENTS),
        "round": _null_or(
            _object(
                {
                    "number": _int(1, RUN_ROUNDS),  # rounds started
                    "fixes": _int(0, ROUNDS),
                    "kind": _choice(ROUND_KINDS),
                    "outcome": _null_or(_choice(ROUND_OUTCOMES)),  # None: running
                    "text": _text(FAILURE_BYTES * 2, empty=False),
                }
            )
        ),
    },
)


_NEXT = _null_or(_int(1))
_TEXT_PAGE = _text(PAGE_BYTES, lines=True)
_REPLIES = {
    "orch_snapshot": _SNAPSHOT,
    "orch_run": _object(
        {
            "workspace_id": _match(WORKSPACE_ID),
            "generation": _match(GENERATION),
            "run": _viewed_run,
        }
    ),
    "orch_models": _object(
        {
            "state": _choice(CATALOG_STATES),
            "models": _list(
                _object(
                    {
                        "model": _match(MODEL),
                        "label": _text(LABEL_BYTES),
                        "supported": _bool,
                    }
                ),
                MODELS,
                unique=("model",),
            ),
        }
    ),
    "orch_diff": _object(
        {"head": _match(OBJECT_ID), "text": _TEXT_PAGE, "next": _NEXT}
    ),
    "orch_output": _object({"text": _TEXT_PAGE, "next": _NEXT}),
    "orch_shot": _object(
        {
            "size": _match(SHOT_SIZE),
            "count": _int(1, SHOTS),
            "data": _text(SHOT_PAGE, empty=False),
            "next": _NEXT,
        }
    ),
    "orch_transcript": _object(
        {
            "entries": _list(
                _object(
                    {
                        "seq": _int(1),
                        "kind": _choice(TRANSCRIPT_KINDS),
                        "text": _text(ENTRY_BYTES, lines=True),
                    }
                ),
                TRANSCRIPT_ENTRIES,
                unique=("seq",),
            ),
            "next": _NEXT,
        },
        lambda view: (
            sum(len(entry["text"].encode()) for entry in view["entries"]) <= PAGE_BYTES
        ),
    ),
    "orch_start": _object({"run_id": _match(RUN_ID)}),
    # Counts of this coordinator, or null while alerts are off.
    "orch_alerts": _object(
        {
            "generation": _match(GENERATION),
            "counts": _null_or(_object({kind: _int() for kind in ALERT_KINDS})),
        }
    ),
    "orch_clear": _object(
        {"ok": lambda value: value is True, "removed": _int(0, KEPT_RUNS)}
    ),
}
_DONE = _object({"ok": lambda value: value is True})


def valid_reply(action, data):
    """The ``data`` of a successful reply to ``action``."""
    if not isinstance(action, str) or action not in ACTIONS:
        return False
    return _REPLIES.get(action, _DONE)(data)


def valid_result(result):
    """A ``result`` view, as the combine stage publishes it."""
    return _RESULT(result)


def valid_restored(result, earlier, history):
    """A result, its earlier objections and what it says of its rounds, as read
    back from a saved report."""
    return _RESULT(result) and _EARLIER(earlier) and _HISTORY(history)


def request_answers(request):
    """The answers a pending request view can take. A planner's question is
    answered with text (``once``) or skipped (``deny``)."""
    if request["kind"] in (*ASKED_KINDS, "question"):
        return ("once", "deny")
    message = request["message"] if request["kind"] == "permission" else ""
    if message == HIDDEN_NOTICE:
        return ("deny",)
    if message in (HIDDEN_PATTERNS_NOTICE, LONG_NOTICE):
        return ("once", "deny")
    return ANSWERS


def valid_note(to, kind, text):
    """The arguments of an agent's ``factory_note`` tool call."""
    return (
        _choice(NOTE_TARGETS)(to)
        and _choice(NOTE_KINDS)(kind)
        and is_text(text, NOTE_BYTES, lines=True, empty=False)
    )


# ---- comments on a result ------------------------------------------------------
_LINE_COMMENT = re.compile(r"(.+?):(old:)?([1-9][0-9]{0,8}): (.*\S.*)")
_FILE_COMMENT = re.compile(r"([^:]+): (.*\S.*)")
_PICK = re.compile(r"(r[12]):([1-9][0-9]?)")
COMMENT_FORMAT = "path:12: text, path:old:12: text (a removed line) or path: text"


def parse_comments(text):
    """``(comments, "")`` from lines as ``COMMENT_FORMAT`` shows, blank ones
    skipped, or ``(None, problem)``."""
    comments = []
    for line in filter(str.strip, text.split("\n")):
        if match := _LINE_COMMENT.fullmatch(line):
            path, old, number, said = match.groups()
            side, number = "old" if old else "new", int(number)
        elif match := _FILE_COMMENT.fullmatch(line):
            path, said = match.groups()
            side, number = "new", None
        else:
            return None, f"Write each comment as {COMMENT_FORMAT}."
        comments.append(
            {"path": path, "side": side, "line": number, "text": said.strip()}
        )
    if not _COMMENTS(comments):
        return None, (
            f"Give 1 to {COMMENTS} comments, each of at most {COMMENT_BYTES} bytes "
            f"on a path of at most {PATH_BYTES}."
        )
    return comments, ""


def parse_finding(text):
    """``r1:2`` as a picked finding, or None."""
    match = _PICK.fullmatch(text)
    if not match:
        return None
    pick = {"agent_id": match[1], "number": int(match[2])}
    return pick if _FINDING_PICK(pick) else None


def comment_line(comment):
    """A comment as ``parse_comments`` reads it."""
    where = comment["path"]
    if comment["line"] is not None:
        old = "old:" if comment["side"] == "old" else ""
        where += f":{old}{comment['line']}"
    return f"{where}: {comment['text']}"


# ---- the planner's reply ------------------------------------------------------
_FENCE = re.compile(
    r"^[ \t]*```[ \t]*json[ \t]*\r?\n(.*?)^[ \t]*```[ \t]*\r?$", re.M | re.S | re.I
)
_PLAN_REPLY = _object(
    {
        "version": lambda value: type(value) is int and value == 1,
        "title": _text(TITLE_BYTES, empty=False),
        "summary": _text(PLAN_SUMMARY_BYTES, lines=True),
        "tasks": _TASKS,
        "checks": _PLAN_CHECKS,
    }
)


def _unique_keys(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate key")
    return value


def shown_plan(plan):
    """A plan as its user reads it: paths and commands strictly, words as prose."""

    def words(text):
        return visible(text, prose=True, raw=True)

    def exact(text):
        return visible(text, raw=True)

    return {
        **plan,
        "summary": words(plan["summary"]),
        "tasks": [
            {
                **task,
                "name": words(task["name"]),
                "goal": words(task["goal"]),
                "paths": [exact(path) for path in task["paths"]],
            }
            for task in plan["tasks"]
        ],
        "checks": _shown_checks(plan["checks"]),
        **(
            {"dropped": _shown_checks(plan["dropped"])} if "dropped" in plan else {}
        ),
    }


def _shown_checks(checks):
    def shown(argv):
        return [visible(arg, raw=True) for arg in argv]

    return [
        {
            **check,
            "name": visible(check["name"], raw=True),
            "argv": shown(check["argv"]),
            **({"replaced": shown(check["replaced"])} if "replaced" in check else {}),
        }
        for check in checks
    ]


def _plan_value(reply):
    """The planner's JSON: the last fenced ``json`` block, or else the whole reply;
    None when there is none to read."""
    if not isinstance(reply, str) or len(reply) > PLAN_REPLY_BYTES:
        return None
    blocks = _FENCE.findall(reply)
    try:
        return json.loads(
            blocks[-1] if blocks else reply, object_pairs_hook=_unique_keys
        )
    except (ValueError, RecursionError):
        return None


def server_name(value):
    """Whether ``value`` can name an MCP server."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= _SERVER_NAME
        and value.isprintable()
        and value == value.strip()
    )


def listed_setup(reply):
    """An engine's ``setup`` reply as a plan lists it, or None when it is no list.
    Only these fields are taken, escaped and clipped; what does not fit in
    ``SETUP_BYTES`` is counted in ``more``."""

    def strings(value):
        return isinstance(value, list) and all(isinstance(item, str) for item in value)

    if not isinstance(reply, dict):
        return None
    servers, left_out = reply.get("servers"), reply.get("left_out")
    if not (isinstance(servers, list) and strings(left_out)):
        return None
    listed = {"servers": [], "left_out": [], "more": 0}
    room = SETUP_BYTES

    def add(key, item, cut=0):
        nonlocal room
        room -= _size(item) + 1
        if room < 0:
            listed["more"] += 1
        else:
            listed[key].append(item)
            listed["more"] += cut

    for server in servers:
        if not (
            isinstance(server, dict)
            and server.get("type") in SERVER_TYPES
            and isinstance(server.get("name"), str)
            and isinstance(server.get("program"), str)
            and strings(server.get("variables"))
        ):
            return None
        variables = server["variables"]
        shown = variables[:SERVER_VARIABLES]
        item = {
            "name": clip(server["name"], _SERVER_NAME),
            "type": server["type"],
            "program": clip(server["program"], PROGRAM_BYTES),
            "variables": [clip(name, VARIABLE_BYTES) for name in shown],
            "project": server.get("project") is True,
        }
        add("servers", item, len(variables) - len(shown))
    for text in left_out:
        add("left_out", clip(text, LEFT_OUT_BYTES))
    return listed


def setup_sections(setup):
    """The words of a plan's ``setup``: [title, lines, warning] of each list."""
    servers = []
    for server in setup["servers"]:
        words = PROJECT_REMOTE_TEXT if server["project"] else RELAYED_TEXT
        if server["type"] == "local":
            names = ", ".join(server["variables"])
            given = f"environment variables {names}" if names else None
            words = f"runs {server['program']} with "
            words += given or "no environment variables"
            words += PROJECT_LOCAL_TEXT if server["project"] else ""
        servers.append(f"{server['name']}: {words}")
    warning = SERVERS_WARNING if servers else ""
    sections = [[SERVERS_TITLE, servers or [NO_SERVERS_TEXT], warning]]
    if setup["left_out"]:
        sections.append([LEFT_OUT_TITLE, list(setup["left_out"]), ""])
    if setup["more"]:
        sections[-1][1].append(f"{setup['more']} more not shown.")
    return sections


def permission_rules(value):
    """An engine's list of permission rules, or None when it is not one."""
    if not isinstance(value, list) or not 0 < len(value) <= _RULES:
        return None
    rules = []
    for item in value:
        if not isinstance(item, dict) or item.get("effect") not in (
            "allow",
            "ask",
            "deny",
        ):
            return None
        action, resource = item.get("action"), item.get("resource")
        if not all(
            isinstance(word, str) and 0 < len(word) <= _RULE_BYTES
            for word in (action, resource)
        ):
            return None
        rules.append({"action": action, "resource": resource, "effect": item["effect"]})
    return rules


def plan_problem(reply):
    """What to tell a planner whose reply ``parse_plan`` refuses."""
    value = _plan_value(reply)
    if value is None:
        return "There is no readable JSON object in it, or the reply is too long."
    if type(value) is dict and "questions" in value:
        if parse_questions(reply) is not None:
            return "Ask no questions now; reply with the plan."
        return (
            f"Ask 1 to {QUESTIONS} questions of at most {PROMPT_BYTES} bytes each in "
            "an object with exactly the keys version and questions, or reply with "
            "the plan."
        )
    keys = ("version", "title", "summary", "tasks", "checks")
    if type(value) is not dict or set(value) != set(keys):
        return f"The object needs exactly the keys {', '.join(keys)}."
    if type(value["version"]) is not int or value["version"] != 1:
        return "version must be 1."
    if not _text(TITLE_BYTES, empty=False)(value["title"]):
        return f"title must be one line of 1 to {TITLE_BYTES} bytes."
    if not _text(PLAN_SUMMARY_BYTES, lines=True)(value["summary"]):
        return f"summary must be text of at most {PLAN_SUMMARY_BYTES} bytes."
    tasks = value["tasks"]
    if type(tasks) is not list or not 1 <= len(tasks) <= TASKS:
        return f"tasks must be a list of 1 to {TASKS} tasks."
    rules = {
        "id": "be t1 to t6",
        "name": f"be one line of 1 to {NAME_BYTES} bytes",
        "goal": f"be 1 to {TASK_BYTES} bytes",
        "paths": f"be at most {TASK_PATHS} different paths of {PATH_BYTES} bytes each",
    }
    for number, task in enumerate(tasks, 1):
        if type(task) is not dict or set(task) != set(_TASK_FIELDS):
            return f"Task {number} needs exactly the keys {', '.join(_TASK_FIELDS)}."
        for key, rule in rules.items():
            if not _TASK_FIELDS[key](task[key]):
                return f"The {key} of task {number} must {rule}."
    if not _TASKS(tasks):
        return "Every task needs its own id and its own name."
    checks = value["checks"]
    if type(checks) is not list or len(checks) > CHECKS:
        return f"checks must be a list of at most {CHECKS}."
    for number, check in enumerate(checks, 1):
        if type(check) is not dict or set(check) != {"name", "argv"}:
            return f"Check {number} needs exactly the keys name and argv."
        if not _text(NAME_BYTES, empty=False)(check["name"]):
            return f"The name of check {number} must be 1 to {NAME_BYTES} bytes."
        if not (_ARGV(check["argv"]) and check["argv"][0]):
            return (
                f"The argv of check {number} must be 1 to {ARGS} strings of at most "
                f"{ARG_BYTES} bytes each, the first not empty."
            )
    if not _PLAN_CHECKS(checks):
        return "Every check needs its own name."
    # Only the shown form is refused: written-out characters take more room.
    return (
        "Text with control, invisible or right-to-left characters is too long as it "
        "is shown; use plain text."
    )


def parse_plan(reply):
    """``{title, summary, tasks, checks}`` from the planner's final reply, or None.

    The plan is the last fenced ``json`` block, or else the whole reply.
    """
    value = _plan_value(reply)
    # The user approves the shown form, so it too must fit: nothing is cut.
    if not _PLAN_REPLY(value) or not _PLAN_REPLY(
        {**shown_plan(value), "title": visible(value["title"], prose=True, raw=True)}
    ):
        return None
    del value["version"]
    return value


def parse_checks(reply):
    """The checks from a planner's reply that revises them, or None. A whole plan
    may come again; only its checks count."""
    value = _plan_value(reply)
    keys = {"version", "title", "summary", "tasks", "checks"}
    if type(value) is not dict or not {"checks"} <= value.keys() <= keys:
        return None
    checks = value["checks"]
    if not (_PLAN_CHECKS(checks) and _PLAN_CHECKS(_shown_checks(checks))):
        return None
    return checks


_QUESTION = _text(PROMPT_BYTES, empty=False)


def parse_questions(reply):
    """The planner's questions, in place of its plan, or None."""
    value = _plan_value(reply)
    if not (
        type(value) is dict
        and value.keys() == {"version", "questions"}
        and type(value["version"]) is int
        and value["version"] == 1
        and _list(_QUESTION, QUESTIONS, least=1)(value["questions"])
        # Each is shown whole.
        and all(_QUESTION(visible(q, prose=True, raw=True)) for q in value["questions"])
    ):
        return None
    return value["questions"]


_VERDICT = _object(
    {
        "decision": _choice(("approve", "refuse", "suggest")),
        "message": _text(VERDICT_BYTES, lines=True),
    },
    lambda verdict: (
        verdict["decision"] == "approve" or bool(verdict["message"].strip())
    ),
)


def parse_verdict(reply):
    """``{decision, message}`` from the supervisor's reply about a request, or
    None. A refusal or suggestion needs its words."""
    value = _plan_value(reply)
    return value if _VERDICT(value) else None


# ---- fitting replies ----------------------------------------------------------
_ENVELOPE = 1024


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def left_out_text(count):
    """The line that stands for ``count`` messages missing from what was said."""
    many = f"{count} earlier message{'s are' if count > 1 else ' is'}"
    return f"{many} not listed here; the agents' timelines have them."


_LEFT_OUT = re.compile(
    r"([0-9]+) earlier (?:message is|messages are) not listed here; "
    r"the agents' timelines have them\."
)


def fit_run(run):
    """A copy of a run view that fits an ``orch_run`` reply.

    Lists are first cut to their counts. If the reply is still too large, the
    oldest notes go first, then changes and files, then rarer detail, and
    ``truncated`` is set. The plan and pending requests are never cut.
    """
    run = copy.deepcopy(run)
    del run["notes"][:-NOTES_SHOWN]
    del run["requests"][PENDING_REQUESTS:]
    for agent in run["agents"]:
        del agent["changes"][CHANGES:]
    result = run["result"] or {}
    for key, limit in (
        ("files", FILES),
        ("flags", FLAGS),
        ("conflicts", CONFLICTS),
        ("crlf", FILES),
    ):
        del result.get(key, [])[limit:]

    limit = LARGE_REPLY_LIMIT - _ENVELOPE
    size = _size(run)
    if size <= limit:
        return run
    run["truncated"] = True

    def trim(items, index=-1):
        nonlocal size
        while size > limit and items:
            size -= _size(items.pop(index)) + bool(items)

    def replace(holder, key, value):
        nonlocal size
        if size > limit:
            size -= _size(holder[key]) - _size(value)
            holder[key] = value

    trim(run["notes"], 0)
    for agent in reversed(run["agents"]):
        trim(agent["changes"])
    trim(result.get("files", []))
    for agent in run["agents"]:
        replace(agent, "task", clip(agent["task"], 200, lines=True))
    trim(result.get("flags", []))
    trim(result.get("crlf", []))
    for check in result.get("checks", []):
        replace(check, "argv", [])  # the plan holds the same commands
    trim(result.get("round_files", []))
    for reply in result.get("replies", []):
        replace(reply, "text", clip(reply["text"], 200, lines=True, shown=True))
    for entry in result.get("earlier", []):
        for review in entry["reviews"]:
            trim(review["findings"])
    for review in result.get("reviews", []):
        trim(review["findings"])
    # Last, so that the reply can still be sent: what was said, oldest first,
    # added to the count of those already missing.
    if size > limit and (said := result.get("said")):
        gone = 0
        for index, text in enumerate(said):
            if found := _LEFT_OUT.fullmatch(text):
                gone = int(found[1])
                size -= _size(said.pop(index)) + bool(said)
                break
        size += _size(left_out_text(len(said) + gone)) + 1
        while size > limit and said:
            size -= _size(said.pop(0)) + bool(said)
            gone += 1
        if gone:
            said.insert(0, left_out_text(gone))
    return run


def fit_models(data):
    """A copy of an ``orch_models`` view that fits its reply."""
    models, size = [], _size({**data, "models": []})
    for model in data["models"][:MODELS]:
        size += _size(model) + 1
        if size > REPLY_LIMIT - _ENVELOPE:
            break
        models.append(model)
    return {**data, "models": models}
