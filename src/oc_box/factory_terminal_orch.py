"""Terminal-menu view of the Factory orchestrator: the essential subset.

Start a goal, approve its plan, answer questions, stop, read status and results,
apply, discard, and recover an unfinished apply. The run list and a run's screen
keep themselves current; no screen that asks for consent is drawn again. Coordinator text is untrusted: the
caller's ``show`` strips control characters, and multi-line text is indented so it
cannot pose as a menu line. The wording about a run's state is shared with the
Textual view.
"""

import re
import secrets
import time
import unicodedata

if __package__:
    from . import factory_client, factory_orch_daemon
    from . import factory_orch_protocol as protocol
    from .factory_text import visible
    from .terminal_ui import FACTORY_PAGE_DOWN, FACTORY_PAGE_UP
else:
    import factory_client
    import factory_orch_daemon
    import factory_orch_protocol as protocol
    from factory_text import visible
    from terminal_ui import FACTORY_PAGE_DOWN, FACTORY_PAGE_UP


PAGE_UP = FACTORY_PAGE_UP.decode().strip()
PAGE_DOWN = FACTORY_PAGE_DOWN.decode().strip()
WORKFLOWS = "workflows"
_GOAL_CHARS = 1000  # one terminal line holds at most 1024 bytes
_GROUPS = (
    ("needs_you", "Needs you"),
    ("working", "Working"),
    ("done", "Done"),
    ("failed", "Failed"),
)
_REMOVED = "removed"  # the run a screen showed is gone from the list
STAGE_NAMES = {
    "plan": "Plan",
    "build": "Build in parallel",
    "combine": "Combine",
    "verify": "Verify",
    "apply": "Apply",
}
# Known categories get plainer words; any other category is shown as it is.
FLAG_WORDS = {
    "symlink": "symbolic link",
    "submodule": "submodule",
    "opencode": "OpenCode setting",
    "git-hook": "Git hook",
    "ci": "CI workflow",
    "tooling": "developer tooling",
    "build": "build file",
    "script": "script",
    "executable": "executable",
    "ignore-rules": "changes ignore rules",
    "not-shown": "not shown in the diff",
    "ignored": "hidden by your ignore rules",
}
_MARKS = {"done": " ✓", "active": " ●", "failed": " ✗", "waiting": ""}
_PERMISSIONS = {"ask": "ask each time", "auto": "auto (network still asks)"}
# A read refused while saved results load is asked again this often, half a second
# apart.
_LOAD_TRIES = 20
_DECISIONS = {
    "pending": "pending",
    "approve": "approves",
    "changes-requested": "requests changes",
    "invalid": "unreadable review",
}
_OUTPUT_LINES = 20
# What is typed, the answer it sends and its label. "run" is a whole word so that
# a reflex "y" cannot grant it.
_ANSWER_KEYS = (
    ("y", "once", "Allow once"),
    ("run", "run", "Allow for this run"),
    ("d", "deny", "Deny"),
    ("r", "deny", "Deny with a reply"),
)
_UNCONFIRMED = "Not confirmed: check the run before trying again. Nothing was retried."
# The confirmation a program in the workspace can ask for: after one the user did
# not go through, none for a while, and after three none in this window.
APPLY_PAUSE_SECONDS = 30
APPLY_REFUSALS = 3


def _quote(value):
    return "\n".join(f"  | {line}" for line in str(value).split("\n"))


def _cells(char):
    # Ambiguous widths count double: wrapping early is safe, late is not.
    return 2 if unicodedata.east_asian_width(char) in "WFA" else 1


def _rows(text, columns, *, diff=False):
    """``text`` as screen rows, with nothing dropped.

    Long lines continue after a mark, so wrapped text never starts a row the way
    the menu's own lines do. They break between words, and keep the space, so
    only a word too long for a row is split. A diff breaks anywhere, and its mark
    keeps the line's own sign.
    """
    rows = []
    for line in text.split("\n"):
        if len(line) < columns and line.isascii():  # most of a long diff
            rows.append(line)
            continue
        if diff:
            mark = (line[:1] if line[:1] in ("+", "-") else " ") + "\u21b3 "
        else:
            mark = "  \u21b3 "
        row, used, start = "", 0, 0  # ``start``: cells the row begins with
        for piece in [line] if diff else re.split(r"( +)", line):
            width = sum(map(_cells, piece))
            fits_a_row = len(mark) + 1 + width < columns
            if (
                not diff
                and not piece.startswith(" ")
                and used + width >= columns
                and fits_a_row
                and used > start
            ):
                rows.append(row)
                row, used, start = mark, len(mark) + 1, len(mark) + 1
            for char in piece:
                if used + _cells(char) >= columns:
                    rows.append(row)
                    row, used, start = mark, len(mark) + 1, len(mark) + 1
                row += char
                used += _cells(char)
        rows.append(row)
    return rows


_BARE_WORD = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")
# Inside double quotes a backslash only escapes these, so others stay as they are.
_ESCAPED = re.compile(r'(["$`]|\\(?=[\\"$`]|$))')


def command_text(argv):
    """``argv`` as one shell command line, quoted to be read rather than short."""
    words = []
    for arg in argv:
        # Bare, a first word with "=" would be an assignment, not the command.
        if _BARE_WORD.fullmatch(arg) and (words or "=" not in arg):
            words.append(arg)
        elif "'" not in arg:
            words.append(f"'{arg}'")
        else:
            words.append('"' + _ESCAPED.sub(r"\\\1", arg) + '"')
    return " ".join(words)


def checks_with_output(run):
    """The checks that ran and whose output is still there, failed ones first."""
    result = run["result"]
    if result is None or result["details_lost"]:
        return []
    ran = [
        check
        for check in result["checks"]
        if check["state"] in ("passed", "failed", "timeout")
    ]
    return sorted(ran, key=lambda check: check["state"] == "passed")


def _one(value):
    return str(value).replace("\n", " ")


def error_text(code):
    """The client's wording, except where it names the command line."""
    if code == "head-mismatch":
        return "This run's result is not the one you read. Read the results again."
    return factory_client.ERRORS.get(code, factory_client.ERRORS["unverified"])


def loading(run):
    """A ready run whose saved results are still being read."""
    return run["state"] == "ready" and run["result"] is None


def _active(run):
    """Whether it can be stopped: not finished, ready or being applied."""
    return run["state"] not in (*protocol.FINISHED_STATES, "ready", "applying")


def _standing(run):
    """What a removal is confirmed against; a list row shows no result."""
    return run["state"], (run.get("result") or {}).get("head")


def state_text(run, recover):
    """What the run's state means for the checkout. ``recover`` names the key."""
    state = run["state"]
    if run.get("recoverable"):
        text = (
            f"An apply to your checkout did not finish cleanly. Recover it {recover}. "
            "Discarding is offered once the apply is recovered."
        )
    elif state == "awaiting_plan":
        text = "Read the plan, then approve it. Agents have not started."
    elif loading(run):
        text = "The saved results are still loading."
    elif state == "ready":
        text = "Ready to review. Your checkout is unchanged until you apply."
    elif state == "applying":
        text = "Applying to your checkout. Wait for the outcome."
    elif state == "applied":
        text = "Applied to your checkout as uncommitted changes."
    elif state == "discarded":
        text = "Discarded."
    elif state in protocol.FINISHED_STATES:
        text = protocol.REASON_TEXT.get(run["reason"]) or state.capitalize() + "."
    else:
        text = "Your checkout is unchanged until you apply."
    if run["paused"]:
        text += " Paused: nothing new starts; running turns finish."
    return text


def _discardable(run):
    """Whether something may be discarded without losing a way to recover."""
    return run["state"] in ("ready", "failed", "stopped", "uncertain") and not run.get(
        "recoverable"
    )


def stage_detail(run):
    """The current stage's own words: progress, a refusal or an apply's outcome."""
    stages = run["stages"]
    stage = next(
        (item for item in stages if item["state"] in ("active", "failed")), stages[-1]
    )
    # The plan's approval and the builders' counts are already on screen.
    if not stage["detail"] or (
        stage["state"] == "active" and stage["id"] in ("plan", "build")
    ):
        return ""
    return f"{STAGE_NAMES[stage['id']]}: {_one(stage['detail'])}"


def blocker_notes(run):
    """``(severe, text)`` for everything that stands in the way of applying."""
    notes = []
    for blocker in run["result"]["apply"]["blockers"]:
        if blocker != "checkout":
            notes.append((True, f"Blocked: {protocol.BLOCKER_TEXT[blocker]}"))
        elif run.get("recoverable"):
            notes.append((False, "Recover the unfinished apply before applying."))
        else:
            # This one may simply be tried again once the checkout fits.
            notes.append(
                (
                    False,
                    f"The last apply was refused. {protocol.BLOCKER_TEXT[blocker]} "
                    "Fix that and apply again.",
                )
            )
    notes.extend(
        (False, protocol.NEEDS_TEXT[need]) for need in run["result"]["apply"]["needs"]
    )
    return notes


class _Screen:
    """Paged text, typed answers and changes at the host terminal: what the menu
    and the confirmation for the screens inside OpenCode share."""

    def __init__(self, box, path, data, *, show, ask, checked, size, clear):
        self.box, self.path, self.data = box, path, data
        self._show, self._ask, self.checked = show, ask, checked
        self.size, self.clear = size, clear
        self.notes = []  # outcomes for the top of the next screen
        self.refusal = None  # why the last change was not made
        self.idle = False  # reading for the screen itself, not for a choice

    def fitted(self, text):
        """Escaped and wrapped, so untrusted text cannot pose as a menu row."""
        # Prose mode keeps right-to-left letters where the coordinator kept them.
        return "\n".join(_rows(visible(str(text), prose=True), self.size()[0]))

    unread, redrawing = 0, False  # rows written since the last reply
    below = "[Enter] Continue: "

    def _tall(self, text):
        return len(self.fitted(text).split("\n"))

    def show(self, text):
        """Write ``text``, waiting for Enter before anything not yet answered to
        would leave the screen: the menu has no scrollback."""
        if self.redrawing:  # a screen drawn again while its question waits
            self._show(self.fitted(text))
            return
        *lines, rest = self.fitted(text).split("\n")
        lines = [line + "\n" for line in lines] + ([rest] if rest else [])
        room = max(1, self.size()[1] - self._tall(self.below))
        # What fits one screen is not split over two.
        if self.unread + len(lines) > room >= len(lines):
            self._continue()
        while lines:
            if self.unread >= room:
                self._continue()
            part, lines = lines[: room - self.unread], lines[room - self.unread :]
            self.unread += len(part)
            self._show("".join(part))

    def _continue(self):
        self._ask(self.fitted(self.below), paging=True)
        self.unread = 0

    def ask(self, prompt, **options):
        """Ask with everything not yet answered to still on the screen above."""
        height = self.size()[1]
        if self._tall(prompt) > height:  # only the question itself has to stay
            head, newline, prompt = prompt.rpartition("\n")
            self.show(head + newline)
        if self.unread + self._tall(prompt) > height:
            self._continue()
        if idle := options.get("idle"):

            def redraw():
                self.redrawing = True
                try:
                    idle()
                finally:
                    self.redrawing = False

            options["idle"] = redraw
        reply = self._ask(self.fitted(prompt), **options)
        self.unread = 0
        return reply

    def note(self, text):
        self.notes.append(text)

    def pause(self):
        """Hold what was just shown until the user has read it."""
        self.ask("[Enter] Back: ")

    def read(self, action, payload=None):
        for attempt in range(1, _LOAD_TRIES + 1):
            try:
                return factory_client.orch(
                    self.data["id"], action, payload, state_root=self.box.state_root()
                )
            except factory_client.FactoryError as error:
                # A coordinator whose window has closed, as after an upgrade,
                # exits a minute after it was last asked, which reading a screen
                # or typing can outlast.
                if error.code == "unavailable" and attempt == 1 and not self.idle:
                    factory_orch_daemon.ensure(self.box, self.path, self.data)
                    continue
                # Refused before anything was read: ask again shortly.
                if error.code != "results-loading" or attempt == _LOAD_TRIES:
                    raise
                time.sleep(0.5)

    def unchanged(self, shown):
        """Whether a run is still in the state, and at the result, it was shown."""
        try:
            run = self.read("orch_run", {"run_id": shown["id"]})["run"]
        except factory_client.FactoryError:
            return False
        return _standing(run) == _standing(shown)

    def send(self, action, payload, generation, removes=()):
        """One change the user just confirmed at the host terminal; never resent.

        ``removes`` holds the runs a removal names, as they were shown.
        """
        if not self.checked():
            raise factory_client.FactoryError("unavailable")
        factory_orch_daemon.ensure(self.box, self.path, self.data)
        try:
            current = self.read("orch_snapshot")["generation"]
        except factory_client.FactoryError:
            raise factory_client.FactoryError("unavailable") from None  # not sent
        if current != generation:
            # The coordinator that was on screen has exited, so this went to none.
            # The new one may have loaded older state, where removing a run could
            # lose changes the prompt never mentioned.
            if not removes or not all(map(self.unchanged, removes)):
                raise factory_client.FactoryError("orch-restarted")
            generation = current
        return factory_client.orch(
            self.data["id"],
            action,
            payload,
            state_root=self.box.state_root(),
            generation=generation,
        )

    def change(self, action, payload, generation, done, removes=()):
        """Send it and note what happened; True once it was accepted."""
        try:
            self.send(action, payload, generation, removes)
        except factory_client.FactoryError as error:
            self.refusal = error.code
            self.note(
                _UNCONFIRMED if error.code == "unverified" else error_text(error.code)
            )
            return False
        self.note(done)
        return True

    def yes(self, prompt):
        return self.ask(f"Type yes to {prompt}: ") == "yes"

    def read_through(self, text, *, diff=False):
        """Show all of ``text`` a screenful at a time; False if left before the end.

        The menu has no scrollback, so nothing may scroll past unread before an
        answer that depends on it is offered.
        """
        columns, height = self.size()
        # Escaped first: what is written out takes more room than what it hides.
        rows = _rows(visible(text, prose=True), columns, diff=diff)
        page = max(3, height - 3)
        for start in range(0, len(rows), page):
            self.show("\n".join(rows[start : start + page]) + "\n")
            left = len(rows) - start - page
            if left <= 0:
                break
            prompt = f"[Enter] More ({left} lines)  [q] Stop: "
            # Nothing is skipped, so PageUp only asks again.
            while (reply := self.ask(prompt, paging=True)) == PAGE_UP:
                pass
            if reply not in ("", PAGE_DOWN):
                return False
        return True

    def apply(self, run, generation, *, evidence=None):
        """The results read through, each acknowledgement and a code, then
        ``orch_apply`` for exactly the head shown. True once it was accepted.
        ``evidence(need)`` shows what an acknowledgement is about before it is
        asked, and returns False when that was left unread."""
        result = run["result"]
        if not self.read_through(_result_text(run)):
            self.note("Nothing was applied.")
            return False
        apply = result["apply"]
        if not apply["allowed"]:
            self.pause()
            self.note("These changes cannot be applied now.")
            return False
        if result["details_lost"]:  # again, next to what is confirmed
            self.show(f"\n{protocol.DETAILS_LOST_TEXT}\n")
        if result["details_lost"] and evidence is not None and not self.offer_diff(run):
            self.note("Nothing was applied.")
            return False
        acknowledged = {"flags": False, "findings": False}
        for need, prompt in (
            ("flags", "confirm you checked the flagged files"),
            ("findings", "apply despite the reviewers' objections"),
        ):
            if need in apply["needs"]:
                if not ((evidence is None or evidence(need)) and self.yes(prompt)):
                    self.note("Nothing was applied.")
                    return False
                acknowledged[need] = True
        challenge = "APPLY " + secrets.token_hex(3)
        if (
            self.ask(
                "\nThis changes your working tree; nothing is committed.\n"
                f"Type {challenge} to apply: "
            )
            != challenge
        ):
            self.note("The code did not match. Nothing was applied.")
            return False
        return self.change(
            "orch_apply",
            {
                "run_id": run["id"],
                "head": result["head"],
                "ack_flags": acknowledged["flags"],
                "ack_findings": acknowledged["findings"],
            },
            generation,
            "Apply requested.",
        )


class _Menu(_Screen):
    def __init__(self, box, path, data, *, pick_models, **host):
        super().__init__(box, path, data, **host)
        self.pick_models = pick_models
        self.goal = ""  # kept for another try within this menu only

    def watch(self, screen):
        """Ask at a screen that keeps itself current.

        ``screen()`` reads and returns ``(text, prompt, state)``. While nothing is
        typed it is read again, and drawn anew only when what it shows changed.
        Returns the reply with the state read last for what is on screen.
        """
        notes = "".join(f"\n{note}\n" for note in self.notes)
        text, prompt, state = screen()
        drawn = (self.size(), text, prompt)

        def draw():
            self.clear()
            self.show(f"{notes}{drawn[1]}Updates by itself\n")

        def idle():
            nonlocal drawn, state
            self.idle = True
            try:
                text, prompt, latest = screen()
            except factory_client.FactoryError:
                return  # the screen stays; the next choice says what is wrong
            finally:
                self.idle = False
            state = latest
            if (self.size(), text, prompt) != drawn:
                drawn = (self.size(), text, prompt)
                draw()
                self.show(prompt)

        draw()
        reply = self.ask(prompt, idle=idle)
        self.notes.clear()
        return reply, state

    # ---- the run list -------------------------------------------------------
    def _list_screen(self, numbers):
        """``numbers`` holds each run's number for as long as this list is open.
        It is drawn again while the user reads it, and runs move about: a number
        must still open the run it was shown beside."""
        snapshot = self.read("orch_snapshot")
        slots = snapshot["slots"]
        lines = [
            f"\nFactory · goals and agents · {snapshot['attention']} need you · "
            f"{slots['used']}/{slots['total']} agent slots"
        ]
        if snapshot["unavailable"] is not None:
            lines.append(_sandbox_text(snapshot["unavailable"]))
        listed = {}  # number: run ID, of the runs shown now
        for group, heading in _GROUPS:
            rows = [row for row in snapshot["runs"] if row["group"] == group]
            if rows:
                lines.append(heading)
            for row in rows:
                number = numbers.setdefault(row["id"], len(numbers) + 1)
                listed[number] = row["id"]
                paused = "paused · " if row["paused"] else ""
                recover = " · recovery needed" if row.get("recoverable") else ""
                lines.append(
                    f"  {number}. {_one(row['title']) or row['id']} · "
                    f"{paused}{_one(row['summary'])}{recover}"
                )
        if not listed:
            lines.append("No runs yet.")
        after = "  "  # on a line of its own, so that nothing wraps midway
        if any(map(protocol.removable, snapshot["runs"])):
            after = "  [c] Clear finished runs\n"
        prompt = (
            f"[n] New goal  [number] Open a run{after}"
            "[w] Review and implementation workflows\n[Enter] Back: "
        )
        return "\n".join(lines) + "\n", prompt, (snapshot, listed)

    def runs(self, first=None):
        """The list screen; ``first`` was already chosen before it could be shown."""
        numbers = {}
        while True:
            if first is None:
                choice, (snapshot, listed) = self.watch(
                    lambda: self._list_screen(numbers)
                )
            else:
                choice, first = first, None
                snapshot, listed = self._list_screen(numbers)[2]
            if not choice:
                return None
            if choice == "w":
                return WORKFLOWS
            if choice == "n":
                numbers.clear()  # leaving the list: the next one starts afresh
                run_id = self.new_goal(snapshot)
                if run_id is not None and not self.run(run_id):
                    return None
                continue
            if choice == "c" and any(map(protocol.removable, snapshot["runs"])):
                numbers.clear()
                self.clear_finished(snapshot)
                continue
            run_id = None
            if choice.isascii() and choice.isdecimal() and len(choice) <= 2:
                run_id = listed.get(int(choice))
            elif choice in listed.values():
                run_id = choice
            if run_id is None:
                self.note("That is not a menu choice. Nothing was changed.")
                continue
            numbers.clear()
            if not self.run(run_id):
                return None

    # ---- one run -------------------------------------------------------------
    def _run_screen(self, run_id):
        reply = self.read("orch_run", {"run_id": run_id})
        run, generation = reply["run"], reply["generation"]
        choices = {}
        if run.get("recoverable"):
            choices["c"] = ("Recover the unfinished apply", self.recover)
        if run["state"] == "awaiting_plan" and run["plan"]:
            choices["p"] = ("Review and approve the plan", self.approve)
        elif run["plan"]:
            choices["p"] = ("Plan", self.view_plan)
        if run["requests"]:
            choices["q"] = ("Answer a question", self.answer)
        if run["result"]:
            choices["v"] = ("Results", self.results)
            if run["result"]["files"]:
                choices["d"] = ("Diff", self.diff)
            if checks_with_output(run):
                choices["o"] = ("Check output", self.output)
        if run["state"] == "ready" and run["result"]:
            choices["a"] = ("Apply to your checkout", self.apply)
        if _active(run):
            choices["s"] = ("Stop run", self.stop)
        if _discardable(run):
            choices["x"] = ("Discard", self.discard)
        if protocol.removable(run):
            choices["r"] = ("Remove", self.remove)
        menu = "  ".join(f"[{key}] {label}" for key, (label, _) in choices.items())
        text = _status_text(run)
        return text, f"{menu}\n[Enter] Back to runs: ", (run, generation, choices)

    def run(self, run_id):
        """Show one run until the user goes back; False leaves the menu."""
        while True:
            try:
                choice, (run, generation, choices) = self.watch(
                    lambda: self._run_screen(run_id)
                )
            except factory_client.FactoryError as error:
                if error.code != "not-found":
                    raise
                self.note(str(error))
                return True
            if choice is None:
                return False
            if not choice:
                return True
            if choice in choices:
                if choices[choice][1](run, generation) == _REMOVED:
                    return True
            else:
                self.note("That is not a menu choice. Nothing was changed.")

    def view_plan(self, run, generation=None):
        if self.plan(run):
            self.pause()

    def plan(self, run, generation=None):
        return self.read_through(_plan_text(run))

    def approve(self, run, generation):
        if not self.plan(run) or not self.yes("approve this plan and start the agents"):
            self.note("The plan was not approved.")
            return
        self.change(
            "orch_approve",
            {"run_id": run["id"], "plan_revision": run["plan"]["revision"]},
            generation,
            "Plan approved. Agents are starting.",
        )

    def answer(self, run, generation):
        requests = run["requests"]
        request = requests[0]
        if len(requests) > 1:
            choice = self.ask("Question number: ")
            if not (choice and choice.isascii() and choice.isdecimal()):
                return
            if not 1 <= int(choice[:3]) <= len(requests):
                self.note("That is not a question. Nothing was answered.")
                return
            request = requests[int(choice[:3]) - 1]
        if not self.read_through(_question_text(run, request)):
            self.note("The question still waits.")
            return
        allowed = protocol.request_answers(request)
        offered = [item for item in _ANSWER_KEYS if item[1] in allowed]
        choice = self.ask(
            "  ".join(f"[{key}] {label}" for key, _, label in offered)
            + "\n[Enter] Leave it waiting: "
        )
        answer = next((answer for key, answer, _ in offered if key == choice), None)
        if answer is None:
            self.note("The question still waits.")
            return
        message = ""
        if choice == "r":
            typed = self.ask("Reply to the agent: ")
            message = protocol.normalize(typed or "")
            if not protocol.is_text(message, protocol.ANSWER_BYTES, empty=False):
                self.note("The question still waits.")
                return
        self.change(
            "orch_answer",
            {
                "run_id": run["id"],
                "request_id": request["id"],
                "answer": answer,
                "message": message,
            },
            generation,
            {
                "once": "Allowed once.",
                "run": "Allowed for this run.",
                "deny": "Denied.",
            }[answer],
        )

    def stop(self, run, generation):
        self.show(f"\nStop run {_named(run)}\n")
        if not self.yes("stop this run, ending its agents and removing its results"):
            self.note("The run was not stopped.")
            return
        self.change("orch_stop", {"run_id": run["id"]}, generation, "Stop requested.")

    def recover(self, run, generation):
        self.show(
            "\nRecovery puts your original files back where an apply did not "
            "finish, or confirms that it had. Files you changed since are kept.\n"
        )
        if not self.yes("recover the unfinished apply in your checkout"):
            self.note("Nothing was changed.")
            return
        self.change(
            "orch_recover",
            {"run_id": run["id"]},
            generation,
            "Recovery requested.",
        )

    def discard(self, run, generation):
        kept = (
            "Removed for good: its combined changes, diff, check output and findings."
            if run["state"] == "ready"
            else "Anything it still keeps is removed and it is listed as discarded."
        )
        challenge = "DISCARD " + secrets.token_hex(3)
        if (
            self.ask(
                f"\nDiscard {_one(run['title']) or run['id']}\n{kept}\n"
                f"Your checkout is not changed.\nType {challenge} to discard: "
            )
            != challenge
        ):
            self.note("The code did not match. Nothing was discarded.")
            return
        # An apply that failed meanwhile must stay recoverable.
        if not _discardable(self.read("orch_run", {"run_id": run["id"]})["run"]):
            self.note("The run changed. Nothing was discarded.")
            return
        self.change(
            "orch_discard", {"run_id": run["id"]}, generation, "Discarded.", [run]
        )

    def remove(self, run, generation):
        challenge = "DELETE " + secrets.token_hex(3)
        if (
            self.ask(
                f"\nRemove {_one(run['title']) or run['id']} from the list\n"
                "Its record is removed for good. Your checkout is not changed.\n"
                f"Type {challenge} to remove it: "
            )
            != challenge
        ):
            self.note("The code did not match. Nothing was removed.")
            return None
        self.change(
            "orch_delete",
            {"run_id": run["id"]},
            generation,
            "Removed from the list.",
            [run],
        )
        return _REMOVED  # back to the list: this screen has nothing left to show

    def clear_finished(self, snapshot):
        rows = [row for row in snapshot["runs"] if protocol.removable(row)]
        names = "".join(
            f"  {_one(row['title']) or row['id']} · {row['state']}\n" for row in rows
        )
        if not self.read_through(
            f"\nClear finished runs\n{names}They are removed from the list for good, "
            "with old Factory program folders nothing uses. Your checkout is not "
            "changed.\n"
        ):
            self.note("Nothing was removed.")
            return
        challenge = "CLEAR " + secrets.token_hex(3)
        if self.ask(f"Type {challenge} to remove them: ") != challenge:
            self.note("The code did not match. Nothing was removed.")
            return
        self.change(
            "orch_clear",
            {"run_ids": [row["id"] for row in rows]},
            snapshot["generation"],
            "Finished runs removed.",
            rows,
        )

    def results(self, run, generation=None):
        self.show(_result_text(run))
        checks = run["result"]["checks"]
        if run["result"]["details_lost"]:  # nor was any check output
            checks = []
        for check in checks:
            if check["state"] not in ("failed", "timeout"):
                continue
            tail = self.pages(
                "orch_output", {"run_id": run["id"], "check": check["name"]}
            )
            lines = tail.rstrip("\n").split("\n")[-_OUTPUT_LINES:]
            if any(lines):
                self.show(
                    f"\nEnd of {check['name']} output\n"
                    + _quote("\n".join(lines))
                    + "\n"
                )
        self.pause()

    def pages(self, action, payload):
        """All of a paged text; a check's output is at most 64 KiB."""
        text, offset = "", 0
        try:
            while offset is not None and len(text) <= protocol.OUTPUT_TAIL:
                data = self.read(action, {**payload, "offset": offset})
                text += data["text"]
                offset = data["next"]
        except factory_client.FactoryError as error:
            self.note(error_text(error.code))
        return text

    def browse(self, rows, more, *, files=None, at_end=False):
        """Page back and forth through a long text; the menu has no scrollback.

        ``more`` adds rows and returns False once there are no more. ``files``
        lists the rows that start a file. Nothing here depends on the text having
        been read, so jumping is free.
        """
        page = max(3, self.size()[1] - 3)
        complete = False

        def load(count):
            nonlocal complete
            while not complete and len(rows) <= count:
                complete = not more()

        load(float("inf") if at_end else page)
        if complete and len(rows) <= page:
            self.show("\n".join(rows) + "\n")
            self.pause()
            return
        start = len(rows) - page if at_end else 0
        while True:
            load(start + page)
            end = min(len(rows), start + page)
            self.show("\n".join(rows[start:end]) + "\n")
            last = complete and end == len(rows)
            keys = "[Enter] Done" if last else "[Enter] More  [e] End"
            if files is not None:
                keys += "  [n] Next file"
            key = self.ask(
                f"Lines {start + 1}-{end} of {len(rows)}{'' if complete else '+'}  "
                f"{keys}  [b] Back  [q] Stop: ",
                paging=True,
            )
            key = {PAGE_DOWN: "", PAGE_UP: "b"}.get(key, key)
            if key is None or key == "q" or (key == "" and last):
                return
            if key == "":
                start = end
            elif key == "b":
                start = max(0, start - page)
            elif key == "e":
                load(float("inf"))
                start = max(0, len(rows) - page)
            elif key == "n" and files is not None:
                while not any(row > start for row in files) and not complete:
                    load(len(rows))
                start = next(
                    (row for row in files if row > start), max(0, len(rows) - page)
                )

    def diff(self, run, generation=None):
        head, offset, partial = run["result"]["head"], 0, ""
        rows, files = [], []
        columns = self.size()[0]

        def more():
            nonlocal offset, partial
            data = self.read("orch_diff", {"run_id": run["id"], "offset": offset})
            if data["head"] != head:
                raise factory_client.FactoryError("head-mismatch")
            text, partial, offset = partial + data["text"], "", data["next"]
            if offset is not None:  # a page can end inside a line
                end = text.rfind("\n") + 1
                text, partial = text[:end], text[end:]
            if text:
                # Only the last line's own break goes, never a blank line.
                for line in visible(text.removesuffix("\n")).split("\n"):
                    if line.startswith("diff --git "):
                        files.append(len(rows))
                    rows.extend(_rows(line, columns, diff=True))
            return offset is not None

        try:
            self.browse(rows, more, files=files)
        except factory_client.FactoryError as error:
            self.note(error_text(error.code))

    def output(self, run, generation=None):
        checks = checks_with_output(run)
        check = checks[0]
        if len(checks) > 1:
            self.show(
                "\nChecks\n"
                + "".join(
                    f"  {number}. {_one(item['name'])}: {item['state']}\n"
                    for number, item in enumerate(checks, 1)
                )
            )
            choice = self.ask("Check number for its output  [Enter] Back: ")
            if not choice:
                return
            if choice not in [str(number) for number in range(1, len(checks) + 1)]:
                self.note("That is not a check number.")
                return
            check = checks[int(choice) - 1]
        self.show(f"\nOutput of {_one(check['name'])}: {check['state']}\n")
        text = self.pages("orch_output", {"run_id": run["id"], "check": check["name"]})
        if not text.strip():
            self.note(f"{_one(check['name'])} printed nothing.")
            return
        # Behind a bar, so output cannot pose as a menu row or a prompt.
        rows = _rows(visible(text.rstrip("\n")), self.size()[0] - 4)
        # The end says what went wrong.
        self.browse([f"  | {row}" for row in rows], lambda: False, at_end=True)

    # ---- a new goal -------------------------------------------------------------
    def catalog(self):
        """One row per usable model, and the call that gives a model's variants."""
        for _ in range(20):
            data = self.read("orch_models")
            if data["state"] != "loading":
                break
            time.sleep(0.5)
        usable = [item for item in data["models"] if item["supported"]]
        rows = [
            {
                "model": item["model"],
                "label": item["label"],
                "variants": _variants(usable, item["model"]),
            }
            for item in usable
            if "#" not in item["model"]
        ]
        if data["state"] != "ready" or not rows:
            raise factory_client.FactoryError("orch-models")

        def variants(model):
            # Asked per model: a long listing leaves every variant out.
            try:
                one = self.read("orch_models", {"model": model})
            except factory_client.FactoryError as error:
                if error.code != "invalid":  # an older coordinator
                    raise
                return next(r["variants"] for r in rows if r["model"] == model)
            return _variants([m for m in one["models"] if m["supported"]], model)

        return rows, variants

    def new_goal(self, snapshot):
        """Return the new run's ID, or None when nothing is known to have started."""
        if snapshot["unavailable"] is not None:
            self.note("Agents cannot start here. Nothing was started.")
            return None
        hint = " · Enter keeps the last one" if self.goal else ""
        typed = self.ask(f"\nGoal (one line, up to {_GOAL_CHARS} characters{hint}): ")
        goal = (
            protocol.normalize(typed or self.goal).strip() if typed is not None else ""
        )
        if not protocol.is_text(goal, protocol.GOAL_BYTES, empty=False):
            self.note("Nothing was started.")
            return None
        self.goal = goal
        try:
            rows, variants = self.catalog()
            models = self.pick_models(
                self.ask,
                self.show,
                rows,
                protocol.ROLES,
                clear=self.clear,
                size=self.size,
                variants=variants,
            )
            if models is None:
                self.note("Nothing was started.")
                return None
            agents = self.ask(
                f"Agents at once [1-4, Enter {protocol.DEFAULT_AGENTS}]: "
            )
            agents = protocol.DEFAULT_AGENTS if agents == "" else agents
            approval = self.ask(
                "[Enter] Approve the plan first  [s] Start right away: "
            )
            permissions = self.ask(
                "[Enter] Ask each time  [auto] Auto (network still asks): "
            )
            if (
                str(agents) not in ("1", "2", "3", "4")
                or approval not in ("", "s")
                or permissions not in ("", "auto")
            ):
                self.note("That is not a choice. Nothing was started.")
                return None
            inputs = {
                "base": "HEAD",
                "goal": goal,
                "approval": "start" if approval == "s" else "ask",
                "permissions": permissions or "ask",
                "max_agents": int(agents),
                "planner_model": models["planner"],
                "builder_model": models["builder"],
                "reviewer_model": models["reviewer"],
                "source": "terminal",
            }
            challenge = "START " + secrets.token_hex(3)
            receipt = self.ask(
                f"\nGoal:\n{_quote(goal)}\n"
                f"Planner: {models['planner']}\nBuilders: {models['builder']}\n"
                f"Reviewers: {models['reviewer']}\n"
                f"Up to {agents} agents · permissions: "
                f"{_PERMISSIONS[inputs['permissions']]} · "
                + (
                    "agents start without asking you to approve the plan\n"
                    if approval == "s"
                    else "you approve the plan first\n"
                )
                + "Agents work on copies of your committed files. The goal and code "
                "go to these providers.\n"
                f"Type {challenge} to start: "
            )
            if receipt != challenge or not self.checked():
                self.note("The code did not match. Nothing was started.")
                return None
            factory_orch_daemon.ensure(self.box, self.path, self.data)
            generation = self.read("orch_snapshot")["generation"]
            run_id = self.send(
                "orch_start",
                {
                    "request_key": factory_client.new_review_request_key(generation),
                    **inputs,
                },
                generation,
            )["run_id"]
        except factory_client.FactoryError as error:
            if error.code == "unverified":
                self.goal = ""  # typing it again is a deliberate second start
                self.note(
                    "The start was not confirmed and was not sent again. "
                    "Check the run list before starting another."
                )
            else:
                self.note(error_text(error.code))
            return None
        self.goal = ""
        self.note(f"Started {run_id}.")
        return run_id


def _variants(listed, model):
    prefix = f"{model}#"
    return [
        item["model"].removeprefix(prefix)
        for item in listed
        if item["model"].startswith(prefix)
    ]


def _sandbox_text(code):
    if __package__:
        from .factory_sandbox import REASONS
    else:
        from factory_sandbox import REASONS
    return REASONS.get(code, REASONS["setup"])


def _agent_name(run, agent_id):
    for agent in run["agents"]:
        if agent["id"] == agent_id:
            return _one(agent["name"]), agent["role"]
    return agent_id, "builder"


def _asks(run, request):
    name, role = _agent_name(run, request["agent_id"])
    who = f"{name} agent" if role == "builder" else name
    if request["kind"] == "network":
        return f"{who} asks to reach", request["host"]
    action = _one(request["action"])
    verb = "run" if action in ("bash", "shell") else f"use {action or 'a tool'} on"
    return f"{who} asks to {verb}", "\n".join(request["resources"])


def _named(run):
    """``title · ID``, or the ID alone for a run with no title of its own."""
    return " · ".join(filter(None, (_one(protocol.own_title(run)), run["id"])))


def _status_text(run):
    lines = [
        f"\nRun: {_named(run)}",
        " · ".join(
            STAGE_NAMES[stage["id"]] + _MARKS[stage["state"]] for stage in run["stages"]
        ),
        state_text(run, "with [c]"),
        f"Permissions: {_PERMISSIONS[run['permissions']]} · up to "
        f"{run['max_agents']} agents",
    ]
    if detail := stage_detail(run):
        lines.append(detail)
    lines.extend(f"! {protocol.WARNING_TEXT[item]}" for item in run["warnings"])
    if run["agents"]:
        lines.append("Agents")
    for agent in run["agents"]:
        word = "needs you" if agent["group"] == "needs_you" else agent["state"]
        lines.append(f"  {_one(agent['name'])}: {word} · {_one(agent['latest'])}")
    if run["requests"]:
        lines.append("Waiting for you")
    for number, request in enumerate(run["requests"], 1):
        heading, wanted = _asks(run, request)
        short = _one(wanted)
        lines.append(
            f"  {number}. {heading}: {short[:60]}{'…' if len(short) > 60 else ''}"
        )
    return "\n".join(lines) + "\n"


def _question_text(run, request):
    heading, wanted = _asks(run, request)
    answers = protocol.request_answers(request)
    limited = answers != protocol.ANSWERS
    lines = [""]
    if limited:
        lines.append(f"! {_one(request['message'])}")
    lines += [f"{heading}:", _quote(wanted)]
    if request["message"] and not limited:
        lines.append(_quote(request["message"]))
    if not request["held"]:
        lines.append("It was refused for now. Allowing lets it retry.")
    if request["kind"] == "network":
        lines.append(protocol.NETWORK_WARNING)
        lines.append("Once: this agent until it finishes. For this run: every builder.")
    elif "run" in answers:
        lines.append("For this run would also allow:")
        lines.extend(
            _quote(item) for item in request["patterns"] or request["resources"]
        )
    return "\n".join(lines) + "\n"


def _plan_text(run):
    plan = run["plan"]
    lines = [f"\nPlan · revision {plan['revision']}"]
    if plan["summary"]:
        lines.append(_quote(plan["summary"]))
    for number, task in enumerate(plan["tasks"], 1):
        lines.append(f"{number}. {_one(task['name'])}")
        lines.append(_quote(task["goal"]))
        if task["paths"]:
            lines.append("  Paths: " + ", ".join(map(_one, task["paths"])))
    lines.append("Checks, run offline on the combined changes")
    lines.extend(
        f"  {_one(check['name'])}: {_one(command_text(check['argv']))}"
        for check in plan["checks"]
    )
    if not plan["checks"]:
        lines.append("  None: the result will not be tested.")
    if plan["prepare"]:
        lines.append("Prepare, reaching package registries only")
        lines.extend(f"  {_one(command_text(argv))}" for argv in plan["prepare"])
    return "\n".join(lines) + "\n"


def _review_lines(review):
    lines = [
        f"  Reviewer {review['agent_id'][1:]}: {_DECISIONS[review['decision']]}"
    ]
    if review["notes"]:
        lines.append(_quote(review["notes"]))
    for finding in review["findings"]:
        where = _one(finding["path"])
        if finding["line"]:
            where += f":{finding['line']}"
        lines.append(f"    {where}")
        lines.append(_quote(finding["text"]))
    return lines


def _result_text(run):
    result = run["result"]
    plural = "" if result["files_total"] == 1 else "s"
    lines = [f"\nChanges · {result['files_total']} file{plural}"]
    for item in result["files"]:
        delta = (
            "binary"
            if item["added"] is None or item["removed"] is None
            else f"+{item['added']} -{item['removed']}"
        )
        lines.append(f"  {item['status']} {_one(item['path'])}  {delta}")
    if result["files_total"] > len(result["files"]):
        lines.append(f"  … {result['files_total'] - len(result['files'])} more")
    if result["flags"]:
        lines.append("Flagged files · read these before applying")
        lines.extend(
            f"  ! {_one(flag['path'])} · "
            f"{FLAG_WORDS.get(flag['category'], _one(flag['category']))}"
            for flag in result["flags"]
        )
        if result["flags_total"] > len(result["flags"]):
            lines.append(f"  … {result['flags_total'] - len(result['flags'])} more")
    if result["conflicts"]:
        lines.append("Conflicts")
        lines.extend(f"  {_one(path)}" for path in result["conflicts"])
    lines.append("Checks")
    if result["details_lost"]:
        lines.append(f"  {protocol.DETAILS_LOST_TEXT}")
    if not result["checks"]:
        lines.append("  Not tested: there are no checks.")
    for check in result["checks"]:
        line = f"  {_one(check['name'])}: {check['state']}"
        if check["baseline"] != "not-run":
            line += f" · on the base commit: {check['baseline']}"
        lines.append(line)
    lines.append("Reviews")
    for review in result["reviews"]:
        lines.extend(_review_lines(review))
    if run["state"] == "ready":
        lines.extend(text for _, text in blocker_notes(run))
    return "\n".join(lines) + "\n"


class Consent:
    """Whether this window may show another apply confirmation."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._refusals, self._until = 0, 0.0

    def blocked(self):
        """The refusal code while none may be shown, else None."""
        if self._refusals >= APPLY_REFUSALS:
            return "confirm-off"
        return "confirm-paused" if self._clock() < self._until else None

    def refused(self):
        self._refusals += 1
        self._until = self._clock() + APPLY_PAUSE_SECONDS


def apply_problem(reply, head, generation):
    """Why no confirmation is shown for this ``orch_run`` reply, or None."""
    run = reply["run"]
    result = run["result"]
    if reply["generation"] != generation:
        return "unavailable"  # another coordinator than the one that was read
    if run["state"] != "ready":
        return "not-appliable"
    if result is None:
        return "results-loading"
    if result["head"] != head:
        return "head-mismatch"
    if not result["apply"]["allowed"]:
        return "not-appliable"
    # A view cut to fit may have lost objections: they cannot all be shown.
    return "confirm-too-large" if run["truncated"] else None


def flagged_changes(result, diff):
    """What to read about the flagged files: ``(list, their part of the diff)``.

    The whole diff where any of them cannot be picked out of it: past a hundred,
    flags are summed up by folder.
    """
    sections = {}
    for section in re.split(r"(?m)^(?=diff --git )", diff):
        if not section.startswith("diff --git a/"):
            continue
        both = section.split("\n", 1)[0].removeprefix("diff --git a/")
        path = both[: (len(both) - 3) // 2]  # "<path> b/<path>"
        shown = protocol.clip(path[:200], protocol.PATH_BYTES, shown=True)
        sections.setdefault(shown, []).append(section)
    flags = result["flags"]
    paths = dict.fromkeys(flag["path"] for flag in flags)
    whole = len(flags) != result["flags_total"] or any(p not in sections for p in paths)
    lines = ["\nFlagged files"]
    lines.extend(
        f"  ! {_one(flag['path'])} · "
        f"{FLAG_WORDS.get(flag['category'], _one(flag['category']))}"
        for flag in flags
    )
    hidden = [_one(f["path"]) for f in flags if f["category"] == "not-shown"]
    if hidden:
        lines.append(
            "The diff cannot show the content of these. Check them another way "
            "before you apply:"
        )
        lines.extend(f"  ! {path}" for path in hidden)
    if whole:
        lines.append(
            "Not every flagged file can be picked out of the diff, so all of the "
            "diff follows."
        )
        chosen = diff
    else:
        lines.append("Their changes follow.")
        chosen = "".join(part for path in paths for part in sections[path])
    return "\n".join(lines) + "\n", chosen.removesuffix("\n")


def _objections_text(result):
    lines = ["\nThe reviewers' objections"]
    if result["details_lost"]:
        lines.append(
            "  What they objected to was not kept after a restart, only the verdicts."
        )
    for review in result["reviews"]:
        if review["decision"] == "changes-requested":
            lines.extend(_review_lines(review))
    return "\n".join(lines) + "\n"


class _Confirm(_Screen):
    """The host's own screen before an apply asked for from inside the workspace."""

    def confirm(self, run_id, head, generation):
        """True once applied; a refusal code where the request no longer holds or
        the change was refused; None where the user did not go through with it."""
        reply = self.read("orch_run", {"run_id": run_id})
        if problem := apply_problem(reply, head, generation):
            return problem
        run = reply["run"]
        self.clear()
        self.show(
            f"\nApply to your checkout: {_named(run)}\n"
            "The Factory screens inside OpenCode asked for this. Any program in the\n"
            "workspace can ask too. Nothing is applied unless you type the code\n"
            "shown at the end. Ctrl-C leaves.\n"
        )
        if self.ask("[Enter] Read the results  [q] Stop: ") != "":
            return None
        if self.apply(
            run, reply["generation"], evidence=lambda need: self.evidence(run, need)
        ):
            return True
        self.show("".join(f"\n{note}" for note in self.notes) + "\n")
        self.pause()  # why, read before the app is drawn again
        return self.refusal

    def evidence(self, run, need):
        """What an acknowledgement is about, read through."""
        if need == "findings":
            return self.read_through(_objections_text(run["result"]))
        diff = self.diff_text(run)
        if diff is None:
            return False
        listed, changes = flagged_changes(run["result"], diff)
        return self.read_through(listed) and self.read_through(changes, diff=True)

    def offer_diff(self, run):
        """After a restart the diff is all there is to judge the changes by, so
        it can be read here. False if the user stopped."""
        reply = self.ask(
            "\nFactory restarted since these changes were made. Kept: the diff, each\n"
            "reviewer's verdict and whether checks passed. Lost: the reviewers' notes\n"
            "and findings, and what the checks printed.\n"
            "[d] Read the whole diff here  [Enter] Go on without  [q] Stop: "
        )
        if reply != "d":
            return reply == ""
        diff = self.diff_text(run)
        return diff is not None and self.read_through(
            diff.removesuffix("\n"), diff=True
        )

    def diff_text(self, run):
        """The whole diff of the result being confirmed; None where unreadable."""
        parts, offset = [], 0
        try:
            while offset is not None:
                data = self.read("orch_diff", {"run_id": run["id"], "offset": offset})
                if data["head"] != run["result"]["head"]:
                    raise factory_client.FactoryError("head-mismatch")
                parts.append(data["text"])
                offset = data["next"]
        except factory_client.FactoryError as error:
            self.note(error_text(error.code))
            return None
        return "".join(parts)


def confirm(box, path, data, run_id, head, generation, **host):
    """Show the confirmation; see ``_Confirm.confirm``. ``host`` is ``show``,
    ``ask``, ``checked``, ``size`` and ``clear``, as for the menu."""
    screen = _Confirm(box, path, data, **host)
    try:
        return screen.confirm(run_id, head, generation)
    except factory_client.FactoryError as error:
        screen.show(f"\n{error_text(error.code)} Nothing was applied.\n")
        screen.pause()
        return error.code


def saved_menu(rows, *, show, ask, columns=80):
    """The menu while no coordinator runs; the choice that needs one, or None.

    That is ``"n"``, ``"w"`` or a run's ID. Only saved facts exist yet, so a run
    is named by its ID.
    """
    show(
        "\nFactory is not running yet; choosing something here starts it.\n"
        + ("Saved runs:\n" if rows else "There are no saved runs.\n")
    )
    for number, row in enumerate(rows, 1):
        recover = " · recovery needed" if row["recoverable"] else ""
        line = f"  {number}. {row['id']} · {row['state']} · {_one(row['summary'])}"
        show("\n".join(_rows(visible(line + recover, prose=True), columns)) + "\n")
    ids = [row["id"] for row in rows]
    prompt = (
        "[n] New goal  "
        + ("[number] Open a run  " if rows else "")
        + "[w] Review and implementation workflows\n[Enter] Back: "
    )
    while choice := ask(prompt):
        if choice in ("n", "w", *ids):
            return choice
        if choice.isascii() and choice.isdecimal() and len(choice) <= 2:
            if 1 <= int(choice) <= len(ids):
                return ids[int(choice) - 1]
        show("That is not a menu choice. Nothing was started.\n")
    return None


def menu(
    box,
    path,
    data,
    *,
    show,
    ask,
    checked,
    pick_models,
    size=lambda: (80, 24),
    clear=lambda: None,
    first=None,
):
    """Run the orchestrator menu; return ``WORKFLOWS`` to open the other one.

    ``ask(prompt, idle=None, paging=False)`` returns None once the host terminal
    handoff ends, which leaves at once. ``first`` is a choice the user already made
    on ``saved_menu``.
    """
    return _Menu(
        box,
        path,
        data,
        show=show,
        ask=ask,
        checked=checked,
        pick_models=pick_models,
        size=size,
        clear=clear,
    ).runs(first)
