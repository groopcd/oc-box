"""Terminal-menu view of the Factory orchestrator: the essential subset.

Start a goal, approve its plan, answer questions, stop, read status and results,
apply, and recover an unfinished apply. Coordinator text is untrusted: the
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
else:
    import factory_client
    import factory_orch_daemon
    import factory_orch_protocol as protocol
    from factory_text import visible


WORKFLOWS = "workflows"
_GOAL_CHARS = 1000  # one terminal line holds at most 1024 bytes
_GROUPS = (
    ("needs_you", "Needs you"),
    ("working", "Working"),
    ("done", "Done"),
    ("failed", "Failed"),
)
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


def _quote(value):
    return "\n".join(f"  | {line}" for line in str(value).split("\n"))


def _cells(char):
    # Ambiguous widths count double: wrapping early is safe, late is not.
    return 2 if unicodedata.east_asian_width(char) in "WFA" else 1


def _rows(text, columns, *, diff=False):
    """``text`` as screen rows, with nothing dropped.

    Long lines continue after a mark, so wrapped text never starts a row the way
    the menu's own lines do. In a diff the mark keeps the line's own sign.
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
        row, used = "", 0
        for char in line:
            if used + _cells(char) >= columns:
                rows.append(row)
                row, used = mark, len(mark) + 1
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


def state_text(run, recover):
    """What the run's state means for the checkout. ``recover`` names the key."""
    state = run["state"]
    if run.get("recoverable"):
        text = (
            f"An apply to your checkout did not finish cleanly. Recover it {recover}."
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


class _Menu:
    def __init__(self, box, path, data, *, show, ask, checked, pick_models, size):
        self.box, self.path, self.data = box, path, data
        self._show, self._ask, self.checked = show, ask, checked
        self.pick_models, self.size = pick_models, size
        self.goal = ""  # kept for another try within this menu only

    def fitted(self, text):
        """Escaped and wrapped, so untrusted text cannot pose as a menu row."""
        # Prose mode keeps right-to-left letters where the coordinator kept them.
        return "\n".join(_rows(visible(str(text), prose=True), self.size()[0]))

    def show(self, text):
        return self._show(self.fitted(text))

    def ask(self, prompt):
        return self._ask(self.fitted(prompt))

    def read(self, action, payload=None):
        for attempt in range(1, _LOAD_TRIES + 1):
            try:
                return factory_client.orch(
                    self.data["id"], action, payload, state_root=self.box.state_root()
                )
            except factory_client.FactoryError as error:
                # Refused before anything was read: ask again shortly.
                if error.code != "results-loading" or attempt == _LOAD_TRIES:
                    raise
                time.sleep(0.5)

    def send(self, action, payload, generation):
        """One change the user just confirmed at the host terminal; never resent."""
        if not self.checked():
            raise factory_client.FactoryError("unavailable")
        factory_orch_daemon.ensure(self.box, self.path, self.data)
        return factory_client.orch(
            self.data["id"],
            action,
            payload,
            state_root=self.box.state_root(),
            generation=generation,
        )

    def change(self, action, payload, generation, done):
        try:
            self.send(action, payload, generation)
        except factory_client.FactoryError as error:
            text = (
                _UNCONFIRMED if error.code == "unverified" else error_text(error.code)
            )
            self.show(f"\n{text}\n")
        else:
            self.show(f"\n{done}\n")

    def yes(self, prompt):
        return self.ask(f"Type yes to {prompt}: ") == "yes"

    def read_through(self, text):
        """Show all of ``text`` a screenful at a time; False if left before the end.

        The menu has no scrollback, so nothing may scroll past unread before an
        answer that depends on it is offered.
        """
        columns, height = self.size()
        rows, page = _rows(text, columns), max(3, height - 3)
        for start in range(0, len(rows), page):
            self.show("\n".join(rows[start : start + page]) + "\n")
            left = len(rows) - start - page
            if left > 0 and self.ask(f"[Enter] More ({left} lines)  [q] Stop: ") != "":
                return False
        return True

    # ---- the run list -------------------------------------------------------
    def runs(self):
        while True:
            snapshot = self.read("orch_snapshot")
            slots = snapshot["slots"]
            self.show(
                f"\nFactory · goals and agents · {snapshot['attention']} need you · "
                f"{slots['used']}/{slots['total']} agent slots\n"
            )
            if snapshot["unavailable"] is not None:
                self.show(f"{_sandbox_text(snapshot['unavailable'])}\n")
            listed = []
            for group, heading in _GROUPS:
                rows = [row for row in snapshot["runs"] if row["group"] == group]
                if rows:
                    self.show(f"{heading}\n")
                for row in rows:
                    listed.append(row["id"])
                    paused = "paused · " if row["paused"] else ""
                    recover = " · recovery needed" if row.get("recoverable") else ""
                    self.show(
                        f"  {len(listed)}. {_one(row['title']) or row['id']} · "
                        f"{paused}{_one(row['summary'])}{recover}\n"
                    )
            if not listed:
                self.show("No runs yet.\n")
            choice = self.ask(
                "[n] New goal  [number] Open a run  "
                "[w] Review and implementation workflows\n[Enter] Back: "
            )
            if not choice:
                return None
            if choice == "w":
                return WORKFLOWS
            if choice == "n":
                run_id = self.new_goal(snapshot)
                if run_id is not None and not self.run(run_id):
                    return None
                continue
            run_id = None
            if choice.isascii() and choice.isdecimal() and len(choice) <= 2:
                if 1 <= int(choice) <= len(listed):
                    run_id = listed[int(choice) - 1]
            elif choice in listed:
                run_id = choice
            if run_id is None:
                self.show("That is not a menu choice. Nothing was changed.\n")
            elif not self.run(run_id):
                return None

    # ---- one run -------------------------------------------------------------
    def run(self, run_id):
        """Show one run until the user goes back; False leaves the menu."""
        while True:
            try:
                reply = self.loaded(run_id)
            except factory_client.FactoryError as error:
                if error.code != "not-found":
                    raise
                self.show(f"\n{error}\n")
                return True
            run, generation = reply["run"], reply["generation"]
            self.show(_status_text(run))
            choices = {}
            if run.get("recoverable"):
                choices["c"] = ("Recover the unfinished apply", self.recover)
            if run["state"] == "awaiting_plan" and run["plan"]:
                choices["p"] = ("Review and approve the plan", self.approve)
            elif run["plan"]:
                choices["p"] = ("Plan", self.plan)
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
            menu = "  ".join(f"[{key}] {label}" for key, (label, _) in choices.items())
            choice = self.ask(f"{menu}\n[u] Refresh  [Enter] Back to runs: ")
            if choice is None:
                return False
            if not choice:
                return True
            if choice in choices:
                choices[choice][1](run, generation)
            elif choice != "u":
                self.show("That is not a menu choice. Nothing was changed.\n")

    def loaded(self, run_id):
        """The run, given a moment to load its results or finish an apply."""

        def waiting(run):
            return loading(run) or run["state"] == "applying"

        reply = self.read("orch_run", {"run_id": run_id})
        if waiting(reply["run"]):
            applying = reply["run"]["state"] == "applying"
            self.show("\nApplying…\n" if applying else "\nLoading the saved results…\n")
        for _ in range(_LOAD_TRIES):
            if not waiting(reply["run"]):
                break
            time.sleep(0.5)
            reply = self.read("orch_run", {"run_id": run_id})
        return reply

    def plan(self, run, generation=None):
        return self.read_through(_plan_text(run))

    def approve(self, run, generation):
        if not self.plan(run) or not self.yes("approve this plan and start the agents"):
            self.show("The plan was not approved.\n")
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
                self.show("That is not a question. Nothing was answered.\n")
                return
            request = requests[int(choice[:3]) - 1]
        if not self.read_through(_question_text(run, request)):
            self.show("The question still waits.\n")
            return
        allowed = protocol.request_answers(request)
        offered = [item for item in _ANSWER_KEYS if item[1] in allowed]
        choice = self.ask(
            "  ".join(f"[{key}] {label}" for key, _, label in offered)
            + "\n[Enter] Leave it waiting: "
        )
        answer = next((answer for key, answer, _ in offered if key == choice), None)
        if answer is None:
            self.show("The question still waits.\n")
            return
        message = ""
        if choice == "r":
            typed = self.ask("Reply to the agent: ")
            message = protocol.normalize(typed or "")
            if not protocol.is_text(message, protocol.ANSWER_BYTES, empty=False):
                self.show("The question still waits.\n")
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
        if not self.yes("stop this run, ending its agents and removing its results"):
            self.show("The run was not stopped.\n")
            return
        self.change("orch_stop", {"run_id": run["id"]}, generation, "Stop requested.")

    def recover(self, run, generation):
        self.show(
            "\nRecovery puts your original files back where an apply did not "
            "finish, or confirms that it had. Files you changed since are kept.\n"
        )
        if not self.yes("recover the unfinished apply in your checkout"):
            self.show("Nothing was changed.\n")
            return
        self.change(
            "orch_recover",
            {"run_id": run["id"]},
            generation,
            "Recovery requested.",
        )

    def results(self, run, generation=None):
        self.show(_result_text(run))
        if run["result"]["details_lost"]:  # nor was any check output
            return
        for check in run["result"]["checks"]:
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

    def pages(self, action, payload):
        """All of a paged text; a check's output is at most 64 KiB."""
        text, offset = "", 0
        try:
            while offset is not None and len(text) <= protocol.OUTPUT_TAIL:
                data = self.read(action, {**payload, "offset": offset})
                text += data["text"]
                offset = data["next"]
        except factory_client.FactoryError as error:
            self.show(f"\n{error_text(error.code)}\n")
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
                f"{keys}  [b] Back  [q] Stop: "
            )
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
            self.show(f"\n{error_text(error.code)}\n")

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
                self.show("That is not a check number.\n")
                return
            check = checks[int(choice) - 1]
        self.show(f"\nOutput of {_one(check['name'])}: {check['state']}\n")
        text = self.pages("orch_output", {"run_id": run["id"], "check": check["name"]})
        if not text.strip():
            self.show("It printed nothing.\n")
            return
        # Behind a bar, so output cannot pose as a menu row or a prompt.
        rows = _rows(visible(text.rstrip("\n")), self.size()[0] - 4)
        # The end says what went wrong.
        self.browse([f"  | {row}" for row in rows], lambda: False, at_end=True)

    def apply(self, run, generation):
        result = run["result"]
        if not self.read_through(_result_text(run)):
            self.show("Nothing was applied.\n")
            return
        apply = result["apply"]
        if not apply["allowed"]:
            self.show("\nThese changes cannot be applied now.\n")
            return
        if result["details_lost"]:  # again, next to what is confirmed
            self.show(f"\n{protocol.DETAILS_LOST_TEXT}\n")
        acknowledged = {"flags": False, "findings": False}
        for need, prompt in (
            ("flags", "confirm you checked the flagged files"),
            ("findings", "apply despite the reviewers' objections"),
        ):
            if need in apply["needs"]:
                if not self.yes(prompt):
                    self.show("Nothing was applied.\n")
                    return
                acknowledged[need] = True
        challenge = "APPLY " + secrets.token_hex(3)
        if (
            self.ask(
                "\nThis changes your working tree; nothing is committed.\n"
                f"Type {challenge} to apply: "
            )
            != challenge
        ):
            self.show("The code did not match. Nothing was applied.\n")
            return
        self.change(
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

    # ---- a new goal -------------------------------------------------------------
    def catalog(self):
        for _ in range(20):
            data = self.read("orch_models")
            if data["state"] != "loading":
                break
            time.sleep(0.5)
        rows = [
            {"model": item["model"], "label": item["label"], "variants": []}
            for item in data["models"]
            if item["supported"]
        ]
        if data["state"] != "ready" or not rows:
            raise factory_client.FactoryError("orch-models")
        return rows

    def new_goal(self, snapshot):
        """Return the new run's ID, or None when nothing is known to have started."""
        if snapshot["unavailable"] is not None:
            self.show("Agents cannot start here. Nothing was started.\n")
            return None
        hint = " · Enter keeps the last one" if self.goal else ""
        typed = self.ask(f"\nGoal (one line, up to {_GOAL_CHARS} characters{hint}): ")
        goal = (
            protocol.normalize(typed or self.goal).strip() if typed is not None else ""
        )
        if not protocol.is_text(goal, protocol.GOAL_BYTES, empty=False):
            self.show("Nothing was started.\n")
            return None
        self.goal = goal
        try:
            models = self.pick_models(
                self.ask, self.show, self.catalog(), protocol.ROLES
            )
            if models is None:
                self.show("Nothing was started.\n")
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
                self.show("That is not a choice. Nothing was started.\n")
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
                self.show("The code did not match. Nothing was started.\n")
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
                self.show(
                    "\nThe start was not confirmed and was not sent again. "
                    "Check the run list before starting another.\n"
                )
            else:
                self.show(f"\n{error_text(error.code)}\n")
            return None
        self.goal = ""
        self.show(f"\nStarted {run_id}.\n")
        return run_id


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


def _status_text(run):
    lines = [
        f"\nRun: {_one(run['title']) or run['id']} · {run['id']}",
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


def _result_text(run):
    result = run["result"]
    lines = [f"\nChanges · {result['files_total']} files"]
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
        lines.append(
            f"  Reviewer {review['agent_id'][1:]}: {_DECISIONS[review['decision']]}"
        )
        if review["notes"]:
            lines.append(_quote(review["notes"]))
        for finding in review["findings"]:
            where = _one(finding["path"])
            if finding["line"]:
                where += f":{finding['line']}"
            lines.append(f"    {where}")
            lines.append(_quote(finding["text"]))
    if run["state"] == "ready":
        lines.extend(text for _, text in blocker_notes(run))
    return "\n".join(lines) + "\n"


def saved_menu(rows, *, show, ask, columns=80):
    """List the saved runs while no coordinator runs; True to start Factory.

    Only their saved facts exist, so a run is named by its ID.
    """
    show(
        "\nFactory is not running."
        + (" Saved runs:\n" if rows else " There are no saved runs.\n")
    )
    for row in rows:
        recover = " · recovery needed" if row["recoverable"] else ""
        line = f"  {row['id']} · {row['state']} · {_one(row['summary'])}{recover}"
        show("\n".join(_rows(visible(line, prose=True), columns)) + "\n")
    if rows:
        show("Their details open once Factory runs.\n")
    return ask("[s] Start Factory  [Enter] Back: ") == "s"


def menu(box, path, data, *, show, ask, checked, pick_models, size=lambda: (80, 24)):
    """Run the orchestrator menu; return ``WORKFLOWS`` to open the other one.

    ``ask`` returns None once the host terminal handoff ends, which leaves at once.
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
    ).runs()
