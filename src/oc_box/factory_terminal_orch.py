"""The host's own screen before an apply that the Factory screens inside
OpenCode ask for, and the wording about a run that the Textual view shares.

The results are read through, each acknowledgement and then a code are typed, and
``orch_apply`` is sent for exactly the head and write set shown. The files, flags
and diff are what the coordinator verified on the host; this screen is the only
one of them a program in the workspace cannot draw. The host terminal has no
scrollback here, so nothing is let scroll away before it was asked about.
Coordinator text is untrusted: the caller's ``show`` strips control characters,
and multi-line text is indented so it cannot pose as a line of the screen.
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
    "required-check": "protected by your required check",
}
# A read refused while saved results load is asked again this often, half a second
# apart.
_LOAD_TRIES = 20
_DECISIONS = {
    "pending": "pending",
    "approve": "approves",
    "changes-requested": "requests changes",
    "invalid": "unreadable review",
}
_UNCONFIRMED = "Not confirmed: check the run before trying again. Nothing was retried."
# Said before the code: what this computer vouches for, and what it does not.
CHECKED_TEXT = (
    "Files and diff were checked on this computer; checks and reviews are what\n"
    "the workspace reported. Enter d to read the whole diff."
)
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
    the screen's own lines do. They break between words, and keep the space, so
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
    if code == "round-mismatch":
        return "A round has run since you read these results. Read them again."
    return factory_client.ERRORS.get(code, factory_client.ERRORS["unverified"])


def loading(run):
    """A ready run whose saved results are still being read."""
    return run["state"] == "ready" and run["result"] is None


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
        if run["result"] and not run["result"]["checks"]:  # at the top of screens
            text = f"{protocol.NOT_TESTED_TEXT} {text}"
    elif state == "applying":
        text = "Applying to your checkout. Wait for the outcome."
    elif state == "applied":
        text = "Applied to your checkout as uncommitted changes."
    elif state == "discarded":
        text = "Discarded."
    elif protocol.keeps_work(run):
        text = f"{run['summary']}. {protocol.kept_text(run)}"
    elif run["reason"] in ("budget", "checks"):
        text = run["summary"]  # names whose limit it was, or the failed checks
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
    # The plan's approval and the builders' counts are already on screen, but
    # not what a held builder waits for.
    counts = stage["state"] == "active" and stage["id"] in ("plan", "build")
    if stage["id"] == "plan" and run["state"] == "awaiting_plan":
        # A revision that could not be made says why only here.
        counts = stage["detail"] == protocol.PLAN_WAITS_TEXT
    latest = run.get("round")  # a running one says what it is at
    running = bool(latest) and latest["outcome"] is None
    if not stage["detail"] or counts and not (run.get("offers") or running):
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


def _named(run):
    """``title · ID``, or the ID alone for a run with no title of its own."""
    return " · ".join(filter(None, (_one(protocol.own_title(run)), run["id"])))


def _review_lines(review):
    lines = [f"  Reviewer {review['agent_id'][1:]}: {_DECISIONS[review['decision']]}"]
    if review["notes"]:
        lines.append(_quote(review["notes"]))
    for finding in review["findings"]:
        where = _one(finding["path"])
        if finding["line"]:
            where += f":{finding['line']}"
        lines.append(f"    {where}")
        lines.append(_quote(finding["text"]))
    return lines


def replaced_lines(check):
    """What a result says under a check the planner replaced."""
    if "replaced" not in check:
        return []
    if not check["replaced"]:
        return [f"    {protocol.CHECK_LOST_TEXT}"]
    runs = [f"    Runs: {command_text(check['argv'])}"] if check["argv"] else []
    before = command_text(check["replaced"])
    return [*runs, f"    {protocol.CHECK_REPLACED_TEXT}: {before}"]


def earlier_lines(result):
    """The objections reviewers had to results that fix rounds replaced or did
    not adopt. Applying still needs them acknowledged."""
    lines = []
    for entry in result.get("earlier", []):
        judged = "an earlier result" if entry["round"] else "the first result"
        for review in entry["reviews"]:
            if review["decision"] == "changes-requested":
                lines.append(f"  On {judged}:")
                lines.extend(_review_lines(review))
    return lines


def reply_lines(result):
    """What the agents that wrote the changes said when they finished."""
    lines = []
    if replies := result.get("replies"):
        lines.append(protocol.REPLIES_TEXT)
        for reply in replies:
            lines.append(f"  {reply['agent_id']} {_one(reply['name'])}")
            lines.append(_quote(reply["text"]))
    return lines


def round_lines(result):
    """What a result says about its rounds, besides what its reviews say."""
    lines = []
    if told := result.get("said"):
        lines.append(protocol.SAID_TEXT)
        lines.extend(map(_quote, told))
    if asked := result.get("asked"):
        lines.append(protocol.ASKED_TEXT)
        lines.extend(_quote(message) for message in asked)
    unused = [result.get("unused_message", "")]
    unused += map(protocol.comment_line, result.get("unused_comments", ()))
    unused += (
        f"Finding {pick['agent_id']}:{pick['number']}"
        for pick in result.get("unused_findings", ())
    )
    if said := [text for text in unused if text]:
        lines.append(protocol.UNUSED_TEXT)
        lines.extend(map(_quote, said))
    if files := result.get("round_files"):
        lines.append("Changed by the fix rounds' last result")
        lines.extend(f"  {_one(path)}" for path in files)
        if (more := result["round_files_total"] - len(files)) > 0:
            lines.append(f"  … {more} more")
    if objected := earlier_lines(result):
        lines.append("Earlier objections · they still need acknowledging")
        lines.extend(objected)
    return lines


def endings_lines(result):
    """Where apply writes other bytes than the diff shows."""
    if not (paths := result.get("crlf")):
        return []
    lines = [protocol.CRLF_TEXT, *(f"  {_one(path)}" for path in paths)]
    if (more := result["crlf_total"] - len(paths)) > 0:
        lines.append(f"  … {more} more")
    return lines


def _result_text(run):
    result = run["result"]
    plural = "" if result["files_total"] == 1 else "s"
    lines = [f"\nChanges · {result['files_total']} file{plural}"]
    if latest := run.get("round"):
        lines.insert(0, f"\n{latest['text']}")
    if old := result.get("moved_from"):
        lines.append(protocol.moved_text(old, run["base"]))
    if "ssh-answer" in run.get("warnings", ()):  # read before anything is applied
        lines.append(protocol.WARNING_TEXT["ssh-answer"])
    for item in result["files"]:
        delta = (
            "binary"
            if item["added"] is None or item["removed"] is None
            else f"+{item['added']} -{item['removed']}"
        )
        lines.append(f"  {item['status']} {_one(item['path'])}  {delta}")
    if result["files_total"] > len(result["files"]):
        lines.append(f"  … {result['files_total'] - len(result['files'])} more")
    lines.extend(endings_lines(result))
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
        lines.append(f"Conflicts, {protocol.conflict_outcome(run)}")
        lines.extend(f"  {_one(path)}" for path in result["conflicts"])
    if dropped := result.get("dropped"):
        lines.append(protocol.DROPPED_TEXT)
        lines.extend(f"  {task['id']} {_one(task['name'])}" for task in dropped)
    lines.append("Checks")
    if result["details_lost"]:
        lines.append(f"  {protocol.DETAILS_LOST_TEXT}")
    if result.get("from_report"):
        lines.append(f"  {protocol.FROM_REPORT_TEXT}")
    if not result["checks"]:
        lines.append(f"  {protocol.NOT_TESTED_TEXT}")
    for check in result["checks"]:
        line = f"  {_one(protocol.check_name(check))}: {check['state']}"
        if check["baseline"] != "not-run":
            line += f" · on the base commit: {check['baseline']}"
        lines.append(line)
        lines.extend(replaced_lines(check))
    lines.append("Reviews")
    for review in result["reviews"]:
        lines.extend(_review_lines(review))
    lines.extend(round_lines(result))
    lines.extend(reply_lines(result))
    if run["state"] == "ready":
        asked = protocol.NEEDS_TEXT["unprotected"]  # said once, at its question
        lines.extend(text for _, text in blocker_notes(run) if text != asked)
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


def written_text(diff):
    """Every file the apply writes or removes, from the diff the host rendered:
    a view lists only so many."""
    lines = ["\nEvery file this changes"]
    for section in re.split(r"(?m)^(?=diff --git )", diff):
        if not section.startswith("diff --git a/"):
            continue
        header, _, rest = section.partition("\n")
        both = header.removeprefix("diff --git a/")
        status = "M"
        if rest.startswith("new file mode "):
            status = "A"
        elif rest.startswith("deleted file mode "):
            status = "D"
        lines.append(f"  {status} {both[: (len(both) - 3) // 2]}")
    return "\n".join(lines) + "\n"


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


def _replaced_text(result):
    lines = ["\nThe checks the planner replaced"]
    for check in result["checks"]:
        if "replaced" in check:
            lines.append(f"  {_one(check['name'])}: {check['state']}")
            lines.extend(replaced_lines(check))
    return "\n".join(lines) + "\n"


def _objections_text(result):
    lines = ["\nThe reviewers' objections"]
    if result["details_lost"]:
        lines.append(
            "  What they objected to was not kept after a restart, only the verdicts."
        )
    for review in result["reviews"]:
        if review["decision"] == "changes-requested":
            lines.extend(_review_lines(review))
    lines.extend(earlier_lines(result))
    return "\n".join(lines) + "\n"


class _Confirm:
    """The host's own screen before an apply asked for from inside the workspace."""

    def __init__(self, box, path, data, *, show, ask, checked, size, clear):
        self.box, self.path, self.data = box, path, data
        self._show, self._ask, self.checked = show, ask, checked
        self.size, self.clear = size, clear
        self.notes = []  # why nothing was applied, or that it was asked for
        self.refusal = None  # why the apply was refused

    def fitted(self, text):
        """Escaped and wrapped, so untrusted text cannot pose as another row."""
        # Prose mode keeps right-to-left letters where the coordinator kept them.
        return "\n".join(_rows(visible(str(text), prose=True), self.size()[0]))

    unread = 0  # screen rows written since the last reply
    below = "[Enter] Continue: "

    def _tall(self, text):
        return len(self.fitted(text).split("\n"))

    def show(self, text):
        """Write ``text``, waiting for Enter before anything not yet answered to
        would leave the screen: there is no scrollback."""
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
                # exits a minute after it was last asked, which reading or typing
                # can outlast.
                if error.code == "unavailable" and attempt == 1:
                    factory_orch_daemon.ensure(self.box, self.path, self.data)
                    continue
                # Refused before anything was read: ask again shortly.
                if error.code != "results-loading" or attempt == _LOAD_TRIES:
                    raise
                time.sleep(0.5)

    def send(self, action, payload, generation):
        """One change the user just confirmed at the host terminal; never resent."""
        if not self.checked():
            raise factory_client.FactoryError("unavailable")
        factory_orch_daemon.ensure(self.box, self.path, self.data)
        try:
            current = self.read("orch_snapshot")["generation"]
        except factory_client.FactoryError:
            raise factory_client.FactoryError("unavailable") from None  # not sent
        if current != generation:
            # The coordinator the results came from has exited. The new one may
            # have loaded other state than what was read here.
            raise factory_client.FactoryError("orch-restarted")
        return factory_client.orch(
            self.data["id"],
            action,
            payload,
            state_root=self.box.state_root(),
            generation=generation,
        )

    def change(self, action, payload, generation, done):
        """Send it and note what happened; True once it was accepted."""
        try:
            self.send(action, payload, generation)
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

        There is no scrollback, so nothing may scroll past unread before an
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

    def apply(self, run, generation):
        """The results read through, each acknowledgement and a code, then
        ``orch_apply`` for exactly the head and write set shown. True once it was
        accepted."""
        result = run["result"]
        if not (self.read_through(_result_text(run)) and self.every_file(run)):
            self.note("Nothing was applied.")
            return False
        apply = result["apply"]
        if not apply["allowed"]:
            self.pause()
            self.note("These changes cannot be applied now.")
            return False
        if result["details_lost"] and not self.offer_diff(run):
            self.note("Nothing was applied.")
            return False
        acknowledged = dict.fromkeys(protocol.APPLY_NEEDS, False)
        for need, prompt in (
            ("flags", "confirm you checked the flagged files"),
            ("replaced", "apply although the planner replaced checks"),
            ("findings", "apply despite the reviewers' objections"),
            ("unprotected", "apply without your computer's protection"),
        ):
            if need in apply["needs"]:
                if not (self.evidence(run, need) and self.yes(prompt)):
                    self.note("Nothing was applied.")
                    return False
                acknowledged[need] = True
        challenge = "APPLY " + secrets.token_hex(3)
        untested = "" if result["checks"] else f"{protocol.NOT_TESTED_TEXT}\n"
        prompt = (
            f"\n{untested}{CHECKED_TEXT}\n"
            "This changes your working tree; nothing is committed.\n"
            f"Type {challenge} to apply: "
        )
        while (reply := self.ask(prompt)) == "d":
            if not self.whole_diff(run):
                self.note("Nothing was applied.")
                return False
        if reply != challenge:
            self.note("The code did not match. Nothing was applied.")
            return False
        payload = {
            "run_id": run["id"],
            "head": result["head"],
            "write_set": result["write_set"],
            "ack_flags": acknowledged["flags"],
            "ack_findings": acknowledged["findings"],
        }
        for need in ("replaced", "unprotected"):  # an older coordinator takes neither
            if acknowledged[need]:
                payload[f"ack_{need}"] = True
        if latest := run.get("round"):  # the rounds that were shown here
            payload["result_round"] = latest["number"]
        return self.change(
            "orch_apply",
            payload,
            generation,
            "Apply requested.",
        )

    def confirm(self, run_id, head, generation):
        """True once applied; a refusal code where the request no longer holds or
        the change was refused; None where the user did not go through with it."""
        read = {"run_id": run_id, "extras": True, "rounds": True, "replies": True}
        read["said"] = read["messages"] = True
        read["writes"] = True
        reply = self.read("orch_run", read)
        if problem := apply_problem(reply, head, generation):
            return problem
        run = reply["run"]
        if "write_set" not in run["result"]:  # that coordinator cannot name it
            return "apply-outdated"
        self.clear()
        usage = run.get("usage")
        self.show(
            f"\nApply to your checkout: {_named(run)}\n"
            + (f"Used: {usage['text']}\n" if usage else "")
            + "The Factory screens inside OpenCode asked for this. Any program in the\n"
            "workspace can ask too. Nothing is applied unless you type the code\n"
            "shown at the end. Ctrl-C leaves.\n"
        )
        if self.ask("[Enter] Read the results  [q] Stop: ") != "":
            return None
        if self.apply(run, reply["generation"]):
            return True
        self.show("".join(f"\n{note}" for note in self.notes) + "\n")
        self.pause()  # why, read before the app is drawn again
        return self.refusal

    def evidence(self, run, need):
        """What an acknowledgement is about, read through."""
        if need == "unprotected":
            return self.read_through(protocol.NEEDS_TEXT[need])
        if need == "replaced":
            return self.read_through(_replaced_text(run["result"]))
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
        return self.whole_diff(run)

    def whole_diff(self, run):
        diff = self.diff_text(run)
        return diff is not None and self.read_through(
            diff.removesuffix("\n"), diff=True
        )

    def every_file(self, run):
        """Where the view could not list them all, they are listed from the diff."""
        result = run["result"]
        if result["files_total"] <= len(result["files"]):
            return True
        diff = self.diff_text(run)
        return diff is not None and self.read_through(written_text(diff))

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
    ``ask``, ``checked``, ``size`` and ``clear``."""
    screen = _Confirm(box, path, data, **host)
    try:
        return screen.confirm(run_id, head, generation)
    except factory_client.FactoryError as error:
        screen.show(f"\n{error_text(error.code)} Nothing was applied.\n")
        screen.pause()
        return error.code
