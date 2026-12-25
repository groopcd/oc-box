"""Host-owned Factory menu for the private native terminal relay."""

import contextlib
import hmac
import os
import secrets
import threading
from time import monotonic
import unicodedata

if __package__:
    from . import (
        factory_client,
        factory_edit,
        factory_mcp,
        factory_native,
        factory_orch_daemon,
        factory_service,
        workspace_service,
    )
    from .terminal_ui import FACTORY_PAGE_DOWN, FACTORY_PAGE_UP, HostRequests
else:
    import factory_client
    import factory_edit
    import factory_mcp
    import factory_native
    import factory_orch_daemon
    import factory_service
    import workspace_service
    from terminal_ui import FACTORY_PAGE_DOWN, FACTORY_PAGE_UP, HostRequests


_RUN_STATES = factory_mcp.RUN_STATES | {
    "awaiting_approval",
    "approved",
    "changes_requested",
    "test_failed",
}
_UNFINISHED = frozenset(("queued", "running", "awaiting_approval"))
_PAGE_UP = FACTORY_PAGE_UP.decode().strip()
_PAGE_DOWN = FACTORY_PAGE_DOWN.decode().strip()
_PICK_ROWS = 20
_BACK = object()


class OwnerMenu:
    """The workspace owner's /factory menu and the coordinator it comes to need.

    The coordinator is a background process started only when the menu needs it,
    so agent runs outlive this window: on close it is asked to exit, which it
    refuses while any run is unfinished.
    """

    def __init__(self, box, path, data, owner):
        self.box, self.path, self.data, self.owner = box, path, data, owner
        self._started = False  # by this window; another one keeps its own lifecycle
        # The channel to the screens inside OpenCode starts from its own thread.
        self._starting = threading.Lock()
        self._closed = False
        # The channel's apply is confirmed on this window's terminal, which the
        # relay hands over through this.
        self.requests = HostRequests()
        self._consent = None

    def start(self):
        """Check the owner; nothing runs until the menu needs it."""
        if not self.owner.ready or self.owner.closing:
            raise self.box.BoxError(
                "Factory requires the ready private workspace owner."
            )
        self._closed = False

    def _ensure(self):
        """Start a coordinator when none answers; this window then releases it.

        Only an orchestrator action can tell: an earlier window's coordinator
        refuses the legacy ones while its runs keep it serving.
        """
        with self._starting:
            if self._closed:  # a coordinator started now would not be asked to exit
                raise factory_client.FactoryError("unavailable")
            if not factory_orch_daemon.running(
                self.data["id"], state_root=self.box.state_root()
            ):
                factory_orch_daemon.ensure(self.box, self.path, self.data)
                self._started = True

    def confirm_apply(self, run_id, head, generation):
        """The channel's ``apply``, from its thread: True once this window's user
        applied on the host's own screen, else why not, as a code."""
        if __package__:
            from . import factory_terminal_orch
        else:
            import factory_terminal_orch
        if self._consent is None:
            self._consent = factory_terminal_orch.Consent()
        if blocked := self._consent.blocked():
            return blocked
        # Read before the terminal is taken: nothing is drawn for a request that
        # no longer holds.
        try:
            reply = factory_client.orch(
                self.data["id"],
                "orch_run",
                {"run_id": run_id},
                state_root=self.box.state_root(),
            )
        except factory_client.FactoryError as error:
            return error.code
        if problem := factory_terminal_orch.apply_problem(reply, head, generation):
            return problem
        shown = []

        def screen(terminal, *, deadline, cancelled):
            shown.append(True)

            def leaving():
                return self._closed or self.owner.closing

            def ended():
                return cancelled() or leaving() or monotonic() >= deadline

            show, ask, size, clear = _host_io(terminal, ended, deadline)
            outcome = factory_terminal_orch.confirm(
                self.box,
                self.path,
                self.data,
                run_id,
                head,
                generation,
                show=show,
                ask=ask,
                size=size,
                clear=clear,
                checked=lambda: not ended() and self.owner.factory_menu_ready(),
            )
            if leaving():  # the user may still be typing
                getattr(terminal, "abandon", lambda reason: None)("stopping")
            return outcome

        outcome = self.requests.show(screen)
        if not shown:
            return "confirm-unavailable"
        if outcome is None:  # shown, and not gone through with
            self._consent.refused()
            return "declined"
        return outcome

    def open(self, session, terminal, *, deadline, cancelled):
        # Opening the menu starts nothing; choosing something in it may.
        open_menu(
            self.box,
            self.path,
            self.data,
            self.owner,
            session,
            terminal,
            deadline=deadline,
            cancelled=cancelled,
            start=self._ensure,
        )

    def close(self):
        # Waits for a start in progress, so that coordinator is asked to exit too.
        with self._starting:
            self._closed = True
            started, self._started = self._started, None
        if started is None:
            return  # already closed
        workspace_id, state_root = self.data["id"], self.box.state_root()
        try:
            current = factory_client.orch(
                workspace_id, "orch_snapshot", state_root=state_root
            )
        except factory_client.FactoryError:
            return  # no coordinator, or one that knows no agent runs
        # Whichever window started Factory, this one may be what keeps the
        # workspace running.
        rows = current["runs"]
        stuck = [run["id"] for run in rows if run.get("recoverable")]
        if stuck:
            # An unfinished apply comes first: it can be neither applied nor discarded.
            print(
                "oc-box: A Factory apply to your checkout did not finish. Recover it "
                "before you apply anything; that run cannot be discarded until then. "
                "With the workspace open, also after a stop, run:"
                + "".join(f"\n  oc-box factory recover {run_id}" for run_id in stuck),
                flush=True,
            )
        if any(run["state"] == "ready" and not run.get("recoverable") for run in rows):
            print(
                "oc-box: Factory changes still wait for you and are saved. Their "
                "review notes and check output are kept only while the workspace "
                "runs, so apply or discard them (or read those) before stopping "
                "it. After a stop, open the workspace again to apply or discard.",
                flush=True,
            )
        if not started:
            return
        view = factory_client.snapshot(workspace_id, state_root=state_root)
        if view is None:
            return
        unfinished = any(
            isinstance(row, dict) and row.get("state") in _UNFINISHED
            for row in view["runs"]
        )
        try:
            factory_client.orch(
                workspace_id,
                "orch_shutdown",
                state_root=state_root,
                generation=current["generation"],
            )
        except factory_client.FactoryError as error:
            # Refused on purpose: the runs stay for the user.
            if error.code == "shutdown-active":
                if unfinished:
                    print(
                        "oc-box: Factory stays open for its agent runs. Unfinished "
                        "reviews and implementations end, and unapproved patches are "
                        "discarded, when it exits.",
                        flush=True,
                    )
                return
            if error.code != "shutdown-ready":
                return
        if unfinished:
            print(
                "oc-box: Stopping Factory. Unfinished runs are interrupted and "
                "unapproved patches are discarded.",
                flush=True,
            )


def _host_io(terminal, ended, deadline):
    """``(show, ask, size, clear)`` on the host terminal until ``ended()``."""

    def show(text):
        if ended():
            return False
        try:
            terminal.write(_plain(text), deadline=deadline)
        except OSError:
            return False
        return True

    size = getattr(terminal, "size", lambda: (80, 24))

    def clear():
        wipe = getattr(terminal, "clear", None)
        if wipe is not None and not ended():
            with contextlib.suppress(OSError):
                wipe(deadline=deadline)

    def ask(text, *, idle=None, paging=False):
        if ended():
            return None
        options = {"idle": idle} if idle else {}
        if paging:
            options["paging"] = True
        try:
            reply = terminal.line(
                deadline=deadline,
                cancelled=ended,
                prompt=_plain(text),
                echo=True,
                **options,
            )
        except (OSError, EOFError):
            return None
        if reply is None or ended():
            return None
        return reply.decode("utf-8").strip()

    return show, ask, size, clear


def open_menu(
    box, path, data, owner, session, terminal, *, deadline, cancelled, start=None
):
    """Treat a native menu request as advisory; admit work only from host input.

    ``session`` may carry a run after a colon, from the screens inside OpenCode:
    the orchestrator's menu then opens on it. ``start`` starts the coordinator
    when a choice here needs it.
    """
    session, _, run = session.partition(":")
    workspace_id = data["id"]
    state_root = box.state_root()

    def ended():
        return cancelled() or owner.closing or monotonic() >= deadline

    def abandon(reason):
        # The user may still be typing: the terminal says why and waits.
        note = getattr(terminal, "abandon", None)
        if note is not None:
            note(reason)

    show, ask, size, clear = _host_io(terminal, ended, deadline)

    def leave(message):
        show(f"\n{message}\n")
        ask("Press Enter to return to OpenCode. ")

    def pick(runs):
        choice = ask("Run number or ID: ")
        if choice and choice.isascii() and choice.isdecimal() and len(choice) <= 2:
            if 1 <= int(choice) <= len(runs):
                return runs[int(choice) - 1]
        if choice and factory_client.RUN_ID.fullmatch(choice):
            return choice
        return None

    def verified(attached):
        return (
            not ended()
            and attached.peer_pid == os.getpid()
            and attached.connection.get("url") == owner.connection.get("url")
            and hmac.compare_digest(
                attached.connection["password"], owner.connection["password"]
            )
            and factory_mcp._native_root(
                box, data, attached.connection, factory_mcp._native_source(box), session
            )
            and not ended()
        )

    def unchanged(generation):
        """The live view, while the coordinator read earlier still serves it."""
        view = factory_client.snapshot(workspace_id, state_root=state_root)
        if view is None:
            raise factory_client.why_unavailable(workspace_id, state_root=state_root)
        if view["generation"] != generation:
            raise factory_client.FactoryError("unavailable")
        return view

    if not factory_mcp._session_id(session) or factory_mcp.FACTORY_SESSION_ID.fullmatch(
        session
    ):
        return
    try:
        with workspace_service._attach_control(
            box, path, data, create_runtime=False
        ) as attached:
            if not verified(attached):
                raise factory_client.FactoryError("unavailable")
            if __package__:
                from . import factory_terminal_orch
            else:
                import factory_terminal_orch
            older = False
            try:
                orchestrates = factory_orch_daemon.running(
                    workspace_id, state_root=state_root
                )
            except factory_client.FactoryError as error:
                if error.code != "orch-unsupported":
                    raise
                orchestrates, older = False, True
            view = None
            first = run if factory_client.RUN_ID.fullmatch(run) else None
            if not orchestrates:
                view = factory_client.snapshot(workspace_id, state_root=state_root)
                if view is None and not older:
                    saved = factory_orch_daemon.saved_runs(path)
                    first = factory_terminal_orch.saved_menu(
                        saved, show=show, ask=ask, columns=size()[0]
                    )
                    if first is None or not verified(attached):
                        return
                    show("\nStarting Factory…\n")
                    if start is None:
                        factory_orch_daemon.ensure(box, path, data)
                    else:
                        start()
                    orchestrates = True
            if orchestrates:
                if (
                    factory_terminal_orch.menu(
                        box,
                        path,
                        data,
                        show=show,
                        ask=ask,
                        checked=lambda: verified(attached),
                        pick_models=_pick_models,
                        size=size,
                        clear=clear,
                        first=first,
                    )
                    != factory_terminal_orch.WORKFLOWS
                ):
                    return
                view = factory_client.snapshot(workspace_id, state_root=state_root)
                if view is None:
                    return leave(
                        "Review and implementation workflows belong to the window "
                        "that started Factory. They return once its agent runs have "
                        "finished and waiting changes are applied or discarded."
                    )
            if view is None:
                raise factory_client.why_unavailable(
                    workspace_id, state_root=state_root
                )
            generation = view["generation"]
            paused = view.get("paused") is True
            show(
                "\nFactory · live workspace"
                + (" · queue paused" if paused else "")
                + "\n"
            )
            runs = []
            for row in view["runs"][:8]:
                if type(row) is not dict:
                    continue
                run_id, state = row.get("id"), row.get("state")
                if (
                    isinstance(run_id, str)
                    and factory_client.RUN_ID.fullmatch(run_id)
                    and isinstance(state, str)
                    and state in _RUN_STATES
                ):
                    runs.append(run_id)
                    show(f"  {len(runs)}. {run_id}  {state}\n")
            implementation = any(
                isinstance(item, dict)
                and item.get("id") == factory_client.IMPLEMENTATION_WORKFLOW
                and item.get("version")
                == factory_client.IMPLEMENTATION_WORKFLOW_VERSION
                for item in view["workflows"]
            )
            choice = ask(
                "[r] Start review  "
                + ("[i] Implement Python change  " if implementation else "")
                + "\n[v] View run  [f] Read findings  [c] Cancel run  "
                + ("[p] Resume queue" if paused else "[p] Pause queue")
                + "\n[Enter] Back: "
            )
            if choice == "":
                return
            if choice in ("v", "f", "c"):
                run_id = pick(runs)
                if run_id is None or not verified(attached):
                    return leave("No run was selected. Nothing was changed.")
                if choice == "v":
                    _show_run(unchanged(generation), run_id, show)
                    ask("Press Enter to return to OpenCode. ")
                    return
                if choice == "c":
                    if ask(f"Type yes to cancel {run_id}: ") != "yes" or not verified(
                        attached
                    ):
                        return leave("Nothing was cancelled.")
                    factory_client.call(
                        workspace_id,
                        "cancel_run",
                        {"run_id": run_id},
                        state_root=state_root,
                        expected_generation=generation,
                    )
                    return leave(f"Cancellation requested: {run_id}")
                role = ask("Review role [coder/reviewer/independent_reviewer]: ")
                if role not in (
                    "coder",
                    "reviewer",
                    "independent_reviewer",
                ) or not verified(attached):
                    return leave("That is not a review role.")
                finding = factory_client.read_findings(
                    box, path, data, run_id, role, expected_generation=generation
                )
                show("\n" + finding["text"] + "\n")
                if finding["truncated"]:
                    show(
                        "Findings clipped. Open native session "
                        + finding["session_id"]
                        + " for the full review.\n"
                    )
                ask("Press Enter to return to OpenCode. ")
            elif choice == "p":
                if not verified(attached):
                    return leave("Nothing was changed.")
                factory_client.call(
                    workspace_id,
                    "resume_queue" if paused else "pause_queue",
                    state_root=state_root,
                    expected_generation=generation,
                )
                return leave("Queue resumed." if paused else "Queue paused.")
            elif choice == "r":
                base_ref = ask("Base Git revision: ")
                if not base_ref:
                    return leave("Nothing was started.")
                head_ref = ask("Head Git revision [HEAD]: ")
                if head_ref is None or not verified(attached):
                    return leave("Nothing was started.")
                catalog = factory_client.read_models(
                    box, path, data, expected_generation=generation
                )["models"]
                saved = factory_mcp._review_models(view) or {}
                models = _pick_models(
                    ask,
                    show,
                    catalog,
                    ("coder", "reviewer"),
                    default=saved.get("coder", ""),
                    clear=clear,
                    size=size,
                )
                if models is None or not verified(attached):
                    return leave("Nothing was started.")
                with factory_native.NativeReview(box, path, data) as native:
                    base, head, _ = native.capture(base_ref, head_ref or "HEAD")
                challenge = "START " + secrets.token_hex(3)
                receipt = ask(
                    f"\nCaller: {session}\nBase: {base}\nHead: {head}\n"
                    f"Coder: {models['coder']}\nReviewer: {models['reviewer']}\n"
                    "Factory will send this committed diff to the selected providers.\n"
                    f"Type {challenge} to queue exactly one review: "
                )
                if receipt != challenge or not verified(attached):
                    return leave("The code did not match. Nothing was started.")
                unchanged(generation)
                if ended():
                    return
                started = factory_client.start_review_workflow(
                    workspace_id,
                    base=base,
                    head=head,
                    source="terminal",
                    **models,
                    request_key=factory_client.new_review_request_key(generation),
                    state_root=state_root,
                    expected_generation=generation,
                )
                run_id = started.get("run_id")
                if not isinstance(run_id, str) or not factory_client.RUN_ID.fullmatch(
                    run_id
                ):
                    raise factory_client.FactoryError("unverified")
                leave(f"Factory review queued: {run_id}")
            elif choice == "i" and implementation:
                inputs = _implementation_inputs(ask)
                if inputs is None or not verified(attached):
                    return leave("That input was not accepted. Nothing was started.")
                catalog = factory_client.read_models(
                    box, path, data, expected_generation=generation
                )["models"]
                models = _pick_models(
                    ask,
                    show,
                    catalog,
                    ("implementer", "reviewer", "independent_reviewer"),
                    clear=clear,
                    size=size,
                )
                if models is None or not verified(attached):
                    return leave("Nothing was started.")
                challenge = "START " + secrets.token_hex(3)
                receipt = ask(
                    f"\nCaller: {session}\nBase: {inputs['base']}\nFile: {inputs['path']}\n"
                    f"Goal: {inputs['goal']}\n"
                    f"Image: {inputs['image']}\nImplementer: {models['implementer']}\n"
                    f"Reviewers: {models['reviewer']}, {models['independent_reviewer']}\n"
                    "Factory will send source and change details to the selected providers and run offline tests.\n"
                    f"Type {challenge} to queue exactly one implementation: "
                )
                if receipt != challenge or not verified(attached):
                    return leave("The code did not match. Nothing was started.")
                started = factory_client.start_implementation_workflow(
                    workspace_id,
                    **inputs,
                    **models,
                    source="terminal",
                    request_key=factory_client.new_review_request_key(generation),
                    state_root=state_root,
                    expected_generation=generation,
                )
                leave(f"Factory implementation queued: {started['run_id']}")
            else:
                return leave("That is not a menu choice. Nothing was started.")
    except factory_client.FactoryError as error:
        show(f"\n{error}\n")
        ask("Press Enter to return to OpenCode. ")
    except factory_native.NativeError:
        show(
            "\nFactory could not verify the selected native workspace or Git revisions.\n"
        )
        ask("Press Enter to return to OpenCode. ")
    except (box.BoxError, OSError, EOFError, ValueError, TypeError, KeyError):
        # A closed TTY or lease cannot authorize anything. Do not retry an
        # unconfirmed start or surface raw terminal/native diagnostics.
        abandon("error")
    finally:
        if owner.closing:
            abandon("stopping")


def _plain(text):
    """Make model and catalog text safe for the host terminal."""
    return "".join(
        char if char.isprintable() or char in "\n\t" else " " for char in text
    )


def _implementation_inputs(ask):
    base = ask("Full base commit: ")
    if not factory_native._fits(factory_native._OBJECT, base):
        return None
    path = ask("Repository-relative Python file: ")
    if not factory_edit.valid_path(path):
        return None
    image = ask("Trusted local image ID (sha256:…): ")
    if not factory_native._fits(factory_client.TEST_IMAGE, image):
        return None
    goal = ask("Goal: ")
    if not factory_edit.valid_goal(goal):
        return None
    return {"base": base, "path": path, "image": image, "goal": goal}


def _pick_models(
    ask,
    show,
    catalog,
    roles,
    *,
    default="",
    clear=lambda: None,
    size=lambda: (80, 24),
    variants=None,
):
    """Choose a model, then its variant, for all roles or for each.

    ``catalog`` has one row per model. ``variants(model)`` replaces the names
    that its rows list.
    """
    if not catalog:
        raise factory_client.FactoryError("models-unavailable")
    listed = {}

    def names(model):
        if model not in listed:
            listed[model] = (
                variants(model)
                if variants
                else next(r["variants"] for r in catalog if r["model"] == model)
            )
        return listed[model]

    def choose(label, default):
        return _choose_model(
            ask, show, catalog, label, default, names=names, clear=clear, size=size
        )

    default = choose("Default model for all roles", default)
    if default is None:
        return None
    models = dict.fromkeys(roles, default)
    overrides = ask("Override individual roles? [y/N]: ")
    if overrides is None or overrides.lower() not in ("", "n", "no", "y", "yes"):
        return None
    if overrides.lower() in ("y", "yes"):
        for role in roles:
            value = choose(role.replace("_", " ").capitalize(), default)
            if value is None:
                return None
            models[role] = value
    return models


def _page_choice(ask, show, clear, size, heading, rows, hint, page):
    """Show ``rows`` numbered, a screenful at a time; return the reply and page.

    PageDown or ``n`` and PageUp or ``p`` turn pages of at most 20 rows.
    """
    columns, height = size()

    def lines(text):  # screen rows that wrapped text takes, erring high
        cells = sum(2 if unicodedata.east_asian_width(c) in "WFA" else 1 for c in text)
        return 1 if cells < columns else 1 + cells // max(columns - 4, 1)

    turn = " · PgDn/n next · PgUp/p back"
    room = max(1, height - lines(f"{heading} · page 99 of 99") - lines(hint + turn))
    pages, used = [[]], 0
    for number, row in enumerate(rows, 1):
        line = f"  {number}. {row}"
        need = lines(line)
        if pages[-1] and (len(pages[-1]) == _PICK_ROWS or used + need > room):
            pages.append([])
            used = 0
        pages[-1].append(line + "\n")
        used += need
    turning = len(pages) > 1
    if turning:
        hint += turn
    page = min(page, len(pages) - 1)
    while True:
        clear()
        position = f" · page {page + 1} of {len(pages)}" if turning else ""
        show(f"{heading}{position}\n" + "".join(pages[page]))
        choice = ask(f"{hint}: ", **({"paging": True} if turning else {}))
        if turning and choice in ("n", _PAGE_DOWN):
            page = min(page + 1, len(pages) - 1)
        elif turning and choice in ("p", _PAGE_UP):
            page = max(page - 1, 0)
        else:
            return choice, page


def _number(choice, rows):
    """The row a typed number names, or None."""
    if choice.isascii() and choice.isdecimal() and len(choice) <= 3:
        if 1 <= int(choice) <= len(rows):
            return rows[int(choice) - 1]
    return None


def _choose_model(ask, show, catalog, label, default, *, names, clear, size):
    ids = {item["model"] for item in catalog}

    def known(ref):
        model, separator, variant = ref.partition("#")
        return model in ids and (not separator or variant in names(model))

    default = default if default and known(default) else ""
    keeps = f"Enter keeps {default}" if default else "Enter cancels"
    filtered, query, page = catalog, "", 0
    while True:
        count = len(filtered)
        heading = f"{label} · {count} model{'s' * (count != 1)}"
        if query:
            heading += f" matching {query}" if filtered else f", none match {query}"
        hint = f"Number, search, model#variant · {keeps}"
        if query:
            hint += " · * shows all"
        rows = [f"{item['label']} — {item['model']}" for item in filtered]
        choice, page = _page_choice(ask, show, clear, size, heading, rows, hint, page)
        if not choice:
            return default if choice == "" and default else None
        if choice == "*":
            filtered, query, page = catalog, "", 0
            continue
        if "#" in choice and known(choice):
            return choice
        row = _number(choice, filtered)
        model = row["model"] if row else choice if choice in ids else None
        if model is None:
            query, page = choice, 0
            folded = choice.casefold()
            filtered = [
                item
                for item in catalog
                if folded in item["model"].casefold()
                or folded in item["label"].casefold()
            ]
            continue
        chosen = _choose_variant(ask, show, clear, size, model, names(model))
        if chosen is not _BACK:
            return chosen


def _choose_variant(ask, show, clear, size, model, names):
    """``model``, or with one of its variants; ``_BACK`` for the model list."""
    if not names:
        return model
    heading, page = f"Variant of {model}", 0
    while True:
        choice, page = _page_choice(
            ask,
            show,
            clear,
            size,
            heading,
            names,
            "Number or name · Enter for the model's default · b back to models",
            page,
        )
        if choice is None:
            return None
        if not choice:
            return model
        if choice == "b":
            return _BACK
        name = _number(choice, names) or (choice if choice in names else None)
        if name:
            return f"{model}#{name}"
        heading = f"That is not a variant of {model}"


def _show_run(view, run_id, show):
    for row in view["runs"]:
        if type(row) is not dict or row.get("id") != run_id:
            continue
        state = row.get("state")
        if type(state) is not str or state not in _RUN_STATES:
            break
        show(f"\n{run_id}  {state}\n")
        stages = row.get("stages", row.get("steps"))
        # Implementation and review runs share role IDs with different meanings.
        known = (
            factory_service._implementation_stages()
            if row.get("workflow") == factory_client.IMPLEMENTATION_WORKFLOW
            else factory_service._review_stages()
        )
        roles = {stage["id"]: stage["label"] for stage in known}
        if isinstance(stages, list):
            for stage in stages[: len(roles)]:
                if not isinstance(stage, dict):
                    continue
                stage_id, state = stage.get("id"), stage.get("state")
                if (
                    isinstance(stage_id, str)
                    and stage_id in roles
                    and isinstance(state, str)
                    and state
                    in (
                        *factory_mcp.RUN_STATES,
                        "creating",
                        "submitting",
                        "blocked",
                        "awaiting_approval",
                    )
                ):
                    show(f"  {roles[stage_id]}: {state}\n")
        if (
            row.get("state") == "awaiting_approval"
            and row.get("patch_available") is True
        ):
            show(
                f"  Inspect the exact candidate on the host: oc-box factory inspect-edit {run_id}\n"
            )
        return
    raise factory_client.FactoryError("not-found")
