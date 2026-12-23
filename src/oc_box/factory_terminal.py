"""Host-owned Factory menu for the private native terminal relay."""

import hmac
import os
import secrets
from time import monotonic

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
else:
    import factory_client
    import factory_edit
    import factory_mcp
    import factory_native
    import factory_orch_daemon
    import factory_service
    import workspace_service


_RUN_STATES = factory_mcp.RUN_STATES | {
    "awaiting_approval",
    "approved",
    "changes_requested",
    "test_failed",
}
_UNFINISHED = frozenset(("queued", "running", "awaiting_approval"))


class OwnerMenu:
    """Start the workspace owner's Factory coordinator and let it go with the window.

    The coordinator is a background process, so agent runs outlive this window:
    on close it is asked to exit, which it refuses while any run is unfinished.
    """

    def __init__(self, box, path, data, owner):
        self.box, self.path, self.data, self.owner = box, path, data, owner
        self._started = False  # by this window; another one keeps its own lifecycle

    def start(self):
        if not self.owner.ready or self.owner.closing:
            raise self.box.BoxError(
                "Factory requires the ready private workspace owner."
            )
        try:
            self._ensure()
        except factory_client.FactoryError as error:
            # An older coordinator still serves the review workflows.
            if error.code != "orch-unsupported":
                raise self.box.BoxError(
                    "Factory could not start for this workspace owner."
                ) from None

    def _ensure(self):
        """Start a coordinator when none answers; this window then releases it.

        Only an orchestrator action can tell: an earlier window's coordinator
        refuses the legacy ones while its runs keep it serving.
        """
        if not factory_orch_daemon.running(
            self.data["id"], state_root=self.box.state_root()
        ):
            factory_orch_daemon.ensure(self.box, self.path, self.data)
            self._started = True

    def open(self, session, terminal, *, deadline, cancelled):
        # Opening the menu starts nothing; it offers to when nothing runs.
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
        if any(run["state"] == "ready" for run in current["runs"]):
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


def open_menu(
    box, path, data, owner, session, terminal, *, deadline, cancelled, start=None
):
    """Treat a native menu request as advisory; admit work only from host input.

    ``start`` starts the coordinator when the user asks for it here.
    """
    workspace_id = data["id"]
    state_root = box.state_root()

    def ended():
        return cancelled() or owner.closing or monotonic() >= deadline

    def show(text):
        if ended():
            return False
        try:
            terminal.write(_plain(text), deadline=deadline)
        except OSError:
            return False
        return True

    def ask(text):
        if ended():
            return None
        try:
            reply = terminal.line(
                deadline=deadline, cancelled=ended, prompt=_plain(text), echo=True
            )
        except (OSError, EOFError):
            return None
        if reply is None or ended():
            return None
        return reply.decode("utf-8").strip()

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
            if not orchestrates:
                view = factory_client.snapshot(workspace_id, state_root=state_root)
                if view is None and not older:
                    saved = factory_orch_daemon.saved_runs(path)
                    size = getattr(terminal, "size", lambda: (80, 24))
                    wanted = factory_terminal_orch.saved_menu(
                        saved, show=show, ask=ask, columns=size()[0]
                    )
                    if not wanted or not verified(attached):
                        return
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
                        size=getattr(terminal, "size", lambda: (80, 24)),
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
                "\nFactory · live workspace" + (" · queue paused" if paused else "") + "\n"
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
        return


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


def _pick_models(ask, show, catalog, roles, *, default=""):
    if not catalog:
        raise factory_client.FactoryError("models-unavailable")
    default = _choose_model(ask, show, catalog, "Default model for all roles", default)
    if default is None:
        return None
    models = dict.fromkeys(roles, default)
    overrides = ask("Override individual roles? [y/N]: ")
    if overrides is None or overrides.lower() not in ("", "n", "no", "y", "yes"):
        return None
    if overrides.lower() in ("y", "yes"):
        for role in roles:
            value = _choose_model(
                ask, show, catalog, role.replace("_", " ").capitalize(), default
            )
            if value is None:
                return None
            models[role] = value
    return models


def _choose_model(ask, show, catalog, label, default):
    ids = {item["model"] for item in catalog}
    variants = {
        f"{item['model']}#{variant}" for item in catalog for variant in item["variants"]
    }
    default = default if default in ids or default in variants else ""
    hint = f" · Enter keeps {default}" if default else " · Enter cancels"
    filtered = catalog
    while True:
        visible = filtered[:20]
        if visible:
            show(
                "\n"
                + "".join(
                    f"  {index}. {item['label']} — {item['model']}\n"
                    for index, item in enumerate(visible, 1)
                )
            )
        else:
            show("\nNo matching chat models.\n")
        choice = ask(f"{label} [number or search{hint}]: ")
        if not choice:
            return default if choice == "" and default else None
        if choice in ids or choice in variants:
            return choice
        if choice.isascii() and choice.isdecimal() and len(choice) <= 2:
            number = int(choice)
            if 1 <= number <= len(visible):
                return visible[number - 1]["model"]
        query = choice.casefold()
        filtered = [
            item
            for item in catalog
            if query in item["model"].casefold() or query in item["label"].casefold()
        ]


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
