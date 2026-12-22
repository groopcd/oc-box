"""Host-owned Factory menu for the private native terminal relay."""

import hmac
import os
import secrets
from threading import Event, Thread
from time import monotonic

if __package__:
    from . import (
        factory_client,
        factory_edit,
        factory_mcp,
        factory_native,
        factory_orch_protocol,
        factory_service,
        workspace_service,
    )
else:
    import factory_client
    import factory_edit
    import factory_mcp
    import factory_native
    import factory_orch_protocol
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
    """Keep the opted-in coordinator scoped to the foreground workspace owner."""

    def __init__(self, box, path, data, owner):
        self.box, self.path, self.data, self.owner = box, path, data, owner
        self._stop = Event()
        self._ready = Event()
        self._exited = Event()
        self._thread = None
        self._joined = False  # another coordinator already served this workspace

    def start(self):
        if not self.owner.ready or self.owner.closing:
            raise self.box.BoxError(
                "Factory requires the ready private workspace owner."
            )
        if (
            factory_client.snapshot(self.data["id"], state_root=self.box.state_root())
            is not None
        ):
            # An explicitly started coordinator has its own lifecycle.
            self._joined = True
            return
        self._thread = Thread(target=self._serve, name="oc-box-factory-owner")
        self._thread.start()
        if not self._ready.wait(8) or self._exited.is_set():
            self.close()
            raise self.box.BoxError("Factory could not start for this workspace owner.")

    def _serve(self):
        try:
            factory_service.serve(
                self.box, self.path, self.data, stop=self._stop, ready=self._ready
            )
        except Exception:
            # A startup refusal produces a fixed foreground message. An
            # unexpected worker exception must not print private diagnostics.
            pass
        finally:
            self._exited.set()
            self._ready.set()

    def open(self, session, terminal, *, deadline, cancelled):
        open_menu(
            self.box,
            self.path,
            self.data,
            self.owner,
            session,
            terminal,
            deadline=deadline,
            cancelled=cancelled,
        )

    def close(self):
        if self._thread is not None:
            view = factory_client.snapshot(
                self.data["id"], state_root=self.box.state_root()
            )
            if view is not None and (
                any(
                    isinstance(row, dict) and row.get("state") in _UNFINISHED
                    for row in view["runs"]
                )
                or self._orchestrating(view)
            ):
                print(
                    "oc-box: Stopping Factory. Unfinished runs are interrupted and "
                    "unapproved patches are discarded.",
                    flush=True,
                )
            self._stop.set()
            if self._thread.ident is not None:
                self._thread.join()
            self._thread = None
        elif self._joined:
            self._joined = False
            self._release_orchestrator()

    def _orchestrator(self, action, *, generation=None):
        return factory_client.orch(
            self.data["id"],
            action,
            state_root=self.box.state_root(),
            generation=generation,
        )

    def _orchestrating(self, view):
        """Whether agents of this window's own coordinator would be cut off."""
        if "orchestrate" not in view.get("capabilities", ()):
            return False
        try:
            runs = self._orchestrator("orch_snapshot")["runs"]
        except factory_client.FactoryError:
            return False
        return any(
            row["state"] not in (*factory_orch_protocol.FINISHED_STATES, "ready")
            for row in runs
        )

    def _release_orchestrator(self):
        """Ask an idle background coordinator to exit; it refuses with open runs."""
        try:
            view = self._orchestrator("orch_snapshot")
            self._orchestrator("orch_shutdown", generation=view["generation"])
        except factory_client.FactoryError as error:
            if error.code == "not-stoppable":
                print(
                    "oc-box: Factory has unfinished runs and keeps running in the "
                    "background. Follow them with /factory or oc-box manage.",
                    flush=True,
                )


def open_menu(box, path, data, owner, session, terminal, *, deadline, cancelled):
    """Treat a native menu request as advisory; admit work only from host input."""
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
            view = factory_client.snapshot(workspace_id, state_root=state_root)
            if view is None:
                raise factory_client.FactoryError("unavailable")
            if "orchestrate" in view.get("capabilities", ()):
                if __package__:
                    from . import factory_terminal_orch
                else:
                    import factory_terminal_orch
                if (
                    factory_terminal_orch.menu(
                        box,
                        path,
                        data,
                        show=show,
                        ask=ask,
                        checked=lambda: verified(attached),
                        pick_models=_pick_models,
                    )
                    != factory_terminal_orch.WORKFLOWS
                ):
                    return
                view = factory_client.snapshot(workspace_id, state_root=state_root)
                if view is None:
                    raise factory_client.FactoryError("unavailable")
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
                    latest = factory_client.snapshot(
                        workspace_id, state_root=state_root
                    )
                    if latest is None or latest["generation"] != generation:
                        raise factory_client.FactoryError("unavailable")
                    _show_run(latest, run_id, show)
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
                latest = factory_client.snapshot(workspace_id, state_root=state_root)
                if latest is None or latest["generation"] != generation:
                    raise factory_client.FactoryError("unavailable")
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
