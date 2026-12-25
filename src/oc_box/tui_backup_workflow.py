"""Optional dashboard backup presentation, with private non-Input secret editing."""

from dataclasses import asdict
import json
import signal
import time

from rich.text import Text
from textual import constants, events, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Input, ProgressBar, Static

if __package__:
    from . import secret_prompt, tui_operation_io
    from .status_report import byte_size
    from .tui_notifications import CORE_DUMP_POLICY_MESSAGE, failure_notice
else:
    import secret_prompt
    import tui_operation_io
    from status_report import byte_size
    from tui_notifications import CORE_DUMP_POLICY_MESSAGE, failure_notice


def private_ui_allowed(app):
    """Textual logs input events before widget handlers in developer modes."""
    if (
        constants.LOG_FILE
        or constants.DEBUG
        or getattr(app, "devtools", None) is not None
    ):
        raise tui_operation_io.OperationIOError()
    tui_operation_io.protect_private_input()


class SecretEditor(Widget, can_focus=True):
    """Only masks render; no Input.value, reactive secret, selection or messages."""

    PRIVATE_INPUT = True
    ALLOW_SELECT = False
    DEFAULT_CSS = "SecretEditor { height: 3; border: round $accent; padding: 0 1; }"

    def __init__(self):
        tui_operation_io.disable_core_dumps()
        super().__init__(id="private-secret-editor")
        self._private_editor = secret_prompt.Editor(1024, False)

    def render(self):
        editor = self._private_editor
        # Never pass actual characters to Rich/Textual rendering, even transiently.
        return Text(
            "*" * min(len(editor.chars), max(1, self.size.width - 18))
            + f"  [{len(editor.chars)} chars]"
        )

    def get_selection(self, selection):
        return "", "\n"

    def clear_private(self):
        self._private_editor.erase(0, len(self._private_editor.chars))
        self.refresh()

    def on_key(self, event: events.Key):
        event.stop()
        event.prevent_default()
        try:
            self._private_key(event)
        except Exception:
            self._refuse_input()

    def _private_key(self, event):
        if self.screen._submitted or not self.has_focus:
            return
        if event.key == "enter":
            self.screen.submit()
            return
        if event.key in {"escape", "ctrl+c", "ctrl+d"}:
            self.screen.cancel()
            return
        keys = {
            "left": "left",
            "right": "right",
            "home": "home",
            "end": "end",
            "backspace": "backspace",
            "delete": "delete",
            "ctrl+u": "clear",
            "ctrl+w": "word",
            "ctrl+k": "tail",
            "ctrl+a": "home",
            "ctrl+e": "end",
        }
        if event.key in keys:
            self._private_editor.key(keys[event.key])
        elif event.is_printable and event.character:
            self._private_editor.insert(event.character)
        self._changed()

    def on_paste(self, event: events.Paste):
        event.stop()
        event.prevent_default()
        try:
            if self.screen._submitted or not self.has_focus:
                return
            # Explicit terminal paste, never the app clipboard cache.
            self._private_editor.insert(event.text)
            self._changed()
        except Exception:
            self._refuse_input()

    def _refuse_input(self):
        # Never let a framework traceback render event or editor locals.
        self._private_editor.erase(0, len(self._private_editor.chars))
        try:
            self.screen.cancel()
        except Exception:
            pass

    def _changed(self):
        self.refresh()
        self.screen.update_input_status(self)

    def on_unmount(self):
        self.clear_private()


class _PrivateOperationModal(ModalScreen):
    PRIVATE_MOUSE_ACTIONS = True

    def on_screen_suspend(self):
        # A release after a modal round trip is not a fresh click.
        self.app._disarm_pending_click(self)


class PrivateSecretScreen(_PrivateOperationModal):
    PRIVATE_INPUT = True
    ALLOW_SELECT = False
    BINDINGS = [
        Binding("enter", "submit_focused_secret", show=False, priority=True),
        Binding("escape,ctrl+c", "cancel_private_input", show=False, priority=True),
    ]
    CSS = """
    PrivateSecretScreen { align: center middle; }
    PrivateSecretScreen > Vertical { width: 72; max-width: 95%; height: auto;
      padding: 1 2; border: round $accent; background: $surface; }
    PrivateSecretScreen SecretEditor { border: round $accent; background: $background; }
    PrivateSecretScreen Static { height: auto; margin-bottom: 1; }
    PrivateSecretScreen Horizontal { height: 3; margin-top: 1; }
    """

    def __init__(self, transport, event, *, on_policy_refusal=None):
        tui_operation_io.disable_core_dumps()
        super().__init__()
        self.transport, self.prompt_id = transport, event["id"]
        self.purpose = event["purpose"]
        self._submitted = False
        self._on_policy_refusal = on_policy_refusal

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(
                {
                    "backup-new": "Step 1 of 2: Choose a backup password (host creation policy applies).",
                    "backup-confirm": "Step 2 of 2: Enter the same backup password again.",
                    "backup-unlock": "Enter this archive's backup password.",
                }[self.purpose],
                markup=False,
            )
            yield Static(
                "Input is masked and cannot be copied or revealed. Keep your password: "
                "it is not saved and cannot be recovered. Terminal recordings can observe input.",
                markup=False,
            )
            yield SecretEditor()
            yield Static(
                "Type the password to enable Submit password.",
                id="private-secret-status",
                markup=False,
            )
            with Horizontal():
                yield Button("Cancel operation", id="private-secret-cancel")
                yield Button(
                    "Submit password",
                    id="private-secret-submit",
                    variant="primary",
                    disabled=True,
                )

    def on_mount(self):
        try:
            private_ui_allowed(self.app)
        except Exception as error:
            self.query_one(SecretEditor).disabled = True
            core_refusal = isinstance(error, tui_operation_io.CoreDumpPolicyError)
            if core_refusal and self._on_policy_refusal is not None:
                self._on_policy_refusal()
            self.transport.cancel()
            self.query_one("#private-secret-status", Static).update(
                CORE_DUMP_POLICY_MESSAGE
                if core_refusal
                else "Private input requires dashboard debug, developer tools, and event logging disabled. Cancelling…"
            )
            return
        for widget in self.walk_children():
            widget.ALLOW_SELECT = False
        if self.purpose == "backup-confirm":
            # A fresh confirmation requires a deliberate focus gesture. Neither
            # queued first-password keys nor repeated Enter can prefill/submit it.
            self.query_one("#private-secret-cancel", Button).focus()
            self.query_one("#private-secret-status", Static).update(
                "Click the password box or Shift+Tab to begin confirmation; queued input is ignored."
            )
        else:
            self.query_one(SecretEditor).focus()

    def action_submit_focused_secret(self):
        if isinstance(self.app.focused, SecretEditor):
            self.submit()

    def action_cancel_private_input(self):
        self.cancel()

    def on_paste(self, event: events.Paste):
        if not isinstance(self.app.focused, SecretEditor):
            event.stop()
            event.prevent_default()

    def update_input_status(self, editor):
        if self._submitted or editor.disabled:
            return
        private = editor._private_editor
        ready = bool(private.chars) and not private.notice
        self.query_one("#private-secret-submit", Button).disabled = not ready
        self.query_one("#private-secret-status", Static).update(
            private.notice
            or (
                "Ready. Click Submit password or press Enter in the password box."
                if ready
                else "Type the password to enable Submit password."
            )
        )

    def submit(self):
        if self._submitted or not self.is_active:
            return
        editor = self.query_one(SecretEditor)
        private = editor._private_editor
        if editor.disabled or not private.chars or private.notice:
            self.update_input_status(editor)
            return
        content = bytearray("".join(private.chars).encode())
        editor.clear_private()
        self._submitted = True
        self.query_one("#private-secret-submit", Button).disabled = True
        try:
            self.transport.submit_secret(self.prompt_id, content)
            self.query_one("#private-secret-status", Static).update(
                "Password submitted. Waiting for the backup operation…"
            )
        except tui_operation_io.CoreDumpPolicyError:
            if self._on_policy_refusal is not None:
                self._on_policy_refusal()
            self.query_one("#private-secret-status", Static).update(
                CORE_DUMP_POLICY_MESSAGE
            )
        except Exception:
            self.query_one("#private-secret-status", Static).update(
                "Private input could not be submitted. Waiting for cancellation cleanup…"
            )
            self.transport.cancel()
        finally:
            content[:] = b"\0" * len(content)
            content.clear()

    def cancel(self):
        if not self.is_active:
            return
        self.query_one(SecretEditor).clear_private()
        accepted = self.transport.cancel()
        self.query_one("#private-secret-status", Static).update(
            "Completion already verified; waiting for the result display…"
            if accepted is False
            else "Cancellation requested; waiting for operation cleanup…"
        )
        self.query_one("#private-secret-submit", Button).disabled = True
        self._submitted = True

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "private-secret-submit":
            self.submit()
        elif event.button.id == "private-secret-cancel":
            self.cancel()

    def on_unmount(self):
        for editor in self.query(SecretEditor):
            editor.clear_private()


def _standalone_summary(metadata, *, restoring=False):
    if not isinstance(metadata, dict) or metadata.get("standalone") is not True:
        return None
    version = metadata.get("opencode_version")
    has_version = (
        isinstance(version, str)
        and tui_operation_io._OPENCODE_VERSION.fullmatch(version) is not None
    )
    mode = (
        f"Mode: standalone (OpenCode {version})" if has_version else "Mode: standalone"
    )
    if restoring and metadata.get("kind") == "portable" and has_version:
        note = (
            "No host OpenCode installation is required on restore. "
            f"First start will install pinned OpenCode {version} inside the container; "
            "configuration, auth, and history stay container-local."
        )
    else:
        note = (
            "No host OpenCode installation is required on restore. "
            "OpenCode, configuration, auth, and history stay container-local."
        )
    return f"{mode}\n{note}"


class MetadataReview(_PrivateOperationModal):
    BINDINGS = [
        Binding("enter", "ignore_enter", show=False, priority=True),
        Binding("space", "press_focused_review", show=False, priority=True),
    ]
    CSS = """
    MetadataReview { align: center middle; }
    MetadataReview > Vertical { width: 86; max-width: 95%; height: 85%;
      padding: 1 2; border: round $warning; background: $surface; }
    MetadataReview VerticalScroll { height: 1fr; }
    MetadataReview #metadata-standalone-summary { height: auto;
      color: $accent; margin-bottom: 1; }
    MetadataReview Horizontal { height: 3; }
    """

    def __init__(self, metadata):
        super().__init__()
        self.metadata = metadata
        self._native_confirmation = metadata.get("restore_opencode") is True
        self._asks_credentials = "credential_mode" in metadata
        self.keeps_credentials = False
        self._decision_sent = False

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(
                "Review authenticated archive metadata before restoring.", markup=False
            )
            with VerticalScroll():
                standalone = _standalone_summary(self.metadata, restoring=True)
                if standalone is not None:
                    yield Static(
                        standalone,
                        id="metadata-standalone-summary",
                        markup=False,
                    )
                yield Static(
                    json.dumps(self.metadata, indent=2, ensure_ascii=True), markup=False
                )
                yield Static(
                    "Restore uses fresh IDs and never overwrites existing data or starts a workspace. "
                    "Archived device/Podman privileges are not activated. Native session activity "
                    "checks are process-local and cannot exclude other services.",
                    markup=False,
                )
                if self.metadata.get("format") == "workspace":
                    yield Static(
                        "The restored workspace gets no host variables, vault entries "
                        "or saved logins until you choose with 'oc-box credentials'.",
                        markup=False,
                    )
                if self.metadata.get("restore_host"):
                    yield Static(
                        "Host settings and the encrypted vault can change future forwarding, "
                        "updates, and journal mirroring. Existing host files are never replaced.",
                        markup=False,
                    )
                if self._native_confirmation:
                    yield Static(
                        "Native OpenCode settings, plugins, and saved credentials may be installed. "
                        "The next launch can execute restored code or use restored permissions "
                        "and credentials. Proceed only if you trust this archive.",
                        markup=False,
                    )
            if self._native_confirmation:
                yield Static(
                    "Type restore-opencode to confirm native restoration.", markup=False
                )
                yield Input(id="metadata-opencode-confirmation", max_length=32)
            if self._asks_credentials:
                yield Static(
                    "Type keep-credentials to give this archive's container the "
                    "credentials listed above"
                    + (
                        "."
                        if self.metadata.get("standalone")
                        else ", your saved OpenCode logins and any secrets in its config."
                    ),
                    markup=False,
                )
                yield Input(id="metadata-credential-confirmation", max_length=32)
            with Horizontal():
                yield Button("Cancel restore", id="metadata-cancel")
                yield Button(
                    "Restore reviewed data",
                    id="metadata-approve",
                    variant="primary",
                    disabled=self._native_confirmation,
                )

    def _confirmed(self):
        """Native restore needs its phrase; a half-typed one never passes."""
        if self._native_confirmation and (
            self.query_one("#metadata-opencode-confirmation", Input).value
            != "restore-opencode"
        ):
            return False
        return not self._asks_credentials or self.query_one(
            "#metadata-credential-confirmation", Input
        ).value in ("", "keep-credentials")

    def on_input_changed(self, event):
        if event.input.id in (
            "metadata-opencode-confirmation",
            "metadata-credential-confirmation",
        ):
            event.stop()
            self.query_one("#metadata-approve", Button).disabled = not self._confirmed()

    def on_button_pressed(self, event):
        if event.button.id in {"metadata-cancel", "metadata-approve"}:
            event.stop()
            # Textual may deliver a queued press after worker completion
            # dismissed this review. Dismiss always pops the current top screen.
            if self._decision_sent or not self.is_active:
                return
            if event.button.id == "metadata-approve" and not self._confirmed():
                return
            self.keeps_credentials = (
                event.button.id == "metadata-approve"
                and self._asks_credentials
                and self.query_one("#metadata-credential-confirmation", Input).value
                == "keep-credentials"
            )
            self._decision_sent = True
            self.dismiss(event.button.id == "metadata-approve")

    def action_cancel_private_input(self):
        if self.is_mounted and self.is_active and not self._decision_sent:
            self._decision_sent = True
            self.dismiss(False)

    def on_mount(self):
        self.query_one("#metadata-cancel", Button).focus()

    def on_key(self, event: events.Key):
        # A queued/repeated password Enter can never approve the NEXT review.
        # Restore approval is an explicit click or Space on the focused button.
        if event.key == "enter":
            event.stop()
            event.prevent_default()

    def action_ignore_enter(self):
        pass

    def action_press_focused_review(self):
        button = self.app.focused
        if isinstance(button, Button) and button.id in {
            "metadata-cancel",
            "metadata-approve",
        }:
            button.press()


class BackupWorkflow(_PrivateOperationModal):
    BINDINGS = [Binding("ctrl+c", "cancel_operation", show=False, priority=True)]
    CSS = """
    BackupWorkflow { align: center middle; }
    BackupWorkflow > Vertical { width: 88; max-width: 95%; height: 85%;
      padding: 1 2; border: round $warning; background: $surface; }
    BackupWorkflow #backup-operation-stage { height: auto;
      color: $warning; text-style: bold; margin-bottom: 1; }
    BackupWorkflow #backup-operation-measured { height: auto; }
    BackupWorkflow #backup-operation-elapsed { height: auto; color: $text-muted; }
    BackupWorkflow #backup-operation-progress { width: 1fr; margin: 1 0; }
    BackupWorkflow #backup-operation-progress Bar { width: 1fr; }
    BackupWorkflow #backup-operation-progress .bar--indeterminate { color: $warning; }
    BackupWorkflow #backup-operation-results { height: 1fr; min-height: 3;
      border-top: solid $primary; padding-top: 1; }
    BackupWorkflow #backup-operation-summary { height: auto; }
    BackupWorkflow Horizontal { height: 3; margin-top: 1; }
    BackupWorkflow Horizontal Button { width: auto; min-width: 12; margin-right: 1; }
    BackupWorkflow #backup-operation-cancel { color: $warning; }
    """

    def __init__(self, runtime, request):
        super().__init__()
        self.transport = tui_operation_io.OperationProcess(runtime, request)
        self.result = None
        self.finished = False
        self._policy_refused = False
        self.started = time.monotonic()
        self._details = []
        self._measured = request.get("action") == "workspace-backup"
        self._meter_stage = None
        self._restores_workspace = (
            request.get("action") == "workspace-restore"
            and request.get("destination") is not None
        )

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(
                "Preparing private backup operation…",
                id="backup-operation-stage",
                markup=False,
            )
            yield Static(
                "0 seconds elapsed",
                id="backup-operation-elapsed",
                markup=False,
            )
            meter = Static("", id="backup-operation-measured", markup=False)
            meter.display = False
            yield meter
            yield ProgressBar(
                total=None,
                show_eta=False,
                show_percentage=False,
                id="backup-operation-progress",
            )
            with VerticalScroll(id="backup-operation-results"):
                yield Static(
                    "Cancellation waits for cleanup. A backup can leave its source container stopped. "
                    "No automatic retry, workspace start, or session connection will run.",
                    id="backup-operation-summary",
                    markup=False,
                )
            with Horizontal():
                yield Button("Cancel operation", id="backup-operation-cancel")
                yield Button("Close", id="backup-operation-close", disabled=True)

    def on_mount(self):
        self.app._private_interaction = True
        self._previous_interrupt = signal.getsignal(signal.SIGINT)
        self._interrupt_handler = lambda *_: self.transport.cancel()
        signal.signal(signal.SIGINT, self._interrupt_handler)
        self._clock = self.set_interval(0.5, self._tick)
        self._run()

    def _tick(self):
        if self.transport._cancelled and not self.finished:
            self.query_one("#backup-operation-cancel", Button).disabled = True
            self.query_one("#backup-operation-measured", Static).display = False
            self.query_one("#backup-operation-stage", Static).update(
                "Cancellation requested; waiting for operation cleanup…"
            )
        self.query_one("#backup-operation-elapsed", Static).update(
            f"{int(time.monotonic() - self.started)} seconds elapsed"
        )

    @work(thread=True, group="backup-operation", exit_on_error=False)
    def _run(self):
        result = None
        try:
            self.transport.start()
            result = self.transport.run(self._from_worker)
        except tui_operation_io.CoreDumpPolicyError as error:
            # Local refusal before the worker was started, not a child
            # acknowledgement or an uncertain change to the user's data.
            result = {"code": 1, "notice": asdict(failure_notice("mutation", error))}
        except Exception:
            pass  # fixed failure only; never render/log exception or private locals
        finally:
            if self.app.is_running:
                self.app.call_from_thread(self._finished, result)

    def _from_worker(self, event):
        if not self.app.is_running:
            self.transport.cancel()
            return
        self.app.call_from_thread(self._apply, event)

    def _record_policy_refusal(self):
        self._policy_refused = True

    def _apply(self, event):
        kind = event["kind"]
        if kind == "stage":
            self._meter_stage = event["stage"]
            if not self.finished and not self.transport._cancelled:
                self.query_one("#backup-operation-stage", Static).update(
                    tui_operation_io.STAGE_LABELS[self._meter_stage]
                )
                meter = self.query_one("#backup-operation-measured", Static)
                meter.display = (
                    self._measured
                    and self._meter_stage in tui_operation_io.PROGRESS_LABELS
                )
                if meter.display:
                    meter.update("Waiting for the first byte count…")
        elif kind == "progress":
            label = tui_operation_io.PROGRESS_LABELS.get(self._meter_stage)
            if (
                label
                and self._measured
                and not self.finished
                and not self.transport._cancelled
            ):
                count = event["bytes"]
                size = byte_size(count)
                if count >= 1024:
                    size += f" ({count:,} bytes)"
                self.query_one("#backup-operation-measured", Static).update(
                    f"{label}: {size}"
                )
        elif kind == "prompt":
            try:
                tui_operation_io.protect_private_input()
            except tui_operation_io.CoreDumpPolicyError:
                self._record_policy_refusal()
                self.transport.cancel()
                return
            self.app.push_screen(
                PrivateSecretScreen(
                    self.transport, event, on_policy_refusal=self._record_policy_refusal
                )
            )
        elif kind == "prompt-closed":
            screen = self.app.screen
            if (
                isinstance(screen, PrivateSecretScreen)
                and screen.transport is self.transport
            ):
                screen.dismiss()
        elif kind == "review":
            review = MetadataReview(event["metadata"])

            def finish(approved):
                try:
                    self.transport.approve(
                        event["id"],
                        approved is True,
                        keep_credentials=review.keeps_credentials,
                    )
                except Exception:
                    self.transport.cancel()

            self.app.push_screen(review, finish)
        elif kind in {"inspection", "recovery"}:
            value = (
                event["metadata"]
                if kind == "inspection"
                else {
                    "observed_ids": event["created_ids"],
                    "attempted_ids": event["attempted_ids"],
                    "automatic_rollback": False,
                }
            )
            rendered = json.dumps(value, indent=2, ensure_ascii=True)
            if kind == "inspection":
                standalone = _standalone_summary(value, restoring=False)
                if standalone is not None:
                    rendered = f"{standalone}\n\n{rendered}"
            self._details.append(rendered)
            self.query_one("#backup-operation-summary", Static).update(
                "\n\n".join(self._details)
            )

    def _finished(self, result):
        if (
            isinstance(self.app.screen, PrivateSecretScreen)
            and self.app.screen.transport is self.transport
        ):
            self.app.screen.dismiss()
        elif isinstance(self.app.screen, MetadataReview):
            # Child may finish/cancel while its nonsecret review was displayed.
            self.app.screen.dismiss(None)
        self.result, self.finished = result, True
        self._restore_interrupt()
        self.app._private_interaction = False
        self._clock.stop()
        self.query_one("#backup-operation-progress", ProgressBar).display = False
        self.query_one("#backup-operation-measured", Static).display = False
        self.query_one("#backup-operation-cancel", Button).disabled = True
        self.query_one("#backup-operation-close", Button).disabled = False
        if result is None:
            status = "Operation outcome unverified. Inspect the explicit target before any retry."
        elif result["code"] == 0:
            status = "Operation completed and acknowledged."
            if self._restores_workspace:
                status += " The restored workspace remains stopped."
        else:
            notice = result.get("notice")
            status = (
                (notice["title"] + ": " + notice["message"])
                if notice
                else "Operation did not complete."
            )
        if self._policy_refused and CORE_DUMP_POLICY_MESSAGE not in status:
            status += " " + CORE_DUMP_POLICY_MESSAGE
        self.query_one("#backup-operation-stage", Static).update(status)
        self.query_one("#backup-operation-close", Button).focus()

    def on_button_pressed(self, event):
        action = event.button.id
        if action not in {
            "backup-operation-cancel",
            "backup-operation-close",
        }:
            return
        event.stop()
        if not self.is_active:
            return
        if action == "backup-operation-cancel":
            self.action_cancel_operation()
        elif self.finished:
            self.dismiss(self.result)

    def action_cancel_operation(self):
        if not self.finished:
            accepted = self.transport.cancel()
            self.query_one("#backup-operation-cancel", Button).disabled = True
            self.query_one("#backup-operation-measured", Static).display = False
            self.query_one("#backup-operation-stage", Static).update(
                "Completion already verified; waiting for the result display…"
                if accepted is False
                else "Cancellation requested; waiting for cleanup…"
            )

    def action_cancel_private_input(self):
        self.action_cancel_operation()

    def _restore_interrupt(self):
        handler = getattr(self, "_interrupt_handler", None)
        if handler is not None:
            if signal.getsignal(signal.SIGINT) is handler:
                signal.signal(signal.SIGINT, self._previous_interrupt)
            self._interrupt_handler = None

    def on_unmount(self):
        self._restore_interrupt()
        if not self.finished:
            self.transport.cancel()
