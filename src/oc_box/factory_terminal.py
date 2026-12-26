"""Factory's side of a workspace window: the coordinator's lifetime, and the
host's own terminal for the confirmation of an apply."""

import contextlib
import threading
from time import monotonic

if __package__:
    from . import factory_client, factory_orch_daemon
    from . import factory_orch_protocol as protocol
    from .terminal_ui import HostRequests
else:
    import factory_client
    import factory_orch_daemon
    import factory_orch_protocol as protocol
    from terminal_ui import HostRequests


_UNFINISHED = frozenset(("queued", "running", "awaiting_approval"))


class OwnerMenu:
    """What a window that offers /factory keeps on the host: the coordinator it
    comes to need and the confirmation an apply is asked through.

    The coordinator is a background process started only when Factory needs it,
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
        """Check the owner; nothing runs until Factory needs it."""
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
        if any(protocol.keeps_work(run) for run in rows):
            print(
                "oc-box: A Factory run whose checks failed keeps its work until you "
                "discard it. Its review notes and check output are kept only while "
                "the workspace runs.",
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

    def ask(text, *, paging=False):
        if ended():
            return None
        options = {"paging": True} if paging else {}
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


def _plain(text):
    """Make model and catalog text safe for the host terminal."""
    return "".join(
        char if char.isprintable() or char in "\n\t" else " " for char in text
    )
