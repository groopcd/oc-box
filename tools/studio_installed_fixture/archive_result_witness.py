"""Passive readback of one archive result in the original Studio document.

Arm after the browser displays the result wait and before host approval.
Neither accessibility readback proves what the writer did or that the
receiver's worker and sockets retired. Those checks belong to the separate
installed foreground result and exact child lifecycle.
"""

from time import monotonic, sleep

from . import stock_window as ax


_LABELS = {
    "workspace-backup": "Back up workspace",
    "workspace-restore": "Restore workspace",
    "session-backup": "Back up sessions",
}
_WAITING = (
    "Request received. Check status for the host’s response. "
    "Waiting for the verified archive result."
)
_COMPLETED = "The host verified completion."
_NO_REQUEST = "No operation requested."
_BACKUP_REQUEST_PENDING = "Back up workspace: Sending request for local host review…"
_RESTORE_REQUEST_PENDING = "Restore workspace: Sending request for local host review…"
_REQUEST_PENDING = {
    "workspace-backup": _BACKUP_REQUEST_PENDING,
    "workspace-restore": _RESTORE_REQUEST_PENDING,
    "session-backup": "Back up sessions: Sending request for local host review…",
}
_CARD = ax.MarkupStep("section", ax._STRUCTURE, ("class", "workspace-manager-card"))
_STATUS = ax.MarkupStep("p", frozenset({"status bar"}))
_SESSION_MOUNT = "studio-session-backup-result"


def _require(ok):
    ax._require(ok, "stock-archive-result-unverified")


class ArchiveResultWitness:
    """Keep the original visible operation card, without retaining its text."""

    def __init__(self, tab, operation, *, deadline, settle_until=None):
        now = monotonic()
        _require(
            type(tab) is ax._ExistingTab
            and tab._manager is not None
            and tab._manager._child is not None
            and type(operation) is str
            and operation in _LABELS
            and type(deadline) in (float, int)
            and now < deadline < float("inf")
            and (
                settle_until is None
                or (
                    operation in _REQUEST_PENDING
                    and type(settle_until) in (float, int)
                    and now < settle_until <= min(deadline, now + 10)
                )
            )
        )
        self._tab, self._binding = tab, tab._manager
        self._label = _LABELS[operation]
        self._pending = _REQUEST_PENDING.get(operation)
        self._deadline = deadline
        self._spent = False
        mount = (
            _SESSION_MOUNT
            if operation == "session-backup"
            else "studio-workspace-actions"
        )
        self._steps = (
            ax._MAIN,
            ax.MarkupStep("div", ax._STRUCTURE, ("id", mount)),
            _CARD,
            _STATUS,
        )
        self._status_path = self._observe(_WAITING, settle_until=settle_until)

    def _observe(self, copy, *, settle_until=None):
        binding = self._binding
        document = binding._anchors.document
        expected = f"{self._label}: {copy}"
        deadline = self._deadline if settle_until is None else settle_until

        def sample():
            _require(self._tab._manager is binding)
            with binding._observation(deadline=deadline) as read:
                tree = ax._TurnTree(read, document)
                path = tree.path(document, self._steps)
                body, digest = tree.body(path, expected)
                _require(self._tab._manager is binding)
                if digest is not None:
                    return body, True
                _require(
                    settle_until is not None
                    and read.name(body[-1]) in (_NO_REQUEST, self._pending)
                )
                return body, False

        first, settled = sample()
        original = first[:-1]
        while not settled:
            _require(monotonic() < deadline)
            sleep(min(0.025, max(0, deadline - monotonic())))
            first, settled = sample()
            _require(first[:-1] == original)
        _require((first, True) == sample())
        return first[:-1]

    def observe_completed(self):
        """Check the same original status node once after the writer result."""
        _require(not self._spent)
        self._spent = True
        _require(self._observe(_COMPLETED) == self._status_path)
        return True
