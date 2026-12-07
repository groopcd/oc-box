"""Passive readback of one archive result in the original Studio document.

Arm after the browser displays the result wait and before host approval.
Neither accessibility readback proves what the writer did or that the
receiver's worker and sockets retired. Those checks belong to the separate
installed foreground result and exact child lifecycle.
"""

from time import monotonic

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
_CARD = ax.MarkupStep("section", ax._STRUCTURE, ("class", "workspace-manager-card"))
_STATUS = ax.MarkupStep("p", frozenset({"status bar"}))


def _require(ok):
    ax._require(ok, "stock-archive-result-unverified")


class ArchiveResultWitness:
    """Keep the original visible operation card, without retaining its text."""

    def __init__(self, tab, operation, *, deadline):
        _require(
            type(tab) is ax._ExistingTab
            and tab._manager is not None
            and tab._manager._child is not None
            and type(operation) is str
            and operation in _LABELS
            and type(deadline) in (float, int)
            and monotonic() < deadline < float("inf")
        )
        self._tab, self._binding = tab, tab._manager
        self._label = _LABELS[operation]
        self._deadline = deadline
        self._spent = False
        mount = (
            "studio-session-backup-result"
            if operation == "session-backup"
            else "studio-workspace-actions"
        )
        self._steps = (
            ax._MAIN,
            ax.MarkupStep("div", ax._STRUCTURE, ("id", mount)),
            _CARD,
            _STATUS,
        )
        self._status_path = self._observe(_WAITING)

    def _observe(self, copy):
        binding = self._binding
        document = binding._anchors.document
        expected = f"{self._label}: {copy}"

        def sample():
            _require(self._tab._manager is binding)
            with binding._observation(deadline=self._deadline) as read:
                tree = ax._TurnTree(read, document)
                path = tree.path(document, self._steps)
                body, digest = tree.body(path, expected)
                _require(digest is not None and self._tab._manager is binding)
                return body

        first = sample()
        _require(first == sample())
        return first[:-1]

    def observe_completed(self):
        """Check the same original status node once after the writer result."""
        _require(not self._spent)
        self._spent = True
        _require(self._observe(_COMPLETED) == self._status_path)
        return True
