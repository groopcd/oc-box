"""Scoped hits for the original Studio document's approved panel navigation."""

from enum import Enum

from . import stock_window as ax


NAV = ax.MarkupStep("nav", frozenset({"landmark"}), ("id", "studio-approved-panels"))
_CATEGORY = "stock-approved-panel-hit-unverified"


class Panel(Enum):
    STATUS = ("open-status", "Status")
    SESSIONS = ("open-sessions", "Sessions")
    LOGS = ("open-logs", "Logs")
    STORAGE = ("open-storage", "Storage")
    BACKUPS = ("open-backups", "Backup/Restore")
    TERMINALS = ("open-terminals", "Terminals")


def hit(binding, target, deadline, *, panel, previous):
    """Require the exact approved first-party button at the reviewed point."""
    ax._require(type(panel) is Panel, _CATEGORY)
    document = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        tree = ax._TurnTree(read, document)
        path = tree.path(document, (ax._MAIN, NAV))
        nav = path[-1]
        ax._require(read.name(nav) == "Approved workspace panels", _CATEGORY)
        buttons = [
            node
            for node, role in tree.children(nav)
            if role == "push button"
            and read.markup(node) == {"tag": "button"}
            and read.name(node) == panel.value[1]
        ]
        ax._require(len(buttons) == 1, _CATEGORY)
        (button,) = buttons
        path = (*path, button)
        ax._require(
            ax._shown(read, button)
            and ax._has(read.state(button), ax._ENABLED, ax._SENSITIVE)
            and read.at_point(document, (target.root_x, target.root_y)) == button
            and (previous is None or path == previous),
            _CATEGORY,
        )
    return path
