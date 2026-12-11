"""Stock Sessions-table control for the exact synthetic backup root."""

from . import archive_session_scope as scope, stock_window as ax
from .archive_workspace_button import hit_session_backup as hit_request


_PANEL = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-status"))
_SECTION = ax.MarkupStep("section", ax._STRUCTURE)
_CARD = ax.MarkupStep(
    "div", ax._STRUCTURE, ("class", "workspace-manager-card"), may_flatten=True
)
_DIV = ax.MarkupStep("div", ax._STRUCTURE, may_flatten=True)
_SCROLL = ax.MarkupStep(
    "div",
    ax._STRUCTURE | {"scroll pane"},
    ("class", "workspace-manager-table-scroll"),
    may_flatten=True,
)
_TABLE = ax.MarkupStep("table", frozenset({"table"}))
_BODY = ax.MarkupStep("tbody", ax._STRUCTURE | {"table row group"}, may_flatten=True)
_CATEGORY = "stock-session-backup-selection-unverified"


def _require(condition):
    ax._require(condition, _CATEGORY)


def _cell(tree, cell, text):
    read = tree.read
    if read.name(cell) == text:
        return True
    return tree.body((cell,), text)[1] is not None


def hit_select(binding, target, deadline, *, enabled, previous):
    """Select one exact visible workspace row, never the Chat root or another tab."""
    document = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        tree = ax._TurnTree(read, document)
        card = tree.path(document, (ax._MAIN, _PANEL, _SECTION, _CARD))[-1]
        wrappers = [
            node
            for node, role in tree.children(card)
            if role in ax._STRUCTURE and read.markup(node) == {"tag": "div"}
        ]
        _require(len(wrappers) <= 1)
        parent = wrappers[0] if wrappers else card
        _require(ax._shown(read, parent))
        path = tree.path(parent, (_SECTION, _SCROLL, _TABLE, _BODY))
        table = next(node for node in reversed(path) if read.role(node) == "table")
        _require(read.name(table) == "Workspace sessions")
        rows = []
        for node, role in tree.children(path[-1]):
            if (
                role != "table row"
                or read.markup(node).get("tag") != "tr"
                or not ax._shown(read, node)
            ):
                continue
            cells = [
                cell
                for cell, role in tree.children(node)
                if role in ("table cell", "cell")
                and read.markup(cell).get("tag") == "td"
            ]
            if len(cells) < 6 or not _cell(tree, cells[1], scope.ROOT):
                continue
            _require(ax._shown(read, cells[1]) and _cell(tree, cells[0], scope.TITLE))
            review_cell = cells[6] if len(cells) >= 7 else cells[5]
            controls = [
                button
                for button, role in tree.children(review_cell)
                if role in ("push button", "button")
                and read.markup(button).get("tag") == "button"
                and read.name(button) == f"Select for backup {scope.ROOT}"
            ]
            _require(len(controls) == 1)
            rows.append((*path, node, cells[1], review_cell, controls[0]))
        _require(len(rows) == 1)
        (selected,) = rows
        button = selected[-1]
        _require(
            type(enabled) is bool
            and ax._shown(read, button)
            and read.at_point(document, (target.root_x, target.root_y)) == button
            and (previous is None or selected == previous)
            and (not enabled or ax._has(read.state(button), ax._ENABLED, ax._SENSITIVE))
        )
        return selected
