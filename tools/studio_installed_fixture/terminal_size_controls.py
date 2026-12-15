"""Read-only hit test for the dock's native HTML sizing disclosure."""

from . import stock_window as ax
from .xorg_click_supervisor import _TERMINAL_SIZE_ROLE as ROLE


LABEL = "Set exact size"
_CATEGORY = "stock-terminal-size-controls-unverified"
# Public AtspiStateType values, not HTML attributes or a widget value.
_EXPANDABLE, _EXPANDED = 9, 10
_DETAILS = ax.MarkupStep("details", ax._STRUCTURE)
_SUMMARY = ax.MarkupStep(
    "summary", frozenset({"push button", "toggle button", "summary"})
)
_TOOLBAR = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-toolbar"))
_RESIZE = ax.MarkupStep(
    "button", frozenset({"push button"}), ("class", "workspace-action")
)


def _sample(read, document, original_url, *, target=None):
    # Only the installed actor reads AX. The root broker imports the role
    # table and must not load the actor's installed package dependencies.
    from . import stock_terminal_window as window

    ax._require(type(original_url) is str, _CATEGORY)
    tree = ax._TurnTree(read, document)
    root = ax._studio_view_path(tree, document, original_url)
    panel, dock = window._manager_panel(read, document, phase="dock")
    details, summary = tree.path(panel[-1], (_DETAILS, _SUMMARY))[1:]
    state = read.state(summary)
    ax._require(
        read.name(summary) == LABEL
        and ax._has(state, ax._ENABLED, ax._SENSITIVE, _EXPANDABLE)
        and (
            target is None
            or read.at_point(document, (target.root_x, target.root_y)) == summary
        ),
        _CATEGORY,
    )
    expanded = ax._has(state, _EXPANDED)
    if expanded:
        resize = tree.path(details, (_TOOLBAR, _RESIZE))[-1]
        ax._require(
            read.name(resize) == "Resize local client"
            and ax._has(read.state(resize), ax._ENABLED, ax._SENSITIVE),
            _CATEGORY,
        )
    return (root, panel, dock, details, summary), expanded


def hit(binding, target, deadline, *, original_url, enabled, previous=None):
    """Require the exact collapsed summary before dispatch; never observe a value."""
    with binding._observation(deadline=deadline) as read:
        path, expanded = _sample(
            read, binding._anchors.document, original_url, target=target
        )
        ax._require(
            (not enabled or not expanded) and (previous is None or path == previous),
            _CATEGORY,
        )
        return path


def observe(witness, *, deadline):
    """Return stable dock/disclosure anchors and the expanded bit only."""

    def sample():
        with witness._binding._observation(deadline=deadline) as read:
            path, expanded = _sample(read, witness._anchors.document, witness._original)
            root, panel, dock, *_ = path
            ax._require(
                (root, panel, dock)
                == (witness._root_path, witness._panel, witness._dock_controls),
                _CATEGORY,
            )
            return path, expanded

    return witness._settled(("dock",), sample)
