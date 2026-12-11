"""Exact first-party Terminal attachment proposal hit on the paired root."""

from . import stock_window as ax
from .xorg_click_supervisor import _TERMINAL_ATTACH_ROLE as ROLE


LABEL = "Request terminal attachment"
_CATEGORY = "stock-terminal-attachment-hit-unverified"
_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-terminal"))
_CARD = ax.MarkupStep("section", ax._STRUCTURE, ("class", "workspace-manager-card"))
_TOOLBAR = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-toolbar"))
_IDLE = "No terminal attachment requested."
_PENDING = "Requesting independent approval on the host. This page cannot approve it."


def hit(binding, target, deadline, *, original_url, enabled, previous=None):
    """Measure the same button and root before and just after Xorg delivery."""
    ax._require(type(original_url) is str and type(enabled) is bool, _CATEGORY)
    document = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        tree = ax._TurnTree(read, document)
        root = ax._studio_view_path(tree, document, original_url)
        mount, card, toolbar = tree.path(root[1], (_MOUNT, _CARD, _TOOLBAR))[1:]
        buttons = [
            node
            for node, role in tree.children(toolbar)
            if role == "push button"
            and read.markup(node) == {"tag": "button", "class": "workspace-action"}
            and ax._shown(read, node)
            and read.name(node) == LABEL
        ]
        ax._require(len(buttons) == 1, _CATEGORY)
        (button,) = buttons
        state = read.state(button)
        accepting = ax._has(state, ax._ENABLED, ax._SENSITIVE)
        spent = not any(ax._has(state, bit) for bit in (ax._ENABLED, ax._SENSITIVE))
        ax._require(accepting or (not enabled and spent), _CATEGORY)
        expected = _IDLE if accepting else _PENDING
        notices = []
        for node, role in tree.children(card):
            if (
                role == "status bar"
                and read.markup(node) == {"tag": "p"}
                and ax._shown(read, node)
                and tree.has_body(node)
                and tree.body((node,), expected)[1] is not None
            ):
                notices.append(node)
        ax._require(len(notices) == 1, _CATEGORY)
        path = (root, mount, card, toolbar, button, notices[0])
        ax._require(
            read.at_point(document, (target.root_x, target.root_y)) == button
            and (previous is None or previous == path),
            _CATEGORY,
        )
    return path
