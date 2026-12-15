"""Original-document hit tests for closed portable-workspace proposal clicks."""

from . import archive_result_witness as result, stock_window as ax


_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-workspace-actions"))
_SESSION_MOUNT = ax.MarkupStep("div", ax._STRUCTURE, ("id", result._SESSION_MOUNT))
_TOOLBAR = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-toolbar"))
_CATEGORY = "stock-workspace-archive-click-unverified"


def hit(binding, target, deadline, *, enabled, previous):
    """Sample the exact backup control before/after stock Xorg delivery."""
    return _hit(binding, target, deadline, enabled, previous, "workspace-backup")


def hit_restore(binding, target, deadline, *, enabled, previous):
    """Sample the distinct restore control before/after stock Xorg delivery."""
    return _hit(binding, target, deadline, enabled, previous, "workspace-restore")


def hit_session_backup(binding, target, deadline, *, enabled, previous):
    """Sample only the separate session-backup request card."""
    return _hit(
        binding,
        target,
        deadline,
        enabled,
        previous,
        "session-backup",
        mount=_SESSION_MOUNT,
    )


def _hit(binding, target, deadline, enabled, previous, operation, *, mount=_MOUNT):
    label = result._LABELS[operation]
    document = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        tree = ax._TurnTree(read, document)
        card = tree.path(document, (ax._MAIN, mount, result._CARD))
        status = tree.path(card[-1], (result._STATUS,))
        toolbar = tree.path(card[-1], (_TOOLBAR,))
        buttons = [
            node
            for node, role in tree.children(toolbar[-1])
            if role in ("push button", "button")
            and read.markup(node).get("tag") == "button"
            and read.name(node) == f"Request: {label}"
        ]
        ax._require(len(buttons) == 1, _CATEGORY)
        (button,) = buttons
        path = (*card, status[-1], *toolbar[1:], button)
        ax._require(
            type(enabled) is bool
            and ax._shown(read, button)
            and read.at_point(document, (target.root_x, target.root_y)) == button
            and (previous is None or path == previous),
            _CATEGORY,
        )
        if enabled:
            ax._require(
                ax._has(read.state(button), ax._ENABLED, ax._SENSITIVE)
                and tree.body(status, result._NO_REQUEST)[1] is not None,
                _CATEGORY,
            )
        else:
            ax._require(
                any(
                    tree.body(status, copy)[1] is not None
                    for copy in (
                        result._NO_REQUEST,
                        result._REQUEST_PENDING[operation],
                        f"{label}: {result._WAITING}",
                    )
                ),
                _CATEGORY,
            )
    return path
