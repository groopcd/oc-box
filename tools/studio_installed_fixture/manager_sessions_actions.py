"""Closed AX actions for the paired Sessions page, with no click fallback."""

import re

from . import session_tree_target as target_tree, stock_window as ax
from .xorg_click_supervisor import _SESSIONS_REFRESH_ROLE as REFRESH
from .xorg_click_supervisor import _SESSIONS_FAVORITE_ROLE as FAVORITE
from .xorg_click_supervisor import _SESSIONS_TREE_ROLE as INSPECT


REFRESH_LABEL = "Refresh sessions"
FAVORITE_LABEL = "Favorite"
INSPECT_LABEL = "Inspect tree"
_CATEGORY = "stock-sessions-view-unverified"
IDLE, PENDING, DONE = (
    "No snapshot requested.",
    "Reading workspace snapshot…",
    "Snapshot returned.",
)
_PRESSED = 20  # AT-SPI StateType.PRESSED.
_STRUCT = ax._STRUCTURE
_DIV = ax.MarkupStep("div", _STRUCT)
_SECTION = ax.MarkupStep("section", _STRUCT)
_ROOTS = (ax.MarkupStep("div", _STRUCT, ("id", "studio-status")), _SECTION)
_HEADER = ax.MarkupStep("header", _STRUCT, ("class", "workspace-manager-view-head"))
_CARD = ax.MarkupStep("div", _STRUCT, ("class", "workspace-manager-card"), True)
_BAR = ax.MarkupStep("div", _STRUCT, ("class", "workspace-manager-toolbar"))
_NOTICE = ax.MarkupStep("p", frozenset({"status bar"}))
_SCROLL = ax.MarkupStep(
    "div", _STRUCT | {"scroll pane"}, ("class", "workspace-manager-table-scroll"), True
)
_TABLE = ax.MarkupStep(
    "table", frozenset({"table"}), ("class", "workspace-manager-table")
)
_FAVORITES = (
    "Favorites stay in this Studio document. Only verified rows on this page are shown."
)
TREE_PENDING = "Approve the read-only tree inspection on the host. Keep this page open."
TREE_COMPLETE = "The read-only tree was shown on the host. No change was made."
_ID = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_FIXTURE_ROOT = "ses_managed_guest_fixture"
_FIXTURE_TITLE = "Synthetic Studio browser fixture"


def require(ok):
    ax._require(ok, _CATEGORY)


def _visible_or_shown(read, node, *, allow_offscreen=False):
    if not allow_offscreen:
        return ax._shown(read, node)
    state = read.state(node)
    ax._require(not ax._has(state, ax._EDITABLE), "stock-transcript-editable-node")
    return ax._has(state, ax._VISIBLE)


def cell(tree, ref, *, allow_offscreen=False):
    read = tree.read
    require(_visible_or_shown(read, ref, allow_offscreen=allow_offscreen))
    leaves = tree.children(ref)
    if not leaves:
        name = read.name(ref)
        if not name and getattr(read, "_document_url_attribute", None) == "DocURL":
            return read.text(ref)
        return name
    require(len(leaves) == 1 and leaves[0][1] in ("static", "text"))
    ((leaf, _),) = leaves
    require(
        _visible_or_shown(read, leaf, allow_offscreen=allow_offscreen)
        and not tree.children(leaf)
    )
    return read.name(leaf)


def panel(tree, document, original):
    require(type(original) is str)
    view = ax._studio_view_path(tree, document, original)
    mount, root = tree.path(view[1], _ROOTS)[1:]
    header = tree.locate(root, _HEADER)
    heading = tree.path(
        root if header is None else header,
        (ax.MarkupStep("h2", frozenset({"heading"})),),
    )[-1]
    read = tree.read
    require(
        (header is None or ax._shown(read, header)) and read.name(heading) == "Sessions"
    )
    card = tree.locate(root, _CARD)
    if card is None:
        card = root
    else:
        require(ax._shown(read, card))
    bar = tree.path(card, (_BAR,))[-1]
    buttons = [
        node
        for node, role in tree.children(bar)
        if role == "push button"
        and read.markup(node) == {"tag": "button", "class": "workspace-action"}
        and ax._shown(read, node)
        and read.name(node) == REFRESH_LABEL
    ]
    require(len(buttons) == 1)
    notice = tree.path(card, (_NOTICE,))[-1]
    state = cell(tree, notice)
    require(state in (IDLE, PENDING, DONE))
    ready = (state != PENDING,) * 2
    require(
        tuple(
            ax._has(read.state(buttons[0]), bit) for bit in (ax._ENABLED, ax._SENSITIVE)
        )
        == ready
    )
    return (view, mount, card, heading, buttons[0], notice), state


def catalog(
    tree, card, chat, *, seed_title, inspect=False, allow_pending_disable=False
):
    read = tree.read
    wrappers = [
        node
        for node, role in tree.children(card)
        if role in _STRUCT and read.markup(node) == {"tag": "div"}
    ]
    require(len(wrappers) <= 1)
    parent = wrappers[0] if wrappers else card
    require(ax._shown(read, parent))
    section = tree.path(parent, (_SECTION,))[-1]
    table = tree.path(section, (_SCROLL, _TABLE))[-1]
    require(read.name(table) == "Workspace sessions")
    rows = []
    for node, role in tree.children(table):
        if role == "table row":
            rows.append(node)
        else:
            require(
                role in _STRUCT | {"table row group"}
                and read.markup(node).get("tag") in ("thead", "tbody")
            )
            children = tree.children(node)
            require(all(kind == "table row" for _, kind in children))
            rows.extend(ref for ref, _ in children)
    require(2 <= len(rows) <= 4)
    heads = tree.children(rows[0])
    require(all(role == "column header" for _, role in heads))
    labels = tuple(cell(tree, ref) for ref, _ in heads)
    require(
        labels[:5]
        == ("Title", "Session ID", "Type", "Archive status", "Parent in workspace")
        and labels[5:] in (("Favorites",), ("Review", "Favorites"))
    )
    values, favorite, inspection = {}, None, None
    for node in rows[1:]:
        columns = tree.children(node)
        require(ax._shown(read, node) and len(columns) == len(labels))
        require(all(role in ("table cell", "cell") for _, role in columns))
        title, ident, kind, archived, parent = record = tuple(
            cell(tree, ref) for ref, _ in columns[:5]
        )
        require(
            _ID.fullmatch(ident)
            and ident not in values
            and title.startswith("Synthetic ")
            and title == title.strip()
            and len(title.encode("utf-8")) <= 160
            and kind in ("Root", "Child")
            and archived in ("Archived", "Not archived")
            and (
                (kind == "Root" and parent == "—")
                or (kind == "Child" and _ID.fullmatch(parent))
            )
        )
        values[ident] = record
        # DOM appends the Favorites cell before the Review cell.
        buttons = [
            ref
            for ref, role in tree.children(columns[5][0])
            if role in ("push button", "toggle button", "button")
        ]
        require(len(buttons) == 1)
        (button,) = buttons
        require(
            ax._shown(read, button)
            and read.markup(button) == {"tag": "button"}
            and read.name(button) == f"Favorite: {title} ({ident})"
            and ax._has(read.state(button), ax._ENABLED, ax._SENSITIVE)
        )
        pressed = ax._has(read.state(button), _PRESSED)
        if ident == chat:
            require(
                (title, kind, archived, parent)
                == (seed_title, "Root", "Not archived", "—")
            )
            favorite = (node, button, pressed)
        else:
            require(not pressed)
        if inspect and ident == target_tree.ROOT:
            require(
                len(columns) == 7
                and record
                == (target_tree.TITLE, target_tree.ROOT, "Root", "Archived", "—")
                and ident != chat
            )
            review = columns[6][0]
            buttons = [
                ref
                for ref, role in tree.children(review)
                if role in ("push button", "button")
                and read.markup(ref) == {"tag": "button"}
                and ax._shown(read, ref)
                and read.name(ref) == f"{INSPECT_LABEL} {ident}"
            ]
            require(len(buttons) == 1)
            (control,) = buttons
            inspection = node, review, control
    require(favorite is not None)
    summaries = []
    count = len(values)
    copies = {
        f"Showing 1–{count} of {count} sessions in this snapshot. Refresh to see changes.",
        f"{count} of {count} sessions match on this page.",
        _FAVORITES,
    }
    for node, role in tree.children(section):
        if (
            role in ("paragraph", "status bar")
            and read.markup(node) == {"tag": "p"}
            and _visible_or_shown(read, node, allow_offscreen=True)
        ):
            if tree.has_body(node):
                summaries.append(cell(tree, node, allow_offscreen=True))
    extra = [text for text in summaries if text not in copies]
    require(sum(text in copies for text in summaries) == 3 and copies <= set(summaries))
    result = (
        (section, table, tuple(rows)),
        tuple(values[key] for key in sorted(values)),
        favorite,
    )
    if not inspect:
        require(not extra)
        return result
    child = values.get(target_tree.CHILD)
    require(
        inspection is not None
        and extra in ([], [TREE_PENDING], [TREE_COMPLETE])
        and set(values) == {chat, target_tree.ROOT, target_tree.CHILD}
        and child
        == (
            target_tree.TITLE + " child",
            target_tree.CHILD,
            "Child",
            "Archived",
            target_tree.ROOT,
        )
    )
    state = read.state(inspection[-1])
    enabled_pair = tuple(ax._has(state, bit) for bit in (ax._ENABLED, ax._SENSITIVE))
    require(
        enabled_pair == ((False, False) if extra else (True, True))
        or (
            allow_pending_disable
            and extra in ([], [TREE_PENDING])
            and enabled_pair in ((False, False), (True, True))
        )
    )
    return result, inspection, extra[0] if extra else None


def hit_refresh(binding, target, deadline, *, original_url, enabled, previous=None):
    require(type(enabled) is bool)
    with binding._observation(deadline=deadline) as read:
        document = binding._anchors.document
        path, state = panel(ax._TurnTree(read, document), document, original_url)
        require(
            (not enabled or state == IDLE)
            and read.at_point(document, (target.root_x, target.root_y)) == path[4]
            and (previous is None or path == previous)
        )
        return path


def hit_favorite(binding, target, deadline, *, original_url, enabled, previous=None):
    # The only allowed target is the scope-pinned synthetic Chat root, not a
    # row chosen by browser text or by a general-purpose selector.
    require(type(original_url) is str and type(enabled) is bool)
    chat = original_url.rsplit("/", 1)[-1]
    require(chat == _FIXTURE_ROOT)
    with binding._observation(deadline=deadline) as read:
        document = binding._anchors.document
        tree = ax._TurnTree(read, document)
        path, state = panel(tree, document, original_url)
        require(state == DONE)
        table, _, (row, button, pressed) = catalog(
            tree, path[2], chat, seed_title=_FIXTURE_TITLE
        )
        result = path, table, row, button
        require(
            (not enabled or not pressed)
            and read.at_point(document, (target.root_x, target.root_y)) == button
            and (previous is None or result == previous)
        )
        return result


def hit_inspect(binding, target, deadline, *, original_url, enabled, previous=None):
    """Trace only the exact archived fixture's Inspect tree proposal."""
    require(type(original_url) is str and type(enabled) is bool)
    require(original_url.rsplit("/", 1)[-1] == _FIXTURE_ROOT)
    with binding._observation(deadline=deadline) as read:
        document = binding._anchors.document
        tree = ax._TurnTree(read, document)
        path, state = panel(tree, document, original_url)
        require(state == DONE)
        base, inspection, notice = catalog(
            tree,
            path[2],
            _FIXTURE_ROOT,
            seed_title=_FIXTURE_TITLE,
            inspect=True,
            allow_pending_disable=not enabled,
        )
        result = path, base, inspection
        require(
            notice in ((None,) if enabled else (None, TREE_PENDING))
            and read.at_point(document, (target.root_x, target.root_y))
            == inspection[-1]
            and (previous is None or result == previous)
        )
        return result
