"""Visible Original OpenCode pair from the literal stock 2.4.1 shape.

The installed fixture supplies the separately reviewed crop adapter. This
observer produces no absolute timeline ordinal, input authority or accepted
report row, and its stock-browser layout still needs live qualification.
"""

from dataclasses import dataclass
from functools import cache
from time import monotonic

from . import stock_window as ax


_UNVERIFIED = "stock-original-visible-pair-unverified"
_PARENT_LIMIT = 36
_ROW_LIMIT = 12
_SCREEN_LIMIT = 32767
_CROP_WIDTH = 512
_CROP_HEIGHT = 56

# route-C828EcrQ.js MC: vC -> Ju scroll view -> gC -> absolute row rail.
_TIMELINE = "relative w-full h-full min-w-0"
_SCROLL = "scroll-view relative min-w-0 w-full h-full"
_VIEWPORT = "scroll-view__viewport"
_RAIL = "absolute inset-y-0"
_SPACER = "absolute top-0 left-0 w-full"
_HEADER = "pointer-events-none absolute inset-x-0 top-0 z-30"
_TITLE = (
    "session-title-rename w-fit text-[13px] font-[530] leading-4 "
    "tracking-[-0.04px] text-v2-text-text-base"
)
# Default timeline only. J_ gives the assistant content row the additional
# pt-4; the experimental timeline does not. No native message IDs are used.
_ROW = "min-w-0 w-full max-w-full"
_CENTERED = " md:max-w-session md:mx-auto"
_TURN = "min-w-0 w-full relative"
_BODY = "w-full px-4 md:px-6"
_STATIC = frozenset({"static", "text"})
_REGION = ax._STRUCTURE | {"scroll pane"}

_WHITE = (255, 255, 255)
_SENT = (242, 242, 242)  # Default light theme, layer-02; layer-01 is pending.
# icon-CNRPQ4ZN.js copy paths. 16x16 viewBox displayed at 14x14 centered
# inside the 20x20 ghost-muted control. Values are SVG path endpoints.
_COPY_STROKES = (
    (9.5, 3.5, 9.5, 1.5),
    (9.5, 1.5, 1.5, 1.5),
    (1.5, 1.5, 1.5, 10.5),
    (1.5, 10.5, 4.5, 10.5),
    (6.5, 14.5, 6.5, 5.5),
    (6.5, 5.5, 14.5, 5.5),
    (14.5, 5.5, 14.5, 14.5),
    (14.5, 14.5, 6.5, 14.5),
)


@dataclass(frozen=True, repr=False, slots=True)
class VisiblePair:
    """Only deterministic v2 fields; not an acceptance record."""

    owner_tab_sha256: str
    root_sha256: str
    prompt_sha256: str
    reply_sha256: str


@dataclass(frozen=True, repr=False, slots=True)
class _Rect:
    x: int
    y: int
    width: int
    height: int

    @property
    def right(self):
        return self.x + self.width

    @property
    def bottom(self):
        return self.y + self.height

    def contains(self, inner, margin=0):
        return (
            self.x + margin <= inner.x < inner.right <= self.right - margin
            and self.y + margin <= inner.y < inner.bottom <= self.bottom - margin
        )

    def contains_point(self, point):
        x, y = point
        return self.x <= x < self.right and self.y <= y < self.bottom

    def crop(self):
        return self.x, self.y, self.width, self.height


class _ShapeRead:
    def __init__(self, read):
        # A parent path and its source shape share a few immutable readbacks
        # within a bracket. Construct anew on the other side of every crop.
        self.children = cache(read.children)
        self.role = cache(read.role)
        self.markup = cache(read.markup)
        self.state = cache(read.state)
        self.parent = read.parent
        self.at_point = read.at_point
        self.extents = read.extents
        self.name = read.name
        self.document_url = read.document_url


def _require(condition):
    ax._require(condition, _UNVERIFIED)


def _rect(read, node):
    rect = _Rect(*read.extents(node))
    _require(
        0 <= rect.x < rect.right <= _SCREEN_LIMIT
        and 0 <= rect.y < rect.bottom <= _SCREEN_LIMIT
    )
    return rect


def _path_to(tree, document, point):
    read = tree.read
    reverse = []
    node = read.at_point(document, point)
    while node != document:
        _require(
            node[0] == document[0]
            and node not in reverse
            and len(reverse) < _PARENT_LIMIT
        )
        reverse.append(node)
        node = read.parent(node)
    path = (document, *reversed(reverse))
    for parent, child in zip(path[:-1], path[1:], strict=True):
        _require(child in read.children(parent) and ax._shown(read, child))
    return path


def _markup(tree, node, tag, roles, classes=()):
    read = tree.read
    markup = read.markup(node)
    _require(
        read.role(node) in roles
        and markup.get("tag") == tag
        and markup.get("class", "") in (classes or ("",))
        and ax._shown(read, node)
    )
    return node


def _div(tree, node, *classes):
    return _markup(tree, node, "div", _REGION, classes)


def _children(tree, parent, count):
    children = tree.children(parent)
    _require(len(children) == count)
    return tuple(node for node, _ in children)


def _div_chain(tree, node, *classes):
    path = [node]
    for choices in classes:
        (child,) = _children(tree, path[-1], 1)
        path.append(_div(tree, child, *choices))
    return tuple(path)


def _one_with_unshown_tail(tree, parent, tag):
    children = tree.children(parent)
    _require(1 <= len(children) <= 2)
    if len(children) == 2:
        optional = children[1][0]
        # Hover-only CSS siblings (opacity: 0) remain SHOWING in Blink/Gecko
        # AT-SPI; visual non-occlusion is independently verified by pixel crops.
        _require(tree.read.markup(optional) == {"tag": tag})
    return children[0][0]


def _leaf(tree, parent, *, tail=None):
    if tail is None:
        (node,) = _children(tree, parent, 1)
    else:
        node = _one_with_unshown_tail(tree, parent, tail)
    read = tree.read
    _require(
        read.role(node) in _STATIC and ax._shown(read, node) and not tree.children(node)
    )
    return node


def _seed_path(tree, document, point, timeline):
    path = _path_to(tree, document, point)
    _require(timeline in path)
    read = tree.read
    start = path.index(timeline) + 1
    _require(len(path) > start)
    if read.markup(path[start]).get("class") == _HEADER:
        _div(tree, path[start], _HEADER)
        headings = [
            node
            for node in path[start + 1 :]
            if read.markup(node).get("class") == _TITLE
        ]
        _require(len(headings) == 1)
        heading = _markup(tree, headings[0], "h1", {"heading"}, (_TITLE,))
        (title_button,) = _children(tree, heading, 1)
        _markup(
            tree,
            title_button,
            "button",
            {"push button"},
            ("truncate hover:bg-v2-overlay-simple-overlay-hover",),
        )
        _require(path[-1] in (heading, title_button) or title_button in path)
        return path, heading, title_button
    # Blink AT-SPI GetAccessibleAtPoint does not honor z-30 over a later
    # full-bleed scroll-view sibling when header carries pointer-events-none.
    # Only when point lands on the timeline's scroll-view, resolve the exact
    # sibling _HEADER child of timeline and locate its single _TITLE heading.
    _div(tree, path[start], _SCROLL)
    headers = [
        node
        for node, _ in tree.children(timeline)
        if read.markup(node).get("class") == _HEADER
    ]
    _require(len(headers) == 1)
    header = _div(tree, headers[0], _HEADER)
    found = []
    stack = [(header, (header,))]
    visited = 0
    while stack:
        node, trail = stack.pop()
        visited += 1
        _require(visited <= 64)
        if read.markup(node).get("class") == _TITLE:
            found.append(trail)
            continue
        for child, _ in reversed(tree.children(node)):
            stack.append((child, (*trail, child)))
    _require(len(found) == 1)
    heading_trail = found[0]
    heading = _markup(tree, heading_trail[-1], "h1", {"heading"}, (_TITLE,))
    (title_button,) = _children(tree, heading, 1)
    _markup(
        tree,
        title_button,
        "button",
        {"push button"},
        ("truncate hover:bg-v2-overlay-simple-overlay-hover",),
    )
    return (*path[:start], *heading_trail, title_button), heading, title_button


def _row_part(tree, row, *, assistant):
    suffix = " pt-4" if assistant else ""
    _div(tree, row)
    (child,) = _children(tree, row, 1)
    child_cls = tree.read.markup(child).get("class", "")
    # Blink prunes attribute-free layout wrapper <div>s from the AX tree,
    # including mC's empty inner <div> and (on assistant rows lacking an id)
    # the outer _ROW box, exposing _TURN directly under row.
    if assistant and child_cls == _TURN:
        turn = _div(tree, child, _TURN)
        (lane,) = _children(tree, turn, 1)
        lane_cls = tree.read.markup(lane).get("class", "")
        _require(lane_cls == "")
        return True, (row, turn, _div(tree, lane))
    if child_cls == "":
        wrapper = _div(tree, child)
        (row_node,) = _children(tree, wrapper, 1)
    else:
        wrapper = row
        row_node = child
    row_box = _div(tree, row_node, _ROW + suffix, _ROW + _CENTERED + suffix)
    (turn_node,) = _children(tree, row_box, 1)
    turn = _div(tree, turn_node, _TURN)
    (lane_node,) = _children(tree, turn, 1)
    lane_cls = tree.read.markup(lane_node).get("class", "")
    if lane_cls == "":
        # Blink pruned _BODY and intermediate empty wrappers inside _TURN.
        return True, (row, wrapper, row_box, turn, _div(tree, lane_node))
    lane = _div(tree, lane_node, _BODY)
    (_, branch, part) = _div_chain(tree, lane, (), ())
    return False, (row, wrapper, row_box, turn, lane, branch, part)


def _bubble_leaf(tree, bubble):
    read = tree.read
    children = tree.children(bubble)
    _require(1 <= len(children) <= 2)
    if len(children) == 2:
        opt = children[1][0]
        opt_markup = read.markup(opt)
        _require(
            (opt_markup == {"tag": "span"} and read.role(opt) in (_REGION | _STATIC))
            or (
                opt_markup.get("tag") == "button"
                and opt_markup.get("class", "") == ""
                and read.role(opt) == "push button"
                and read.name(opt) == "More actions"
            )
        )
    node = children[0][0]
    spans = []
    # Yu (ru) -> Zu wraps user prompt text in up to two unclassed <span>s;
    # Zu's click listener forces an AX node in both Blink and Gecko.
    while len(spans) < 2 and read.markup(node) == {"tag": "span"}:
        _require(read.role(node) in (_REGION | _STATIC) and ax._shown(read, node))
        spans.append(node)
        (node,) = _children(tree, node, 1)
    _require(
        read.role(node) in _STATIC and ax._shown(read, node) and not tree.children(node)
    )
    return (*spans, node)


def _user(tree, row):
    pruned, path = _row_part(tree, row, assistant=False)
    if pruned:
        # Blink-pruned user row: lane holds [body_div, *hover_meta_leaves],
        # body_div -> bubble_div -> [text_span (-> leaf) | leaf, optional hover button].
        lane = path[-1]
        turn = path[-2]
        children = tree.children(lane)
        _require(1 <= len(children) <= 4)
        for node, _ in children[1:]:
            _require(tree.read.role(node) in _STATIC and not tree.children(node))
        body = _div(tree, children[0][0])
        (_, bubble) = _div_chain(tree, body, ())
        tail = _bubble_leaf(tree, bubble)
        return turn, (*path, body, bubble, *tail), (bubble, *tail)
    # The last singleton is the user-message component. Its first branch
    # is the plain text bubble; an exposed second metadata branch must be
    # unshown. Attachments, /goal, folds and mixed leaves are unsupported.
    part = path[-1]
    children = tree.children(part)
    _require(1 <= len(children) <= 4)
    if not (
        len(children) == 2
        and tree.read.markup(children[1][0]) == {"tag": "div"}
        and tree.read.role(children[1][0]) in _REGION
    ):
        for node, _ in children[1:]:
            _require(
                tree.read.role(node) in _STATIC
                and not tree.read.markup(node).get("tag")
                and not tree.children(node)
            )
    body = _div(tree, children[0][0])
    (_, bubble) = _div_chain(tree, body, ())
    # Wu may retain the unshown More actions span/button after the text.
    tail = _bubble_leaf(tree, bubble)
    return path[4], (*path, body, bubble, *tail), (bubble, *tail)


def _assistant(tree, row, hit):
    pruned, path = _row_part(tree, row, assistant=True)
    if pruned:
        # Blink-pruned assistant row: lane holds [body_div, Copy response button,
        # *hover_meta_leaves], where body_div -> <p> -> static leaf.
        lane = path[-1]
        turn = path[-2]
        children = tree.children(lane)
        _require(2 <= len(children) <= 7)
        body = _div(tree, children[0][0])
        button = children[1][0]
        _markup(tree, button, "button", {"push button"})
        _require(button == hit and tree.read.name(button) == "Copy response")
        for node, _ in children[2:]:
            _require(tree.read.role(node) in _STATIC and not tree.children(node))
        (paragraph,) = _children(tree, body, 1)
        _markup(tree, paragraph, "p", {"paragraph"})
        leaf = _leaf(tree, paragraph)
        return turn, (*path, body, paragraph, leaf), (button,), (body, paragraph, leaf)
    part = path[-1]
    # Tu in rd has two separate branches, in this order, only in the
    # no-sources plain-text case. Keep their common AX parent mandatory.
    body, copy = (_div(tree, node) for node in _children(tree, part, 2))
    (_, markdown) = _div_chain(tree, body, ())
    (paragraph,) = _children(tree, markdown, 1)
    _markup(tree, paragraph, "p", {"paragraph"})
    # Mu may retain text-part-meta after the tooltip as one <span>,
    # blockified item <span>s, or flattened static hover-meta leaves.
    copy_children = tree.children(copy)
    _require(1 <= len(copy_children) <= 7)
    for node, _ in copy_children[1:]:
        node_markup = tree.read.markup(node)
        _require(
            (
                node_markup == {"tag": "span"}
                and tree.read.role(node) in (_REGION | _STATIC)
            )
            or (
                tree.read.role(node) in _STATIC
                and not node_markup.get("tag")
                and not tree.children(node)
            )
        )
    tip = _div(tree, copy_children[0][0])
    (button,) = _children(tree, tip, 1)
    _markup(tree, button, "button", {"push button"})
    _require(button == hit and tree.read.name(button) == "Copy response")
    leaf = _leaf(tree, paragraph)
    return (
        path[4],
        (*path, body, markdown, paragraph, leaf),
        (copy, tip, button),
        (body, paragraph, leaf),
    )


def _shape(tree, view, seed_point, copy_point):
    document = view[-1]
    read = tree.read
    hit_path = _path_to(tree, document, copy_point)
    rails = [node for node in hit_path[1:] if read.markup(node).get("class") == _RAIL]
    _require(len(rails) == 1)
    rail = rails[0]
    i = hit_path.index(rail)
    _require(i >= 5 and len(hit_path) > i + 1)
    timeline, scroll, viewport, content, _ = hit_path[i - 4 : i + 1]
    for node, signature in (
        (timeline, _TIMELINE),
        (scroll, _SCROLL),
        (viewport, _VIEWPORT),
        (rail, _RAIL),
    ):
        _div(tree, node, signature)
    _require(read.name(viewport) == "scrollable content")
    _div(tree, content)
    content_children = tuple(node for node, _ in tree.children(content))
    _require(1 <= len(content_children) <= 2 and content_children[0] == rail)
    if len(content_children) == 2:
        _require(read.markup(content_children[1]) == {"tag": "div", "class": _SPACER})
    rows = tuple(node for node, _ in tree.children(rail))
    assistant_row = hit_path[i + 1]
    _require(2 <= len(rows) <= _ROW_LIMIT and assistant_row in rows[1:])
    index = rows.index(assistant_row)
    user_row = rows[index - 1]
    user = _user(tree, user_row)
    assistant_lane, assistant_path, copy, assistant_parts = _assistant(
        tree, assistant_row, hit_path[-1]
    )
    seed = _seed_path(tree, document, seed_point, timeline)
    return (
        seed,
        viewport,
        rows,
        user,
        (assistant_lane, assistant_path, assistant_parts),
        copy,
        index,
    )


def _geometry(read, view, shape, seed_point, copy_point):
    seed, viewport, rows, user, assistant, copy, index = shape
    frame, document = (_rect(read, node) for node in view[-2:])
    visible = _rect(read, viewport)
    _, heading, title = seed
    header = _rect(read, heading)
    _require(frame.contains(document) and document.contains(visible))
    title_rect = _rect(read, title)
    _require(
        document.contains(header, 1)
        and header.contains(title_rect)
        and title_rect.contains_point(seed_point)
    )

    row_rects = tuple(_rect(read, row) for row in rows)
    upper, lower = row_rects[index - 1 : index + 1]
    _require(
        upper.bottom <= lower.y + 1
        and header.bottom <= upper.y
        and visible.contains(upper)
        and visible.y + 1 <= upper.y < upper.bottom <= visible.bottom - 1
        and visible.contains(lower)
        and visible.y + 1 <= lower.y < lower.bottom <= visible.bottom - 1
        # MC permits a 5px overflow-clip margin on the mounted row wrapper.
        and all(row.bottom <= upper.y + 5 for row in row_rects[: index - 1])
        and all(lower.bottom <= row.y + 5 for row in row_rects[index + 1 :])
    )
    upper_lane_node, _, user_targets = user
    lower_lane_node, _, assistant_parts = assistant
    bubble = _rect(read, user_targets[0])
    user_text = _rect(read, user_targets[-1])
    body, paragraph, assistant_text = (_rect(read, node) for node in assistant_parts)
    button = _rect(read, copy[-1])
    upper_lane, lower_lane = _rect(read, upper_lane_node), _rect(read, lower_lane_node)
    _require(
        upper.contains(upper_lane)
        and lower.x <= lower_lane.x < lower_lane.right <= lower.right
        and lower.y <= lower_lane.y < lower_lane.bottom <= lower.bottom + 1
        and upper_lane.contains(bubble)
        and bubble.right == upper_lane.right - 24
        and bubble.x > upper_lane.x + upper_lane.width // 4
        and bubble.x + 11 <= user_text.x <= bubble.x + 13
        and bubble.right - 13 <= user_text.right <= bubble.right - 11
        and bubble.y + 8 <= user_text.y < user_text.bottom <= bubble.bottom - 8
        and lower_lane.contains(body)
        and body.x == lower_lane.x + 24
        and body.contains(paragraph)
        and paragraph.contains(assistant_text)
        and lower_lane.contains(button)
        and button.x == body.x - 2
        and body.bottom + 7 <= button.y <= body.bottom + 8
        and 20 <= button.width <= 21
        and 20 <= button.height <= 21
        and button.contains_point(copy_point)
    )
    bubble_crop = _Rect(bubble.x - 1, bubble.y - 1, bubble.width + 2, bubble.height + 2)
    _require(visible.contains(bubble_crop, 1))
    for text, nodes in (
        (user_text, user_targets),
        (assistant_text, assistant_parts[-2:]),
    ):
        # Demand the scoped body at both ends of a full text extent. An
        # overlay, another leaf, or fall-through onto a parent refuses.
        y = text.y + text.height // 2
        for x in (text.x, text.right - 1):
            _require(read.at_point(view[-1], (x, y)) in nodes)
    bounds = (
        frame,
        document,
        visible,
        header,
        row_rects,
        upper_lane,
        lower_lane,
        body,
        paragraph,
    )
    return bounds, (bubble_crop, assistant_text, button), user_text


def _pixel(pixels, width, x, y):
    offset = 3 * (y * width + x)
    return tuple(pixels[offset : offset + 3])


def _sent_bubble(rect, text, pixels):
    # The perimeter must be unobscured base color. Require the exact
    # padding and corner silhouette away from the antialiased boundary.
    w, h = rect.width, rect.height
    _require(w >= 46 and h >= 26)
    for x in range(w):
        _require(_pixel(pixels, w, x, 0) == _pixel(pixels, w, x, h - 1) == _WHITE)
    for y in range(h):
        _require(_pixel(pixels, w, 0, y) == _pixel(pixels, w, w - 1, y) == _WHITE)
    colors = set()
    for y in range(1, h - 1):
        for x in range(1, w - 1):
            color = _pixel(pixels, w, x, y)
            if text.x <= rect.x + x < text.right and text.y <= rect.y + y < text.bottom:
                colors.add(color)
                continue
            dx10 = max(10.5 - x, x - (w - 11.5), 0)
            dy10 = max(10.5 - y, y - (h - 11.5), 0)
            dx12 = max(12.5 - x, x - (w - 13.5), 0)
            dy12 = max(12.5 - y, y - (h - 13.5), 0)
            if (
                2 <= x <= w - 3
                and 2 <= y <= h - 3
                and dx12 * dx12 + dy12 * dy12 <= 10**2
            ):
                _require(color == _SENT)
            elif dx10 * dx10 + dy10 * dy10 >= 11**2:
                _require(color == _WHITE)
            else:
                _require(
                    color[0] == color[1] == color[2]
                    and _SENT[0] <= color[0] <= _WHITE[0]
                )
    _require(
        _SENT in colors
        and any(
            max(r, g, b) <= 128 and max(r, g, b) - min(r, g, b) <= 48
            for r, g, b in colors
        )
    )


def _stroke_distance(x, y, stroke):
    x1, y1, x2, y2 = (3 + n * 7 / 8 for n in stroke)
    dx = x - min(max(x, min(x1, x2)), max(x1, x2))
    dy = y - min(max(y, min(y1, y2)), max(y1, y2))
    return dx * dx + dy * dy


def _copy_glyph(pixels, rect):
    w, h = rect.width, rect.height
    ox, oy = (w - 20) / 2, (h - 20) / 2
    ink = []
    for y in range(h):
        for x in range(w):
            i = y * w + x
            color = tuple(pixels[i * 3 : i * 3 + 3])
            if color == _WHITE:
                continue
            _require(color[0] == color[1] == color[2])
            px, py = x + 0.5 - ox, y + 0.5 - oy
            distances = tuple(
                _stroke_distance(px, py, stroke) for stroke in _COPY_STROKES
            )
            _require(min(distances) <= 1.4**2)
            if color[0] <= 230:
                ink.append((px, py))
    for stroke in _COPY_STROKES:
        x1, y1, x2, y2 = (3 + n * 7 / 8 for n in stroke)
        for amount in (0.25, 0.5, 0.75):
            x = x1 + amount * (x2 - x1)
            y = y1 + amount * (y2 - y1)
            _require(any((x - ix) ** 2 + (y - iy) ** 2 <= 0.9**2 for ix, iy in ink))


def _pixels(capture, rects, user_text, deadline):
    _require(
        all(
            1 <= r.width <= _CROP_WIDTH and 1 <= r.height <= _CROP_HEIGHT for r in rects
        )
        and monotonic() < deadline
    )
    try:
        data = capture(tuple(r.crop() for r in rects), deadline=deadline)
    except Exception:
        raise ax.WindowUnverified("stock-original-pixel-capture-unverified") from None
    _require(
        type(data) is tuple
        and len(data) == len(rects)
        and all(
            type(p) is bytes and len(p) == r.width * r.height * 3
            for r, p in zip(rects, data)
        )
        and monotonic() < deadline
    )
    bubble, text, button = data
    _sent_bubble(rects[0], user_text, bubble)
    _copy_glyph(button, rects[2])
    # Text equality comes only from the scoped AX leaves, after all roles
    # are established. The body crop must also contain positive painted ink.
    colors = set(zip(text[0::3], text[1::3], text[2::3]))
    _require(
        _WHITE in colors
        and any(
            max(r, g, b) <= 128 and max(r, g, b) - min(r, g, b) <= 48
            for r, g, b in colors
        )
    )


def _sample(read, outer, url, seed_point, copy_point):
    shaped = _ShapeRead(read)
    tree = ax._TurnTree(shaped, outer)
    view = ax._studio_view_path(tree, outer, url)
    shape = _shape(tree, view, seed_point, copy_point)
    return view, shape, _geometry(shaped, view, shape, seed_point, copy_point)


def plan_visible_pair_crops(
    tab, *, native_origin, root, seed_point, copy_point, deadline
):
    """Propose exact areas from two AX samples before asking for capture approval."""
    _require(type(tab) is ax._ExistingTab)
    binding = tab._manager
    url = ax._original_session_url(tab._url, native_origin, root)
    _require(
        binding is not None
        and binding._child is not None
        and url is not None
        and all(
            type(point) is tuple
            and len(point) == 2
            and all(
                type(value) is int and 0 <= value <= _SCREEN_LIMIT for value in point
            )
            for point in (seed_point, copy_point)
        )
        and type(deadline) in (int, float)
        and monotonic() < deadline < float("inf")
    )
    outer = binding._anchors.document
    with binding._observation(deadline=deadline) as read:
        observed = _sample(read, outer, url, seed_point, copy_point)
    with binding._observation(deadline=deadline) as read:
        _require(_sample(read, outer, url, seed_point, copy_point) == observed)
    _, crops, _ = observed[2]
    _require(
        len(crops) == 3
        and all(
            1 <= rect.width <= _CROP_WIDTH and 1 <= rect.height <= _CROP_HEIGHT
            for rect in crops
        )
    )
    return tuple(rect.crop() for rect in crops)


def observe_visible_pair(
    tab,
    *,
    native_origin,
    root,
    owner_tab_sha256,
    seed_title,
    prompt,
    reply,
    seed_point,
    copy_point,
    capture,
    deadline,
):
    """Compare two fully shown, source-scoped rows in the existing approved tab.

    Points are proposed single screen hits, not role attestations. No scan
    for alternative points is made. The sealed driver must independently
    bind the supplied Xorg capture to this exact seat, browser and window;
    capture(rects, deadline=...) returns tightly packed immutable RGB24
    crops in order, or refuses. This function doesn't admit capture
    adapters or supply live acceptance evidence.
    """
    _require(type(tab) is ax._ExistingTab)
    binding = tab._manager
    url = ax._original_session_url(tab._url, native_origin, root)
    _require(
        binding is not None
        and binding._child is not None
        and url is not None
        and type(owner_tab_sha256) is str
        and ax._SHA.fullmatch(owner_tab_sha256) is not None
        and all(ax._fixture_line(line) for line in (seed_title, prompt, reply))
        and len({seed_title, prompt, reply}) == 3
        and all(
            type(point) is tuple
            and len(point) == 2
            and all(
                type(value) is int and 0 <= value <= _SCREEN_LIMIT for value in point
            )
            for point in (seed_point, copy_point)
        )
        and callable(capture)
        and type(deadline) in (float, int)
        and monotonic() < deadline < float("inf")
    )
    outer = binding._anchors.document
    samples = []
    for _ in range(2):
        with binding._observation(deadline=deadline) as read:
            view, shape, geometry = _sample(read, outer, url, seed_point, copy_point)
            _, crops, user_text = geometry
            _pixels(capture, crops, user_text, read.deadline)
        # Reacquire the association after capture, on a fresh bounded read,
        # before comparing any expected text.
        with binding._observation(deadline=deadline) as read:
            sample = (view, shape, geometry)
            _require(_sample(read, outer, url, seed_point, copy_point) == sample)
            seed, _, _, user, assistant, _, _ = shape
            _require(
                read.name(seed[-1]) == seed_title
                and read.name(user[1][-1]) == prompt
                and read.name(assistant[1][-1]) == reply
            )
            _require(
                ax._studio_view_path(ax._TurnTree(read, outer), outer, url) == view
            )
            samples.append(sample)
    _require(samples[0] == samples[1])
    return VisiblePair(
        owner_tab_sha256, ax._digest(root), ax._digest(prompt), ax._digest(reply)
    )
