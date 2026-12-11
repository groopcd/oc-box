"""Check two independent synthetic drafts across the original tab's view changes."""

from time import monotonic

from . import stock_window as ax


_CATEGORY = "stock-draft-continuity-unverified"
_ENTRY = frozenset({"entry", "text"})
_CHAT_COMPOSER = (
    ax.MarkupStep("div", ax._STRUCTURE, ("id", "workspace-studio-composer"), True),
    ax.MarkupStep("div", ax._STRUCTURE, ("class", "compose"), True),
)
# Exact contenteditable class from the pinned stock dropzone-B3eq3GUn.js.
_ORIGINAL_EDITOR = (
    "relative z-10 block w-full whitespace-pre-wrap bg-transparent ps-4 "
    "pe-[var(--composer-scroll-end)] pt-4 pb-2 text-[13px] font-[440] leading-5 "
    "text-v2-text-text-base focus:outline-none "
    "[&_[data-mention=file]]:text-syntax-property "
    "[&_[data-mention=agent]]:text-syntax-type "
    "[&_[data-mention=reference]]:text-v2-text-text-muted"
)
_ORDER = ("chat", "original", "chat", "original")


def _require(ok):
    ax._require(ok, _CATEGORY)


def _match_draft(read, node, expected):
    _require(ax._has(read.state(node), ax._VISIBLE, ax._SHOWING, ax._EDITABLE))
    interface = "org.a11y.atspi.Text"
    length = str(len(expected))
    _require(
        read._query("get-property", node, interface, "CharacterCount", b"i")
        == length.encode("ascii")
    )
    value = read._query("call", node, interface, "GetText", b"s", "ii", "0", length)
    _require(ax._text(value) == expected)


def _chat_path(tree, chat, seed_title):
    read = tree.read
    title = tree.path(chat, ax._CHAT_LAYOUT.title)
    _require(tree.body(title, seed_title)[1] is not None)
    parent = tree.path(chat, _CHAT_COMPOSER)
    node = tree.locate(parent[-1], ax.MarkupStep("textarea", _ENTRY))
    _require(node is not None and read.name(node) == "Message")
    return (*parent[1:], node)


def _original_path(tree, document, point):
    """Follow only the reviewed hit through the native composer to this frame."""
    read = tree.read
    editor = read.at_point(document, point)
    reversed_path = []
    node = editor
    while node != document:
        _require(
            node[0] == document[0]
            and node not in reversed_path
            and len(reversed_path) < ax._ORIGINAL_SEND_DEPTH
        )
        reversed_path.append(node)
        node = read.parent(node)
    path = tuple(reversed(reversed_path))
    _require(bool(path))
    parent = document
    anchors = []
    for node in path[:-1]:
        role = dict(tree.children(parent)).get(node)
        _require(
            role in ax._STRUCTURE | {"form", "scroll pane"} and ax._shown(read, node)
        )
        markup = read.markup(node)
        _require(markup.get("tag") in ("main", "section", "div", "form"))
        for step in (ax._ORIGINAL_DOCK, ax._ORIGINAL_FORM):
            if markup.get("tag") == step.tag and ax._step_matches(step, markup):
                _require(tree.locate(parent, step) == node)
                anchors.append(step)
        parent = node
    _require(
        tuple(anchors) == (ax._ORIGINAL_DOCK, ax._ORIGINAL_FORM)
        and dict(tree.children(parent)).get(editor) in _ENTRY
        and read.markup(editor) == {"tag": "div", "class": _ORIGINAL_EDITOR}
    )
    return path


class DraftContinuity:
    """Observe the same Chat/editor and Original/editor before and after switching.

    The driver owns the actual draft entry and view gestures. This checks only
    predeclared fixture text in the exact editable fields, keeps the two scoped
    structural paths, and returns no field values.
    """

    def __init__(
        self, tab, *, native_origin, root, seed_title, chat, original, deadline
    ):
        _require(
            type(tab) is ax._ExistingTab
            and type(tab._manager) is ax._WindowBinding
            and tab._manager._child is tab._child
            and tab._child is not None
            and tab._armed
            and tab._spent
            and all(ax._fixture_line(value) for value in (seed_title, chat, original))
            and len({seed_title, chat, original}) == 3
            and type(deadline) in (int, float)
            and monotonic() < deadline < float("inf")
        )
        self._url = ax._original_session_url(tab._url, native_origin, root)
        _require(self._url is not None and tab._url == tab._manager._url)
        self._tab, self._binding = tab, tab._manager
        self._seed, self._drafts = seed_title, {"chat": chat, "original": original}
        self._deadline, self._index, self._lost = deadline, 0, False
        self._completed = False
        self._paths = {}

    def _same_view_path(self, prior, current):
        if prior == current:
            return True
        # Blink destroys and recreates AXObject IDs inside a hidden (display:none)
        # subtree when switching views; keep exact outer (document, main) identity
        # and structural path depth across hide/show transitions.
        return (
            self._binding._document_url_attribute == "URI"
            and len(prior) == len(current)
            and prior[:2] == current[:2]
        )

    def observe(self, view, *, point=None):
        """Take one ordered sample pair on the current shown view."""
        _require(
            not self._lost
            and self._index < len(_ORDER)
            and view == _ORDER[self._index]
            and self._tab._manager is self._binding
            and self._tab._child is self._binding._child is not None
        )
        self._lost = True
        first = self._sample(view, point)
        _require(first == self._sample(view, point))
        prior = self._paths.setdefault(view, first)
        _require(self._same_view_path(prior, first))
        self._paths[view] = first
        self._index += 1
        self._lost = False

    def _sample(self, view, point):
        binding = self._binding
        document = binding._anchors.document
        original_url = self._url if view == "original" else None
        with binding._observation(deadline=self._deadline) as read:
            tree = ax._TurnTree(read, document)
            branch = ax._studio_view_path(tree, document, original_url)
            if original_url:
                _require(
                    type(point) is tuple
                    and len(point) == 2
                    and all(type(v) is int and 0 <= v <= 32767 for v in point)
                )
                path = _original_path(tree, branch[-1], point)
            else:
                _require(point is None)
                path = _chat_path(tree, branch[-1], self._seed)
            _match_draft(read, path[-1], self._drafts[view])
            _require(
                ax._studio_view_path(
                    ax._TurnTree(read, document), document, original_url
                )
                == branch
            )
        return (*branch, *path)

    def complete(self):
        """Report only the positive result of all four same-document observations."""
        _require(not self._lost and self._index == len(_ORDER))
        self._binding.recheck(deadline=self._deadline)
        self._completed = True
        return True

    def require_chat_prompt(self, expected):
        """Check the prescribed replacement in the original Chat editor before Send."""
        _require(
            self._index == len(_ORDER) and not self._lost and ax._fixture_line(expected)
        )
        with self._binding._observation(deadline=self._deadline) as read:
            document = self._binding._anchors.document
            tree = ax._TurnTree(read, document)
            branch = ax._studio_view_path(tree, document, None)
            path = _chat_path(tree, branch[-1], self._seed)
            _require(self._same_view_path(self._paths["chat"], (*branch, *path)))
            _match_draft(read, path[-1], expected)
