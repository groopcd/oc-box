"""Fixture-only readers for an original installed read-only Studio launch."""

import base64
import re
from pathlib import Path


INVITE = re.compile(
    rb"(http://manager\.([a-f0-9]{32})\.localhost:([1-9][0-9]{0,4})/studio)"
    rb"#[A-Za-z0-9_-]{43}\r?\n"
)
_ORIGINAL_DRAFT = "Synthetic Original draft 53"
_ORIGINAL_DRAFT_UNVERIFIED = "stock-original-draft-unverified"
# Decoded class of the one div[data-component=composer-editor] in the
# manifest-pinned stock 2.4.1 dropzone-B3eq3GUn.js (b8f520d9…a23e478).
# This is a source signature; its exposure by stock AT-SPI is still unmeasured.
_ORIGINAL_EDITOR_CLASS = (
    "relative z-10 block w-full whitespace-pre-wrap bg-transparent ps-4 "
    "pe-[var(--composer-scroll-end)] pt-4 pb-2 text-[13px] font-[440] leading-5 "
    "text-v2-text-text-base focus:outline-none "
    "[&_[data-mention=file]]:text-syntax-property "
    "[&_[data-mention=agent]]:text-syntax-type "
    "[&_[data-mention=reference]]:text-v2-text-text-muted"
)
# First-party read-only manager stages from web_manager_page and
# web_manager_bootstrap. These describe the browser UI, not the owner PTY.
_APPROVAL_MESSAGES = {
    "awaiting-panels": (
        "Manager document verified. Type APPROVE in the launcher terminal, "
        "then select Show approved panels here."
    ),
    "panels-unavailable": (
        "No approved panels are available yet. Check the launcher terminal before trying again."
    ),
    "panels-shown": "Approved workspace reads are available.",
}
_APPROVAL_STATUS = "studio-launch"
_APPROVAL_BUTTON = "studio-approval-check"
_APPROVAL_PANELS = "studio-approved-panels"
_APPROVAL_UNVERIFIED = "stock-read-approval-gate-unverified"
_READ_PANELS = ("Status", "Sessions", "Logs", "Storage")


def listener_ports(pid=None):
    """Read numeric TCP listen addresses and optionally their exact owner FDs."""
    inodes = None
    if pid is not None:
        entries = list((Path("/proc") / str(pid) / "fd").iterdir())
        if len(entries) > 1024:
            raise ValueError("Unverified Studio listeners.")
        inodes = set()
        for fd in entries:
            try:
                target = fd.readlink().as_posix()
            except FileNotFoundError:
                continue  # Non-listener workers can change FDs concurrently.
            if match := re.fullmatch(r"socket:\[([1-9][0-9]{0,19})\]", target):
                inodes.add(match[1].encode("ascii"))
    with Path("/proc/net/tcp").open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Unverified Studio listeners.")
    ports = set()
    for line in raw.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            raise ValueError("Unverified Studio listeners.")
        if fields[3] == b"0A" and (inodes is None or fields[9] in inodes):
            address, port = fields[1].split(b":")
            ports.add((address, int(port, 16)))
    return ports


def _server_key(origin):
    return base64.urlsafe_b64encode(origin.encode("ascii")).rstrip(b"=").decode("ascii")


def native_route(invite, sockets, root):
    if (
        len(sockets) != 2
        or any(address != b"0100007F" for address, _ in sockets)
        or (b"0100007F", int(invite[3])) not in sockets
    ):
        raise ValueError("Unverified Studio listeners.")
    ((_, native_port),) = sockets - {(b"0100007F", int(invite[3]))}
    generation = invite[2].decode("ascii")
    origin = f"http://native.{generation}.localhost:{native_port}"
    return f"{origin}/server/{_server_key(origin)}/session/{root}"


def _original_session_route(stock, manager_url, original_url):
    if type(original_url) is not str or len(original_url) > 1024:
        return False
    manager = stock._MANAGER_URL.fullmatch(manager_url)
    origin, _, path = original_url.partition("/server/")
    native = stock._NATIVE_ORIGIN.fullmatch(origin)
    key, _, root = path.partition("/session/")
    return (
        manager is not None
        and native is not None
        and native[1] == manager[1]
        and native[2] != manager[2]
        and int(native[2]) <= 65535
        and stock._SESSION_ID.fullmatch(root) is not None
        and key == _server_key(origin)
    )


def _original_markup(stock, read, node, role):
    stock._require(
        role is not None
        and not role.startswith("document")
        and role not in ("application", "frame", "internal frame", "embedded"),
        _ORIGINAL_DRAFT_UNVERIFIED,
    )
    markup = read.markup(node)
    stock._require(
        markup.get("tag") not in ("iframe", "frame", "object", "embed"),
        _ORIGINAL_DRAFT_UNVERIFIED,
    )
    return markup


def _is_original_editor(stock, read, node, role, markup):
    return (
        role in ("text", "entry")
        and markup.get("tag") == "div"
        and markup.get("class") == _ORIGINAL_EDITOR_CLASS
        and "id" not in markup
        and stock._has(
            read.state(node), stock._VISIBLE, stock._SHOWING, stock._EDITABLE
        )
    )


def _original_editor_path(stock, tree, document):
    """Find one exact editor using only bounded AX structure before reading text."""
    read = tree.read
    pending = [(document,)]
    editor = None
    while pending:
        path = pending.pop()
        for node, role in tree.children(path[-1]):
            stock._require(len(path) <= stock._DEPTH, _ORIGINAL_DRAFT_UNVERIFIED)
            markup = _original_markup(stock, read, node, role)
            child_path = (*path, node)
            if markup.get("class") == _ORIGINAL_EDITOR_CLASS:
                stock._require(
                    editor is None
                    and _is_original_editor(stock, read, node, role, markup),
                    _ORIGINAL_DRAFT_UNVERIFIED,
                )
                editor = child_path
            else:
                # Another entry or editable text makes the fixture shape ambiguous.
                stock._require(
                    role not in ("entry", "password text")
                    and (
                        role != "text"
                        or not stock._has(read.state(node), stock._EDITABLE)
                    ),
                    _ORIGINAL_DRAFT_UNVERIFIED,
                )
            pending.append(child_path)
    stock._require(
        editor is not None and all(stock._shown(read, node) for node in editor[1:-1]),
        _ORIGINAL_DRAFT_UNVERIFIED,
    )
    return editor[1:]


def _verify_original_editor(stock, read, view, editor, original_url):
    document = view[0]
    tree = stock._TurnTree(read, document)
    stock._require(
        stock._studio_view_path(tree, document, original_url) == view,
        _ORIGINAL_DRAFT_UNVERIFIED,
    )
    parent = view[-1]
    for node in editor[:-1]:
        role = dict(tree.children(parent)).get(node)
        _original_markup(stock, read, node, role)
        stock._require(stock._shown(read, node), _ORIGINAL_DRAFT_UNVERIFIED)
        parent = node
    node = editor[-1]
    role = dict(tree.children(parent)).get(node)
    markup = _original_markup(stock, read, node, role)
    stock._require(
        _is_original_editor(stock, read, node, role, markup),
        _ORIGINAL_DRAFT_UNVERIFIED,
    )


def _read_draft(stock, read, node, draft, category):
    # Read the complete field only if its count matches the fixture's expectation.
    interface = "org.a11y.atspi.Text"
    length = str(len(draft))
    count = read._query("get-property", node, interface, "CharacterCount", b"i")
    stock._require(count == length.encode("ascii"), category)
    body = read._query("call", node, interface, "GetText", b"s", "ii", "0", length)
    stock._require(stock._text(body) == draft, category)


def _view(stock, binding, *, original_url=None, draft=None):
    """Sample the full view path and any requested synthetic draft."""
    original_draft = original_url is not None and draft is not None
    if original_draft:
        stock._require(
            type(draft) is str
            and draft == _ORIGINAL_DRAFT
            and _original_session_route(stock, binding._url, original_url),
            _ORIGINAL_DRAFT_UNVERIFIED,
        )
    anchors = binding._anchors
    with binding._observation() as read:
        tree = stock._TurnTree(read, anchors.document)
        observed = stock._studio_view_path(tree, anchors.document, original_url)
        if original_url is None:
            stock._require(stock._fixture_line(draft), "stock-chat-draft-unverified")
            step = stock.MarkupStep(
                "textarea", frozenset({"text", "entry"}), ("id", "studio-chat-draft")
            )
            node = tree.locate(observed[-1], step)
            stock._require(
                node is not None
                and read.name(node) == "Local Chat draft"
                and stock._has(
                    read.state(node), stock._VISIBLE, stock._SHOWING, stock._EDITABLE
                ),
                "stock-chat-draft-unverified",
            )
            _read_draft(stock, read, node, draft, "stock-chat-draft-unverified")
            observed = (*observed, node)
        elif original_draft:
            path = _original_editor_path(stock, tree, observed[-1])
            # Recheck the exact frame and editor ancestry with uncached reads.
            _verify_original_editor(stock, read, observed, path, original_url)
            _read_draft(stock, read, path[-1], draft, _ORIGINAL_DRAFT_UNVERIFIED)
            _verify_original_editor(stock, read, observed, path, original_url)
            observed = (*observed, *path)
    return observed


def stable_view(stock, binding, *, original_url=None, draft=None):
    """Return matching AX samples for comparison on the same live binding.

    The path identifies the branch at sampling time; it cannot detect a
    change away and back between observations.
    Supplying both arguments opts in to the source-derived Original draft
    candidate in the caller's pre-bound synthetic session.
    """
    try:
        first = _view(stock, binding, original_url=original_url, draft=draft)
        second = _view(stock, binding, original_url=original_url, draft=draft)
        return first if first == second else None
    except stock.WindowUnverified:
        return None


def _enabled_button(stock, read, node, name):
    state = read.state(node)
    return (
        stock._has(
            state, stock._VISIBLE, stock._SHOWING, stock._ENABLED, stock._SENSITIVE
        )
        and not stock._has(state, stock._EDITABLE)
        and read.name(node) == name
    )


def _approval_path(stock, read, document, stage):
    tree = stock._TurnTree(read, document)
    path = tree.path(document, (stock._MAIN,))
    approved = stage == "panels-shown"
    expected = {
        _APPROVAL_STATUS: ("p", "status bar", True),
        _APPROVAL_BUTTON: ("button", "push button", not approved),
        _APPROVAL_PANELS: ("nav", "landmark", approved),
    }
    visibility = (1 << stock._VISIBLE) | (1 << stock._SHOWING)
    found = {}
    for node, role in tree.children(path[-1]):
        markup = read.markup(node)
        marker = markup.get("id")
        if marker not in expected:
            # A flattened or replacement control is outside the pinned layout.
            stock._require(role != "push button", _APPROVAL_UNVERIFIED)
            continue
        tag, required_role, shown = expected[marker]
        stock._require(
            marker not in found and markup.get("tag") == tag and role == required_role,
            _APPROVAL_UNVERIFIED,
        )
        state = read.state(node)
        stock._require(
            (state & visibility) == (visibility if shown else 0)
            and not stock._has(state, stock._EDITABLE),
            _APPROVAL_UNVERIFIED,
        )
        found[marker] = node

    status = found.get(_APPROVAL_STATUS)
    gate = found.get(_APPROVAL_BUTTON)
    panels = found.get(_APPROVAL_PANELS)
    current = panels if approved else gate
    stock._require(status is not None and current is not None, _APPROVAL_UNVERIFIED)
    status_path, digest = tree.body((status,), _APPROVAL_MESSAGES[stage])
    stock._require(digest is not None, _APPROVAL_UNVERIFIED)

    controls = ()
    if approved:
        stock._require(
            read.name(current) == "Approved workspace panels", _APPROVAL_UNVERIFIED
        )
        children = tree.children(current)
        stock._require(len(children) == len(_READ_PANELS), _APPROVAL_UNVERIFIED)
        for (node, role), name in zip(children, _READ_PANELS, strict=True):
            stock._require(
                role == "push button"
                and read.markup(node).get("tag") == "button"
                and _enabled_button(stock, read, node, name),
                _APPROVAL_UNVERIFIED,
            )
        controls = tuple(node for node, _ in children)
    else:
        stock._require(
            _enabled_button(stock, read, current, "Show approved panels"),
            _APPROVAL_UNVERIFIED,
        )
    return path, status_path, gate, panels, controls


def observe_read_approval_gate(stock, binding, *, stage):
    """Compare two same-tab AX samples of one expected read-only gate stage.

    The caller supplies the stage and independently observes the owner PTY
    and any user gesture. This only checks the fixed browser announcement
    and panel controls at sample time. It does not activate or read a panel,
    enter the native frame, or attest to approval or input delivery.
    """
    if type(stage) is not str or stage not in _APPROVAL_MESSAGES:
        return False
    document = binding._anchors.document
    try:
        with binding._observation() as read:
            first = _approval_path(stock, read, document, stage)
        with binding._observation() as read:
            second = _approval_path(stock, read, document, stage)
        return first == second
    except stock.WindowUnverified:
        return False
