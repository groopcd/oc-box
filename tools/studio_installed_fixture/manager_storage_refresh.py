"""Separate read-only Storage inventory and measurement actions on the stock tab.

The result is a browser readback. Independent host evidence is needed to
verify the actual storage inventory, sizes, and engine calls.
"""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import re
from time import monotonic, sleep

from . import stock_window as ax
from .x11_delivery import Target
from .xorg_click_supervisor import _STORAGE_MEASURE_ROLE as MEASURE_ROLE
from .xorg_click_supervisor import _STORAGE_REFRESH_ROLE as ROLE
from .xorg_click_trace import RoutedClick


LABEL = "Refresh storage"
MEASURE_LABEL = "Measure usage"
_CATEGORY = "stock-storage-view-unverified"
_IDLE = "No snapshot requested."
_PENDING = "Reading workspace snapshot…"
_DONE = "Snapshot returned."
_MEASURING = "Measuring workspace usage…"
_MEASURED = "Storage measurement returned. Unknown sizes have no verified reading."
_PENDING_STATES = (_PENDING, _MEASURING)
_RESULT_STATES = (_DONE, _MEASURED)
_WAIT = 12
_ROOTS = (
    ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-status")),
    ax.MarkupStep("section", ax._STRUCTURE),
)
_CARD = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-card"))
_HEAD = ax.MarkupStep("header", ax._STRUCTURE, ("class", "workspace-manager-view-head"))
_BAR = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-toolbar"))
_BUTTON = {"tag": "button", "class": "workspace-action"}
_TABLE = ax.MarkupStep(
    "table", frozenset({"table"}), ("class", "workspace-manager-table")
)
_SCROLL = ax.MarkupStep(
    "div", ax._STRUCTURE, ("class", "workspace-manager-table-scroll"), True
)
_READINGS = (
    "Sampled (UTC)",
    "Project directory",
    "Private home",
    "Writable container layer",
    "Root filesystem (may include shared layers)",
    "Private home size",
    "Project size",
)
_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})? UTC"
)
_AMOUNT = re.compile(r"(0|[1-9][0-9]{0,15}) B")


class StorageHostEvidenceUnavailable(ValueError):
    """The held owner has no independent inventory/size-scan receipt."""


@dataclass(frozen=True, slots=True)
class BrowserStorageMeasurement:
    """Which numeric fields the Stock panel displayed; no byte counts."""

    writable_layer_reported: bool
    root_filesystem_reported: bool
    private_home_reported: bool
    project_reported: bool

    def __post_init__(self):
        if not all(
            type(value) is bool
            for value in (
                self.writable_layer_reported,
                self.root_filesystem_reported,
                self.private_home_reported,
                self.project_reported,
            )
        ):
            raise ValueError("stock-storage-browser-projection-unverified")

    def require_host_evidence(self):
        """Fail a requested evidence join; display cannot satisfy it."""
        raise StorageHostEvidenceUnavailable(
            "stock-storage-host-scan-evidence-unavailable"
        )


def _require(ok):
    ax._require(ok, _CATEGORY)


def _card(tree, document, original):
    read = tree.read
    scope = ax._studio_view_path(tree, document, original)
    mount, panel = tree.path(scope[1], _ROOTS)[1:]
    header = tree.locate(panel, _HEAD)
    parent = panel if header is None else header
    heading = tree.path(parent, (ax.MarkupStep("h2", frozenset({"heading"})),))[-1]
    _require(
        (header is None or ax._shown(read, header)) and read.name(heading) == "Storage"
    )
    card, bar = tree.path(panel, (_CARD, _BAR))[1:]
    choices = {}
    for node, role in tree.children(bar):
        if (
            role == "push button"
            and read.markup(node) == _BUTTON
            and ax._shown(read, node)
        ):
            label = read.name(node)
            if label in (LABEL, MEASURE_LABEL):
                _require(label not in choices)
                choices[label] = node
    _require(choices.keys() == {LABEL, MEASURE_LABEL})
    return scope, mount, card, heading, bar, choices[LABEL], choices[MEASURE_LABEL]


def _notice(tree, card):
    nodes = [
        node
        for node, role in tree.children(card)
        if role == "status bar"
        and tree.read.markup(node) == {"tag": "p"}
        and ax._shown(tree.read, node)
    ]
    _require(len(nodes) == 1)
    (node,) = nodes
    text = _cell(tree, node)
    _require(text in (_IDLE, *_PENDING_STATES, *_RESULT_STATES))
    return node, text


def _readiness(read, button, measure, text):
    ready = (ax._ENABLED, ax._SENSITIVE)
    for node in (button, measure):
        state = read.state(node)
        _require(
            tuple(ax._has(state, bit) for bit in ready)
            == (text not in _PENDING_STATES,) * 2
        )


def hit(binding, target, deadline, *, original_url, enabled, previous=None):
    """Check the literal inventory action; never select Measure usage."""
    return _hit(
        binding, target, deadline, original_url, enabled, previous, measure=False
    )


def hit_measure(binding, target, deadline, *, original_url, enabled, previous=None):
    """Check the distinct measure action only after this card's inventory."""
    return _hit(
        binding, target, deadline, original_url, enabled, previous, measure=True
    )


def _hit(binding, target, deadline, original_url, enabled, previous, *, measure):
    _require(type(original_url) is str and type(enabled) is bool)
    with binding._observation(deadline=deadline) as read:
        document = binding._anchors.document
        tree = ax._TurnTree(read, document)
        path = _card(tree, document, original_url)
        card = path[2]
        refresh_, measure_ = path[-2:]
        notice, text = _notice(tree, card)
        _readiness(read, refresh_, measure_, text)
        result = (*path, notice)
        prior, pending, done = (
            (_DONE, _MEASURING, _MEASURED) if measure else (_IDLE, _PENDING, _DONE)
        )
        _require(
            text in ((prior,) if enabled else (prior, pending, done))
            and read.at_point(document, (target.root_x, target.root_y))
            == (measure_ if measure else refresh_)
            and (previous is None or result == previous)
        )
        if measure and enabled:
            _snapshot(tree, card, measured=False)
        return result


def _cell(tree, cell):
    read = tree.read
    _require(ax._shown(read, cell))
    children = tree.children(cell)
    if children:
        _require(len(children) == 1 and children[0][1] in ("static", "text"))
        leaf = children[0][0]
        _require(ax._shown(read, leaf) and not tree.children(leaf))
        return read.name(leaf)
    return read.name(cell)


def _snapshot(tree, card, *, measured):
    # The result has an anonymous wrapper; both it and the table's scrolling
    # wrapper may flatten. No traversal into any other panel or editor.
    wrapper = [
        node
        for node, role in tree.children(card)
        if role in ax._STRUCTURE and tree.read.markup(node) == {"tag": "div"}
    ]
    _require(len(wrapper) <= 1)
    parent = wrapper[0] if wrapper else card
    _require(ax._shown(tree.read, parent))
    table = tree.path(parent, (_SCROLL, _TABLE))[-1]
    read = tree.read
    _require(read.name(table) == "Workspace storage snapshot")
    rows = []
    for ref, role in tree.children(table):
        if role == "table row":
            rows.append(ref)
        elif role in ax._STRUCTURE and read.markup(ref).get("tag") in (
            "thead",
            "tbody",
        ):
            children = tree.children(ref)
            _require(all(kind == "table row" for _, kind in children))
            rows.extend(child for child, _ in children)
        else:
            raise ax.WindowUnverified(_CATEGORY)
    _require(len(rows) == len(_READINGS) + 1)
    values = []
    for index, row in enumerate(rows):
        cells = tree.children(row)
        roles = (
            ("column header", "column header")
            if index == 0
            else ("row header", "table cell")
        )
        _require(tuple(role for _, role in cells) == roles)
        heading, value = (_cell(tree, ref) for ref, _ in cells)
        if index == 0:
            _require((heading, value) == ("Reading", "Value"))
        else:
            _require(heading == _READINGS[index - 1])
            values.append(value)
    stamp, project, home, *sizes = values
    _require(_UTC.fullmatch(stamp) and project == home == "Present")
    if measured:
        for size in sizes:
            if size != "Unknown":
                amount = _AMOUNT.fullmatch(size)
                _require(amount is not None and int(amount[1]) <= 2**53 - 1)
    else:
        _require(sizes == ["Unknown"] * 4)
    try:
        datetime.fromisoformat(stamp.removesuffix(" UTC"))
    except ValueError:
        raise ax.WindowUnverified(_CATEGORY) from None
    # Compare two settled readings without retaining the display's byte counts.
    digest = sha256("\0".join((stamp, *sizes)).encode("ascii")).digest()
    return table, tuple(rows), digest, tuple(value != "Unknown" for value in sizes)


def _state(tree, document, original, initial):
    path = _card(tree, document, original)
    _, mount, card, heading, _, refresh_, measure = path
    notice, text = _notice(tree, card)
    _readiness(tree.read, refresh_, measure, text)
    _require(
        (mount, card, heading, (refresh_, measure)) == initial[:4]
        and initial[4][0] == notice
    )
    data = (
        _snapshot(tree, card, measured=text == _MEASURED)
        if text in _RESULT_STATES
        else None
    )
    return (*path, notice), text, data


def rendered_storage(tree, document, original, initial):
    """Check the retained Storage view while the next panel is settling."""
    scope = ax._studio_view_path(tree, document, original)
    mount = tree.locate(scope[1], _ROOTS[0])
    if mount is None or not ax._shown(tree.read, mount):
        return None
    panel = tree.locate(mount, _ROOTS[1])
    if panel is None or tree.locate(panel, _CARD) != initial[1]:
        return None
    path, text, data = _state(tree, document, original, initial)
    _require(text in _RESULT_STATES)
    return path, text, data


def refresh(witness, clicks, held, initial, point, xid, *, deadline):
    """Trace one click and prove an inventory-only table in the held panel."""
    return _act(witness, clicks, held, initial, point, xid, deadline, prior=None)


def measure(witness, clicks, held, initial, point, xid, *, inventory, deadline):
    """Trace one separate measurement against the retained inventory panel."""
    _require(inventory is not None)
    rendered = _act(
        witness, clicks, held, initial, point, xid, deadline, prior=inventory
    )
    return rendered, BrowserStorageMeasurement(*rendered[2][-1])


def _act(witness, clicks, held, initial, point, xid, deadline, *, prior):
    binding = witness._binding

    def sample(until):
        held._live()
        witness._current()
        _require(
            clicks._foreground.process is held._process and clicks._tab is witness._tab
        )
        with binding._observation(deadline=until) as read:
            document = binding._anchors.document
            tree = ax._TurnTree(read, document)
            path, text, data = _state(tree, document, witness._original, initial)
            _require(path[0] == witness._root_path)
        held._live()
        witness._current()
        return path, text, data

    before, text, previous_table = initial_state = sample(deadline)
    if prior is None:
        _require(text == _IDLE)
        route, pending, done = clicks.storage_refresh, _PENDING, _DONE
    else:
        _require(text == _DONE and initial_state == prior)
        route, pending, done = clicks.storage_measure, _MEASURING, _MEASURED
    _require(sample(deadline) == initial_state)
    routed = route(point, window=xid, deadline=deadline)
    _require(
        type(routed) is RoutedClick
        and type(routed.target) is Target
        and (routed.target.pid, routed.target.window) == (witness._tab._child.pid, xid)
        and (routed.target.root_x, routed.target.root_y) == point
    )
    until = min(deadline, monotonic() + _WAIT)
    while monotonic() < until:
        row = sample(until)
        _require(row[0] == before)
        if row[1] == done:
            _require(previous_table is None or row[2][0] != previous_table[0])
            _require(sample(until) == row)
            return row
        _require(row == initial_state or row[1] == pending)
        sleep(min(0.025, max(0, until - monotonic())))
    raise ax.WindowUnverified(_CATEGORY)
