"""Foreground inspection of a native Sessions cascade; no writer."""

from collections import defaultdict
from dataclasses import dataclass
import os
import re
from time import monotonic
from urllib.parse import quote, urlencode

if __package__:
    from . import tui_sessions, web_history
    from . import web_manager_resident_sessions as resident
    from .web_manager_stock_session import SelectedSession
else:
    import tui_sessions
    import web_history
    import web_manager_resident_sessions as resident
    from web_manager_stock_session import SelectedSession


_TREE_LIMIT = 50
_REQUEST_LIMIT = 256
_BYTE_LIMIT = 8 * 1024 * 1024
_DETAIL_LIMIT = 16 * 1024
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_PTY = re.compile(r"pty[A-Za-z0-9_-]{1,200}")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TreeScopeReview:
    """Display before approving this one read of the entire private store."""

    identity: resident.GuestOwnerIdentity
    project_id: str
    directory: str
    session_id: str

    @property
    def warning(self):
        return (
            "Inspect session metadata across all directories in this private "
            "workspace store to detect hidden descendants. Only the exact "
            "in-scope tree will be shown. This cannot authorize deletion."
        )


@dataclass(frozen=True, slots=True, repr=False)
class TreeMember:
    session_id: str
    parent_id: str | None
    project_id: str
    directory: str
    archived: bool


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TreeObservation:
    """Host-only evidence from matching reads, not a token or a mutation plan."""

    identity: resident.GuestOwnerIdentity
    members: tuple[TreeMember, ...]


@dataclass(frozen=True, slots=True, repr=False)
class _Row:
    member: TreeMember
    subpath: str | None
    revision: bytes
    catalog_revision: bytes

    def in_scope(self, directory, project):
        return (
            self.member.directory == directory
            and self.member.project_id == project[0]
            and self.subpath == project[3]
        )


def _require(condition):
    if not condition:
        raise ValueError("The session tree could not be verified.")


class _Read:
    def __init__(self, peer):
        self._get = peer._get
        self._hidden = peer._hidden
        self._bytes = _BYTE_LIMIT
        self._requests = _REQUEST_LIMIT

    def fetch(self, path, limit):
        limit = min(limit, self._bytes)
        _require(limit > 0 and self._requests > 0)
        self._requests -= 1
        payload = self._get(path.encode("ascii"), limit, raw=True)
        _require(type(payload) is bytes and 0 < len(payload) <= limit)
        self._bytes -= len(payload)
        return payload

    def row(self, raw):
        web_history._display_fields(raw, self._hidden)
        normal = tui_sessions.normalize_session(raw)
        ident, parent, project = (
            normal["id"],
            normal.get("parentID"),
            normal["projectID"],
        )
        directory = web_history._directory(normal["location"]["directory"])
        subpath = raw.get("subpath")
        _require(
            (parent is None or web_history._id(parent))
            and _PROJECT.fullmatch(project) is not None
            and (subpath is None or type(subpath) is str)
            and not any(
                secret in field
                for secret in self._hidden
                for field in (parent or "", project, directory)
            )
        )
        return _Row(
            TreeMember(ident, parent, project, directory, "archived" in normal["time"]),
            subpath,
            resident._revision(raw),
            resident._revision(normal),
        )

    def inventory(self, *, parent=None):
        fields = [("order", "asc"), ("limit", web_history.PAGE_SIZE)]
        if parent is not None:
            fields.append(("parentID", parent))
        max_rows = web_history.MAX_ROWS if parent is None else _TREE_LIMIT
        remaining = web_history.MAX_TOTAL_BYTES
        rows, cursors = {}, set()
        cursor = None
        for _ in range(web_history.MAX_PAGES):
            query = fields if cursor is None else [*fields, ("cursor", cursor)]
            payload = self.fetch(
                "/api/session?" + urlencode(query, quote_via=quote),
                min(remaining, web_history.MAX_PAGE_BYTES),
            )
            remaining -= len(payload)
            page = web_history._json(payload)
            # Stock 2.4.1 omits both undefined cursors on the terminal page.
            if page == {"data": [], "cursor": {}}:
                return rows
            _require(
                type(page) is dict
                and page.keys() == {"data", "cursor"}
                and type(items := page["data"]) is list
                and len(items) <= web_history.PAGE_SIZE
                and len(rows) + len(items) <= max_rows
                and type(pagination := page["cursor"]) is dict
                and "next" in pagination
                and not (pagination.keys() - {"next", "previous"})
            )
            for raw in items:
                row = self.row(raw)
                ident = row.member.session_id
                _require(
                    ident not in rows
                    and (parent is None or row.member.parent_id == parent)
                )
                rows[ident] = row
            web_history._cursor(pagination.get("previous"))
            cursor = web_history._cursor(pagination["next"])
            if cursor is None:
                return rows
            _require(cursor not in cursors)
            cursors.add(cursor)
        _require(False)

    def data(self, path):
        value = web_history._json(self.fetch(path, _DETAIL_LIMIT))
        _require(type(value) is dict and value.keys() == {"data"})
        return value["data"]

    def require_quiet(self):
        _require(self.data("/api/session/active") == {})
        _require(self.data("/api/experimental/job") == [])

    def check_member(self, row):
        ident = row.member.session_id
        route = "/api/session/" + ident
        _require(self.row(self.data(route)) == row)
        _require(self.data(route + "/inbox") == [])
        terminals = self.data(f"/api/experimental/session/{ident}/terminal")
        _require(type(terminals) is list)
        seen = set()
        for terminal in terminals:
            _require(
                type(terminal) is dict
                and type(pty := terminal.get("id")) is str
                and _PTY.fullmatch(pty) is not None
                and pty not in seen
                and terminal.get("sessionID") == ident
                and terminal.get("status") == "exited"
            )
            seen.add(pty)


def _tree(inventory, choice, directory, chat_id):
    # Validate edges before considering the selected closure, including a
    # selected child whose parent is not part of that closure.
    children, checked = defaultdict(list), set()
    for ident, row in inventory.items():
        parent = row.member.parent_id
        if parent is not None:
            children[parent].append(ident)
        chain = set()
        while ident is not None and ident not in checked:
            _require(ident not in chain and ident in inventory)
            chain.add(ident)
            ident = inventory[ident].member.parent_id
        checked.update(chain)

    selected = inventory.get(choice.session_id)
    _require(
        selected is not None
        and selected.catalog_revision == choice.revision
        and selected.member.archived is choice.archived
    )
    parent = selected.member.parent_id
    if parent is not None:
        _require(inventory[parent].in_scope(directory, choice.project))

    tree, pending = [], [choice.session_id]
    while pending:
        ident = pending.pop()
        row = inventory[ident]
        _require(
            len(tree) < _TREE_LIMIT
            and ident != chat_id
            and row.in_scope(directory, choice.project)
        )
        tree.append(row)
        pending.extend(sorted(children[ident], reverse=True))
    return tree, children


def _observe(peer, choice, chat_id):
    read = _Read(peer)
    identity, directory = choice.identity, peer.directory
    scope = (
        read.fetch,
        identity.endpoint,
        directory,
        identity.version,
        identity.native_pid,
    )
    _require(web_history._manager_evidence(*scope) == choice.project)
    before = read.inventory()
    tree, children = _tree(before, choice, directory, chat_id)
    # Independently exhaust the direct-child view, including leaves. A
    # discrepancy (including a newly visible foreign child) ends the attempt
    # without reading individual session, inbox or terminal records.
    for row in tree:
        ident = row.member.session_id
        _require(
            read.inventory(parent=ident)
            == {child: before[child] for child in children[ident]}
        )
    read.require_quiet()
    for row in tree:
        read.check_member(row)
    read.require_quiet()
    _require(read.inventory() == before)
    _require(web_history._manager_evidence(*scope) == choice.project)
    return TreeObservation(identity, tuple(row.member for row in tree))


def inspect_tree(source, choice, *, confirm_local, current_choice, deadline):
    """One exact host review and one counted native GET-only borrow, or None.

    The private foreground producer must show the entire scope and warning on
    its controlling terminal, returning this exact review only on a fresh
    local approval. ``current_choice()`` must return the identical retained
    catalog choice only while its original document and selection generation
    are current.
    Neither is a public callback. Denial, observed drift or uncertain borrow
    retirement releases no observation and does not retry. Even matching
    complete observations are not an atomic native snapshot or delete guard.
    """
    try:
        _require(
            os.environ.get("OC_BOX_CONTAINER") != "1"
            and type(source) is resident._paired_type()
            and resident._foreground(source)
            and type(choice) is resident._CatalogChoice
            and web_history._id(choice.session_id)
            and callable(confirm_local)
            and callable(current_choice)
            and resident._time(deadline)
        )
        binding = resident._source_binding(source)
        _require(
            resident._is_paired_binding(binding)
            and binding.identity is choice.identity
            and source.mint_retired
        )
        chat = source._selected
        attached = resident.owners._is_attached(binding.owner)
        directory = web_history._directory(
            binding.owner.workdir if attached else binding.owner.custody._scope.workdir
        )
        if attached and chat is None:
            pass
        else:
            _require(
                type(chat) is SelectedSession
                and directory == chat.directory
                and chat.session != choice.session_id
                and source._selected_project == choice.project[0]
            )
        deadline = min(deadline, monotonic() + resident._REVIEW_SECONDS)
        lost = False

        def live():
            nonlocal lost
            if not lost:
                lost = not (
                    monotonic() < deadline
                    and resident._foreground(source)
                    and resident._source_binding(source) is binding
                    and source._selected is chat
                    and source._selected_project == choice.project[0]
                    and current_choice() is choice
                )
            return not lost

        review = TreeScopeReview(
            choice.identity, choice.project[0], directory, choice.session_id
        )
        _require(live() and binding.owner._control_withheld())
        _require(
            confirm_local(review, deadline=deadline, cancelled=lambda: not live())
            is review
            and live()
        )
        with resident._borrow_paired(
            source, binding, choice.session_id, deadline=deadline, live=live, use=None
        ) as (peer, _):
            _require(peer.directory == directory)
            result = _observe(peer, choice, chat.session)
        _require(live() and source.mint_retired)
        return result
    except Exception:
        return None  # Do not expose foreign metadata, native replies or diagnostics.
