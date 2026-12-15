"""One original-document archive proposal or read-only tree inspection."""

import base64
from dataclasses import dataclass, field
import hmac
from threading import Event, Lock
from time import monotonic

if __package__:
    from . import web_manager_ingress as ingress, web_manager_owner as owners
    from . import web_manager_resident_sessions as native
    from . import web_manager_tree_preflight as tree
    from .web_manager_operations import Operation, Outcome
else:
    import web_manager_ingress as ingress
    import web_manager_owner as owners
    import web_manager_resident_sessions as native
    import web_manager_tree_preflight as tree
    from web_manager_operations import Operation, Outcome


_DOMAIN = b"oc-box/studio-manager/session-archive-"
_TREE_DOMAIN = b"oc-box/studio-manager/session-tree-"
_TREE_SLICE = 0.1
_TREE_FRESH = 0.4
_ACTIONS = {
    ord("a"): Operation.SESSION_ARCHIVE,
    ord("u"): Operation.SESSION_UNARCHIVE,
    ord("d"): Operation.SESSION_DELETE_TREE,
}
_RESULTS = {Outcome.COMPLETED: b"s", Outcome.REFUSED: b"n", Outcome.UNCERTAIN: b"u"}
_MESSAGES = {
    b"s": "Verified the requested session archive state.",
    b"n": "No session archive write was admitted.",
    b"u": "The session archive change could not be verified. Do not retry.",
}


def _mac(key, stage, data=b""):
    return hmac.digest(key, _DOMAIN + stage + b"/v1\0" + data, "sha256")


def _tree_mac(key, stage, data=b""):
    return hmac.digest(key, _TREE_DOMAIN + stage + b"/v1\0" + data, "sha256")


@dataclass(eq=False, slots=True, repr=False)
class _Catalog:
    nonce: bytes
    rows: tuple
    expires: float
    spent: bool = False


@dataclass(eq=False, slots=True, repr=False)
class _Review:
    catalog: _Catalog
    target: native._CatalogChoice
    operation: Operation
    deadline: float
    expires: float
    checked: set
    ready: bool = False
    started: bool = False
    result: bytes = b"p"


@dataclass(eq=False, slots=True, repr=False)
class _TreeReview:
    catalog: _Catalog
    target: native._CatalogChoice
    deadline: float
    seen: float
    done: Event = field(default_factory=Event)
    started: bool = False
    result: bytes | None = None


class SessionProposals:
    def __init__(self, document, grant, read_key):
        self._document, self._grant = document, grant
        self._key = _mac(read_key, b"key")
        self._tree_key = _tree_mac(read_key, b"key")
        attached = owners._is_attached(document._owner)
        self._source = (
            document._owner._reviewed_gateway
            if attached
            else document._owner._producer._reviewed_gateway
        )
        self._delete_enabled = attached
        self._catalog = self._review = self._tree = None
        self._lock = Lock()

    def _live(self):
        # Never take the read-grant lock while holding this broker's lock.
        return (
            self._key is not None
            and not self._document._closed.is_set()
            and monotonic() < self._grant.expires_at
            and self._document._coordinator._live()
        )

    def close(self):
        with self._lock:
            self._key = self._tree_key = self._catalog = self._review = None
            if self._tree is not None:
                self._tree.done.set()

    def invalidate_catalog(self):
        with self._lock:
            self._catalog = None
            if self._tree is not None:
                self._tree.done.set()

    def offer_catalog(self, nonce, rows, *, deadline):
        """Only after the exact approved read response and its worker retire."""
        with self._lock:
            if self._live() and monotonic() < deadline:
                self._catalog = _Catalog(
                    nonce, rows, min(self._grant.expires_at, monotonic() + 40)
                )

    def take_backup_choice(self, nonce, index):
        with self._lock:
            catalog = self._catalog
            if (
                not self._live()
                or catalog is None
                or catalog.spent
                or monotonic() >= catalog.expires
                or self._tree is not None
                or (self._review is not None and self._review.result == b"p")
                or not hmac.compare_digest(nonce, catalog.nonce)
                or not 0 <= index < len(catalog.rows)
            ):
                return None
            catalog.spent = True
            return catalog, catalog.rows[index]

    def backup_choice_current(self, selection):
        with self._lock:
            return (
                selection is not None
                and self._catalog is selection[0]
                and self._catalog.spent
                and any(row is selection[1] for row in self._catalog.rows)
                and self._live()
                and monotonic() < self._catalog.expires
            )

    def dispatch(self, request):
        document, exchange = self._document, request._exchange
        coord = document._coordinator
        active = getattr(coord._active, "registration", None)
        if (
            request.role is not ingress.ports.Role.MANAGER
            or request.origin != self._grant.scope.manager_origin
            or request._native_cookie is not None
            or type(exchange) is not ingress._RequestExchange
            or exchange.snapshot is not document._snapshot
            or getattr(coord._active, "exchange", None) is not exchange
            or active is None
            or active[0] is not coord._manager
            or not exchange.current(request)
            or not document._observe_grant(self._grant, deadline=exchange.deadline)
        ):
            return
        token, word, proof = request.fields
        if request.operation is ingress.Operation.SESSION_TREE_INSPECT:
            self._inspect(request, token, word, proof)
            return
        with self._lock:
            if not self._live() or not exchange.local(request):
                return
            now = monotonic()
            if self._review is not None and now >= self._review.expires:
                self._review = None
            if request.operation is ingress.Operation.SESSION_ACTION_STATUS:
                self._status(request, token, word, proof)
                return
            catalog = self._catalog
            if (
                request.operation is not ingress.Operation.SESSION_ACTION_PROPOSE
                or catalog is None
                or catalog.spent
                or now >= catalog.expires
                or self._tree is not None
                or (self._review is not None and self._review.result == b"p")
                or not hmac.compare_digest(token, catalog.nonce)
                or not hmac.compare_digest(
                    proof, _mac(self._key, b"propose", token + word)
                )
                or word[0] not in _ACTIONS
                or word[1] >= len(catalog.rows)
                or any(word[2:])
            ):
                return
            target, operation = catalog.rows[word[1]], _ACTIONS[word[0]]
            if operation is Operation.SESSION_DELETE_TREE:
                if not self._delete_enabled:
                    return
            elif (operation is Operation.SESSION_ARCHIVE) is target.archived:
                return
            catalog.spent = True
            review = _Review(
                catalog,
                target,
                operation,
                min(catalog.expires, now + 30),
                min(self._grant.expires_at, now + 45),
                set(),
            )
            accepted = False

            def retired(confirmed):
                with self._lock:
                    if self._review is review:
                        if confirmed is True and accepted and self._live():
                            review.ready = True
                        else:
                            self._review = None
                return confirmed is True

            if not coord._workers.on_retirement(active[2], retired):
                return
            self._review = review
            accepted = exchange._write_session_action(request, None, review.deadline)

    def _inspect(self, request, token, word, proof):
        """The one signed browser worker stays present until the host review ends."""
        exchange = request._exchange
        until = exchange.deadline + ingress._TREE_REVIEW_SECONDS
        if (
            exchange._tree_alive is None
            or exchange._write_tree_result is None
            or not exchange._tree_alive(request, until)
        ):
            return
        with self._lock:
            now = monotonic()
            catalog = self._catalog
            if (
                not self._live()
                or not exchange.local(request)
                or catalog is None
                or catalog.spent
                or now >= catalog.expires
                or self._tree is not None
                or (self._review is not None and self._review.result == b"p")
                or not hmac.compare_digest(token, catalog.nonce)
                or word[0] != ord("i")
                or word[1] >= len(catalog.rows)
                or any(word[2:])
                or not hmac.compare_digest(
                    proof, _tree_mac(self._tree_key, b"inspect", token + word)
                )
            ):
                return
            catalog.spent = True
            review = self._tree = _TreeReview(
                catalog,
                catalog.rows[word[1]],
                min(catalog.expires, self._grant.expires_at, until),
                now,
            )
        try:
            while exchange._tree_alive(request, review.deadline):
                with self._lock:
                    now = monotonic()
                    if not self._tree_current(review, now):
                        return
                    if review.done.is_set():
                        if review.result is None:
                            return
                        body = review.result + base64.urlsafe_b64encode(
                            _tree_mac(
                                self._tree_key, b"result", review.result + token + word
                            )
                        ).rstrip(b"=")
                        break
                    review.seen = now
                review.done.wait(min(_TREE_SLICE, max(0, review.deadline - now)))
            else:
                return
            # Do not publish a result to a replaced, revoked or disconnected
            # document even if the foreground already displayed its tree.
            if self._document._observe_grant(self._grant, deadline=review.deadline):
                with self._lock:
                    if self._tree_current(review, monotonic()):
                        exchange._write_tree_result(request, body, review.deadline)
        finally:
            with self._lock:
                if self._tree is review:
                    self._tree = None
                review.done.set()

    def _tree_current(self, review, now):
        # Called under the broker lock. The peer observation is produced only
        # by the request worker, never by borrowing its socket on the host TTY.
        return (
            self._tree is review
            and self._catalog is review.catalog
            and self._live()
            and now < review.deadline
        )

    def _status(self, request, token, nonce, proof):
        review = self._review
        if (
            review is None
            or not review.ready
            or len(review.checked) >= 8
            or nonce in review.checked
        ):
            return
        binding = token + nonce
        if not hmac.compare_digest(
            token, review.catalog.nonce
        ) or not hmac.compare_digest(proof, _mac(self._key, b"status", binding)):
            return
        review.checked.add(nonce)
        result = review.result
        if (
            result == b"p"
            and not review.started
            and (self._catalog is not review.catalog or monotonic() >= review.deadline)
        ):
            result = b"n"
            review.result = result
        tag = _mac(self._key, b"result", result + binding)
        request._exchange._write_session_action(
            request, result + base64.urlsafe_b64encode(tag).rstrip(b"="), review.expires
        )

    def service(self, terminal, *, held):
        """Run exclusively on the already-held original foreground."""
        if not owners._foreground(self._document._owner):
            return
        with self._lock:
            inspection = self._tree
            if inspection is not None:
                now = monotonic()
                if (
                    not self._tree_current(inspection, now)
                    or inspection.started
                    or inspection.done.is_set()
                    or now - inspection.seen >= _TREE_FRESH
                ):
                    return
                inspection.started = True
        if inspection is not None:
            self._inspect_local(terminal, inspection, held)
            return

        with self._lock:
            review = self._review
            if (
                not self._live()
                or self._tree is not None
                or review is None
                or not review.ready
                or review.started
                or review.result != b"p"
                or self._catalog is not review.catalog
                or monotonic() >= review.deadline
            ):
                return
            review.started = True

        def selected():
            with self._lock:
                return (
                    self._review is review
                    and self._catalog is review.catalog
                    and self._live()
                    and monotonic() < review.deadline
                )

        def confirm(plan, *, deadline, cancelled):
            if (
                not held()
                or cancelled()
                or type(plan) is not native.ResidentArchiveReview
            ):
                return None
            target = plan.target
            action = (
                "ARCHIVE"
                if plan.operation is Operation.SESSION_ARCHIVE
                else "UNARCHIVE"
            )
            terminal.discard_typeahead()
            terminal.write(
                f"\nStudio Sessions review: {action} {target.session_id}\n"
                f"Workspace: {target.identity.workspace_id}; native project: {target.project_id}\n"
                f"Directory: {target.directory!a}\n"
                f"Archive state: {'archived' if target.archived else 'not archived'} -> "
                f"{'archived' if action == 'ARCHIVE' else 'not archived'}\n"
                f"Reviewed revision: {plan.revision}\n{plan.warning}\n"
                f"Type {action} SESSION and press Enter to approve this exact change: ",
                deadline=deadline,
            )
            answer = terminal.line(
                deadline=deadline, cancelled=lambda: not held() or cancelled()
            )
            expected = (action + " SESSION").encode("ascii")
            return (
                plan
                if answer in (expected + b"\n", expected + b"\r\n")
                and held()
                and not cancelled()
                else None
            )

        if review.operation is Operation.SESSION_DELETE_TREE:
            self._delete_local(terminal, review, held)
            return

        result = b"u"
        try:
            target = native.review_target(
                self._source,
                review.target.session_id,
                choice=review.target,
                selected=selected,
                deadline=review.deadline,
                confirm_local=lambda target, **_: target if selected() else None,
            )
            result = (
                b"n"
                if target is None
                else _RESULTS[
                    native.review_archive(
                        target,
                        review.operation,
                        confirm_local=confirm,
                        deadline=review.deadline,
                    )
                ]
            )
        finally:
            with self._lock:
                if self._review is review:
                    review.result = result
        if held():
            terminal.write("\n" + _MESSAGES[result] + "\n", deadline=monotonic() + 3)

    def _delete_local(self, terminal, review, held):
        result = b"n"
        owner = self._document._owner
        session_id = review.target.session_id
        try:
            if not getattr(terminal, "interactive", True) or not owners._is_attached(
                owner
            ):
                return
            catalog = owner.session_catalog()
            preview = catalog.prepare_delete(session_id)
            members = [item["id"] for item in preview["sessions"]]
            warning = (preview.get("warning") or "").strip()
            terminal.discard_typeahead()
            terminal.write(
                f"\nStudio Sessions review: DELETE session tree {session_id}\n"
                f"Workspace: {owner.data['id']}\n"
                f"Sessions to delete ({len(members)}): {', '.join(members)}\n"
                + (warning + "\n" if warning else "")
                + f"Type DELETE {session_id} and press Enter to permanently delete this tree: ",
                deadline=review.deadline,
            )
            answer = terminal.line(
                deadline=review.deadline,
                cancelled=lambda: not held() or monotonic() >= review.deadline,
            )
            expected = f"DELETE {session_id}".encode("ascii")
            if answer not in (expected + b"\n", expected + b"\r\n") or not held():
                return
            catalog.delete(preview)
            result = b"s"
        except Exception:
            result = b"n"
        finally:
            with self._lock:
                if self._review is review:
                    review.result = result
        if held():
            terminal.write(
                "\n"
                + (
                    f"Deleted session tree {session_id}."
                    if result == b"s"
                    else "No session delete was admitted."
                )
                + "\n",
                deadline=monotonic() + 3,
            )

    def _inspect_local(self, terminal, review, held):
        def current_choice():
            if not held():
                return None
            with self._lock:
                now = monotonic()
                if (
                    self._tree_current(review, now)
                    and not review.done.is_set()
                    and now - review.seen < _TREE_FRESH
                ):
                    return review.target
            return None

        def confirm(scope, *, deadline, cancelled):
            if (
                type(scope) is not tree.TreeScopeReview
                or scope.identity is not review.target.identity
                or scope.session_id != review.target.session_id
                or scope.project_id != review.target.project[0]
                or cancelled()
                or current_choice() is not review.target
            ):
                return None
            terminal.discard_typeahead()
            terminal.write(
                f"\nStudio read-only tree inspection: {scope.session_id!a}\n"
                f"Workspace: {scope.identity.workspace_id}; native project: {scope.project_id!a}\n"
                f"Directory: {scope.directory!a}\n{scope.warning}\n"
                "Keep this Sessions page open. Type INSPECT TREE and press Enter to approve this read: ",
                deadline=deadline,
            )
            answer = terminal.line(
                deadline=deadline,
                cancelled=lambda: cancelled() or current_choice() is not review.target,
            )
            return (
                scope
                if answer in (b"INSPECT TREE\n", b"INSPECT TREE\r\n")
                and not cancelled()
                and current_choice() is review.target
                else None
            )

        result = None
        try:
            observed = tree.inspect_tree(
                self._source,
                review.target,
                confirm_local=confirm,
                current_choice=current_choice,
                deadline=review.deadline,
            )
            if current_choice() is not review.target:
                return
            if observed is None:
                result = b"n"
                return
            if (
                type(observed) is not tree.TreeObservation
                or observed.identity is not review.target.identity
            ):
                return
            # inspect_tree only publishes after the exact counted GET borrow
            # retires. Do not write member information to any browser channel.
            terminal.write(
                "\nVerified read-only session tree:\n", deadline=review.deadline
            )
            for member in observed.members:
                if current_choice() is not review.target:
                    return
                parent = "none" if member.parent_id is None else ascii(member.parent_id)
                terminal.write(
                    f"  {member.session_id!a}  parent={parent}"
                    f"  {'archived' if member.archived else 'not archived'}\n",
                    deadline=review.deadline,
                )
            if current_choice() is review.target:
                result = b"s"
        except (OSError, EOFError, TimeoutError):
            pass
        finally:
            with self._lock:
                if self._tree_current(review, monotonic()) and not review.done.is_set():
                    review.result = result
                review.done.set()
