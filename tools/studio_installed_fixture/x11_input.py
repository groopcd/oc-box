"""Fixture-only XTEST gestures for fixed addressed Studio controls.

The caller owns disposable-guest admission and the explicit Send approval.
The pointer must already be on the approved control. XTEST routes through
the current seat, so the final samples and dispatch are not atomic.
"""

from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import dataclass
from enum import Enum
from functools import partial
import os
from pathlib import Path
import re
from struct import pack, unpack_from
from time import monotonic, sleep
from weakref import WeakSet

from . import archive_session_button, archive_workspace_button, manager_panel_navigation
from . import manager_sessions_actions, manager_storage_refresh
from . import stock_browser, stock_window, x11_collect as x11, x11_delivery as delivery
from . import terminal_attach_button, terminal_size_controls
from . import xorg_click_loader, xorg_click_supervisor, xorg_click_trace
from .x11_collect import _primary_mapping, _xtest_version


def _hit_dock_resize(
    binding, target, deadline, *, original_url, enabled, previous=None
):
    from . import manager_terminal_movement

    return manager_terminal_movement.hit_dock_resize(
        binding,
        target,
        deadline,
        original_url=original_url,
        enabled=enabled,
        previous=previous,
    )


def _hit_popout(binding, target, deadline, *, original_url, enabled, previous=None):
    from . import manager_terminal_movement

    return manager_terminal_movement.hit_popout(
        binding,
        target,
        deadline,
        original_url=original_url,
        enabled=enabled,
        previous=previous,
    )


def _hit_redock(binding, target, deadline, *, original_url, enabled, previous=None):
    from . import manager_terminal_movement

    return manager_terminal_movement.hit_redock(
        binding,
        target,
        deadline,
        original_url=original_url,
        enabled=enabled,
        previous=previous,
    )


def _popup_document(binding, deadline):
    from . import stock_terminal_window as term_window

    anchors = binding._anchors
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(
            read.bus_id() == anchors.bus_id, "x11-browser-document-unverified"
        )
        frames = term_window._frames(
            read, anchors, binding._child.pid, binding._labels, 2
        )
        (popup_frame,) = frames - {anchors.frame}
        popup = term_window._chrome(
            read,
            anchors,
            popup_frame,
            stock_window._BLANK_URL,
            term_window._TITLE,
            popup=True,
        )
        return popup.document


def _frame_count(binding, deadline):
    anchors = binding._anchors
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(
            read.bus_id() == anchors.bus_id, "x11-browser-document-unverified"
        )
        return sum(
            1
            for node in read.children(anchors.app)
            if not stock_window._is_chromium_status_overlay(read, node)
        )


_ACTIVE = WeakSet()
_CORE_BUTTONS = (1 << 2) | (1 << 3)
# web_manager_page.chat_html: the enclosing layout div can flatten in AX.
_CHAT_CHOICE = stock_window.MarkupStep(
    "div", stock_window._STRUCTURE, ("id", "studio-chat-choice"), may_flatten=True
)
_LAUNCH_STATUS = stock_window.MarkupStep(
    "p", frozenset({"status bar"}), ("id", "studio-launch")
)
_PANELS_BUTTON = stock_window.MarkupStep(
    "button", frozenset({"push button"}), ("id", "studio-approval-check")
)
_REVIEWED_DOCUMENT = (
    "Manager document verified. Type APPROVE in the launcher terminal, "
    "then select Show approved panels here."
)
_APPROVED_PANELS = "Approved workspace reads are available."


class _ViewButton(Enum):
    ORIGINAL = ("studio-open-stock", "Original OpenCode", "toggle button")
    CHAT = ("studio-open-chat", "Chat", "toggle button")
    REFRESH = ("studio-refresh-chat", "Refresh transcript", "push button")
    PANELS = ("studio-approval-check", "Show approved panels", "push button")
    WORKSPACE_BACKUP = ("workspace-backup", "Request: Back up workspace", "push button")
    WORKSPACE_RESTORE = (
        "workspace-restore",
        "Request: Restore workspace",
        "push button",
    )
    CHECK_ORIGINAL = ("studio-check-turn", "Check turn", "push button")
    SESSION_BACKUP_SELECT = (
        "session-backup-select",
        "Select for backup",
        "push button",
    )
    SESSION_BACKUP_REQUEST = (
        "session-backup-request",
        "Request: Back up sessions",
        "push button",
    )
    TERMINAL_ATTACH = (
        terminal_attach_button.ROLE,
        terminal_attach_button.LABEL,
        "push button",
    )
    TERMINAL_SIZE = (
        terminal_size_controls.ROLE,
        terminal_size_controls.LABEL,
        "push button",
    )
    TERMINAL_DOCK_RESIZE = (
        xorg_click_supervisor._TERMINAL_DOCK_RESIZE_ROLE,
        "Resize local client",
        "push button",
    )
    TERMINAL_POPOUT = (
        xorg_click_supervisor._TERMINAL_POPOUT_ROLE,
        "Open in new window",
        "push button",
    )
    TERMINAL_REDOCK = (
        xorg_click_supervisor._TERMINAL_REDOCK_ROLE,
        "Return to dock and close window",
        "push button",
    )
    STORAGE_REFRESH = (
        manager_storage_refresh.ROLE,
        manager_storage_refresh.LABEL,
        "push button",
    )
    STORAGE_MEASURE = (
        manager_storage_refresh.MEASURE_ROLE,
        manager_storage_refresh.MEASURE_LABEL,
        "push button",
    )
    SESSIONS_REFRESH = (
        manager_sessions_actions.REFRESH,
        manager_sessions_actions.REFRESH_LABEL,
        "push button",
    )
    SESSIONS_FAVORITE = (
        manager_sessions_actions.FAVORITE,
        manager_sessions_actions.FAVORITE_LABEL,
        "push button",
    )
    SESSIONS_TREE = (
        manager_sessions_actions.INSPECT,
        manager_sessions_actions.INSPECT_LABEL,
        "push button",
    )


_VIEW_ROLES = {
    _ViewButton.ORIGINAL: "open-original",
    _ViewButton.CHAT: "return-chat",
    _ViewButton.REFRESH: "refresh-chat",
    _ViewButton.PANELS: "show-panels",
    _ViewButton.WORKSPACE_BACKUP: "workspace-backup",
    _ViewButton.WORKSPACE_RESTORE: "workspace-restore",
    _ViewButton.CHECK_ORIGINAL: "check-original-turn",
    _ViewButton.SESSION_BACKUP_SELECT: "session-backup-select",
    _ViewButton.SESSION_BACKUP_REQUEST: "session-backup-request",
    _ViewButton.TERMINAL_ATTACH: terminal_attach_button.ROLE,
    _ViewButton.TERMINAL_SIZE: terminal_size_controls.ROLE,
    _ViewButton.TERMINAL_DOCK_RESIZE: xorg_click_supervisor._TERMINAL_DOCK_RESIZE_ROLE,
    _ViewButton.TERMINAL_POPOUT: xorg_click_supervisor._TERMINAL_POPOUT_ROLE,
    _ViewButton.TERMINAL_REDOCK: xorg_click_supervisor._TERMINAL_REDOCK_ROLE,
    _ViewButton.STORAGE_REFRESH: manager_storage_refresh.ROLE,
    _ViewButton.STORAGE_MEASURE: manager_storage_refresh.MEASURE_ROLE,
    _ViewButton.SESSIONS_REFRESH: manager_sessions_actions.REFRESH,
    _ViewButton.SESSIONS_FAVORITE: manager_sessions_actions.FAVORITE,
    _ViewButton.SESSIONS_TREE: manager_sessions_actions.INSPECT,
}
_PAIRED_PANEL_HITS = {
    _ViewButton.TERMINAL_ATTACH: terminal_attach_button.hit,
    _ViewButton.TERMINAL_SIZE: terminal_size_controls.hit,
    _ViewButton.TERMINAL_DOCK_RESIZE: _hit_dock_resize,
    _ViewButton.TERMINAL_POPOUT: _hit_popout,
    _ViewButton.TERMINAL_REDOCK: _hit_redock,
    _ViewButton.STORAGE_REFRESH: manager_storage_refresh.hit,
    _ViewButton.STORAGE_MEASURE: manager_storage_refresh.hit_measure,
    _ViewButton.SESSIONS_REFRESH: manager_sessions_actions.hit_refresh,
    _ViewButton.SESSIONS_FAVORITE: manager_sessions_actions.hit_favorite,
    _ViewButton.SESSIONS_TREE: manager_sessions_actions.hit_inspect,
}
_ARCHIVE_HITS = {
    _ViewButton.WORKSPACE_BACKUP: archive_workspace_button.hit,
    _ViewButton.WORKSPACE_RESTORE: archive_workspace_button.hit_restore,
    _ViewButton.SESSION_BACKUP_SELECT: archive_session_button.hit_select,
    _ViewButton.SESSION_BACKUP_REQUEST: archive_session_button.hit_request,
}


@dataclass(frozen=True, slots=True)
class _OriginalSend:
    tab: stock_window._ExistingTab
    native_origin: str
    root: str
    path: tuple

    def check(self, point, deadline, *, enabled):
        if enabled:
            delivery._require(
                self.tab.qualify_original_send(
                    native_origin=self.native_origin,
                    root=self.root,
                    point=point,
                    deadline=deadline,
                )
                == self.path,
                "x11-original-send-target-changed",
            )
        else:
            # The native Send button may become Stop. The original visible
            # iframe, document, and selected root must still be present.
            self.tab.original_send_remains(
                self.path,
                native_origin=self.native_origin,
                root=self.root,
                deadline=deadline,
            )
        return self.path


class ClickUnconfirmed(RuntimeError):
    """A dispatch may have taken effect. Never retry this action."""


def _core_window(wire, target, deadline):
    request = pack("<BBHI", 3, 0, 2, target.window)  # GetWindowAttributes
    reply = wire.exchange(request, deadline).reply
    delivery._require(
        len(reply) == 44
        and unpack_from("<H", reply, 12)[0] == 1  # InputOutput
        and reply[26] == 2  # Viewable
        and (unpack_from("<I", reply, 32)[0] & _CORE_BUTTONS) == _CORE_BUTTONS,
        "x11-core-button-target-unverified",
    )
    # allEventMasks shows core selection on the window, not which client will
    # receive an event. The separate RECORD verifier still refuses XI2.


def _hit(binding, control, target, deadline, *, path=None, enabled):
    """Check the exact Chat button hit without invoking accessible actions."""
    category = "x11-chat-send-hit-unverified"
    anchors = binding._anchors
    delivery._require(
        (control.socket_path, control.bus_id, control.document)
        == (binding._bus[0], anchors.bus_id, anchors.document),
        category,
    )
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(read.bus_id() == anchors.bus_id, category)
        if enabled:
            current = stock_window._chat_send_path(read, anchors.document)
            delivery._require(
                current[-1] == control.button and (path is None or current == path),
                category,
            )
            path = current
        else:
            # A real Send can disable the same button. Require its same shown
            # ancestry and hit, without requiring that it can be clicked again.
            parent = anchors.document
            for node in path:
                delivery._require(
                    node in read.children(parent) and stock_window._shown(read, node),
                    category,
                )
                parent = node
            button = control.button
            markup = read.markup(button)
            delivery._require(
                read.role(button) == "push button"
                and read.name(button) in ("Send", " Send")
                and markup.get("tag") == "button"
                and markup.get("class") == "send",
                category,
            )
        hit = read._query(
            "call",
            anchors.document,
            "org.a11y.atspi.Component",
            "GetAccessibleAtPoint",
            b"(so)",
            "iiu",
            str(target.root_x),
            str(target.root_y),
            "0",
        )
        expected = f'"{control.button[0]}" "{control.button[1]}"'.encode("ascii")
        if hit != expected and getattr(read, "_document_url_attribute", None) == "URI":
            node = stock_window._reference(hit.split(b" "))
            if (
                node[0] == anchors.document[0]
                and read.role(node) == "static"
                and read.parent(node) == control.button
            ):
                hit = expected
        delivery._require(hit == expected, category)
    binding.recheck(deadline=deadline)
    return path


def _view_hit(binding, control, target, deadline, *, enabled, original_url=None):
    category = "x11-studio-view-hit-unverified"
    anchors = binding._anchors
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(read.bus_id() == anchors.bus_id, category)
        document = anchors.document
        tree = stock_window._TurnTree(read, document)
        if control in (_ViewButton.CHAT, _ViewButton.CHECK_ORIGINAL):
            path = stock_window._studio_view_path(
                tree,
                document,
                original_url
                if enabled or control is _ViewButton.CHECK_ORIGINAL
                else None,
            )
        elif enabled or control is _ViewButton.REFRESH:
            path = stock_window._studio_view_path(tree, document, None)
        else:
            # Opening Original may immediately hide Chat and disable Original.
            # The first-party toggle itself must still be shown at the same hit.
            path = tree.path(document, (stock_window._MAIN,))

        def button(parent, node_id, label, role, *, enabled):
            matches = [
                (node, actual_role, markup)
                for node, actual_role in tree.children(parent)
                if (markup := read.markup(node)).get("id") == node_id
            ]
            delivery._require(len(matches) == 1, category)
            node, actual_role, markup = matches[0]
            state = read.state(node)
            required = (stock_window._SHOWING, stock_window._VISIBLE)
            if enabled:
                required += (stock_window._ENABLED, stock_window._SENSITIVE)
            delivery._require(
                actual_role == role
                and markup == {"tag": "button", "id": node_id}
                and read.name(node) == label
                and stock_window._has(state, *required)
                and not stock_window._has(state, stock_window._EDITABLE),
                category,
            )
            return node

        if control in (
            _ViewButton.ORIGINAL,
            _ViewButton.CHAT,
            _ViewButton.CHECK_ORIGINAL,
        ):
            path = (document, *tree.path(path[1], (_CHAT_CHOICE,)))
            if control is not _ViewButton.CHECK_ORIGINAL:
                other = (
                    _ViewButton.CHAT
                    if control is _ViewButton.ORIGINAL
                    else _ViewButton.ORIGINAL
                )
                button(path[-1], *other.value, enabled=False)
        hit = button(path[-1], *control.value, enabled=enabled)
        delivery._require(
            read.at_point(document, (target.root_x, target.root_y)) == hit, category
        )
    binding.recheck(deadline=deadline)
    return (*path, hit)


def _panels_hit(binding, target, deadline, *, enabled, previous):
    """Bracket the exact first-party control and its permitted async transition."""
    category = "x11-studio-panels-hit-unverified"
    anchors = binding._anchors
    with binding._pinned_read(deadline=deadline) as read:
        delivery._require(read.bus_id() == anchors.bus_id, category)
        document = anchors.document
        tree = stock_window._TurnTree(read, document)
        path = tree.path(document, (stock_window._MAIN, _LAUNCH_STATUS))
        main, status = path[1:]
        gate = tree.locate(main, _PANELS_BUTTON)
        nav = tree.locate(main, manager_panel_navigation.NAV)

        def settled():
            now_gate = tree.locate(main, _PANELS_BUTTON)
            now_nav = tree.locate(main, manager_panel_navigation.NAV)
            return (
                path == previous[:-1]
                and (now_gate is None or not stock_window._shown(read, now_gate))
                and now_nav is not None
                and stock_window._shown(read, now_nav)
                and read.name(now_nav) == "Approved workspace panels"
                and tree.body((status,), _APPROVED_PANELS)[1] is not None
            )

        if not enabled and (gate is None or not stock_window._shown(read, gate)):
            # The trusted gesture may immediately hide its own button. The
            # settled state must still be in the same original outer main.
            delivery._require(settled(), category)
            path = previous
        else:
            still_before = False
            try:
                still_before = (
                    gate is not None
                    and (nav is None or not stock_window._shown(read, nav))
                    and stock_window._shown(read, gate)
                    and read.name(gate) == _ViewButton.PANELS.value[1]
                    and tree.body((status,), _REVIEWED_DOCUMENT)[1] is not None
                    and read.at_point(document, (target.root_x, target.root_y)) == gate
                )
            except stock_window.WindowUnverified:
                if enabled:
                    raise
            if not still_before and not enabled:
                # Chromium can hide Show approved panels mid-bracket between
                # the initial shown read and GetAccessibleAtPoint; verify the
                # settled post-click panel state in the same outer main.
                delivery._require(settled(), category)
                path = previous
            else:
                delivery._require(still_before, category)
                state = read.state(gate)
                delivery._require(
                    not stock_window._has(state, stock_window._EDITABLE)
                    and (
                        not enabled
                        or stock_window._has(
                            state, stock_window._ENABLED, stock_window._SENSITIVE
                        )
                    ),
                    category,
                )
                path = (*path, gate)
    binding.recheck(deadline=deadline)
    return path


def _press_release(wire, opcode, deadline):
    # XTEST 2.2 FakeInput (36 bytes each): CurrentTime, core device, and no
    # destination window, delay, or pointer motion. Send both events and the
    # ordered error-checking round trip in one bounded write.
    press = pack("<BBHBB30x", opcode, 2, 9, 4, 1)
    release = pack("<BBHBB30x", opcode, 2, 9, 5, 1)
    wire._send(press + release + x11._FOCUS, deadline)
    wire.sequence = (wire.sequence + 3) & 0xFFFF
    reply = wire.reply(wire.sequence, deadline)
    delivery._require(
        len(reply) == 32 and reply[1] <= 2, "x11-xtest-barrier-unverified"
    )


@contextmanager
def arm_chat_send(browser, binding, control, *, session, window, point, deadline):
    """Prepare a scoped, one-use ``dispatch()``; leaving the context closes it.

    The sealed driver must have the exact enrolled StockBrowser binding and
    its ``acquire_send_control()`` result. No pointer placement, refocus,
    keyboard entry, navigation or invitation handling is provided. For a live
    acceptance case, call ``dispatch()`` within the independently armed
    ``collect_click()`` with the same browser, binding, session, XID and point.
    An error or interruption after writing leaves the action uncertain.
    """
    delivery._require(
        type(control) is stock_window.SendControl, "x11-xtest-admission-unverified"
    )
    with _arm_button(
        browser,
        binding,
        control,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
    ) as (dispatch, _):
        yield dispatch


def route_chat_send(
    browser,
    binding,
    control,
    *,
    session,
    window,
    point,
    devices,
    deadline,
    action_role,
):
    """Witness one first-party Chat click at the exact Xorg XI2 output callsite.

    The caller still owns tab enrollment and independent Send authorization.
    Return a routing receipt only after probe and input connection teardown.
    Neither a missing trace nor an unconfirmed click allows a second attempt.
    """
    delivery._require(
        type(control) is stock_window.SendControl
        and devices is not None
        and type(action_role) is str
        and action_role in ("primary", "repeat"),
        "x11-xtest-admission-unverified",
    )
    with _arm_button(
        browser,
        binding,
        control,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=devices,
        action_role=action_role,
    ) as (dispatch, target):
        routed = _route_click(dispatch, target)
    return routed


def route_original_send(browser, control, *, session, window, point, devices, deadline):
    """Witness one stock Original Send; never switch to an operator click."""
    delivery._require(
        type(browser) is stock_browser.StockBrowser
        and type(control) is _OriginalSend
        and type(control.tab) is stock_window._ExistingTab
        and browser._binding is control.tab
        and devices is not None,
        "x11-original-send-admission-unverified",
    )
    with _arm_button(
        browser,
        control.tab._manager,
        control,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=devices,
        action_role="primary_original_open_code",
    ) as (dispatch, target):
        return _route_click(dispatch, target)


def _route_click(dispatch, target):
    routed = dispatch()
    if type(routed) is not xorg_click_trace.RoutedClick or routed.target != target:
        raise ClickUnconfirmed("x11-xtest-click-unconfirmed")
    return routed


def click_original_open_code(
    browser, tab, *, session, window, point, deadline, xi2_devices=None
):
    """Deliver one click on the outer page's Original OpenCode toggle from Chat.

    Use the original manually enrolled tab and reviewed XID with the pointer
    already on the toggle. The default uses core delivery evidence; a pair
    of reviewed XI2 IDs selects the separate stock output witness.
    On an unconfirmed click, end this attempt; do not reissue it.
    """
    return _click_view(
        browser,
        tab,
        _ViewButton.ORIGINAL,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_chat_refresh_transcript(
    browser, tab, *, session, window, point, deadline, xi2_devices=None
):
    """Deliver one click on the shown first-party Chat's Refresh transcript.

    Use the original manually enrolled tab and reviewed XID with the pointer
    already on Refresh. Observe the settled transcript separately.
    On an unconfirmed click, end this attempt; do not reissue it.
    """
    return _click_view(
        browser,
        tab,
        _ViewButton.REFRESH,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_chat_from_original(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Return to Chat only from the same original root, with stock XI2 routing."""
    original = (
        stock_window._original_session_url(tab._url, native_origin, root)
        if type(tab) is stock_window._ExistingTab
        else None
    )
    delivery._require(
        original is not None and xi2_devices is not None,
        "x11-studio-view-tab-unverified",
    )
    return _click_view(
        browser,
        tab,
        _ViewButton.CHAT,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
        original_url=original,
    )


def click_check_original_turn(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Check one Original turn on its first-party button without another Send."""
    original = (
        stock_window._original_session_url(tab._url, native_origin, root)
        if type(tab) is stock_window._ExistingTab
        else None
    )
    delivery._require(
        original is not None and xi2_devices is not None,
        "x11-studio-view-tab-unverified",
    )
    return _click_view(
        browser,
        tab,
        _ViewButton.CHECK_ORIGINAL,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
        original_url=original,
    )


def click_terminal_attachment(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Deliver only the original document's request for host review."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.TERMINAL_ATTACH,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_terminal_size_controls(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Open only the original dock's exact-size disclosure."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.TERMINAL_SIZE,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_terminal_dock_resize(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Apply only the reviewed exact-size Resize local client click."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.TERMINAL_DOCK_RESIZE,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_terminal_popout(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Deliver only the docked Open in new window click."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.TERMINAL_POPOUT,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_terminal_redock(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Deliver only the popup's Return to dock and close window click."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.TERMINAL_REDOCK,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_storage_refresh(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Read inventory only on the held Storage panel."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.STORAGE_REFRESH,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_storage_measure(
    browser, tab, *, native_origin, root, session, window, point, deadline, xi2_devices
):
    """Use only the separately scheduled Measure usage button."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.STORAGE_MEASURE,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_session_card(
    browser,
    tab,
    *,
    favorite,
    native_origin,
    root,
    session,
    window,
    point,
    deadline,
    xi2_devices,
):
    """Use only the two closed Sessions controls."""
    delivery._require(type(favorite) is bool, "x11-studio-view-tab-unverified")
    control = (
        _ViewButton.SESSIONS_FAVORITE if favorite else _ViewButton.SESSIONS_REFRESH
    )
    return _click_paired_panel_control(
        browser,
        tab,
        control,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def click_session_tree(
    browser,
    tab,
    *,
    native_origin,
    root,
    session,
    window,
    point,
    deadline,
    xi2_devices,
):
    """Route only the fixed archived fixture's Inspect tree proposal."""
    return _click_paired_panel_control(
        browser,
        tab,
        _ViewButton.SESSIONS_TREE,
        native_origin=native_origin,
        root=root,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def _click_paired_panel_control(
    browser,
    tab,
    control,
    *,
    native_origin,
    root,
    session,
    window,
    point,
    deadline,
    xi2_devices,
):
    original = (
        stock_window._original_session_url(tab._url, native_origin, root)
        if type(tab) is stock_window._ExistingTab
        else None
    )
    delivery._require(
        original is not None and xi2_devices is not None,
        "x11-studio-view-tab-unverified",
    )
    return _click_view(
        browser,
        tab,
        control,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
        original_url=original,
    )


def click_show_approved_panels(
    browser, tab, *, session, window, point, deadline, xi2_devices
):
    """Redeem the independently approved document with one traced stock click."""
    delivery._require(xi2_devices is not None, "x11-studio-view-tab-unverified")
    return _click_view(
        browser,
        tab,
        _ViewButton.PANELS,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def route_workspace_backup(
    browser, tab, *, session, window, point, deadline, xi2_devices
):
    """Witness one original-document proposal; the host still owns the writer."""
    delivery._require(xi2_devices is not None, "x11-studio-view-tab-unverified")
    return _click_view(
        browser,
        tab,
        _ViewButton.WORKSPACE_BACKUP,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def route_workspace_restore(
    browser, tab, *, session, window, point, deadline, xi2_devices
):
    """Witness the restore proposal without providing its host approval."""
    delivery._require(xi2_devices is not None, "x11-studio-view-tab-unverified")
    return _click_view(
        browser,
        tab,
        _ViewButton.WORKSPACE_RESTORE,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def route_session_backup_select(
    browser, tab, *, session, window, point, deadline, xi2_devices
):
    """Select only the separately seeded session backup tree on the original tab."""
    delivery._require(xi2_devices is not None, "x11-studio-view-tab-unverified")
    return _click_view(
        browser,
        tab,
        _ViewButton.SESSION_BACKUP_SELECT,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def route_session_backup_request(
    browser, tab, *, session, window, point, deadline, xi2_devices
):
    """Propose only the selected tree backup; host review remains separate."""
    delivery._require(xi2_devices is not None, "x11-studio-view-tab-unverified")
    return _click_view(
        browser,
        tab,
        _ViewButton.SESSION_BACKUP_REQUEST,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def route_workspace_panel(
    browser, tab, *, panel, session, window, point, deadline, xi2_devices
):
    """Navigate to an already approved panel; prove the resulting view separately."""
    delivery._require(
        type(panel) is manager_panel_navigation.Panel and xi2_devices is not None,
        "x11-studio-view-tab-unverified",
    )
    return _click_view(
        browser,
        tab,
        panel,
        session=session,
        window=window,
        point=point,
        deadline=deadline,
        xi2_devices=xi2_devices,
    )


def _click_view(
    browser,
    tab,
    control,
    *,
    session,
    window,
    point,
    deadline,
    xi2_devices,
    original_url=None,
):
    delivery._require(
        type(control) in (_ViewButton, manager_panel_navigation.Panel)
        and type(tab) is stock_window._ExistingTab
        and type(browser) is stock_browser.StockBrowser
        and browser._binding is tab
        and tab._armed
        and tab._spent
        and tab._child is not None
        and type(tab._manager) is stock_window._WindowBinding
        and tab._manager._child is tab._child,
        "x11-studio-view-tab-unverified",
    )
    binding = tab._manager
    role = (
        control.value[0]
        if type(control) is manager_panel_navigation.Panel
        else _VIEW_ROLES[control]
    )
    attempted = False
    try:
        with _arm_button(
            browser,
            binding,
            control,
            session=session,
            window=window,
            point=point,
            deadline=deadline,
            xi2_devices=xi2_devices,
            original_url=original_url,
            action_role=None if xi2_devices is None else role,
        ) as (dispatch, target):
            if xi2_devices is not None:
                return _route_click(dispatch, target)
            with x11.collect_click(
                browser,
                binding,
                session=session,
                window=window,
                point=point,
                deadline=deadline,
            ) as observed:
                dispatch()
                attempted = True
            pair = observed.receipt
            delivery._require(
                type(pair) is delivery.DeliveredPair and pair.target == target,
                "x11-studio-view-delivery-unverified",
            )
    except delivery.DeliveryUnverified:
        if attempted:
            raise ClickUnconfirmed("x11-xtest-click-unconfirmed") from None
        raise


@contextmanager
def _arm_button(
    browser,
    binding,
    control,
    *,
    session,
    window,
    point,
    deadline,
    xi2_devices=None,
    original_url=None,
    action_role=None,
):
    now = monotonic()
    delivery._require(
        type(browser) is stock_browser.StockBrowser
        and type(binding) is stock_window._WindowBinding
        and type(control)
        in (
            stock_window.SendControl,
            _ViewButton,
            _OriginalSend,
            manager_panel_navigation.Panel,
        )
        and (
            (
                control
                in (
                    _ViewButton.CHAT,
                    _ViewButton.CHECK_ORIGINAL,
                    _ViewButton.TERMINAL_ATTACH,
                    _ViewButton.TERMINAL_SIZE,
                    _ViewButton.TERMINAL_DOCK_RESIZE,
                    _ViewButton.TERMINAL_POPOUT,
                    _ViewButton.TERMINAL_REDOCK,
                    _ViewButton.STORAGE_REFRESH,
                    _ViewButton.STORAGE_MEASURE,
                    _ViewButton.SESSIONS_REFRESH,
                    _ViewButton.SESSIONS_FAVORITE,
                    _ViewButton.SESSIONS_TREE,
                )
            )
            == (type(original_url) is str)
        )
        and ((xi2_devices is not None) == (type(action_role) is str))
        and browser._binding
        and browser._navigation_started
        and browser not in _ACTIVE
        and type(window) is int
        and 0 < window <= delivery._CARD32
        and type(point) is tuple
        and len(point) == 2
        and all(type(n) is int and 0 <= n <= 32767 for n in point)
        and type(deadline) in (float, int)
        and now < deadline < float("inf")
        and (
            xi2_devices is None
            or (
                type(xi2_devices) is tuple
                and len(xi2_devices) == 2
                and all(
                    type(device) is int and 1 < device <= 0xFFFF
                    for device in xi2_devices
                )
                and xi2_devices[0] != xi2_devices[1]
            )
        ),
        "x11-xtest-admission-unverified",
    )
    if xi2_devices is None:
        delivery._require(
            xorg_click_loader._ACTOR.get() is None, "x11-traced-action-required"
        )
    deadline = min(deadline, now + x11._MAX_SECONDS)
    spent = attempted = False
    _ACTIVE.add(browser)
    try:
        env = stock_browser._environment(browser._home, browser._desktop)
        display, auth = env.get("DISPLAY"), env.get("XAUTHORITY")
        delivery._require(
            env.get("XDG_SESSION_TYPE") == "x11"
            and "WAYLAND_DISPLAY" not in env
            and isinstance(display, str)
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", display)
            and auth is not None,
            "x11-xtest-desktop-unverified",
        )
        pid = browser.check_current()
        seat = x11._login_session(session, display, deadline)
        with ExitStack() as files:
            display_number = display[1:]
            socket_path = x11._X_SOCKETS / ("X" + display_number)
            raw = x11._connect(files, socket_path, deadline)
            server = x11._Server(files, socket_path, raw)

            def same_session(bound):
                x11._remaining(bound)
                delivery._require(
                    x11._login_session(
                        session, display, bound, server_pid=server.peer[0]
                    )
                    == seat,
                    "x11-xtest-seat-changed",
                )
                server.current()

            same_session(deadline)
            cookie, authority = x11._authority(
                files,
                Path(auth),
                display_number,
                server=server,
                vt=seat[1],
                deadline=deadline,
            )
            wire = x11._Wire(raw, cookie, deadline)
            del cookie
            delivery._require(wire.root != window, "x11-xtest-recipient-unverified")
            xres, record = x11._versions(wire, deadline)
            xtest = x11._extension(wire, b"XTEST", deadline)
            delivery._require(
                xtest not in (xres, record), "x11-xtest-opcode-unverified"
            )
            _xtest_version(wire, xtest, deadline)
            base = x11._recipient(wire, xres, window, pid, deadline)
            target = delivery.Target(pid, base, window, wire.root, *point)

            def sample(bound, *, expected=None, enabled):
                same_session(bound)
                x11._authority_current(authority, bound)
                if (
                    control
                    in (_ViewButton.TERMINAL_REDOCK, _ViewButton.TERMINAL_POPOUT)
                    and not enabled
                ):
                    path = _PAIRED_PANEL_HITS[control](
                        binding,
                        target,
                        bound,
                        original_url=original_url,
                        enabled=False,
                        previous=None if expected is None else expected[1],
                    )
                    transitioned = _frame_count(binding, bound) == (
                        1 if control is _ViewButton.TERMINAL_REDOCK else 2
                    )
                    if expected is not None and transitioned:
                        delivery._require(
                            path == expected[1], "x11-xtest-target-changed"
                        )
                        _primary_mapping(wire, bound)
                        server.current()
                        wire.quiet(bound)
                        return expected
                if control is _ViewButton.TERMINAL_REDOCK:
                    rect = x11._browser_point(
                        browser,
                        binding,
                        target,
                        bound,
                        document=_popup_document(binding, bound),
                    )
                else:
                    rect = x11._browser_point(browser, binding, target, bound)
                if type(control) is stock_window.SendControl:
                    path = _hit(
                        binding,
                        control,
                        target,
                        bound,
                        path=None if expected is None else expected[1],
                        enabled=enabled,
                    )
                elif type(control) is _OriginalSend:
                    delivery._require(
                        browser._binding is control.tab
                        and control.tab._manager is binding,
                        "x11-original-send-target-changed",
                    )
                    path = control.check(point, bound, enabled=enabled)
                elif control is _ViewButton.PANELS:
                    path = _panels_hit(
                        binding,
                        target,
                        bound,
                        enabled=enabled,
                        previous=None if expected is None else expected[1],
                    )
                elif type(control) is _ViewButton and control in _ARCHIVE_HITS:
                    path = _ARCHIVE_HITS[control](
                        binding,
                        target,
                        bound,
                        enabled=enabled,
                        previous=None if expected is None else expected[1],
                    )
                elif type(control) is _ViewButton and control in _PAIRED_PANEL_HITS:
                    path = _PAIRED_PANEL_HITS[control](
                        binding,
                        target,
                        bound,
                        original_url=original_url,
                        enabled=enabled,
                        previous=None if expected is None else expected[1],
                    )
                elif type(control) is manager_panel_navigation.Panel:
                    path = manager_panel_navigation.hit(
                        binding,
                        target,
                        bound,
                        panel=control,
                        previous=None if expected is None else expected[1],
                    )
                else:
                    path = _view_hit(
                        binding,
                        control,
                        target,
                        bound,
                        enabled=enabled,
                        original_url=original_url,
                    )
                delivery._require(
                    expected is None or (rect, path) == expected,
                    "x11-xtest-target-changed",
                )
                delivery._require(
                    x11._recipient(wire, xres, window, pid, bound) == base,
                    "x11-xtest-recipient-changed",
                )
                if xi2_devices is None:
                    _core_window(wire, target, bound)
                _primary_mapping(wire, bound)
                x11._covers_document(wire, target, rect, bound)
                if not (
                    control is _ViewButton.TERMINAL_POPOUT
                    and not enabled
                    and _frame_count(binding, bound) == 2
                ):
                    x11._pointer(wire, target, bound)
                server.current()
                wire.quiet(bound)
                return rect, path

            initial = sample(deadline, enabled=True)

            def dispatch():
                nonlocal spent, attempted
                delivery._require(not spent, "x11-xtest-action-unavailable")
                spent = True
                if xi2_devices is None:
                    delivery._require(
                        xorg_click_loader._ACTOR.get() is None,
                        "x11-traced-action-required",
                    )
                bound = min(deadline, monotonic() + x11._WIRE_SECONDS)
                try:
                    sample(bound, expected=initial, enabled=True)
                    x11._remaining(bound)
                except (
                    OSError,
                    stock_browser.BrowserUnverified,
                    stock_window.WindowUnverified,
                ):
                    raise delivery.DeliveryUnverified(
                        "x11-xtest-target-unverified"
                    ) from None
                try:
                    witness = nullcontext()
                    if xi2_devices is not None:
                        device, source = xi2_devices
                        window_transition = control in (
                            _ViewButton.TERMINAL_POPOUT,
                            _ViewButton.TERMINAL_REDOCK,
                        )
                        witness = xorg_click_trace.collect_output_click(
                            server,
                            wire,
                            target,
                            xres_opcode=xres,
                            device=device,
                            source=source,
                            arm_probe=partial(
                                xorg_click_loader.arm_probe, action_role=action_role
                            ),
                            deadline=bound,
                            **(
                                {"allow_window_transition": True}
                                if window_transition
                                else {}
                            ),
                        )
                    with witness as observed:
                        if observed is not None:
                            sample(bound, expected=initial, enabled=True)
                        window = (
                            nullcontext()
                            if observed is None
                            else observed.dispatch_window()
                        )
                        with window:
                            attempted = True
                            _press_release(wire, xtest, bound)
                            if observed is not None:
                                sleep(min(0.05, max(0, bound - monotonic())))
                        sample(bound, expected=initial, enabled=False)
                    return None if observed is None else observed.receipt
                except (
                    OSError,
                    delivery.DeliveryUnverified,
                    stock_browser.BrowserUnverified,
                    stock_window.WindowUnverified,
                ):
                    if attempted:
                        raise ClickUnconfirmed("x11-xtest-click-unconfirmed") from None
                    raise

            yield dispatch, target
    except (OSError, stock_browser.BrowserUnverified, stock_window.WindowUnverified):
        if attempted:
            raise ClickUnconfirmed("x11-xtest-click-unconfirmed") from None
        raise delivery.DeliveryUnverified("x11-xtest-transport-unverified") from None
    finally:
        spent = True
        _ACTIVE.remove(browser)
