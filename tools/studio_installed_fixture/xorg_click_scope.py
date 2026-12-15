"""Measure one already reviewed click on the admitted stock Xorg seat.

The installed guest driver owns boot, stock account, browser launch and
synthetic action review. The operator has already placed the idle pointer at
the exact reviewed point. Only the admitted local Xorg and AT-SPI endpoints
are consulted; this module never sends input or opens a trace.
"""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
from struct import pack, unpack_from
from threading import current_thread
from time import monotonic

from . import (
    manager_sessions_actions,
    manager_storage_refresh,
    stock_browser,
    stock_window,
    terminal_attach_button,
    terminal_size_controls,
    x11_collect as collect,
)
from . import xorg_click_trace as trace
from .x11_delivery import DeliveryUnverified, Target, _require, _uint
from .xorg_click_supervisor import (
    ClickScope,
    _HOME,
    _PANEL_ROLE_TAGS,
    _ROLES,
    _TERMINAL_DOCK_RESIZE_ROLE,
    _TERMINAL_POPOUT_ROLE,
    _TERMINAL_REDOCK_ROLE,
    _account,
)


_CATEGORY = "xorg-click-placement-unverified"
_DEVICES = "xorg-click-input-route-unverified"
_POINTER = "xorg-click-idle-pointer-unverified"
_ORIGINAL_ROLES = (
    "primary_original_open_code",
    "return-chat",
    "check-original-turn",
    terminal_attach_button.ROLE,
    terminal_size_controls.ROLE,
    _TERMINAL_DOCK_RESIZE_ROLE,
    _TERMINAL_POPOUT_ROLE,
    _TERMINAL_REDOCK_ROLE,
    manager_storage_refresh.ROLE,
    manager_storage_refresh.MEASURE_ROLE,
    manager_sessions_actions.REFRESH,
    manager_sessions_actions.FAVORITE,
    manager_sessions_actions.INSPECT,
)
_SOURCE_ERRORS = (
    OSError,
    AttributeError,
    KeyError,
    stock_browser.BrowserUnverified,
    stock_window.WindowUnverified,
)
_MASTER, _KEYBOARD, _XTEST = (
    b"Virtual core pointer",
    b"Virtual core keyboard",
    b"Virtual core XTEST pointer",
)


def _extensions(control, deadline):
    xres = collect._extension(control, b"X-Resource", deadline)
    xi = collect._extension(control, b"XInputExtension", deadline)
    xtest = collect._extension(control, b"XTEST", deadline)
    _require(len({xres, xi, xtest}) == 3, _DEVICES)
    for request, version in (
        (pack("<BBHBB2x", xres, 0, 2, 1, 2), (1, 2)),
        (pack("<BBHHH", xi, 47, 2, 2, 0), (2, 0)),
    ):
        reply = control.exchange(request, deadline).reply
        _require(len(reply) == 32 and unpack_from("<HH", reply, 8) == version, _DEVICES)
    return xres, xi, xtest


def _devices(control, xi, deadline):
    # XIAllDevices is the only unguessed native query for the named slave.
    # Keep only the unique stock route from this already scoped seat. The
    # bounded descriptor table and skipped capabilities never leave memory.
    rows = trace._query_devices(control, xi, 0, 32, deadline)
    masters = [ident for ident, row in rows.items() if row[0] == 1 and row[2]]
    sources = [ident for ident, row in rows.items() if row[4] == _XTEST]
    _require(len(masters) == len(sources) == 1, _DEVICES)
    master, source = masters[0], sources[0]
    _, keyboard, _, classes, name = rows[master]
    _require(
        name == _MASTER
        and classes > 0
        and keyboard not in (master, source)
        and keyboard in rows
        and rows[keyboard][:3] == (2, master, 1)
        and rows[keyboard][4] == _KEYBOARD
        and rows[source][:3] == (3, master, 1)
        and rows[source][3] > 0,
        _DEVICES,
    )
    return master, source


def _idle_pointer(control, target, xi, device, point, deadline):
    reply = control.exchange(
        pack("<BBHIH2x", xi, 40, 3, target.window, device), deadline
    ).reply
    _require(len(reply) >= 56 and reply[:2] == b"\x01\x28" and reply[32] == 1, _POINTER)
    root, child, x, y, win_x, win_y = unpack_from("<IIiiii", reply, 8)
    (buttons,) = unpack_from("<H", reply, 34)
    expected = tuple(n << 16 for n in (target.root_x, target.root_y, *point))
    _require(
        (root, child) == (target.root, 0)
        and (x, y, win_x, win_y) == expected
        and 1 <= buttons <= 8
        and len(reply) == 56 + buttons * 4
        and not any(reply[36:]),  # modifiers, group and *every* XI2 button
        _POINTER,
    )


def _role_hit(tab, target, role, deadline, native_origin, root):
    # Use the production fixture actor's existing read-only validators. Never
    # call its dispatch helpers or substitute a callback that can echo a role.
    from . import x11_input as actor

    binding = tab._manager
    sessions = {
        manager_sessions_actions.REFRESH: manager_sessions_actions.hit_refresh,
        manager_sessions_actions.FAVORITE: manager_sessions_actions.hit_favorite,
        manager_sessions_actions.INSPECT: manager_sessions_actions.hit_inspect,
    }
    if role in sessions:
        original = stock_window._original_session_url(tab._url, native_origin, root)
        _require(original is not None, _CATEGORY)
        return sessions[role](
            binding, target, deadline, original_url=original, enabled=True
        )
    if role in (manager_storage_refresh.ROLE, manager_storage_refresh.MEASURE_ROLE):
        original = stock_window._original_session_url(tab._url, native_origin, root)
        _require(original is not None, _CATEGORY)
        hit = (
            manager_storage_refresh.hit
            if role == manager_storage_refresh.ROLE
            else manager_storage_refresh.hit_measure
        )
        return hit(binding, target, deadline, original_url=original, enabled=True)
    if role in (
        _TERMINAL_DOCK_RESIZE_ROLE,
        _TERMINAL_POPOUT_ROLE,
        _TERMINAL_REDOCK_ROLE,
    ):
        from . import manager_terminal_movement

        original = stock_window._original_session_url(tab._url, native_origin, root)
        _require(original is not None, _CATEGORY)
        hit = {
            _TERMINAL_DOCK_RESIZE_ROLE: manager_terminal_movement.hit_dock_resize,
            _TERMINAL_POPOUT_ROLE: manager_terminal_movement.hit_popout,
            _TERMINAL_REDOCK_ROLE: manager_terminal_movement.hit_redock,
        }[role]
        return hit(binding, target, deadline, original_url=original, enabled=True)
    if role in (terminal_attach_button.ROLE, terminal_size_controls.ROLE):
        original = stock_window._original_session_url(tab._url, native_origin, root)
        _require(original is not None, _CATEGORY)
        hit = (
            terminal_attach_button.hit
            if role == terminal_attach_button.ROLE
            else terminal_size_controls.hit
        )
        return hit(binding, target, deadline, original_url=original, enabled=True)
    if role in _PANEL_ROLE_TAGS:
        try:
            from . import manager_panel_navigation
        except ImportError:
            raise DeliveryUnverified(_CATEGORY) from None
        panels = [
            panel for panel in manager_panel_navigation.Panel if panel.value[0] == role
        ]
        _require(len(panels) == 1, _CATEGORY)
        return manager_panel_navigation.hit(
            binding, target, deadline, panel=panels[0], previous=None
        )
    if role in ("workspace-backup", "workspace-restore"):
        try:
            from . import archive_workspace_button

            hit = (
                archive_workspace_button.hit
                if role == "workspace-backup"
                else archive_workspace_button.hit_restore
            )
        except ImportError:
            raise DeliveryUnverified(_CATEGORY) from None
        return hit(binding, target, deadline, enabled=True, previous=None)
    if role in ("session-backup-select", "session-backup-request"):
        try:
            from . import archive_session_button
        except ImportError:
            raise DeliveryUnverified(_CATEGORY) from None
        hit = (
            archive_session_button.hit_select
            if role == "session-backup-select"
            else archive_session_button.hit_request
        )
        return hit(binding, target, deadline, enabled=True, previous=None)
    if role in ("primary", "repeat"):
        control = binding.acquire_send_control(deadline=deadline)
        return actor._hit(binding, control, target, deadline, enabled=True)
    if role == "primary_original_open_code":
        return tab.qualify_original_send(
            native_origin=native_origin,
            root=root,
            point=(target.root_x, target.root_y),
            deadline=deadline,
        )
    if role == "show-panels":
        return actor._panels_hit(binding, target, deadline, enabled=True, previous=None)
    if role in ("return-chat", "check-original-turn"):
        original = stock_window._original_session_url(tab._url, native_origin, root)
        _require(original is not None, _CATEGORY)
        control = (
            actor._ViewButton.CHECK_ORIGINAL
            if role == "check-original-turn"
            else actor._ViewButton.CHAT
        )
        return actor._view_hit(
            binding,
            control,
            target,
            deadline,
            enabled=True,
            original_url=original,
        )
    _require(role in ("open-original", "refresh-chat"), _CATEGORY)
    control = (
        actor._ViewButton.ORIGINAL
        if role == "open-original"
        else actor._ViewButton.REFRESH
    )
    return actor._view_hit(binding, control, target, deadline, enabled=True)


def _measure(
    control,
    server,
    browser,
    tab,
    session,
    display,
    role,
    point,
    native_origin,
    root,
    deadline,
):
    from . import x11_input as actor

    pid = browser.check_current()
    xres, xi, xtest = _extensions(control, deadline)
    actor._xtest_version(control, xtest, deadline)
    focus = collect._focus(control, deadline)
    window = collect._pointer_leaf(control, control.root, point, deadline)
    _require(
        collect._focus_matches(control, focus, window, deadline)
        and window != control.root,
        _POINTER,
    )
    base = collect._recipient(
        control, xres, window, pid, deadline, expected_mask=control.mask
    )
    target = Target(pid, base, window, control.root, *point)
    document = None
    if role == _TERMINAL_REDOCK_ROLE:
        from . import stock_terminal_window as term_window

        anchors = tab._manager._anchors
        with tab._manager._pinned_read(deadline=deadline) as read:
            _require(read.bus_id() == anchors.bus_id, _CATEGORY)
            frames = term_window._frames(
                read, anchors, tab._manager._child.pid, tab._manager._labels, 2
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
            document = popup.document
    rectangle = (
        collect._browser_point(browser, tab._manager, target, deadline)
        if document is None
        else collect._browser_point(
            browser, tab._manager, target, deadline, document=document
        )
    )
    geometry = collect._covers_document(control, target, rectangle, deadline)
    hit = _role_hit(tab, target, role, deadline, native_origin, root)
    _require(type(hit) is tuple and hit, _CATEGORY)
    devices = _devices(control, xi, deadline)
    actor._primary_mapping(control, deadline)
    event_point = trace._sample_recipient(control, target, xres, deadline)
    _require(event_point == (point[0] - geometry[0], point[1] - geometry[1]), _POINTER)
    _idle_pointer(control, target, xi, devices[0], event_point, deadline)
    control.quiet(deadline)
    scope = ClickScope(
        browser._browser,
        role,
        session,
        display,
        server.peer[0],
        target,
        control.mask,
        event_point,
        xi,
        devices,
    )
    return scope, rectangle, geometry, hit


class _BoundClick:
    """One same-thread placement; a failed sample permanently revokes it."""

    def __init__(self, measured, sample, server, browser_pidfd, deadline):
        self._measured, self._sample, self._deadline = measured, sample, deadline
        self._server, self._browser_pidfd = server, browser_pidfd
        self._actor_loaned = False
        self._owner, self._live = (os.getpid(), current_thread()), True

    def _current(self):
        _require(
            self._live
            and self._owner == (os.getpid(), current_thread())
            and monotonic() < self._deadline,
            _CATEGORY,
        )

    @property
    def scope(self):
        self._current()
        return self._measured[0]

    @property
    def xorg_pidfd(self):
        self._current()
        return self._server.pidfd

    @property
    def browser_pidfd(self):
        self._current()
        return self._browser_pidfd

    def _claim_actor(self):
        scope = self.scope
        _require(not self._actor_loaned, _CATEGORY)
        self._actor_loaned = True
        return scope

    def recheck(self, *, deadline):
        """Return the identical ClickScope on a fresh read-only recheck."""
        self._current()
        try:
            _require(
                type(deadline) in (float, int)
                and monotonic() < deadline <= self._deadline,
                _CATEGORY,
            )
            _require(self._sample(deadline) == self._measured, _CATEGORY)
            return self.scope
        except _SOURCE_ERRORS:
            self._live = False
            raise DeliveryUnverified(_CATEGORY) from None
        except BaseException:
            self._live = False
            raise


@contextmanager
def bind_click_scope(
    browser,
    tab,
    *,
    session,
    action_role,
    point,
    deadline,
    native_origin=None,
    root=None,
):
    """Yield the measured scope and borrowed original pidfds for this action.

    Use a positively bound StockBrowser and its original manager tab under the
    admitted stock account. `point` is the independently reviewed integer
    screen point; the user places the pointer beforehand. `native_origin`
    and `root` are the pre-bound native origin and session for Original Send,
    Return to Chat, Check Original turn and the supported Terminal controls.
    Every recheck uses the same pair.
    Deadlines here use monotonic seconds. Recheck and use the placement inside
    this context; it is not a click, approval, or stock acceptance receipt.
    """
    now = monotonic()
    _require(
        type(browser) is stock_browser.StockBrowser
        and type(tab) is stock_window._ExistingTab
        and browser._binding is tab
        and browser._navigation_started
        and tab._armed
        and tab._spent
        and browser._browser == tab._browser
        and type(tab._manager) is stock_window._WindowBinding
        and type(tab._child) is stock_window._Owned
        and tab._manager._child is tab._child
        and browser._home == _HOME / ("studio-" + browser._browser)
        and type(session) is str
        and re.fullmatch(r"[A-Za-z0-9]{1,32}", session)
        and type(action_role) is str
        and action_role in _ROLES
        and (action_role != "repeat" or browser._browser == "brave")
        and type(point) is tuple
        and len(point) == 2
        and all(_uint(n, 32767) for n in point)
        and type(deadline) in (float, int)
        and now < deadline < float("inf"),
        _CATEGORY,
    )
    if action_role in _ORIGINAL_ROLES:
        _require(
            stock_window._original_session_url(tab._url, native_origin, root)
            is not None,
            _CATEGORY,
        )
    else:
        _require(native_origin is None and root is None, _CATEGORY)
    deadline = min(deadline, now + collect._MAX_SECONDS)
    placement = None
    window_binding, child = tab._manager, tab._child
    try:
        uid, gid = _account(browser._browser)
        _require(
            os.getuid() == os.geteuid() == uid and os.getgid() == os.getegid() == gid,
            _CATEGORY,
        )
        env = stock_browser._environment(browser._home, browser._desktop)
        display = env.get("DISPLAY")
        auth = Path(f"/run/user/{uid}/gdm/Xauthority")
        _require(
            env.get("XDG_SESSION_TYPE") == "x11"
            and "WAYLAND_DISPLAY" not in env
            and type(display) is str
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", display)
            and env.get("XAUTHORITY") == str(auth),
            _CATEGORY,
        )
        with ExitStack() as files:
            pid = browser.check_current()
            seat = collect._login_session(session, display, deadline)
            socket_path = collect._X_SOCKETS / ("X" + display[1:])
            raw = collect._connect(files, socket_path, deadline)
            server = collect._Server(files, socket_path, raw)
            trace._stock_elf(server.exe)

            def current(until):
                _require(
                    browser._binding is tab
                    and tab._manager is window_binding
                    and tab._child is window_binding._child is child
                    and browser.check_current() == child.pid == pid
                    and collect._login_session(
                        session, display, until, server_pid=server.peer[0]
                    )
                    == seat,
                    _CATEGORY,
                )
                server.current()

            current(deadline)
            cookie, authority = collect._authority(
                files, auth, display[1:], server=server, vt=seat[1], deadline=deadline
            )
            wire = collect._Wire(raw, cookie, deadline)
            del cookie

            def sample(until):
                current(until)
                collect._authority_current(authority, until)
                measured = _measure(
                    wire,
                    server,
                    browser,
                    tab,
                    session,
                    display,
                    action_role,
                    point,
                    native_origin,
                    root,
                    until,
                )
                collect._authority_current(authority, until)
                current(until)
                return measured

            placement = _BoundClick(
                sample(deadline), sample, server, child.pidfd, deadline
            )
            placement.recheck(deadline=deadline)
            yield placement
    except _SOURCE_ERRORS:
        raise DeliveryUnverified(_CATEGORY) from None
    finally:
        if placement is not None:
            placement._live = False
