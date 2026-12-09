"""Use only the current ordered broker loan for a fixed installed UI gesture."""

from time import monotonic_ns
import math

from . import (
    manager_sessions_actions,
    manager_storage_refresh,
    terminal_attach_button,
    terminal_size_controls,
    x11_input as actor,
    xorg_click_broker as broker,
    xorg_click_scope as measured,
    xorg_click_supervisor,
)


_CATEGORY = "installed-foreground-click-unverified"
_NS = 1_000_000_000
_SEND = frozenset({"primary", "primary_original_open_code", "repeat"})
_ORIGINAL = frozenset(
    {
        "primary_original_open_code",
        "return-chat",
        "check-original-turn",
        terminal_attach_button.ROLE,
        terminal_size_controls.ROLE,
        xorg_click_supervisor._TERMINAL_DOCK_RESIZE_ROLE,
        xorg_click_supervisor._TERMINAL_POPOUT_ROLE,
        xorg_click_supervisor._TERMINAL_REDOCK_ROLE,
        manager_storage_refresh.ROLE,
        manager_storage_refresh.MEASURE_ROLE,
        manager_sessions_actions.REFRESH,
        manager_sessions_actions.FAVORITE,
        manager_sessions_actions.INSPECT,
    }
)
_ROUTES = {
    "show-panels": actor.click_show_approved_panels,
    "open-original": actor.click_original_open_code,
    "return-chat": actor.click_chat_from_original,
    "refresh-chat": actor.click_chat_refresh_transcript,
    "check-original-turn": actor.click_check_original_turn,
}
_PANELS = {panel.value[0]: panel for panel in actor.manager_panel_navigation.Panel}


class ForegroundClicks:
    """Hold one browser/document under the installed actor's ordered loan."""

    def __init__(
        self, channel, foreground, browser, tab, *, session, native_origin, root
    ):
        actor.delivery._require(type(channel) is broker.ActorActionBroker, _CATEGORY)
        self._channel, self._foreground = channel, foreground
        self._browser, self._tab = browser, tab
        self._session, self._origin, self._root = session, native_origin, root

    def _scope(self, role):
        if role in _ORIGINAL:
            return {"native_origin": self._origin, "root": self._root}
        return {}

    def _run(
        self,
        role,
        point,
        deadline,
        operation,
        *,
        scope,
        device_name,
        args=(),
        expected_window=None,
        **kwargs,
    ):
        before = monotonic_ns()
        actor.delivery._require(
            type(deadline) in (int, float) and math.isfinite(deadline), _CATEGORY
        )
        expires = min(int(deadline * _NS), before + broker._MAX_STEP_NS)
        actor.delivery._require(expires > before, _CATEGORY)
        with measured.bind_click_scope(
            self._browser,
            self._tab,
            session=self._session,
            action_role=role,
            point=point,
            deadline=expires / _NS,
            **scope,
        ) as placement:
            target = placement.scope.target
            actor.delivery._require(
                expected_window is None or target.window == expected_window, _CATEGORY
            )
            with self._channel.loan(placement, deadline=expires) as action_deadline:
                result = operation(
                    *args,
                    session=self._session,
                    window=target.window,
                    point=(target.root_x, target.root_y),
                    deadline=action_deadline,
                    **{device_name: placement.scope.devices},
                    **kwargs,
                )
        return result

    def terminal_attachment(self, point, *, window, deadline):
        """Use the dedicated original-document slot, before any host review."""
        return self._paired_panel_control(
            terminal_attach_button.ROLE,
            actor.click_terminal_attachment,
            point,
            window=window,
            deadline=deadline,
        )

    def terminal_size_controls(self, point, *, window, deadline):
        """Use the dedicated slot for the inert size disclosure only."""
        return self._paired_panel_control(
            terminal_size_controls.ROLE,
            actor.click_terminal_size_controls,
            point,
            window=window,
            deadline=deadline,
        )

    def terminal_dock_resize(self, point, *, window, deadline):
        """Use the dedicated slot for the reviewed dock exact-size resize."""
        return self._paired_panel_control(
            xorg_click_supervisor._TERMINAL_DOCK_RESIZE_ROLE,
            actor.click_terminal_dock_resize,
            point,
            window=window,
            deadline=deadline,
        )

    def terminal_popout(self, point, *, window, deadline):
        """Use the dedicated slot for opening the docked Terminal popup."""
        return self._paired_panel_control(
            xorg_click_supervisor._TERMINAL_POPOUT_ROLE,
            actor.click_terminal_popout,
            point,
            window=window,
            deadline=deadline,
        )

    def terminal_redock(self, point, *, window, deadline):
        """Use the dedicated slot for returning the popup Terminal to the dock."""
        return self._paired_panel_control(
            xorg_click_supervisor._TERMINAL_REDOCK_ROLE,
            actor.click_terminal_redock,
            point,
            window=window,
            deadline=deadline,
        )

    def storage_refresh(self, point, *, window, deadline):
        """Use the dedicated inventory-only Storage role."""
        return self._paired_panel_control(
            manager_storage_refresh.ROLE,
            actor.click_storage_refresh,
            point,
            window=window,
            deadline=deadline,
        )

    def storage_measure(self, point, *, window, deadline):
        """Use the dedicated measurement slot, never inventory or removal."""
        return self._paired_panel_control(
            manager_storage_refresh.MEASURE_ROLE,
            actor.click_storage_measure,
            point,
            window=window,
            deadline=deadline,
        )

    def sessions_refresh(self, point, *, window, deadline):
        return self._paired_panel_control(
            manager_sessions_actions.REFRESH,
            actor.click_session_card,
            point,
            window=window,
            deadline=deadline,
            favorite=False,
        )

    def sessions_favorite(self, point, *, window, deadline):
        return self._paired_panel_control(
            manager_sessions_actions.FAVORITE,
            actor.click_session_card,
            point,
            window=window,
            deadline=deadline,
            favorite=True,
        )

    def sessions_inspect(self, point, *, window, deadline):
        return self._paired_panel_control(
            manager_sessions_actions.INSPECT,
            actor.click_session_tree,
            point,
            window=window,
            deadline=deadline,
        )

    def _paired_panel_control(self, role, route, point, *, window, deadline, **options):
        actor.delivery._require(
            type(window) is int and 3 < window <= 0x1FFFFFFF, _CATEGORY
        )
        scope = self._scope(role)
        return self._run(
            role,
            point,
            deadline,
            route,
            scope=scope,
            device_name="xi2_devices",
            args=(self._browser, self._tab),
            expected_window=window,
            **options,
            **scope,
        )

    def click(self, role, point, *, deadline):
        """Dispatch one fixed first-party view or approved manager tab."""
        actor.delivery._require(
            type(role) is str and (role in _ROUTES or role in _PANELS), _CATEGORY
        )
        scope = self._scope(role)
        if role in _PANELS:
            route, kwargs = actor.route_workspace_panel, {"panel": _PANELS[role]}
        else:
            route, kwargs = _ROUTES[role], scope
        return self._run(
            role,
            point,
            deadline,
            route,
            scope=scope,
            device_name="xi2_devices",
            args=(self._browser, self._tab),
            **kwargs,
        )

    def send(self, case, role, point, *, deadline):
        """Spend the exact installed Send slot only inside its measured loan."""
        actor.delivery._require(type(role) is str and role in _SEND, _CATEGORY)
        roles = ("repeat",) if case._phase == "delivered" else _SEND - {"repeat"}
        actor.delivery._require(
            role in roles and case._phase in ("primary", "delivered"), _CATEGORY
        )
        route = (
            case.route_original_send
            if role == "primary_original_open_code"
            else case.route_chat_send
        )
        return self._run(
            role,
            point,
            deadline,
            route,
            scope=self._scope(role),
            device_name="devices",
            args=(self._foreground, self._browser, self._tab),
            manager_url=self._tab._url,
        )

    def archive(self, case, role, point, *, deadline):
        """Route the original archive card's proposal without authorizing a writer."""
        routes = {
            "workspace-backup": ("workspace-backup", "request_backup"),
            "workspace-restore": ("workspace-restore", "request_restore"),
            "session-backup-select": ("session-backup", "select_tree"),
            "session-backup-request": ("session-backup", "request_backup"),
        }
        actor.delivery._require(
            type(role) is str
            and role in routes
            and case.foreground is self._foreground
            and case._stock_browser is self._browser
            and case._tab is self._tab
            and case._operation == routes[role][0],
            _CATEGORY,
        )
        return self._run(
            role,
            point,
            deadline,
            getattr(case, routes[role][1]),
            scope={},
            device_name="xi2_devices",
        )
