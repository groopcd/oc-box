"""Offline tests of the closed installed Terminal action and AX boundaries."""

from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_studio_foreground_clicks as click_tests
from test_studio_manager_panel_exercise import (
    _case,
    _line,
    _node,
    _panel,
    _receipt,
    _WINDOW,
)
from test_studio_stock_terminal_window import (
    _CARD,
    _DOCK,
    _LINE,
    _NOTICE,
    _OPEN,
    _RETURN,
    _TOOLBAR,
    _layout,
    _show_dock,
    _show_popup,
)
from test_studio_stock_window import _NATIVE_ORIGIN, _ORIGINAL, _ORIGINAL_URL, _ref
from tools.studio_installed_fixture import (
    foreground_clicks,
    foreground_invitation as invitation,
    manager_panel_exercise as panel_mod,
    manager_terminal_movement as movement,
    manager_terminal_resize as resize_mod,
    prepared_terminal_identity as identity,
    stock_terminal_window as window,
    stock_window as ax,
    terminal_attach_button as attach,
    terminal_size_controls as sizing,
    x11_input as actor,
    xorg_click_scope,
    xorg_click_supervisor as supervisor,
)


_PLAN = movement.TerminalMovementPlan(
    attach=(20, 40),
    dock_size_controls=(40, 50),
    dock_resize=(60, 50),
    popout=(20, 52),
    redock=(25, 12),
    dock_size=(82, 25),
    fit_size=(95, 28),
)
_WORKSPACE = "a" * 32
_PROJECT = "/fixture/project"
_PTY = "ptyFixture"
_ATTACH_BUTTON = _ref("terminals_control_0")


class ManagerTerminalMovementTests(unittest.TestCase):
    def test_reviewed_broker_actions_cover_click_steps_and_layout_popup_fit(self):
        self.assertEqual(
            [(step.value[0], point) for step, point in _PLAN.schedule()],
            [
                ("terminal-attach", (20, 40)),
                ("terminal-dock-size-controls", (40, 50)),
                ("terminal-dock-resize", (60, 50)),
                ("terminal-popout", (20, 52)),
                ("terminal-popup-fit", None),
                ("terminal-redock", (25, 12)),
            ],
        )
        expected_actions = (
            (movement.TerminalStep.ATTACH, "terminal-attach", _PLAN.attach),
            (
                movement.TerminalStep.DOCK_SIZE_CONTROLS,
                sizing.ROLE,
                _PLAN.dock_size_controls,
            ),
            (
                movement.TerminalStep.DOCK_RESIZE,
                "terminal-dock-resize",
                _PLAN.dock_resize,
            ),
            (movement.TerminalStep.POPOUT, "terminal-popout", _PLAN.popout),
            (movement.TerminalStep.REDOCK, "terminal-redock", _PLAN.redock),
        )
        tags = set()
        for step, role, point in expected_actions:
            with self.subTest(step=step):
                action = _PLAN.broker_action(step)
                self.assertEqual((action.role, action.point), (role, point))
                tags.add(supervisor._ROLES[role])
        self.assertEqual(len(tags), len(expected_actions))
        self.assertIsNone(_PLAN.broker_action(movement.TerminalStep.POPUP_FIT))
        self.assertEqual(
            [(action.role, action.point) for action in _PLAN.broker_actions()],
            [(role, point) for _, role, point in expected_actions],
        )

    def test_attach_compares_pinned_window_before_spending_broker_loan(self):
        with click_tests.ForegroundClicksTests().scoped("terminal-attach") as (
            clicks,
            log,
            deadline,
            cutoff,
        ):
            with patch.object(actor, "click_terminal_attachment") as route:
                with self.assertRaises(actor.delivery.DeliveryUnverified):
                    clicks.terminal_attachment(
                        _PLAN.attach, window=9, deadline=deadline
                    )
                route.assert_not_called()
                self.assertNotIn("lent", log)
                log.clear()
                clicks.terminal_attachment(
                    _PLAN.attach, window=0x40002, deadline=deadline
                )
                route.assert_called_once_with(
                    clicks._browser,
                    clicks._tab,
                    session="c12",
                    window=0x40002,
                    point=_PLAN.attach,
                    deadline=cutoff,
                    xi2_devices=(2, 4),
                    native_origin="native",
                    root="sesRoot",
                )
                self.assertEqual(log, ["measured", "lent", "retired", "unbound"])

    def test_exact_original_button_is_the_only_attach_hit(self):
        with _case() as (tree, tab, replies, _, _, _, _):
            deadline = monotonic() + 4
            _panel(tree, "Terminals")
            target = _receipt(_PLAN.attach).target
            with patch.object(ax._Read, "at_point", return_value=_ATTACH_BUTTON) as hit:
                measured = xorg_click_scope._role_hit(
                    tab, target, attach.ROLE, deadline, _NATIVE_ORIGIN, "sesSeed"
                )
                tree.states[_ATTACH_BUTTON] = tree.shown
                tree.names[_ref("terminals_notice_text")] = attach._PENDING
                self.assertEqual(
                    attach.hit(
                        tab._manager,
                        target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=False,
                        previous=measured,
                    ),
                    measured,
                )
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab, target, attach.ROLE, deadline, _NATIVE_ORIGIN, "sesSeed"
                    )
                _panel(tree, "Terminals")
                hit.return_value = _ref("popout_button")
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab, target, attach.ROLE, deadline, _NATIVE_ORIGIN, "sesSeed"
                    )
                hit.return_value = _ATTACH_BUTTON
                replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace("sesSeed", "sesOther")
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab, target, attach.ROLE, deadline, _NATIVE_ORIGIN, "sesSeed"
                    )

    def test_exact_host_prompt_after_trace_and_no_retry(self):
        for problem in (
            None,
            "no-prepared-pty",
            "wrong-pty",
            "wrong-window",
            "changed-root",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, tab, replies, router, held, _, _),
            ):
                deadline = monotonic() + 4
                held._studio_panels_ready = held._studio_panels_spent = True
                router._foreground.master = 3
                _panel(tree, "Terminals")
                approve = Mock(return_value=len(b"CONNECT TERMINAL\n"))

                def route(point, *, window, deadline):
                    if problem == "changed-root":
                        replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace(
                            "sesSeed", "sesOther"
                        )
                    return _receipt(
                        point, window=12 if problem == "wrong-window" else window
                    )

                def read(master, child, *, deadline, match):
                    routed.assert_called_once()
                    seen = "ptyOther" if problem == "wrong-pty" else _PTY
                    return match(
                        f"Studio terminal review for workspace {_WORKSPACE}\r\n"
                        f"Project: {_PROJECT!a}\r\n"
                        f"Root session: sesSeed\r\nExisting terminal: {seen}\r\n"
                        "Allow this original Studio document to control this terminal once.\r\n"
                        "Type CONNECT TERMINAL and press Enter to approve: ".encode(
                            "ascii"
                        )
                    )

                with (
                    window.bind_terminal_window(
                        router._browser,
                        tab,
                        native_origin=_NATIVE_ORIGIN,
                        root="sesSeed",
                        deadline=deadline,
                    ) as witness,
                    patch.object(type(held), "_owned"),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "terminal_attachment",
                        side_effect=route,
                    ) as routed,
                    patch.object(invitation, "_read", side_effect=read),
                    patch.object(invitation, "_binding", return_value=(1, 2, 3)),
                    patch.object(invitation.os, "write", approve),
                    patch.object(
                        identity,
                        "consume",
                        return_value=SimpleNamespace(
                            reading=(_PTY, 15, 10), check=Mock()
                        ),
                        side_effect=identity.PreparedIdentityRefused()
                        if problem == "no-prepared-pty"
                        else None,
                    ) as consume,
                ):
                    prepared = identity.PreparedIdentity()
                    options = dict(
                        xid=_WINDOW,
                        workspace=_WORKSPACE,
                        project=_PROJECT,
                        prepared=prepared,
                        deadline=deadline,
                    )
                    if problem is None:
                        self.assertIs(
                            type(
                                movement.propose_and_review(
                                    witness, router, held, _PLAN, **options
                                )
                            ),
                            movement.ReviewedDock,
                        )
                        approve.assert_called_once_with(3, b"CONNECT TERMINAL\n")
                    else:
                        with self.assertRaises(
                            (
                                ax.WindowUnverified,
                                invitation.InvitationRefused,
                                identity.PreparedIdentityRefused,
                            )
                        ):
                            movement.propose_and_review(
                                witness, router, held, _PLAN, **options
                            )
                        approve.assert_not_called()
                    if problem == "no-prepared-pty":
                        routed.assert_not_called()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            movement.propose_and_review(
                                witness, router, held, _PLAN, **options
                            )
                        routed.assert_called_once()
                    consume.assert_called_once_with(
                        prepared,
                        witness,
                        router,
                        held,
                        _WORKSPACE,
                        _PROJECT,
                        deadline,
                    )

    def test_local_blocked_popup_notice_requires_same_root_and_actual_dock(self):
        for problem in (None, "no-notice", "root-changed", "extra-frame", "new-input"):
            with (
                self.subTest(problem=problem),
                _layout() as (tree, _, _, replies, bind),
            ):
                with bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    if problem == "extra-frame":
                        _show_popup(tree)
                    elif problem != "no-notice":
                        tree.children[_CARD].append(_NOTICE)
                    tree.names[_LINE] = window._BLOCKED_NOTICE
                    if problem == "root-changed":
                        replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace(
                            "sesSeed", "sesOther"
                        )
                    if problem == "new-input":
                        _, input_, _ = witness._dock_controls
                        parent = next(
                            node
                            for node, children in tree.children.items()
                            if children == [input_]
                        )
                        replacement = _ref("replacement_input")
                        tree.children[parent] = [replacement]
                        tree.roles[replacement] = tree.roles[input_]
                        tree.markup[replacement] = tree.markup[input_]
                        tree.names[replacement] = tree.names[input_]
                        tree.states[replacement] = tree.states[input_]
                    if problem is None:
                        self.assertIsNone(witness.observe_blocked())
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            witness.observe_blocked()
                    with self.assertRaises(ax.WindowUnverified):
                        witness.observe_blocked()

    def test_same_popup_local_fit_requires_exact_size(self):
        for size in (_PLAN.fit_size, _PLAN.dock_size):
            with self.subTest(size=size), _layout() as (tree, _, _, _, bind):
                with bind as witness:
                    _show_dock(tree)
                    witness.observe_dock()
                    _show_popup(tree)
                    witness.observe_popout()
                    _line(tree, "fit", window.local_resize_copy(*size), card=_CARD)
                    if size == _PLAN.fit_size:
                        self.assertIsNone(movement.observe_popup_fit(witness, _PLAN))
                        _show_dock(tree)
                        witness.observe_redock()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            movement.observe_popup_fit(witness, _PLAN)

    def _add_size_controls(self, tree, *, expanded=False):
        details = _node(tree, "details", "details", "section", parent=_CARD)
        summary = _node(
            tree,
            "summary",
            "summary",
            "toggle button",
            parent=details,
            label=sizing.LABEL,
        )
        tree.states[summary] = (
            tree.shown
            | (1 << ax._ENABLED)
            | (1 << ax._SENSITIVE)
            | (1 << sizing._EXPANDABLE)
        )
        if expanded:
            self._expand_size_controls(tree, details, summary)
        return details, summary

    def _expand_size_controls(self, tree, details, summary):
        tree.states[summary] |= 1 << sizing._EXPANDED
        toolbar = _node(
            tree,
            "size_bar",
            "div",
            "section",
            parent=details,
            css_class="workspace-manager-toolbar",
        )
        resize = _node(
            tree,
            "resize_btn",
            "button",
            "push button",
            parent=toolbar,
            label="Resize local client",
            css_class="workspace-action",
        )
        tree.states[resize] = tree.shown | (1 << ax._ENABLED) | (1 << ax._SENSITIVE)
        return resize

    def test_hit_validators_require_exact_dock_resize_popout_and_redock_controls(self):
        with _layout() as (tree, _, tab, _, _):
            deadline = monotonic() + 4
            _show_dock(tree)
            details, summary = self._add_size_controls(tree, expanded=True)
            resize = _ref("resize_btn")
            target = _receipt(_PLAN.dock_resize).target
            with patch.object(ax._Read, "at_point", return_value=resize) as hit:
                path = movement.hit_dock_resize(
                    tab._manager,
                    target,
                    deadline,
                    original_url=_ORIGINAL_URL,
                    enabled=True,
                )
                self.assertEqual(path[-1], resize)
                hit.return_value = _OPEN
                with self.assertRaises(ax.WindowUnverified):
                    movement.hit_dock_resize(
                        tab._manager,
                        target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=True,
                    )
                # Collapsed disclosure refuses even if pointing at resize.
                hit.return_value = resize
                tree.states[summary] &= ~(1 << sizing._EXPANDED)
                with self.assertRaises(ax.WindowUnverified):
                    movement.hit_dock_resize(
                        tab._manager,
                        target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=True,
                    )

            popout_target = _receipt(_PLAN.popout).target
            with patch.object(ax._Read, "at_point", return_value=_OPEN) as hit:
                pop_path = movement.hit_popout(
                    tab._manager,
                    popout_target,
                    deadline,
                    original_url=_ORIGINAL_URL,
                    enabled=True,
                )
                self.assertEqual(pop_path[-1], _OPEN)
                _show_popup(tree)
                self.assertEqual(
                    movement.hit_popout(
                        tab._manager,
                        popout_target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=False,
                        previous=pop_path,
                    ),
                    pop_path,
                )

            redock_target = _receipt(_PLAN.redock, window=99).target
            with patch.object(ax._Read, "at_point", return_value=_RETURN) as hit:
                rd_path = movement.hit_redock(
                    tab._manager,
                    redock_target,
                    deadline,
                    original_url=_ORIGINAL_URL,
                    enabled=True,
                )
                self.assertEqual(rd_path[-1], _RETURN)
                hit.return_value = _OPEN
                with self.assertRaises(ax.WindowUnverified):
                    movement.hit_redock(
                        tab._manager,
                        redock_target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=True,
                    )
                hit.return_value = _RETURN
                _show_dock(tree)
                self.assertEqual(
                    movement.hit_redock(
                        tab._manager,
                        redock_target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=False,
                        previous=rd_path,
                    ),
                    rd_path,
                )

    def test_full_movement_excursion_with_real_kernel_pty_resize_popout_fit_and_redock(
        self,
    ):
        from oc_box import studio_terminal_size as kernel_size
        from test_studio_terminal_size import _prepared_scope, _set_geometry, _shell

        with (
            _shell() as (pid, master),
            _prepared_scope(pid) as (owner, bound),
            kernel_size.observe_shell_size(
                owner, bound, deadline=monotonic() + 5
            ) as kread,
            _case() as (tree, tab, _, router, held, _, _),
        ):
            deadline = monotonic() + 4
            held._studio_panels_ready = True
            router._foreground.master = 3
            _panel(tree, "Terminals")
            with (
                window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root="sesSeed",
                    deadline=deadline,
                ) as witness,
                patch.object(type(held), "_owned"),
                patch.object(
                    foreground_clicks.ForegroundClicks,
                    "terminal_attachment",
                    return_value=_receipt(_PLAN.attach),
                ),
                patch.object(invitation, "_review_scope"),
                patch.object(invitation, "review_terminal_connection"),
                patch.object(
                    identity,
                    "consume",
                    return_value=SimpleNamespace(
                        witness=witness,
                        actor=router,
                        reading=(_PTY, 15, 10),
                        check=Mock(),
                    ),
                ),
            ):
                reviewed = movement.propose_and_review(
                    witness,
                    router,
                    held,
                    _PLAN,
                    xid=_WINDOW,
                    workspace=_WORKSPACE,
                    project=_PROJECT,
                    prepared=identity.PreparedIdentity(),
                    deadline=deadline,
                )
                _show_dock(tree)
                _line(tree, "client_notice", panel_mod._LOCAL_CLIENT, card=_CARD)
                witness.observe_dock()
                details, summary = self._add_size_controls(tree, expanded=False)

                def click_disclosure(point, *, window, deadline):
                    self._expand_size_controls(tree, details, summary)
                    return _receipt(point, window=window)

                with patch.object(
                    foreground_clicks.ForegroundClicks,
                    "terminal_size_controls",
                    side_effect=click_disclosure,
                ):
                    dock_sizing = movement.open_dock_sizing(reviewed, deadline=deadline)
                self.assertIs(type(dock_sizing), movement.DockSizing)

                def click_dock_resize(point, *, window, deadline):
                    _line(
                        tree,
                        "dock_resized",
                        panel_mod.terminal.local_resize_copy(*_PLAN.dock_size),
                        card=_CARD,
                    )
                    _set_geometry(master, *_PLAN.dock_size)
                    return _receipt(point, window=window)

                resized, dock_obs = movement.resize_dock(
                    dock_sizing,
                    before=kread.sample(),
                    sample_after=kread.sample,
                    route=click_dock_resize,
                    deadline=deadline,
                )
                self.assertIs(type(resized), movement.ResizedDock)
                self.assertTrue(resize_mod.is_verified_resize(dock_obs))
                self.assertEqual(dock_obs.after, _PLAN.dock_size)

                def click_popout(point, *, window, deadline):
                    _show_popup(tree)
                    return _receipt(point, window=window)

                popout_outcome = movement.open_popout(
                    resized, route=click_popout, deadline=deadline
                )
                self.assertEqual(popout_outcome.outcome, "popup")
                self.assertIs(type(popout_outcome.popup), movement.PoppedOutDock)

                # Simulate layout-triggered popup fit and kernel PTY update.
                _line(
                    tree,
                    "fit_notice",
                    window.local_resize_copy(*_PLAN.fit_size),
                    card=_CARD,
                )

                def sample_fit():
                    _set_geometry(master, *_PLAN.fit_size)
                    return kread.sample()

                fitted, fit_obs = movement.verify_popup_fit(
                    popout_outcome.popup,
                    before=kread.sample(),
                    sample_after=sample_fit,
                    deadline=deadline,
                )
                self.assertIs(type(fitted), movement.FittedPopup)
                self.assertTrue(resize_mod.is_verified_resize(fit_obs))
                self.assertEqual(fit_obs.after, _PLAN.fit_size)

                def click_redock(point, *, window, deadline):
                    _show_dock(tree)
                    return _receipt(point, window=window)

                redocked = movement.redock_popup(
                    fitted,
                    popup_xid=99,
                    passive=False,
                    route=click_redock,
                    deadline=deadline,
                )
                self.assertIs(type(redocked), movement.RedockObservation)
                self.assertFalse(redocked.passive)
                self.assertTrue(movement.is_verified_movement(redocked))
                self.assertEqual(
                    movement.controller_identity(redocked),
                    movement.ControllerIdentity(
                        _WORKSPACE, _PROJECT, "sesSeed", _PTY, 15, 10
                    ),
                )
                # Single-use token refuses replay.
                with self.assertRaises(ax.WindowUnverified):
                    movement.redock_popup(
                        fitted,
                        popup_xid=99,
                        passive=False,
                        route=click_redock,
                        deadline=deadline,
                    )

    def test_blocked_popup_fallback_and_passive_redock_and_no_detach_and_grip_modes(
        self,
    ):
        from oc_box import studio_terminal_size as kernel_size
        from test_studio_terminal_size import _prepared_scope, _set_geometry, _shell

        # 1) Blocked popup fallback from reviewed dock.
        with _case() as (tree, tab, _, router, held, _, _):
            deadline = monotonic() + 4
            held._studio_panels_ready = True
            router._foreground.master = 3
            _panel(tree, "Terminals")
            with (
                window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root="sesSeed",
                    deadline=deadline,
                ) as witness,
                patch.object(type(held), "_owned"),
                patch.object(
                    foreground_clicks.ForegroundClicks,
                    "terminal_attachment",
                    return_value=_receipt(_PLAN.attach),
                ),
                patch.object(invitation, "_review_scope"),
                patch.object(invitation, "review_terminal_connection"),
                patch.object(
                    identity,
                    "consume",
                    return_value=SimpleNamespace(
                        witness=witness,
                        actor=router,
                        reading=(_PTY, 15, 10),
                        check=Mock(),
                    ),
                ),
            ):
                reviewed = movement.propose_and_review(
                    witness,
                    router,
                    held,
                    _PLAN,
                    xid=_WINDOW,
                    workspace=_WORKSPACE,
                    project=_PROJECT,
                    prepared=identity.PreparedIdentity(),
                    deadline=deadline,
                )
                _show_dock(tree)
                witness.observe_dock()

                def click_blocked(point, *, window, deadline):
                    tree.children[_CARD].append(_NOTICE)
                    tree.names[_LINE] = window_blocked
                    return _receipt(point, window=window)

                window_blocked = window._BLOCKED_NOTICE
                outcome = movement.open_popout(
                    reviewed,
                    allow_blocked=True,
                    route=click_blocked,
                    deadline=deadline,
                )
                self.assertEqual(outcome, movement.PopoutOutcome("blocked", None))
                self.assertTrue(movement.is_verified_movement(outcome))

        # 2) Passive browser-close redock.
        with _case() as (tree, tab, _, router, held, _, _):
            deadline = monotonic() + 4
            held._studio_panels_ready = True
            router._foreground.master = 3
            _panel(tree, "Terminals")
            with (
                window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root="sesSeed",
                    deadline=deadline,
                ) as witness,
                patch.object(type(held), "_owned"),
                patch.object(
                    foreground_clicks.ForegroundClicks,
                    "terminal_attachment",
                    return_value=_receipt(_PLAN.attach),
                ),
                patch.object(invitation, "_review_scope"),
                patch.object(invitation, "review_terminal_connection"),
                patch.object(
                    identity,
                    "consume",
                    return_value=SimpleNamespace(
                        witness=witness,
                        actor=router,
                        reading=(_PTY, 15, 10),
                        check=Mock(),
                    ),
                ),
            ):
                reviewed = movement.propose_and_review(
                    witness,
                    router,
                    held,
                    _PLAN,
                    xid=_WINDOW,
                    workspace=_WORKSPACE,
                    project=_PROJECT,
                    prepared=identity.PreparedIdentity(),
                    deadline=deadline,
                )
                _show_dock(tree)
                witness.observe_dock()

                def click_popout(point, *, window, deadline):
                    _show_popup(tree)
                    return _receipt(point, window=window)

                popped = movement.open_popout(
                    reviewed, allow_blocked=True, route=click_popout, deadline=deadline
                ).popup
                _show_dock(tree, passive=True)
                passive = movement.redock_popup(popped, passive=True, deadline=deadline)
                self.assertTrue(passive.passive)
                self.assertTrue(movement.is_verified_movement(passive))

        # 3) Grip drag/keyboard resize and single-lifetime no-detach observation.
        with (
            _shell() as (pid, master),
            _prepared_scope(pid) as (owner, bound),
            kernel_size.observe_shell_size(
                owner, bound, deadline=monotonic() + 5
            ) as kread,
            _layout() as (tree, _, _, _, bind),
        ):
            deadline = monotonic() + 4
            with bind as witness:
                _show_dock(tree)
                grip = _node(
                    tree,
                    "grip",
                    "button",
                    "push button",
                    parent=_DOCK,
                    label="Resize terminal",
                    css_class="workspace-manager-terminal-resize-grip",
                )
                tree.states[grip] = (
                    tree.shown | (1 << ax._ENABLED) | (1 << ax._SENSITIVE)
                )
                witness.observe_dock()

                def do_drag():
                    _line(
                        tree,
                        "drag_notice",
                        window.local_resize_copy(86, 26),
                        card=_CARD,
                    )
                    _set_geometry(master, 86, 26)

                drag_obs = movement.verify_dock_grip_resize(
                    witness,
                    _PLAN,
                    mode="drag",
                    before=kread.sample(),
                    sample_after=kread.sample,
                    columns=86,
                    rows=26,
                    trigger=do_drag,
                    deadline=deadline,
                )
                self.assertEqual((drag_obs.mode, drag_obs.after), ("drag", (86, 26)))

                _line(
                    tree,
                    "ctrl_bracket",
                    movement._CTRL_BRACKET_REFUSED,
                    card=_CARD,
                )
                no_detach = movement.observe_no_detach_control(
                    witness, ctrl_bracket_refused=True, deadline=deadline
                )
                self.assertTrue(no_detach.ctrl_bracket_refused)
                self.assertTrue(movement.is_verified_movement(no_detach))
                self.assertEqual(
                    movement.no_detach_original_url(no_detach), _ORIGINAL_URL
                )

                # Adding a Detach button causes fail-closed refusal.
                detach_btn = _node(
                    tree,
                    "detach_btn",
                    "button",
                    "push button",
                    parent=_TOOLBAR,
                    label="Detach local client",
                )
                tree.states[detach_btn] = tree.shown
                with self.assertRaises(ax.WindowUnverified):
                    movement.observe_no_detach_control(
                        witness, ctrl_bracket_refused=True, deadline=deadline
                    )

    def test_movement_roles_route_through_xorg_scope_and_foreground_clicks(self):
        cases = (
            (
                "terminal_dock_resize",
                "terminal-dock-resize",
                actor.click_terminal_dock_resize,
                _PLAN.dock_resize,
                _WINDOW,
                "hit_dock_resize",
            ),
            (
                "terminal_popout",
                "terminal-popout",
                actor.click_terminal_popout,
                _PLAN.popout,
                _WINDOW,
                "hit_popout",
            ),
            (
                "terminal_redock",
                "terminal-redock",
                actor.click_terminal_redock,
                _PLAN.redock,
                _WINDOW + 1,
                "hit_redock",
            ),
        )
        for method, role, route_fn, point, xid, hit_name in cases:
            with self.subTest(role=role):
                clicks = object.__new__(foreground_clicks.ForegroundClicks)
                clicks._browser = object()
                clicks._tab = object()
                clicks._origin = _NATIVE_ORIGIN
                clicks._root = "sesSeed"
                deadline = monotonic() + 4
                with patch.object(clicks, "_run", return_value="ok") as run:
                    result = getattr(clicks, method)(
                        point, window=xid, deadline=deadline
                    )
                self.assertEqual(result, "ok")
                run.assert_called_once_with(
                    role,
                    point,
                    deadline,
                    route_fn,
                    scope={"native_origin": _NATIVE_ORIGIN, "root": "sesSeed"},
                    device_name="xi2_devices",
                    args=(clicks._browser, clicks._tab),
                    expected_window=xid,
                    native_origin=_NATIVE_ORIGIN,
                    root="sesSeed",
                )
                tab = SimpleNamespace(_url=_ORIGINAL_URL, _manager="binding")
                target = _receipt(point, window=xid).target
                with (
                    patch.object(
                        xorg_click_scope.stock_window,
                        "_original_session_url",
                        return_value=_ORIGINAL_URL,
                    ),
                    patch.object(
                        movement, hit_name, return_value=("ok", role)
                    ) as hit_mock,
                ):
                    self.assertEqual(
                        xorg_click_scope._role_hit(
                            tab, target, role, deadline, _NATIVE_ORIGIN, "sesSeed"
                        ),
                        ("ok", role),
                    )
                hit_mock.assert_called_once_with(
                    "binding",
                    target,
                    deadline,
                    original_url=_ORIGINAL_URL,
                    enabled=True,
                )


if __name__ == "__main__":
    unittest.main()
