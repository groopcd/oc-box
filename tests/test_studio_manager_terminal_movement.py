"""Offline tests of the closed installed Terminal action and AX boundaries."""

from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_studio_foreground_clicks as click_tests
from test_studio_manager_panel_exercise import _case, _line, _panel, _receipt, _WINDOW
from test_studio_stock_terminal_window import (
    _CARD,
    _LINE,
    _NOTICE,
    _layout,
    _show_dock,
    _show_popup,
)
from test_studio_stock_window import _NATIVE_ORIGIN, _ORIGINAL, _ORIGINAL_URL, _ref
from tools.studio_installed_fixture import (
    foreground_clicks,
    foreground_invitation as invitation,
    manager_terminal_movement as movement,
    prepared_terminal_identity as identity,
    stock_terminal_window as window,
    stock_window as ax,
    terminal_attach_button as attach,
    terminal_size_controls as sizing,
    x11_input as actor,
    xorg_click_scope,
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
    def test_only_attachment_proposal_and_size_disclosure_get_broker_slots(self):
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
        action = _PLAN.broker_action(movement.TerminalStep.ATTACH)
        self.assertEqual((action.role, action.point), ("terminal-attach", _PLAN.attach))
        action = _PLAN.broker_action(movement.TerminalStep.DOCK_SIZE_CONTROLS)
        self.assertEqual(
            (action.role, action.point), (sizing.ROLE, _PLAN.dock_size_controls)
        )
        for step, _ in _PLAN.schedule()[2:]:
            with (
                self.subTest(step=step),
                self.assertRaisesRegex(
                    movement.TerminalMovementUnavailable, "unavailable$"
                ),
            ):
                _PLAN.broker_action(step)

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


if __name__ == "__main__":
    unittest.main()
