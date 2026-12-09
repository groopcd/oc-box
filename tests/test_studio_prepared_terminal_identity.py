"""Offline custody, parser and credentialed socket tests for the live PTY frame."""

from contextlib import ExitStack, contextmanager
import os
import select
import subprocess
import sys
from time import monotonic
from threading import Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_manager_resident_terminal import NativeTerminal
from oc_box.web_studio_guest_prepared_carrier import _TerminalBinding, _TerminalPin

from test_studio_manager_panel_exercise import _case, _node
from test_studio_stock_terminal_window import _CARD, _show_dock
from test_studio_stock_window import _MANAGER_URL, _NATIVE_ORIGIN
from tools.studio_installed_fixture import (
    foreground_controls as controls,
    foreground_send_service as service,
    prepared_terminal_identity as identity,
    manager_terminal_movement as movement,
    foreground_invitation as invitation,
    stock_terminal_window,
    stock_window as ax,
    terminal_size_controls as sizing,
    workspace_release_coordination as release,
    xorg_click_broker,
    xorg_click_scope,
)
from tools.studio_installed_fixture.send_coordination import HeldSendChild


_WORKSPACE = "a" * 32
_PROJECT = "/fixture/project"
_ROOT = "sesSeed"
_CASE = identity.CASE_PREFIX + b"fixture"
_PTY = "ptyFixture"
_PIDS = (15, 10)
_LATER = b"separate finalized frame marker"
_REAL_HELD_LIVE = HeldSendChild._live


def _scope():
    return controls.release_scope("a" * 40, "b" * 64, _WORKSPACE, _ROOT, "c" * 64)


_PEER = """\
import os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as wire:
    first = bytes.fromhex(sys.argv[2])
    wire.send(first)
    if sys.argv[4] == "duplicate":
        wire.send(first)
    if sys.argv[4] == "early-eof":
        wire.shutdown(socket.SHUT_WR)
    if sys.argv[4] in ("duplicate", "early-eof"):
        sys.stdout.buffer.write(b"R")
        sys.stdout.buffer.flush()
    if not sys.stdin.buffer.read(1):
        raise SystemExit(2)
    wire.send(bytes.fromhex(sys.argv[3]))
    wire.shutdown(socket.SHUT_WR)
    sys.stdin.buffer.read()
"""


@contextmanager
def _channel(router, witness, *, problem=None):
    until = witness._deadline
    with ExitStack() as stack:
        relay = stack.enter_context(
            release.WorkspaceReleaseRelay(_scope(), deadline=until)
        )
        plan = controls.ParentForegroundControls(
            "primary", relay, browser="brave", deadline=until
        )
        stack.callback(plan.close)
        plan.reserve("a" * 40, "b" * 64, _WORKSPACE, _ROOT, case_plan=_CASE)
        context = identity._context(
            plan._scope,
            plan._case_sha256,
            plan._browser,
            _PROJECT,
            _MANAGER_URL,
            _NATIVE_ORIGIN,
        )
        packet = identity._FRAME + context + identity._reading(_PTY, *_PIDS)
        with plan._result_loan as loan:
            fd = loan.fileno()
            peer = stack.enter_context(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        _PEER,
                        str(fd),
                        packet.hex(),
                        _LATER.hex(),
                        problem or "",
                    ],
                    pass_fds=(fd,),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
            )
            # Wait ownership stays with HeldSendChild, including refusals.
            held = plan.held = controls.send.HeldSendChild(peer)
            if problem == "wrong-peer":
                fake = stack.enter_context(
                    subprocess.Popen(
                        [sys.executable, "-B", "-c", "import sys; sys.stdin.read()"],
                        stdin=subprocess.PIPE,
                    )
                )
                plan.held = controls.send.HeldSendChild(fake)
        plan._spent = True
        broker = router._channel = object.__new__(xorg_click_broker.ActorActionBroker)
        broker._case = SimpleNamespace(name="brave")
        broker._owner = plan._owner[1], plan._owner[0]
        broker._busy = broker._closed = False
        router._browser._browser = "brave"
        router._foreground._controls, router._foreground.process = (
            plan,
            plan.held._process,
        )
        try:
            if problem in ("duplicate", "early-eof"):
                # Both records, or the sender half-close, have happened
                # before the parent takes this live-only frame.
                assert select.select(
                    [peer.stdout], [], [], max(0, until - monotonic())
                )[0]
                assert peer.stdout.read(1) == b"R"
            with patch.object(HeldSendChild, "_live", _REAL_HELD_LIVE):
                yield plan, held, peer, context
        finally:
            peer.stdin.close()
            held.reap(deadline=min(until, monotonic() + 2))
            if problem == "wrong-peer":
                fake.stdin.close()
                plan.held.reap(deadline=min(until, monotonic() + 2))


class PreparedTerminalIdentityTests(unittest.TestCase):
    def test_exact_live_child_packet_is_one_shot_and_leaves_final_wire_untouched(self):
        with _case() as (_, tab, _, router, _, _, _):
            with (
                stock_terminal_window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root=_ROOT,
                    deadline=monotonic() + 8,
                ) as witness,
                _channel(router, witness) as (plan, held, peer, _),
            ):
                options = dict(
                    workspace=_WORKSPACE, project=_PROJECT, deadline=monotonic() + 3
                )
                result = plan.take_prepared_terminal(witness, router, **options)
                with self.assertRaises(identity.PreparedIdentityRefused):
                    plan.take_prepared_terminal(witness, router, **options)
                self.assertEqual(
                    identity.consume(result, witness, router, held, **options).reading,
                    (_PTY, *_PIDS),
                )
                with self.assertRaises(identity.PreparedIdentityRefused):
                    identity.consume(result, witness, router, held, **options)
                peer.stdin.write(b"x")
                peer.stdin.flush()
                self.assertEqual(
                    release._read_one(
                        plan._result, held._pid, held._live, options["deadline"]
                    ),
                    _LATER,
                )

    def test_private_receipt_supplies_only_the_pty_to_the_exact_review(self):
        from test_studio_manager_terminal_movement import _PLAN, _WINDOW, _receipt

        with (
            _case() as (_, tab, _, router, _, _, _),
            stock_terminal_window.bind_terminal_window(
                router._browser,
                tab,
                native_origin=_NATIVE_ORIGIN,
                root=_ROOT,
                deadline=monotonic() + 8,
            ) as witness,
            _channel(router, witness) as (plan, held, _, _),
            patch.object(
                type(router), "terminal_attachment", return_value=_receipt(_PLAN.attach)
            ) as trace,
            patch.object(invitation, "review_terminal_connection") as review,
        ):
            held._studio_panels_ready = True
            router._foreground.master = 3
            options = dict(
                workspace=_WORKSPACE, project=_PROJECT, deadline=monotonic() + 3
            )
            prepared = plan.take_prepared_terminal(witness, router, **options)
            reviewed = movement.propose_and_review(
                witness,
                router,
                held,
                _PLAN,
                xid=_WINDOW,
                prepared=prepared,
                **options,
            )
            self.assertIs(type(reviewed), movement.ReviewedDock)
            trace.assert_called_once_with(
                _PLAN.attach, window=_WINDOW, deadline=options["deadline"]
            )
            review.assert_called_once_with(3, held, root=_ROOT, pty_id=_PTY, **options)

    def test_reviewed_dock_spends_only_the_exact_sizing_disclosure(self):
        from test_studio_manager_terminal_movement import _PLAN, _WINDOW, _receipt

        for problem in (
            None,
            "already-open",
            "unchanged",
            "changed-broker",
            "wrong-hit",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, tab, _, router, _, _, _),
                stock_terminal_window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root=_ROOT,
                    deadline=monotonic() + 8,
                ) as witness,
                _channel(router, witness) as (plan, held, _, _),
                patch.object(
                    type(router),
                    "terminal_attachment",
                    return_value=_receipt(_PLAN.attach),
                ),
                patch.object(invitation, "review_terminal_connection"),
                patch.object(movement, "_DISCLOSURE_SECONDS", 0.15),
            ):
                held._studio_panels_ready = True
                router._foreground.master = 3
                options = dict(
                    workspace=_WORKSPACE, project=_PROJECT, deadline=monotonic() + 3
                )
                prepared = plan.take_prepared_terminal(witness, router, **options)
                reviewed = movement.propose_and_review(
                    witness,
                    router,
                    held,
                    _PLAN,
                    xid=_WINDOW,
                    prepared=prepared,
                    **options,
                )
                _show_dock(tree)
                witness.observe_dock()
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

                def expand():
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
                        "resize",
                        "button",
                        "push button",
                        parent=toolbar,
                        label="Resize local client",
                        css_class="workspace-action",
                    )
                    tree.states[resize] = (
                        tree.shown | (1 << ax._ENABLED) | (1 << ax._SENSITIVE)
                    )

                if problem == "already-open":
                    expand()
                if problem == "changed-broker":
                    router._channel = object()
                target = _receipt(_PLAN.dock_size_controls).target
                with patch.object(
                    ax._Read,
                    "at_point",
                    return_value=witness._dock_controls[0]
                    if problem == "wrong-hit"
                    else summary,
                ):

                    def trace(point, *, window, deadline):
                        self.assertEqual(
                            (point, window), (_PLAN.dock_size_controls, _WINDOW)
                        )
                        xorg_click_scope._role_hit(
                            tab,
                            target,
                            sizing.ROLE,
                            deadline,
                            _NATIVE_ORIGIN,
                            _ROOT,
                        )
                        if problem != "unchanged":
                            expand()
                        return _receipt(point)

                    with patch.object(
                        type(router), "terminal_size_controls", side_effect=trace
                    ) as click:
                        if problem is None:
                            movement.open_dock_sizing(
                                reviewed, deadline=options["deadline"]
                            )
                        else:
                            with self.assertRaises(
                                (ax.WindowUnverified, identity.PreparedIdentityRefused)
                            ):
                                movement.open_dock_sizing(
                                    reviewed, deadline=options["deadline"]
                                )
                        if problem in ("already-open", "changed-broker"):
                            click.assert_not_called()
                        else:
                            click.assert_called_once()
                        with self.assertRaises(ax.WindowUnverified):
                            movement.open_dock_sizing(
                                reviewed, deadline=options["deadline"]
                            )

    def test_wrong_child_or_context_refuses_without_recovery(self):
        for problem in (
            "wrong-peer",
            "wrong-project",
            "wrong-workspace",
            "wrong-broker",
            "owner-lost",
            "duplicate",
            "early-eof",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (_, tab, _, router, _, _, _),
                stock_terminal_window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root=_ROOT,
                    deadline=monotonic() + 8,
                ) as witness,
                _channel(router, witness, problem=problem) as (plan, _, _, _),
            ):
                if problem == "wrong-broker":
                    router._channel._case.name = "firefox"
                if problem == "owner-lost":
                    plan.held._drop()
                options = dict(
                    workspace="d" * 32 if problem == "wrong-workspace" else _WORKSPACE,
                    project="/other" if problem == "wrong-project" else _PROJECT,
                    deadline=monotonic() + 3,
                )
                with self.assertRaises(identity.PreparedIdentityRefused):
                    plan.take_prepared_terminal(witness, router, **options)
                self.assertFalse(plan._terminal_received)
                with self.assertRaises(identity.PreparedIdentityRefused):
                    plan.take_prepared_terminal(witness, router, **options)

    def test_receipt_cannot_change_broker_or_be_constructed_by_the_caller(self):
        with (
            _case() as (_, tab, _, router, _, _, _),
            stock_terminal_window.bind_terminal_window(
                router._browser,
                tab,
                native_origin=_NATIVE_ORIGIN,
                root=_ROOT,
                deadline=monotonic() + 8,
            ) as witness,
            _channel(router, witness) as (plan, held, _, _),
        ):
            options = dict(
                workspace=_WORKSPACE, project=_PROJECT, deadline=monotonic() + 3
            )
            self.assertRaises(
                identity.PreparedIdentityRefused,
                identity.consume,
                identity.PreparedIdentity(),
                witness,
                router,
                held,
                **options,
            )
            receipt = plan.take_prepared_terminal(witness, router, **options)
            router._channel._busy = True
            with self.assertRaises(identity.PreparedIdentityRefused):
                identity.consume(receipt, witness, router, held, **options)
            router._channel._busy = False
            with self.assertRaises(identity.PreparedIdentityRefused):
                identity.consume(receipt, witness, router, held, **options)

    def test_child_snapshot_must_still_hold_original_bind_and_idle_broker(self):
        for problem in (
            None,
            "uncertain",
            "changed-pty",
            "pending",
            "wrong-broker",
            "wrong-root",
        ):
            with self.subTest(problem=problem):
                owner, native = SimpleNamespace(), SimpleNamespace(native_pid=_PIDS[1])
                run = _ForegroundLaunch(owner, native, ())
                created = NativeTerminal(native, _ROOT, _PTY, _PROJECT, _PIDS[0])
                binding = run._terminal_binding = _TerminalBinding(
                    _TerminalPin(run, _ROOT), created
                )
                owner.custody = SimpleNamespace(
                    _first_terminal=binding,
                    _terminal_uncertain=problem == "uncertain",
                    _held=SimpleNamespace(_scope=SimpleNamespace(cwd=_PROJECT)),
                )
                owner.owner = SimpleNamespace(data={"project": _PROJECT})
                owner._terminal_claim = Lock()
                broker = run._terminal_broker = object.__new__(identity.TerminalBroker)
                selection = broker._selection = object.__new__(
                    identity.TerminalSelection
                )
                grant, coordinator, transport, profile = (
                    object(),
                    object(),
                    object(),
                    object(),
                )
                reads = object()
                state = SimpleNamespace(_reads=reads, _terminal_broker=broker)
                selection._scope = SimpleNamespace(
                    owner=owner,
                    identity=native,
                    coordinator=coordinator,
                    _pair_current=lambda: True,
                    manager_origin=_MANAGER_URL.removesuffix("/studio"),
                    native_origin=_NATIVE_ORIGIN,
                )
                selection._reads, selection._grant, selection._profile = (
                    reads,
                    grant,
                    profile,
                )
                selection._prepared_terminal = (
                    object() if problem == "changed-pty" else created
                )
                selection._transport = transport
                selection._lock = broker._lock = Lock()
                selection._spent = False
                selection._pending = object() if problem == "pending" else None
                broker._prepared = broker._pending_review = None
                if problem == "wrong-broker":
                    state._terminal_broker = object()
                scope = _scope()
                observed = object.__new__(service.ForegroundSendService)
                observed._owned = lambda: None
                observed._live = lambda *_: None
                observed._binding = (
                    owner,
                    transport,
                    None,
                    state,
                    profile,
                    None,
                    coordinator,
                    native,
                )
                observed._role, observed._scope, observed._browser = (
                    "primary",
                    scope,
                    "brave",
                )
                observed._observation, observed._grant = (
                    SimpleNamespace(_launch=run),
                    grant,
                )
                observed._root = "sesDifferent" if problem == "wrong-root" else _ROOT
                observed._ready = True
                observed._failed = observed._closed = observed._finalized = False
                result = SimpleNamespace(_scope=scope, _case_sha256="f" * 64)
                with patch.object(
                    identity.TerminalSelection, "_document_current", return_value=True
                ):
                    if problem is None:
                        self.assertEqual(
                            identity._packet(result, observed, run, monotonic() + 2),
                            identity._FRAME
                            + identity._context(
                                scope,
                                result._case_sha256,
                                "brave",
                                _PROJECT,
                                _MANAGER_URL,
                                _NATIVE_ORIGIN,
                            )
                            + identity._reading(_PTY, *_PIDS),
                        )
                    else:
                        with self.assertRaises(identity.PreparedIdentityRefused):
                            identity._packet(result, observed, run, monotonic() + 2)

    def test_child_result_refuses_osr1_before_terminal_frame_and_parent_collects_after_ost1(
        self,
    ):
        child_script = """
import json, os, sys
from time import monotonic
from tools.studio_installed_fixture import (
    foreground_controls as controls,
    prepared_terminal_identity as identity,
)

fd = int(sys.argv[1])
case_plan = bytes.fromhex(sys.argv[2])
mode = sys.argv[3]
workspace = "a" * 32
root = "sesSeed"
scope = controls.release_scope("a" * 40, "b" * 64, workspace, root, "c" * 64)
result = controls._ChildResult(fd, scope, "primary", case_plan, deadline=monotonic() + 5)
evidence = {}
for label, (user, assistant, provider) in zip(
    ("primary", "primary_original_open_code"), ("123", "456"), strict=True
):
    evidence[label] = {
        "queue_id_sha256": user * 64,
        "native": {
            "root_sha256": scope.root_sha256,
            "user_id_sha256": user * 64,
            "assistant_id_sha256": assistant * 64,
            "prompt_sha256": "a" * 64,
            "reply_sha256": "b" * 64,
        },
        "checks": dict.fromkeys(controls._CHECKS, True),
        "provider_requests": 1,
        "provider_receipt_sha256": provider * 64,
    }
if mode == "skip-ost1":
    try:
        result.publish(browser="firefox", evidence=evidence)
    except controls.ForegroundResultRefused:
        sys.exit(0)
    sys.exit(2)
ctx = identity._context(
    scope,
    result._case_sha256,
    "firefox",
    "/fixture/project",
    sys.argv[4],
    sys.argv[5],
)
packet = identity._FRAME + ctx + identity._reading("ptyFixture", 15, 10)
assert result._sock.send(packet) == len(packet)
result._terminal_spent = True
assert sys.stdin.buffer.read(1) == b"x"
if mode == "unconsumed-ost1":
    try:
        result.publish(browser="firefox", evidence=evidence)
    except controls.ForegroundResultRefused:
        sys.exit(1)
    sys.exit(0)
result.publish(browser="firefox", evidence=evidence)
"""
        for mode in ("valid", "skip-ost1", "unconsumed-ost1"):
            with (
                self.subTest(mode=mode),
                _case() as (_, tab, _, router, _, _, _),
                stock_terminal_window.bind_terminal_window(
                    router._browser,
                    tab,
                    native_origin=_NATIVE_ORIGIN,
                    root=_ROOT,
                    deadline=monotonic() + 8,
                ) as witness,
                release.WorkspaceReleaseRelay(
                    _scope(), deadline=witness._deadline
                ) as relay,
            ):
                plan = controls.ParentForegroundControls(
                    "primary", relay, browser="firefox", deadline=witness._deadline
                )
                try:
                    plan.reserve("a" * 40, "b" * 64, _WORKSPACE, _ROOT, case_plan=_CASE)
                    with plan._result_loan as loan:
                        repo = os.path.dirname(
                            os.path.dirname(os.path.abspath(__file__))
                        )
                        child_env = {
                            **os.environ,
                            "PYTHONPATH": os.pathsep.join(
                                (
                                    os.path.join(repo, "src"),
                                    repo,
                                    os.path.join(repo, "tests"),
                                )
                            ),
                        }
                        peer = subprocess.Popen(
                            [
                                sys.executable,
                                "-B",
                                "-c",
                                child_script,
                                str(loan.fileno()),
                                _CASE.hex(),
                                mode,
                                _MANAGER_URL,
                                _NATIVE_ORIGIN,
                            ],
                            env=child_env,
                            pass_fds=(loan.fileno(),),
                            stdin=subprocess.PIPE,
                        )
                    held = plan.held = controls.send.HeldSendChild(peer)
                    plan._spent = True
                    for attempt in plan.attempts:
                        attempt._inherit.close()
                        attempt._wire.sock.close()
                        attempt._child = held
                        attempt._phase = controls.send.SendPhase.RETIRED
                    broker = router._channel = object.__new__(
                        xorg_click_broker.ActorActionBroker
                    )
                    broker._case = SimpleNamespace(name="firefox")
                    broker._owner = plan._owner[1], plan._owner[0]
                    broker._busy = broker._closed = False
                    router._browser._browser = "firefox"
                    router._foreground._controls, router._foreground.process = (
                        plan,
                        held._process,
                    )
                    options = dict(
                        workspace=_WORKSPACE,
                        project=_PROJECT,
                        deadline=monotonic() + 4,
                    )
                    with patch.object(HeldSendChild, "_live", _REAL_HELD_LIVE):
                        if mode == "skip-ost1":
                            self.assertEqual(held.reap(deadline=monotonic() + 4), 0)
                            continue
                        if mode == "valid":
                            receipt = plan.take_prepared_terminal(
                                witness, router, **options
                            )
                            self.assertEqual(
                                identity.consume(
                                    receipt, witness, router, held, **options
                                ).reading,
                                (_PTY, *_PIDS),
                            )
                            peer.stdin.write(b"x")
                            peer.stdin.flush()
                            peer.stdin.close()
                            evidence = plan._collect_result()
                            self.assertEqual(
                                tuple(evidence),
                                ("primary", "primary_original_open_code"),
                            )
                            self.assertEqual(held.exit_code, 0)
                        else:
                            # Wait for child to queue OST1, then try collecting without taking it.
                            self.assertTrue(select.select([plan._result], [], [], 3)[0])
                            with self.assertRaises(controls.ForegroundResultRefused):
                                plan._collect_result()
                            peer.stdin.write(b"x")
                            peer.stdin.flush()
                            peer.stdin.close()
                            self.assertIsNotNone(held.reap(deadline=monotonic() + 4))
                finally:
                    plan.close()
                    if peer.stdin and not peer.stdin.closed:
                        peer.stdin.close()
                    if peer.returncode is None:
                        peer.kill()
                        peer.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
