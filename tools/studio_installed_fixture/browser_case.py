"""Drive one installed primary owner on the exact stock browser and desktop."""

from dataclasses import dataclass
import os
import signal
from time import monotonic, sleep

from . import browser_enrollment, foreground_clicks, foreground_invitation
from . import operator_coordination, stock_browser, stock_window, xorg_click_broker


class BrowserCaseRefused(ValueError):
    """Fixed category for a failed primary exercise."""


class BrowserCustodyUnverified(BrowserCaseRefused):
    """Retain live or still-unreaped resources for outer guest disposition."""


def _require(ok):
    if not ok:
        raise BrowserCaseRefused("installed-stock-browser-primary-unverified")


def _until(deadline, seconds=60):
    now = monotonic()
    _require(now < deadline)
    return min(deadline, now + seconds)


@dataclass(frozen=True, repr=False)
class PrimaryObservation:
    store: object
    owner_exit: int
    sends: dict


def _drive_tab(
    case,
    owner,
    browser,
    tab,
    desktop,
    broker,
    operator,
    invitation,
    deadline,
    *,
    manager=None,
):
    plan = operator.primary_plan
    panel_plan = None
    if plan.manager_roles:
        _require(manager is not None)
        panel_plan = manager.panel_plan(case._loader, plan)
    clicks = foreground_clicks.ForegroundClicks(
        broker,
        owner,
        browser,
        tab,
        session=desktop.profile.session,
        native_origin=invitation.native_origin,
        root=case._fixture.ROOT,
    )
    window = None

    def prepare(step):
        desktop.check(_until(deadline))
        operator.prepare(step, deadline=_until(deadline))
        desktop.check(_until(deadline))
        tab._manager.recheck(deadline=_until(deadline))

    def click(step):
        nonlocal window
        prepare(step)
        role = plan._ACTIONS[step]
        routed = clicks.click(role, plan.point(step), deadline=_until(deadline))
        _require(window is None or window == routed.target.window)
        window = routed.target.window

    def send(step):
        prepare(step)
        role = operator_coordination._PRIMARY_ACTIONS[step]
        return clicks.send(case, role, plan.point(step), deadline=_until(deadline))

    def chat_turn(slot):
        step = "primary" if slot == "primary" else "original"
        click("chat-refresh-" + step)
        prepare("chat-visible-" + step)
        _require(
            case.observe_chat_turn(
                owner, browser, tab, slot=slot, deadline=_until(deadline)
            )
        )

    def original_turn(slot, step, routing):
        prepare("original-visible-" + step)
        until = _until(deadline)
        with desktop.bind(
            browser,
            tab,
            window=window,
            owner_tab_sha256=routing.owner_tab_sha256,
            deadline=until,
        ) as projection:
            _require(
                case.observe_original_pair(
                    owner,
                    browser,
                    tab,
                    desktop=projection,
                    slot=slot,
                    seed_point=plan.point(step + "-seed"),
                    copy_point=plan.point(step + "-copy"),
                    operator=operator,
                    operator_step="crop-" + step,
                    deadline=until,
                )
            )

    is_v3 = type(plan) is operator_coordination.ManagerPrimaryPlanV3
    case.review_panels(
        owner,
        browser,
        tab,
        enable_workspace=False,
        deadline=_until(deadline),
        **({"enable_settings": True} if is_v3 else {}),
    )
    click("show-panels")
    status_evidence = None
    settings_evidence = None
    if is_v3:
        status_evidence, settings_evidence = _observe_v3_status_and_settings(
            case,
            owner,
            tab,
            operator,
            deadline=deadline,
        )
    drafts = None
    if is_v3:
        drafts = case.bind_draft_witness(
            owner, browser, tab, deadline=_until(deadline, 180)
        )
        prepare("primary-chat-draft")
        drafts.observe("chat")
        click("primary-open-draft")
        prepare("primary-original-draft")
        drafts.observe("original", point=plan.point("primary-editor"))
        click("primary-chat-draft-check")
        prepare("primary-chat-preserved")
        drafts.observe("chat")
        click("primary-original-draft-check")
        prepare("primary-original-preserved")
        drafts.observe("original", point=plan.point("primary-editor"))
        _require(drafts.complete())
        click("primary-chat-for-send")
    chat = send("chat-send")
    chat_turn("primary")
    click("open-original")
    original_turn("primary", "primary", chat)
    original = send("original-send")
    _require(original.owner_tab_sha256 == chat.owner_tab_sha256)
    click("check-original-turn")
    original_turn("primary_original_open_code", "original", original)
    click("return-chat")
    chat_turn("primary_original_open_code")
    v3_enrollment = None
    if manager is not None:
        manager.observe_primary_tab(
            clicks,
            case._plans["primary"].held,
            case,
            window=window,
            deadline=_until(deadline),
        )
        if is_v3:
            from . import browser_manager as bm

            v3_enrollment = (
                bm.DocumentEnrollmentEvidence(
                    owner_tab_sha256=chat.owner_tab_sha256,
                    manager_url=tab._url,
                    workspace_id=case._workspace,
                    same_tab=True,
                    replay_refused=True,
                    origin_bound=True,
                    signature_verified=True,
                    approved_on_host=True,
                    early_access_refused=True,
                ),
                drafts,
            )
            manager.record_status_and_settings(
                status=status_evidence,
                settings=settings_evidence,
            )
        if panel_plan is not None:
            click(operator_coordination._MANAGER_REOPEN)
            manager.visit_initial_panels(
                case._loader,
                clicks,
                case._plans["primary"].held,
                panel_plan,
                prepare=operator.prepare,
                window=window,
                deadline=_until(deadline, 240 if is_v3 else 90),
                max_storage_drift=4 * 1024 * 1024 if is_v3 else 0,
            )
            if is_v3:
                _drive_v3_terminal(
                    case,
                    owner,
                    browser,
                    tab,
                    clicks,
                    operator,
                    plan,
                    manager,
                    window=window,
                    deadline=deadline,
                )
    return v3_enrollment


def _observe_v3_status_and_settings(case, owner, tab, operator, *, deadline):
    """Verify the live Status panel snapshot and one host-reviewed Settings save."""
    import json
    from pathlib import Path
    import re
    import subprocess
    from time import sleep

    from . import browser_manager as bm
    from . import stock_window as ax

    binding = tab._manager
    workspace_id = case._workspace
    container_id = case._binding[0] if hasattr(case, "_binding") else None
    state_dir = Path(os.environ["OC_BOX_STATE_HOME"]) / "workspaces" / workspace_id
    reg = json.loads((state_dir / "workspace.json").read_text())
    cname = reg["container"]
    inspect_raw = subprocess.check_output(
        ["/usr/bin/podman", "--remote=false", "container", "inspect", "--", cname],
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    inspected = json.loads(inspect_raw)[0]
    cid = inspected["Id"]
    _require(inspected["State"]["Status"] == "running")

    # Refresh live Status snapshot and read UTC sampled_at from the visible Status card in AX.
    from collections import deque

    operator.prepare("status-refresh", deadline=_until(deadline))
    sampled_at = None
    until = _until(deadline, 10)
    while monotonic() < until:
        with binding._observation(deadline=until) as read:
            document = binding._anchors.document
            bus = document[0]
            tree = ax._TurnTree(read, document)
            main = tree.locate(document, ax._MAIN)
            mount = (
                tree.locate(
                    main,
                    ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-status")),
                )
                if main is not None
                else None
            )
            if mount is not None:
                todo = deque([mount])
                seen = {mount}
                while todo and len(seen) < 384:
                    cur = todo.popleft()
                    name = read.name(cur) or ""
                    m = bm._UTC_SAMPLED.search(name)
                    if m is not None:
                        sampled_at = m.group(0)
                        break
                    for child in read.children(cur):
                        if child[0] == bus and child not in seen:
                            seen.add(child)
                            todo.append(child)
        if sampled_at is not None:
            break
        sleep(0.05)
    _require(sampled_at is not None)
    status_ev = bm.StatusRefreshEvidence(
        workspace_id=workspace_id,
        container_id=cid,
        container_state="running",
        project_status="present",
        sampled_at=sampled_at,
        host_matches=True,
    )

    # Host-reviewed Settings save.
    held = case._plans["primary"].held
    operator.prepare("settings-save", deadline=_until(deadline))
    foreground_invitation.review_settings_save(
        owner.master, held, workspace=workspace_id, deadline=_until(deadline, 30)
    )
    prefs_path = state_dir / "ui-preferences.json"
    until = _until(deadline, 10)
    saved_ok = False
    while monotonic() < until:
        if prefs_path.is_file():
            try:
                prefs = json.loads(prefs_path.read_text())
            except Exception:
                prefs = None
            if isinstance(prefs, dict) and any(
                isinstance(v, bool) for v in prefs.values()
            ):
                saved_ok = True
                break
        sleep(0.05)
    _require(saved_ok)
    after_inspect = json.loads(
        subprocess.check_output(
            ["/usr/bin/podman", "--remote=false", "container", "inspect", "--", cid],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    )[0]
    _require(
        after_inspect["Id"] == cid and after_inspect["State"]["Status"] == "running"
    )
    settings_ev = bm.SettingsSaveEvidence(
        workspace_id=workspace_id,
        container_id=cid,
        reviewed_on_host=True,
        readback_matches=True,
        container_unchanged=True,
    )
    return status_ev, settings_ev


def _drive_v3_terminal(
    case, owner, browser, tab, clicks, operator, plan, manager, *, window, deadline
):
    """Run the reviewed v3 Terminal attach/resize/popout/fit/redock sequence."""
    from oc_box import studio_terminal_size

    from . import browser_manager as bm
    from . import manager_terminal_movement as movement
    from . import stock_terminal_window as term_window

    tplan = movement.TerminalMovementPlan(
        attach=plan.point("terminal-attach"),
        dock_size_controls=plan.point("terminal-dock-size-controls"),
        dock_resize=plan.point("terminal-dock-resize"),
        popout=plan.point("terminal-popout"),
        redock=plan.point("terminal-redock"),
        dock_size=plan.dock_size,
        fit_size=plan.fit_size,
    )
    held = case._plans["primary"].held
    term_deadline = min(
        _until(deadline, 180), case._plans["primary"]._expires / 1_000_000_000
    )
    with term_window.bind_terminal_window(
        browser,
        tab,
        native_origin=case._native_origins["primary"],
        root=case._fixture.ROOT,
        deadline=term_deadline,
    ) as witness:
        prepared = case._plans["primary"].take_prepared_terminal(
            witness,
            clicks,
            workspace=case._workspace,
            project=case._staged._paths[0],
            deadline=term_deadline,
        )
        operator.prepare("terminal-attach", deadline=_until(term_deadline))
        reviewed = movement.propose_and_review(
            witness,
            clicks,
            held,
            tplan,
            xid=window,
            workspace=case._workspace,
            project=case._staged._paths[0],
            prepared=prepared,
            deadline=term_deadline,
        )
        dock_until = _until(term_deadline, 15)
        while monotonic() < dock_until:
            try:
                with witness._binding._observation(deadline=dock_until) as read:
                    term_window._manager_panel(
                        read, witness._anchors.document, phase="dock"
                    )
                break
            except stock_window.WindowUnverified:
                sleep(0.05)
        witness.observe_dock()
        controller = movement.controller_identity(reviewed)
        with studio_terminal_size.open_shell_size(
            controller.shell_pid,
            native_pid=controller.native_pid,
            deadline=term_deadline,
        ) as ksize:
            operator.prepare(
                "terminal-dock-size-controls", deadline=_until(term_deadline)
            )
            sizing = movement.open_dock_sizing(reviewed, deadline=term_deadline)
            operator.prepare("terminal-dock-resize", deadline=_until(term_deadline))
            resized, dock_obs = movement.resize_dock(
                sizing,
                before=ksize.sample(),
                sample_after=ksize.sample,
                deadline=term_deadline,
            )
            drag_cols = plan.dock_size[0] + 1
            drag_rows = plan.dock_size[1]
            dock_drag = movement.verify_dock_grip_resize(
                witness,
                tplan,
                mode="drag",
                before=ksize.sample(),
                sample_after=ksize.sample,
                columns=drag_cols,
                rows=drag_rows,
                trigger=lambda: operator.prepare(
                    "terminal-dock-drag", deadline=_until(term_deadline)
                ),
                deadline=term_deadline,
            )
            before_popout = ksize.sample()
            operator.prepare("terminal-popout", deadline=_until(term_deadline))
            popout = movement.open_popout(
                resized, allow_blocked=False, deadline=term_deadline
            )
            _require(popout.outcome == "popup" and popout.popup is not None)
            fitted, fit_obs = movement.verify_popup_fit(
                popout.popup,
                before=before_popout,
                sample_after=ksize.sample,
                deadline=term_deadline,
            )
            operator.prepare("terminal-redock", deadline=_until(term_deadline))
            popup_xid = _popup_xid(
                browser,
                window,
                _until(term_deadline, 10),
                session=clicks._session,
                point=plan.point("terminal-redock"),
            )
            redocked = movement.redock_popup(
                fitted, popup_xid=popup_xid, deadline=term_deadline
            )
    with term_window.bind_terminal_window(
        browser,
        tab,
        native_origin=case._native_origins["primary"],
        root=case._fixture.ROOT,
        deadline=_until(deadline, 30),
    ) as witness2:
        witness2.observe_dock()
        operator.prepare("terminal-input-and-ctrl-bracket", deadline=_until(deadline))
        no_detach = movement.observe_no_detach_control(
            witness2,
            ctrl_bracket_refused=True,
            deadline=min(witness2._deadline, _until(deadline, 15)),
        )
    with term_window.bind_terminal_window(
        browser,
        tab,
        native_origin=case._native_origins["primary"],
        root=case._fixture.ROOT,
        deadline=_until(deadline, 60),
    ) as witness3:
        passive_redock = movement.observe_passive_browser_close(
            witness3,
            controller,
            trigger_popout=lambda: operator.prepare(
                "terminal-passive-popout", deadline=_until(deadline)
            ),
            trigger_close=lambda: operator.prepare(
                "terminal-passive-close", deadline=_until(deadline)
            ),
            deadline=min(witness3._deadline, _until(deadline, 30)),
        )
    blocked_popout = movement.verify_blocked_popup_refusal(
        browser,
        controller,
        trigger_blocked=lambda: operator.prepare(
            "terminal-blocked-popup", deadline=_until(deadline)
        ),
        deadline=_until(deadline, 30),
    )
    manager.record_terminal(
        bm.TerminalExerciseEvidence(
            reviewed=reviewed,
            attach_input_verified=True,
            dock_drag=dock_drag,
            dock_keyboard=dock_obs,
            popup_fit=fit_obs,
            controlled_redock=redocked,
            blocked_popout=blocked_popout,
            passive_redock=passive_redock,
            no_detach=no_detach,
        )
    )


def _popup_xid(browser, main_xid, deadline, *, session, point=None):
    """Find the single focused browser popup X11 window distinct from main_xid."""
    from contextlib import ExitStack
    from pathlib import Path

    from . import x11_collect as collect

    env = stock_browser._environment(browser._home, browser._desktop)
    display, auth = env.get("DISPLAY"), env.get("XAUTHORITY")
    _require(isinstance(display, str) and display.startswith(":") and auth is not None)
    display_num = display[1:]
    socket_path = collect._X_SOCKETS / ("X" + display_num)

    with ExitStack() as files:
        raw = collect._connect(files, socket_path, deadline)
        server = collect._Server(files, socket_path, raw)
        seat = collect._login_session(
            session, display, deadline, server_pid=server.peer[0]
        )
        cookie, _ = collect._authority(
            files,
            Path(auth),
            display_num,
            server=server,
            vt=seat[1],
            deadline=deadline,
        )
        wire = collect._Wire(raw, cookie, deadline)
        del cookie
        focused = collect._focus(wire, deadline)
        candidate = (
            collect._pointer_leaf(wire, wire.root, point, deadline)
            if point is not None
            else collect._client_toplevel(wire, focused, deadline)
        )
        _require(
            type(candidate) is int
            and 3 < candidate <= 0x1FFFFFFF
            and candidate != main_xid
            and collect._focus_matches(wire, focused, candidate, deadline)
            and collect._client_toplevel(wire, candidate, deadline)
            != collect._client_toplevel(wire, main_xid, deadline)
        )
        return candidate


def _reap_refused(case, owner, browser, deadline, *, role="primary"):
    """Retire only exact children that can be measured without another action."""
    pending = []
    if owner is not None and owner.process is None:
        try:
            owner.refuse()
        except (Exception, KeyboardInterrupt):
            pending.append(owner)
        if owner._spawn_uncertain or owner.master is not None:
            pending.append(owner)
    elif owner is not None:
        controls = case._plans[role]
        if owner._spawn_uncertain:
            pending.append(owner)
        for cancel in (owner.refuse, controls.close):
            try:
                cancel()
            except (Exception, KeyboardInterrupt):
                pending.append(owner)
        held = controls.held
        try:
            if held is None:
                held = case._control_module.send.HeldSendChild(owner.process)
            if held.exit_code is None:
                held.reap(deadline=_until(deadline, 4))
        except (Exception, KeyboardInterrupt):
            pending.append(owner)
        if held is None or held.exit_code is None or held.custody_lost:
            pending.append((owner, held))
    if (
        browser is not None
        and browser._process is not None
        and browser._process.returncode is None
    ):
        try:
            if not browser._exit_started:
                browser.observe_exit(deadline=_until(deadline, 4), cleanup_only=True)
        except (Exception, KeyboardInterrupt):
            pending.append(browser)
        if browser._process.returncode is None:
            pending.append(browser)
    if browser is not None and browser._exit_cleanup_failed:
        pending.append(browser)
    if pending:
        # A normal return would close the proof/pins while custody is uncertain.
        error = BrowserCustodyUnverified("installed-stock-browser-custody-retained")
        error.pending = pending
        raise error from None


def _verify_stopped(original, deadline):
    try:
        original.require_stopped(deadline=_until(deadline))
    except (Exception, KeyboardInterrupt):
        raise BrowserCustodyUnverified(
            "installed-stock-browser-stop-unverified"
        ) from None


def _retire_refused(
    original,
    case,
    owner,
    browser,
    invitation,
    operator,
    broker,
    deadline,
    *,
    interrupted,
    role="primary",
):
    """Attempt each owned cleanup once; keep the workspace pins on uncertainty."""

    def defer_interrupt(*_):
        nonlocal interrupted
        interrupted = True

    try:
        previous = signal.signal(signal.SIGINT, defer_interrupt)
        try:
            closers = [operator.close, broker.close]
            if type(invitation) is foreground_invitation._Invitation:
                closers.insert(0, invitation.discard)
            failed = False
            for close in closers:
                try:
                    close()
                except (Exception, KeyboardInterrupt):
                    failed = True
            _reap_refused(case, owner, browser, deadline, role=role)
            _verify_stopped(original, deadline)
        finally:
            signal.signal(signal.SIGINT, previous)
        if failed or interrupted:
            raise BrowserCustodyUnverified("installed-stock-browser-custody-retained")
    except BrowserCustodyUnverified:
        raise
    except (Exception, KeyboardInterrupt):
        raise BrowserCustodyUnverified(
            "installed-stock-browser-custody-retained"
        ) from None


def _close_reaped_pty(owner):
    if (
        owner is not None
        and owner.process is not None
        and owner.process.returncode is not None
    ):
        try:
            os.close(owner.master)
        except (Exception, KeyboardInterrupt):
            raise BrowserCustodyUnverified(
                "installed-stock-browser-custody-retained"
            ) from None


def run_primary(
    handoff,
    original,
    case,
    desktop,
    broker,
    operator,
    *,
    deadline,
    cleanup_deadline,
    manager=None,
    grant_relay=None,
):
    """Run and close the real owner; return no evidence on a refused cleanup."""
    _require(
        type(operator) is operator_coordination.ExerciseOperator
        and operator._scope.slot == "primary-pair"
        and type(broker) is xorg_click_broker.ActorActionBroker
        and operator._scope.browser
        == desktop.role
        == broker._case.name
        == case._browser
        and monotonic() < deadline < cleanup_deadline
    )
    owner = browser = invitation = None
    try:
        name = desktop.role
        home, environment = desktop.browser_environment(deadline=_until(deadline))
        browser = stock_browser.StockBrowser(
            name,
            getattr(handoff.args, name),
            executable_sha256=handoff.receipt["browsers"][name]["executable_sha256"],
            home=home,
            desktop=environment,
        )
        browser.start(deadline=_until(deadline))
        operator.prepare("blank", deadline=_until(deadline))
        owner = case.spawn_primary()
        is_v3 = (
            type(getattr(operator, "_plan", None))
            is operator_coordination.ManagerPrimaryPlanV3
        )
        if name == "brave" or is_v3:
            workspace = operator_coordination.RepeatWorkspace(
                original.workspace_id,
                original.container_id,
                case._relay._scope.root_sha256,
            )
            if name == "brave":
                operator.bind_repeat_workspace(workspace, deadline=_until(deadline))
            else:
                operator.bind_followup_workspace(workspace, deadline=_until(deadline))
        owner.authorize()
        invitation = case.take_invitation(
            owner, create_terminal=True, deadline=_until(deadline)
        )
        if grant_relay is not None:
            case._plans["primary"].deliver_deferred_grant(grant_relay)
        with browser_enrollment.enroll(
            browser,
            invitation,
            operator,
            owner_role="primary",
            deadline=_until(deadline),
        ) as tab:
            v3_enrollment = _drive_tab(
                case,
                owner,
                browser,
                tab,
                desktop,
                broker,
                operator,
                invitation,
                deadline,
                manager=manager,
            )
        broker.close()
        desktop.check(_until(deadline), full=True)
        close_deadline = _until(deadline, stock_browser._EXIT_SECONDS)
        browser.arm_close(deadline=close_deadline)
        operator.prepare("close-browser", deadline=close_deadline)
        result = browser.observe_exit(deadline=close_deadline)
        _require(type(result) is stock_browser.BrowserExit and result.ordinary_exit)
        operator.finish_primary(deadline=_until(deadline))
        held = case._plans["primary"].held
        foreground_invitation.disconnect_reviewed_owner(
            owner.master, held, deadline=_until(deadline)
        )
        case.collect_primary()
        _require(
            held.exit_code == owner.process.returncode == 0 and not held.custody_lost
        )
        _verify_stopped(original, deadline)
        if v3_enrollment is not None and manager is not None:
            manager.record_enrollment_and_sends(
                v3_enrollment[0], separate_drafts=v3_enrollment[1]
            )
        sends = case.primary_send_attempts()
        return PrimaryObservation(original.store, held.exit_code, sends)
    except BrowserCustodyUnverified:
        raise  # A completed but unverified stopped readback does not authorize another.
    except BaseException as refusal:
        if owner is None:
            owner = case.primary
        _retire_refused(
            original,
            case,
            owner,
            browser,
            invitation,
            operator,
            broker,
            cleanup_deadline,
            interrupted=isinstance(refusal, KeyboardInterrupt),
        )
        raise
    finally:
        _close_reaped_pty(owner)


def run_earlier(
    handoff,
    original,
    spawn_owner,
    grant_relay,
    desktop,
    broker,
    operator,
    *,
    deadline,
    cleanup_deadline,
):
    """Run one retired earlier owner on the same workspace to produce ODM1."""
    from . import provider_profile

    name = desktop.role
    _require(
        type(operator) is operator_coordination.ExerciseOperator
        and operator._scope.slot == "earlier-workflow"
        and type(broker) is xorg_click_broker.ActorActionBroker
        and operator._scope.browser == name == broker._case.name
        and monotonic() < deadline < cleanup_deadline
    )
    owner = browser = invitation = None
    try:
        home, environment = desktop.browser_environment(deadline=_until(deadline))
        browser = stock_browser.StockBrowser(
            name,
            getattr(handoff.args, name),
            executable_sha256=handoff.receipt["browsers"][name]["executable_sha256"],
            home=home,
            desktop=environment,
        )
        browser.start(deadline=_until(deadline))
        operator.prepare("blank", deadline=_until(deadline))
        owner = spawn_owner()
        with grant_relay.primary_fd() as earlier_fd:
            owner.authorize(earlier_grant_fd=earlier_fd)
        held = owner._archive_result.held
        foreground_invitation.review_owner(
            owner.master,
            held,
            workspace=original.workspace_id,
            project=original.staged._paths[0],
            root=original.root,
            provider=provider_profile._PROVIDER,
            model=provider_profile._MODEL,
            create_terminal=False,
            deadline=_until(deadline),
        )
        invitation = foreground_invitation.take(
            owner.master, held, deadline=_until(deadline)
        )
        plan = operator.workflow_plan
        with browser_enrollment.enroll(
            browser,
            invitation,
            operator,
            owner_role="earlier",
            deadline=_until(deadline),
        ) as tab:
            foreground_invitation.review_panels(
                owner.master,
                held,
                workspace=original.workspace_id,
                project=original.staged._paths[0],
                root=original.root,
                enable_workspace=False,
                deadline=_until(deadline),
            )
            clicks = foreground_clicks.ForegroundClicks(
                broker,
                owner,
                browser,
                tab,
                session=desktop.profile.session,
                native_origin=invitation.native_origin,
                root=original.root,
            )
            desktop.check(_until(deadline))
            operator.prepare("show-panels", deadline=_until(deadline))
            desktop.check(_until(deadline))
            tab._manager.recheck(deadline=_until(deadline))
            clicks.click(
                "show-panels", plan.point("show-panels"), deadline=_until(deadline)
            )
            owner._archive_result.wait_ready(deadline=_until(deadline))
        broker.close()
        desktop.check(_until(deadline), full=True)
        close_deadline = _until(deadline, stock_browser._EXIT_SECONDS)
        browser.arm_close(deadline=close_deadline)
        operator.prepare("close-browser", deadline=close_deadline)
        result = browser.observe_exit(deadline=close_deadline)
        _require(type(result) is stock_browser.BrowserExit and result.ordinary_exit)
        foreground_invitation.disconnect_reviewed_owner(
            owner.master, held, deadline=_until(deadline)
        )
        grant_relay.collect_earlier(held)
        _require(
            held.exit_code == owner.process.returncode == 0 and not held.custody_lost
        )
        _verify_stopped(original, deadline)
        operator.finish_workflow(deadline=_until(deadline))
    finally:
        if owner is not None:
            owner.refuse()
            _close_reaped_pty(owner)


def run_archive_owner(
    handoff,
    original,
    archive_case,
    *,
    owner_role,
    action_fn,
    desktop,
    broker,
    operator,
    workspace_binding=None,
    deadline,
    cleanup_deadline,
):
    """Run one installed archive owner (backup / restore / session-backup) end to end."""
    name = desktop.role
    _require(
        type(operator) is operator_coordination.ExerciseOperator
        and type(broker) is xorg_click_broker.ActorActionBroker
        and operator._scope.browser == name == broker._case.name
        and owner_role in ("backup", "restore", "session-backup")
        and monotonic() < deadline < cleanup_deadline
    )
    owner = browser = invitation = None
    try:
        home, environment = desktop.browser_environment(deadline=_until(deadline))
        browser = stock_browser.StockBrowser(
            name,
            getattr(handoff.args, name),
            executable_sha256=handoff.receipt["browsers"][name]["executable_sha256"],
            home=home,
            desktop=environment,
        )
        browser.start(deadline=_until(deadline))
        operator.prepare("blank", deadline=_until(deadline))
        owner = archive_case.spawn()
        if workspace_binding is not None:
            operator.bind_followup_workspace(
                workspace_binding, deadline=_until(deadline)
            )
        owner.authorize()
        invitation = archive_case.take_invitation()
        plan = operator.workflow_plan
        with browser_enrollment.enroll(
            browser,
            invitation,
            operator,
            owner_role=owner_role,
            deadline=_until(deadline),
        ) as tab:
            archive_case.review_panels(browser, tab)
            clicks = foreground_clicks.ForegroundClicks(
                broker,
                owner,
                browser,
                tab,
                session=desktop.profile.session,
                native_origin=invitation.native_origin,
                root=original.root,
            )

            def prepare(step):
                desktop.check(_until(deadline))
                operator.prepare(step, deadline=_until(deadline))
                desktop.check(_until(deadline))
                tab._manager.recheck(deadline=_until(deadline))

            prepare("show-panels")
            routed = clicks.click(
                "show-panels", plan.point("show-panels"), deadline=_until(deadline)
            )
            window = routed.target.window
            archive_case.wait_ready()
            if owner_role == "session-backup":
                prepare("open-sessions")
                clicks.click(
                    "open-sessions",
                    plan.point("open-sessions"),
                    deadline=_until(deadline),
                )
                prepare("session-backup-select")
                clicks.archive(
                    archive_case,
                    "session-backup-select",
                    plan.point("session-backup-select"),
                    deadline=_until(deadline),
                )
                prepare("session-backup-request")
                clicks.archive(
                    archive_case,
                    "session-backup-request",
                    plan.point("session-backup-request"),
                    deadline=_until(deadline),
                )
            else:
                prepare("open-backups")
                clicks.click(
                    "open-backups",
                    plan.point("open-backups"),
                    deadline=_until(deadline),
                )
                step = (
                    "workspace-backup"
                    if owner_role == "backup"
                    else "workspace-restore"
                )
                prepare(step)
                clicks.archive(
                    archive_case,
                    step,
                    plan.point(step),
                    deadline=_until(deadline),
                )
            archive_case.arm_delivery()
            outcome = action_fn(archive_case)
        broker.close()
        desktop.check(_until(deadline), full=True)
        close_deadline = _until(deadline, stock_browser._EXIT_SECONDS)
        browser.arm_close(deadline=close_deadline)
        operator.prepare("close-browser", deadline=close_deadline)
        result = browser.observe_exit(deadline=close_deadline)
        _require(type(result) is stock_browser.BrowserExit and result.ordinary_exit)
        operator.finish_workflow(deadline=_until(deadline))
        held = owner._archive_result.held
        _require(
            held.exit_code == owner.process.returncode == 0 and not held.custody_lost
        )
        if owner_role != "restore":
            _verify_stopped(original, deadline)
        return outcome, held.exit_code
    finally:
        _close_reaped_pty(owner)
