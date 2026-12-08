"""Drive one installed primary owner on the exact stock browser and desktop."""

from dataclasses import dataclass
import os
import signal
from time import monotonic

from . import browser_enrollment, foreground_clicks, foreground_invitation
from . import operator_coordination, stock_browser, xorg_click_broker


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

    case.review_panels(
        owner, browser, tab, enable_workspace=False, deadline=_until(deadline)
    )
    click("show-panels")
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
    if manager is not None:
        manager.observe_primary_tab(
            clicks,
            case._plans["primary"].held,
            case,
            window=window,
            deadline=_until(deadline),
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
                deadline=_until(deadline, 90),
            )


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
        if name == "brave":
            workspace = operator_coordination.RepeatWorkspace(
                original.workspace_id,
                original.container_id,
                case._relay._scope.root_sha256,
            )
            operator.bind_repeat_workspace(workspace, deadline=_until(deadline))
        owner.authorize()
        invitation = case.take_invitation(
            owner, create_terminal=True, deadline=_until(deadline)
        )
        with browser_enrollment.enroll(
            browser,
            invitation,
            operator,
            owner_role="primary",
            deadline=_until(deadline),
        ) as tab:
            _drive_tab(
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
