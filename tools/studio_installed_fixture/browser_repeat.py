"""One Brave retained-history attempt, on a new stock child and original workspace."""

from dataclasses import dataclass
from time import monotonic

from . import browser_case as primary
from . import (
    browser_enrollment,
    draft_witness,
    foreground_clicks,
    foreground_invitation,
)
from . import operator_coordination as coordination
from . import (
    stock_browser,
    workspace_release_coordination as release,
    xorg_click_broker,
)


@dataclass(frozen=True, slots=True, repr=False)
class RepeatObservation:
    owner_exit: int
    send: dict
    owner: dict
    history: dict
    separate_drafts: bool


def _drive_repeat_tab(
    case, owner, browser, tab, desktop, broker, operator, invitation, deadline
):
    plan = operator.repeat_plan
    root = case._fixture.ROOT
    clicks = foreground_clicks.ForegroundClicks(
        broker,
        owner,
        browser,
        tab,
        session=desktop.profile.session,
        native_origin=invitation.native_origin,
        root=root,
    )
    window = None

    def prepare(step):
        desktop.check(primary._until(deadline))
        operator.prepare(step, deadline=primary._until(deadline))
        desktop.check(primary._until(deadline))
        tab._manager.recheck(deadline=primary._until(deadline))

    def click(step):
        nonlocal window
        prepare(step)
        routed = clicks.click(
            plan._ACTIONS[step], plan.point(step), deadline=primary._until(deadline)
        )
        primary._require(window is None or window == routed.target.window)
        window = routed.target.window

    case.review_panels(
        owner, browser, tab, enable_workspace=False, deadline=primary._until(deadline)
    )
    click("show-panels")
    # The known live approved panel requests the retained release; the
    # parent's authenticated handoff is required before any repeat Send.
    case.deliver_repeat()
    drafts = draft_witness.DraftContinuity(
        tab,
        native_origin=invitation.native_origin,
        root=root,
        seed_title=case._fixture.profile.SEED_TITLE,
        chat=coordination.REPEAT_CHAT_DRAFT,
        original=coordination.REPEAT_ORIGINAL_DRAFT,
        deadline=deadline,
    )
    prepare("repeat-chat-draft")
    drafts.observe("chat")
    click("repeat-open-draft")
    prepare("repeat-original-draft")
    drafts.observe("original", point=plan.point("repeat-editor"))
    click("repeat-chat-draft-check")
    prepare("repeat-chat-preserved")
    drafts.observe("chat")
    click("repeat-original-draft-check")
    prepare("repeat-original-preserved")
    drafts.observe("original", point=plan.point("repeat-editor"))
    primary._require(drafts.complete())
    click("repeat-chat-for-send")
    prepare("repeat-send")
    _, prompt, _ = case._turn_plan("repeat")
    drafts.require_chat_prompt(prompt)
    route = clicks.send(
        case, "repeat", plan.point("repeat-send"), deadline=primary._until(deadline)
    )
    primary._require(route.owner_tab_sha256 != case._primary_chat_tab)
    click("repeat-refresh")
    prepare("repeat-chat-visible")
    primary._require(
        case.observe_chat_turn(
            owner, browser, tab, slot="repeat", deadline=primary._until(deadline)
        )
    )
    click("repeat-open-result")
    prepare("repeat-original-visible")
    until = primary._until(deadline)
    with desktop.bind(
        browser,
        tab,
        window=window,
        owner_tab_sha256=route.owner_tab_sha256,
        deadline=until,
    ) as projection:
        primary._require(
            case.observe_original_pair(
                owner,
                browser,
                tab,
                desktop=projection,
                slot="repeat",
                seed_point=plan.point("repeat-seed"),
                copy_point=plan.point("repeat-copy"),
                operator=operator,
                operator_step="crop-repeat",
                deadline=until,
            )
        )
    click("repeat-return-chat")


def _join_repeat(contract, case, prior, held):
    admission = case.repeat_admission
    proof = case._plans["repeat"].repeat_proof
    sends = case.send_attempts()
    primary._require(
        type(admission) is release.RepeatAdmission
        and type(proof) is dict
        and tuple(sends) == ("primary", "primary_original_open_code", "repeat")
        and {role: sends[role] for role in prior.sends} == prior.sends
        and admission.primary_owner_sha256 != admission.repeat_owner_sha256
        and proof["repeat_reaped_owner_sha256"] == admission.repeat_owner_sha256
        and proof["repeat_verified_prior_stop_receipt_sha256"]
        == admission.primary_stop_receipt_sha256
    )
    ordered = [row["native"] for row in sends.values()]
    history = {key: proof[key] for key in contract._REPEAT_HISTORY}
    primary._require(
        history["repeat_before_send_turns_sha256"]
        == contract.workspace_only_turns_digest(ordered[:2])
        and history["repeat_stopped_turns_sha256"]
        == contract.workspace_only_turns_digest(ordered)
    )
    owner = {
        "primary_reaped_owner_sha256": admission.primary_owner_sha256,
        "repeat_started_owner_sha256": admission.repeat_owner_sha256,
        "primary_stop_receipt_sha256": admission.primary_stop_receipt_sha256,
        **{
            key: value
            for key, value in proof.items()
            if key not in contract._REPEAT_HISTORY
        },
    }
    return RepeatObservation(held.exit_code, sends["repeat"], owner, history, True)


def run_repeat(
    handoff,
    original,
    case,
    prior,
    desktop,
    broker,
    operator,
    *,
    conmon_sha256,
    crun_sha256,
    contract,
    deadline,
    cleanup_deadline,
    bind_followup=False,
):
    """Use separate one-shot controls only after the original normal browser/owner exit."""
    primary._require(
        type(prior) is primary.PrimaryObservation
        and prior.store is original.store
        and prior.owner_exit == 0
        and case._phase == "collected"
        and original.staged is case._staged
        and original.root == case._fixture.ROOT
        and type(operator) is coordination.ExerciseOperator
        and operator._scope.slot == "repeat-workflow"
        and operator._scope.browser == desktop.role == case._browser == "brave"
        and type(broker) is xorg_click_broker.ActorActionBroker
        and broker._case.name == "brave"
        and broker._owner_role == "repeat"
        and monotonic() < deadline < cleanup_deadline
    )
    plan = operator.repeat_plan
    primary._require(
        type(plan) is coordination.RepeatPlan
        and (plan.conmon_sha256, plan.crun_sha256) == (conmon_sha256, crun_sha256)
    )
    launched = case._plans["primary"].held
    primary._require(
        launched is case._relay._primary
        and launched._process is case.primary.process
        and launched.exit_code == 0
        and not launched.custody_lost
        and case.primary_send_attempts() == prior.sends
    )
    owner = browser = invitation = None
    try:
        primary._verify_stopped(original, deadline)
        home, environment = desktop.browser_environment(
            deadline=primary._until(deadline)
        )
        browser = stock_browser.StockBrowser(
            "brave",
            handoff.args.brave,
            executable_sha256=handoff.receipt["browsers"]["brave"]["executable_sha256"],
            home=home,
            desktop=environment,
        )
        browser.start(deadline=primary._until(deadline))
        operator.prepare("blank", deadline=primary._until(deadline))
        primary._verify_stopped(original, deadline)
        owner = case.spawn_repeat()
        if bind_followup:
            workspace = coordination.RepeatWorkspace(
                original.workspace_id,
                original.container_id,
                case._relay._scope.root_sha256,
            )
            operator.bind_followup_workspace(
                workspace, deadline=primary._until(deadline)
            )
        owner.authorize()
        invitation = case.take_invitation(
            owner, create_terminal=False, deadline=primary._until(deadline)
        )
        primary._require(
            invitation.manager_url != case._manager_urls["primary"]
            and invitation.native_origin != case._native_origins["primary"]
        )
        with browser_enrollment.enroll(
            browser,
            invitation,
            operator,
            owner_role="repeat",
            deadline=primary._until(deadline),
        ) as tab:
            _drive_repeat_tab(
                case,
                owner,
                browser,
                tab,
                desktop,
                broker,
                operator,
                invitation,
                deadline,
            )
        broker.close()
        desktop.check(primary._until(deadline), full=True)
        close_deadline = primary._until(deadline, stock_browser._EXIT_SECONDS)
        browser.arm_close(deadline=close_deadline)
        operator.prepare("close-browser", deadline=close_deadline)
        result = browser.observe_exit(deadline=close_deadline)
        primary._require(
            type(result) is stock_browser.BrowserExit and result.ordinary_exit
        )
        operator.finish_repeat(deadline=primary._until(deadline))
        held = case._plans["repeat"].held
        foreground_invitation.disconnect_reviewed_owner(
            owner.master, held, deadline=primary._until(deadline)
        )
        case.collect_repeat()
        primary._require(
            held.exit_code == owner.process.returncode == 0 and not held.custody_lost
        )
        primary._verify_stopped(original, deadline)
        return _join_repeat(contract, case, prior, held)
    except primary.BrowserCustodyUnverified:
        raise
    except BaseException as refusal:
        if owner is None:
            owner = case.repeat
        primary._retire_refused(
            original,
            case,
            owner,
            browser,
            invitation,
            operator,
            broker,
            cleanup_deadline,
            interrupted=isinstance(refusal, KeyboardInterrupt),
            role="repeat",
        )
        raise
    finally:
        primary._close_reaped_pty(owner)
