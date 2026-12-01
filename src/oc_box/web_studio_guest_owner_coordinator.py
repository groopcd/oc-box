"""Unserved foreground composition for an already-held original guest owner."""

from dataclasses import dataclass
from enum import Enum

if __package__:
    from . import web_guest_worker_drain as worker_drain
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_gateway as gateway
    from . import web_studio_guest_prepared_carrier as prepared_carrier
    from .web_studio_guest_resident_producer import HeldResidentOwner
    from . import workspace_service
    from .web_studio_guest_owner import GuestOwnerError, GuestOwnerIdentity
else:
    import web_guest_worker_drain as worker_drain
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_gateway as gateway
    import web_studio_guest_prepared_carrier as prepared_carrier
    from web_studio_guest_resident_producer import HeldResidentOwner
    import workspace_service
    from web_studio_guest_owner import GuestOwnerError, GuestOwnerIdentity


class Step(Enum):
    ARMED_BEFORE_GATEWAY = "armed-before-gateway"
    WAITING = "waiting"
    RETAIN_ORIGINAL = "retain-original"
    READ_ONLY_NATIVE = "read-only-native"
    CHECKED_HISTORY = "checked-history"


class NativeHistoryRefusal(Enum):
    LIVE_QUEUE_AND_CLAIMS_UNVERIFIED = "live-queue-and-claims-unverified"


@dataclass(frozen=True, slots=True, repr=False)
class ExitReview:
    step: Step
    raw: int | None
    identity: GuestOwnerIdentity | None = None
    post_drain: gateway._PostDrainReview | None = None
    history_refusal: NativeHistoryRefusal | None = None


class ForegroundGuestRun:
    """Keep the original Gateway, owner and durable arm joined.

    The caller already owns and retains the foreground workspace lock and
    a sealed, ready native owner outside normal Owner/finally cleanup. This
    is not worker startup admission. It creates no listener and only the
    caller may start this original private Gateway after a verified arm.
    No outcome releases the owner, sends EOF, or stops.
    """

    def __init__(self, original_gateway):
        if (
            not workspace_service._original_lifecycle_context()
            or type(original_gateway) is not gateway._ManagedGateway
            or original_gateway._start_attempted
        ):
            raise GuestOwnerError()
        self._gateway = original_gateway
        self._owner = original_gateway._owner
        self._resident = type(self._owner) is HeldResidentOwner
        self._identity = (
            self._owner.identity if self._resident else self._owner._identity
        )
        if type(self._identity) is not GuestOwnerIdentity or (
            not self._resident and self._owner._gateway_claimed
        ):
            raise GuestOwnerError()
        self._result = gateway._RetainedRunResult(original_gateway)
        self._durable = self._step = self._raw = None
        self._checked = None

    def _in_scope(self):
        return (
            workspace_service._original_lifecycle_context() and self._result._in_scope()
        )

    def _local_control_withheld(self):
        if self._resident:
            return self._owner._control_withheld()
        return self._owner.owner._guest_control_withheld(self._owner)

    def _current(self, deadline):
        fence._remaining(deadline)
        if not self._in_scope() or not self._local_control_withheld():
            return None
        observed = self._owner.current()
        fence._remaining(deadline)
        if (
            self._in_scope()
            and self._local_control_withheld()
            and observed is self._identity
        ):
            return observed
        return None

    def arm_gateway(self, *, deadline):
        """One durable arm before the first managed Gateway effect."""
        if self._step is not None or not self._in_scope():
            return Step.RETAIN_ORIGINAL
        self._step = Step.RETAIN_ORIGINAL
        try:
            if (
                self._gateway._start_attempted
                or not self._local_control_withheld()
                or (not self._resident and self._owner._gateway_claimed)
            ):
                return self._step
            if self._resident:
                self._durable = self._owner._review_gateway_arm(
                    self._gateway, deadline=deadline
                )
            else:
                identity = self._identity
                target = fence.RunningGuest(
                    identity.workspace_id,
                    identity.container_id,
                    identity.started_at,
                    identity.generation,
                )
                self._durable = fence.arm(
                    self._owner.owner.path,
                    target,
                    baseline=self._result._stop_token,
                    verify_running=lambda until: (
                        target if self._current(until) is identity else None
                    ),
                    current=self._current,
                    deadline=deadline,
                )
                self._durable.review_active(identity, deadline=deadline)
        except (KeyboardInterrupt, Exception):
            return self._step
        self._step = Step.ARMED_BEFORE_GATEWAY
        return self._step

    def review_exit(self, raw, *, deadline, join_timeout=5.0):
        """Only a pending join may be observed again; positive review is not a grant."""
        previous = self._step
        if (
            previous not in (Step.ARMED_BEFORE_GATEWAY, Step.WAITING)
            or not self._in_scope()
        ):
            return ExitReview(Step.RETAIN_ORIGINAL, self._raw)

        self._step = Step.RETAIN_ORIGINAL
        post = None
        try:
            if not self._gateway._started or not (
                type(join_timeout) in (int, float) and 0 <= join_timeout <= 30
            ):
                return ExitReview(self._step, self._raw)
            if previous is Step.ARMED_BEFORE_GATEWAY:
                self._result.capture(raw)
                self._raw = self._result.raw
            elif type(raw) is not type(self._raw) or raw != self._raw:
                return ExitReview(self._step, self._raw)

            drain = self._result.observe(
                join_timeout=min(join_timeout, fence._remaining(deadline))
            )
            fence._remaining(deadline)
            if drain is worker_drain.DrainReview.WAITING:
                self._step = Step.WAITING
                return ExitReview(self._step, self._raw)
            post = (
                self._result.review_post_drain(deadline=deadline)
                if self._resident
                else self._result.review_post_drain()
            )
            if post is not gateway._PostDrainReview.OWNER_VERIFIED:
                return ExitReview(self._step, self._raw, post_drain=post)
            # Only a fresh original owner under the durable guard can reach
            # the next (read-only settlement) stage. Even a verified drain
            # and raw exit cannot attest to native jobs, history or reap.
            self._durable.review_active(self._identity, deadline=deadline)
            if not self._result._work_drained():
                return ExitReview(self._step, self._raw)
        except (KeyboardInterrupt, Exception):
            return ExitReview(self._step, self._raw)
        self._step = Step.READ_ONLY_NATIVE
        # Transport drain and fresh /api/info are not a live settlement
        # witness. The existing 2.4.1 quiet observer still needs a trusted
        # in-guest native-work/store fence on this exact resident.
        return ExitReview(
            self._step,
            self._raw,
            self._identity,
            post,
            history_refusal=NativeHistoryRefusal.LIVE_QUEUE_AND_CLAIMS_UNVERIFIED,
        )

    def work_fenced(self, *, deadline):
        """Fresh host-side work-holder observation, not a resident witness.

        No ordinary credential carriers may have been published; managed
        workers and all their exact registered activities must have drained.
        This must be composed with resident child/store custody before native
        settlement can be probed. It never uses the ordinary owner close path.
        """
        previous = self._step
        if (
            previous not in (Step.READ_ONLY_NATIVE, Step.CHECKED_HISTORY)
            or not self._in_scope()
        ):
            return None
        self._step = Step.RETAIN_ORIGINAL
        try:
            fence._remaining(deadline)
            if not self._result._work_drained():
                return None
            self._durable.review_active(self._identity, deadline=deadline)
            if not (
                self._in_scope()
                and self._local_control_withheld()
                and self._result._work_drained()
            ):
                return None
            fence._remaining(deadline)
        except (KeyboardInterrupt, Exception):
            return None
        self._step = previous
        return self._identity

    def checked_history(self, *, deadline):
        """One checked snapshot on the original prepared pipe, after browser drain.

        Receipts are private process-local data; they are not permission to
        begin retirement. The host still needs verified archival and a fresh
        owner/holder check that also accounts for work since the snapshot.
        """
        if (
            self._step is not Step.READ_ONLY_NATIVE
            or not self._in_scope()
            or not self._resident
            or type(self._owner.custody) is not prepared_carrier.Custody
        ):
            return None
        outcome = self._owner.custody.checked_history(
            deadline=deadline, current=self.work_fenced
        )
        self._step = Step.RETAIN_ORIGINAL
        if (
            type(outcome) is prepared_carrier.CheckedHistory
            and outcome is self._owner.custody._checked
            and outcome.identity is self._identity
            and self._in_scope()
        ):
            self._checked = outcome
            self._step = Step.CHECKED_HISTORY
        return self._checked
