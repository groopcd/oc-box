"""Transport-agnostic activity-wait state machine for V2 history sync.

Both ``workspace_service.wait_history`` (native CLI ``opencode api`` transport)
and ``live_history_sync.probe_activity_worker`` (persistent loopback Python
worker transport) drive this single state machine so option validation,
inventory schema checks, query-budget accounting, two-quiet-pair completion,
``after_exit_cancel`` static-signature fast-fail, recovery-hint eligibility,
and sanitized timeout/lifecycle diagnostics cannot drift between transports.
"""

import math
import time

if __package__:
    from . import history_reader, lifecycle_output
else:
    import history_reader
    import lifecycle_output


QUERY_PHASES = ("foreground-query", "background-query")
JOB_STATUSES = ("running", "completed", "error", "cancelled")


def non_negative_duration(value):
    """Return a finite non-negative float duration in seconds, or ``0.0``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        return 0.0
    return numeric


class ActivityWaiter:
    """Shared state machine for waiting until a private V2 server is quiet."""

    def __init__(
        self,
        box,
        opencode_version,
        *,
        timeout=30,
        interval=0.2,
        after_exit_cancel=False,
        monotonic=None,
        sleep=None,
    ):
        self.box = box
        self._monotonic = time.monotonic if monotonic is None else monotonic
        self._sleep = time.sleep if sleep is None else sleep

        self.phase = "foreground-query"
        self.observation = "unavailable"
        self.kind_observation = "unavailable"
        self.last_counts = {}
        self.profile = history_reader.snapshot_profile(opencode_version)
        self.kinds = history_reader.SNAPSHOT_JOB_KINDS.get(
            self.profile, frozenset(("shell",))
        )
        recognized_kinds = ("shell", "subagent", "image")
        if self.profile in history_reader.SNAPSHOT_24_PLUS:
            # Native recognizes these, but the history reader must not resume them.
            recognized_kinds += ("video", "codemode")
        self.recognized_kinds = recognized_kinds
        self.insufficient = (
            "insufficient-job-observations"
            if "subagent" in self.kinds
            else "insufficient-shell-observations"
        )
        self.job_pairs = 0
        self.foreground_pairs = 0
        self.foreground_observed = False
        self.compatibility_reason = None
        self.recovery_reason = self.insufficient
        self.complete_pairs = 0
        self.last_complete = None
        self.last_query = "unavailable"
        self.last_query_budget = None
        self.last_query_outcome = "unavailable"
        self.queries = {
            name: {"count": 0, "total": 0.0, "max": 0.0} for name in QUERY_PHASES
        }
        self.quiet = 0
        self.last_static_sig = None
        self.static_pairs = 0
        self.static_since = None
        self.after_exit_cancel = bool(after_exit_cancel)

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 0
            or isinstance(interval, bool)
            or not isinstance(interval, (int, float))
            or not math.isfinite(interval)
            or interval <= 0
        ):
            self.fail("invalid-wait-options")

        self.interval = interval
        self.deadline = self._monotonic() + timeout

    def timing_diagnostic(self):
        def count(value):
            return str(value) if value < 10000 else "9999+"

        def duration(value):
            if value is None:
                return "unavailable"
            return f"{max(0, value):.3f}s" if value < 10000 else "9999+s"

        summary = "; ".join(
            f"{name}-queries={count(query['count'])}, "
            f"total={duration(query['total'])}, max={duration(query['max'])}"
            for name in ("foreground", "background")
            for query in (self.queries[name + "-query"],)
        )
        age = (
            None
            if self.last_complete is None
            else self._monotonic() - self.last_complete
        )
        metrics = {
            "complete_pairs": min(self.complete_pairs, 9999),
            **self.last_counts,
        }
        for name in ("foreground", "background"):
            query = self.queries[name + "-query"]
            metrics[name + "_queries"] = min(query["count"], 9999)
            for aggregate in ("total", "max"):
                metrics[name + "_" + aggregate + "_ms"] = int(
                    max(0, min(query[aggregate], 9999)) * 1000
                )
        for name, value in (
            ("remaining_ms", self.last_query_budget),
            ("last_complete_age_ms", age),
        ):
            if value is not None:
                metrics[name] = int(max(0, min(value, 9999)) * 1000)
        lifecycle_output.record(
            "history.wait",
            level="debug",
            stage=self.phase,
            reason="timeout",
            outcome="failure",
            metrics=metrics,
        )
        return (
            f"History wait timing: complete-pairs={count(self.complete_pairs)}; {summary}; "
            f"last-query={self.last_query}, remaining-at-start={duration(self.last_query_budget)}, "
            f"outcome={self.last_query_outcome}; last-complete-age={duration(age)}."
        )

    def fail(self, category):
        if category == "activity-timeout":
            diagnostic = (
                f"History wait timeout: phase={self.phase}; "
                f"last complete job kinds: {self.kind_observation}; "
                f"last complete observation: {self.observation}."
            )
            timing = self.timing_diagnostic()
            # These strings contain only the fixed query phases and validated
            # counts above, never a native payload or an exception's text.
            lifecycle_output.fixed_detail("debug", diagnostic)
            lifecycle_output.fixed_detail("debug", timing)
            error = self.box.HistoryWaitTimeout(
                diagnostic,
                recovery_eligible=self.job_pairs >= 2 or self.foreground_pairs >= 2,
                recovery_reason=self.recovery_reason,
                timing_diagnostic=timing,
                interrupted_foreground=self.foreground_observed,
            )
            # Keep the deadline and routing diagnostics; a native response
            # decode failure is still a known compatibility refusal.
            if self.compatibility_reason is not None:
                error.history_compatibility_category = self.compatibility_reason
            raise error from None
        error = self.box.BoxError(f"OpenCode 2.x history wait failed ({category}).")
        error.interrupted_foreground = self.foreground_observed
        error.history_retryable = (
            category == "activity-api-failed" and self.compatibility_reason is None
        )
        if category in ("invalid-active-response", "invalid-jobs-response"):
            error.history_compatibility_category = category
        elif self.compatibility_reason is not None:
            error.history_compatibility_category = self.compatibility_reason
        lifecycle_output.record(
            "history.wait",
            level="debug",
            stage=self.phase,
            reason=(
                "schema"
                if getattr(error, "history_compatibility_category", None) is not None
                else "transport"
                if category == "activity-api-failed"
                else "refused"
            ),
            outcome="failure",
        )
        raise error from None

    def remaining(self):
        budget = self.deadline - self._monotonic()
        if budget <= 0:
            self.fail("activity-timeout")
        return budget

    def begin_query(self, query_name, *, budget=None):
        """Enter a query phase and record its pre-call remaining budget."""
        if budget is None:
            budget = self.remaining()
        self.phase = query_name
        self.last_query = query_name
        self.last_query_budget = non_negative_duration(budget)
        return budget, self._monotonic()

    def record_query(self, query_name, elapsed, outcome):
        duration = non_negative_duration(elapsed)
        self.last_query = query_name
        query = self.queries[query_name]
        query["count"] += 1
        query["total"] += duration
        query["max"] = max(query["max"], duration)
        self.last_query_outcome = outcome

    def record_query_elapsed(self, query_name, started, outcome):
        self.record_query(query_name, self._monotonic() - started, outcome)

    def fail_query(
        self,
        query_name,
        elapsed,
        *,
        timed_out=False,
        compatibility_reason=None,
    ):
        self.record_query(
            query_name,
            elapsed,
            "subprocess-timeout" if timed_out else "failed",
        )
        if compatibility_reason is not None:
            self.compatibility_reason = compatibility_reason
        if not timed_out:
            self.job_pairs = 0
            self.foreground_pairs = 0
            self.recovery_reason = "activity-api-failed"
        self.remaining()
        self.fail("activity-api-failed")

    def active_items(self, response):
        value = response.get("data") if isinstance(response, dict) else None
        if not isinstance(value, dict) or any(
            not self.box.valid_session_id(ident)
            or not isinstance(state, dict)
            or state.get("type") != "running"
            for ident, state in value.items()
        ):
            return None
        return value

    def job_items(self, response):
        value = response.get("data") if isinstance(response, dict) else None
        if not isinstance(value, list) or any(
            not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or not job["id"]
            or not self.box.valid_session_id(job.get("sessionID"))
            or job.get("kind") not in self.recognized_kinds
            or job.get("status") not in JOB_STATUSES
            for job in value
        ):
            return None
        return value

    def validate_active(self, response):
        value = self.active_items(response)
        if value is not None:
            # Keep execution outcome separate from authorization counters. A
            # later API error cannot prove previously observed work completed.
            self.foreground_observed = bool(value)
        if value is None or not value:
            # A foreground-interruption hint also needs consecutive complete
            # observations, and must not survive contradictory partial replies.
            self.foreground_pairs = 0
        if value is None or bool(value):
            # A late successful response can contradict the last complete pair.
            # Validate/reset BEFORE checking the deadline; it must never leave a
            # stale routing hint behind. A real request timeout cannot manufacture
            # a qualifying pair, but does not erase prior validated observations.
            self.job_pairs = 0
            self.recovery_reason = (
                "invalid-active-response" if value is None else "foreground-active"
            )
        return value

    def validate_jobs(self, response):
        value = self.job_items(response)
        if value is None or any(job["kind"] not in self.kinds for job in value):
            self.foreground_pairs = 0
        if (
            value is None
            or not value
            or any(job["kind"] not in self.kinds for job in value)
        ):
            self.job_pairs = 0
            if value is None:
                self.recovery_reason = "invalid-jobs-response"
            else:
                self.recovery_reason = "jobs-empty" if not value else "non-shell-jobs"
        return value

    def record_pair(self, active, jobs):
        """Record one validated ``(active, jobs)`` pair.

        Returns ``True`` once two consecutive quiet pairs have been observed.
        Raises ``HistoryWaitTimeout`` if ``after_exit_cancel`` static-signature
        fast-fail thresholds are met.
        """
        counts = {"foreground": len(active)}
        for status in JOB_STATUSES:
            counts["jobs-" + status] = sum(job["status"] == status for job in jobs)
        self.observation = ", ".join(
            f"{name}={value if value < 10000 else '9999+'}"
            for name, value in counts.items()
        )
        kind_counts = {
            kind: sum(job["kind"] == kind for job in jobs)
            for kind in self.recognized_kinds
        }
        self.kind_observation = ", ".join(
            f"{kind}={count if count < 10000 else '9999+'}"
            for kind, count in kind_counts.items()
        )
        self.last_counts = {
            name.replace("-", "_"): min(count, 9999)
            for name, count in (counts | kind_counts).items()
        }
        self.complete_pairs += 1
        self.last_complete = self._monotonic()
        # This requests only a post-STOP snapshot, never a live readiness waiver.
        # Durable shell rows can hydrate as running on the next owner. The
        # ordinary timeout already stops genuine pending work too; recovery must
        # preserve that failure/interruption result, irrespective of job status.
        self.job_pairs = (
            self.job_pairs + 1
            if not active and jobs and all(job["kind"] in self.kinds for job in jobs)
            else 0
        )
        self.foreground_pairs = (
            self.foreground_pairs + 1
            if self.profile in history_reader.SUBAGENT_SNAPSHOT_PROFILES
            and active
            and all(job["kind"] in self.kinds for job in jobs)
            else 0
        )
        if self.job_pairs:
            self.recovery_reason = self.insufficient
        self.quiet = self.quiet + 1 if not active and not jobs else 0
        if self.quiet == 2:
            return True
        if self.after_exit_cancel and (active or jobs):
            sig = (
                frozenset(active.keys()),
                frozenset((job["id"], job["kind"], job["status"]) for job in jobs),
            )
            if sig == self.last_static_sig:
                self.static_pairs += 1
            else:
                self.last_static_sig = sig
                self.static_pairs = 1
                self.static_since = self.last_complete
            static_elapsed = self.last_complete - self.static_since
            if (
                not active
                and self.job_pairs >= 10
                and self.static_pairs >= 10
                and static_elapsed >= 2.0
            ) or (
                active
                and self.foreground_pairs >= 15
                and self.static_pairs >= 15
                and static_elapsed >= 3.0
            ):
                self.phase = "poll-delay"
                self.fail("activity-timeout")
        elif self.after_exit_cancel:
            self.last_static_sig = None
            self.static_pairs = 0
            self.static_since = None
        return False

    def sleep_poll_delay(self):
        self.phase = "poll-delay"
        self._sleep(min(self.interval, self.remaining()))
