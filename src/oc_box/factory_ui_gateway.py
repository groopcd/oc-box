"""Host side of the channel to the Factory screens inside OpenCode.

Every byte that arrives here comes from the workspace container, where any
process may have written it. ``Gateway.answer`` is all that such a process can
ask of the host: one JSON line naming a listed action, checked, size bounded and
rate limited, answered with one JSON line. No request carries a path or a
command.

By design a container program can use this to start runs, approve plans or ask
for changes to them, answer questions and remove finished runs. It cannot apply: ``apply`` only asks the host to show its own
confirmation, and ``orch_apply`` is never forwarded from here.
"""

import json
import threading
import time

if __package__:
    from . import factory_client
    from . import factory_orch_protocol as protocol
else:
    import factory_client
    import factory_orch_protocol as protocol


VERSION = 1
REQUEST_LIMIT = protocol.REQUEST_LIMIT
REPLY_LIMIT = protocol.LARGE_REPLY_LIMIT + 4096
READS = (
    "orch_snapshot",
    "orch_run",
    "orch_models",
    "orch_diff",
    "orch_output",
    "orch_transcript",
    "orch_alerts",  # four counts, which never keep or start a coordinator
)
# A list of its own, so that a new coordinator action is not offered by itself.
# Left out: orch_apply (the host screen's), orch_recover (rewrites the checkout)
# and orch_shutdown.
WRITES = (
    "orch_start",
    "orch_approve",
    "orch_revise",
    "orch_answer",
    "orch_message",
    "orch_stop_agent",
    "orch_retry_agent",
    "orch_fix",
    "orch_move",
    "orch_verify",
    "orch_stop",
    "orch_pause",
    "orch_resume",
    "orch_discard",
    # Finished runs only: the coordinator keeps the rest.
    "orch_delete",
    "orch_clear",
)
# All the container may say of a new run; anything else is refused. The host says
# what it starts from and who asked, and only its CLI may let the supervisor
# approve system packages.
START_FIELDS = frozenset(
    {"request_key", "goal", "approval", "permissions", "max_agents"}
    | {role + "_model" for role in protocol.ROLES}
    # What the screens' start form offers besides.
    | {"reviewer2_model", "reviewer_web", "ask_first"}
)
START = "start"  # start the coordinator
APPLY = "apply"  # ask the host to confirm and apply one result
# Why a confirmation did not apply; anything else reads as declined.
APPLY_REFUSALS = (
    "declined",
    "confirm-paused",
    "confirm-off",
    "confirm-unavailable",
    "confirm-too-large",
    "apply-outdated",
    "head-mismatch",
    "write-mismatch",
    "round-mismatch",
    "not-appliable",
    "results-loading",
    "unavailable",
    "owner-required",
    "storage",
    "not-found",
    "ack-required",
    "checks-changed",
    "orch-checks",
    "orch-restarted",
    "unverified",
)
# (burst, per second)
_READ_RATE = (40, 20.0)
_WRITE_RATE = (5, 1.0)
_START_RATE = (2, 0.1)
_REFUSAL_SECONDS = 0.2  # holds a flood of refused requests to a few a second
_ENVELOPE = frozenset(("v", "id", "action", "payload", "generation"))


class Violation(Exception):
    """Not a request of this channel at all: the channel closes."""


class _Refused(Exception):
    def __init__(self, code):
        self.code = code


class _Bucket:
    def __init__(self, rate, clock):
        self.burst, self.refill = rate
        self.clock = clock
        self.tokens, self.at = float(self.burst), clock()

    def take(self):
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.at) * self.refill)
        self.at = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate key")
    return value


def _no_number(value):
    raise ValueError("no fractions or constants")


def parse(line):
    """``(id, action, payload, generation)`` of one request line, or ``Violation``."""
    if len(line) > REQUEST_LIMIT or not line.endswith(b"\n"):
        raise Violation
    try:
        request = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=_no_number,
            parse_constant=_no_number,
        )
    except (ValueError, RecursionError):
        raise Violation from None
    if type(request) is not dict or request.keys() != _ENVELOPE:
        raise Violation
    version, ident = request["v"], request["id"]
    action, payload = request["action"], request["payload"]
    generation = request["generation"]
    if not (
        type(version) is int
        and version == VERSION
        and type(ident) is int
        and 0 < ident < 2**31
        and type(action) is str
        and type(payload) is dict
        and (
            generation is None
            or (type(generation) is str and protocol.GENERATION.fullmatch(generation))
        )
    ):
        raise Violation
    return ident, action, payload, generation


def _reply(ident, **fields):
    line = json.dumps(
        {"v": VERSION, "id": ident, **fields},
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode()
    if len(line) >= REPLY_LIMIT:
        raise ValueError("reply too large")
    return line + b"\n"


class Gateway:
    """The requests of one window for its one workspace.

    ``ready()`` is whether the owning window may still change things; ``start()``
    starts the coordinator. ``confirm_apply(run_id, head, generation)`` shows the
    host's own screen, applies there and returns True if the user did, or one of
    ``APPLY_REFUSALS``; without one nothing can be applied through the channel.
    """

    def __init__(
        self,
        workspace_id,
        *,
        state_root,
        ready,
        start,
        confirm_apply=None,
        clock=time.monotonic,
        stopped=None,
    ):
        self.workspace_id, self.state_root = workspace_id, state_root
        self._ready, self._start, self._confirm = ready, start, confirm_apply
        self.stopped = stopped or threading.Event()
        self._reads = _Bucket(_READ_RATE, clock)
        self._writes = _Bucket(_WRITE_RATE, clock)
        self._starts = _Bucket(_START_RATE, clock)

    def answer(self, line):
        """The reply line for ``line``; ``Violation`` when there can be none."""
        ident, action, payload, generation = parse(line)
        try:
            return _reply(ident, ok=True, data=self._do(action, payload, generation))
        except _Refused as refused:
            self.stopped.wait(_REFUSAL_SECONDS)
            code = refused.code
        except factory_client.FactoryError as error:
            code = error.code
        except Exception:
            code = "unverified"  # nothing about the failure reaches the container
        return _reply(ident, ok=False, error=code)

    def _take(self, bucket):
        if not bucket.take():
            raise _Refused("rate-limited")

    def _change(self, bucket):
        self._take(bucket)
        if not self._ready():
            raise _Refused("unavailable")

    def _do(self, action, payload, generation):
        if action in READS:
            self._take(self._reads)
            return self._send(action, payload, generation)
        if action in WRITES:
            if generation is None:
                raise _Refused("invalid")
            if action in ("orch_answer", "orch_message") and "via" in payload:
                raise _Refused("invalid")  # only the host's Studio says where from
            if action == "orch_start":
                if not payload.keys() <= START_FIELDS:
                    raise _Refused("invalid")
                payload = {**payload, "base": "HEAD", "source": "terminal"}
            self._change(self._writes)
            return self._send(action, payload, generation)
        if action == START:
            if payload or generation is not None:
                raise _Refused("invalid")
            self._change(self._starts)
            self._start()
            return {"ok": True}
        if action == APPLY:
            return self._apply(payload, generation)
        raise _Refused("invalid")

    def _apply(self, payload, generation):
        # No acknowledgements from the container: the host screen collects them.
        if not (
            generation is not None
            and payload.keys() == {"run_id", "head"}
            and type(payload["run_id"]) is str
            and protocol.RUN_ID.fullmatch(payload["run_id"])
            and type(payload["head"]) is str
            and protocol.OBJECT_ID.fullmatch(payload["head"])
        ):
            raise _Refused("invalid")
        self._change(self._writes)
        if self._confirm is None:
            raise _Refused("confirm-unavailable")
        outcome = self._confirm(payload["run_id"], payload["head"], generation)
        if outcome is not True:
            raise _Refused(outcome if outcome in APPLY_REFUSALS else "declined")
        return {"ok": True}

    def _send(self, action, payload, generation):
        if not protocol.valid_request(action, payload):
            raise _Refused("invalid")
        return factory_client.orch(
            self.workspace_id,
            action,
            payload,
            state_root=self.state_root,
            generation=generation,
        )
