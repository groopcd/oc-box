"""Fixture-only Send receipts for independently admitted provider children.

Load with the exact source-pinned provider donors and native witness. Nothing
here admits, launches, stages, replaces, or shares a child. The current v1
provider has only a fixed primary Chat request; no result can promote it to a
role-aware child.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from subprocess import Popen
from threading import current_thread
from time import monotonic
from weakref import WeakSet

import studio_fixture_provider as provider
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from studio_guest_provider_driver import GuestProviderDriver
from studio_guest_provider_producer import GuestProviderAttempt

from . import provider_role_wire
from .native_send_witness import NativeReceipt, PreparedSendWitness, _fixture_text


_PRIMARY = ("primary", "primary_original_open_code")
_REPEAT = ("repeat",)
_SHA = re.compile(r"[0-9a-f]{64}")
_ROOT = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_CLAIMED_WITNESSES = WeakSet()
_CLAIMED_CHILDREN = WeakSet()


class ProviderEvidenceRefused(ValueError):
    """Fixed category, never native, provider or process data."""


def _require(ok, category="fixture-provider-receipt-unverified"):
    if not ok:
        raise ProviderEvidenceRefused(category)


def _digest_text(text):
    return sha256(text.encode("utf-8")).hexdigest()


def _digest(domain, value):
    payload = json.dumps(
        value, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return sha256(domain + b"\0" + payload.encode("ascii")).hexdigest()


def _bootstrapped_receipt(slot, driver, observed, guest_reap):
    series, plan = slot._sequence, slot.plan
    persisted = series._witness._receipts.get(plan.role)
    _require(
        slot._current()
        and driver.cleanup_confirmed
        and slot._native is not None
        and persisted is not None
        and persisted[0] is slot._native
        and monotonic() < driver._deadline
    )
    if plan._v1_matches():
        _require(observed is None)
        wire_digests = None  # The pinned v1 wire emits only counts.
    else:
        plan.check_witness(
            observed,
            admission_sha256=series._admission_sha,
            child=driver._child,
            owner=series._identity,
        )
        wire_digests = [observed.request_sha256, observed.reply_sha256]

    identity = series._identity
    digest = _digest(
        b"oc-box/fixture-provider-receipt/serial-v1",
        [
            series._admission_sha,
            series._browser,
            plan.role,
            identity.workspace_id,
            identity.generation,
            identity.container_id,
            identity.started_at,
            driver._pid,
            driver._stamps,
            guest_reap,
            plan._request_digest(plan.transcript),
            wire_digests,
            slot._native.report_fields(),
            1,
        ],
    )
    return ProviderReceipt(plan.role, digest)


@dataclass(frozen=True, repr=False, slots=True)
class RequestPlan:
    """One exact text-only fixture projection, fixed before its Send."""

    role: str
    root: str
    transcript: tuple[tuple[str, str], ...]
    reply: str

    def check_request(self, value):
        """Check a parsed request projection; not an HTTP admission function.

        A role-aware child must still use the independently reviewed fixed
        HTTP, auth, model, tools and response policy. Never export raw input.
        """
        try:
            return provider_role_wire.check_request(
                value, role=self.role, root=self.root, expected=self.transcript
            )
        except provider_role_wire.RoleWireRefused:
            raise ProviderEvidenceRefused(
                "fixture-provider-request-unverified"
            ) from None

    def _request_digest(self, transcript):
        return provider_role_wire.projection_digest(self.role, self.root, transcript)

    def check_witness(self, observed, *, admission_sha256, child, owner):
        """Check the typed future handoff, independently of admission and reap."""
        _require(
            type(observed) is RoleRequestWitness
            and type(child) is Popen
            and type(owner) is GuestOwnerIdentity
            and observed.child is child
            and observed.owner is owner
            and type(admission_sha256) is str
            and _SHA.fullmatch(admission_sha256)
            and observed.admission_sha256 == admission_sha256
            and observed.role == self.role
            and observed.root == self.root
            and observed.request_sha256 == self._request_digest(self.transcript)
            and observed.reply_sha256 == _digest_text(self.reply),
            "fixture-provider-request-witness-unverified",
        )

    def _v1_matches(self):
        return (
            self.role == "primary"
            and self.root == provider.GUEST_SESSION
            and self.transcript
            == (
                ("user", "SYNTHETIC_" + provider.GUEST_SESSION),
                ("user", provider.SEND_TEXT),
            )
            and self.reply == provider.REPLY_TEXT
        )


def _request_plans(root, stages, retained=()):
    _require(
        type(root) is str and _ROOT.fullmatch(root), "fixture-provider-plan-unverified"
    )
    history = [("user", "SYNTHETIC_" + root)]
    prompts, plans = set(), []
    for stage in (*retained, *stages):
        _require(
            _fixture_text(stage.prompt)
            and _fixture_text(stage.reply)
            and stage.prompt != stage.reply
            and stage.prompt not in prompts,
            "fixture-provider-plan-unverified",
        )
        prompts.add(stage.prompt)
        history.append(("user", stage.prompt))
        plans.append(RequestPlan(stage.role, root, tuple(history), stage.reply))
        history.append(("assistant", stage.reply))
    return tuple(plans[len(retained) :])


@dataclass(frozen=True, repr=False, slots=True)
class RoleRequestWitness:
    """Required private message from a future, independently admitted child.

    The producer must pin the private endpoint and the exact child/owner,
    validate its completed request/reply projection, and prove this is the
    same local exec being consumed by the strict pipe/reap driver. A token
    or digest copied from the launch plan is not provider-side evidence.
    The v1 READY/result frames do not produce this type.
    """

    child: Popen  # the admitted direct child, compared by identity
    owner: GuestOwnerIdentity  # the original identity, compared by identity
    admission_sha256: str
    role: str
    root: str
    request_sha256: str
    reply_sha256: str


@dataclass(frozen=True, repr=False, slots=True)
class ProviderReceipt:
    """One expected request and exact direct-child completion."""

    role: str
    digest: str

    def report_fields(self):
        # Exact guest/provider lifetime proof outside the direct exec must
        # still be joined by the installed fixture before marking its check.
        return {"provider_requests": 1, "provider_receipt_sha256": self.digest}


class ProviderSequence:
    """Glue for one pinned foreground witness; never creates a provider."""

    def __init__(self, witness, *, browser, admission_sha256, primary=None):
        _require(
            type(witness) is PreparedSendWitness
            and witness._live()
            and witness not in _CLAIMED_WITNESSES
            and type(browser) is str
            and browser in ("brave", "firefox")
            and type(admission_sha256) is str
            and _SHA.fullmatch(admission_sha256),
            "fixture-provider-plan-unverified",
        )
        roles = tuple(stage.role for stage in witness._plan)
        if roles == _REPEAT and witness._repeat_release is not None:
            profile = provider_role_wire.profile("repeat")
            (stage,) = witness._plan
            _require(
                browser == "brave"
                and primary is None
                and witness._repeat_release.primary.scope.admission_sha256
                == admission_sha256
                and witness._root == profile.root
                and (stage.origin, stage.prompt, stage.reply)
                == ("chat", profile.transcript[-1][1], profile.reply),
                "fixture-provider-repeat-scope-unverified",
            )
            # Old provider receipts and native rows are continuity evidence,
            # never input for this fixed role's HTTP messages or reply.
            plans = (
                RequestPlan(
                    profile.role, profile.root, profile.transcript, profile.reply
                ),
            )
        elif roles == _REPEAT:
            _require(
                browser == "brave"
                and type(primary) is ProviderSequence
                and primary._browser == browser
                and tuple(receipt.role for receipt in primary._receipts) == _PRIMARY
                and not (primary._failed or primary._pending)
                and primary._admission_sha == admission_sha256
                and witness._root == primary._witness._root
                and witness._retained is primary._witness._retained
                and witness._retained is not None
                and witness._run.owner is not primary._witness._run.owner
                and primary._witness._repeat_claimed,
                "fixture-provider-repeat-scope-unverified",
            )
            plans = _request_plans(witness._root, witness._plan, primary._witness._plan)
        else:
            _require(
                roles == _PRIMARY and primary is None,
                "fixture-provider-plan-unverified",
            )
            plans = _request_plans(witness._root, witness._plan)
        self._plans = plans
        self._witness, self._browser, self._admission_sha = (
            witness,
            browser,
            admission_sha256,
        )
        self._identity = witness._lease.identity
        self._thread = current_thread()
        self._receipts = []
        self._pending = None
        self._failed = False
        _CLAIMED_WITNESSES.add(witness)

    def reserve(self, role):
        """Select the next exact request, after prior provider cleanup."""
        index = len(self._receipts)
        if not (
            current_thread() is self._thread
            and not self._failed
            and self._pending is None
            and self._witness._live()
            and not self._witness._busy
            and self._witness._receipts.keys()
            == {receipt.role for receipt in self._receipts}
            and index < len(self._plans)
            and self._plans[index].role == role
        ):
            self._failed = True
            raise ProviderEvidenceRefused("fixture-provider-order-unverified")
        slot = _Slot(self, self._plans[index])
        self._pending = slot
        return slot


class _Slot:
    def __init__(self, sequence, plan):
        self._sequence, self.plan = sequence, plan
        self._driver = self._native = self._receipt = None
        self._bootstrap = None
        self._spent = self._finishing = False
        self.verify_send = (
            self._verify_native
        )  # Keep the exact bound callback identity.

    def _current(self):
        series = self._sequence
        return (
            current_thread() is series._thread
            and not series._failed
            and series._pending is self
            and series._witness._live()
            and series._witness._lease.identity is series._identity
        )

    def _verify_native(self, identity, deadline):
        series, role = self._sequence, self.plan.role
        if not (
            self._finishing
            and self._native is None
            and self._current()
            and identity is series._identity
            and series._witness.verify_send(role, identity, deadline) is True
        ):
            return False
        persisted = series._witness._receipts.get(role)
        if persisted is None:
            return False
        native = persisted[0]
        if not (
            type(native) is NativeReceipt
            and native.role == role
            and native._turn.root_sha256 == _digest_text(self.plan.root)
            and native._turn.prompt_sha256 == _digest_text(self.plan.transcript[-1][1])
            and native._turn.reply_sha256 == _digest_text(self.plan.reply)
        ):
            return False
        self._native = native
        return True

    def require_v1(self):
        """Refuse an unsupported plan before asking an independent producer."""
        witness = self._sequence._witness
        if (
            not self._current()
            or self._spent
            or self._bootstrap is not None
            or witness._busy
            or self.plan.role in witness._receipts
        ):
            self._sequence._failed = True
            raise ProviderEvidenceRefused("fixture-provider-order-unverified")
        if not self.plan._v1_matches():
            self._sequence._failed = True
            raise ProviderEvidenceRefused(
                "fixture-provider-role-request-abi-unavailable"
            )

    @contextmanager
    def use_v1(self, attempt, driver):
        """Adopt only the exact independently prepared, already-bound v1 driver."""
        series = self._sequence
        completed = False
        try:
            self.require_v1()
            self._spent = True
            _require(
                type(attempt) is GuestProviderAttempt
                and type(driver) is GuestProviderDriver
                and type(driver._child) is Popen
                and driver._child not in _CLAIMED_CHILDREN
                and attempt.owns_prepared_driver(
                    series._witness._run.owner, driver, self.verify_send
                ),
                "fixture-provider-custody-unverified",
            )
            _CLAIMED_CHILDREN.add(driver._child)
            with driver:
                self._driver = driver
                driver.ready()
                yield self
                _require(self._receipt is not None and self._current())
            completed = True
        finally:
            self._driver = None
            if completed:
                series._receipts.append(self._receipt)
                series._pending = None
            else:
                series._failed = True

    def finish(self):
        """Return one receipt only after v1's exact frame, EOF and reap."""
        series, driver = self._sequence, self._driver
        try:
            _require(self._current() and driver is not None and not self._finishing)
            self._finishing = True
            driver.finish()
            _require(
                driver.cleanup_confirmed
                and self._native is not None
                and self._current()
                and monotonic() < driver._deadline
            )
            persisted = series._witness._receipts.get(self.plan.role)
            _require(persisted is not None and persisted[0] is self._native)
            identity = series._identity
            digest = _digest(
                b"oc-box/fixture-provider-receipt/v1",
                [
                    series._admission_sha,
                    series._browser,
                    self.plan.role,
                    identity.workspace_id,
                    identity.generation,
                    identity.container_id,
                    identity.started_at,
                    driver._pid,
                    driver._stamps,
                    self.plan._request_digest(self.plan.transcript),
                    self._native.report_fields(),
                    1,
                ],
            )
            self._receipt = ProviderReceipt(self.plan.role, digest)
            return self._receipt
        except (Exception, KeyboardInterrupt) as error:
            series._failed = True
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderEvidenceRefused(
                "fixture-provider-receipt-unverified"
            ) from None
