"""Unserved verification of one host-reviewed Studio provider endpoint intent."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
from time import monotonic

if __package__:
    from . import web_studio_compat
    from . import web_studio_guest_resident_supervisor as resident
    from . import web_studio_host_static_config as static
    from . import web_studio_provider_metadata as metadata
    from .web_studio_guest_binding import _ResidentLease
    from .web_studio_guest_owner import GuestOwnerIdentity
    from .web_studio_guest_prepared_carrier import _FIXTURE_SCOPE, Custody
    from .web_studio_guest_resident_producer import (
        _PreparedWorkspace,
        HeldResidentOwner,
        ResidentExecPlan,
        ResidentOwnerProducer,
    )
else:
    import web_studio_compat
    import web_studio_guest_resident_supervisor as resident
    import web_studio_host_static_config as static
    import web_studio_provider_metadata as metadata
    from web_studio_guest_binding import _ResidentLease
    from web_studio_guest_owner import GuestOwnerIdentity
    from web_studio_guest_prepared_carrier import _FIXTURE_SCOPE, Custody
    from web_studio_guest_resident_producer import (
        _PreparedWorkspace,
        HeldResidentOwner,
        ResidentExecPlan,
        ResidentOwnerProducer,
    )


_WINDOW = 15.0
_PROVIDER = "studio-reviewed-openai"
_MODEL = "gpt-4.1-mini"
_ADAPTER = "@opencode/ai/providers/openai-compatible"
_VERSION = "2.4.1"
_NATIVE_SHA256 = bytes.fromhex(
    "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
)
_BASE_URL = "https://api.openai.com/v1"
EXPECTED_REQUEST_URL = _BASE_URL + "/chat/completions"

# One complete config shape, not an overlay on unknown provider defaults.
# There is no JSON parser for candidate data: only these exact bytes can match.
# In particular a stock adapter ID is not a request target, and neither a
# catalog's advertised package nor the local service address is the endpoint.
_PROFILE = (
    json.dumps(
        {
            "automations": False,
            "snapshots": False,
            "formatter": False,
            "lsp": False,
            "update": "disable",
            "warming": False,
            "model": f"{_PROVIDER}/{_MODEL}",
            "providers": {
                _PROVIDER: {
                    "package": _ADAPTER,
                    "settings": {"baseURL": _BASE_URL},
                    "models": {
                        _MODEL: {
                            "name": "GPT-4.1 mini",
                            "limit": {"context": 32000, "output": 2000},
                            "capabilities": {
                                "tools": False,
                                "input": ["text"],
                                "output": ["text"],
                            },
                        }
                    },
                }
            },
            "policies": [
                {"action": action, "resource": resource, "effect": effect}
                for action, resource, effect in (
                    ("plugin.use", "*", "deny"),
                    ("provider.use", "*", "deny"),
                    ("tool.use", "*", "deny"),
                )
            ],
        },
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")
    + b"\n"
)
_PROFILE_SHA256 = sha256(_PROFILE).digest()


class EndpointReviewRefusal(ValueError):
    def __init__(self):
        super().__init__(
            "The exact host-reviewed Studio provider profile was not verified."
        )


class Observation(Enum):
    UNVERIFIED = "unverified"
    EFFECTIVE_ENDPOINT_UNAVAILABLE = "effective-endpoint-unavailable"


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ApprovedProfile:
    """Independent host-reviewed digests, not provider or Send authority."""

    profile_digest: bytes
    native_digest: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PinnedReview:
    held: _PreparedWorkspace
    plan: ResidentExecPlan
    config: static._PinnedHostConfig


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SendChoice:
    """The exact native selection at pair mint, not an outbound grant."""

    review: _PinnedReview
    lease: _ResidentLease
    selected: metadata._Review
    revision: tuple[int, int]


def _require(ok):
    if not ok:
        raise EndpointReviewRefusal()


def _within(deadline):
    now = monotonic()
    _require(type(deadline) in (int, float) and now < deadline <= now + _WINDOW)


def _prestart_plan(held):
    _require(type(held) is _PreparedWorkspace)
    owner = held._owner
    _require(
        type(owner) is ResidentOwnerProducer
        and owner._prepared_requested is True
        and owner._attempted is False
        and owner._child
        is owner._custody
        is owner._ready
        is owner._prepared_owner
        is None
        and _FIXTURE_SCOPE not in vars(owner._owner)
        and type(plan := owner._plan) is ResidentExecPlan
        and plan.native_binary == resident.NATIVE
    )
    target = plan.target
    _require(
        held._scope.seal == plan.seal
        and held._scope.cwd == plan.workdir
        and held._scope.run
        == (
            target.workspace_id,
            target.container_id,
            target.started_at,
            target.generation,
        )
    )
    return plan


@contextmanager
def pin_prestart_review(
    held, *, approved_profile_digest, approved_native_digest, deadline
):
    """Compare one independent host approval with the held pre-native stage.

    The private caller must obtain explicit approval of the complete profile
    and native artifact *before* start, not approve digests discovered from
    the stage. The prepared container may already be passively running. This
    checks only the host-visible input, not a launch authorization.
    """
    with ExitStack() as stack:
        try:
            _within(deadline)
            held_owner = getattr(getattr(held, "_owner", None), "_owner", None)
            held_data = getattr(held_owner, "data", None)
            held_version = (
                held_data.get("opencode_version", "2.4.1")
                if isinstance(held_data, dict)
                else "2.4.1"
            )
            _require(
                type(approved_profile_digest) is bytes
                and approved_profile_digest == _PROFILE_SHA256
                and type(approved_native_digest) is bytes
                and len(approved_native_digest) == 32
                and (
                    held_version != "2.4.1"
                    or (
                        approved_native_digest == _NATIVE_SHA256
                        and resident._SHA256 == _NATIVE_SHA256.hex()
                    )
                )
            )
            plan = _prestart_plan(held)
            config = stack.enter_context(
                static.pin_host_config(
                    held,
                    reviewed_profile_digest=approved_profile_digest,
                    deadline=deadline,
                )
            )
            _require(_prestart_plan(held) is plan)
            _within(deadline)
        except Exception:
            raise EndpointReviewRefusal() from None
        yield _PinnedReview(held, plan, config)


def _same_run(review, lease, selection):
    _require(
        type(review) is _PinnedReview
        and type(review.held) is _PreparedWorkspace
        and type(review.config) is static._PinnedHostConfig
        and review.config._held is review.held
        and type(lease) is _ResidentLease
        and type(owner := lease.owner) is HeldResidentOwner
        and type(custody := owner.custody) is Custody
        and custody._fixture is None  # The arm can already have been removed.
        and custody._held is review.held
        and custody._scope is review.plan
        and owner._producer is review.held._owner
        and owner._producer._plan is review.plan
        and owner._producer._attempted is True
        and _FIXTURE_SCOPE not in vars(owner._producer._owner)
        and type(identity := lease.identity) is GuestOwnerIdentity
        and identity is owner.identity
        and web_studio_compat.is_supported_studio_version(identity.version)
        and type(selection) is metadata._Review
        and selection.identity is identity
        and type(selection.provider_id) is str
        and selection.provider_id == _PROVIDER
        and type(selection.provider_package) is str
        and selection.provider_package == _ADAPTER
        and type(selection.model_id) is str
        and selection.model_id == _MODEL
        and type(selection.upstream_model_id) is str
        and selection.upstream_model_id == _MODEL
        and selection.model_package is None
        and selection.variant is None
        and type(selection.selected) is metadata.session.SelectedSession
    )
    scope = review.config._scope
    _require(
        scope is review.held._scope
        and scope.evidence.profile[-1] == _PROFILE_SHA256
        and selection.selected.directory == scope.cwd
        and scope.run
        == (
            identity.workspace_id,
            identity.container_id,
            identity.started_at,
            identity.generation,
        )
    )


def _detail_revision(detail, selection):
    # Check before projecting: a wrong-location, archived, child or staged
    # root must not be made eligible just by dropping its extra fields.
    metadata.session._session_row(detail, selection.selected, project=selection.project)
    _require("revert" not in detail and "fork" not in detail)
    times = detail["time"]
    revision = metadata._selection(
        {
            "id": detail["id"],
            "projectID": detail["projectID"],
            "location": detail["location"],
            "model": detail.get("model"),
            "time": {key: times[key] for key in ("created", "updated")},
        },
        selection,
    )
    _require(
        all(type(value) is int for value in revision) and revision[0] <= revision[1]
    )
    return revision


def _same_selection(choice, lease, profile, project):
    _require(type(choice) is _SendChoice and choice.lease is lease)
    _same_run(choice.review, lease, choice.selected)
    holder = lease.gateway
    _require(
        holder._selected is choice.selected.selected is profile
        and type(project) is str
        and holder._selected_project == choice.selected.project == project
        and choice.review.held._provider_review is choice.review
    )


def _bind_send_choice(review, lease, profile, project, detail, *, deadline):
    """Use only the original foreground's completed, checked mint detail."""
    _within(deadline)
    selected = metadata._Review(
        lease.identity,
        profile,
        project,
        _PROVIDER,
        _ADAPTER,
        _MODEL,
        _MODEL,
        None,
        None,
    )
    choice = _SendChoice(review, lease, selected, _detail_revision(detail, selected))
    _same_selection(choice, lease, profile, project)
    review.config.check(deadline=deadline)
    metadata._bound(selected, lease, deadline)
    _same_selection(choice, lease, profile, project)
    return choice


def _check_send_choice(choice, lease, profile, project, *, deadline):
    _within(deadline)
    _same_selection(choice, lease, profile, project)
    choice.review.config._check_resident(lease, deadline=deadline)
    _same_selection(choice, lease, profile, project)
    _within(deadline)


def observe_original_owner(review, lease, selection, reads, *, deadline):
    """Check independent post-start evidence; never infer a live endpoint.

    The caller must obtain the checked, retired native reads independently,
    not make them from the reviewed config or from browser input. There is
    no such endpoint-producing route in the current prepared profile.
    """
    try:
        _within(deadline)
        _same_run(review, lease, selection)
        review.config.check(deadline=deadline)
        _require(
            metadata._compare_projected_reads(
                selection, lease, reads, deadline=deadline
            )
            is metadata.Observation.ENDPOINT_UNSUPPORTED
        )
        review.config.check(deadline=deadline)
        metadata._bound(selection, lease, deadline)
        _same_run(review, lease, selection)
        _within(deadline)
        _require(monotonic() < reads[0].observed_at + _WINDOW)
    except Exception:
        return Observation.UNVERIFIED
    # Neither a closed config nor verified native selection proves what
    # the adapter received or sent. The existing prepared carrier also
    # applies its own deny-all provider policy. Missing effective-config,
    # credential-custody and proxy/redirect/egress evidence cannot open it.
    return Observation.EFFECTIVE_ENDPOINT_UNAVAILABLE
