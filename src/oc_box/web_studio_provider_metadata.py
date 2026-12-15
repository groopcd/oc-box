"""Unserved adapter for an explicit Studio provider/model metadata review.

Only consume projections from checked stock reads on the original resident.
There is no catalog fetcher here: raw provider/model responses can carry
credentials. Neither outcome is a production input grant.
"""

from dataclasses import dataclass
from enum import Enum
from time import monotonic

if __package__:
    from . import web_manager_stock_composer as composer
    from . import web_manager_stock_session as session
    from .web_manager_native_pair import OriginalPairTransport
    from .web_native_pair import _refuse
    from .web_studio_guest_binding import _ResidentLease
    from .web_studio_guest_owner import GuestOwnerIdentity
    from .web_studio_guest_prepared_carrier import Custody
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import web_manager_stock_composer as composer
    import web_manager_stock_session as session
    from web_manager_native_pair import OriginalPairTransport
    from web_native_pair import _refuse
    from web_studio_guest_binding import _ResidentLease
    from web_studio_guest_owner import GuestOwnerIdentity
    from web_studio_guest_prepared_carrier import Custody
    from web_studio_guest_resident_producer import HeldResidentOwner


_WINDOW = 15.0
_PROVIDER_FIELDS = frozenset({"id", "name", "package", "activation"})
_MODEL_FIELDS = frozenset(
    {
        "id",
        "providerID",
        "modelID",
        "name",
        "capabilities",
        "status",
        "enabled",
        "limit",
        "time",
        "cost",
        "variants",
    }
)


class Observation(Enum):
    UNVERIFIED = "unverified"
    ENDPOINT_UNSUPPORTED = "endpoint-unsupported"


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Review:
    """Expected metadata from an independent host review, not a catalog default."""

    identity: GuestOwnerIdentity
    selected: session.SelectedSession
    project: str
    provider_id: str
    provider_package: str
    model_id: str
    upstream_model_id: str
    model_package: str | None
    variant: str | None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ProjectedRead:
    """Private handoff from the future checked read producer, not wire input."""

    lease: _ResidentLease
    review: _Review
    path: bytes
    observed_at: float
    value: dict


def _bound(review, lease, deadline):
    selected = review.selected
    identity = review.identity
    if not (
        type(lease) is _ResidentLease
        and type(holder := lease.gateway) is OriginalPairTransport
        and type(owner := lease.owner) is HeldResidentOwner
        and type(identity) is GuestOwnerIdentity
        and identity.version == composer.VERSION
        and type(selected) is session.SelectedSession
    ):
        _refuse()

    def same():
        return (
            monotonic() < deadline
            and identity is lease.identity is owner.identity is holder._resident_ready
            and type(owner.custody) is Custody
            and owner.custody._fixture is None
            and holder._resident_lease is lease
            and holder._owner is owner
            and holder._selected is selected
            and owner._in_original_scope()
        )

    if not (same() and lease.current(deadline) is identity and same()):
        _refuse()


def _selection(value, review):
    selected = review.selected
    # This is the narrow projection of a checked root detail, not raw detail:
    # the producer must reject archived/child roots and staged reverts first.
    row = composer._mapping(value, {"id", "projectID", "location", "model", "time"})
    location = {"directory": selected.directory}
    if (
        not session.valid_session(row["id"])
        or row["id"] != selected.session
        or type(row["projectID"]) is not str
        or row["projectID"] != review.project
        or type(row["location"]) is not dict
        or row["location"] != location
    ):
        _refuse()
    model = composer._ref(row["model"])
    expected = {"id": review.model_id, "providerID": review.provider_id}
    if review.variant is not None:
        expected["variant"] = review.variant
    if model != expected:
        _refuse()
    when = composer._mapping(row["time"], {"created", "updated"})
    return tuple(composer._number(when[key]) for key in ("created", "updated"))


def _catalog(value, review, kind):
    value = composer._mapping(value, {"location", "data"})
    if type(value["location"]) is not dict or value["location"] != {
        "directory": review.selected.directory
    }:
        _refuse()
    return composer._rows(value["data"], composer._MAX_ROWS[kind])


def _check_catalogs(providers, models, review):
    matches = set()
    for row in _catalog(providers, review, "provider"):
        row = composer._mapping(row, _PROVIDER_FIELDS, {"canonical", "integrationID"})
        provider_id = composer._token(row["id"])
        if provider_id in matches:
            _refuse()
        matches.add(provider_id)
        if provider_id == review.provider_id and (
            row.keys() != _PROVIDER_FIELDS
            or row["activation"] != "enabled"
            or composer._token(row["package"]) != review.provider_package
        ):
            _refuse()
    if review.provider_id not in matches:
        _refuse()

    matches.clear()
    wanted = (review.provider_id, review.model_id)
    for row in _catalog(models, review, "model"):
        row = composer._mapping(
            row, _MODEL_FIELDS, {"package", "family", "compatibility"}
        )
        key = (composer._token(row["providerID"]), composer._token(row["id"]))
        if key in matches:
            _refuse()
        matches.add(key)
        if key != wanted:
            continue
        if (
            row["enabled"] is not True
            or row["status"] not in ("active", "alpha", "beta")
            or composer._token(row["modelID"]) != review.upstream_model_id
            or (composer._token(row["package"]) if "package" in row else None)
            != review.model_package
        ):
            _refuse()
        variants = set()
        for variant in composer._rows(row["variants"], 32):
            ident = composer._token(composer._mapping(variant, {"id"})["id"])
            if ident in variants:
                _refuse()
            variants.add(ident)
        if review.variant is not None and review.variant not in variants:
            _refuse()
    if wanted not in matches:
        _refuse()


def _compare_projected_reads(review, lease, reads, *, deadline):
    """Match one bounded batch; never infer or probe an effective endpoint.

    A future producer must bind the timestamps and data to completed, counted
    exchanges on this lease. This adapter does not attest those exchanges or
    collect data, start listeners, supply credentials, or enable any effect.
    """
    try:
        now = monotonic()
        if (
            type(review) is not _Review
            or type(deadline) not in (int, float)
            or not now < deadline <= now + _WINDOW
            or type(reads) is not tuple
            or len(reads) != 4
        ):
            _refuse()
        _bound(review, lease, deadline)
        if (
            type(review.project) is not str
            or session._PROJECT.fullmatch(review.project) is None
        ):
            _refuse()
        for value in (
            review.provider_id,
            review.provider_package,
            review.model_id,
            review.upstream_model_id,
        ):
            composer._token(value)
        for value in (review.variant, review.model_package):
            if value is not None:
                composer._token(value)
        selected = review.selected
        paths = (
            selected.detail,
            composer.target(selected, "provider"),
            composer.target(selected, "model"),
            selected.detail,
        )
        previous = now - _WINDOW
        for read, path in zip(reads, paths, strict=True):
            if not (
                type(read) is _ProjectedRead
                and read.lease is lease
                and read.review is review
                and type(read.path) is bytes
                and read.path == path
                and type(read.observed_at) is float
                and previous < read.observed_at <= now
            ):
                _refuse()
            previous = read.observed_at
        before, providers, models, after = reads
        if _selection(before.value, review) != _selection(after.value, review):
            _refuse()
        _check_catalogs(providers.value, models.value, review)
        _bound(review, lease, deadline)
        if not monotonic() < before.observed_at + _WINDOW:
            _refuse()
    except Exception:
        return Observation.UNVERIFIED
    # No safe field in the stock projection reports the resolved request URL.
    # A provider name, package, integration or configured baseURL is not it.
    return Observation.ENDPOINT_UNSUPPORTED
