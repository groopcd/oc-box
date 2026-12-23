"""Request-admission and readback pieces for the deferred Studio session merge.

The live driver must supply a previously observed manager scope, the original
document's route/capability observations, and independent readbacks. This module
does not construct browser requests, obtain a new grant, open a native store,
or produce a case verdict.
"""

from dataclasses import dataclass
from hashlib import sha256
import re

from oc_box import web_manager_operations as operations
from oc_box import web_studio_installed as installed


_SHA = re.compile(r"[0-9a-f]{64}")
_MERGE = "session-restore"


class DeferredMergeUnverified(ValueError):
    def __init__(self):
        super().__init__("deferred-session-merge-unverified")


def _require(ok):
    if not ok:
        raise DeferredMergeUnverified()


def _is_digest(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _read(readback, deadline):
    _require(callable(readback))
    try:
        row = readback(deadline=deadline)
    except Exception:
        raise DeferredMergeUnverified() from None
    _require(type(row) is WorkspaceReadback)
    return row


class AdmissionWitness:
    """Studio's session-backup broker was removed, so there is nothing to probe."""

    def __init__(self, run, *, deadline):
        raise DeferredMergeUnverified()


@dataclass(frozen=True, slots=True, repr=False)
class WorkspaceReadback:
    """Digest inputs from an independent, scope-checked read of original state.

    `scope_sha256` uses the acceptance contract's registration/container/mount
    projection. Bind the observations to the installed owner's workspace,
    container and selected root before comparing the digests. The project and
    home digests cover durable state on those mounts. `native_sha256` covers
    the retained logical inventory and history, including native state
    persisted through SQLite companions; `turns_sha256` separately binds
    ordered fixture turns to their independent Send observations. The mirror
    digest covers the external store, companions and launcher archive/provenance
    data. Use fresh bounded measurements and the same qualified projections for
    live and stopped reads.
    """

    workspace_id: str
    container_id: str
    selected_root: str
    scope_sha256: str
    project_sha256: str
    home_sha256: str
    native_sha256: str
    turns_sha256: str
    host_mirror_sha256: str

    def __post_init__(self):
        _require(
            type(self.workspace_id) is str
            and re.fullmatch(r"[0-9a-f]{32}", self.workspace_id)
            and _is_digest(self.container_id)
            and installed.valid_session(self.selected_root)
            and all(
                map(
                    _is_digest,
                    (
                        self.scope_sha256,
                        self.project_sha256,
                        self.home_sha256,
                        self.native_sha256,
                        self.turns_sha256,
                        self.host_mirror_sha256,
                    ),
                )
            )
        )

    def _snapshot_fields(self):
        digest = sha256(b"oc-box/installed-studio/deferred-merge-state/v1\0")
        for value in (
            self.project_sha256,
            self.home_sha256,
            self.native_sha256,
            self.turns_sha256,
        ):
            digest.update(bytes.fromhex(value))
        return {
            "scope_sha256": self.scope_sha256,
            "workspace_state_sha256": digest.hexdigest(),
            "host_mirror_sha256": self.host_mirror_sha256,
        }
