"""Host-private evidence for a session archive produced by this Studio owner.

The encrypted format remains portable. Its contents cannot mint a source
receipt, and the receipt itself supplies no permission to restore or import.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import os
import re
from threading import current_thread

if __package__:
    from . import (
        backups,
        session_backups,
        workspace_control,
        workspace_identity,
        workspace_preferences,
    )
    from .web_studio_guest_prepared_wire import (
        RESTORE_LIMIT,
        TREE_LIMIT,
        restore_header,
        tree_digest,
    )
else:
    import backups
    import session_backups
    import workspace_control
    import workspace_identity
    import workspace_preferences
    from web_studio_guest_prepared_wire import (
        RESTORE_LIMIT,
        TREE_LIMIT,
        restore_header,
        tree_digest,
    )


_DIRECTORY = "studio-session-sources"
_FORMAT = "oc-box-studio-session-source-v1"
_RECEIPT_LIMIT = 64 * 1024
_WORKSPACE = re.compile(r"[0-9a-f]{32}")
_SESSION = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _require(condition):
    if not condition:
        raise session_backups.SessionBackupError("source-provenance-unverified")


@dataclass(frozen=True, slots=True, repr=False)
class _Source:
    workspace: str
    root: str
    project: str
    directory: str
    subpath: str | None
    tree_sha256: str


def _subpath(value):
    if value is None:
        return True
    try:
        return (
            type(value) is str
            and len(value.encode("utf-8")) <= 4096
            and "\0" not in value
            and (value == "" or not {"", ".", ".."}.intersection(value.split("/")))
        )
    except UnicodeError:
        return False


def checked_source(workspace, root, members, *, subpath):
    """Bind the host-reviewed tree to the exact subpath from the checked pass."""
    _require(
        _matches(_WORKSPACE, workspace)
        and _matches(_SESSION, root)
        and type(members) is tuple
        and 0 < len(members) <= TREE_LIMIT
        and all(type(row) is tuple and len(row) == 6 for row in members)
        and _subpath(subpath)
    )
    ident, _, project, directory, _, _ = members[0]
    _require(
        ident == root
        and _matches(_PROJECT, project)
        and project != "global"
        and session_backups._directory(directory)
    )
    selected, exact = set(), []
    for ident, parent, *scope in members:
        _require(
            _matches(_SESSION, ident)
            and ident not in selected
            and (parent is None or _matches(_SESSION, parent))
            and (parent in selected if selected else parent != root)
            and tuple(scope) == (project, directory, subpath or None, None)
        )
        selected.add(ident)
        exact.append((ident, parent, project, directory, subpath, None))
    _require(members[0][1] not in selected)
    return _Source(
        workspace, root, project, directory, subpath, tree_digest(exact).hex()
    )


@contextmanager
def _receipt_directory(state_root, workspace, *, create=False):
    """Create only on verified publication, outside the archived registration."""
    parent = workspace_preferences._open_directory(state_root)
    try:
        if create:
            try:
                os.mkdir(_DIRECTORY, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        opened = os.open(_DIRECTORY, workspace_control._DIR_FLAGS, dir_fd=parent)
        try:
            workspace_control._directory_info(opened, private=True)
            directory = workspace_preferences._Directory(
                state_root / _DIRECTORY, workspace, opened
            )
            directory.check()
            if create:
                os.fsync(parent)
            yield directory
        finally:
            os.close(opened)
    finally:
        os.close(parent)


@contextmanager
def _registered(state_root, registration, data, workspace):
    root, path = Path(state_root), Path(registration)
    _require(
        root.is_absolute()
        and ".." not in root.parts
        and _matches(_WORKSPACE, workspace)
        and path == root / "workspaces" / workspace / "workspace.json"
        and type(data) is dict
        and data.get("id") == workspace
    )
    try:
        with workspace_preferences._directory(path, workspace) as registered:
            expected = session_backups._json(data)

            def stamp_source():
                registered.check()
                raw, info = registered.registration()
                _require(
                    session_backups._json(session_backups._decode(raw)) == expected
                )
                return workspace_preferences._stamp(info)

            registration_stamp = stamp_source()

            def recheck_source():
                _require(stamp_source() == registration_stamp)
                return registration_stamp

            project = hashlib.sha256(
                session_backups._json(
                    [
                        data["project"],
                        data.get("container_project", data["project"]),
                        data.get("project_identity"),
                        data.get(workspace_identity.STABLE_IDENTITY_KEY),
                    ]
                )
            ).hexdigest()
            yield root, list(registered.identity), project, recheck_source
    except (
        OSError,
        ValueError,
        KeyError,
        backups.BackupError,
        workspace_control.ControlError,
        workspace_preferences.PreferenceError,
    ):
        raise session_backups.SessionBackupError(
            "source-provenance-unverified"
        ) from None


def _receipt(source, registration, project, ciphertext):
    return session_backups._json(
        {
            "format": _FORMAT,
            "source": asdict(source),
            "registration": registration,
            "workspace_project_sha256": project,
            "ciphertext": asdict(ciphertext),
        },
        _RECEIPT_LIMIT,
    )


def _ciphertext_name(ciphertext):
    _require(
        type(ciphertext) is session_backups._VerifiedStudioCiphertext
        and type(ciphertext.size) is int
        and 0 < ciphertext.size <= session_backups.MAX_ENVELOPE
        and _matches(_DIGEST, ciphertext.sha256)
    )
    return ciphertext.sha256 + ".json"


def record(state_root, registration, data, source, ciphertext):
    """Publish a no-overwrite receipt after the encrypted archive was verified."""
    _require(type(source) is _Source)
    name = _ciphertext_name(ciphertext)
    with _registered(state_root, registration, data, source.workspace) as (
        root,
        identity,
        project,
        recheck_source,
    ):
        receipt = _receipt(source, identity, project, ciphertext)
        with _receipt_directory(root, source.workspace, create=True) as directory:
            with backups._unnamed_archive(directory.fd) as fd:
                os.fchmod(fd, 0o600)
                workspace_control._write_all(fd, receipt)
                os.fsync(fd)
                recheck_source()
                directory.check()
                backups._link_archive(fd, directory.fd, name)
                os.fsync(directory.fd)
                actual, observed = workspace_preferences._read_file(
                    directory, name, private=True, maximum=_RECEIPT_LIMIT
                )
                _require(
                    actual == receipt
                    and observed is not None
                    and os.path.samestat(observed, os.fstat(fd))
                )
                directory.check()
                recheck_source()


def _lookup(state_root, registration, data, ciphertext):
    workspace = data.get("id") if type(data) is dict else None
    name = _ciphertext_name(ciphertext)
    with _registered(state_root, registration, data, workspace) as (
        root,
        identity,
        project,
        recheck_source,
    ):
        with _receipt_directory(root, workspace) as directory:
            raw, observed = workspace_preferences._read_file(
                directory, name, private=True, maximum=_RECEIPT_LIMIT
            )
            _require(raw is not None)
            row = session_backups._decode(raw)
            _require(
                type(row) is dict
                and type(source := row.get("source")) is dict
                and source.keys() == _Source.__dataclass_fields__.keys()
            )
            source = _Source(**source)
            _require(
                source.workspace == workspace
                and _matches(_SESSION, source.root)
                and _matches(_PROJECT, source.project)
                and source.project != "global"
                and session_backups._directory(source.directory)
                and _subpath(source.subpath)
                and _matches(_DIGEST, source.tree_sha256)
                and raw == _receipt(source, identity, project, ciphertext)
            )
            directory.check()
            return (
                source,
                directory.identity,
                workspace_preferences._stamp(observed),
                recheck_source(),
            )


class RestoreInput:
    """Same-thread, single-use prepared client input; not import authority."""

    __slots__ = ("_source", "_requests", "_member_count", "_pid", "_thread", "_review")

    def __init__(self, source, requests, member_count, *, _review=None):
        self._source = source
        self._requests = requests
        self._member_count = member_count
        self._pid = os.getpid()
        self._thread = current_thread()
        self._review = _review

    def __reduce__(self):
        raise TypeError("Prepared Studio restore input cannot be copied or serialized.")

    @property
    def source(self):
        return self._source

    def close(self):
        """Discard the local reference on cancellation or any failed handoff."""
        self._requests = None
        self._review = None

    def pending(self):
        return (
            self._requests is not None
            and self._pid == os.getpid()
            and self._thread is current_thread()
        )

    def take(self, *, seal, sequence):
        """Bind and take once; the caller must still prove carrier admission."""
        if not self.pending():
            raise session_backups.SessionBackupError("invalid-review")
        requests = self._requests
        self.close()
        return restore_header(seal, sequence, requests, self._member_count), requests

    def _checked_review(self, state_root, registration, data):
        """Borrow the archive review without consuming it or granting a write."""
        if not self.pending() or self._review is None:
            raise session_backups.SessionBackupError("invalid-review")
        ciphertext, witnessed, digest = self._review
        _require(
            self._source is witnessed[0]
            and hashlib.sha256(self._requests).digest() == digest
            and _lookup(state_root, registration, data, ciphertext) == witnessed
        )
        return self._source, self._requests, self._member_count


def review_restore_archive(
    state_root, registration, data, path, *, reviewed_parent, reviewed_file
):
    """Review a pinned local archive without selecting a native writer."""
    if __package__:
        from . import tui_operation_io, tui_operations
    else:
        import tui_operation_io
        import tui_operations

    tui_operations._host_guard()
    tui_operations._require_foreground()
    ciphertext = witnessed = None

    def attest(measured):
        nonlocal ciphertext, witnessed
        ciphertext = measured
        witnessed = _lookup(state_root, registration, data, measured)
        source = witnessed[0]
        # The paired owner's reviewed location is its project root, and the
        # retained export covers just the registered directory. Stock import
        # computes empty text at that root, not SQL NULL or a nested subpath.
        if source.subpath != "" or source.directory != data.get(
            "container_project", data["project"]
        ):
            raise session_backups.SessionBackupError("native-scope-unverified")
        tui_operation_io.protect_private_input()

    payload = session_backups._load(
        path,
        (),
        reviewed_parent=reviewed_parent,
        reviewed_file=reviewed_file,
        verify_ciphertext=attest,
    )
    tui_operation_io.protect_private_input()
    _require(
        witnessed is not None
        and _lookup(state_root, registration, data, ciphertext) == witnessed
    )
    source = witnessed[0]
    _require(
        payload["source"]
        == {"origin": "workspace", "store": source.workspace, "id": source.root}
    )
    members = []
    for session in payload["sessions"]:
        info = session["info"]
        location = info["location"]
        _require(
            "workspaceID" not in info
            and "workspaceID" not in location
            and ("parentID" in info) == (info.get("parentID") is not None)
            and ("subpath" in info) == bool(source.subpath)
        )
        members.append(
            (
                info["id"],
                info.get("parentID"),
                info["projectID"],
                location["directory"],
                info.get("subpath"),
                None,
            )
        )
    _require(
        checked_source(
            source.workspace, source.root, tuple(members), subpath=source.subpath
        )
        == source
    )
    imports = session_backups._imports(
        payload, source.directory, set(), project_id=source.project
    )
    requests = session_backups._json(imports, RESTORE_LIMIT)
    session_backups._decode_studio_root_requests(
        requests,
        member_count=len(imports),
        workspace=source.workspace,
        project=source.project,
        directory=source.directory,
    )
    return RestoreInput(
        source,
        requests,
        len(imports),
        _review=(ciphertext, witnessed, hashlib.sha256(requests).digest()),
    )
