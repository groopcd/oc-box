"""Fixed archive evidence on the authenticated, write-half-closed OSFA socket."""

from contextlib import contextmanager
import hashlib
import os
import socket
import struct
from time import monotonic

from .send_coordination import HeldSendChild, SendCoordinationRefused


_CRED = struct.Struct("=iII")
_PREFIX = {"brave": b"OSA1B", "firefox": b"OSA1F"}
_OPERATIONS = {
    "workspace-backup": b"",
    "workspace-restore": b"T",
    "session-backup": b"S",
    "earlier-grant": b"E",
}
_MAX_SECONDS = 600


class ArchiveForegroundUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-archive-foreground-unverified")


def _require(ok):
    if not ok:
        raise ArchiveForegroundUnverified()


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(0 < remaining <= _MAX_SECONDS)
    return remaining


class ArchiveForegroundResult:
    """Keep the exact child and its original bootstrap socket through collection."""

    def __init__(self, process, wire, browser, operation):
        self.held = HeldSendChild(process)  # Direct-child custody only; no Send slots.
        self._wire, self._prefix = wire, _PREFIX[browser] + _OPERATIONS[operation]
        self._phase = "new"

    def _receive(self, suffix, deadline):
        expected_data, expected_controls = b"", []
        if suffix:
            expected_data = self._prefix + suffix
            credentials = _CRED.pack(self.held._pid, os.getuid(), os.getgid())
            expected_controls = [
                (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)
            ]
        self._wire.settimeout(_remaining(deadline))
        tree_digest = suffix == b"C" and self._prefix.endswith(b"S")
        size = len(self._prefix) + 1 + 32 * tree_digest
        data, controls, flags, _ = self._wire.recvmsg(
            size,
            socket.CMSG_SPACE(_CRED.size),
            socket.MSG_CMSG_CLOEXEC,
        )
        for level, kind, value in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in struct.iter_unpack("=i", value):
                    os.close(fd)
        _require(
            not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and (
                data == expected_data
                if not tree_digest
                else len(data) == size and data.startswith(expected_data)
            )
            and controls == expected_controls
        )
        _remaining(deadline)
        return data[len(expected_data) :] if tree_digest else None

    def wait_ready(self, *, deadline):
        """Wait for the original admitted launch before a browser proposal."""
        self.held._owned()
        _require(self._phase == "new")
        self._phase = "spent"
        try:
            self.held._live()
            self._receive(b"R", deadline)
            self.held._live()
            self._phase = "ready"
        except (OSError, ValueError, SendCoordinationRefused):
            raise ArchiveForegroundUnverified() from None
        finally:
            if self._phase != "ready":
                self._wire.close()

    def collect(self, *, deadline):
        """Require the exact fixed result, strict EOF, and an exclusive zero reap."""
        self.held._owned()
        _require(self._phase == "ready")
        self._phase = "spent"
        try:
            with self._wire:
                digest = self._receive(b"C", deadline)
                self._receive(b"", deadline)
                _require(self.held.reap(deadline=min(deadline, monotonic() + 10)) == 0)
                _remaining(deadline)
            return True if digest is None else digest
        except (OSError, ValueError, SendCoordinationRefused):
            raise ArchiveForegroundUnverified() from None


def _completed(installed, result, launch, operation):
    """Project only production-verified completion for the requested workspace writer."""
    if (
        type(result) is not installed.Result
        or launch is None
        or result.launch is not launch
        or launch._terminal_binding is not None
        or result.step is not installed.Step.WORKSPACE_COMPLETE
        or result.browser is not installed.browser.Outcome.CLOSED
        or result.retained is not False
        or result.interrupted is not False
        or type(result.history) is not installed.WorkspaceHistoryReceipt
        or type(result.release) is not installed.retained.Release
        or result.release.verdict is not installed.DrainReview.VERIFIED
        or type(result.workspace_action) is not installed.operations.Status
        or result.workspace_action.state is not installed.operations.State.COMPLETED
        or result.archive_receiver_retirement
        is not installed.ArchiveReceiverRetirement.VERIFIED
    ):
        return False
    handoff = launch._workspace_handoff
    return (
        type(handoff) is installed.actions._ResidentArchiveHandoff
        and type(handoff.audience) is installed.actions._ArchiveResultAudience
        and handoff.audience.operation
        is {
            "workspace-backup": installed.operations.Operation.WORKSPACE_BACKUP,
            "workspace-restore": installed.operations.Operation.WORKSPACE_RESTORE,
            "session-backup": installed.operations.Operation.SESSION_BACKUP,
        }[operation]
        and type(handoff.result) is installed.operations.LocalResult
        and handoff.result._entry.operation is handoff.audience.operation
        and handoff.result.status() == result.workspace_action
    )


def _completed_tree(launch, history, workspace):
    from oc_box import session_backups
    from oc_box.web_studio_guest_prepared_carrier import _SessionTreeResult
    from oc_box.web_studio_guest_prepared_wire import TreePathKind

    from . import archive_session_scope as seed

    handoff = launch._workspace_handoff
    plan, custody = handoff.session_backup, launch.owner.custody
    proof = custody._tree_result
    if not (
        plan is not None
        and plan.root == seed.ROOT
        and type(proof) is _SessionTreeResult
        and proof.matched is True
        and proof.handoff is handoff
        and proof.source is history.source is launch._history is custody._checked
        and proof.source.identity is launch._identity
        and proof.path_kind in (None, TreePathKind.NULL, TreePathKind.EMPTY)
        and len(plan.members) == 2
    ):
        return None
    first, child = plan.members
    if not (
        first[:2] == (seed.ROOT, None)
        and child[:2] == (seed.CHILD, seed.ROOT)
        and first[2:] == child[2:]
        and first[2] == launch.transport._selected_project
        and first[3:] == (launch.transport._selected.directory, None, None)
        and launch.transport._selected.session not in (seed.ROOT, seed.CHILD)
    ):
        return None
    selected = handoff.actions._checked_backup_exports(history.source, plan)
    if type(selected) is not list or len(selected) != 2:
        return None
    payload = {
        "source": {"origin": "workspace", "store": workspace, "id": seed.ROOT},
        "sessions": selected,
    }
    session_backups._review(payload)
    return seed.sha256_payload(payload)


@contextmanager
def observe_console(handoff, wire, browser, *, operation, workspace, root):
    """Observe the installed foreground; only the private wire carries a tree digest."""
    from oc_box import oc_box as box, web_studio_installed as installed
    from oc_box.web_manager_archive_receiver import Receiver

    path, data = box.find_workspace(workspace_id=workspace)
    _require(
        path == box.state_root() / "workspaces" / workspace / "workspace.json"
        and data["id"] == workspace
        and data["ready"] is True
        and data["opencode_version"] == "2.4.1"
    )
    deadline = monotonic() + _MAX_SECONDS
    prefix = _PREFIX[browser] + _OPERATIONS[operation]
    launch = None

    def publish(suffix, until):
        _require(
            os.getppid() == handoff.parent and not os.get_inheritable(wire.fileno())
        )
        wire.settimeout(min(1, _remaining(until)))
        packet = prefix + suffix
        _require(wire.send(packet) == len(packet))

    def ready(run, *, deadline):
        nonlocal launch
        _require(
            launch is None
            and run._workspace_only is True
            and run._terminal_binding is None
            and type(run._archive_receiver) is Receiver
            and (
                operation != "session-backup"
                or run.state._reads._session_backup_proposals is not None
            )
        )
        publish(b"R", deadline)
        launch = run
        return True

    with installed._observe_installed_workspace(
        handoff.args.oc_box, path, root, deadline=deadline, service=ready
    ) as observation:
        try:
            yield
        except SystemExit as status:
            if (
                type(status.code) is int
                and status.code == 0
                and _completed(installed, observation.result, launch, operation)
            ):
                digest = (
                    _completed_tree(launch, observation.result.history, workspace)
                    if operation == "session-backup"
                    else b""
                )
                if digest is not None:
                    publish(b"C" + digest, deadline)
                    wire.shutdown(socket.SHUT_WR)
            raise
    raise ArchiveForegroundUnverified()  # The installed console exits through SystemExit.


@contextmanager
def observe_earlier(handoff, wire, browser, *, grant_fd, container_id, workspace, root):
    """Capture one genuinely retired EarlierGrant and publish its ODM1 packet."""
    from oc_box import oc_box as box, web_studio_installed as installed

    from . import deferred_merge_grant as merge_grant
    from . import foreground_controls

    path, data = box.find_workspace(workspace_id=workspace)
    _require(
        path == box.state_root() / "workspaces" / workspace / "workspace.json"
        and data["id"] == workspace
        and data["ready"] is True
        and data["opencode_version"] == "2.4.1"
    )
    deadline = monotonic() + _MAX_SECONDS
    scope = foreground_controls.release_scope(
        handoff.args.expect_commit,
        handoff.receipt_sha,
        workspace,
        root,
        hashlib.sha256(container_id.encode("ascii")).hexdigest(),
    )
    prefix = _PREFIX[browser] + b"E"
    earlier = None

    def publish_ready(until):
        _require(
            os.getppid() == handoff.parent and not os.get_inheritable(wire.fileno())
        )
        wire.settimeout(min(1, _remaining(until)))
        packet = prefix + b"R"
        _require(wire.send(packet) == len(packet))

    def capture(run, *, deadline):
        nonlocal earlier
        with run.state._reads._lock:
            if not run.state._reads._approval_reported:
                return False
        earlier = merge_grant.EarlierGrant(run, deadline=deadline)
        publish_ready(deadline)
        return True

    _require(
        os.getppid() == handoff.parent
        and type(grant_fd) is int
        and grant_fd >= 3
        and not os.get_inheritable(grant_fd)
    )
    os.set_inheritable(grant_fd, True)
    channel = merge_grant.EarlierGrantChannel(grant_fd, scope, deadline=deadline)
    try:
        with installed._observe_installed_workspace(
            handoff.args.oc_box, path, root, deadline=deadline, service=capture
        ) as observation:
            try:
                yield
            except SystemExit as status:
                if (
                    type(status.code) is int
                    and status.code == 0
                    and earlier is not None
                ):
                    channel.publish(earlier, observation)
                    wire.shutdown(socket.SHUT_WR)
                raise
    finally:
        channel._sock.close()
    raise ArchiveForegroundUnverified()
