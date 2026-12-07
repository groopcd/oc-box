"""Private portable backup continuity and read-only whole-workspace restore proof."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from threading import main_thread, current_thread
from time import monotonic

from oc_box import (
    backups,
    entrypoint_migration,
    history_overlap_engine,
    history_recovery,
    oc_box as box,
    web_named_protocol as protocol,
    web_studio_guest_durable_fence as fence,
    web_studio_guest_prepared_profile as prepared,
    web_studio_guest_root_preflight as root_probe,
    workspace_control,
)

from . import (
    archive_backup_artifact as artifact,
    archive_stopped_history,
    stock_store,
    workspace_setup,
)


_SHA = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[a-f0-9]{32}")
_AGE = Path("/usr/bin/age")


class RestoreUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-workspace-restore-unverified")


def _require(ok):
    if not ok:
        raise RestoreUnverified()


class _RestoreSource:
    """One verified backup, held privately until its separately approved restore."""

    def __init__(self, handoff, original, archive, passphrase, age_sha256):
        path, data = box.find_workspace(workspace_id=original.workspace_id)
        _require(
            type(original) is workspace_setup.PreparedSendWorkspace
            and type(archive) is artifact._VerifiedPortable
            and type(archive.history) is bytes
            and len(archive.history) == 32
            and archive.path == handoff.args.batch / "workspace-backup/portable.ocbox"
            and path == original.path
            and data["id"]
            == archive.manifest["source_workspace_id"]
            == original.workspace_id
            and data["project"]
            == archive.manifest["project"]
            == original.staged._paths[0]
            and type(passphrase) is bytearray
            and re.fullmatch(rb"[a-f0-9]{32}", passphrase)
            and _SHA.fullmatch(age_sha256)
        )
        self._handoff, self._owner = handoff, os.getpid()
        self._setup_retired = self._claimed = False
        self._shared_setup = False
        self.store, self.container_id, self.root = (
            original.store,
            original.container_id,
            original.root,
        )
        self.path, self.data = path, data
        self.workspace_id = original.workspace_id
        self._original = original
        self.home, self.archive = original.staged._paths[1], archive
        self.age_sha256 = age_sha256
        self._passphrase = bytearray(passphrase)

    def _current(self):
        _require(
            os.getpid() == self._owner
            and os.getppid() == self._handoff.parent
            and current_thread() is main_thread()
        )

    def claim(self, handoff):
        self._current()
        _require(
            self._handoff is handoff
            and self._setup_retired
            and not self._claimed
            and any(self._passphrase)
        )
        self._claimed = True

    def release_backup_setup(self, handoff, *, shared=False):
        self._current()
        _require(
            self._handoff is handoff and not self._setup_retired and not self._claimed
        )
        self._setup_retired = True
        self._shared_setup = shared

    def close(self):
        self._current()
        self._passphrase[:] = bytes(len(self._passphrase))

    def __enter__(self):
        self._current()
        return self

    def __exit__(self, *_):
        self.close()


def retain_source(handoff, original, archive, passphrase, age_sha256):
    try:
        return _RestoreSource(handoff, original, archive, passphrase, age_sha256)
    except Exception:
        raise RestoreUnverified() from None


def _metadata(data, row):
    host = row["HostConfig"]
    _require(
        row["Name"] == data["container"]
        and row["Config"]["Labels"][box.LABEL] == data["id"]
        and row["Config"]["Labels"]["io.oc-box.managed"] == "true"
        and len(row["Mounts"]) == 2
        and all(mount["RW"] is True for mount in row["Mounts"])
        and host["Init"] is True
        and host["Privileged"] is False
        and host.get("PortBindings") in (None, {})
        and not any(host.get(key) for key in ("AutoRemove", "Devices", "VolumesFrom"))
    )
    return history_recovery.passive_workspace_mounts(box, data, row)


def _original_stopped(row, ident):
    backups._require_stopped(row)
    state = row["State"]
    _require(
        row["Id"] == ident
        and state["OOMKilled"] is False
        and type(state["ExitCode"]) is int
        and state["ExitCode"] in (0, 143)
        and protocol._match(protocol._STARTED, state["StartedAt"])
        and protocol._match(protocol._STARTED, state["FinishedAt"])
        and entrypoint_migration._generation(state["FinishedAt"])
        > entrypoint_migration._generation(state["StartedAt"])
    )
    return state["StartedAt"], state["FinishedAt"], state["ExitCode"]


def _stopped_home(project, home, mounts, root, *, deadline, include_history=False):
    bound = min(deadline, monotonic() + root_probe._LIMIT_SECONDS)
    with prepared.pin(project, home, deadline=bound) as pins:
        snapshot = prepared._snapshot_sqlite(pins, bound).digests
        _require(
            root_probe.probe(
                pins,
                root,
                mount_signature=mounts,
                native_version="2.4.1",
                deadline=bound,
            )
            is root_probe.Status.MATCHED
            and prepared._snapshot_sqlite(pins, bound).digests == snapshot
        )
        identity = tuple(
            (row.st_dev, row.st_ino)
            for row in (os.fstat(pins.cwd), os.fstat(pins.home))
        )
        if include_history:
            digest = archive_stopped_history.observe(pins, bound)
            _require(prepared._snapshot_sqlite(pins, bound).digests == snapshot)
            return snapshot, identity, digest
    return snapshot, identity


class _RestoreWitness:
    def __init__(self, handoff, source, engine, pins, parent_fd, deadline):
        self._handoff, self.source, self._engine, self._pins = (
            handoff,
            source,
            engine,
            pins,
        )
        self._parent_fd = parent_fd
        self.destination = handoff.args.batch / "restored-workspace"
        self._image = box.DISTROS[source.data["distro"]][0]
        self._initial = self._released = None
        self._created = None
        self._deadline = deadline

    def _current(self):
        self.source._current()
        self._handoff.prerequisite._host_guard()
        _require(monotonic() < self._deadline)
        self._pins.recheck()
        self._engine.recheck()
        selected = self.destination.parent.lstat()
        held = os.fstat(self._parent_fd)
        _require(
            stat.S_ISDIR(selected.st_mode)
            and (selected.st_dev, selected.st_ino) == (held.st_dev, held.st_ino)
            and stat.S_IMODE(selected.st_mode) == 0o700
            and selected.st_uid == os.getuid()
        )

    def _require_image(self):
        # Portable restore uses the production default tag, not an archived OS
        # image. Refuse unless it already resolves to the admitted offline image.
        (image,) = self._engine._json(
            ("image", "inspect", "--", self._image), self._deadline
        )
        _require(image["Id"].removeprefix("sha256:") == self.source.data["image"])

    def _fresh(self):
        _require(not box.registered_projects(self.destination))
        try:
            os.stat(
                self.destination.name, dir_fd=self._parent_fd, follow_symlinks=False
            )
        except FileNotFoundError:
            return
        raise RestoreUnverified()

    def _volume(self, data):
        expected = str(Path(self._engine.profile[2]) / data["home_volume"] / "_data")
        row = self._engine.inspect_volume(data["home_volume"], self._deadline)
        _require(
            row["Name"] == data["home_volume"]
            and row["Labels"][box.LABEL] == data["id"]
            and row["Driver"] == "local"
            and row["Mountpoint"] == expected
            and type(row["MountCount"]) is int
            and row["MountCount"] == 0
            and not row["Options"]
        )
        return expected

    def _source_stopped(self):
        source = self.source
        _require(
            box.find_workspace(workspace_id=source.data["id"])
            == (source.path, source.data)
            and box.find_workspace(source.data["project"]) == (source.path, source.data)
        )
        row = self._engine.inspect(source.container_id, self._deadline)
        _require(row["Image"].removeprefix("sha256:") == source.data["image"])
        state = _original_stopped(row, source.container_id)
        mounts = _metadata(source.data, row)
        _require(
            mounts
            == (
                source.data["project"],
                box.container_project(source.data),
                source.home,
                source.data["home"],
            )
            and self._volume(source.data) == source.home
            and fence.lookup(source.path, source.data["id"]).status
            is fence.Status.ABSENT
        )
        sqlite, identity, digest = _stopped_home(
            mounts[0],
            mounts[2],
            mounts,
            source.root,
            deadline=self._deadline,
            include_history=True,
        )
        return state, sqlite, identity, digest

    def _inventory(self, *, restored=None):
        source = self.source
        expected = (
            [source.container_id],
            [source.data["home_volume"]],
            [source.data["image"]],
        )
        if restored is not None:
            expected[0].append(restored[0])
            expected[1].append(restored[1])
        for argv, wanted in zip(stock_store._INVENTORIES, expected, strict=True):
            rows = (
                self._engine._query(argv, self._deadline, 4096)
                .decode("ascii")
                .splitlines()
            )
            if argv[0] == "image":
                rows = [value.removeprefix("sha256:") for value in rows]
            _require(len(rows) == len(wanted) and set(rows) == set(wanted))

    def before_owner(self):
        """Independently verify the exact previously archived stopped origin."""
        try:
            self._current()
            self._fresh()
            self._require_image()
            self._inventory()
            self._initial = self._source_stopped()
            _require(
                self._initial[3] == self.source.archive.history
                if self.source._shared_setup
                else self._initial[1] == self.source.archive.sqlite
            )
            self.check_review()
        except Exception:
            raise RestoreUnverified() from None

    def check_review(self, *, before_write=False):
        self._current()
        self._fresh()
        self._require_image()
        artifact.recheck(self.source.archive, deadline=self._deadline)
        _require(
            self._handoff.runner.system_elf(_AGE, self.source.age_sha256)
            == self.source.age_sha256
        )
        if before_write:
            _require(self._initial is not None and self._released is None)
            self._inventory()
            stopped = self._source_stopped()
            _require(
                entrypoint_migration._generation(stopped[0][0])
                > entrypoint_migration._generation(self._initial[0][0])
                and stopped[2] == self._initial[2]
                and (
                    stopped[3] == self._initial[3] == self.source.archive.history
                    if self.source._shared_setup
                    else stopped[1] == self._initial[1]
                )
            )
            # The native owner may checkpoint the same logical history into a
            # different SQLite file layout. The original stopped source at
            # review must preserve content; the freshly restored files must
            # still match the archived bytes exactly.
            self._released = stopped

    def summary(self):
        return {
            **backups.dashboard_summary(
                self.source.archive.manifest, show_session_hints=False
            ),
            "destination": str(self.destination),
        }

    def verify(self):
        """Verify both exact stopped resources, archive continuity, and native root."""
        try:
            self._current()
            _require(
                self._released is not None and self._source_stopped() == self._released
            )
            source = self.source
            path, data = box.find_workspace(self.destination)
            ident = data["id"]
            _require(
                _ID.fullmatch(ident)
                and ident != source.data["id"]
                and path == box.state_root() / "workspaces" / ident / "workspace.json"
                and box.find_workspace(workspace_id=ident) == (path, data)
                and data["project"] == str(self.destination)
                and data["container_project"] == box.container_project(source.data)
                and data["home"] == source.data["home"]
                and data["container"] == "oc-box-" + ident
                and data["home_volume"] == "oc-box-home-" + ident
                and data["image"] == self._image
                and data["opencode_version"] == "2.4.1"
                and data["ready"] is False
                and data["devices"] == data["podman_args"] == []
                and data["restored_from"]
                == {
                    "workspace_id": source.data["id"],
                    "backup_created_at": source.archive.manifest["created_at"],
                    "kind": "portable",
                    "devices": [],
                    "podman_args": [],
                }
                and not any(key.startswith("restore_") for key in data)
                and fence.lookup(path, ident).status is fence.Status.ABSENT
                and workspace_control.observe(path) is None
                and not any(
                    os.path.lexists(path.with_name(name))
                    for name in (
                        "sessions.json",
                        "sessions-v2.json",
                        "recovered-registry",
                    )
                )
            )
            row = self._engine.inspect(data["container"], self._deadline)
            backups._require_stopped(row, created=True)
            _require(
                row["Id"] != source.container_id
                and row["State"]["FinishedAt"] == "0001-01-01T00:00:00Z"
                and row["State"]["OOMKilled"] is False
                and type(row["State"]["ExitCode"]) is int
                and row["State"]["ExitCode"] == 0
            )
            _require(row["Image"].removeprefix("sha256:") == source.data["image"])
            home = self._volume(data)
            mounts = _metadata(data, row)
            _require(
                mounts
                == (
                    str(self.destination),
                    box.container_project(source.data),
                    home,
                    data["home"],
                )
            )
            sqlite, identity = _stopped_home(
                mounts[0], home, mounts, source.root, deadline=self._deadline
            )
            _require(
                sqlite == source.archive.sqlite
                and set(identity).isdisjoint(self._initial[2])
            )
            _require(
                artifact._FIXTURE_PROJECT["fixture.txt"]
                == _project_digest(self.destination)
            )
            self._inventory(restored=(row["Id"], data["home_volume"]))
            _require(self._engine.inspect(row["Id"], self._deadline) == row)
            _require(self._source_stopped() == self._released)
            artifact.recheck(source.archive, deadline=self._deadline)
            self._require_image()
            self._current()
            self._created = path, data, row["Id"], home, row["State"], mounts, identity
        except Exception:
            raise RestoreUnverified() from None

    def _workspace_addition(self, store, deadline):
        """Recheck the exact never-started addition using the original setup's pins."""
        self.source._current()
        _require(self._created is not None)
        path, data, container, home, state, mounts, identity = self._created
        _require(
            box.find_workspace(self.destination) == (path, data)
            and box.find_workspace(workspace_id=data["id"]) == (path, data)
            and fence.lookup(path, data["id"]).status is fence.Status.ABSENT
        )
        command = ("container", "inspect", "--", container)
        store.check(deadline)
        (row,) = store._engine._json(command, deadline)
        backups._require_stopped(row, created=True)
        _require(
            row["Id"] == container
            and row["State"] == state
            and _metadata(data, row) == mounts
        )
        store._volume(data, Path(home), deadline)
        sqlite, current = _stopped_home(
            mounts[0], home, mounts, self.source.root, deadline=deadline
        )
        _require(current == identity and sqlite == self.source.archive.sqlite)
        store.check(deadline)
        return container, data["home_volume"]


def _project_digest(project):
    fd = os.open(
        project / "fixture.txt",
        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
    )
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 128
        )
        return sha256(stream.read(129)).digest()


@contextmanager
def bind(handoff, source, *, disk_mount, deadline):
    # Re-pin the verified store after the backup setup's singleton inventory
    # context has ended; restore intentionally leaves two workspace resources.
    with ExitStack() as stack:
        try:
            _require(type(source) is _RestoreSource)
            source.claim(handoff)
            handoff.prerequisite._host_guard()
            digest = handoff.receipt["podman_executable_sha256"]
            pins = stock_store._Pins(stack, source.store.browser, digest, disk_mount)
            _require(
                pins.proof(source.store.browser, source.store.podman_version)
                == source.store
            )
            engine = stack.enter_context(
                history_overlap_engine.pin_local_witness_engine(pins.environment)
            )
            workspace_setup._require_engine(engine, source.store, digest)
            parent_fd = stack.enter_context(
                artifact.backup_crypto.reviewed_directory(handoff.args.batch)
            )
            witness = _RestoreWitness(
                handoff, source, engine, pins, parent_fd, deadline
            )
        except Exception:
            raise RestoreUnverified() from None
        yield witness
