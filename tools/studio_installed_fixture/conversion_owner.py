"""Private transport and readbacks for the installed Studio conversion offer.

The batch must first admit the installed launcher, stock engine, boot and
disposable store, and seed a stopped legacy workspace. This module does not
provision a store or authorize a case. In particular, approval on this source
still calls the production online runtime preflight, which the offline batch
cannot satisfy. There is no case verdict or provider count here.
"""

from dataclasses import dataclass, field
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import termios
from threading import active_count
from time import monotonic

from oc_box import entrypoint_migration as migration, history_recovery


_QUESTION = b"Convert now? [y/N] "
_RETIREMENT = (
    b"oc-box: Web Studio replacement boot, mount and TERM-only stop "
    b"checks passed; old container retired.\r\n"
)
_ID = re.compile(r"[0-9a-f]{64}")
_WORKSPACE = re.compile(r"[0-9a-f]{32}")
_MAX_PATH = 4096
_MAX_WAIT = 720
# A buffered review must never be answered after the product's 45-second
# input window. Bound from *before* spawn, even if the PTY was not serviced.
_ANSWER_SECONDS = 40
_ENV_KEYS = frozenset(
    {
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "OC_BOX_STATE_HOME",
        "CONTAINERS_CONF",
        "CONTAINERS_STORAGE_CONF",
        "TMPDIR",
        "LANG",
        "TERM",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "PYTHONDONTWRITEBYTECODE",
        "OC_BOX_CONTAINER",
        "OC_BOX_UPDATE_CHECKED",
        "OPENCODE_DISABLE_MODELS_FETCH",
        "OPENCODE_DISABLE_AUTOUPDATE",
    }
)
_PRIVATE_DIRS = (
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "OC_BOX_STATE_HOME",
    "TMPDIR",
)
_STORE_SELECTORS = ("CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF")


class ConversionRefused(ValueError):
    """Fixed diagnostic; never contains PTY bytes, argv, or fixture paths."""


def _require(ok, category="conversion-binding-unverified"):
    if not ok:
        raise ConversionRefused(category)


def _identifier(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _image(value):
    _require(type(value) is str)
    ident = value.removeprefix("sha256:")
    _require(_identifier(_ID, ident))
    return ident


def _mounts(box, data, row, *, original):
    args = row["Config"]
    _require(
        len(row["Mounts"]) == 2
        and args["Labels"].get("io.oc-box.managed") == "true"
        and row["HostConfig"].get("Init") is (not original)
    )
    check = history_recovery.passive_workspace_mounts
    if original and args.get("Cmd") == ["-c", "exec sleep infinity"]:
        check = history_recovery.legacy_migration_mounts
    return check(box, data, row)


def _identity(data):
    return tuple(
        data[key] for key in ("id", "project", "container", "home", "home_volume")
    )


def _directory_stamps(mounts):
    stamps = []
    for path in (Path(mounts[0]), Path(mounts[2])):
        row = path.lstat()
        _require(
            stat.S_ISDIR(row.st_mode)
            and row.st_uid == os.getuid()
            and path.resolve(strict=True) == path
        )
        stamps.append((row.st_dev, row.st_ino))
    return tuple(stamps)


@dataclass(frozen=True, repr=False, slots=True)
class StoppedLegacy:
    """Bind the review to a pre-read exact container, never to terminal text."""

    identity: tuple[str, ...]
    original_id: str
    image: str
    mounts: tuple[str, ...]
    directory_stamps: tuple[tuple[int, int], ...]
    started_at: str
    finished_at: str

    @classmethod
    def bind(cls, box, data, row):
        """Check the stopped fixture projection; full eligibility is product-owned."""
        try:
            ident, project, name, _, volume = _identity(data)
            _require(
                _identifier(_WORKSPACE, ident)
                and name == "oc-box-" + ident
                and volume == "oc-box-home-" + ident
                and type(project) is str
                and 1 < len(project) <= _MAX_PATH
                and Path(project).is_absolute()
                and str(Path(project)) == project
                and not project.startswith("//")
                and ".." not in Path(project).parts
                and all(ord(ch) >= 32 and ord(ch) != 127 for ch in project)
                and data.get("version") == 2
                and data.get("ready") is True
                and data.get("opencode_version") == "2.4.1"
                and data.get("distro") not in (None, "alpine")
                and not any(
                    data.get(key)
                    for key in ("devices", "podman_args", "restore_incomplete")
                )
                and not migration.durable_registry(data)
                and row["Name"] == name
                and _identifier(_ID, row["Id"])
                and migration._stopped(row, ("exited", "stopped"))
            )
            started = row["State"]["StartedAt"]
            finished = row["State"]["FinishedAt"]
            _require(migration._generation(started) <= migration._generation(finished))
            image = _image(row["Image"])
            _require(_image(data["image"]) == image)
            mounts = _mounts(box, data, row, original=True)
            return cls(
                _identity(data),
                row["Id"],
                image,
                mounts,
                _directory_stamps(mounts),
                started,
                finished,
            )
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            raise ConversionRefused("conversion-source-unverified") from None

    @property
    def project(self):
        return self.identity[1]

    def _review(self):
        # Exact ASCII production review, with the controlling PTY's ONLCR.
        return (
            "\r\nThis workspace currently doesn't support the new Web Studio.\r\n"
            f"Workspace: {self.identity[0]!a}\r\n"
            f"Project (retain): {self.project!a}\r\n"
            f"Stopped container (park during verification): {self.original_id!a}\r\n"
            "The safeguard retains the private home and snapshots the installed OS. "
            "The replacement briefly starts and stops to verify graceful shutdown. "
            "This changes the container ID; it does not open Studio.\r\n"
        ).encode("ascii") + _QUESTION


@dataclass(frozen=True, slots=True)
class OwnerReadback:
    offer_matched: bool
    answer_written: bool
    duplicate_offer: bool
    retirement_reported_after_answer: bool
    exit_code: int | None
    pty_eof: bool
    interrupt_attempted: bool
    observation_lost: bool

    @property
    def ordinary_exit(self):
        """Only direct-child completion; this does not prove a native quit."""
        # The launcher turns a caught KeyboardInterrupt into status 130.
        return (
            self.answer_written
            and not self.duplicate_offer
            and not self.interrupt_attempted
            and not self.observation_lost
            and self.pty_eof
            and self.exit_code is not None
            and self.exit_code >= 0
            and self.exit_code != 130
        )


def _controlling_terminal():
    # Same controlling-PTY setup as the installed read-only owner fixture.
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.tcsetpgrp(0, os.getpgrp())


def _bounded(deadline):
    now = monotonic()
    _require(
        type(deadline) in (float, int) and now < deadline <= now + _MAX_WAIT,
        "conversion-deadline-unavailable",
    )


class _OwnerPTY:
    def __init__(self, argv, env, target, *, approve):
        _require(active_count() == 1, "conversion-pty-not-single-threaded")
        self._review = target._review()
        self._answer = b"y\n" if approve else b"n\n"
        self._answer_until = monotonic() + _ANSWER_SECONDS
        self._tail = b""
        self._question_count = self._retirement_count = 0
        self._matched = self._written = self._eof = self._interrupted = self._lost = (
            False
        )
        self._answer_attempted = False
        self._exit = None
        master, slave = pty.openpty()
        try:
            os.set_blocking(master, False)
            termios.tcsetwinsize(slave, (32, 120))
            self._child = subprocess.Popen(
                argv,
                env=env,
                cwd=target.project,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=_controlling_terminal,
            )
        except (OSError, subprocess.SubprocessError):
            os.close(master)
            raise ConversionRefused("conversion-owner-spawn-unverified") from None
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        self._master = master

    def readback(self):
        return OwnerReadback(
            self._matched,
            self._written,
            self._question_count > 1,
            self._retirement_count == 1,
            self._exit,
            self._eof,
            self._interrupted,
            self._lost,
        )

    def _measure_exit(self):
        if self._exit is not None:
            return
        # As in the installed-owner donor, use kernel status for the exact
        # child before calling Popen.wait. Popen.poll can silently lose ECHILD.
        status = os.waitid(
            os.P_PID, self._child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
        )
        if status is None:
            return
        _require(status.si_pid == self._child.pid, "conversion-child-status-unverified")
        if status.si_code == os.CLD_EXITED:
            expected = status.si_status
        else:
            _require(
                status.si_code in (os.CLD_KILLED, os.CLD_DUMPED),
                "conversion-child-status-unverified",
            )
            expected = -status.si_status
        _require(
            self._child.wait(timeout=1) == expected,
            "conversion-child-status-unverified",
        )
        self._exit = expected

    def _consume(self, part):
        window = self._tail + part
        self._question_count = min(
            2,
            self._question_count
            + window.count(_QUESTION)
            - self._tail.count(_QUESTION),
        )
        receipts = window.count(_RETIREMENT) - self._tail.count(_RETIREMENT)
        if self._written:
            self._retirement_count = min(2, self._retirement_count + receipts)
        current = self._question_count == 1 and window.endswith(self._review)
        self._matched |= current
        self._tail = window[-(max(len(self._review), len(_RETIREMENT)) - 1) :]
        return current and not receipts

    def _pump(self, until, *, answer=False):
        self._measure_exit()
        wait = min(0.05, max(0, until - monotonic()))
        if self._eof:
            if self._exit is None:
                select.select([], [], [], wait)
            return
        if not select.select([self._master], [], [], wait)[0]:
            return
        try:
            part = os.read(self._master, 4096)
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            part = b""
        if not part:
            self._eof = True
            self._tail = b""
            os.close(self._master)
        elif self._consume(part) and answer and not self._written:
            self._measure_exit()
            if self._exit is None and monotonic() < until:
                flags = termios.tcgetattr(self._master)[3]
                _require(
                    os.tcgetpgrp(self._master) == self._child.pid
                    and flags & termios.ICANON
                    and flags & termios.ISIG,
                    "conversion-foreground-unverified",
                )
                if monotonic() >= until or select.select([self._master], [], [], 0)[0]:
                    return
                _require(
                    os.write(self._master, self._answer) == len(self._answer),
                    "conversion-answer-unverified",
                )
                self._written = True
                # Do not let a pre-answer fragment contribute to a receipt.
                self._tail = b""

    def _advance(self, deadline, *, answer):
        _bounded(deadline)
        until = min(deadline, self._answer_until) if answer else deadline
        try:
            while monotonic() < until:
                if (self._eof and self._exit is not None) or (
                    answer and self._question_count
                ):
                    break
                self._pump(until, answer=answer)
        except (ConversionRefused, OSError, subprocess.SubprocessError):
            self._lost = True
            self._tail = b""
        return self.readback()

    def answer_offer(self, *, deadline):
        """Drive only the full current production review, once, within its window."""
        _require(
            not (self._lost or self._interrupted or self._answer_attempted),
            "conversion-answer-unavailable",
        )
        self._answer_attempted = True
        return self._advance(deadline, answer=True)

    def wait(self, *, deadline):
        """Drain in bounded memory and report exit and EOF independently."""
        return self._advance(deadline, answer=False)

    def interrupt(self):
        """One cleanup request; retain custody if completion is unconfirmed."""
        if self._interrupted:
            return
        try:
            self._measure_exit()
            if self._exit is None:
                self._interrupted = True
                # No polling/reaping between the measurement and delivery; the
                # unreaped direct child's PID cannot have been reassigned.
                os.kill(self._child.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        except (ConversionRefused, OSError, subprocess.SubprocessError):
            self._lost = True


@dataclass(repr=False, slots=True)
class InstalledStart:
    """One-use input for a caller with exclusive custody of a private fixture.

    `recheck(deadline=...)` must revalidate the installed artifact and the
    private store/boot under that deadline and return a fresh StoppedLegacy
    for the same target. Keep the owner handle until both exact exit and EOF
    are observed; timeout cannot close the PTY.
    This transport sends no native TUI quit, stops no container, and does not
    establish that a normal native quit or the isolated preflight is available.
    """

    fixture_root: Path
    launcher: Path
    engine: Path
    environment: dict[str, str]
    target: StoppedLegacy
    approve: bool
    _used: bool = field(default=False, init=False)

    def launch(self, *, recheck, deadline):
        _require(not self._used, "conversion-launch-already-attempted")
        self._used = True
        _bounded(deadline)
        try:
            env = dict(self.environment)
            podman = shutil.which("podman", path=env["PATH"])
            _require(
                type(self.approve) is bool
                and type(self.target) is StoppedLegacy
                and env.keys() <= _ENV_KEYS
                and env.get("GIT_CONFIG_GLOBAL", "/dev/null") == "/dev/null"
                and env.get("OPENCODE_DISABLE_MODELS_FETCH") == "1"
                and env.get("OPENCODE_DISABLE_AUTOUPDATE") == "1"
                and env.get("OC_BOX_UPDATE_CHECKED") == "1"
                and self.launcher.name == "oc-box"
                and self.launcher.is_absolute()
                and self.launcher.resolve(strict=True) == self.launcher
                and self.engine.is_absolute()
                and podman is not None
                and Path(podman).resolve(strict=True) == self.engine
            )
            root = self.fixture_root
            _private(root, root, directory=True)
            for name in _PRIVATE_DIRS:
                _private(root, Path(env[name]), directory=True)
            for name in _STORE_SELECTORS:
                _private(root, Path(env[name]), directory=False)
            _require(
                Path(self.target.project).is_relative_to(root)
                and Path(self.target.mounts[2]).is_relative_to(root)
                and Path(env["HOME"]) != root
            )
            with self.engine.open("rb") as stream:
                _require(stream.read(4) == b"\x7fELF")
            _require(
                recheck(deadline=deadline) == self.target and monotonic() < deadline
            )
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            raise ConversionRefused("conversion-start-input-unverified") from None
        return _OwnerPTY(
            [self.launcher, "start", "--project", self.target.project, "--no-vault"],
            env,
            self.target,
            approve=self.approve,
        )


def _private(root, path, *, directory):
    row = path.lstat()
    _require(
        path.is_absolute()
        and path.is_relative_to(root)
        and path.resolve(strict=True) == path
        and row.st_uid == os.getuid()
        and not row.st_mode & 0o7077
        and (
            stat.S_ISDIR(row.st_mode)
            if directory
            else stat.S_ISREG(row.st_mode) and row.st_nlink == 1
        )
    )


@dataclass(frozen=True, slots=True)
class DeclineReadback:
    new_start_generation: bool


def stopped_decline_readback(
    box, target, data, original, *, containers, images, volumes
):
    """Verify final legacy identity/inventory, independently of PTY or exit."""
    current = StoppedLegacy.bind(box, data, original)
    _require(
        (current.identity, current.original_id, current.image, current.mounts)
        == (target.identity, target.original_id, target.image, target.mounts)
        and current.directory_stamps == target.directory_stamps
        and containers == {target.original_id}
        and images == {target.image}
        and volumes == {target.identity[4]},
        "conversion-decline-resources-unverified",
    )
    # A stopped readback is valid whether decline took the direct return or
    # the ordinary start path; expose a witnessed new generation separately.
    restarted = current.started_at != target.started_at
    _require(
        migration._generation(current.started_at)
        >= migration._generation(target.finished_at)
        if restarted
        else current.finished_at == target.finished_at,
        "conversion-decline-generation-unverified",
    )
    return DeclineReadback(new_start_generation=restarted)


def stopped_replacement_readback(
    box,
    target,
    data,
    current,
    *,
    containers,
    volumes,
    original_exists_exit,
):
    """Return the exact stopped replacement ID after independent readbacks.

    Selector absence is a positive `container exists` status, not inspect
    failure. None of these final facts stand in for staged timing, mount access,
    preserved OS/history content or native owner readiness and retirement.
    """
    try:
        ident = current["Id"]
        mounts = _mounts(box, data, current, original=False)
        _require(
            _identity(data) == target.identity
            and _identifier(_ID, ident)
            and ident != target.original_id
            and type(original_exists_exit) is int
            and original_exists_exit == 1
            and containers == {ident}
            and volumes == {target.identity[4]}
            and current["Name"] == target.identity[2]
            and _image(current["Image"]) == _image(data["image"]) != target.image
            and migration.FIELD not in data
            and migration.RETIRE not in data
            and migration.replacement_matches(data, current)
            and data[migration.RECEIPT]["bootstrap"] is False
            and migration._stopped(current, ("exited", "stopped"))
            and mounts == target.mounts
            and _directory_stamps(mounts) == target.directory_stamps
            and migration.volume_matches(data, mounts[2])
            and migration.no_copy_binding(data, current)
        )
        return ident
    except (AttributeError, LookupError, OSError, RuntimeError, TypeError, ValueError):
        raise ConversionRefused("conversion-replacement-resources-unverified") from None
