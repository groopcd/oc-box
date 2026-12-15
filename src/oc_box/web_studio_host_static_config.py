"""Unserved refusal check for host-visible Studio provider config competitors.

This is not effective native config evidence. The original owner must still
verify native selection, system/image scopes and launch settings in the guest.
"""

from contextlib import contextmanager, ExitStack
import os
from threading import Lock
from time import monotonic

if __package__:
    from .web_studio_guest_binding import _ResidentLease
    from .web_studio_guest_prepared_carrier import Custody
    from . import web_studio_guest_prepared_profile as prepared
    from .web_studio_guest_resident_producer import _PreparedWorkspace
else:
    from web_studio_guest_binding import _ResidentLease
    from web_studio_guest_prepared_carrier import Custody
    import web_studio_guest_prepared_profile as prepared
    from web_studio_guest_resident_producer import _PreparedWorkspace


_LOCAL = ("opencode.json", "opencode.jsonc", "config.json", ".opencode")
_GLOBAL = (*_LOCAL, "oc-box-v1-provider-config.json")
_MAX_DEPTH = 64


class StaticConfigRefusal(ValueError):
    def __init__(self):
        super().__init__("The host-visible Studio configuration could not be verified.")


def _require(ok):
    if not ok:
        raise StaticConfigRefusal()


def _directory_stamp(fd):
    info = os.fstat(fd)
    return (*prepared._stamp(info, directory=True), info.st_mtime_ns, info.st_ctime_ns)


def _absent(fd, names, deadline):
    for name in names:
        prepared._budget(deadline)
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        # A link, special file, directory or malformed config is still a
        # competitor. Never open it or attempt to interpret native precedence.
        raise StaticConfigRefusal()


class _PinnedHostConfig:
    def __init__(self, stack, held, reviewed_profile_digest, deadline):
        prepared._budget(deadline)
        _require(type(held) is _PreparedWorkspace)
        self._held = held
        self._pins = pins = held._pins
        self._scope = scope = held._scope
        self._mounts = held._mounts
        self._pid = os.getpid()
        self._lock = Lock()
        _require(held._owner._foreground())
        self._same_pins()
        signature, _ = self._mounts
        _require(
            type(pins) is prepared._Pins
            and not pins._guest
            and type(scope) is prepared.PreparedScope
            and scope.evidence is pins.evidence
            and signature == (pins._paths[0], scope.cwd, pins._paths[1], scope.home)
            and type(reviewed_profile_digest) is bytes
            and len(reviewed_profile_digest) == 32
            and reviewed_profile_digest == pins.evidence.profile[-1]
        )
        self._paths = prepared._locations(*pins._paths, guest=False)
        project, home = prepared._locations(scope.cwd, scope.home, guest=True)
        _require(
            all(len(path.parts) <= _MAX_DEPTH for path in (*self._paths, project, home))
        )
        # Only the project root and ancestors actually inside the home
        # volume are visible here. A host parent of the project source is
        # not a guest parent; the covered project mount hides its underlay.
        self._home_chain = (
            project.relative_to(home).parts[:-1] if project.is_relative_to(home) else ()
        )
        self._guest_only = tuple(
            path for path in project.parents if not path.is_relative_to(home)
        )
        self._current = True
        self._directories, self._stamps, self._profile = self._observe(stack, deadline)

    def _same_pins(self):
        held = self._held
        _require(
            os.getpid() == self._pid
            and held._current
            and held._pins is self._pins
            and held._scope is self._scope
            and held._mounts is self._mounts
        )

    @property
    def guest_only_ancestors(self):
        """These project parents are not observed by this host snapshot."""
        _require(self._current)
        _require(self._held._owner._foreground())
        self._same_pins()
        return self._guest_only

    def _observe(self, stack, deadline):
        self._same_pins()
        pins = self._pins
        evidence = self._scope.evidence
        _require(pins.evidence is evidence)
        _, home_mount = pins._mounts
        prepared._budget(deadline)
        directories, stamps = [], []

        def watch(fd, names):
            before = _directory_stamp(fd)
            _absent(fd, names, deadline)
            directories.append(fd)
            stamps.append(before)

        roots = []
        for index, (path, original) in enumerate(
            zip(self._paths, (pins.cwd, pins.home), strict=True)
        ):
            fd = prepared._absolute(stack, path, deadline)
            _require(
                prepared._mount(fd) == prepared._mount(original) == pins._mounts[index]
                and _directory_stamp(fd)[:3]
                == _directory_stamp(original)[:3]
                == evidence.roots[index]
            )
            roots.append(fd)
            watch(fd, _LOCAL)

        home = roots[1]
        ancestor = home
        for part in self._home_chain:
            prepared._budget(deadline)
            ancestor, _ = prepared._directory(stack, ancestor, part, home_mount)
            watch(ancestor, _LOCAL)

        config, a = prepared._directory(stack, home, ".config", home_mount)
        watch(config, ())
        config, b = prepared._directory(stack, config, "opencode", home_mount)
        watch(config, _GLOBAL)
        _require((a, b) == evidence.roots[2:4])
        selected = prepared._inside(
            stack, config, prepared._PROFILE, prepared._PATH, home_mount
        )
        # The original prepared pin already hashed the selected artifact.
        # Rebind the exact same file stamp with O_PATH, not another byte
        # read or a copy of possibly credential-bearing config.
        _require(prepared._file_stamp(os.fstat(selected)) == evidence.profile[:-1])
        _require(tuple(_directory_stamp(fd) for fd in directories) == tuple(stamps))
        prepared._budget(deadline)
        return tuple(directories), tuple(stamps), selected

    def check(self, *, deadline):
        """Recheck on the original foreground only."""
        self._check(deadline)

    def _check_resident(self, lease, *, deadline):
        """A worker may recheck only through the exact prepared resident."""
        _require(type(lease) is _ResidentLease)
        self._check(deadline, lease=lease)

    def _check(self, deadline, *, lease=None):
        prepared._budget(deadline)
        _require(self._lock.acquire(timeout=max(0, deadline - monotonic())))
        try:
            self._check_pins(deadline, lease)
        finally:
            self._lock.release()

    def _check_pins(self, deadline, lease):
        _require(self._current)
        self._current = False

        def bound():
            if lease is None:
                _require(self._held._owner._foreground())
            else:
                _require(
                    type(custody := lease.owner.custody) is Custody
                    and custody._held is self._held
                    and custody._fixture is None
                    and lease.current(deadline) is lease.identity
                )
            self._same_pins()

        try:
            bound()
            with ExitStack() as stack:
                _, stamps, _ = self._observe(stack, deadline)
                _require(
                    stamps == self._stamps
                    and tuple(_directory_stamp(fd) for fd in self._directories)
                    == self._stamps
                    and prepared._file_stamp(os.fstat(self._profile))
                    == self._scope.evidence.profile[:-1]
                )
                bound()
                prepared._budget(deadline)
        except (OSError, ValueError, OverflowError):
            raise StaticConfigRefusal() from None
        self._current = True


@contextmanager
def pin_host_config(held, *, reviewed_profile_digest, deadline):
    """Keep only host config metadata on the existing prepared mount binding.

    The trusted caller must supply the independently reviewed profile SHA-256
    bytes, not use a digest obtained from this workspace as its own baseline.
    The caller retains independent ownership and mount-generation checks; this
    does not query the engine or license a launch, config merge, or retry.
    """
    with ExitStack() as stack:
        try:
            observation = _PinnedHostConfig(
                stack, held, reviewed_profile_digest, deadline
            )
            observation.check(deadline=deadline)
        except (OSError, ValueError, OverflowError):
            raise StaticConfigRefusal() from None
        try:
            yield observation
        finally:
            # Do not close the original descriptors under a worker recheck.
            with observation._lock:
                observation._current = False
