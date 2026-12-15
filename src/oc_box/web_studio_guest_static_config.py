"""Unserved metadata-only refusal for config in guest-only project ancestors."""

from contextlib import contextmanager, ExitStack
import os
import stat

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_supervisor as supervisor
else:
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_supervisor as supervisor


_COMPETITORS = ("opencode.json", "opencode.jsonc", "config.json", ".opencode")
_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_MAX_DEPTH = 64


class GuestStaticConfigRefusal(ValueError):
    def __init__(self):
        super().__init__(
            "The guest Studio configuration ancestors could not be verified."
        )


def _require(ok):
    if not ok:
        raise GuestStaticConfigRefusal()


def _stamp(fd, watch):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode))
    if watch:
        _require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022)
    return (
        prepared._mount(fd),
        (info.st_dev, info.st_ino, info.st_mode),
        info.st_uid,
        (info.st_mtime_ns, info.st_ctime_ns) if watch else None,
    )


def _absent(fd, deadline):
    _absent_names(fd, _COMPETITORS, deadline)


def _absent_names(fd, names, deadline):
    for name in names:
        prepared._budget(deadline)
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        # Refuse the name itself, even if it is a dangling link or special file.
        raise GuestStaticConfigRefusal()


class _PinnedGuestAncestors:
    def __init__(self, stack, owner, deadline, *, owner_type=supervisor._Supervisor):
        prepared._budget(deadline)
        _require(type(owner) is owner_type)
        self._owner = owner
        self._authority = authority = owner.authority
        self._scope = scope = owner._scope
        self._pins = pins = owner.profile
        self._claim = getattr(authority, "_prepared_claim", None)
        _require(
            type(authority) is prepared.GuestAuthority
            and type(self._claim) is object
            and type(scope) is prepared.PreparedScope
            and type(pins) is prepared._Pins
            and pins._guest is True
            and pins._paths == (scope.cwd, scope.home)
            and pins.evidence == scope.evidence
        )
        self._evidence, self._mounts = pins.evidence, pins._mounts
        self._roots = pins.cwd, pins.home
        self._until = deadline
        project, self._home = prepared._locations(scope.cwd, scope.home, guest=True)
        _require(max(len(project.parts), len(self._home.parts)) <= _MAX_DEPTH)
        self._chain = (*reversed(project.parents), project)
        self._current = True
        self._rows, self._stamps = self._observe(stack, deadline)

    def _bound(self, deadline):
        prepared._budget(deadline)
        owner, authority, pins = self._owner, self._authority, self._pins
        _require(
            owner.authority is authority
            and owner._scope is self._scope
            and owner.profile is pins
            and owner._fixture is False
            and owner._attempted is False
            and owner.child is owner.entry is None
            and getattr(authority, "_prepared_claim", None) is self._claim
            and authority._seal == self._scope.seal
            and authority._sequence == 2
            and authority._spawn_checked is True
            and authority._held is authority._identity is None
            and pins._guest is True
            and pins._paths == (self._scope.cwd, self._scope.home)
            and pins.evidence is self._evidence
            and pins._mounts is self._mounts
            and (pins.cwd, pins.home) == self._roots
            # Validate the original process, thread and pipe ends without
            # consuming bytes or requesting another authority grant.
            and not authority._events(deadline)
        )

    def _observe(self, stack, deadline):
        self._bound(deadline)
        mounted = tuple(_stamp(fd, False) for fd in self._roots)
        for index, (mnt, ident, uid, _) in enumerate(mounted):
            _require(
                mnt == self._mounts[index]
                and ident == self._evidence.roots[index]
                and uid == os.geteuid()
            )
        fd = parent_mount = None
        rows, stamps = [], []
        project = self._chain[-1]
        for path in self._chain:
            prepared._budget(deadline)
            fd = prepared._open(stack, path.name if fd is not None else "/", _DIR, fd)
            watch = path != project and not path.is_relative_to(self._home)
            seen = _stamp(fd, watch)
            mount = seen[0]
            if path == project or path == self._home:
                # The only allowed mount crossings are the original prepared
                # project and (when nested) the original private HOME.
                index = 1 if path == self._home else 0
                _require(seen == mounted[index] and mount != parent_mount)
            elif parent_mount is not None:
                _require(mount == parent_mount)
            parent_mount = mount
            if watch:
                _absent(fd, deadline)
            rows.append((fd, watch))
            stamps.append(seen)
        _require(self._snapshot(rows, deadline) == tuple(stamps))
        self._bound(deadline)
        return tuple(rows), tuple(stamps)

    @staticmethod
    def _snapshot(rows, deadline):
        stamps = []
        for fd, watch in rows:
            prepared._budget(deadline)
            stamps.append(_stamp(fd, watch))
        return tuple(stamps)

    def check(self, *, deadline):
        """Reopen the original path and reject drift, without a new baseline."""
        _require(self._current)
        self._current = False
        try:
            prepared._budget(deadline)
            deadline = min(deadline, self._until)
            with ExitStack() as stack:
                _, stamps = self._observe(stack, deadline)
                _require(
                    stamps == self._stamps
                    and self._snapshot(self._rows, deadline) == self._stamps
                )
                self._bound(deadline)
        except (OSError, ValueError, OverflowError):
            raise GuestStaticConfigRefusal() from None
        self._current = True


@contextmanager
def pin_guest_ancestors(owner, *, deadline):
    """Observe guest-only project parents on the original pre-spawn selection.

    The trusted guest caller must already hold the original prepared authority
    and adopted pins. This proves neither effective config nor permission to
    start a provider. Nothing calls this adapter from the current payload.
    """
    with ExitStack() as stack:
        try:
            observation = _PinnedGuestAncestors(stack, owner, deadline)
            observation.check(deadline=deadline)
        except (OSError, ValueError, OverflowError):
            raise GuestStaticConfigRefusal() from None
        try:
            yield observation
        finally:
            observation._current = False
