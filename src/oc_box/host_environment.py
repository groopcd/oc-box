"""Keep project folders, which their containers can write, out of host lookups."""

import contextlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys

_MARKER = ".oc-box-id"
_DEFAULT_PATH = "/usr/bin:/bin"
# In the order tempfile reads them.
_TEMPORARY_VARIABLES = ("TMPDIR", "TEMP", "TMP")
# Folder settings that programs follow to their configuration, data and sockets.
_FOLDER_VARIABLES = (
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
)
# An empty entry in the library path means the current folder.
_FOLDER_LISTS = ("XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "LD_LIBRARY_PATH")
# Files that name Podman's configuration and registry login.
_FILE_VARIABLES = (
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_REGISTRIES_CONF",
    "CONTAINERS_STORAGE_CONF",
    "CONTAINERS_STORAGE_CONF_OVERRIDE",
    "REGISTRY_AUTH_FILE",
)
# What Podman reads below <config>/containers.
_PODMAN_CONFIG = (
    "containers.conf",
    "containers.conf.d",
    "storage.conf",
    "registries.conf",
    "registries.conf.d",
    "policy.json",
    "mounts.conf",
    "auth.json",
)
# These never start Podman, so its configuration cannot act through them.
_WITHOUT_PODMAN = ("list", "upgrade", "completion", "help")
_PYTHON_VARIABLES = (
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONPYCACHEPREFIX",
    # Redirects even python -I to another environment's site-packages.
    "__PYVENV_LAUNCHER__",
)
# A shell left in one of these does not turn the system's programs into a project.
_SYSTEM_FOLDERS = frozenset(
    (
        "/",
        "/bin",
        "/sbin",
        "/etc",
        "/opt",
        "/var",
        "/usr",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local",
        "/usr/local/bin",
    )
)
# No new workspace at one of these: the filter never treats a system folder as a
# project, and temporary work falls back to the temporary ones.
_SHARED_FOLDERS = _SYSTEM_FOLDERS | {"/tmp", "/var/tmp"}
# The launcher wrapper's Python options, for running oc-box's own code again.
ISOLATED = ("-E", "-s", "-B")
_REGISTRY_LIMIT = 1024 * 1024
_LINK_LIMIT = 40
# Fixed names that oc-box, podman or a browser launch looks up on PATH.
_HOST_TOOLS = (
    "python",
    "python3",
    "sh",
    "bash",
    "env",
    "podman",
    "crun",
    "runc",
    "conmon",
    "pasta",
    "slirp4netns",
    "netavark",
    "aardvark-dns",
    "fuse-overlayfs",
    "catatonit",
    "newuidmap",
    "newgidmap",
    "git",
    "ssh",
    "ssh-keygen",
    "age",
    "age-keygen",
    "openssl",
    "certutil",
    "mkcert",
    "curl",
    "mktemp",
    "du",
    "tar",
    "gzip",
    "install-info",
    "journalctl",
    "systemctl",
    "wl-copy",
    "wl-paste",
    "xclip",
    "xdg-open",
    "xdg-mime",
    "xdg-settings",
    "gio",
    "gvfs-open",
    "gnome-open",
    "kfmclient",
    "kde-open",
    "kde-open5",
    "kde-open6",
    "kioclient",
    "kioclient5",
    "kioclient6",
    "kreadconfig",
    "kreadconfig5",
    "kreadconfig6",
    "qdbus",
    "qdbus6",
    "dbus-send",
    "kfm",
    "konqueror",
    "x-www-browser",
    "sensible-browser",
    "www-browser",
    "firefox",
    "mozilla-firefox",
    "mozilla-firebird",
    "firebird",
    "iceweasel",
    "iceape",
    "seamonkey",
    "mozilla",
    "netscape",
    "galeon",
    "epiphany",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "chrome",
    "opera",
    "microsoft-edge",
    "links",
    "elinks",
    "lynx",
    "w3m",
    "getenforce",
    "getsebool",
    "pipx",
    "uv",
    "pigz",
    "unpigz",
    "xz",
    "zstd",
    "opencode",
)
_NAMED_LIMIT = 3


def _home():
    return os.path.realpath(os.path.expanduser("~"))


def _can_be_project(folder, home):
    # Home and its ancestors are never mounted, and hold the user's own tools.
    return folder not in _SYSTEM_FOLDERS and not Path(home).is_relative_to(folder)


def shared_folder(project):
    """Whether a resolved folder is too widely shared to become a workspace."""
    return str(project) in {os.path.realpath(folder) for folder in _SHARED_FOLDERS}


def _argument_projects(arguments):
    for index, argument in enumerate(arguments):
        if argument == "--":
            return
        flag, equals, value = argument.partition("=")
        # argparse also accepts abbreviations of --project, down to --p.
        if len(flag) > 2 and "--project".startswith(flag):
            if not equals:
                value = next(iter(arguments[index + 1 : index + 2]), "")
            yield os.path.expanduser(value)


def _registered_projects():
    """Read-only; an unreadable or damaged registration is skipped."""
    state = os.environ.get("OC_BOX_STATE_HOME")
    if not state:
        base = os.environ.get("XDG_STATE_HOME", "")
        if not os.path.isabs(base):
            base = os.path.expanduser("~/.local/state")
        state = os.path.join(base, "oc-box")
    folder = os.path.join(os.path.expanduser(state), "workspaces")
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        try:
            fd = os.open(
                os.path.join(folder, name, "workspace.json"),
                os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                project = json.loads(stream.read(_REGISTRY_LIMIT))["project"]
        except (OSError, ValueError, LookupError, TypeError, RecursionError):
            continue
        if isinstance(project, str) and os.path.isabs(project):
            yield project


def project_roots(arguments=(), *, bare=True):
    """Real paths of the current, selected and registered project folders.

    Without ``bare`` the current folder counts only when it is marked, so that
    working in a broad folder such as /tmp does not turn it into a project.
    """
    candidates = [*_argument_projects(arguments), *_registered_projects()]
    try:
        current = os.getcwd()
    except OSError:
        pass
    else:
        if bare:
            candidates.append(current)
        candidates.extend(
            str(folder)
            for folder in (Path(current), *Path(current).parents)
            if any(os.path.lexists(folder / name) for name in (_MARKER, ".git"))
        )
    home = _home()
    roots = set()
    for candidate in candidates:
        try:
            real = os.path.realpath(candidate)
        except (OSError, ValueError):
            continue
        if _can_be_project(real, home):
            roots.add(real)
    return roots


def _steps(path):
    """Each location that reading an absolute path passes, one link at a time.

    Ends with None when there are too many links to tell.
    """
    pending = list(Path(path).parts[1:])
    current = "/"
    links = 0
    while pending:
        part = pending.pop(0)
        if part == "..":
            current = os.path.dirname(current)
            continue
        current = os.path.join(current, part)
        yield current
        try:
            target = os.readlink(current)
        except OSError:
            continue
        links += 1
        if links > _LINK_LIMIT:
            yield None
            return
        if os.path.isabs(target):
            current, parts = "/", Path(target).parts[1:]
        else:
            current, parts = os.path.dirname(current), Path(target).parts
        pending[:0] = parts


def inside_project(path, roots):
    """Whether reading an absolute path passes through a project at any step.

    A link inside a project counts even while it points outside, because the
    container can change where it points.
    """
    home = _home()
    for step in _steps(path):
        if step is None or step in roots:
            return True
        if os.path.lexists(os.path.join(step, _MARKER)) and _can_be_project(step, home):
            return True
    return False


def _safe_entry(entry, roots):
    if not os.path.isabs(entry) or inside_project(entry, roots):
        return False
    return not any(
        os.path.islink(tool) and inside_project(tool, roots)
        for tool in (os.path.join(entry, name) for name in _HOST_TOOLS)
    )


# The Windows folders that tools bridging from WSL into Windows call programs in,
# after the folder a drive is mounted on.
_WINDOWS_SYSTEM = re.compile(
    r"/windows(/system32(/windowspowershell/v1\.0|/openssh)?)?/?$", re.IGNORECASE
)
# Those taken off PATH by sanitize(), for browser and ssh children only, and the
# project roots to check them against.
_windows_bridge = []
_bridge_roots = []


def _windows_system(folder):
    """Whether a folder is Windows' own, at the top of a drive."""
    match = _WINDOWS_SYSTEM.search(folder)
    return match is not None and os.path.ismount(folder[: match.start()])


def _without_windows_folders(value):
    """PATH without the Windows folders WSL appends, and the system ones removed.

    There are seventy or more, and checking each for links took over ten seconds
    per command. Nothing oc-box runs lives there, and searching fewer folders
    cannot let a project in.
    """
    if "microsoft" not in os.uname().release.lower():
        return value, []
    if __package__:
        from . import file_preview_host
    else:
        import file_preview_host
    kept = file_preview_host.without_windows_path({"PATH": value})["PATH"]
    remaining = set(kept.split(os.pathsep))
    removed = [part for part in value.split(os.pathsep) if part not in remaining]
    return kept, [part for part in removed if _windows_system(part)]


def with_windows_bridge(env):
    """The environment of a browser or ssh child with the Windows system folders.

    They pass the same check as any PATH folder first. It is slow there, so it
    waits until such a child is about to start.
    """
    folders = [part for part in _windows_bridge if _safe_entry(part, _bridge_roots)]
    if not folders:
        return env
    parts = [env.get("PATH"), *folders]
    return {**env, "PATH": os.pathsep.join(part for part in parts if part)}


def _usable_folder(folder, roots):
    return os.path.isabs(folder) and not inside_project(folder, roots)


def _fix_home():
    """A relative or empty HOME would move with the working folder."""
    home = os.environ.get("HOME")
    if home is None or os.path.isabs(home):
        return []
    try:
        os.environ["HOME"] = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        raise SystemExit("oc-box: HOME must be an absolute path.") from None
    return ["HOME"]


def _check_state_home(arguments):
    """Refuse a registry location of oc-box's own that cannot be relied on."""
    state = os.environ.get("OC_BOX_STATE_HOME")
    if state is None:
        return
    # Empty means unset; taken literally it would name the current folder.
    if state == "":
        del os.environ["OC_BOX_STATE_HOME"]
        return
    folder = os.path.expanduser(state)
    if not os.path.isabs(folder) or inside_project(
        folder, project_roots(arguments, bare=False)
    ):
        # Falling back would silently use another set of workspaces.
        raise SystemExit(
            "oc-box: OC_BOX_STATE_HOME must be an absolute folder outside your "
            "projects."
        )


def _config_in_project(config, roots):
    """The first Podman configuration path inside a project, and that project."""
    base = os.path.join(config, "containers")
    paths = [base, *(os.path.join(base, name) for name in _PODMAN_CONFIG)]
    for name in ("containers.conf.d", "registries.conf.d", "oci/hooks.d", "certs.d"):
        folder = os.path.join(base, name)
        paths.append(folder)
        with contextlib.suppress(OSError):
            paths.extend(os.path.join(folder, item) for item in os.listdir(folder))
    # Certificates sit one level further down, in a folder for each registry.
    certificates = os.path.join(base, "certs.d")
    for folder in [path for path in paths if os.path.dirname(path) == certificates]:
        with contextlib.suppress(OSError):
            paths.extend(os.path.join(folder, item) for item in os.listdir(folder))
    for path in paths:
        if os.path.lexists(path):
            for root in roots:
                if inside_project(path, [root]):
                    return path, root
    return None


def _runs_without_podman(arguments):
    """Commands that never start Podman stay usable to look around and recover."""
    head = list(arguments)
    if "--" in head:
        del head[head.index("--") :]
    if any(argument in ("-h", "--help", "--version") for argument in head):
        return True
    return bool(head) and head[0] in _WITHOUT_PODMAN


def _account_home():
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return None
    return home if os.path.isabs(home) else None


def _check_home(arguments):
    """Refuse a HOME that a project supplies: host programs read settings there."""
    home, account = os.environ.get("HOME"), _account_home()
    if not home or account is None or os.path.realpath(home) == os.path.realpath(account):
        return
    # Only workspaces matter, as a container can write them; a dotfiles
    # repository that HOME names does not. Judged from the account's own home,
    # so that HOME cannot hide a workspace.
    os.environ["HOME"] = account
    try:
        candidates = [*_argument_projects(arguments), *_registered_projects()]
    finally:
        os.environ["HOME"] = home
    with contextlib.suppress(OSError):
        current = Path(os.getcwd())
        candidates.extend(
            str(folder)
            for folder in (current, *current.parents)
            if os.path.lexists(folder / _MARKER)
        )
    real_account = os.path.realpath(account)
    roots = {
        root
        for root in map(os.path.realpath, candidates)
        if _can_be_project(root, real_account)
    }
    if inside_project(home, roots):
        raise SystemExit("oc-box: HOME must not be inside a project folder.")


def _drop_folder_settings(roots):
    """Leave programs their default folders in place of unusable settings."""
    dropped = []
    for name in (*_FOLDER_VARIABLES, *_FILE_VARIABLES):
        value = os.environ.get(name)
        if value is not None and not _usable_folder(value, roots):
            del os.environ[name]
            dropped.append(name)
    config = os.environ.get("XDG_CONFIG_HOME")
    if config is not None and _config_in_project(config, roots):
        del os.environ["XDG_CONFIG_HOME"]
        dropped.append("XDG_CONFIG_HOME")
    for name in _FOLDER_LISTS:
        value = os.environ.get(name)
        if value is None:
            continue
        entries = value.split(os.pathsep)
        kept = [entry for entry in entries if _usable_folder(entry, roots)]
        if kept == entries:
            continue
        if kept:
            os.environ[name] = os.pathsep.join(kept)
        else:
            del os.environ[name]
        # Empty entries alone come from ordinary extra separators.
        if any(entry and entry not in kept for entry in entries):
            dropped.append(name)
    return dropped


def sanitize(arguments=()):
    """Clean this process and its children.

    Return the PATH folders dropped and the settings ignored.
    """
    for name in _PYTHON_VARIABLES:
        os.environ.pop(name, None)
    settings = _fix_home()
    if not _runs_without_podman(arguments):
        _check_home(arguments)
    _check_state_home(arguments)
    roots = project_roots(arguments)
    known = project_roots(arguments, bare=False)
    settings += _drop_folder_settings(known)
    if "XDG_STATE_HOME" in settings:
        # The registry at the default location can name further projects.
        roots |= project_roots(arguments)
        known |= project_roots(arguments, bare=False)
        settings += _drop_folder_settings(known)
    found = None
    if "XDG_CONFIG_HOME" not in os.environ and not _runs_without_podman(arguments):
        found = _config_in_project(
            os.path.join(os.path.expanduser("~"), ".config"), known
        )
    if found:
        path, root = ("".join(c if c.isprintable() else "?" for c in s) for s in found)
        raise SystemExit(
            f"oc-box: the Podman configuration {path} is inside the project folder "
            f"{root}; replace the link with a real copy outside your projects."
        )
    for name in _TEMPORARY_VARIABLES:
        folder = os.environ.get(name)
        # A relative one can move into a project with the working folder.
        if folder and (not os.path.isabs(folder) or inside_project(folder, roots)):
            del os.environ[name]
    value = os.environ.get("PATH")
    if value is None:
        return [], settings
    value, _windows_bridge[:] = _without_windows_folders(value)
    _bridge_roots[:] = roots
    kept, dropped = [], []
    for entry in value.split(os.pathsep):
        if _safe_entry(entry, roots):
            kept.append(entry)
        else:
            dropped.append(entry or ".")
    # An empty PATH would mean the current folder.
    os.environ["PATH"] = os.pathsep.join(kept) or _DEFAULT_PATH
    return list(dict.fromkeys(dropped)), settings


def warns():
    """Whether a note on stderr reaches a person rather than a script or shell."""
    return "COMP_LINE" not in os.environ and bool(sys.stderr and sys.stderr.isatty())


def _announce(dropped):
    names = ", ".join(
        "".join(char if char.isprintable() else "?" for char in name)
        for name in dropped[:_NAMED_LIMIT]
    )
    if len(dropped) > _NAMED_LIMIT:
        names += f" and {len(dropped) - _NAMED_LIMIT} more"
    print(
        "oc-box: ignoring PATH folders that are relative or lead into a project: "
        + names,
        file=sys.stderr,
    )


@contextlib.contextmanager
def sanitized(arguments):
    """Apply sanitize() for the duration of one command."""
    names = (
        "PATH",
        "HOME",
        "OC_BOX_STATE_HOME",
        *_FILE_VARIABLES,
        *_FOLDER_VARIABLES,
        *_FOLDER_LISTS,
        *_TEMPORARY_VARIABLES,
        *_PYTHON_VARIABLES,
    )
    saved = {name: os.environ.get(name) for name in names}
    try:
        dropped, settings = sanitize(arguments)
        if arguments[:1] != ["completion"] and warns():
            if dropped:
                _announce(dropped)
            if settings:
                print(
                    "oc-box: using defaults; not absolute or inside a project: "
                    + ", ".join(settings),
                    file=sys.stderr,
                )
        yield
    finally:
        _windows_bridge.clear()
        _bridge_roots.clear()
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
