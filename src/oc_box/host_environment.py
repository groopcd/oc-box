"""Keep project folders, which their containers can write, out of host lookups."""

import contextlib
import json
import os
from pathlib import Path
import stat
import sys

_MARKER = ".oc-box-id"
_DEFAULT_PATH = "/usr/bin:/bin"
# In the order tempfile reads them.
_TEMPORARY_VARIABLES = ("TMPDIR", "TEMP", "TMP")
_PYTHON_VARIABLES = (
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONPYCACHEPREFIX",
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
_REGISTRY_LIMIT = 1024 * 1024
_NAMED_LIMIT = 3


def _home():
    return os.path.realpath(os.path.expanduser("~"))


def _can_be_project(folder, home):
    # Home and its ancestors are never mounted, and hold the user's own tools.
    return folder not in _SYSTEM_FOLDERS and not Path(home).is_relative_to(folder)


def _argument_projects(arguments):
    for index, argument in enumerate(arguments):
        if argument == "--":
            return
        flag, equals, value = argument.partition("=")
        # argparse also accepts abbreviations of --project.
        if len(flag) > 3 and "--project".startswith(flag):
            if not equals:
                value = next(iter(arguments[index + 1 : index + 2]), "")
            yield os.path.expanduser(value)


def _registered_projects():
    """Read-only; an unreadable or damaged registration is skipped."""
    state = os.environ.get("OC_BOX_STATE_HOME")
    if state is None:
        state = os.path.join(
            os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")),
            "oc-box",
        )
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


def project_roots(arguments=()):
    """Real paths of the current, selected and registered project folders."""
    candidates = [*_argument_projects(arguments), *_registered_projects()]
    try:
        current = os.getcwd()
    except OSError:
        pass
    else:
        candidates.append(current)
        candidates.extend(
            str(folder)
            for folder in Path(current).parents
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


def inside_project(path, roots):
    """Whether path, or any folder on the way to it, lies in a project."""
    home = _home()
    # Each prefix, so that neither an aliased project folder nor a link inside
    # it that currently points outside counts as safe.
    for prefix in (Path(path), *Path(path).parents):
        real = os.path.realpath(prefix)
        if not roots.isdisjoint((real, *map(str, Path(real).parents))):
            return True
        if os.path.lexists(os.path.join(real, _MARKER)) and _can_be_project(real, home):
            return True
    return False


def sanitize(arguments=()):
    """Clean this process and its children; return the PATH folders dropped."""
    for name in _PYTHON_VARIABLES:
        os.environ.pop(name, None)
    roots = project_roots(arguments)
    for name in _TEMPORARY_VARIABLES:
        folder = os.environ.get(name)
        # A relative one can move into a project with the working folder.
        if folder and (not os.path.isabs(folder) or inside_project(folder, roots)):
            del os.environ[name]
    value = os.environ.get("PATH")
    if value is None:
        return []
    kept, dropped = [], []
    for entry in value.split(os.pathsep):
        if os.path.isabs(entry) and not inside_project(entry, roots):
            kept.append(entry)
        else:
            dropped.append(entry or ".")
    # An empty PATH would mean the current folder.
    os.environ["PATH"] = os.pathsep.join(kept) or _DEFAULT_PATH
    return list(dict.fromkeys(dropped))


def _announce(dropped):
    names = ", ".join(
        "".join(char if char.isprintable() else "?" for char in name)
        for name in dropped[:_NAMED_LIMIT]
    )
    if len(dropped) > _NAMED_LIMIT:
        names += f" and {len(dropped) - _NAMED_LIMIT} more"
    print(
        "oc-box: ignoring PATH folders that are relative or inside a project: " + names,
        file=sys.stderr,
    )


@contextlib.contextmanager
def sanitized(arguments):
    """Apply sanitize() for the duration of one command."""
    names = ("PATH", *_TEMPORARY_VARIABLES, *_PYTHON_VARIABLES)
    saved = {name: os.environ.get(name) for name in names}
    try:
        dropped = sanitize(arguments)
        completing = "COMP_LINE" in os.environ or arguments[:1] == ["completion"]
        if dropped and not completing and sys.stderr and sys.stderr.isatty():
            _announce(dropped)
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
