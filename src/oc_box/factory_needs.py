"""What a Factory agent may ask for beyond its copy: packages and local services.

The coordinator and the engine both use these checks, so that nothing but a plain
registry or repository name, with at most an exact version, reaches a package
manager: no address, path, file, option or range. Commands are argument lists and
never go through a shell.
"""

import os
import re
import shutil
import subprocess

if __package__:
    from . import factory_relay
else:
    import factory_relay


KINDS = ("python", "npm", "system", "service")
NAMES = 8  # in one request
REASON_BYTES = 160
PER_AGENT, PER_RUN = 5, 12  # requests

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"
_PYTHON = re.compile(rf"({_NAME})(?:==([0-9][A-Za-z0-9.+!]{{0,39}}))?")
_NPM = re.compile(
    rf"((?:@{_NAME}/)?{_NAME})"
    r"(?:@([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:[-+][0-9A-Za-z.+-]{1,40})?))?"
)
# Never ends in "-", which apt-get reads as a removal.
_SYSTEM = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9+._-]{0,98}[A-Za-z0-9+])?")
# A package manager takes a name like this for a file in its working folder.
_FILE = re.compile(
    r"\.(?:whl|egg|zip|tar|gz|bz2|xz|zst|lz|lzma|tgz|tbz2?|txz|tlz|rpm|deb)\Z", re.I
)

_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_ENV = {
    "PATH": _PATH,
    "LANG": "C.UTF-8",
    "HOME": "/root",
    "DEBIAN_FRONTEND": "noninteractive",
}
_MANAGERS = ("zypper", "dnf", "apt-get")


def package(kind, item):
    """``(name, version or None)`` of one valid package, or None."""
    pattern = {"python": _PYTHON, "npm": _NPM, "system": _SYSTEM}.get(kind)
    if (
        pattern is None
        or not isinstance(item, str)
        or not (found := pattern.fullmatch(item))
    ):
        return None
    name, version = (item, None) if kind == "system" else found.groups()
    return None if _FILE.search(name) else (name, version)


def service(item):
    """``(host, port)`` from ``host:port`` or ``[address]:port``, or None."""
    if not isinstance(item, str) or len(item) > 260:
        return None
    try:
        return factory_relay._authority(item)
    except ValueError:
        return None


def spelled(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def parse(kind, items):
    """The asked names in one spelling each, or None when any is not valid."""
    if (
        not isinstance(kind, str)
        or kind not in KINDS
        or not isinstance(items, list)
        or not 0 < len(items) <= (1 if kind == "service" else NAMES)
    ):
        return None
    if kind == "service":
        found = service(items[0])
        return None if found is None else (spelled(*found),)
    if any(package(kind, item) is None for item in items):
        return None
    unique = {key(kind, item): item for item in items}
    return tuple(unique.values())


def key(kind, item):
    """What makes two asked items the same thing, versions aside."""
    if kind == "service":
        return item
    name = package(kind, item)[0]
    # As the Python registry compares names.
    return re.sub(r"[-_.]+", "-", name).lower() if kind == "python" else name


def valid_reason(value):
    return (
        isinstance(value, str)
        and len(value) <= REASON_BYTES
        and bool(value.strip())
        and value.isprintable()
        and len(value.encode()) <= REASON_BYTES
    )


def prepare_commands(base, *, python=(), npm=()):
    """The commands that add approved packages to a copy, after its ``base``
    preparation. ``{venv}`` is the copy's virtual environment and ``{box}`` its
    folder above the checkout, so that nothing lands among the changes."""
    commands = [list(argv) for argv in base]
    if python:
        # The preparation rules make one for these; otherwise keep what the
        # system already offers to the checks.
        if not any(argv[:2] == ["uv", "venv"] or argv[0] == "sh" for argv in commands):
            commands.append(["uv", "venv", "--system-site-packages", "{venv}"])
        commands.append(
            ["uv", "pip", "install", "--no-build", "--python", "{venv}/bin/python"]
            + ["--", *python]
        )
    if npm:
        commands.append(
            ["npm", "install", "--prefix", "{box}", "--no-save", "--no-package-lock"]
            + ["--ignore-scripts", "--", *npm]
        )
    return commands


def _install_argv(manager, names):
    options = {
        "zypper": ["--non-interactive", "install", "--name", "--no-recommends"],
        "dnf": ["install", "-y", "--setopt=install_weak_deps=False"],
        "apt-get": ["install", "-y", "--no-install-recommends", "--no-remove"],
    }[manager]
    return [manager, *options, "--", *names]


def _installed(manager, name, run):
    if manager == "apt-get":
        query = ["dpkg-query", "-W", "-f=${Status}", "--", name]
        done = run(query, stdout=subprocess.PIPE, timeout=60)
        return done.returncode == 0 and done.stdout.endswith(b" ok installed")
    if run(["rpm", "-q", "--quiet", "--", name], timeout=60).returncode == 0:
        return True
    query = ["rpm", "-q", "--quiet", "--whatprovides", "--", name]
    return manager == "dnf" and run(query, timeout=60).returncode == 0


def _known(name, run):
    """apt-get reads an unknown name as a pattern, so it must be a package's own."""
    query = ["apt-cache", "show", "--no-all-versions", "--", name]
    done = run(query, stdout=subprocess.PIPE, timeout=60)
    found = re.findall(rb"(?m)^Package: (.*)$", done.stdout or b"")
    return bool(found) and all(line == name.encode() for line in found)


def install_system(names, *, run=None, which=shutil.which, uid=os.geteuid):
    """Install ``names`` from the distribution's configured repositories.

    Returns ``installed``, ``not-found``, ``failed``, ``unconfirmed``,
    ``unsupported`` or ``not-root``. A package manager is never stopped or run a
    second time, and nothing it prints is kept.
    """
    if parse("system", list(names)) is None:
        return "failed"

    def command(argv, *, stdout=subprocess.DEVNULL, timeout=None):
        return (run or subprocess.run)(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.DEVNULL,
            env=_ENV,
            cwd="/",
            timeout=timeout,
            start_new_session=True,  # no signal meant for the engine reaches it
        )

    if uid() != 0:
        return "not-root"
    manager = next((m for m in _MANAGERS if which(m, path=_PATH)), None)
    if manager is None:
        return "unsupported"
    try:
        if manager == "apt-get":
            command(["apt-get", "update"])  # images ship without package lists
            if not all(_known(name, command) for name in names):
                return "not-found"
    except (OSError, subprocess.SubprocessError):
        return "failed"  # nothing was installed
    try:
        status = command(_install_argv(manager, names)).returncode
        if all(_installed(manager, name, command) for name in names):
            return "installed"
    except (OSError, subprocess.SubprocessError):
        return "unconfirmed"
    if status < 0:
        return "unconfirmed"
    return "not-found" if (manager, status) == ("zypper", 104) else "failed"
