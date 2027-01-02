"""Read-only, feature-scoped host prerequisites and distro package guidance.

No package manager, network request, Podman operation, or password prompt runs
here. A command found on PATH is not proof of working rootless isolation.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import textwrap

if __package__:
    from . import private_memory
else:
    import private_memory

DISTROS = ("tumbleweed", "leap", "ubuntu", "debian", "fedora", "arch", "alpine")
MANAGERS = {
    "tumbleweed": ("zypper", "install"),
    "leap": ("zypper", "install"),
    "ubuntu": ("apt", "install"),
    "debian": ("apt", "install"),
    "fedora": ("dnf", "install"),
    "arch": ("pacman", "-Syu", "--needed"),
    "alpine": ("apk", "add"),
}
# Shared package names, then distro-specific command providers. OS package names
# are fixed catalog data; /etc/os-release contents never become shell syntax.
COMMON = {
    "podman": "podman",
    "pasta": "passt",
    "age": "age",
    "age-keygen": "age",
    "git": "git",
    "curl": "curl",
    "du": "coreutils",
    "mktemp": "coreutils",
    "bash": "bash",
    "tar": "tar",
    "gzip": "gzip",
    "rg": "ripgrep",
    "node": "nodejs",
    "npm": "npm",
    "ca-certificates": "ca-certificates",
    "catatonit": "catatonit",
    "conmon": "conmon",
    "oci-runtime": "crun",
    "fuse-overlayfs": "fuse-overlayfs",
    "makeinfo": "texinfo",
}
PACKAGES = {
    "tumbleweed": {
        "python": "python3",
        "newuidmap": "shadow",
        "newgidmap": "shadow",
        "pdftotext": "poppler-tools",
        "man": "man",
        "info": "info",
    },
    "leap": {
        "oci-runtime": "runc",
        "python": "python3",
        "newuidmap": "shadow",
        "newgidmap": "shadow",
        "pdftotext": "poppler-tools",
        "man": "man",
        "info": "info",
    },
    "ubuntu": {
        "python": "python3",
        "newuidmap": "uidmap",
        "newgidmap": "uidmap",
        "pdftotext": "poppler-utils",
        "man": "man-db",
        "info": "info",
    },
    "debian": {
        "python": "python3",
        "newuidmap": "uidmap",
        "newgidmap": "uidmap",
        "pdftotext": "poppler-utils",
        "man": "man-db",
        "info": "info",
    },
    "fedora": {
        "python": "python3",
        "newuidmap": "shadow-utils",
        "newgidmap": "shadow-utils",
        "pdftotext": "poppler-utils",
        "man": "man-db",
        "info": "info",
        "curl": "curl-minimal",
    },
    "arch": {
        "python": "python",
        "newuidmap": "shadow",
        "newgidmap": "shadow",
        "pdftotext": "poppler",
        "man": "man-db",
        "info": "texinfo",
    },
    "alpine": {
        "python": "python3",
        "newuidmap": "shadow-subids",
        "newgidmap": "shadow-subids",
        "pdftotext": "poppler-utils",
        "man": "mandoc",
        "info": "texinfo",
    },
}
BASELINE = (
    "bash",
    "ca-certificates",
    "curl",
    "git",
    "python",
    "rg",
    "tar",
    "gzip",
    "node",
    "npm",
    "pdftotext",
)
RUNTIME = ("linux", "python", "podman", "newuidmap", "newgidmap")
CREATE = (*RUNTIME, "pasta", "catatonit", "conmon", "oci-runtime")
FEATURES = {
    "launch": ("OpenCode launch/reset and history sync", (*CREATE, "opencode")),
    "launch-standalone": (
        "Standalone OpenCode launch and reset (no host OpenCode required)",
        CREATE,
    ),
    "private-output": (
        "Private output capture (V2 owning launches and vault-delivered values)",
        ("linux", "python", "memfd"),
    ),
    "maintenance": ("Container maintenance, stop, repair and purge", RUNTIME),
    "history": (
        "History-preserving purge and session deletion",
        ("python", "opencode"),
    ),
    "backup": (
        "Encrypted full/portable backup",
        (*RUNTIME, "age", "age-keygen", "memfd"),
    ),
    "backup-info": (
        "Encrypted backup inspection (no Podman needed)",
        ("linux", "python", "age", "age-keygen", "memfd"),
    ),
    "restore": ("Encrypted workspace restore", (*CREATE, "age", "age-keygen", "memfd")),
    "vault": (
        "Optional encrypted credential vault",
        ("linux", "python", "cryptography"),
    ),
    "studio": (
        "Optional browser Studio (oc-box web)",
        ("linux", "python", "studio"),
    ),
    "github-upgrade": ("GitHub/source installation and upgrades", ("python", "git")),
    "bootstrap": (
        "One-line installer download",
        ("python", "git", "curl", "mktemp", "ca-certificates"),
    ),
    "storage": ("Complete host/private-home disk usage", ("du",)),
    "overlay": ("Optional FUSE overlay storage driver", ("fuse-overlayfs",)),
    "manuals": ("Read installed man/Info manuals", ("man", "info")),
    "docs-build": ("Contributor manual regeneration", ("python", "makeinfo")),
}
PRIVATE_PATHS = {
    "catatonit": ("/usr/libexec/podman/catatonit", "/usr/lib/podman/catatonit"),
    "conmon": ("/usr/libexec/podman/conmon", "/usr/lib/podman/conmon"),
}


class DependencyError(Exception):
    pass


def host_distro(path=Path("/etc/os-release")):
    try:
        values = {}
        for line in path.read_text().splitlines():
            if line.startswith(("ID=", "VERSION_ID=")):
                key, raw = line.split("=", 1)
                words = shlex.split(raw)
                values[key] = words[0] if len(words) == 1 else ""
        ident = values.get("ID", "")
    except (OSError, ValueError):
        return None
    return {
        "opensuse-tumbleweed": "tumbleweed",
        "opensuse-slowroll": "tumbleweed",
        "opensuse-leap": "leap",
        "opensuse": "leap",
        "archlinux": "arch",
        **{name: name for name in DISTROS},
    }.get(ident)


def package_names(distro, keys):
    mapping = {
        **COMMON,
        **PACKAGES[distro],
    }
    return sorted({mapping[key] for key in keys if key in mapping})


def install_commands(distro, keys):
    if distro not in DISTROS:
        return []
    packages = package_names(distro, keys)
    if not packages:
        return []
    prefix = "sudo "
    command = prefix + shlex.join([*MANAGERS[distro], *packages])
    if distro in ("ubuntu", "debian"):
        command = "sudo apt update && " + command
    elif distro in ("tumbleweed", "leap"):
        command = "sudo zypper refresh && " + command
    return [command]


def baseline_install(distro):
    """Existing automatic container setup, using the same tested providers.

    Ctrl+C during setup kills the package manager, and what it leaves behind
    makes every later attempt fail. Each repair does nothing on a clean system.
    """
    packages = package_names(distro, BASELINE)
    suffix = ""
    if distro in ("tumbleweed", "leap"):
        # After a restart the stale lock's PID belongs to another process.
        prefix = (
            "grep -qsx zypper /proc/[0-9]*/comm || rm -f /run/zypp.pid; "
            "zypper -n refresh && zypper -n install "
        )
    elif distro in ("ubuntu", "debian"):
        # apt cannot fetch a package dpkg was unpacking while others have unmet
        # dependencies, so its archive is handed to dpkg directly.
        prefix = (
            "export DEBIAN_FRONTEND=noninteractive; "
            "dpkg --force-confdef --force-confold --configure -a || :; "
            "apt-get update && { "
            "broken=$(dpkg-query -W -f='${db:Status-Eflag} ${binary:Package}\\n' "
            "| sed -n 's/^reinstreq //p'); "
            '[ -z "$broken" ] || (d=$(mktemp -d) && cd "$d" '
            "&& apt-get download $broken "
            "&& dpkg --force-confdef --force-confold -i ./*.deb; "
            'rm -rf "$d") || :; } '
            "&& apt-get install -y --no-install-recommends --no-remove --fix-broken "
            "&& apt-get install -y --no-install-recommends "
        )
    elif distro == "fedora":
        prefix = "dnf install -y "
    elif distro == "arch":
        # pacman makes a package's database folder before extracting it, and
        # --needed then skips the half-written package. The marker keeps their
        # names until a reinstallation succeeds.
        prefix = (
            "m=/var/lib/oc-box-reinstall; "
            "if ! grep -qsx pacman /proc/[0-9]*/comm; then "
            "[ ! -e /var/lib/pacman/db.lck ] "
            "|| { : >>$m && rm -f /var/lib/pacman/db.lck; }; "
            "for e in /var/lib/pacman/local/*-*-*; do "
            'if [ -d "$e" ] && ! { [ -s "$e/desc" ] && [ -e "$e/files" ]; }; then '
            'n=${e##*/}; n=${n%-*}; echo "${n%-*}" >>$m && rm -rf "$e"; fi; done; fi; '
            "o=; broken=; [ ! -e $m ] || { o='--overwrite=*'; broken=$(cat $m); }; "
            'pacman -Syu --noconfirm --needed ${o:+"$o"} '
        )
        suffix = " $broken && rm -f $m"
    elif distro == "alpine":
        prefix = "apk add --no-cache "
        packages.extend(["libstdc++", "libgcc"])
    else:
        raise ValueError("Unknown container distro")
    return prefix + shlex.join(packages) + suffix


def executable(key):
    names = ("crun", "runc") if key == "oci-runtime" else (key,)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for path in PRIVATE_PATHS.get(key, ()):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def probe(key):
    if key == "linux":
        return platform.system() == "Linux", "Linux host required"
    if key == "python":
        return sys.version_info >= (3, 10), "Running Python must be 3.10 or newer"
    if key == "memfd":
        try:
            private_memory.check()
            return True, "Linux anonymous memory-file support"
        except OSError:
            return False, private_memory.error_message()
    if key == "cryptography":
        if __package__:
            from .vault import VaultError, crypto
        else:
            from vault import VaultError, crypto
        try:
            crypto()
            return (
                True,
                "Optional cryptography APIs available in this Python installation",
            )
        except (ImportError, ValueError, RuntimeError, VaultError):
            return False, "Install the vault extra in this oc-box installation"
    if key == "studio":
        if __package__:
            from .installation import studio_installed
        else:
            from installation import studio_installed
        present = studio_installed(Path(__file__).resolve().parent)
        return (
            present,
            (
                "Optional Studio web interface files available in this oc-box release"
                if present
                else "Install optional Studio support in this oc-box release"
            ),
        )
    if key == "ca-certificates":
        import ssl

        try:
            paths = ssl.get_default_verify_paths()
            # OpenSSL loads hashed CA directories lazily; zero preloaded CAs
            # alone is not evidence that Fedora's system trust store is absent.
            present = ssl.create_default_context().cert_store_stats()["x509_ca"] > 0
            if not present and paths.capath:
                present = any(Path(paths.capath).glob("????????.[0-9]"))
            if not present:
                # Some distro OpenSSL builds use a system-trust backend rather
                # than loading roots into Python's in-memory context up front.
                for bundle in (
                    paths.cafile,
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/var/lib/ca-certificates/ca-bundle.pem",
                ):
                    if (
                        bundle
                        and Path(bundle).is_file()
                        and b"-----BEGIN CERTIFICATE-----" in Path(bundle).read_bytes()
                    ):
                        present = True
                        break
            return present, "Trusted HTTPS CA certificates for downloads"
        except (OSError, ssl.SSLError):
            return False, "HTTPS trust store unavailable"
    found = executable(key)
    if not found:
        return False, "Command unavailable: " + key
    if key == "du":
        try:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
            result = subprocess.run(
                [found, "--version"],
                capture_output=True,
                timeout=5,
                env=env,
            )
            if result.returncode or b"GNU coreutils" not in result.stdout:
                probe_res = subprocess.run(
                    [
                        found,
                        "--summarize",
                        "--one-file-system",
                        "--block-size=1",
                        "--",
                        "/dev/null",
                    ],
                    capture_output=True,
                    timeout=5,
                    env=env,
                )
                if probe_res.returncode or not re.fullmatch(
                    rb"[0-9]{1,16}\t/dev/null\n", probe_res.stdout
                ):
                    return (
                        False,
                        "GNU du required; BusyBox du lacks the byte-counting options used here",
                    )
        except (OSError, subprocess.SubprocessError):
            return False, "Cannot verify GNU du"
    if key == "pasta":
        try:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
            result = subprocess.run(
                [found, "--help"],
                capture_output=True,
                timeout=5,
                env=env,
            )
            help_text = result.stdout + result.stderr
            missing_flags = [
                flag
                for flag in ("--no-map-gw", "--map-host-loopback")
                if flag.encode("ascii") not in help_text
            ]
            if result.returncode or missing_flags:
                flags = ", ".join(missing_flags) or "--no-map-gw, --map-host-loopback"
                return (
                    False,
                    f"pasta lacks required {flags} support; upgrade passt (e.g., Ubuntu 26.04+, Debian 13+, or a newer passt package)",
                )
        except (OSError, subprocess.SubprocessError):
            return False, "Cannot verify pasta --no-map-gw/--map-host-loopback support"
    return True, "Command available: " + key


def extra_guidance(keys):
    lines = []
    if "opencode" in keys:
        lines.append(
            "Install host OpenCode 1.x or 2.x: https://opencode.ai/docs/#install or https://opencode.ai/v2/docs/"
        )
    if "cryptography" in keys:
        lines.extend(
            [
                "uv: uv tool install --force 'oc-box[vault]'",
                "pipx: pipx inject oc-box 'cryptography>=51.0.1'",
                "GitHub: oc-box upgrade --vault; source checkout: install.py --with-vault",
            ]
        )
    if "studio" in keys:
        lines.append(
            "GitHub: oc-box upgrade --studio; source checkout: install.py --with-studio"
        )
    if "memfd" in keys:
        lines.append(private_memory.error_message())
    return lines


def missing_message(label, keys, *, distro=None):
    distro = host_distro() if distro is None else distro
    lines = [
        label
        + " unavailable; missing/incompatible prerequisites: "
        + ", ".join(keys)
        + "."
    ]
    lines.extend(
        "Install on this OS: " + command for command in install_commands(distro, keys)
    )
    if distro is None:
        lines.append(
            "Unrecognized host distro; install the listed command providers with your OS package manager."
        )
    lines.extend(extra_guidance(keys))
    lines.append("Run 'oc-box doctor' for feature-specific dependency details.")
    return "\n".join(lines)


def require(feature):
    label, keys = FEATURES[feature]
    missing = [key for key in keys if not probe(key)[0]]
    if missing:
        raise DependencyError(missing_message(label, missing))


def report(selected=None):
    distro = host_distro()
    in_container = os.environ.get("OC_BOX_CONTAINER") == "1"
    cache = {}
    features = []
    for name in selected or FEATURES:
        label, keys = FEATURES[name]
        results = []
        for key in keys:
            if key not in cache:
                cache[key] = probe(key)
            available, detail = cache[key]
            results.append({"id": key, "available": available, "detail": detail})
        missing = [item["id"] for item in results if not item["available"]]
        guidance = extra_guidance(missing)
        packages = package_names(distro, missing) if distro else []
        commands = install_commands(distro, missing)
        features.append(
            {
                "id": name,
                "label": label,
                "available": not missing,
                "dependencies": results,
                "missing": missing,
                "packages": packages,
                "install_commands": commands,
                "guidance": guidance,
            }
        )
    return {
        "schema_version": 1,
        "scope": "current-container" if in_container else "host",
        "distro": distro,
        "features": features,
        "notes": [
            "Reports the OS running doctor, not a selected workspace distro.",
            "Checks prerequisites only; rootless Podman, subordinate IDs, cgroup delegation, terminal access and filesystem support are checked by feature commands.",
            "Container baseline tools (Bash, certificates, curl, Git, Python, ripgrep, tar/gzip, Node/npm and PDF tools) are installed automatically inside each workspace; uv and matching OpenCode are bootstrapped there.",
            "Optional feature failures do not disable unrelated functionality; FUSE overlay is optional when kernel overlay works.",
            "V2 owning launches require private-output even with --no-vault; ordinary V1 launches without vault values do not.",
        ],
    }


def parser():
    result = argparse.ArgumentParser(
        prog="oc-box doctor",
        description="Read-only dependency report with feature-specific OS installation guidance.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.fill(
            "Features: " + ", ".join(FEATURES) + ".", width=78, break_on_hyphens=False
        ),
    )
    output = result.add_mutually_exclusive_group()
    output.add_argument(
        "--json", action="store_true", help="emit a machine-readable dependency report"
    )
    output.add_argument(
        "--table",
        action="store_true",
        help="show feature status and OS packages in tables",
    )
    result.add_argument(
        "--feature",
        action="append",
        choices=tuple(FEATURES),
        metavar="FEATURE",
        help="check one feature; repeatable (default: report all, base exit status on launch)",
    )
    return result


def _table(data, checked):
    if __package__:
        from . import cli_table
    else:
        import cli_table

    rows = []
    details = []
    for feature in data["features"]:
        name = feature["id"]
        rows.append(
            (
                name,
                "available" if feature["available"] else "unavailable",
                ", ".join(feature["missing"]) or "-",
                ", ".join(feature["packages"])
                or (
                    "unknown" if feature["missing"] and data["distro"] is None else "-"
                ),
            )
        )
        details.extend(
            (name, "Missing/incompatible", item["detail"])
            for item in feature["dependencies"]
            if not item["available"]
        )
        details.extend(
            (name, "Install on this OS", command)
            for command in feature["install_commands"]
        )
        details.extend((name, "Guidance", line) for line in feature["guidance"])
        if feature["missing"] and data["distro"] is None:
            details.append(
                (
                    name,
                    "Guidance",
                    "Use the OS package manager for the listed providers.",
                )
            )
    sections = [
        cli_table.fields(
            {
                "Scope": data["scope"],
                "Distro": data["distro"] or "unrecognized distro",
                "Exit status checks": ", ".join(checked),
            }
        ),
        cli_table.render(
            ("FEATURE", "STATUS", "MISSING/INCOMPATIBLE", "OS PACKAGES"), rows
        ),
    ]
    if details:
        sections.append(cli_table.render(("FEATURE", "KIND", "DETAILS"), details))
    sections.append(cli_table.render(("NOTES",), [(line,) for line in data["notes"]]))
    return "\n\n".join(sections)


def cli(argv):
    args = parser().parse_args(argv)
    data = report(args.feature)
    checked = args.feature or ["launch"]
    if args.json:
        print(json.dumps(data, indent=2))
    elif args.table:
        print(_table(data, checked))
    else:
        print(
            f"Dependencies on {data['scope']} OS: {data['distro'] or 'unrecognized distro'}"
        )
        for feature in data["features"]:
            status = "available" if feature["available"] else "unavailable"
            print(f"\n{feature['id']}: {status} — {feature['label']}")
            for item in feature["dependencies"]:
                if not item["available"]:
                    print("  Missing/incompatible: " + item["detail"])
            for command in feature["install_commands"]:
                print("  Install on this OS: " + command)
            for line in feature["guidance"]:
                print("  " + line)
            if (
                feature["packages"] == []
                and feature["missing"]
                and data["distro"] is None
            ):
                print(
                    "  Unrecognized distro; use its package manager for the listed providers."
                )
        print("\n" + "\n".join(data["notes"]))
    return int(
        any(not item["available"] for item in data["features"] if item["id"] in checked)
    )
