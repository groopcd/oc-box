"""Container-only config refresh; retain installed dependencies when unchanged."""

import io
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
import tempfile


LOCKFILES = ("package-lock.json", "bun.lock", "bun.lockb")
DEPENDENCY_FILES = ("package.json", *LOCKFILES)
PLUGIN_PACKAGE = "@opencode-ai/plugin"
V2_PLUGIN_PACKAGE = "@opencode/plugin"

# Each interval starts at an affected release and ends at its fixed release.
# Keep the existing glob floor (GHSA-3g3m-2fjr-6pw4, GHSA-qxr8-q827-836c).
# GHSA-w3gc-668g-rf8f extends GHSA-ghv9-86vm-4v8m on both cross-spawn majors.
# GHSA-3924-r96c-gp9w extends the earlier minimatch ranges
# (GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4).
# GHSA-7c32-79xj-j3jp has no fix on tar 7.x.
SDK_PATCH_RANGES = (
    ("glob", (9, 0, 0), (14, 0, 6)),
    ("minimatch", (7, 0, 0), (11, 0, 10)),
    ("cross-spawn", (0, 0, 0), (6, 0, 8)),
    ("cross-spawn", (7, 0, 0), (7, 1, 1)),
    ("tar", (0, 0, 0), (8, 0, 2)),
)
SDK_PATCH_PACKAGES = {name for name, _, _ in SDK_PATCH_RANGES}


def sdk_security_overrides(runtime_version):
    # Scope the advisories to the selected SDK. Include the fixed endpoint:
    # npm versions that recheck the already-overridden edge during `ci`
    # must still match that pin. Requirements strictly above it do not match.
    if isinstance(runtime_version, str) and re.fullmatch(
        r"2\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?", runtime_version
    ):
        fixes = {}
        for name, affected, fixed in SDK_PATCH_RANGES:
            floor = ".".join(map(str, affected))
            pin = ".".join(map(str, fixed))
            fixes[f"{name}@>={floor} <={pin}"] = pin
        return {f"{V2_PLUGIN_PACKAGE}@{runtime_version}": fixes}
    return {}


def runtime_manifest(manifest, package, version, security_overrides):
    effective = json.loads(json.dumps(manifest)) if manifest is not None else {}
    effective.setdefault("dependencies", {})[package] = version
    if security_overrides:
        overrides = effective.get("overrides", {})
        # npm selects matching ancestors in insertion order. Put the exact SDK
        # selector ahead of broader rules.
        effective["overrides"] = {**security_overrides, **overrides}
        for selector, fixes in security_overrides.items():
            scoped = overrides.get(selector, {})
            if not isinstance(scoped, dict) or any(
                name in scoped and scoped[name] != fixed
                for name, fixed in fixes.items()
            ):
                raise ValueError("Conflicting OpenCode SDK security override.")
            effective["overrides"][selector] = {**scoped, **fixes}
    return effective


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def sdk_lock_packages(lockfile, version):
    """Verified lock inventory, or None for unknown/affected resolutions."""
    lock = read_json(lockfile)
    if not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3):
        return None
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        return None
    sdk = packages.get(f"node_modules/{V2_PLUGIN_PACKAGE}")
    if not isinstance(sdk, dict) or sdk.get("version") != version:
        return None
    for location, item in packages.items():
        path = PurePosixPath(location)
        if not isinstance(item, dict) or path.is_absolute() or ".." in path.parts:
            return None
        names = sdk_lock_names(location, item)
        if not names & SDK_PATCH_PACKAGES:
            continue
        release = item.get("version")
        # Refuse unknown/prerelease identities rather than treating them as fixed.
        if not isinstance(release, str) or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+", release
        ):
            return None
        triplet = tuple(map(int, release.split(".")))
        if any(
            name in names and affected <= triplet < fixed
            for name, affected, fixed in SDK_PATCH_RANGES
        ):
            return None
    return packages


def sdk_lock_names(location, item):
    names = {PurePosixPath(location).name}
    if isinstance(item.get("name"), str):
        names.add(item["name"])
    return names


def sdk_lock_safe(lockfile, version):
    return sdk_lock_packages(lockfile, version) is not None


def sdk_modules_match(config, version):
    """Check npm's installed inventory and the managed packages on disk."""
    manifest = sdk_lock_packages(config / "package-lock.json", version)
    installed = sdk_lock_packages(config / "node_modules/.package-lock.json", version)
    if manifest is None or installed is None:
        return False
    for location, item in manifest.items():
        if (
            location == f"node_modules/{V2_PLUGIN_PACKAGE}"
            or sdk_lock_names(location, item) & SDK_PATCH_PACKAGES
        ) and location not in installed:
            # npm can omit optional nodes for another platform, but an
            # unlisted on-disk copy is not evidence that the checked version
            # was installed. Even a dangling link is not a clean omission.
            if item.get("optional") is not True or os.path.lexists(config / location):
                return False
    for location, item in installed.items():
        expected = manifest.get(location, {})
        names = sdk_lock_names(location, item) | sdk_lock_names(location, expected)
        if (
            not names & SDK_PATCH_PACKAGES
            and location != f"node_modules/{V2_PLUGIN_PACKAGE}"
        ):
            continue
        path = config / location
        if not path.resolve().is_relative_to(config.resolve()):
            return False
        installed_file = read_json(path / "package.json")
        if (
            expected.get("version") != item.get("version")
            or not isinstance(installed_file, dict)
            or installed_file.get("version") != item.get("version")
        ):
            return False
    return True


def write_cache_state(state_file, state):
    temporary = state_file.with_suffix(".tmp")
    temporary.write_text(json.dumps(state))
    temporary.replace(state_file)


def mark_sdk_installed(home, version):
    config = Path(home) / ".config/opencode"
    state_file = config.parent / ".oc-box-dependencies.json"
    state = read_json(state_file)
    if (
        not isinstance(state, dict)
        or state.get("runtime_version") != version
        or not sdk_modules_match(config, version)
    ):
        return False
    write_cache_state(state_file, {**state, "sdk_installed": True})
    return True


def sdk_only_manifest(manifest, plugin_package=PLUGIN_PACKAGE):
    """True only for the dependency-only manifest generated by OpenCode."""
    return (
        isinstance(manifest, dict)
        and set(manifest) == {"dependencies"}
        and isinstance(manifest["dependencies"], dict)
        and set(manifest["dependencies"]) == {plugin_package}
    )


def native_cli_preferences(config):
    """Return only an owned regular preferences file, without reading its contents."""
    if config.is_symlink():
        return None
    preferences = config / "cli.json"
    try:
        info = preferences.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
    ):
        raise ValueError("Unsafe native CLI preferences file")
    return preferences


_STANDALONE_OWNED_FILES = frozenset(
    ("oc-box-profile.json", "plugins/oc-box-build-permissions.js")
)
_STANDALONE_OWNED_DIRS = (
    "plugins/oc-box-build-permissions",
    "plugins/oc-box-ui-state",
)
_CONTAINER_NOTE_HEADER = "# oc-box environment for this launch"


def _sync_standalone_config(
    config, archive, members, runtime_version, v2, plugin_package
):
    if config.is_symlink():
        raise ValueError("Unsafe standalone config directory")
    config.mkdir(mode=0o700, exist_ok=True)
    config.chmod(0o700)
    resolved_config = config.resolve()

    def _safe_target(rel_name):
        target = config / rel_name
        parent = target.parent
        # Reject symlinked intermediate directories inside ~/.config/opencode.
        cursor = config
        for part in PurePosixPath(rel_name).parts[:-1]:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("Unsafe standalone config path")
        if target.is_symlink():
            raise ValueError("Unsafe standalone config path")
        if parent.exists() and not parent.resolve().is_relative_to(resolved_config):
            raise ValueError("Unsafe standalone config path")
        return target

    member_map = {member.name: member for member in members}
    archive_manifest = (
        json.loads(archive.extractfile(member_map["package.json"]).read())
        if "package.json" in member_map
        else None
    )
    pkg_path = _safe_target("package.json")
    if pkg_path.exists() and not stat.S_ISREG(pkg_path.lstat().st_mode):
        raise ValueError("Unsafe standalone package.json")
    container_manifest = read_json(pkg_path) if pkg_path.exists() else None
    base_manifest = (
        container_manifest if isinstance(container_manifest, dict) else archive_manifest
    )
    security_overrides = sdk_security_overrides(runtime_version)
    effective = (
        runtime_manifest(
            base_manifest, plugin_package, runtime_version, security_overrides
        )
        if runtime_version is not None
        else base_manifest
    )
    source_hash = hashlib.sha256(
        json.dumps(
            {
                "standalone": True,
                "runtime_version": runtime_version,
                **(
                    {"sdk_security_overrides": security_overrides}
                    if security_overrides
                    else {}
                ),
                "manifest": effective,
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    state_file = config.parent / ".oc-box-dependencies.json"
    state = read_json(state_file)
    unchanged_source = (
        isinstance(state, dict) and state.get("source_hash") == source_hash
    )
    modules = config / "node_modules"
    preserve = (
        unchanged_source
        and modules.is_dir()
        and not modules.is_symlink()
        and (
            not security_overrides
            or (
                state.get("sdk_installed") is True
                and sdk_modules_match(config, runtime_version)
            )
        )
    )

    # Replace only oc-box-owned runtime plugin trees and profile; preserve user files.
    for owned_dir in _STANDALONE_OWNED_DIRS:
        target_dir = _safe_target(owned_dir)
        if target_dir.exists():
            if not stat.S_ISDIR(target_dir.lstat().st_mode):
                raise ValueError("Unsafe standalone plugin path")
            shutil.rmtree(target_dir)
    for owned_file in _STANDALONE_OWNED_FILES:
        if owned_file not in member_map:
            stale = _safe_target(owned_file)
            if stale.exists():
                if not stat.S_ISREG(stale.lstat().st_mode):
                    raise ValueError("Unsafe standalone config path")
                stale.unlink()

    for member in members:
        name = member.name
        if name in DEPENDENCY_FILES:
            continue
        if name == "AGENTS.md":
            payload_text = archive.extractfile(member).read().decode("utf-8")
            agents_path = _safe_target("AGENTS.md")
            if not agents_path.exists():
                agents_path.write_text(payload_text, encoding="utf-8")
                agents_path.chmod(0o600)
            else:
                info = agents_path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("Unsafe standalone AGENTS.md")
                existing = agents_path.read_text(encoding="utf-8", errors="replace")
                if _CONTAINER_NOTE_HEADER not in existing:
                    idx = payload_text.find(_CONTAINER_NOTE_HEADER)
                    note_body = (
                        ("\n\n" + payload_text[idx:]) if idx >= 0 else payload_text
                    )
                    agents_path.write_text(existing + note_body, encoding="utf-8")
            continue
        is_owned = name in _STANDALONE_OWNED_FILES or any(
            name.startswith(prefix + "/") for prefix in _STANDALONE_OWNED_DIRS
        )
        target = _safe_target(name)
        if not is_owned and target.exists():
            # Never overwrite user-owned standalone config/plugins/cli.json.
            continue
        if target.exists() and not stat.S_ISREG(target.lstat().st_mode):
            raise ValueError("Unsafe standalone config path")
        target.parent.mkdir(parents=True, exist_ok=True)
        with (
            archive.extractfile(member) as source,
            target.open("wb") as destination,
        ):
            shutil.copyfileobj(source, destination)
        is_preferences = v2 and PurePosixPath(name) == PurePosixPath("cli.json")
        target.chmod(0o600 if is_preferences else member.mode & 0o777)

    if not preserve and effective is not None:
        pkg_target = _safe_target("package.json")
        pkg_target.write_text(json.dumps(effective, indent=2) + "\n", encoding="utf-8")
        if (
            not isinstance(container_manifest, dict)
            or container_manifest.get("dependencies", {}).get(plugin_package)
            != runtime_version
            or effective.get("overrides") != container_manifest.get("overrides")
        ):
            for lock_name in LOCKFILES:
                lock_target = config / lock_name
                if lock_target.is_symlink():
                    raise ValueError("Unsafe standalone lockfile")
                lock_target.unlink(missing_ok=True)

    write_cache_state(
        state_file,
        {
            "source_hash": source_hash,
            "runtime_version": runtime_version,
            **({"sdk_installed": preserve} if security_overrides else {}),
        },
    )
    return preserve


def sync_config(home, payload, runtime_version=None, *, standalone=False):
    v2 = runtime_version is not None and runtime_version.startswith("2.")
    plugin_package = V2_PLUGIN_PACKAGE if v2 else PLUGIN_PACKAGE
    config = Path(home) / ".config/opencode"
    if (v2 or standalone) and config.parent.is_symlink():
        raise ValueError("Unsafe native CLI preferences directory")
    config.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            name = PurePosixPath(member.name)
            if (
                not member.isfile()
                or name.is_absolute()
                or ".." in name.parts
                or "node_modules" in name.parts
                or (
                    v2
                    and name.parts
                    and name.parts[0] == "cli.json"
                    and len(name.parts) != 1
                )
            ):
                raise ValueError("Unsafe config archive entry")
        if standalone:
            return _sync_standalone_config(
                config, archive, members, runtime_version, v2, plugin_package
            )
        # Native V2 writes the user's terminal settings here. Seed from the host
        # only when absent; subsequent refreshes must not reset explicit choices.
        # Retain the whole file opaquely, including unknown/future native settings.
        preferences = native_cli_preferences(config) if v2 else None
        dependencies = {
            member.name: archive.extractfile(member).read()
            for member in members
            if member.name in DEPENDENCY_FILES
        }
        manifest = (
            json.loads(dependencies["package.json"])
            if "package.json" in dependencies
            else None
        )
        previous = read_json(config / "package.json")
        security_overrides = sdk_security_overrides(runtime_version)
        effective = (
            runtime_manifest(
                manifest, plugin_package, runtime_version, security_overrides
            )
            if runtime_version is not None
            else None
        )
        # Compare with the last HOST input, not files that OpenCode legitimately
        # rewrites to match its running SDK. Otherwise a stale host SDK version
        # forces a reinstall on every launch (e.g. host 1.15.11 / runtime 1.19.5).
        source_hash = hashlib.sha256(
            json.dumps(
                {
                    "runtime_version": runtime_version,
                    **(
                        {"sdk_security_overrides": security_overrides}
                        if security_overrides
                        else {}
                    ),
                    "files": {
                        name: hashlib.sha256(value).hexdigest()
                        for name, value in dependencies.items()
                    },
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        state_file = config.parent / ".oc-box-dependencies.json"
        state = read_json(state_file)
        unchanged_source = (
            isinstance(state, dict) and state.get("source_hash") == source_hash
        )
        same_files = (
            not security_overrides and manifest is not None and previous == manifest
        )
        if same_files:
            for name in LOCKFILES:
                try:
                    existing = (
                        (config / name).read_bytes()
                        if (config / name).exists()
                        else None
                    )
                except OSError:
                    existing = None
                    same_files = False
                if existing != dependencies.get(name):
                    same_files = False
        # Upgrade an already bootstrapped workspace without one final reinstall.
        # This applies ONLY to OpenCode's SDK-only generated manifest; custom
        # dependency sets/locks must have recorded matching input or exact files.
        adopt_generated = (
            state is None
            and not security_overrides
            and runtime_version is not None
            and (manifest is None or sdk_only_manifest(manifest, plugin_package))
            and sdk_only_manifest(previous, plugin_package)
            and previous["dependencies"][plugin_package] == runtime_version
            and (
                read_json(config / "node_modules" / plugin_package / "package.json")
                or {}
            ).get("version")
            == runtime_version
        )
        with tempfile.TemporaryDirectory(
            prefix=".oc-box-config-", dir=config.parent
        ) as temp:
            cached = Path(temp) / "node_modules"
            modules = config / "node_modules"
            preserve = (
                (unchanged_source or (state is None and same_files) or adopt_generated)
                and modules.is_dir()
                and not modules.is_symlink()
                and not config.is_symlink()
                and (
                    not security_overrides
                    or (
                        unchanged_source
                        and state.get("sdk_installed") is True
                        and sdk_modules_match(config, runtime_version)
                    )
                )
            )
            generated = {
                name: (config / name).read_bytes()
                for name in DEPENDENCY_FILES
                if preserve and (config / name).is_file()
            }
            if preserve:
                modules.rename(cached)
            try:
                if preferences is not None:
                    # Leave preferences in place even if refresh fails or is
                    # interrupted. Only the rest of the copied profile expires.
                    config.chmod(0o700)
                    preferences.chmod(0o600)
                    for target in config.iterdir():
                        if target == preferences:
                            continue
                        if target.is_dir() and not target.is_symlink():
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                else:
                    if config.is_symlink():
                        config.unlink()
                    elif config.exists():
                        shutil.rmtree(config)
                    config.mkdir(mode=0o700)
                for member in members:
                    if preserve and member.name in DEPENDENCY_FILES:
                        continue
                    is_preferences = v2 and PurePosixPath(member.name) == PurePosixPath(
                        "cli.json"
                    )
                    if preferences is not None and is_preferences:
                        continue
                    target = config / member.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with (
                        archive.extractfile(member) as source,
                        target.open("wb") as destination,
                    ):
                        shutil.copyfileobj(source, destination)
                    target.chmod(0o600 if is_preferences else member.mode & 0o777)
                for name, content in generated.items():
                    (config / name).write_bytes(content)
                if not preserve and effective is not None:
                    # The host manifest may have been generated by an older
                    # OpenCode. Start at the current SDK immediately, retaining
                    # all user-declared dependencies. Mainline need not first
                    # reconcile a stale package-lock from the host installation.
                    (config / "package.json").write_text(
                        json.dumps(effective, indent=2) + "\n"
                    )
                    if (
                        manifest is None
                        or manifest.get("dependencies", {}).get(plugin_package)
                        != runtime_version
                        or effective.get("overrides") != manifest.get("overrides")
                    ):
                        for name in LOCKFILES:
                            (config / name).unlink(missing_ok=True)
            finally:
                if cached.exists():
                    config.mkdir(parents=True, exist_ok=True)
                    cached.rename(config / "node_modules")
        # Record only a successfully applied config. The sidecar remains inside
        # the private container volume and is never trusted for host operations.
        write_cache_state(
            state_file,
            {
                "source_hash": source_hash,
                "runtime_version": runtime_version,
                **({"sdk_installed": preserve} if security_overrides else {}),
            },
        )
        return preserve


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "check-sdk-lock":
        lockfile = Path(os.environ["HOME"]) / ".config/opencode/package-lock.json"
        sys.exit(0 if sdk_lock_safe(lockfile, sys.argv[2]) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "mark-sdk-installed":
        sys.exit(0 if mark_sdk_installed(os.environ["HOME"], sys.argv[2]) else 1)
    standalone_flag = "--standalone" in sys.argv[1:]
    positional = [arg for arg in sys.argv[1:] if arg != "--standalone"]
    reused = sync_config(
        os.environ["HOME"],
        sys.stdin.buffer.read(),
        positional[0] if positional else None,
        standalone=standalone_flag,
    )
    print(
        "Reusing container plugin dependencies."
        if reused
        else "Plugin dependencies will be resolved by OpenCode if needed."
    )
