"""Build-time integration: full source identity, public PyPI version, resources.

Runtime has no setuptools dependency. Standard builds work from both Git and
the source distribution without version-bump files or local-version suffixes.
"""

import gzip
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile

from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from oc_box import version_info as version
from oc_box.installation import COMPLETION_FILE, MANUAL_FILES, RESOURCE_FILES


def _source_date_epoch():
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if not raw:
        return None
    if not re.fullmatch(r"[0-9]+", raw):
        raise ValueError(
            "Invalid SOURCE_DATE_EPOCH; expected non-negative integer seconds."
        )
    return int(raw)


BUILD = version.get_version_info(ROOT)
if BUILD.get("commit_count") is None or BUILD.get("commit") is None:
    raise RuntimeError(
        "Building oc-box requires full Git history or embedded source-distribution build metadata."
    )
PUBLIC_VERSION = version.public_version(BUILD)
if (
    BUILD.get("release_channel") != version.RELEASE_CHANNEL
    or type(BUILD["commit_count"]) is not int
    or BUILD["commit_count"] < version.VERSION_BASE_COMMIT_COUNT
    or not isinstance(BUILD["commit"], str)
    or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", BUILD["commit"])
    or type(BUILD.get("dirty")) is not bool
    or BUILD["version"]
    != (
        version.source_version(
            BUILD["commit_count"] - version.VERSION_BASE_COMMIT_COUNT
        )
        + "+g"
        + BUILD["commit"][:7]
        + (".dirty" if BUILD["dirty"] else "")
    )
):
    raise RuntimeError(
        "Build metadata does not match the tracked source channel and identity."
    )


class BuildPackage(build_py):
    def find_package_modules(self, package, package_dir):
        return [
            module
            for module in super().find_package_modules(package, package_dir)
            if module[1] not in {"setup", "web_tls_cli", "web_tls_setup"}
        ]

    def run(self):
        super().run()
        package = Path(self.build_lib) / "oc_box"
        for relative in (
            *RESOURCE_FILES,
            *("docs/" + name for name in MANUAL_FILES),
            COMPLETION_FILE,
        ):
            target = package / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        (package / "build-info.json").write_text(
            json.dumps({**BUILD, "distribution_version": PUBLIC_VERSION}, indent=2)
            + "\n"
        )
        (package / "distribution.json").write_text(
            json.dumps(
                {
                    "installer": "python-package",
                    "name": "oc-box",
                    "version": PUBLIC_VERSION,
                }
            )
            + "\n"
        )
        epoch = _source_date_epoch()
        if epoch is not None:
            build_root = Path(self.build_lib)
            entries = sorted(
                build_root.rglob("*"), key=lambda path: len(path.parts), reverse=True
            )
            for entry in entries:
                if entry.is_symlink():
                    raise ValueError(f"Refusing symlink in build output: {entry}")
                os.utime(entry, (epoch, epoch))
            os.utime(build_root, (epoch, epoch))


class SourceDistribution(sdist):
    def make_release_tree(self, base_dir, files):
        super().make_release_tree(base_dir, files)
        # Git history is not part of an sdist; preserve it as metadata instead.
        (Path(base_dir) / "build-info.json").write_text(
            json.dumps(BUILD, indent=2) + "\n"
        )

    def make_archive(
        self, base_name, format, root_dir=None, base_dir=None, owner=None, group=None
    ):
        epoch = _source_date_epoch()
        if format != "gztar" or epoch is None or getattr(self, "dry_run", False):
            return super().make_archive(
                base_name,
                format,
                root_dir=root_dir,
                base_dir=base_dir,
                owner=owner,
                group=group,
            )
        if base_dir is None:
            raise ValueError("Deterministic sdist archive requires base_dir.")
        rel_base = Path(base_dir)
        if (
            rel_base.is_absolute()
            or any(part == ".." for part in rel_base.parts)
            or rel_base.as_posix() in ("", ".")
        ):
            raise ValueError(f"Invalid sdist base_dir: {base_dir!r}")
        root = Path(root_dir) if root_dir is not None else Path.cwd()
        target_root = root / rel_base
        root_stat = target_root.lstat()
        if not stat.S_ISDIR(root_stat.st_mode):
            raise ValueError(f"Expected sdist directory at {target_root}")

        entries = [(rel_base.as_posix(), target_root, True)]
        stack = [(rel_base, target_root)]
        while stack:
            rel_dir, full_dir = stack.pop()
            for child in sorted(full_dir.iterdir(), key=lambda path: path.name):
                st = child.lstat()
                rel_child = rel_dir / child.name
                arcname = rel_child.as_posix()
                if stat.S_ISDIR(st.st_mode):
                    entries.append((arcname, child, True))
                    stack.append((rel_child, child))
                elif stat.S_ISREG(st.st_mode):
                    entries.append((arcname, child, False))
                else:
                    raise ValueError(f"Refusing non-regular sdist member: {arcname}")
        entries.sort(key=lambda item: item[0])

        archive_path = Path(f"{base_name}.tar.gz")
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        with (
            archive_path.open("wb") as raw,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0
            ) as gz,
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar,
        ):
            for arcname, full_path, is_dir in entries:
                tar.inodes.clear()
                info = tar.gettarinfo(str(full_path), arcname=arcname)
                if (
                    info is None
                    or info.isdir() != is_dir
                    or (not is_dir and not info.isfile())
                ):
                    raise ValueError(f"Refusing non-regular sdist member: {arcname}")
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = epoch
                info.devmajor = 0
                info.devminor = 0
                info.pax_headers = {}
                info.mode = (
                    0o755 if info.isdir() else (0o755 if (info.mode & 0o111) else 0o644)
                )
                if is_dir:
                    tar.addfile(info)
                else:
                    with full_path.open("rb") as stream:
                        tar.addfile(info, stream)
        return str(archive_path)


setup(
    version=PUBLIC_VERSION,
    cmdclass={"build_py": BuildPackage, "sdist": SourceDistribution},
)
