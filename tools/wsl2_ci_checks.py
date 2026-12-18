#!/usr/bin/env python3
"""Sanitized WSL2 acceptance checks executed inside the dedicated WSL2 distro.

Runs strictly as an unprivileged user against synthetic temporary state on the
WSL2 Linux ext4 filesystem (and explicit /mnt/c boundary probes in Phase 3).
Never touches real host workspaces or real credentials.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pty
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
from unittest.mock import patch
from urllib.parse import urlsplit


SYNTHETIC_PASSPHRASE = "Synthetic-WSL2-Vault-Passphrase-2026!"
SYNTHETIC_SECRET_NAME = "SYNTHETIC_WSL2_KEY"
SYNTHETIC_SECRET_VALUE = "sk-synthetic-wsl2-000000000000"


def _run(cmd, *, cwd=None, env=None, timeout=300, check=True):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        tail = "\n".join(proc.stdout.splitlines()[-40:])
        raise RuntimeError(
            f"command failed (exit={proc.returncode}): {' '.join(map(str, cmd))}\n{tail}"
        )
    return proc


def _run_pty_prompts(cmd, responses, *, env, cwd=None, timeout=60):
    """Run an interactive CLI with a real controlling TTY (/dev/tty)."""
    master_fd, slave_fd = pty.openpty()

    def _preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        preexec_fn=_preexec,
    )
    os.close(slave_fd)

    output = bytearray()
    idx = 0
    search_pos = 0
    deadline = time.monotonic() + timeout
    try:
        while True:
            if time.monotonic() > deadline:
                proc.kill()
                raise TimeoutError(
                    f"PTY command timed out after {timeout}s: {' '.join(map(str, cmd))}\n"
                    f"captured={output.decode('utf-8', 'replace')[-400:]}"
                )
            ready, _, _ = select.select([master_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                output.extend(chunk)
                if idx < len(responses):
                    prompt_needle, answer = responses[idx]
                    needle_bytes = prompt_needle.encode("utf-8")
                    found = output.find(needle_bytes, search_pos)
                    if found != -1:
                        time.sleep(0.05)
                        os.write(master_fd, (answer + "\n").encode("utf-8"))
                        search_pos = found + len(needle_bytes)
                        idx += 1
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=10)
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    text = output.decode("utf-8", "replace")
    if rc != 0:
        raise RuntimeError(
            f"PTY command failed (exit={rc}): {' '.join(map(str, cmd))}\n{text[-600:]}"
        )
    if idx != len(responses):
        raise RuntimeError(
            f"PTY prompts incomplete ({idx}/{len(responses)}): {' '.join(map(str, cmd))}\n{text[-600:]}"
        )
    return text


def _base_env(home_dir: Path, extra_path: list[Path] | None = None):
    uid = os.getuid()
    runtime_dir = f"/run/user/{uid}"
    parts = [str(p) for p in (extra_path or [])]
    parts.append(os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"))
    env = {
        "HOME": str(home_dir),
        "USER": os.environ.get("USER", "tester"),
        "LOGNAME": os.environ.get("LOGNAME", "tester"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": ":".join(parts),
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
        "XDG_DATA_HOME": str(home_dir / ".local" / "share"),
        "XDG_CONFIG_HOME": str(home_dir / ".config"),
        "XDG_STATE_HOME": str(home_dir / ".local" / "state"),
        "XDG_CACHE_HOME": str(home_dir / ".cache"),
        "TERM": "xterm-256color",
    }
    return env


def _verify_install_py(repo: Path, work: Path, opencode_bin: Path):
    install_home = work / "install-home"
    install_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = _base_env(
        install_home, [install_home / ".local" / "bin", opencode_bin.parent]
    )

    _run([sys.executable, str(repo / "install.py")], cwd=repo, env=env, timeout=300)

    launcher = install_home / ".local" / "bin" / "oc-box"
    if not launcher.is_file():
        raise RuntimeError(f"install.py did not create {launcher}")

    ver = _run([str(launcher), "--version"], env=env, timeout=30).stdout.strip()
    doc_raw = _run([str(launcher), "doctor", "--json"], env=env, timeout=30).stdout
    doc = json.loads(doc_raw)

    features = {f["id"]: bool(f["available"]) for f in doc.get("features", [])}
    missing_core = [
        fid
        for fid in ("launch", "vault", "backup", "restore", "storage", "overlay")
        if not features.get(fid, False)
    ]
    if missing_core:
        raise RuntimeError(
            f"oc-box doctor missing core features in WSL2: {missing_core}\n{doc_raw}"
        )

    return {
        "launcher_version": ver,
        "doctor_distro": doc.get("distro"),
        "doctor_scope": doc.get("scope"),
        "doctor_features": features,
        "install_home": str(install_home),
        "launcher_path": str(launcher),
    }


def _verify_wheel_install(repo: Path, work: Path, opencode_bin: Path):
    build_venv = work / "wheel-build-venv"
    install_venv = work / "wheel-install-venv"
    wheel_dir = work / "wheel-dist"
    wheel_dir.mkdir(parents=True, exist_ok=True)

    _run([sys.executable, "-m", "venv", str(build_venv)], timeout=60)
    build_py = build_venv / "bin" / "python"
    _run([str(build_py), "-m", "pip", "install", "--quiet", "build"], timeout=180)
    _run(
        [
            str(build_py),
            "-m",
            "build",
            "--wheel",
            "--outdir",
            str(wheel_dir),
            str(repo),
        ],
        timeout=180,
    )
    wheels = sorted(wheel_dir.glob("oc_box-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"expected 1 wheel, found: {wheels}")

    _run([sys.executable, "-m", "venv", str(install_venv)], timeout=60)
    inst_py = install_venv / "bin" / "python"
    _run([str(inst_py), "-m", "pip", "install", "--quiet", str(wheels[0])], timeout=240)

    wheel_home = work / "wheel-home"
    wheel_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = _base_env(wheel_home, [install_venv / "bin", opencode_bin.parent])

    wheel_cli = install_venv / "bin" / "oc-box"
    ver = _run([str(wheel_cli), "--version"], env=env, timeout=30).stdout.strip()
    # Verify default runtime extras installed and ordinary CLI imports stay lazy.
    _run(
        [
            str(inst_py),
            "-B",
            "-c",
            (
                "import cryptography, textual, pyte, sys; "
                "import oc_box.oc_box; "
                "print('WHEEL_DEFAULT_DEPS_OK')"
            ),
        ],
        env=env,
        timeout=30,
    )
    # Verify lazy import hygiene in a clean process (ordinary CLI import does not eagerly import textual/cryptography).
    _run(
        [
            str(inst_py),
            "-B",
            "-c",
            (
                "import sys, oc_box.oc_box; "
                "assert 'textual' not in sys.modules, 'textual imported eagerly'; "
                "assert 'cryptography' not in sys.modules, 'cryptography imported eagerly'; "
                "print('LAZY_CLI_IMPORT_OK')"
            ),
        ],
        env=env,
        timeout=30,
    )
    return {
        "wheel_name": wheels[0].name,
        "wheel_cli_version": ver,
        "wheel_venv_python": str(inst_py),
    }


def _verify_vault_pty(launcher: Path, work: Path, opencode_bin: Path):
    vault_home = work / "vault-home"
    vault_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = _base_env(vault_home, [launcher.parent, opencode_bin.parent])

    _run_pty_prompts(
        [str(launcher), "secrets", "init"],
        [
            ("New vault passphrase (", SYNTHETIC_PASSPHRASE),
            ("Confirm vault passphrase:", SYNTHETIC_PASSPHRASE),
        ],
        env=env,
    )

    vault_file = (
        vault_home / ".local" / "share" / "oc-box" / "credentials" / "vault.json"
    )
    vault_dir = vault_file.parent
    dir_mode = stat.S_IMODE(vault_dir.lstat().st_mode)
    file_stat = vault_file.lstat()
    file_mode = stat.S_IMODE(file_stat.st_mode)

    if dir_mode != 0o700:
        raise RuntimeError(f"expected vault dir 0700, got {oct(dir_mode)}")
    if file_mode != 0o600:
        raise RuntimeError(f"expected vault.json 0600, got {oct(file_mode)}")
    if file_stat.st_nlink != 1:
        raise RuntimeError(f"expected st_nlink==1, got {file_stat.st_nlink}")

    _run_pty_prompts(
        [str(launcher), "secrets", "set", SYNTHETIC_SECRET_NAME],
        [
            ("Vault passphrase:", SYNTHETIC_PASSPHRASE),
            ("Secret value:", SYNTHETIC_SECRET_VALUE),
            ("Confirm secret value:", SYNTHETIC_SECRET_VALUE),
        ],
        env=env,
    )

    raw_cipher = vault_file.read_text(encoding="utf-8")
    if SYNTHETIC_SECRET_VALUE in raw_cipher or SYNTHETIC_PASSPHRASE in raw_cipher:
        raise RuntimeError("vault.json contained plaintext secret or passphrase")

    list_out = _run_pty_prompts(
        [str(launcher), "secrets", "list"],
        [("Vault passphrase:", SYNTHETIC_PASSPHRASE)],
        env=env,
    )
    if SYNTHETIC_SECRET_NAME not in list_out:
        raise RuntimeError(f"vault list missing {SYNTHETIC_SECRET_NAME}: {list_out!r}")

    _run_pty_prompts(
        [str(launcher), "secrets", "remove", SYNTHETIC_SECRET_NAME],
        [("Vault passphrase:", SYNTHETIC_PASSPHRASE)],
        env=env,
    )

    # Verify fail-closed refusal when vault parent directory has lax 0777 permissions.
    lax_data = work / "lax-xdg-data"
    lax_dir = lax_data / "oc-box" / "credentials"
    lax_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(lax_dir, 0o777)
    lax_env = dict(env, XDG_DATA_HOME=str(lax_data))
    lax_proc = _run(
        [str(launcher), "secrets", "init"], env=lax_env, check=False, timeout=20
    )
    if lax_proc.returncode == 0:
        raise RuntimeError("vault init unexpectedly succeeded on 0777 directory")

    return {
        "vault_dir_mode": oct(dir_mode),
        "vault_file_mode": oct(file_mode),
        "vault_ciphertext_clean": True,
        "vault_lax_dir_refused": True,
    }


def _verify_unit_and_smokes(
    repo: Path, venv_py: Path, opencode_v1: Path, opencode_v2: Path, work: Path
):
    smoke_home = work / "smoke-home"
    smoke_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Match ci.yml: put unmodified OpenCode V1 on PATH and pass V2 explicitly via --opencode.
    env = _base_env(smoke_home, [venv_py.parent, opencode_v1.parent])
    env["PYTHONPATH"] = str(repo / "src")

    unit_modules = [
        "tests.test_vault",
        "tests.test_dependencies",
        "tests.test_workspace_identity",
    ]
    _run(
        [str(venv_py), "-B", "-m", "unittest", *unit_modules],
        cwd=repo,
        env=env,
        timeout=180,
    )

    _run(
        [str(venv_py), "-B", str(repo / "tests/smoke_mainline.py")],
        cwd=repo,
        env=env,
        timeout=240,
    )
    passed_smokes = ["tests/smoke_mainline.py"]

    smokes = [
        "tests/smoke_v2.py",
        "tests/smoke_global_vault.py",
        "tests/smoke_web_studio_live_v2.py",
        "tests/smoke_build_permissions_v2.py",
    ]
    for smoke in smokes:
        _run(
            [str(venv_py), "-B", str(repo / smoke), "--opencode", str(opencode_v2)],
            cwd=repo,
            env=env,
            timeout=240,
        )
        passed_smokes.append(smoke)

    return {
        "unit_modules_passed": unit_modules,
        "v1_and_v2_smokes_passed": passed_smokes,
    }


def cmd_phase2(args):
    if os.geteuid() == 0:
        raise SystemExit("phase2 must run as an unprivileged user")
    repo = Path(args.repo).resolve()
    opencode_v1 = Path(args.opencode_v1).resolve()
    opencode_v2 = Path(args.opencode_v2).resolve()
    work = Path(args.work_dir).resolve()
    report_path = Path(args.report).resolve()

    if work.exists():
        shutil.rmtree(work)
    work.mkdir(mode=0o700, parents=True)

    opencode_v1_ver = _run([str(opencode_v1), "--version"], timeout=30).stdout.strip()
    opencode_v2_ver = _run([str(opencode_v2), "--version"], timeout=30).stdout.strip()
    commit = _run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], timeout=15
    ).stdout.strip()

    install_res = _verify_install_py(repo, work, opencode_v2)
    wheel_res = _verify_wheel_install(repo, work, opencode_v2)
    vault_res = _verify_vault_pty(Path(install_res["launcher_path"]), work, opencode_v2)
    smoke_res = _verify_unit_and_smokes(
        repo, Path(wheel_res["wheel_venv_python"]), opencode_v1, opencode_v2, work
    )

    report = {
        "phase": "phase-2-install-doctor-vault-smoke",
        "tested_commit": commit,
        "opencode_v1_version": opencode_v1_ver,
        "opencode_v2_version": opencode_v2_ver,
        "install_py": {
            "launcher_version": install_res["launcher_version"],
            "doctor_distro": install_res["doctor_distro"],
            "doctor_scope": install_res["doctor_scope"],
            "doctor_features": install_res["doctor_features"],
        },
        "wheel_install": {
            "wheel_name": wheel_res["wheel_name"],
            "wheel_cli_version": wheel_res["wheel_cli_version"],
            "default_deps_present": True,
            "lazy_cli_imports_verified": True,
        },
        "vault_ext4_pty": vault_res,
        "tests": smoke_res,
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))


def _probe_isolated_podman_store(work: Path, env: dict[str, str]):
    """Inspect sanitized podman info store fields under CONTAINERS_STORAGE_CONF."""
    probe_root = work / "store-probe"
    for rel in (
        "config/containers",
        "data/containers/storage/volumes",
        "podman-run",
        "podman-tmp",
        "data/libpod",
        "temporary",
    ):
        (probe_root / rel).mkdir(mode=0o700, parents=True, exist_ok=True)
    storage_conf = probe_root / "config/containers/storage.conf"
    storage_conf.write_text(
        '[storage]\ndriver = "overlay"\n'
        f"runroot = {json.dumps(str(probe_root / 'podman-run'))}\n"
        f"graphroot = {json.dumps(str(probe_root / 'data/containers/storage'))}\n",
        encoding="utf-8",
    )
    containers_conf = probe_root / "config/containers/containers.conf"
    containers_conf.write_text(
        "[engine]\n"
        f"tmp_dir = {json.dumps(str(probe_root / 'podman-tmp'))}\n"
        f"static_dir = {json.dumps(str(probe_root / 'data/libpod'))}\n"
        f"volume_path = {json.dumps(str(probe_root / 'data/containers/storage/volumes'))}\n",
        encoding="utf-8",
    )
    probe_env = dict(
        env,
        HOME=str(probe_root),
        XDG_CONFIG_HOME=str(probe_root / "config"),
        XDG_DATA_HOME=str(probe_root / "data"),
        CONTAINERS_STORAGE_CONF=str(storage_conf),
        CONTAINERS_CONF=str(containers_conf),
        TMPDIR=str(probe_root / "temporary"),
    )
    raw = _run(["podman", "info", "--format", "json"], env=probe_env, timeout=30).stdout
    info = json.loads(raw)
    store = info.get("store", {})
    return {
        "podman_version": info.get("version", {}).get("Version"),
        "graphRoot_matches": store.get("graphRoot")
        == str(probe_root / "data/containers/storage"),
        "runRoot_matches": store.get("runRoot") == str(probe_root / "podman-run"),
        "volumePath_matches": store.get("volumePath")
        == str(probe_root / "data/containers/storage/volumes"),
        "configFile_present": "configFile" in store,
        "configFile_matches": store.get("configFile") == str(storage_conf),
        "graphRoot_actual_suffix": list(Path(store.get("graphRoot", "")).parts[-3:])
        if store.get("graphRoot")
        else [],
        "runRoot_actual_suffix": list(Path(store.get("runRoot", "")).parts[-3:])
        if store.get("runRoot")
        else [],
        "volumePath_actual_suffix": list(Path(store.get("volumePath", "")).parts[-3:])
        if store.get("volumePath")
        else [],
    }


def _run_home_ownership_fixture(repo: Path, work: Path, env: dict[str, str]):
    parent = work / "home-ownership"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    script = repo / "tools" / "test_home_ownership_podman.py"
    proc = _run(
        [sys.executable, "-B", str(script), "--work-dir", str(parent)],
        cwd=repo,
        env=env,
        timeout=240,
        check=False,
    )
    root = None
    outcome_line = ""
    for line in proc.stdout.splitlines():
        if line.startswith("Retained shared-home component root: "):
            root = Path(line.split(": ", 1)[1].strip())
        if "category=" in line:
            outcome_line = line.strip()
    if proc.returncode != 0:
        return {
            "passed": False,
            "returncode": proc.returncode,
            "outcome_line": outcome_line,
            "isolated_store_probe": _probe_isolated_podman_store(work, env),
        }
    if root is None or not root.exists():
        raise RuntimeError(
            f"failed to locate home-ownership root in output:\n{proc.stdout[-500:]}"
        )
    _run(
        [sys.executable, "-B", str(script), "--cleanup", str(root)],
        cwd=repo,
        env=env,
        timeout=120,
    )
    return {"passed": True, "cleanup_passed": True}


def _probe_pasta_and_create(env: dict[str, str]):
    """Probe exact pasta/podman create+start compatibility inside WSL2."""
    pasta_ver = _run(["pasta", "--version"], env=env, check=False, timeout=15)
    pasta_help = _run(["pasta", "--help"], env=env, check=False, timeout=15)
    pasta_run = _run(
        [
            "podman",
            "run",
            "--rm",
            "--init",
            "--user",
            "0:0",
            "--network=pasta:--no-map-gw,--map-host-loopback,169.254.1.2",
            "--add-host",
            "host.containers.internal:169.254.1.2",
            "docker.io/library/alpine:latest",
            "true",
        ],
        env=env,
        check=False,
        timeout=60,
    )
    return {
        "pasta_version": (pasta_ver.stdout or "").strip().splitlines()[:2],
        "pasta_has_no_map_gw": "--no-map-gw" in (pasta_help.stdout or ""),
        "pasta_has_map_host_loopback": "--map-host-loopback"
        in (pasta_help.stdout or ""),
        "pasta_podman_run_rc": pasta_run.returncode,
        "pasta_podman_run_tail": (pasta_run.stdout or "").strip().splitlines()[-8:],
    }


def _run_backup_podman_fixture(repo: Path, env: dict[str, str]):
    script = repo / "tools" / "test_backup_podman.py"
    proc = _run(
        [
            sys.executable,
            "-B",
            str(script),
            "--image",
            "docker.io/library/alpine:latest",
        ],
        cwd=repo,
        env=env,
        timeout=300,
        check=False,
    )
    root = None
    for line in proc.stdout.splitlines():
        if line.startswith("Isolated disposable fixture directory: "):
            root = Path(line.split(": ", 1)[1].strip())
            break
    if proc.returncode != 0:
        if root is not None and root.exists():
            _run(
                [sys.executable, "-B", str(script), "--cleanup", str(root)],
                cwd=repo,
                env=env,
                timeout=120,
                check=False,
            )
        return {
            "passed": False,
            "returncode": proc.returncode,
            "tail": proc.stdout.splitlines()[-12:],
            "pasta_probe": _probe_pasta_and_create(env),
        }
    if root is None or not root.exists():
        raise RuntimeError(
            f"failed to locate backup fixture root in output:\n{proc.stdout[-500:]}"
        )
    _run(
        [sys.executable, "-B", str(script), "--cleanup", str(root)],
        cwd=repo,
        env=env,
        timeout=180,
    )
    return {"passed": True, "cleanup_passed": True}


def _verify_ext4_and_drvfs_boundaries(
    repo: Path, work: Path, drvfs_dir: Path, launcher: Path, env: dict[str, str]
):
    sys.path.insert(0, str(repo / "src"))
    from oc_box import oc_box as box, workspace_identity

    # 1. Native WSL2 ext4 workspace + delegated cgroup v2 resource-limited container
    ext4_ws = work / "ws-ext4"
    ext4_ws.mkdir(mode=0o700, parents=True, exist_ok=True)
    ext4_fs_type = _run(
        ["stat", "-f", "-c", "%T", str(ext4_ws)], timeout=15
    ).stdout.strip()
    ext4_state = work / "ext4-state"
    ext4_state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with patch.dict(
        os.environ, {"OC_BOX_STATE_HOME": str(ext4_state), "OC_BOX_CONTAINER": ""}
    ):
        box.validate_project(ext4_ws)
        ext4_ident, ext4_stable = workspace_identity.snapshot(ext4_ws)

    cg_out = (
        _run(
            [
                "podman",
                "run",
                "--rm",
                "--memory=256m",
                "--cpus=1",
                "--pids-limit=64",
                "-v",
                f"{ext4_ws}:/workspace:rw",
                "docker.io/library/alpine:latest",
                "/bin/sh",
                "-ec",
                (
                    "printf 'ext4-ok\\n' > /workspace/sentinel.txt; "
                    "cat /sys/fs/cgroup/memory.max; "
                    "cat /sys/fs/cgroup/pids.max"
                ),
            ],
            env=env,
            timeout=120,
        )
        .stdout.strip()
        .splitlines()
    )
    if (
        len(cg_out) < 2
        or cg_out[-2].strip() != "268435456"
        or cg_out[-1].strip() != "64"
    ):
        raise RuntimeError(
            f"unexpected cgroup limits inside WSL2 container: {cg_out!r}"
        )
    sentinel_ext4 = ext4_ws / "sentinel.txt"
    if sentinel_ext4.read_text(encoding="utf-8").strip() != "ext4-ok":
        raise RuntimeError("ext4 bind-mount sentinel mismatch")
    if sentinel_ext4.lstat().st_uid != os.getuid():
        raise RuntimeError("ext4 bind-mount sentinel UID mismatch")

    # 2. Real Windows DrvFs (/mnt/*) mount boundary checks
    if not drvfs_dir.is_dir():
        raise RuntimeError(f"drvfs directory missing: {drvfs_dir}")
    drvfs_fs_type = _run(
        ["stat", "-f", "-c", "%T", str(drvfs_dir)], timeout=15
    ).stdout.strip()
    drvfs_mode = oct(stat.S_IMODE(drvfs_dir.lstat().st_mode))

    # 2a. Vault on Windows DrvFs MUST fail closed (cannot enforce 0700/0600 permissions)
    drvfs_xdg_data = drvfs_dir / "xdg-data"
    drvfs_xdg_data.mkdir(parents=True, exist_ok=True)
    drvfs_vault_env = dict(env, XDG_DATA_HOME=str(drvfs_xdg_data))
    vault_proc = _run(
        [str(launcher), "secrets", "init"],
        env=drvfs_vault_env,
        check=False,
        timeout=30,
    )
    drvfs_vault_file = drvfs_xdg_data / "oc-box" / "credentials" / "vault.json"
    if vault_proc.returncode == 0 or drvfs_vault_file.exists():
        raise RuntimeError(
            f"vault init unexpectedly succeeded or created file on Windows DrvFs ({drvfs_fs_type}, mode={drvfs_mode})"
        )

    # 2b. Project workspace on Windows DrvFs (keeping private oc-box state strictly on ext4)
    drvfs_project = drvfs_dir / "project"
    drvfs_project.mkdir(parents=True, exist_ok=True)
    drvfs_state = work / "drvfs-ext4-state"
    drvfs_state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with patch.dict(
        os.environ, {"OC_BOX_STATE_HOME": str(drvfs_state), "OC_BOX_CONTAINER": ""}
    ):
        box.validate_project(drvfs_project)
        drvfs_ident, drvfs_stable = workspace_identity.snapshot(drvfs_project)

    _run(
        [
            "podman",
            "run",
            "--rm",
            "-v",
            f"{drvfs_project}:/workspace:rw",
            "docker.io/library/alpine:latest",
            "/bin/sh",
            "-ec",
            "printf 'drvfs-ok\\n' > /workspace/from-container.txt",
        ],
        env=env,
        timeout=120,
    )
    drvfs_sentinel = drvfs_project / "from-container.txt"
    if drvfs_sentinel.read_text(encoding="utf-8").strip() != "drvfs-ok":
        raise RuntimeError("drvfs bind-mount sentinel mismatch")

    return {
        "ext4": {
            "fs_type": ext4_fs_type,
            "workspace_identity_captured": bool(ext4_ident),
            "linux_file_handle_supported": ext4_stable is not None,
            "cgroup_memory_max": cg_out[-2].strip(),
            "cgroup_pids_max": cg_out[-1].strip(),
            "bind_mount_rw_passed": True,
        },
        "drvfs": {
            "fs_type": drvfs_fs_type,
            "dir_mode": drvfs_mode,
            "vault_refused_fail_closed": True,
            "workspace_identity_captured": bool(drvfs_ident),
            "linux_file_handle_supported": drvfs_stable is not None,
            "bind_mount_rw_passed": True,
        },
    }


def _verify_studio_live_memory(work: Path, env: dict[str, str]):
    """One 8-to-6 GiB Studio Apply against a disposable rootless workspace."""
    from types import SimpleNamespace

    from oc_box import oc_box as box, status_report, tui_limits, web_studio_attach
    from oc_box import workspace_control

    before, requested, swap = (size * tui_limits.GIB for size in (8, 6, 2))
    project = work / "studio-memory-project"
    project.mkdir(mode=0o700)
    state = work / "studio-memory-state"
    state.mkdir(mode=0o700)
    podman = ["podman", "--remote=false"]

    def engine(*args, **kwargs):
        return _run(podman + list(args), env=env, timeout=30, **kwargs).stdout

    def inspect():
        return json.loads(engine("container", "inspect", container))[0]

    def kernel_limits():
        return tuple(
            int(value)
            for value in engine(
                "exec",
                container,
                "cat",
                "/sys/fs/cgroup/memory.max",
                "/sys/fs/cgroup/memory.swap.max",
            ).splitlines()
        )

    with patch.dict(os.environ, {**env, "OC_BOX_STATE_HOME": str(state)}, clear=True):
        path, data = box.create_workspace(project, "ubuntu")
        data.update(ready=True, opencode_version="2.2.6", cpus="4", memory="8g")
        box.atomic_json(path, data)
        workspace_control.capture(path)
        name, volume, wid = (data[key] for key in ("container", "home_volume", "id"))
        label = f"{status_report.LABEL}={wid}"
        container = None
        volume_created = False
        try:
            engine("volume", "create", "--label", label, volume)
            volume_created = True
            container = engine(
                "run",
                "--detach",
                "--name",
                name,
                "--label",
                label,
                "--memory=8g",
                "--memory-swap=10g",
                "--cpus=4",
                "--pids-limit=2048",
                "-v",
                f"{project}:{box.container_project(data)}:rw",
                "-v",
                f"{volume}:{data['home']}:rw",
                "docker.io/library/alpine:latest",
                "/bin/sleep",
                "240",
            ).strip()
            info = inspect()
            if not (
                info["Id"] == container
                and info["Config"]["Labels"][status_report.LABEL] == wid
                and kernel_limits() == (before, swap)
            ):
                raise RuntimeError(
                    "The Studio memory fixture did not establish its baseline."
                )
            row = {
                "workspace_id": wid,
                "container_id": container,
                "started_at": info["State"]["StartedAt"],
                "state": "running",
                "project": str(project),
                "project_status": "present",
                "effective_limits": {"cpu_cores": 4.0, "memory_bytes": before},
            }
            # Only the Studio status projection is supplied by the fixture.
            # The normal action exercises the real registration, engine and cgroup.
            owner = SimpleNamespace(
                data=data,
                owner=SimpleNamespace(box=box),
                _collect_workspace_report=lambda **_: {"workspaces": [row]},
                live_status_snapshot=lambda **_: None,
            )
            receipt = web_studio_attach.AttachedStudioOwner.apply_live_limits(
                owner, {"memory_bytes": requested}
            )
            after = kernel_limits()
            saved_memory_unchanged = json.loads(path.read_text())["memory"] == "8g"
            if receipt.get("ok") is True:
                if after != (requested, swap) or not saved_memory_unchanged:
                    raise RuntimeError(
                        "Studio memory Apply returned an inconsistent receipt."
                    )
                result = "updated-and-verified"
            else:
                reason = next(
                    (
                        key
                        for key, message in tui_limits.LIMIT_MESSAGES.items()
                        if message == receipt.get("message")
                    ),
                    None,
                )
                if (
                    reason is None
                    or reason == "unverified"
                    or after != (before, swap)
                    or not saved_memory_unchanged
                ):
                    raise RuntimeError(
                        "Studio memory Apply did not yield a verified no-change refusal."
                    )
                result = reason
            return {
                "result": result,
                "ram_before_bytes": before,
                "ram_after_bytes": after[0],
                "swap_unchanged": after[1] == swap,
                "saved_memory_unchanged": saved_memory_unchanged,
            }
        finally:
            if container is not None:
                info = inspect()
                if (
                    info["Name"] != name
                    or info["Config"]["Labels"].get(status_report.LABEL) != wid
                ):
                    raise RuntimeError(
                        "Refusing to remove an unverified Studio memory container."
                    )
                engine("rm", "--force", container)
            if volume_created:
                info = json.loads(engine("volume", "inspect", volume))[0]
                if (
                    info["Name"] != volume
                    or info["Labels"].get(status_report.LABEL) != wid
                ):
                    raise RuntimeError(
                        "Refusing to remove an unverified Studio memory volume."
                    )
                engine("volume", "rm", volume)


def cmd_phase3(args):
    if os.geteuid() == 0:
        raise SystemExit("phase3 must run as an unprivileged user")
    repo = Path(args.repo).resolve()
    work = Path(args.work_dir).resolve()
    drvfs_dir = Path(args.drvfs_dir).resolve()
    launcher = Path(args.launcher).resolve()
    report_path = Path(args.report).resolve()

    if work.exists():
        shutil.rmtree(work)
    work.mkdir(mode=0o700, parents=True)

    # Use current user's real HOME so test_backup_podman / podman storage use native ext4 ~/.local/share/containers
    real_home = Path.home()
    env = _base_env(real_home, [launcher.parent])
    env["PYTHONPATH"] = str(repo / "src")

    commit = _run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], timeout=15
    ).stdout.strip()

    home_ownership_res = _run_home_ownership_fixture(repo, work, env)
    backup_res = _run_backup_podman_fixture(repo, env)
    boundaries_res = _verify_ext4_and_drvfs_boundaries(
        repo, work, drvfs_dir, launcher, env
    )
    studio_memory_res = _verify_studio_live_memory(work, env)

    leftover_ps = _run(
        ["podman", "ps", "-a", "--format", "{{.ID}}"], env=env, timeout=30
    ).stdout.strip()
    if leftover_ps:
        raise RuntimeError(f"leftover containers after Phase 3: {leftover_ps}")

    report = {
        "phase": "phase-3-live-podman-and-wsl2-boundaries",
        "tested_commit": commit,
        "test_home_ownership_podman": home_ownership_res,
        "test_backup_podman": backup_res,
        "wsl2_boundaries": boundaries_res,
        "studio_live_memory": studio_memory_res,
        "leftover_containers": 0,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    if not home_ownership_res.get("passed") or not backup_res.get("passed"):
        raise SystemExit(1)


def cmd_studio_memory_diagnostic(args):
    import errno
    import traceback

    if os.geteuid() == 0:
        raise SystemExit("The WSL diagnostic requires the unprivileged fixture user.")
    repo = Path(args.repo).resolve()
    sys.path.insert(0, str(repo / "src"))
    from oc_box import tui_limit_apply

    details = []
    checked_modules = {
        "file_preview_io.py",
        "process_identity.py",
        "resource_sampler.py",
        "tui_limit_apply.py",
        "workspace_podman.py",
    }
    original = tui_limit_apply._cgroup

    def observe(*values, **options):
        try:
            return original(*values, **options)
        except Exception as error:
            details.append(
                {
                    "class": type(error).__name__,
                    "errno": errno.errorcode.get(getattr(error, "errno", None)),
                    "frames": [
                        [Path(frame.filename).name, frame.name, frame.lineno]
                        for frame in traceback.extract_tb(error.__traceback__)
                        if Path(frame.filename).name in checked_modules
                    ],
                }
            )
            raise

    with (
        tempfile.TemporaryDirectory(prefix="oc-box-wsl-memory-diagnostic-") as temp,
        patch.object(tui_limit_apply, "_cgroup", observe),
    ):
        result = _verify_studio_live_memory(Path(temp), _base_env(Path.home()))
    output = Path(args.report)
    report = {"live_memory": result, "cgroup_verification": details}
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    print(json.dumps(report))


def cmd_studio_bridge(args):
    """Serve the real dual-origin Studio listener inside WSL2 for Windows-host loopback probes."""
    if os.geteuid() == 0:
        raise SystemExit("studio-bridge must run as an unprivileged user")
    repo = Path(args.repo).resolve()
    opencode_v2 = Path(args.opencode_v2).resolve()
    ready_file = Path(args.ready_file)
    stop_file = Path(args.stop_file)

    sys.path.insert(0, str(repo / "src"))
    smoke_path = repo / "tests" / "smoke_web_studio_live_v2.py"
    spec = importlib.util.spec_from_file_location(
        "smoke_web_studio_live_v2", smoke_path
    )
    smoke = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(smoke)

    from oc_box import (
        oc_box as box,
        web_guest_duplex_exec as duplex_exec,
        web_guest_duplex_worker as duplex_worker,
        web_manager_native_pair as pairing,
        web_manager_reservations as ports,
        web_named_protocol,
        web_studio_attach as attach,
        workspace_control,
        workspace_service as service,
    )

    with tempfile.TemporaryDirectory(prefix="oc-box-wsl2-studio-") as td:
        root = Path(td)
        home = root / "home"
        state = root / "state"
        project = root / "project"
        for d in (home, state, project):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)

        proc, native_url, password = smoke.start_native_server(
            str(opencode_v2), home, project
        )
        try:
            info = smoke.native_api(native_url, password, "GET", "/api/info")
            version = info["version"]
            created = smoke.native_api(
                native_url,
                password,
                "POST",
                "/api/session",
                {"location": {"directory": str(project)}},
            )
            session_id = created["data"]["id"]

            with patch.dict(
                os.environ, {"OC_BOX_STATE_HOME": str(state), "OC_BOX_CONTAINER": ""}
            ):
                ws_path, ws_data = box.create_workspace(project, "ubuntu")
                ws_data.update(ready=True, opencode_version=version)
                box.atomic_json(ws_path, ws_data)
                workspace_control.capture(ws_path)

                connection = {
                    "url": native_url,
                    "password": password,
                    "workspace": ws_data["id"],
                    "version": version,
                    "session": session_id,
                }
                cid = "b" * 64
                started_at = "2026-12-16T00:00:00Z"

                def local_api(_box, _data, conn, method, path, payload=None):
                    return smoke.native_api(
                        conn["url"], conn["password"], method, path, payload
                    )

                def local_duplex_command(binding):
                    port = urlsplit(binding.identity.endpoint).port
                    source = Path(duplex_worker.__file__).read_text(encoding="utf-8")
                    return box.ContainerCommand(
                        [sys.executable, "-I", "-S", "-B", "-c", source, str(port)],
                        {"PATH": "/usr/bin:/bin"},
                    )

                with (
                    patch.object(
                        web_named_protocol,
                        "_running_instance",
                        return_value=(cid, started_at),
                    ),
                    patch.object(service, "api", side_effect=local_api),
                    patch.object(
                        duplex_exec, "_command", side_effect=local_duplex_command
                    ),
                ):
                    attached = attach.AttachedStudioOwner(
                        box, ws_path, ws_data, connection, owning=False
                    )
                    allocation = ports.DualReservations()
                    pair = allocation.take()
                    transport = pairing.OriginalPairTransport(
                        attached, allocation, pair
                    )
                    attached._reviewed_gateway = transport
                    state_obj = transport.bind(
                        before_mount=True,
                        stock_session=session_id,
                        manager_page=True,
                        manager_workspace_reads=True,
                        manager_settings=True,
                        chat=True,
                        manager_terminal=True,
                        auto_panels=True,
                        single_lifetime_terminal=False,
                        grant_seconds=attach.LIVE_GRANT_SECONDS,
                    )
                    probe_sock = None
                    try:
                        if not state_obj.coordinator.start():
                            raise RuntimeError("Studio coordinator failed to start")
                        # Advance Studio into Phase.INVITED without serializing the invite token.
                        if state_obj.take_invitation() is None:
                            raise RuntimeError("Studio failed to issue invitation")

                        # Bind a tiny 1-connection diagnostic listener to record the
                        # exact peer IP arriving over WSL2 localhostForwarding.
                        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        probe_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        probe_sock.bind(("127.0.0.1", 0))
                        probe_sock.listen(4)
                        probe_sock.settimeout(0.5)
                        peer_probe_port = probe_sock.getsockname()[1]

                        def _serve_peer_probe():
                            deadline_p = time.monotonic() + float(args.max_wait)
                            while (
                                time.monotonic() < deadline_p and not stop_file.exists()
                            ):
                                try:
                                    conn, peer = probe_sock.accept()
                                except socket.timeout:
                                    continue
                                except OSError:
                                    break
                                with conn:
                                    try:
                                        conn.settimeout(2.0)
                                        conn.recv(256)
                                        conn.sendall((peer[0] + "\n").encode("ascii"))
                                    except OSError:
                                        pass
                                break

                        threading.Thread(target=_serve_peer_probe, daemon=True).start()

                        # Emit ONLY non-secret public host/port metadata for Windows probes.
                        meta = {
                            "mgr_host": pair.manager.authority,
                            "mgr_hostname": pair.manager.authority.rsplit(":", 1)[0],
                            "mgr_port": pair.manager.address[1],
                            "nat_host": pair.native.authority,
                            "nat_hostname": pair.native.authority.rsplit(":", 1)[0],
                            "nat_port": pair.native.address[1],
                            "peer_probe_port": peer_probe_port,
                        }
                        ready_file.parent.mkdir(parents=True, exist_ok=True)
                        tmp_ready = ready_file.with_suffix(".tmp")
                        tmp_ready.write_text(
                            json.dumps(meta, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8",
                        )
                        os.replace(tmp_ready, ready_file)

                        deadline = time.monotonic() + float(args.max_wait)
                        while time.monotonic() < deadline:
                            if stop_file.exists():
                                break
                            time.sleep(0.2)
                        if not stop_file.exists():
                            raise TimeoutError(
                                "studio-bridge timed out waiting for stop signal"
                            )
                    finally:
                        if probe_sock is not None:
                            try:
                                probe_sock.close()
                            except OSError:
                                pass
                        state_obj.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    print("STUDIO_BRIDGE_CLEAN_EXIT")


def cmd_session_sync(args):
    """Run tools/test_session_sync_podman.py (full profile) from a harness copy outside --source."""
    if os.geteuid() == 0:
        raise SystemExit("session-sync must run as an unprivileged user")
    repo = Path(args.repo).resolve()
    opencode_v2 = Path(args.opencode_v2).resolve()
    work_root = Path(args.work_dir).resolve()
    report_path = Path(args.report).resolve()

    if work_root.exists():
        shutil.rmtree(work_root)
    harness_dir = work_root / "harness"
    fixture_parent = work_root / "fixture"
    harness_dir.mkdir(mode=0o700, parents=True)
    fixture_parent.mkdir(mode=0o700, parents=True)
    shutil.copytree(repo / "tools", harness_dir / "tools")

    env = _base_env(Path.home())
    proc = _run(
        [
            sys.executable,
            "-I",
            "-B",
            str(harness_dir / "tools" / "test_session_sync_podman.py"),
            "--source",
            str(repo),
            "--expect-commit",
            args.expect_commit,
            "--work-dir",
            str(fixture_parent),
            "--opencode-v2",
            str(opencode_v2),
            "--native-version",
            args.native_version,
            "--distro",
            args.distro,
        ],
        env=env,
        timeout=1800,
    )
    report = {
        "phase": "phase-3c-session-sync-podman-full",
        "tested_commit": args.expect_commit,
        "distro": args.distro,
        "native_version": args.native_version,
        "passed": True,
        "summary_tail": proc.stdout.splitlines()[-10:],
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p2 = sub.add_parser(
        "phase2", help="Run Phase 2 install, doctor, vault, and V1/V2 smoke checks"
    )
    p2.add_argument(
        "--repo", required=True, help="Clean full-history oc-box checkout on WSL2 ext4"
    )
    p2.add_argument(
        "--opencode-v1", required=True, help="Unmodified OpenCode V1 binary path"
    )
    p2.add_argument(
        "--opencode-v2", required=True, help="Unmodified OpenCode V2 binary path"
    )
    p2.add_argument(
        "--work-dir", required=True, help="Private temporary working directory on ext4"
    )
    p2.add_argument("--report", required=True, help="Sanitized JSON report output path")
    p2.set_defaults(func=cmd_phase2)

    p3 = sub.add_parser(
        "phase3",
        help="Run Phase 3 live rootless-Podman acceptance and ext4/DrvFs boundary checks",
    )
    p3.add_argument("--repo", required=True)
    p3.add_argument("--work-dir", required=True)
    p3.add_argument("--drvfs-dir", required=True)
    p3.add_argument("--launcher", required=True)
    p3.add_argument("--report", required=True)
    p3.set_defaults(func=cmd_phase3)

    live = sub.add_parser("studio-memory-diagnostic")
    live.add_argument("--repo", required=True)
    live.add_argument("--report", required=True)
    live.set_defaults(func=cmd_studio_memory_diagnostic)

    sb = sub.add_parser(
        "studio-bridge",
        help="Serve real Studio dual-origin listener inside WSL2 for Windows loopback probes",
    )
    sb.add_argument("--repo", required=True)
    sb.add_argument("--opencode-v2", required=True)
    sb.add_argument("--ready-file", required=True)
    sb.add_argument("--stop-file", required=True)
    sb.add_argument("--max-wait", type=int, default=60)
    sb.set_defaults(func=cmd_studio_bridge)

    ss = sub.add_parser(
        "session-sync",
        help="Run full-profile tools/test_session_sync_podman.py inside WSL2",
    )
    ss.add_argument("--repo", required=True)
    ss.add_argument("--expect-commit", required=True)
    ss.add_argument("--opencode-v2", required=True)
    ss.add_argument("--work-dir", required=True)
    ss.add_argument("--report", required=True)
    ss.add_argument("--native-version", default="2.2.6")
    ss.add_argument("--distro", default="ubuntu")
    ss.set_defaults(func=cmd_session_sync)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
