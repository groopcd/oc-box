#!/usr/bin/env python3
"""Sanitized WSL2 acceptance checks executed inside the dedicated WSL2 distro.

Runs strictly as an unprivileged user against synthetic temporary state on the
WSL2 Linux ext4 filesystem (and explicit /mnt/c boundary probes in Phase 3).
Never touches real host workspaces or real credentials.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shutil
import stat
import subprocess
import sys
import termios
import time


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

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
