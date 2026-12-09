"""Unit and IPC integration tests for src/oc_box/runtime_attestation.py."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
import secrets
import selectors
import socket
import tempfile
import threading
import time
import unittest

import oc_box.runtime_attestation as ra


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _sign(key: bytes, body: dict) -> bytes:
    mac = hmac.digest(key, ra.DOMAIN + _canonical(body), "sha256").hex()
    return _canonical({"body": body, "mac": mac})


def _valid_confinement(
    host_ns: dict[str, int], *, readonly_rootfs: bool = False, **overrides
) -> dict:
    conf = {
        "no_new_privileges": True,
        "core_limit_cur": 0,
        "core_limit_max": 0,
        "seccomp_mode": 2,
        "readonly_rootfs": readonly_rootfs,
        "mnt_ns": host_ns["mnt_ns"] + 1001,
        "pid_ns": host_ns["pid_ns"] + 1002,
        "user_ns": host_ns["user_ns"] + 1003,
        "net_ns": host_ns["net_ns"] + 1004,
    }
    conf.update(overrides)
    return conf


class _FakeAttestDaemon:
    """In-process AF_UNIX crun-attest-v1 daemon speaking the exact attestd wire protocol."""

    def __init__(
        self,
        *,
        sock_dir: Path,
        key: bytes,
        boot_id: str,
        runtime_artifact: str,
        host_ns: dict[str, int],
        daemon_started_before_boot_runs: bool = True,
    ) -> None:
        self.sock_dir = sock_dir
        self.sock_path = sock_dir / "attest.sock"
        self.key = key
        self.boot_id = boot_id
        self.runtime_artifact = runtime_artifact
        self.host_ns = dict(host_ns)
        self.daemon_started_before_boot_runs = daemon_started_before_boot_runs
        self.prepared: dict[tuple[str, str], dict] = {}
        self.ledgers: dict[tuple[str, str], dict] = {}
        self.reply_override: dict | None = None
        self.raw_reply_override: bytes | None = None
        self._last_ns = 0
        self._running = False
        self._srv: socket.socket | None = None
        self._sel = selectors.DefaultSelector()
        self._thread: threading.Thread | None = None

    def _mono_ns(self) -> int:
        now = time.monotonic_ns()
        if now <= self._last_ns:
            now = self._last_ns + 1
        self._last_ns = now
        return now

    def start(self) -> None:
        self.sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.sock_dir, 0o700)
        if self.sock_path.exists():
            self.sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(32)
        srv.setblocking(False)
        self._srv = srv
        self._sel.register(srv, selectors.EVENT_READ)
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._srv is not None:
            try:
                self._sel.unregister(self._srv)
            except Exception:
                pass
            self._srv.close()
            self._srv = None
        self._sel.close()
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass

    def _loop(self) -> None:
        assert self._srv is not None
        while self._running:
            for _key, _mask in self._sel.select(timeout=0.02):
                while True:
                    try:
                        conn, _ = self._srv.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    self._handle_conn(conn)

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            buf = bytearray()
            while b"\n" not in buf and len(buf) < 8192:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            if self.raw_reply_override is not None:
                raw = self.raw_reply_override
                self.raw_reply_override = None
                conn.sendall(raw)
                return
            if self.reply_override is not None:
                rep = self.reply_override
                self.reply_override = None
                conn.sendall(_canonical(rep) + b"\n")
                return
            msg = json.loads(buf.decode("ascii"))
            rep = self._dispatch(msg)
            conn.sendall(_canonical(rep) + b"\n")

    def simulate_start(
        self,
        *,
        state_root: str,
        container_id: str,
        cgroup_path: str = "/user.slice/libpod-test.scope",
        crun_version: str = "1.31",
        crun_commit: str = "a84965e1278d08d6c75d5b8a41a3e72a7a11fa5b",
        confinement: dict | None = None,
        invalidated: bool = False,
    ) -> str:
        key = (state_root, container_id)
        ledger = self.ledgers.setdefault(key, {"current": None, "gens": {}})
        if ledger["current"] is not None:
            ledger["gens"][ledger["current"]]["superseded"] = True
        prep = self.prepared.pop(key, None)
        if prep is not None:
            subject = prep["subject"]
            init_nonce = prep["init_nonce"]
            stop_nonce = prep["stop_nonce"]
        else:
            subject = secrets.token_hex(32)
            init_nonce = secrets.token_hex(16)
            stop_nonce = secrets.token_hex(16)
            while stop_nonce == init_nonce:
                stop_nonce = secrets.token_hex(16)

        gen_id = secrets.token_hex(16)
        init_ns = self._mono_ns()
        if invalidated:
            init_env = None
        else:
            init_env = _sign(
                self.key,
                {
                    "contract": ra.CONTRACT,
                    "kind": "initialized",
                    "boot_id": self.boot_id,
                    "runtime_artifact": self.runtime_artifact,
                    "state_root": state_root,
                    "container_id": container_id,
                    "subject": subject,
                    "generation": gen_id,
                    "nonce": init_nonce,
                    "crun_version": crun_version,
                    "crun_commit": crun_commit,
                    "observed_ns": init_ns,
                    "confinement": (
                        _valid_confinement(self.host_ns)
                        if confinement is None
                        else confinement
                    ),
                },
            )
        ledger["gens"][gen_id] = {
            "generation": gen_id,
            "state_root": state_root,
            "container_id": container_id,
            "subject": subject,
            "init_nonce": init_nonce,
            "stop_nonce": stop_nonce,
            "cgroup_path": cgroup_path,
            "initialized": init_env,
            "init_ns": init_ns,
            "stopped": None,
            "stop_ns": 0,
            "superseded": False,
            "invalidated": invalidated,
            "incomplete": False,
        }
        ledger["current"] = gen_id
        return gen_id

    def simulate_stop(
        self,
        *,
        state_root: str,
        container_id: str,
        forced_kill: bool = False,
        allow_empty_cgroup: bool = False,
    ) -> None:
        ledger = self.ledgers[(state_root, container_id)]
        gen = ledger["gens"][ledger["current"]]
        if gen["invalidated"] or gen["initialized"] is None:
            gen["incomplete"] = True
            return
        # Mirror hardened attestd: empty cgroup_path fails closed!
        if not gen["cgroup_path"] and not allow_empty_cgroup:
            gen["incomplete"] = True
            return
        stop_ns = self._mono_ns()
        if stop_ns <= gen["init_ns"]:
            stop_ns = gen["init_ns"] + 1
            self._last_ns = stop_ns
        init_digest = hashlib.sha256(gen["initialized"]).hexdigest()
        gen["stopped"] = _sign(
            self.key,
            {
                "contract": ra.CONTRACT,
                "kind": "stopped",
                "boot_id": self.boot_id,
                "runtime_artifact": self.runtime_artifact,
                "state_root": state_root,
                "container_id": container_id,
                "subject": gen["subject"],
                "generation": gen["generation"],
                "nonce": gen["stop_nonce"],
                "init_receipt": init_digest,
                "exit_observed": True,
                "cgroup_empty": True,
                "oci_deleted": True,
                "forced_kill": forced_kill,
                "observed_ns": stop_ns,
            },
        )
        gen["stop_ns"] = stop_ns

    def _dispatch(self, msg: dict) -> dict:
        op = msg.get("op")
        if op == "prepare_attempt":
            key = (msg["state_root"], msg["container_id"])
            self.prepared[key] = {
                "subject": msg["subject"],
                "init_nonce": msg["init_nonce"],
                "stop_nonce": msg["stop_nonce"],
            }
            return {"ok": True}
        if op == "appraise_current":
            sr = msg["state_root"]
            cid = msg["container_id"]
            nonce = msg["current_nonce"]
            req_gen = msg.get("generation")
            ledger = self.ledgers.get((sr, cid))
            if ledger is None or ledger["current"] is None:
                if req_gen is not None:
                    return {"ok": True, "status": "missing"}
                obs = self._mono_ns()
                curr = _sign(
                    self.key,
                    {
                        "contract": ra.CONTRACT,
                        "kind": "currentness",
                        "boot_id": self.boot_id,
                        "runtime_artifact": self.runtime_artifact,
                        "state_root": sr,
                        "container_id": cid,
                        "nonce": nonce,
                        "status": "never_started",
                        "daemon_started_before_boot_runs": self.daemon_started_before_boot_runs,
                        "observed_ns": obs,
                    },
                )
                return {
                    "ok": True,
                    "status": "never_started",
                    "generation": None,
                    "initialized_hex": None,
                    "stopped_hex": None,
                    "currentness_hex": curr.hex(),
                    "daemon_started_before_boot_runs": self.daemon_started_before_boot_runs,
                }
            target = req_gen if isinstance(req_gen, str) else ledger["current"]
            gen = ledger["gens"].get(target)
            if gen is None:
                return {"ok": True, "status": "missing"}
            if target != ledger["current"] or gen["superseded"]:
                status = "superseded"
            elif gen["invalidated"]:
                status = "invalidated"
            elif gen["incomplete"] or gen["initialized"] is None:
                status = "incomplete"
            elif gen["stopped"] is None:
                status = "running"
            else:
                status = "current"
            obs = self._mono_ns()
            if gen["stop_ns"] and obs < gen["stop_ns"]:
                obs = gen["stop_ns"]
                self._last_ns = obs
            init_d = (
                hashlib.sha256(gen["initialized"]).hexdigest()
                if gen["initialized"]
                else "0" * 64
            )
            stop_d = (
                hashlib.sha256(gen["stopped"]).hexdigest()
                if gen["stopped"]
                else "0" * 64
            )
            curr = _sign(
                self.key,
                {
                    "contract": ra.CONTRACT,
                    "kind": "currentness",
                    "boot_id": self.boot_id,
                    "runtime_artifact": self.runtime_artifact,
                    "state_root": sr,
                    "container_id": cid,
                    "subject": gen["subject"],
                    "generation": gen["generation"],
                    "nonce": nonce,
                    "status": status,
                    "init_receipt": init_d,
                    "stop_receipt": stop_d,
                    "observed_ns": obs,
                },
            )
            return {
                "ok": True,
                "status": status,
                "generation": gen["generation"],
                "initialized_hex": gen["initialized"].hex()
                if gen["initialized"]
                else None,
                "stopped_hex": gen["stopped"].hex() if gen["stopped"] else None,
                "currentness_hex": curr.hex(),
            }
        return {"ok": False, "error": "unknown-op"}


class RuntimeAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="ocbox-rt-attest-")
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)

        self.boot_id = ra.read_boot_id()
        self.host_ns = ra.read_host_namespaces()
        self.boot_btime = ra.read_boot_btime()

        self.runtime_dir = self.root / "bin"
        self.runtime_dir.mkdir(mode=0o755)
        self.runtime_bin = self.runtime_dir / "crun-attested"
        self.runtime_bin.write_bytes(b"\x7fELFfake-attested-crun-binary-v1")
        os.chmod(self.runtime_bin, 0o555)
        self.runtime_sha = hashlib.sha256(self.runtime_bin.read_bytes()).hexdigest()

        self.key = secrets.token_bytes(32)
        self.key_dir = self.root / "keys"
        self.key_dir.mkdir(mode=0o700)
        self.key_file = self.key_dir / "attest.key"
        self.key_file.write_text(self.key.hex() + "\n", encoding="ascii")
        os.chmod(self.key_file, 0o400)

        self.sock_dir = self.root / "run" / "ocbox-runtime-attestd"
        self.daemon = _FakeAttestDaemon(
            sock_dir=self.sock_dir,
            key=self.key,
            boot_id=self.boot_id,
            runtime_artifact=self.runtime_sha,
            host_ns=self.host_ns,
        )
        self.daemon.start()

        self.config_dir = self.root / "config" / "oc-box"
        self.config_dir.mkdir(mode=0o700, parents=True)
        self.config_path = self.config_dir / "config.json"
        self.state_root = str(self.root / "oci-state")
        self._write_config(
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "crun-attest-v1",
                    "runtime_path": str(self.runtime_bin),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(self.key_file),
                }
            }
        )
        self.provider = ra.load_provider(
            self.config_path, allow_user_owned_runtime=True
        )
        assert self.provider is not None

    def tearDown(self) -> None:
        self.daemon.stop()
        # Restore writable bits if a test made files read-only before cleanup.
        for path in (self.key_file, self.runtime_bin):
            try:
                if path.exists() and not path.is_symlink():
                    os.chmod(path, 0o600)
            except OSError:
                pass
        self.tmp.cleanup()

    def _write_config(self, data: dict, path: Path | None = None) -> Path:
        target = self.config_path if path is None else path
        target.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(target, 0o600)
        return target

    def _inspect_stopped(
        self,
        cid: str,
        *,
        status: str = "created",
        pid: int = 0,
        conmon_pid: int | None = 0,
        started_at: str | None = "0001-01-01T00:00:00Z",
        running: bool = False,
    ) -> dict:
        state: dict = {
            "Status": status,
            "Running": running,
            "Pid": pid,
            "StartedAt": started_at,
        }
        if conmon_pid is not None:
            state["ConmonPid"] = conmon_pid
        return {"Id": cid, "State": state}

    # --- 1. Configuration loading & fail-closed validation ---

    def test_disabled_by_default_config(self) -> None:
        # Missing directory and missing config file return None.
        self.assertIsNone(ra.load_provider(self.root / "absent-dir" / "config.json"))
        self.assertIsNone(ra.load_provider(self.config_dir / "absent.json"))

        # Absent runtime_attestation section returns None.
        p = self._write_config(
            {"logs": {"journald": False}}, self.config_dir / "no-sec.json"
        )
        self.assertIsNone(ra.load_provider(p))

        # Empty section returns None.
        p = self._write_config(
            {"runtime_attestation": {}}, self.config_dir / "empty.json"
        )
        self.assertIsNone(ra.load_provider(p))

        # Explicitly enabled: false returns None even with other fields present.
        p = self._write_config(
            {
                "runtime_attestation": {
                    "enabled": False,
                    "provider": "crun-attest-v1",
                    "runtime_path": "/nonexistent/crun",
                }
            },
            self.config_dir / "disabled.json",
        )
        self.assertIsNone(ra.load_provider(p))

        # TOML config: disabled returns None, enabled returns validated ProviderConfig
        # on Python 3.11+ (tomllib); Python 3.10 fails closed with toml-unsupported.
        toml_disabled = self.config_dir / "disabled.toml"
        toml_disabled.write_text(
            "[runtime_attestation]\nenabled = false\n", encoding="utf-8"
        )
        os.chmod(toml_disabled, 0o600)
        if sys.version_info < (3, 11):
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(toml_disabled)
            self.assertEqual(ctx.exception.category, "config-invalid")
            return
        self.assertIsNone(ra.load_provider(toml_disabled))

        toml_enabled = self.config_dir / "enabled.toml"
        toml_enabled.write_text(
            "[runtime_attestation]\n"
            "enabled = true\n"
            'provider = "crun-attest-v1"\n'
            f'runtime_path = "{self.runtime_bin}"\n'
            f'runtime_sha256 = "{self.runtime_sha}"\n'
            f'socket_path = "{self.daemon.sock_path}"\n'
            f'key_file = "{self.key_file}"\n',
            encoding="utf-8",
        )
        os.chmod(toml_enabled, 0o600)
        loaded = ra.load_provider(toml_enabled, allow_user_owned_runtime=True)
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.runtime_sha256, self.runtime_sha)
        # Key bytes must never appear in ProviderConfig repr.
        self.assertNotIn(self.key.hex(), repr(loaded))

    def test_config_symlink_and_unsafe_permissions_refused(self) -> None:
        # Symlinked config file refused.
        link_cfg = self.config_dir / "link.json"
        link_cfg.symlink_to(self.config_path)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(link_cfg, allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "config-invalid")

        # Symlinked config parent directory refused.
        link_dir = self.root / "link-cfg-dir"
        link_dir.symlink_to(self.config_dir)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(link_dir / "config.json", allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "config-invalid")

        # Group-writable config file refused.
        os.chmod(self.config_path, 0o660)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(self.config_path, allow_user_owned_runtime=True)
            self.assertEqual(ctx.exception.category, "config-invalid")
        finally:
            os.chmod(self.config_path, 0o600)

        # Unknown key, missing enabled, wrong provider name, duplicate JSON key refused.
        bad_payloads = [
            {"runtime_attestation": {"provider": "crun-attest-v1"}},
            {"runtime_attestation": {"enabled": "true"}},
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "other-provider",
                    "runtime_path": str(self.runtime_bin),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(self.key_file),
                }
            },
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "crun-attest-v1",
                    "runtime_path": str(self.runtime_bin),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(self.key_file),
                    "extra_unknown": 1,
                }
            },
        ]
        for idx, body in enumerate(bad_payloads):
            bp = self._write_config(body, self.config_dir / f"bad-{idx}.json")
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(bp, allow_user_owned_runtime=True)
            self.assertEqual(ctx.exception.category, "config-invalid")

        dup_path = self.config_dir / "dup.json"
        dup_path.write_text(
            '{"runtime_attestation":{"enabled":false},"runtime_attestation":{"enabled":false}}',
            encoding="utf-8",
        )
        os.chmod(dup_path, 0o600)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(dup_path, allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "config-invalid")

    def test_runtime_socket_and_key_safety_refusals(self) -> None:
        # 1. Production mode (allow_user_owned_runtime=False) refuses non-root runtime binary.
        if os.geteuid() != 0:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(self.config_path, allow_user_owned_runtime=False)
            self.assertEqual(ctx.exception.category, "runtime-invalid")

        # 2. Stock crun / SHA-256 mismatch refused.
        stock_bin = self.runtime_dir / "stock-crun"
        stock_bin.write_bytes(b"\x7fELFstock-unpatched-crun")
        os.chmod(stock_bin, 0o555)
        bad_rt = self._write_config(
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "crun-attest-v1",
                    "runtime_path": str(stock_bin),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(self.key_file),
                }
            },
            self.config_dir / "stock.json",
        )
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(bad_rt, allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "runtime-invalid")
        self.assertEqual(ctx.exception.detail, "sha256-mismatch")

        # 3. Symlinked runtime binary refused.
        rt_link = self.runtime_dir / "crun-link"
        rt_link.symlink_to(self.runtime_bin)
        bad_rt_link = self._write_config(
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "crun-attest-v1",
                    "runtime_path": str(rt_link),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(self.key_file),
                }
            },
            self.config_dir / "rt-link.json",
        )
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(bad_rt_link, allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "runtime-invalid")

        # 4. Writable runtime binary mode (0755) refused.
        os.chmod(self.runtime_bin, 0o755)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(self.config_path, allow_user_owned_runtime=True)
            self.assertEqual(ctx.exception.category, "runtime-invalid")
        finally:
            os.chmod(self.runtime_bin, 0o555)

        # 5. Unsafe socket dir mode (0755 instead of 0700) refused.
        os.chmod(self.sock_dir, 0o755)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(self.config_path, allow_user_owned_runtime=True)
            self.assertEqual(ctx.exception.category, "socket-invalid")
        finally:
            os.chmod(self.sock_dir, 0o700)

        # 6. Unsafe key file permissions (0600 instead of 0400) refused.
        os.chmod(self.key_file, 0o600)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.load_provider(self.config_path, allow_user_owned_runtime=True)
            self.assertEqual(ctx.exception.category, "key-invalid")
            self.assertNotIn(self.key.hex(), str(ctx.exception))
        finally:
            os.chmod(self.key_file, 0o400)

        # 7. Symlinked key file refused.
        key_link = self.key_dir / "link.key"
        key_link.symlink_to(self.key_file)
        bad_key_cfg = self._write_config(
            {
                "runtime_attestation": {
                    "enabled": True,
                    "provider": "crun-attest-v1",
                    "runtime_path": str(self.runtime_bin),
                    "runtime_sha256": self.runtime_sha,
                    "socket_path": str(self.daemon.sock_path),
                    "key_file": str(key_link),
                }
            },
            self.config_dir / "key-link.json",
        )
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(bad_key_cfg, allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "key-invalid")

    # --- 2. Positive current chain, cross-invocation verification, no version allowlist ---

    def test_positive_current_chain_and_cross_invocation(self) -> None:
        cid = "cid-pos-001"
        prep = ra.prepare_attempt(
            self.provider, state_root=self.state_root, container_id=cid
        )
        # Use a different crun_version / crun_commit to prove no hardcoded allowlist!
        gen_id = self.daemon.simulate_start(
            state_root=self.state_root,
            container_id=cid,
            crun_version="1.35.9-custom",
            crun_commit="deadbeef" * 5,
        )

        # Post-start live verification with exact init_nonce BEFORE ready=True.
        init_proof = ra.verify_running_generation(self.provider, prepared=prep)
        self.assertEqual(init_proof.generation, gen_id)
        self.assertEqual(init_proof.subject, prep.subject)
        self.assertEqual(len(init_proof.init_digest), 64)

        # While still running, stopped verification must fail closed.
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_stopped_container(
                self.provider, state_root=self.state_root, container_id=cid
            )
        self.assertEqual(ctx.exception.category, "status-refused")
        self.assertEqual(ctx.exception.detail, "running")

        # Clean stop -> same-invocation verification with exact nonces succeeds!
        self.daemon.simulate_stop(state_root=self.state_root, container_id=cid)
        proof_same = ra.verify_stopped_container(
            self.provider,
            state_root=self.state_root,
            container_id=cid,
            expected_init_nonce=prep.init_nonce,
            expected_stop_nonce=prep.stop_nonce,
            expected_subject=prep.subject,
            expected_generation=gen_id,
        )
        self.assertIsInstance(proof_same, ra.StoppedProof)
        self.assertFalse(proof_same.never_started)
        self.assertEqual(proof_same.generation, gen_id)
        self.assertEqual(proof_same.init_digest, init_proof.init_digest)
        self.assertEqual(len(proof_same.stop_digest or ""), 64)

        # Cross-invocation verification (caller has NO prior init_nonce/stop_nonce) succeeds!
        proof_cross = ra.verify_stopped_container(
            self.provider,
            state_root=self.state_root,
            container_id=cid,
        )
        self.assertFalse(proof_cross.never_started)
        self.assertEqual(proof_cross.generation, gen_id)
        self.assertEqual(proof_cross.init_digest, proof_same.init_digest)
        self.assertEqual(proof_cross.stop_digest, proof_same.stop_digest)
        self.assertGreaterEqual(proof_cross.current_ns, proof_same.current_ns)

    # --- 3. never_started admission & all fail-closed preconditions ---

    def test_never_started_admission_and_refusals(self) -> None:
        cid = "cid-never-001"

        # Refused when allow_never_started=False (default).
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_stopped_container(
                self.provider,
                state_root=self.state_root,
                container_id=cid,
                inspect=self._inspect_stopped(cid),
            )
        self.assertEqual(ctx.exception.category, "never-started-refused")
        self.assertEqual(ctx.exception.detail, "not-allowed")

        # Admitted with allow_never_started=True for created / zero StartedAt.
        proof = ra.verify_stopped_container(
            self.provider,
            state_root=self.state_root,
            container_id=cid,
            allow_never_started=True,
            inspect=self._inspect_stopped(cid, status="created", conmon_pid=None),
        )
        self.assertTrue(proof.never_started)
        self.assertIsNone(proof.generation)
        self.assertIsNone(proof.init_digest)
        self.assertIsNone(proof.stop_digest)

        # Also admitted for exited container whose StartedAt is strictly from a PRIOR boot!
        prior_iso = datetime.fromtimestamp(
            self.boot_btime - 3600, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        proof_prior = ra.verify_stopped_container(
            self.provider,
            state_root=self.state_root,
            container_id=cid,
            allow_never_started=True,
            inspect=self._inspect_stopped(cid, status="exited", started_at=prior_iso),
        )
        self.assertTrue(proof_prior.never_started)

        # Refused when OCI state dir <state_root>/<container_id> exists!
        oci_dir = Path(self.state_root) / cid
        oci_dir.mkdir(parents=True)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.verify_stopped_container(
                    self.provider,
                    state_root=self.state_root,
                    container_id=cid,
                    allow_never_started=True,
                    inspect=self._inspect_stopped(cid),
                )
            self.assertEqual(ctx.exception.category, "never-started-refused")
            self.assertEqual(ctx.exception.detail, "oci-state-exists")
        finally:
            oci_dir.rmdir()

        # Refused when StartedAt is in THIS boot (catches stock-crun run this boot!).
        this_boot_iso = datetime.fromtimestamp(
            self.boot_btime + 10, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        bad_inspects = [
            ("inspect-missing", None),
            ("inspect-status", self._inspect_stopped(cid, status="running")),
            ("inspect-running", self._inspect_stopped(cid, running=True)),
            ("inspect-pid", self._inspect_stopped(cid, pid=1234)),
            ("inspect-conmon-pid", self._inspect_stopped(cid, conmon_pid=5678)),
            ("started-this-boot", self._inspect_stopped(cid, started_at=this_boot_iso)),
            (
                "started-at-format",
                self._inspect_stopped(cid, started_at="not-a-timestamp"),
            ),
            ("inspect-id", self._inspect_stopped("other-cid")),
        ]
        for expected_detail, bad_inspect in bad_inspects:
            with self.assertRaises(ra.AttestationError, msg=expected_detail) as ctx:
                ra.verify_stopped_container(
                    self.provider,
                    state_root=self.state_root,
                    container_id=cid,
                    allow_never_started=True,
                    inspect=bad_inspect,
                )
            self.assertEqual(ctx.exception.category, "never-started-refused")
            self.assertEqual(ctx.exception.detail, expected_detail)

        # Refused when daemon_started_before_boot_runs is False!
        self.daemon.daemon_started_before_boot_runs = False
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.verify_stopped_container(
                    self.provider,
                    state_root=self.state_root,
                    container_id=cid,
                    allow_never_started=True,
                    inspect=self._inspect_stopped(cid),
                )
            self.assertEqual(ctx.exception.category, "never-started-refused")
            self.assertEqual(ctx.exception.detail, "daemon-late")
        finally:
            self.daemon.daemon_started_before_boot_runs = True

    # --- 4. verify_running_generation with exact init_nonce & stock crun refusal ---

    def test_verify_running_generation_exact_init_nonce_and_stock_crun(self) -> None:
        # Stock crun: container was started without attestd registration -> never_started -> refused!
        cid_stock = "cid-stock-start"
        prep_stock = ra.prepare_attempt(
            self.provider, state_root=self.state_root, container_id=cid_stock
        )
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_running_generation(self.provider, prepared=prep_stock)
        self.assertEqual(ctx.exception.category, "status-refused")
        self.assertEqual(ctx.exception.detail, "never_started")

        # Wrong init_nonce refused!
        cid = "cid-run-nonce"
        prep = ra.prepare_attempt(
            self.provider, state_root=self.state_root, container_id=cid
        )
        self.daemon.simulate_start(state_root=self.state_root, container_id=cid)
        wrong_nonce = secrets.token_hex(16)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_running_generation(
                self.provider,
                state_root=self.state_root,
                container_id=cid,
                expected_init_nonce=wrong_nonce,
            )
        self.assertEqual(ctx.exception.category, "claim-mismatch")
        self.assertEqual(ctx.exception.detail, "nonce")

        # Exact init_nonce passes!
        proof = ra.verify_running_generation(self.provider, prepared=prep)
        self.assertEqual(proof.container_id, cid)

        # Weakened confinement during running generation refused before ready=True!
        cid_weak = "cid-run-weak"
        prep_weak = ra.prepare_attempt(
            self.provider, state_root=self.state_root, container_id=cid_weak
        )
        self.daemon.simulate_start(
            state_root=self.state_root,
            container_id=cid_weak,
            confinement=_valid_confinement(self.host_ns, seccomp_mode=0),
        )
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_running_generation(self.provider, prepared=prep_weak)
        self.assertEqual(ctx.exception.category, "confinement-invalid")
        self.assertEqual(ctx.exception.detail, "seccomp-mode")

    # --- 5. recheck_current catches concurrent restart (superseded) & staging starts ---

    def test_recheck_current_catches_concurrent_restart(self) -> None:
        cid = "cid-recheck-001"
        self.daemon.simulate_start(state_root=self.state_root, container_id=cid)
        self.daemon.simulate_stop(state_root=self.state_root, container_id=cid)
        proof = ra.verify_stopped_container(
            self.provider, state_root=self.state_root, container_id=cid
        )

        # While still stopped, recheck_current succeeds and advances current_ns.
        refreshed = ra.recheck_current(self.provider, proof)
        self.assertEqual(refreshed.generation, proof.generation)
        self.assertGreaterEqual(refreshed.current_ns, proof.current_ns)

        # Concurrent restart occurs during slot staging -> prior gen is now superseded!
        self.daemon.simulate_start(state_root=self.state_root, container_id=cid)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.recheck_current(self.provider, refreshed)
        self.assertEqual(ctx.exception.category, "status-refused")
        self.assertEqual(ctx.exception.detail, "superseded")

        # Also test recheck_current on a never_started proof catching a concurrent start!
        cid_ns = "cid-recheck-ns"
        proof_ns = ra.verify_stopped_container(
            self.provider,
            state_root=self.state_root,
            container_id=cid_ns,
            allow_never_started=True,
            inspect=self._inspect_stopped(cid_ns),
        )
        # Missing fresh inspect on never_started proof must refuse!
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.recheck_current(self.provider, proof_ns)
        self.assertEqual(ctx.exception.category, "never-started-refused")
        self.assertEqual(ctx.exception.detail, "inspect-missing")

        # Invalid explicit boot_btime must refuse!
        for bad_btime in (0, -1, True, "1234"):
            with self.assertRaises(ra.AttestationError, msg=repr(bad_btime)) as ctx:
                ra.recheck_current(
                    self.provider,
                    proof_ns,
                    inspect=self._inspect_stopped(cid_ns),
                    boot_btime=bad_btime,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.category, "argument-invalid")
            self.assertEqual(ctx.exception.detail, "boot-btime")

        refreshed_ns = ra.recheck_current(
            self.provider, proof_ns, inspect=self._inspect_stopped(cid_ns)
        )
        self.assertTrue(refreshed_ns.never_started)

        self.daemon.simulate_start(state_root=self.state_root, container_id=cid_ns)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.recheck_current(
                self.provider, refreshed_ns, inspect=self._inspect_stopped(cid_ns)
            )
        self.assertEqual(ctx.exception.category, "status-refused")
        self.assertEqual(ctx.exception.detail, "running")

    # --- 6. Empty cgroup_path fails closed ---

    def test_empty_cgroup_path_fails_closed(self) -> None:
        cid = "cid-empty-cg"
        self.daemon.simulate_start(
            state_root=self.state_root, container_id=cid, cgroup_path=""
        )
        self.daemon.simulate_stop(state_root=self.state_root, container_id=cid)
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_stopped_container(
                self.provider, state_root=self.state_root, container_id=cid
            )
        self.assertEqual(ctx.exception.category, "status-refused")
        self.assertEqual(ctx.exception.detail, "incomplete")

    # --- 7. MAC / tamper / replay / expired / wrong-artifact / wrong-boot / confinement ---

    def test_mac_tamper_replay_expired_wrong_bindings_and_confinement(self) -> None:
        cid = "cid-crypto"
        sr = self.state_root
        subject = secrets.token_hex(32)
        gen_id = secrets.token_hex(16)
        init_nonce = secrets.token_hex(16)
        stop_nonce = secrets.token_hex(16)
        curr_nonce = secrets.token_hex(16)
        base_ns = 1_000_000_000

        def build_chain(
            *,
            init_body_ov: dict | None = None,
            stop_body_ov: dict | None = None,
            curr_body_ov: dict | None = None,
            conf_ov: dict | None = None,
            sign_key: bytes | None = None,
        ):
            k = self.key if sign_key is None else sign_key
            ib = {
                "contract": ra.CONTRACT,
                "kind": "initialized",
                "boot_id": self.boot_id,
                "runtime_artifact": self.runtime_sha,
                "state_root": sr,
                "container_id": cid,
                "subject": subject,
                "generation": gen_id,
                "nonce": init_nonce,
                "crun_version": "1.31",
                "crun_commit": "a84965e1278d08d6c75d5b8a41a3e72a7a11fa5b",
                "observed_ns": base_ns + 10,
                "confinement": _valid_confinement(self.host_ns, **(conf_ov or {})),
            }
            if init_body_ov:
                ib.update(init_body_ov)
            init_b = _sign(k, ib)
            init_d = hashlib.sha256(init_b).hexdigest()

            sb = {
                "contract": ra.CONTRACT,
                "kind": "stopped",
                "boot_id": self.boot_id,
                "runtime_artifact": self.runtime_sha,
                "state_root": sr,
                "container_id": cid,
                "subject": subject,
                "generation": gen_id,
                "nonce": stop_nonce,
                "init_receipt": init_d,
                "exit_observed": True,
                "cgroup_empty": True,
                "oci_deleted": True,
                "forced_kill": False,
                "observed_ns": base_ns + 20,
            }
            if stop_body_ov:
                sb.update(stop_body_ov)
            stop_b = _sign(k, sb)
            stop_d = hashlib.sha256(stop_b).hexdigest()

            cb = {
                "contract": ra.CONTRACT,
                "kind": "currentness",
                "boot_id": self.boot_id,
                "runtime_artifact": self.runtime_sha,
                "state_root": sr,
                "container_id": cid,
                "subject": subject,
                "generation": gen_id,
                "nonce": curr_nonce,
                "status": "current",
                "init_receipt": init_d,
                "stop_receipt": stop_d,
                "observed_ns": base_ns + 30,
            }
            if curr_body_ov:
                cb.update(curr_body_ov)
            curr_b = _sign(k, cb)
            return init_b, stop_b, curr_b

        def verify(init_b, stop_b, curr_b, **kw):
            params = {
                "key": self.key,
                "boot_id": self.boot_id,
                "runtime_artifact": self.runtime_sha,
                "state_root": sr,
                "container_id": cid,
                "host_namespaces": self.host_ns,
                "initialized": init_b,
                "stopped": stop_b,
                "currentness": curr_b,
                "expected_current_nonce": curr_nonce,
                "now_ns": base_ns + 40,
                "expires_ns": base_ns + 100,
            }
            params.update(kw)
            return ra.verify_stopped_generation(**params)

        # Baseline succeeds.
        init_b, stop_b, curr_b = build_chain()
        proof = verify(init_b, stop_b, curr_b)
        self.assertEqual(proof.generation, gen_id)

        # MAC-only flip on each envelope fails closed with mac-mismatch.
        def flip_mac(raw: bytes) -> bytes:
            obj = json.loads(raw.decode("ascii"))
            obj["mac"] = ("1" if obj["mac"][0] == "0" else "0") + obj["mac"][1:]
            return _canonical(obj)

        for label, args in (
            ("init-mac", (flip_mac(init_b), stop_b, curr_b)),
            ("stop-mac", (init_b, flip_mac(stop_b), curr_b)),
            ("curr-mac", (init_b, stop_b, flip_mac(curr_b))),
        ):
            with self.assertRaises(ra.AttestationError, msg=label) as ctx:
                verify(*args)
            self.assertEqual(ctx.exception.category, "mac-mismatch")

        # Non-canonical JSON (extra space) refused.
        non_canon = init_b.replace(b":", b": ", 1)
        with self.assertRaises(ra.AttestationError) as ctx:
            verify(non_canon, stop_b, curr_b)
        self.assertEqual(ctx.exception.category, "receipt-invalid")

        # Replay (mismatched current_nonce), wrong artifact, wrong boot_id, wrong state_root.
        for label, ov in (
            ("replay-nonce", {"expected_current_nonce": secrets.token_hex(16)}),
            ("wrong-artifact", {"runtime_artifact": "0" * 64}),
            ("wrong-boot", {"boot_id": "00000000-0000-0000-0000-000000000000"}),
            ("wrong-state-root", {"state_root": "/run/user/9999/other"}),
            ("wrong-cid", {"container_id": "other-cid"}),
        ):
            with self.assertRaises(ra.AttestationError, msg=label) as ctx:
                verify(init_b, stop_b, curr_b, **ov)
            self.assertEqual(ctx.exception.category, "claim-mismatch")

        # Prior-invocation init_nonce == stop_nonce refused.
        bad_i, bad_s, bad_c = build_chain(stop_body_ov={"nonce": init_nonce})
        with self.assertRaises(ra.AttestationError) as ctx:
            verify(bad_i, bad_s, bad_c)
        self.assertEqual(ctx.exception.category, "claim-mismatch")

        # forced_kill=True, cgroup_empty=False, exit_observed=False, oci_deleted=False refused.
        for field_name, val in (
            ("forced_kill", True),
            ("cgroup_empty", False),
            ("exit_observed", False),
            ("oci_deleted", False),
        ):
            bi, bs, bc = build_chain(stop_body_ov={field_name: val})
            with self.assertRaises(ra.AttestationError, msg=field_name) as ctx:
                verify(bi, bs, bc)
            self.assertEqual(ctx.exception.category, "claim-mismatch")

        # Expired and broken monotonic timestamps refused.
        with self.assertRaises(ra.AttestationError) as ctx:
            verify(init_b, stop_b, curr_b, expires_ns=base_ns + 39)
        self.assertEqual(ctx.exception.category, "time-order")

        for label, bi, bs, bc in (
            ("init>=stop", *build_chain(stop_body_ov={"observed_ns": base_ns + 10})),
            ("stop>curr", *build_chain(curr_body_ov={"observed_ns": base_ns + 19})),
            ("curr>now", *build_chain(curr_body_ov={"observed_ns": base_ns + 50})),
        ):
            with self.assertRaises(ra.AttestationError, msg=label) as ctx:
                verify(bi, bs, bc)
            self.assertEqual(ctx.exception.category, "time-order")

        # Weakened confinement cases all refused with confinement-invalid.
        for label, conf_ov, req_ro in (
            ("no-new-privs", {"no_new_privileges": False}, False),
            ("core-cur", {"core_limit_cur": 4096}, False),
            ("core-max", {"core_limit_max": 4096}, False),
            ("seccomp", {"seccomp_mode": 0}, False),
            ("mnt-ns", {"mnt_ns": self.host_ns["mnt_ns"]}, False),
            ("pid-ns", {"pid_ns": self.host_ns["pid_ns"]}, False),
            ("user-ns", {"user_ns": self.host_ns["user_ns"]}, False),
            ("readonly", {"readonly_rootfs": False}, True),
        ):
            bi, bs, bc = build_chain(conf_ov=conf_ov)
            with self.assertRaises(ra.AttestationError, msg=label) as ctx:
                verify(bi, bs, bc, require_readonly_rootfs=req_ro)
            self.assertEqual(ctx.exception.category, "confinement-invalid")

    def test_daemon_unavailable_and_refused_fail_closed(self) -> None:
        # Daemon returns ok:false -> daemon-refused.
        self.daemon.reply_override = {"ok": False, "error": "ledger-full"}
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.prepare_attempt(
                self.provider, state_root=self.state_root, container_id="cid-err"
            )
        self.assertEqual(ctx.exception.category, "daemon-refused")
        self.assertEqual(ctx.exception.detail, "ledger-full")

        # Malformed non-JSON reply -> daemon-unavailable.
        self.daemon.raw_reply_override = b"not-json\n"
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.prepare_attempt(
                self.provider, state_root=self.state_root, container_id="cid-err"
            )
        self.assertEqual(ctx.exception.category, "daemon-unavailable")

        # Stopped daemon -> socket-invalid or daemon-unavailable (fail closed!).
        self.daemon.stop()
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_stopped_container(
                self.provider, state_root=self.state_root, container_id="cid-down"
            )
        self.assertIn(ctx.exception.category, ("socket-invalid", "daemon-unavailable"))

    def test_audit_hardening_root_leaf_ascii_cid_never_started_toctou_and_deadline(
        self,
    ) -> None:
        # 1. _open_dir_nofollow must refuse Path("/") for every leaf_check.
        for check in (
            "socket_dir",
            "owned",
            "runtime_parent",
            "root_only",
            "state_root",
        ):
            with self.assertRaises(ValueError, msg=check):
                with ra._open_dir_nofollow(Path("/"), uid=1000, leaf_check=check):
                    pass
        with self.assertRaises(ra.AttestationError) as ctx:
            ra._verify_socket_path(Path("/attest.sock"))
        self.assertEqual(ctx.exception.category, "socket-invalid")
        with self.assertRaises(ra.AttestationError) as ctx:
            ra._load_key(Path("/attest.key"))
        self.assertEqual(ctx.exception.category, "key-invalid")
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.load_provider(Path("/config.json"), allow_user_owned_runtime=True)
        self.assertEqual(ctx.exception.category, "config-invalid")
        with self.assertRaises(ra.AttestationError) as ctx:
            ra.verify_runtime_binary(
                ra.ProviderConfig(
                    provider=self.provider.provider,
                    runtime_path=Path("/crun"),
                    runtime_sha256=self.provider.runtime_sha256,
                    socket_path=self.provider.socket_path,
                    key_file=self.provider.key_file,
                    allow_user_owned_runtime=True,
                )
            )
        self.assertEqual(ctx.exception.category, "runtime-invalid")

        # 2. _container_id_ok requires strict ASCII starting with [A-Za-z0-9].
        for bad_cid in (
            "",
            ".",
            "..",
            ".hidden",
            "-lead",
            "_lead",
            "cid\u00e9",
            "cid\u0660",
            "a" * 129,
            "cid\n",
        ):
            self.assertFalse(ra._container_id_ok(bad_cid), msg=repr(bad_cid))
        self.assertTrue(ra._container_id_ok("a" * 128))
        self.assertTrue(ra._container_id_ok("Cid_0.1-z"))

        # 3. _verify_never_started_inspect requires Id, Running, non-empty StartedAt.
        cid = "cid-strict-inspect"
        missing_id = self._inspect_stopped(cid)
        del missing_id["Id"]
        missing_running = self._inspect_stopped(cid)
        del missing_running["State"]["Running"]
        missing_started = self._inspect_stopped(cid)
        del missing_started["State"]["StartedAt"]
        empty_started = self._inspect_stopped(cid, started_at="")
        none_started = self._inspect_stopped(cid, started_at=None)
        for detail, bad in (
            ("inspect-id", missing_id),
            ("inspect-running", missing_running),
            ("started-at-type", missing_started),
            ("started-at-empty", empty_started),
            ("started-at-type", none_started),
        ):
            with self.assertRaises(ra.AttestationError, msg=detail) as ctx:
                ra._verify_never_started_inspect(
                    bad, container_id=cid, boot_btime=self.boot_btime
                )
            self.assertEqual(ctx.exception.category, "never-started-refused")
            self.assertEqual(ctx.exception.detail, detail)

        # 4. _verify_oci_state_dir_absent refuses world-writable state_root.
        ww_state = self.root / "ww-state"
        ww_state.mkdir(mode=0o700)
        os.chmod(ww_state, 0o777)
        try:
            with self.assertRaises(ra.AttestationError) as ctx:
                ra._verify_oci_state_dir_absent(str(ww_state), cid)
            self.assertEqual(ctx.exception.category, "never-started-refused")
            self.assertEqual(ctx.exception.detail, "oci-state-check-failed")
        finally:
            os.chmod(ww_state, 0o700)

        # 5. verify_runtime_binary catches rename/replace TOCTOU on directory entry.
        real_pread = os.pread
        replaced = self.runtime_dir / "crun-replacement"
        replaced.write_bytes(b"\x7fELFfake-attested-crun-binary-v1")
        os.chmod(replaced, 0o555)
        swapped = [False]

        def pread_and_swap(fd, n, offset):
            chunk = real_pread(fd, n, offset)
            if not swapped[0]:
                swapped[0] = True
                os.replace(replaced, self.runtime_bin)
            return chunk

        from unittest.mock import patch

        with patch.object(ra.os, "pread", side_effect=pread_and_swap):
            with self.assertRaises(ra.AttestationError) as ctx:
                ra.verify_runtime_binary(self.provider)
        self.assertEqual(ctx.exception.category, "runtime-invalid")
        self.assertEqual(ctx.exception.detail, "binary-unsafe")

        # 6. _rpc_call enforces total monotonic deadline across trickle recv chunks.
        slow_dir = self.root / "run" / "slow-attestd"
        slow_dir.mkdir(mode=0o700, parents=True)
        slow_sock_path = slow_dir / "attest.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        srv.bind(str(slow_sock_path))
        os.chmod(slow_sock_path, 0o600)
        srv.listen(4)
        stop_srv = threading.Event()

        def trickle() -> None:
            try:
                srv.settimeout(1.0)
                conn, _ = srv.accept()
                with conn:
                    conn.recv(4096)
                    for _ in range(10):
                        if stop_srv.is_set():
                            break
                        conn.sendall(b"{")
                        time.sleep(0.06)
            except OSError:
                pass
            finally:
                srv.close()

        t = threading.Thread(target=trickle, daemon=True)
        t.start()
        try:
            slow_provider = ra.ProviderConfig(
                provider=self.provider.provider,
                runtime_path=self.provider.runtime_path,
                runtime_sha256=self.provider.runtime_sha256,
                socket_path=slow_sock_path,
                key_file=self.provider.key_file,
                allow_user_owned_runtime=True,
            )
            with patch.object(ra, "_RPC_TIMEOUT_SECONDS", 0.15):
                with self.assertRaises(ra.AttestationError) as ctx:
                    ra._rpc_call(slow_provider, {"op": "ping"})
            self.assertEqual(ctx.exception.category, "daemon-unavailable")
            self.assertEqual(ctx.exception.detail, "ipc-io")
        finally:
            stop_srv.set()
            t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
