"""Tests for 'oc-box web --ssh' and 'oc-box web --ssh-host DEST'."""

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import oc_box as box
from oc_box import web_manager_reservations as reservations
from oc_box import web_ssh
from oc_box import web_studio_attach
from oc_box import workspace_service as service


class WebSSHValidationTests(unittest.TestCase):
    def test_validate_destination_accepts_safe_hosts_and_rejects_injection(self):
        for good in (
            "devbox",
            "alice@devbox.example.com",
            "user_1@192.0.2.10",
            "user@[2001:db8::1]",
            "ssh://alice@devbox.example.com:2222",
        ):
            with self.subTest(good=good):
                self.assertEqual(web_ssh.validate_destination(good), good)

        for bad in (
            "",
            "-oProxyCommand=id",
            "--help",
            "devbox; id",
            "devbox\nProxyCommand",
            "devbox\x00evil",
            "devbox/path",
            "ssh://-evil",
            "user@host with spaces",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(web_ssh.WebSSHError):
                    web_ssh.validate_destination(bad)

    def test_validate_remote_executable(self):
        self.assertIsNone(web_ssh.validate_remote_executable(None))
        for good in ("oc-box", "/usr/local/bin/oc-box", "~/.local/bin/oc-box"):
            with self.subTest(good=good):
                self.assertEqual(web_ssh.validate_remote_executable(good), good)
        for bad in (
            "",
            ".",
            "..",
            "-x",
            "oc-box;id",
            "/tmp/a b",
            "foo\nbar",
            "relative/path",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(web_ssh.WebSSHError):
                    web_ssh.validate_remote_executable(bad)

    def test_parse_port_hints_and_nonce(self):
        self.assertEqual(web_ssh.parse_port_hints("41000,41001"), (41000, 41001))
        for bad in (
            None,
            "",
            "41000,41000",
            "80,41001",
            "41000,70000",
            "abc,def",
            "0,1024",
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(web_ssh.parse_port_hints(bad))
        self.assertEqual(web_ssh.parse_nonce("a" * 32), "a" * 32)
        for bad_nonce in (None, "", "A" * 32, "a" * 31, "g" * 32):
            with self.subTest(bad_nonce=bad_nonce):
                self.assertIsNone(web_ssh.parse_nonce(bad_nonce))

    def test_shell_quote_is_safe_across_posix_fish_and_csh_and_bootstrap_has_no_specials(
        self,
    ):
        for ch in ("'", "\\", "!"):
            self.assertNotIn(ch, web_ssh._REMOTE_BOOTSTRAP)
        hostile = """/work/a'"\\! ; id ; #"""
        quoted = web_ssh.shell_quote(hostile)
        # No single-quoted segment may contain ', \, or ! (fish/csh breakout safe).
        in_sq = False
        i = 0
        while i < len(quoted):
            ch = quoted[i]
            if not in_sq and ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_sq = not in_sq
            elif in_sq:
                self.assertNotIn(ch, ("'", "\\", "!"), quoted)
            i += 1
        self.assertFalse(in_sq)
        res = subprocess.run(
            ["/bin/sh", "-c", f"printf '%s' {quoted}"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(res.stdout, hostile)

    def test_web_parser_and_cli_validation_including_empty_ssh_host(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                service.parse_web_args(["--ssh", "--ssh-host", "devbox"])

        parsed_remote = service.parse_web_args(["--ssh", "--port", "18080"])
        self.assertTrue(parsed_remote.ssh)
        self.assertIsNone(parsed_remote.ssh_host)

        parsed_local = service.parse_web_args(
            [
                "--ssh-host",
                "devbox",
                "--project",
                "/work/demo",
                "--remote-oc-box",
                "~/.local/bin/oc-box",
            ]
        )
        self.assertFalse(parsed_local.ssh)
        self.assertEqual(parsed_local.ssh_host, "devbox")
        self.assertEqual(parsed_local.remote_oc_box, "~/.local/bin/oc-box")

        host_env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
        with patch.dict(os.environ, host_env, clear=True):
            # --remote-oc-box refused without --ssh-host
            with self.assertRaisesRegex(box.BoxError, "--remote-oc-box"):
                box.main(["web", "--remote-oc-box", "/usr/local/bin/oc-box"])

            # --ssh-host requires explicit --project or --workspace
            with self.assertRaisesRegex(
                box.BoxError, "--project REMOTE_PATH or --workspace ID"
            ):
                box.main(["web", "--ssh-host", "devbox"])

            # Empty --ssh-host "" MUST fail closed instead of falling through locally
            with (
                patch.object(
                    box,
                    "check_backend",
                    side_effect=AssertionError("must not fall through to local web"),
                ),
                self.assertRaisesRegex(box.BoxError, "Invalid --ssh-host"),
            ):
                box.main(["web", "--ssh-host", "", "--project", "/work/demo"])

        # --ssh-host refused inside container
        with patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}):
            with self.assertRaisesRegex(box.BoxError, "host terminal"):
                box.main(["web", "--ssh-host", "devbox", "--project", "/work/demo"])

    def test_ssh_host_dispatches_before_local_podman_or_opencode_checks(self):
        host_env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
        with (
            patch.dict(os.environ, host_env, clear=True),
            patch.object(
                box, "check_backend", side_effect=AssertionError("no local podman")
            ),
            patch.object(
                box,
                "detect_opencode_release",
                side_effect=AssertionError("no local opencode"),
            ),
            patch.object(
                box, "find_workspace", side_effect=AssertionError("no local registry")
            ),
            patch.object(web_ssh, "run_ssh_web", return_value=0) as runner,
        ):
            rc = box.main(["web", "--ssh-host", "devbox", "--project", "/work/demo"])
        self.assertEqual(rc, 0)
        runner.assert_called_once()
        web_args = runner.call_args.args[1]
        self.assertEqual(web_args.ssh_host, "devbox")
        self.assertEqual(str(web_args.project), "/work/demo")

    def test_build_commands_enforce_hardened_ssh_options_and_no_arg_smuggling(self):
        web = service.parse_web_args(
            [
                "--ssh-host",
                "alice@devbox",
                "--project=-weird",
                "--session",
                "ses_fixture123",
                "--read-only",
                "--port",
                "18080",
                "--no-vault",
                "--no-live-history-sync",
                "--log-dir=/tmp/ocbox-logs",
                "--verbose=info",
            ]
        )
        remote_args = web_ssh.build_remote_web_args(web)
        self.assertEqual(
            remote_args,
            [
                "web",
                "--ssh",
                "--project=-weird",
                "--session",
                "ses_fixture123",
                "--read-only",
                "--port",
                "18080",
                "--no-vault",
                "--no-live-history-sync",
                "--log-dir=/tmp/ocbox-logs",
                "--verbose=info",
            ],
        )
        # Direct validation of session & port inside build_remote_web_args
        with self.assertRaises(web_ssh.WebSSHError):
            web_ssh.build_remote_web_args(
                SimpleNamespace(project="/work/demo", workspace=None, session="bad/ses")
            )
        with self.assertRaises(web_ssh.WebSSHError):
            web_ssh.build_remote_web_args(
                SimpleNamespace(
                    project="/work/demo", workspace=None, session=None, port=99999
                )
            )

        cmd = web_ssh.build_ssh_master_command(
            "/usr/bin/ssh", Path("/tmp/ctl/c"), "alice@devbox", "remote-cmd"
        )
        self.assertIn("ForwardAgent=no", cmd)
        self.assertIn("ForwardX11=no", cmd)
        self.assertIn("ClearAllForwardings=yes", cmd)
        self.assertIn("GatewayPorts=no", cmd)
        self.assertIn("ExitOnForwardFailure=yes", cmd)
        self.assertIn("ControlPersist=no", cmd)
        self.assertEqual(cmd[-3:], ["--", "alice@devbox", "remote-cmd"])

        fwd = web_ssh.build_ssh_forward_command(
            "/usr/bin/ssh", Path("/tmp/ctl/c"), "alice@devbox", 41234, 41235
        )
        self.assertEqual(
            fwd,
            [
                "/usr/bin/ssh",
                "-F",
                "/dev/null",
                "-S",
                "/tmp/ctl/c",
                "-O",
                "forward",
                "-o",
                "ClearAllForwardings=no",
                "-o",
                "GatewayPorts=no",
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                "127.0.0.1:41234:127.0.0.1:41234",
                "-L",
                "127.0.0.1:41235:127.0.0.1:41235",
                "--",
                "alice@devbox",
            ],
        )
        exit_cmd = web_ssh.build_ssh_exit_command(
            "/usr/bin/ssh", Path("/tmp/ctl/c"), "alice@devbox"
        )
        self.assertEqual(exit_cmd[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
        with self.assertRaises(web_ssh.WebSSHError):
            web_ssh.build_ssh_forward_command(
                "/usr/bin/ssh", Path("/tmp/ctl/c"), "alice@devbox", 41234, 41234
            )

    def test_control_path_length_percent_and_symlink_safety_and_browser_env_sanitization(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real"
            target.mkdir(mode=0o700)
            link = root / "symlink-xdg"
            link.symlink_to(target)
            pct = root / "dir%h"
            pct.mkdir(mode=0o700)
            for bad_xdg in (str(link), str(pct), "relative/dir"):
                with self.subTest(xdg=bad_xdg):
                    with patch.dict(os.environ, {"XDG_RUNTIME_DIR": bad_xdg}):
                        ctl_dir, ctl_path = web_ssh._create_control_path()
                        try:
                            self.assertNotEqual(str(ctl_dir.parent), bad_xdg)
                            self.assertNotIn("%", str(ctl_path))
                            self.assertLessEqual(len(os.fsencode(str(ctl_path))), 84)
                        finally:
                            import shutil

                            shutil.rmtree(ctl_dir, ignore_errors=True)

        with patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-secret",
                "PERSONAL_GITHUB_TOKEN": "ghp_secret",
                "DISPLAY": ":0",
            },
        ):
            env = web_ssh._sanitized_browser_env(box)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("PERSONAL_GITHUB_TOKEN", env)
        self.assertEqual(env.get("DISPLAY"), ":0")


class RemoteBootstrapTests(unittest.TestCase):
    def _make_stub_oc_box(self, target: Path):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            'print(json.dumps({"argv": sys.argv[1:], "hints": os.environ.get("OC_BOX_SSH_PORT_HINTS"), "nonce": os.environ.get("OC_BOX_SSH_NONCE")}))\n'
        )
        target.chmod(0o755)

    def test_assume_and_check_finds_fallback_override_rejects_builtins_and_preserves_hostile_args(
        self,
    ):
        nonce = "c" * 32
        hostile_path = """/work/dir with spaces '"\\! $(id)"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            empty_path = "/bin:/usr/bin"

            # 1. Missing everywhere -> exit 127 + nonce-tagged marker
            remote_cmd = web_ssh.build_remote_command(
                ["web", "--ssh", f"--project={hostile_path}"],
                port_hints=(41000, 41001),
                nonce=nonce,
            )
            res_missing = subprocess.run(
                ["/bin/sh", "-c", remote_cmd],
                env={"HOME": str(fake_home), "PATH": empty_path},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_missing.returncode, 127)
            self.assertIn(
                f"oc-box-ssh-error: remote-oc-box-not-found ref={nonce}",
                res_missing.stderr,
            )

            # 2. Shell builtin name like "cd" or "eval" via --remote-oc-box MUST be refused
            res_builtin = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    web_ssh.build_remote_command(
                        ["web", "--ssh"], remote_oc_box="eval", nonce=nonce
                    ),
                ],
                env={"HOME": str(fake_home), "PATH": empty_path},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_builtin.returncode, 127)

            # 3. Found in $HOME/.local/bin/oc-box when not on PATH; hostile arg stays literal
            user_bin = fake_home / ".local/bin/oc-box"
            self._make_stub_oc_box(user_bin)
            res_fallback = subprocess.run(
                ["/bin/sh", "-c", remote_cmd],
                env={"HOME": str(fake_home), "PATH": empty_path},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_fallback.returncode, 0, res_fallback.stderr)
            payload = json.loads(res_fallback.stdout)
            self.assertEqual(
                payload["argv"], ["web", "--ssh", f"--project={hostile_path}"]
            )
            self.assertEqual(payload["hints"], "41000,41001")
            self.assertEqual(payload["nonce"], nonce)

            # 4. Override with ~/custom/oc-box
            custom_bin = fake_home / "custom/oc-box"
            self._make_stub_oc_box(custom_bin)
            remote_override = web_ssh.build_remote_command(
                ["web", "--ssh", "--workspace", "a" * 32],
                remote_oc_box="~/custom/oc-box",
                nonce=nonce,
            )
            res_override = subprocess.run(
                ["/bin/sh", "-c", remote_override],
                env={"HOME": str(fake_home), "PATH": empty_path},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_override.returncode, 0, res_override.stderr)
            self.assertEqual(
                json.loads(res_override.stdout),
                {
                    "argv": ["web", "--ssh", "--workspace", "a" * 32],
                    "hints": None,
                    "nonce": nonce,
                },
            )


class DualReservationsPortHintTests(unittest.TestCase):
    def test_hints_used_when_free_fallback_when_occupied_and_retire_failure_honest(
        self,
    ):
        hints = web_ssh.choose_local_port_hints(0)
        self.assertIsNotNone(hints)
        mgr_hint, nat_hint = hints

        alloc = reservations.DualReservations(
            manager_port_hint=mgr_hint, native_port_hint=nat_hint
        )
        try:
            pair = alloc.take()
            self.assertIsNotNone(pair)
            self.assertEqual(pair.manager.address[1], mgr_hint)
            self.assertEqual(pair.native.address[1], nat_hint)
        finally:
            alloc.close()

        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2,
        ):
            s1.bind(("127.0.0.1", 0))
            s2.bind(("127.0.0.1", 0))
            busy_mgr = s1.getsockname()[1]
            busy_nat = s2.getsockname()[1]
            fallback = reservations.DualReservations(
                manager_port_hint=busy_mgr, native_port_hint=busy_nat
            )
            try:
                pair = fallback.take()
                self.assertIsNotNone(pair)
                self.assertNotEqual(pair.manager.address[1], busy_mgr)
                self.assertNotEqual(pair.native.address[1], busy_nat)
                self.assertNotEqual(pair.manager.address[1], pair.native.address[1])
            finally:
                fallback.close()

            # Explicit strict manager_port STILL fails closed when occupied
            with self.assertRaises(reservations.ReservationError):
                reservations.DualReservations(manager_port=busy_mgr)

            # Fallback _retire failure MUST report cleanup_confirmed=False
            def fake_retire_fail(entry):
                if entry is not None:
                    entry[0].close()
                return False

            with patch.object(reservations, "_retire", side_effect=fake_retire_fail):
                with self.assertRaises(reservations.ReservationError) as ctx:
                    reservations.DualReservations(manager_port_hint=busy_mgr)
            self.assertFalse(ctx.exception.cleanup_confirmed)


class RemoteSSHModeOutputTests(unittest.TestCase):
    def test_main_web_ssh_implies_no_open_and_consumes_hints_and_nonce_env(self):
        nonce = "d" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            host_env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
            host_env["OC_BOX_STATE_HOME"] = str(root / "state")
            host_env[web_ssh.PORT_HINTS_ENV] = "42000,42001"
            host_env[web_ssh.NONCE_ENV] = nonce
            with patch.dict(os.environ, host_env, clear=True):
                ws_path, data = box.create_workspace(project, "debian")
                data.update(ready=True, opencode_version="2.5.1")
                box.atomic_json(ws_path, data)
                fake_attached = service.AttachedControl(
                    {
                        "url": "http://127.0.0.1:41234",
                        "password": "c" * 32,
                        "workspace": data["id"],
                        "version": "2.5.1",
                        "session": "ses_root",
                    },
                    Mock(),
                    os.getpid(),
                )
                with (
                    patch.object(box, "check_backend"),
                    patch.object(service, "preflight_port"),
                    patch.object(service, "controller_running", return_value=True),
                    patch.object(
                        service,
                        "_attach_control",
                        return_value=contextlib.nullcontext(fake_attached),
                    ),
                    patch.object(
                        web_studio_attach, "run_live_studio", return_value=(0, None)
                    ) as run_live,
                ):
                    rc = box.main(["web", "--ssh", "--project", str(project)])
                    self.assertNotIn(web_ssh.PORT_HINTS_ENV, os.environ)
                    self.assertNotIn(web_ssh.NONCE_ENV, os.environ)
            self.assertEqual(rc, 0)
            _, kwargs = run_live.call_args
            self.assertTrue(kwargs["no_open"])
            self.assertTrue(kwargs["ssh_mode"])
            self.assertEqual(kwargs["port_hints"], (42000, 42001))
            self.assertEqual(kwargs["ssh_nonce"], nonce)

    def test_run_live_studio_ssh_mode_manual_guide_orchestrated_compact_and_reserve_ttl(
        self,
    ):
        nonce = "e" * 32
        bind_calls = []

        class FakeTerminal:
            interactive = True

            def __init__(self, sink):
                self._sink = sink

            def write(self, text, **_kw):
                # Match foreground._Terminal.write() strict ASCII encoding!
                text.encode("ascii")
                self._sink.append(text)

            def line(self, **_kw):
                return b"\n"

        class FakeCoordinator:
            def start(self):
                return True

            def _live(self):
                return True

            def close(self):
                pass

        class FakeState:
            def __init__(self):
                self.coordinator = FakeCoordinator()
                self._expires = monotonic() + 300
                self._reads = SimpleNamespace(expect_attached_review=lambda: None)

            def take_invitation(self):
                return b"1234567890abcdef"

            def _review_ready(self):
                return False

            def _chat_ready(self):
                return False

            def close(self):
                pass

        class FakeTransport:
            def __init__(self, _owner, _alloc, _pair):
                pass

            def bind(self, **kwargs):
                bind_calls.append(kwargs)
                return FakeState()

        class FakeAttached:
            def __init__(self, *_args, **_kwargs):
                self.data = {"id": "a" * 32, "project": "/work/demo"}
                self.owning = False

            def resolve_session(self, _requested):
                return "ses_ssh_test"

            def close(self):
                pass

        for label, owning, ssh_nonce in (
            ("orchestrated", False, nonce),
            ("manual-attached", False, None),
            ("manual-owning", True, None),
        ):
            with self.subTest(label=label):
                written = []
                bind_calls.clear()
                hints = web_ssh.choose_local_port_hints(0)
                self.assertIsNotNone(hints)
                with (
                    patch.object(
                        web_studio_attach, "AttachedStudioOwner", FakeAttached
                    ),
                    patch.object(
                        web_studio_attach.pairing,
                        "OriginalPairTransport",
                        FakeTransport,
                    ),
                    patch.object(
                        web_studio_attach.owners, "_foreground", return_value=True
                    ),
                    patch.object(
                        web_studio_attach.studio_init_offer,
                        "terminal",
                        return_value=contextlib.nullcontext(FakeTerminal(written)),
                    ),
                    patch.object(
                        web_studio_attach,
                        "open_browser_link",
                        side_effect=AssertionError("ssh_mode must imply no_open"),
                    ),
                ):
                    code, handoff = web_studio_attach.run_live_studio(
                        SimpleNamespace(),
                        Path("/work/w1"),
                        {"id": "a" * 32},
                        {"url": "http://127.0.0.1:1"},
                        owning=owning,
                        no_open=False,
                        ssh_mode=True,
                        port_hints=hints,
                        ssh_nonce=ssh_nonce,
                    )
                self.assertEqual((code, handoff), (0, None))
                self.assertEqual(len(bind_calls), 1)
                self.assertEqual(bind_calls[0].get("reserve_ttl"), 300)
                text = "".join(written)
                lines = [line.strip() for line in text.splitlines() if line.strip()]
                ports_idx = next(
                    i
                    for i, line in enumerate(lines)
                    if web_ssh._SSH_PORTS_LINE.fullmatch(line)
                )
                ports_match = web_ssh._SSH_PORTS_LINE.fullmatch(lines[ports_idx])
                mgr_port = int(ports_match.group(1))
                nat_port = int(ports_match.group(2))
                self.assertEqual(ports_match.group(3), ssh_nonce)
                self.assertNotEqual(mgr_port, nat_port)
                # Studio URL must immediately follow SSH ports for --ssh-host framing.
                url_match = web_ssh._STUDIO_URL_LINE.fullmatch(lines[ports_idx + 1])
                self.assertIsNotNone(url_match, text)
                self.assertEqual(int(url_match.group(2)), mgr_port)
                if ssh_nonce is not None:
                    self.assertNotIn("To open Studio from your local machine:", text)
                else:
                    self.assertIn("To open Studio from your local machine:", text)
                    self.assertIn(
                        f"ssh -N -L 127.0.0.1:{mgr_port}:127.0.0.1:{mgr_port} "
                        f"-L 127.0.0.1:{nat_port}:127.0.0.1:{nat_port} <remote-host>",
                        text,
                    )
                    self.assertIn("Within 5 minutes", text)
                    self.assertIn("Chromium", text)
                    self.assertIn(
                        f"oc-box web --ssh-host <remote-host> --workspace {'a' * 32}",
                        text,
                    )
                    if owning:
                        self.assertIn(
                            "Disconnecting an owning Studio syncs history and stops the container cleanly.",
                            text,
                        )
                    else:
                        self.assertIn(
                            "Disconnecting an attached Studio leaves the running workspace untouched.",
                            text,
                        )

        # Non-SSH live Studio must NOT pass reserve_ttl (keeps default 30s).
        bind_calls.clear()
        with (
            patch.object(web_studio_attach, "AttachedStudioOwner", FakeAttached),
            patch.object(
                web_studio_attach.pairing, "OriginalPairTransport", FakeTransport
            ),
            patch.object(web_studio_attach.owners, "_foreground", return_value=True),
            patch.object(
                web_studio_attach.studio_init_offer,
                "terminal",
                return_value=contextlib.nullcontext(FakeTerminal([])),
            ),
        ):
            code, handoff = web_studio_attach.run_live_studio(
                SimpleNamespace(),
                Path("/work/w1"),
                {"id": "a" * 32},
                {"url": "http://127.0.0.1:1"},
                owning=False,
                no_open=True,
                ssh_mode=False,
            )
        self.assertEqual((code, handoff), (0, None))
        self.assertEqual(len(bind_calls), 1)
        self.assertNotIn("reserve_ttl", bind_calls[0])

        # Non-TTY manual --ssh says "press Ctrl-C here" (not Enter).
        silent_out = io.StringIO()
        with (
            patch.object(web_studio_attach, "AttachedStudioOwner", FakeAttached),
            patch.object(
                web_studio_attach.pairing, "OriginalPairTransport", FakeTransport
            ),
            patch.object(web_studio_attach.owners, "_foreground", return_value=True),
            patch.object(
                web_studio_attach.studio_init_offer,
                "terminal",
                return_value=contextlib.nullcontext(None),
            ),
            patch.object(web_studio_attach, "sleep", side_effect=KeyboardInterrupt),
            contextlib.redirect_stdout(silent_out),
        ):
            code, handoff = web_studio_attach.run_live_studio(
                SimpleNamespace(),
                Path("/work/w1"),
                {"id": "a" * 32},
                {"url": "http://127.0.0.1:1"},
                owning=False,
                no_open=False,
                ssh_mode=True,
                ssh_nonce=None,
            )
        self.assertEqual((code, handoff), (0, None))
        self.assertIn("When finished, press Ctrl-C here", silent_out.getvalue())
        self.assertNotIn("press Enter or Ctrl-C here", silent_out.getvalue())

    def test_manual_ssh_mode_runs_on_real_controlling_pty_without_unicode_error(self):
        import fcntl
        import pty
        import select
        import termios

        child_script = """
import os
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch
from oc_box import web_studio_attach as attach, web_manager_owner as owners

class FakeCoordinator:
    def start(self):
        return True
    def _live(self):
        return True
    def close(self):
        pass

class FakeState:
    def __init__(self):
        self.coordinator = FakeCoordinator()
        self._expires = monotonic() + 300
        self._reads = SimpleNamespace(expect_attached_review=lambda: None)
    def take_invitation(self):
        return b"1234567890abcdef"
    def _review_ready(self):
        return False
    def _chat_ready(self):
        return False
    def close(self):
        pass

class FakeTransport:
    def __init__(self, owner, alloc, pair):
        pass
    def bind(self, **kwargs):
        return FakeState()

class FakeAttached:
    def __init__(self, *args, **kwargs):
        self.data = {"id": "a" * 32, "project": "/work/demo"}
        self.owning = False
    def resolve_session(self, requested):
        return "ses_pty_ssh"
    def close(self):
        pass

with patch.object(attach, "AttachedStudioOwner", FakeAttached), \\
     patch.object(attach.pairing, "OriginalPairTransport", FakeTransport), \\
     patch.object(owners, "_foreground", return_value=True):
    code, handoff = attach.run_live_studio(
        SimpleNamespace(), Path("/work/w1"), {"id": "a" * 32}, {"url": "http://127.0.0.1:1"},
        owning=False, no_open=False, ssh_mode=True, ssh_nonce=None,
    )
    assert code == 0 and handoff is None, (code, handoff)
"""
        master, slave = pty.openpty()

        def preexec():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.Popen(
            [sys.executable, "-B", "-c", child_script],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            preexec_fn=preexec,
            close_fds=True,
        )
        os.close(slave)
        output = bytearray()
        sent = False
        try:
            deadline = monotonic() + 10
            while monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                    if not sent and b"Press Enter or Ctrl-C to disconnect." in output:
                        os.write(master, b"\n")
                        sent = True
                if proc.poll() is not None:
                    break
            proc.wait(timeout=5)
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        text = output.decode("ascii")
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("To open Studio from your local machine:", text)
        self.assertIn("Within 5 minutes", text)
        self.assertIn("Press Enter or Ctrl-C to disconnect.", text)

    def test_original_pair_transport_reserve_ttl_bounds_and_possession_expiry(self):
        from oc_box import web_manager_native_pair as pairing

        alloc = reservations.DualReservations()
        try:
            pair = alloc.take()
            self.assertIsNotNone(pair)
            owner = SimpleNamespace(
                identity=SimpleNamespace(generation=1),
                owner=SimpleNamespace(_guest_proof=None),
            )
            owner.owner._guest_proof = owner

            with (
                patch.object(pairing.owners, "_is_attached", return_value=True),
                patch.object(pairing.owners, "_foreground", return_value=True),
            ):
                transport = pairing.OriginalPairTransport(owner, alloc, pair)
                for bad_ttl in (0, -1, 301, True, False, "300"):
                    with self.subTest(bad_ttl=bad_ttl):
                        with self.assertRaises(pairing.native.NativePairError):
                            transport.bind(reserve_ttl=bad_ttl)

            # Non-attached (non-live) owners must refuse reserve_ttl
            with (
                patch.object(pairing.owners, "_is_attached", return_value=False),
                patch.object(pairing.owners, "_foreground", return_value=True),
            ):
                transport_non_live = pairing.OriginalPairTransport.__new__(
                    pairing.OriginalPairTransport
                )
                transport_non_live._owner = owner
                transport_non_live._allocation = alloc
                transport_non_live._pair = pair
                transport_non_live._binding = False
                with self.assertRaises(pairing.native.NativePairError):
                    transport_non_live.bind(reserve_ttl=300)

            # Exercise real bind() -> bind_possession() -> _reserve() -> _Possession._expires
            for requested_ttl, expected_min, expected_max in (
                (None, 20, 35),
                (60, 50, 65),
                (300, 280, 305),
            ):
                with self.subTest(reserve_ttl=requested_ttl):
                    sub_alloc = reservations.DualReservations()
                    try:
                        sub_pair = sub_alloc.take()
                        self.assertIsNotNone(sub_pair)
                        fake_identity = pairing.guest.GuestOwnerIdentity(
                            "a" * 32,
                            "gen1",
                            "c" * 64,
                            "2026-12-14T00:00:00Z",
                            "http://127.0.0.1:41234",
                            1234,
                            "2.5.1",
                        )
                        fake_listening = reservations._ListeningPair(
                            sub_pair, fake_identity
                        )
                        pair_body = json.dumps(
                            {"code": "A" * 22, "expires_in": 300}
                        ).encode()
                        pair_reply = (
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            + f"Content-Length: {len(pair_body)}\r\n\r\n".encode()
                            + pair_body
                        )
                        sub_owner = SimpleNamespace(
                            identity=fake_identity,
                            owner=SimpleNamespace(_guest_proof=None),
                            current=lambda deadline=None: fake_identity,
                        )
                        sub_owner.owner._guest_proof = sub_owner

                        class FakeCoordinator:
                            def __init__(self, _listening):
                                self._listening = _listening

                        def fake_bind_possession(
                            _owner,
                            _allocation,
                            _pair,
                            *,
                            reserve,
                            _grant_seconds=None,
                            **_kw,
                        ):
                            reserved = reserve(
                                fake_listening, deadline=monotonic() + 10
                            )
                            return pairing.possession._Possession(
                                sub_owner,
                                sub_alloc,
                                FakeCoordinator(fake_listening),
                                reserved,
                                None,
                                None,
                                None,
                                None,
                                False,
                                None,
                                False,
                                False,
                                None,
                                False,
                                False,
                                False,
                                False,
                                None,
                                False,
                                False,
                                grant_seconds=_grant_seconds,
                            )

                        before = monotonic()
                        with (
                            patch.object(
                                pairing.owners, "_is_attached", return_value=True
                            ),
                            patch.object(
                                pairing.owners, "_foreground", return_value=True
                            ),
                            patch.object(
                                pairing.possession,
                                "bind_possession",
                                side_effect=fake_bind_possession,
                            ),
                            patch.object(
                                pairing,
                                "_auth",
                                return_value=("b" * 32, "Basic dGVzdDp0ZXN0"),
                            ),
                            patch.object(pairing, "_identity"),
                            patch.object(
                                sub_alloc,
                                "listening_current",
                                return_value=fake_listening,
                            ),
                        ):
                            t = pairing.OriginalPairTransport(
                                sub_owner, sub_alloc, sub_pair
                            )
                            with (
                                patch.object(t, "_required_auth"),
                                patch.object(
                                    t, "_exchange", side_effect=[b"", b"", pair_reply]
                                ),
                                patch.object(
                                    t,
                                    "_relay_scope",
                                    return_value=SimpleNamespace(
                                        identity=fake_identity
                                    ),
                                ),
                            ):
                                state = t.bind(
                                    grant_seconds=43200,
                                    **(
                                        {"reserve_ttl": requested_ttl}
                                        if requested_ttl is not None
                                        else {}
                                    ),
                                )
                        ttl_observed = state._expires - before
                        self.assertGreaterEqual(ttl_observed, expected_min)
                        self.assertLessEqual(ttl_observed, expected_max)
                    finally:
                        sub_alloc.close()
        finally:
            alloc.close()


class LocalSSHOrchestratorTests(unittest.TestCase):
    def _write_fake_ssh(self, path: Path, *, forward_rc=0, mode="ok", compact=True):
        extra_lines = (
            ""
            if compact
            else (
                "print('Forward from your local machine:', flush=True)\n"
                "print('  ssh -N -L 127.0.0.1:41234:127.0.0.1:41234 -L 127.0.0.1:41235:127.0.0.1:41235 <remote-host>', flush=True)\n"
            )
        )
        path.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, re, signal, sys, time\n"
            "log = pathlib.Path(os.environ['FAKE_SSH_LOG'])\n"
            "with log.open('a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv[1:]}) + '\\n')\n"
            "argv = sys.argv[1:]\n"
            "if '-O' in argv:\n"
            "    op = argv[argv.index('-O') + 1]\n"
            "    if op == 'forward':\n"
            f"        raise SystemExit({forward_rc})\n"
            "    raise SystemExit(0)\n"
            "# Verify child ssh acquired its own session and controlling /dev/tty\n"
            "assert os.getsid(0) == os.getpid(), 'ssh must be session leader'\n"
            "with open('/dev/tty', 'rb') as tty_check:\n"
            "    assert tty_check.fileno() >= 0\n"
            "ctl = pathlib.Path(argv[argv.index('-S') + 1])\n"
            "assert (ctl.parent.stat().st_mode & 0o777) == 0o700, oct(ctl.parent.stat().st_mode)\n"
            "remote_cmd = argv[-1]\n"
            "m = re.search(r' ([0-9a-f]{32}) web ', remote_cmd)\n"
            "nonce = m.group(1) if m else ''\n"
            f"mode = {mode!r}\n"
            "if mode == 'missing':\n"
            "    sys.stderr.write(f'oc-box-ssh-error: remote-oc-box-not-found ref={nonce}\\n')\n"
            "    raise SystemExit(127)\n"
            "if mode == 'unsupported':\n"
            "    sys.stderr.write('usage: oc-box web ...\\noc-box web: error: unrecognized arguments: --ssh\\n')\n"
            "    raise SystemExit(2)\n"
            "# Pre-Studio spoofed MOTD / banner lines MUST all be ignored!\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session spoof):', flush=True)\n"
            "print('SSH ports: manager=9991 native=9992 ref=' + '0'*32, flush=True)\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session spoof2):', flush=True)\n"
            "sys.stdout.write(f'SSH ports: manager=9993 native=9994 ref={nonce}\\r                                       \\n')\n"
            "sys.stdout.flush()\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session spoof3):', flush=True)\n"
            "print(f'\\x1b[31mSSH ports: manager=9995 native=9996 ref={nonce}\\x1b[0m', flush=True)\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session spoof4):', flush=True)\n"
            "print(f'SSH ports: manager=80 native=9997 ref={nonce}', flush=True)\n"
            "print('X'*5000 + f'SSH ports: manager=9998 native=9999 ref={nonce}', flush=True)\n"
            "# Genuine Studio block with matching nonce\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session ses_1):', flush=True)\n"
            "print(f'SSH ports: manager=41234 native=41235 ref={nonce}', flush=True)\n"
            + extra_lines
            + "print('http://manager.' + 'f'*32 + '.localhost:41234/studio#AAAAbbbbCCCCdddd', flush=True)\n"
            "# Post-Studio decoy lines MUST also be ignored!\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session decoy):', flush=True)\n"
            "print(f'SSH ports: manager=51111 native=51112 ref={nonce}', flush=True)\n"
            "print('http://manager.' + 'e'*32 + '.localhost:51111/studio#DECOY12345678', flush=True)\n"
            "if mode == 'hang_on_fail':\n"
            "    signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
            "    time.sleep(30)\n"
            "time.sleep(0.05)\n"
            "raise SystemExit(0)\n"
        )
        path.chmod(0o755)

    def test_happy_path_ignores_spoofs_forwards_once_opens_browser_once_and_cleans_ctl_dir(
        self,
    ):
        for compact in (True, False):
            with self.subTest(compact=compact), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fake_ssh = root / "ssh"
                log_file = root / "ssh.log"
                self._write_fake_ssh(fake_ssh, forward_rc=0, mode="ok", compact=compact)
                opened = []

                web = service.parse_web_args(
                    ["--ssh-host", "devbox", "--project", "/work/demo"]
                )
                out = io.StringIO()
                with (
                    patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                    patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                    contextlib.redirect_stdout(out),
                ):
                    rc = web_ssh.run_ssh_web(box, web, open_browser=opened.append)

                self.assertEqual(rc, 0)
                records = [
                    json.loads(line)["argv"]
                    for line in log_file.read_text().splitlines()
                ]
                self.assertEqual(len(records), 3, records)
                master_argv, fwd_argv, exit_argv = records
                ctl_path = Path(master_argv[master_argv.index("-S") + 1])
                self.assertFalse(
                    ctl_path.parent.exists(), "ControlPath dir must be cleaned up"
                )
                self.assertEqual(fwd_argv[:2], ["-F", "/dev/null"])
                self.assertIn("127.0.0.1:41234:127.0.0.1:41234", fwd_argv)
                self.assertIn("127.0.0.1:41235:127.0.0.1:41235", fwd_argv)
                self.assertEqual(exit_argv[:2], ["-F", "/dev/null"])
                self.assertIn("exit", exit_argv)
                self.assertEqual(
                    opened,
                    [
                        f"http://manager.{'f' * 32}.localhost:41234/studio#AAAAbbbbCCCCdddd"
                    ],
                )
                self.assertIn(
                    "Forwarded Studio loopback ports 41234 and 41235", out.getvalue()
                )

    def test_no_open_skips_browser_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_ssh = root / "ssh"
            log_file = root / "ssh.log"
            self._write_fake_ssh(fake_ssh, forward_rc=0, mode="ok")
            opened = []

            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo", "--no-open"]
            )
            out = io.StringIO()
            with (
                patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(out),
            ):
                rc = web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            self.assertEqual(rc, 0)
            self.assertEqual(opened, [])
            self.assertIn(
                "Open the Studio URL above (including #...) in Chromium or Brave on this machine.",
                out.getvalue(),
            )

    def test_forward_failure_tears_down_boundedly_even_if_remote_ignores_sigint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_ssh = root / "ssh"
            log_file = root / "ssh.log"
            self._write_fake_ssh(fake_ssh, forward_rc=255, mode="hang_on_fail")
            opened = []

            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo"]
            )
            start = monotonic()
            with (
                patch.object(web_ssh, "_ABORT_WAIT_SECONDS", 0.3),
                patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(
                    web_ssh.WebSSHError, "Could not forward Studio loopback ports"
                ),
            ):
                web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            elapsed = monotonic() - start
            self.assertLess(elapsed, 5.0, "forward failure must not hang indefinitely")
            self.assertEqual(opened, [])

    def test_missing_or_older_remote_oc_box_reports_actionable_error(self):
        for mode, pattern in (
            ("missing", "was not found on remote host"),
            ("unsupported", "does not support '--ssh'"),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fake_ssh = root / "ssh"
                log_file = root / "ssh.log"
                self._write_fake_ssh(fake_ssh, mode=mode)
                web = service.parse_web_args(
                    ["--ssh-host", "devbox", "--project", "/work/demo"]
                )
                with (
                    patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                    patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                    contextlib.redirect_stdout(io.StringIO()),
                    self.assertRaisesRegex(web_ssh.WebSSHError, pattern),
                ):
                    web_ssh.run_ssh_web(box, web, open_browser=lambda _u: None)


if __name__ == "__main__":
    unittest.main()
