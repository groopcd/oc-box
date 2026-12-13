"""Tests for 'oc-box web --ssh' and 'oc-box web --ssh-host DEST'."""

import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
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
        for bad in ("", "-x", "oc-box;id", "/tmp/a b", "foo\nbar", "relative/path"):
            with self.subTest(bad=bad):
                with self.assertRaises(web_ssh.WebSSHError):
                    web_ssh.validate_remote_executable(bad)

    def test_parse_port_hints(self):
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

    def test_web_parser_and_cli_validation(self):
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

        # Host-mode CLI checks (strip OC_BOX_CONTAINER when running tests inside oc-box)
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

    def test_build_commands_enforce_hardened_ssh_options(self):
        web = service.parse_web_args(
            [
                "--ssh-host",
                "alice@devbox",
                "--project",
                "/work/my demo",
                "--session",
                "ses_fixture123",
                "--read-only",
                "--port",
                "18080",
                "--no-vault",
                "--no-live-history-sync",
                "--verbose=info",
            ]
        )
        remote_args = web_ssh.build_remote_web_args(web)
        self.assertEqual(
            remote_args,
            [
                "web",
                "--ssh",
                "--project",
                "/work/my demo",
                "--session",
                "ses_fixture123",
                "--read-only",
                "--port",
                "18080",
                "--no-vault",
                "--no-live-history-sync",
                "--verbose=info",
            ],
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
                "-S",
                "/tmp/ctl/c",
                "-O",
                "forward",
                "-L",
                "127.0.0.1:41234:127.0.0.1:41234",
                "-L",
                "127.0.0.1:41235:127.0.0.1:41235",
                "--",
                "alice@devbox",
            ],
        )
        with self.assertRaises(web_ssh.WebSSHError):
            web_ssh.build_ssh_forward_command(
                "/usr/bin/ssh", Path("/tmp/ctl/c"), "alice@devbox", 41234, 41234
            )


class RemoteBootstrapTests(unittest.TestCase):
    def _make_stub_oc_box(self, target: Path):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            'print(json.dumps({"argv": sys.argv[1:], "hints": os.environ.get("OC_BOX_SSH_PORT_HINTS")}))\n'
        )
        target.chmod(0o755)

    def test_assume_and_check_finds_path_then_user_bin_then_override_and_refuses_missing(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            empty_path = "/bin:/usr/bin"

            # 1. Missing everywhere -> exit 127 + marker
            remote_cmd = web_ssh.build_remote_command(
                ["web", "--ssh", "--project", "/work/dir with spaces; $(id)"],
                port_hints=(41000, 41001),
            )
            res_missing = subprocess.run(
                ["/bin/sh", "-c", remote_cmd],
                env={"HOME": str(fake_home), "PATH": empty_path},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_missing.returncode, 127)
            self.assertIn(
                "oc-box-ssh-error: remote-oc-box-not-found", res_missing.stderr
            )

            # 2. Found in $HOME/.local/bin/oc-box when not on PATH; args stay literal (no injection)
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
                payload["argv"],
                ["web", "--ssh", "--project", "/work/dir with spaces; $(id)"],
            )
            self.assertEqual(payload["hints"], "41000,41001")

            # 3. Override with ~/custom/oc-box
            custom_bin = fake_home / "custom/oc-box"
            self._make_stub_oc_box(custom_bin)
            remote_override = web_ssh.build_remote_command(
                ["web", "--ssh", "--workspace", "a" * 32],
                remote_oc_box="~/custom/oc-box",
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
                {"argv": ["web", "--ssh", "--workspace", "a" * 32], "hints": None},
            )


class DualReservationsPortHintTests(unittest.TestCase):
    def test_hints_used_when_free_and_fallback_when_occupied(self):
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

        # Occupy mgr_hint and nat_hint; hints must fall back cleanly to distinct ephemeral ports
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


class RemoteSSHModeOutputTests(unittest.TestCase):
    def test_main_web_ssh_implies_no_open_and_consumes_port_hints_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            host_env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
            host_env["OC_BOX_STATE_HOME"] = str(root / "state")
            host_env[web_ssh.PORT_HINTS_ENV] = "42000,42001"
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
            self.assertEqual(rc, 0)
            _, kwargs = run_live.call_args
            self.assertTrue(kwargs["no_open"])
            self.assertTrue(kwargs["ssh_mode"])
            self.assertEqual(kwargs["port_hints"], (42000, 42001))

    def test_run_live_studio_ssh_mode_prints_both_ports_and_skips_browser(self):
        from time import monotonic
        from types import SimpleNamespace

        written = []

        class FakeTerminal:
            interactive = True

            def write(self, text, **_kw):
                written.append(text)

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
                self._expires = monotonic() + 30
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

            def bind(self, **_kwargs):
                return FakeState()

        class FakeAttached:
            def __init__(self, *_args, **_kwargs):
                self.data = {"id": "a" * 32, "project": "/work/demo"}
                self.owning = False

            def resolve_session(self, _requested):
                return "ses_ssh_test"

            def close(self):
                pass

        hints = web_ssh.choose_local_port_hints(0)
        self.assertIsNotNone(hints)
        with (
            patch.object(web_studio_attach, "AttachedStudioOwner", FakeAttached),
            patch.object(
                web_studio_attach.pairing, "OriginalPairTransport", FakeTransport
            ),
            patch.object(web_studio_attach.owners, "_foreground", return_value=True),
            patch.object(
                web_studio_attach.studio_init_offer,
                "terminal",
                return_value=contextlib.nullcontext(FakeTerminal()),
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
                owning=False,
                no_open=False,
                ssh_mode=True,
                port_hints=hints,
            )
        self.assertEqual((code, handoff), (0, None))
        text = "".join(written)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        ports_matches = [
            web_ssh._SSH_PORTS_LINE.fullmatch(line)
            for line in lines
            if web_ssh._SSH_PORTS_LINE.fullmatch(line)
        ]
        self.assertEqual(len(ports_matches), 1, text)
        mgr_port, nat_port = (
            int(ports_matches[0].group(1)),
            int(ports_matches[0].group(2)),
        )
        self.assertNotEqual(mgr_port, nat_port)
        self.assertIn(
            f"ssh -N -L 127.0.0.1:{mgr_port}:127.0.0.1:{mgr_port} "
            f"-L 127.0.0.1:{nat_port}:127.0.0.1:{nat_port} <remote-host>",
            text,
        )
        url_matches = [
            web_ssh._STUDIO_URL_LINE.fullmatch(line)
            for line in lines
            if web_ssh._STUDIO_URL_LINE.fullmatch(line)
        ]
        self.assertEqual(len(url_matches), 1, text)
        self.assertEqual(int(url_matches[0].group(2)), mgr_port)


class LocalSSHOrchestratorTests(unittest.TestCase):
    def _write_fake_ssh(self, path: Path, *, forward_rc=0, mode="ok"):
        path.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys, time\n"
            "log = pathlib.Path(os.environ['FAKE_SSH_LOG'])\n"
            "with log.open('a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv[1:]}) + '\\n')\n"
            "argv = sys.argv[1:]\n"
            "if '-O' in argv:\n"
            "    op = argv[argv.index('-O') + 1]\n"
            "    if op == 'forward':\n"
            f"        raise SystemExit({forward_rc})\n"
            "    raise SystemExit(0)\n"
            "ctl = pathlib.Path(argv[argv.index('-S') + 1])\n"
            "assert (ctl.parent.stat().st_mode & 0o777) == 0o700, oct(ctl.parent.stat().st_mode)\n"
            f"mode = {mode!r}\n"
            "if mode == 'missing':\n"
            "    sys.stderr.write('oc-box-ssh-error: remote-oc-box-not-found\\n')\n"
            "    raise SystemExit(127)\n"
            "if mode == 'unsupported':\n"
            "    sys.stderr.write('usage: oc-box web ...\\noc-box web: error: unrecognized arguments: --ssh\\n')\n"
            "    raise SystemExit(2)\n"
            "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session ses_1):', flush=True)\n"
            "print('SSH ports: manager=41234 native=41235', flush=True)\n"
            "print('Forward from your local machine:', flush=True)\n"
            "print('  ssh -N -L 127.0.0.1:41234:127.0.0.1:41234 -L 127.0.0.1:41235:127.0.0.1:41235 <remote-host>', flush=True)\n"
            "print('http://manager.' + 'f'*32 + '.localhost:41234/studio#AAAAbbbbCCCCdddd', flush=True)\n"
            "# Decoy lines emitted later must NEVER trigger a second forward or browser launch!\n"
            "print('SSH ports: manager=51111 native=51112', flush=True)\n"
            "print('http://manager.' + 'e'*32 + '.localhost:51111/studio#DECOY12345678', flush=True)\n"
            "time.sleep(0.05)\n"
            "raise SystemExit(0)\n"
        )
        path.chmod(0o755)

    def test_happy_path_forwards_once_opens_browser_once_and_cleans_ctl_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_ssh = root / "ssh"
            log_file = root / "ssh.log"
            self._write_fake_ssh(fake_ssh, forward_rc=0, mode="ok")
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
                json.loads(line)["argv"] for line in log_file.read_text().splitlines()
            ]
            self.assertEqual(len(records), 3, records)
            # 1: master SSH, 2: -O forward (once, decoy ignored), 3: -O exit
            master_argv, fwd_argv, exit_argv = records
            ctl_path = Path(master_argv[master_argv.index("-S") + 1])
            self.assertFalse(
                ctl_path.parent.exists(), "ControlPath dir must be cleaned up"
            )
            self.assertIn("-L", fwd_argv)
            self.assertIn("127.0.0.1:41234:127.0.0.1:41234", fwd_argv)
            self.assertIn("127.0.0.1:41235:127.0.0.1:41235", fwd_argv)
            self.assertIn("exit", exit_argv)
            self.assertEqual(
                opened,
                [f"http://manager.{'f' * 32}.localhost:41234/studio#AAAAbbbbCCCCdddd"],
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
            with (
                patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            self.assertEqual(rc, 0)
            self.assertEqual(opened, [])

    def test_forward_failure_fails_closed_without_opening_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_ssh = root / "ssh"
            log_file = root / "ssh.log"
            self._write_fake_ssh(fake_ssh, forward_rc=255, mode="ok")
            opened = []

            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo"]
            )
            with (
                patch.dict(os.environ, {"FAKE_SSH_LOG": str(log_file)}),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(
                    web_ssh.WebSSHError, "Could not forward Studio loopback ports"
                ),
            ):
                web_ssh.run_ssh_web(box, web, open_browser=opened.append)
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
