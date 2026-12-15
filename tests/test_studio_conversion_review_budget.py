"""Offline deadline checks for the approved conversion recheck only."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from tools import run_studio_external_acceptance as runner
from tools import studio_external_acceptance_contract as contract
from tools import studio_guest_deployment as deployment


_SECOND = 1_000_000_000


class ReviewBudgetTests(TestCase):
    def test_expired_review_opens_no_file_and_spawns_no_command(self):
        cutoff = monotonic_ns() - 1
        with (
            patch.object(runner.os, "open") as open_file,
            patch.object(runner.os, "fork") as fork,
        ):
            with self.assertRaisesRegex(runner.Refused, "review-expired"):
                runner.read_pin(Path("unused"), maximum=32, deadline_ns=cutoff)
            with self.assertRaisesRegex(runner.Refused, "review-expired"):
                runner.command((sys.executable, "-V"), {}, "/", deadline_ns=cutoff)
        open_file.assert_not_called()
        fork.assert_not_called()

    def test_timed_pin_hashes_multiple_chunks_and_preserves_exact_bytes(self):
        payload = b"frozen review bytes\n" * 100
        with TemporaryDirectory() as directory:
            path = Path(directory) / "reviewed"
            path.write_bytes(payload)
            digest = sha256(payload).hexdigest()
            for read in (False, True):
                with self.subTest(read=read), patch.object(runner, "_MIB", 17):
                    self.assertEqual(
                        runner.read_pin(
                            path,
                            maximum=len(payload),
                            expected=digest,
                            read=read,
                            deadline_ns=monotonic_ns() + 2 * _SECOND,
                        ),
                        (digest, payload if read else None),
                    )

    def test_stalled_file_reader_and_command_refuse_and_reap(self):
        opened = os.pidfd_open
        for kind in ("file", "command"):
            with self.subTest(kind=kind), ExitStack() as files:
                pidfd = files.enter_context(
                    patch.object(os, "pidfd_open", wraps=opened)
                )
                files.enter_context(
                    patch.object(
                        runner, "_read_pin", side_effect=lambda *_: signal.pause()
                    )
                )
                start = monotonic()
                cutoff = monotonic_ns() + _SECOND // 5
                with self.assertRaisesRegex(runner.Refused, "review-expired"):
                    if kind == "file":
                        runner.read_pin(Path("unused"), maximum=32, deadline_ns=cutoff)
                    else:
                        runner.command(
                            (sys.executable, "-c", "import signal; signal.pause()"),
                            {},
                            "/",
                            deadline_ns=cutoff,
                        )
                self.assertLess(monotonic() - start, 2)
                pidfd.assert_called_once()
                child = pidfd.call_args.args[0]
                with self.assertRaises(ChildProcessError):
                    os.waitpid(child, os.WNOHANG)

    def test_pidfd_failure_refuses_without_releasing_or_signalling_review_child(self):
        with TemporaryDirectory() as directory:
            marker = Path(directory) / "released"

            def attempted(*_args):
                marker.touch()

            with (
                patch.object(os, "pidfd_open", side_effect=OSError) as pidfd,
                patch.object(signal, "pidfd_send_signal") as signal_child,
                patch.object(runner, "_read_pin", side_effect=attempted),
                self.assertRaisesRegex(runner.Refused, "pidfd-unavailable"),
            ):
                runner.read_pin(
                    Path("unused"), maximum=32, deadline_ns=monotonic_ns() + _SECOND
                )
            signal_child.assert_not_called()
            self.assertFalse(marker.exists())
            child = pidfd.call_args.args[0]
            with self.assertRaises(ChildProcessError):
                os.waitpid(child, os.WNOHANG)

    def test_command_requires_bounded_output_zero_exit_and_eof(self):
        for text, maximum, expected in (
            ("print('ok')", 3, b"ok\n"),
            ("print('too long')", 3, None),
            ("print('ok'); raise SystemExit(1)", 3, None),
        ):
            with self.subTest(text=text):

                def command():
                    return runner.command(
                        (sys.executable, "-c", text),
                        {},
                        "/",
                        maximum=maximum,
                        deadline_ns=monotonic_ns() + _SECOND,
                    )

                if expected is None:
                    with self.assertRaises(runner.Refused):
                        command()
                else:
                    self.assertEqual(command(), expected)

    def test_real_git_blob_lookup_uses_the_scoped_process(self):
        checkout = Path(runner.__file__).resolve().parents[1]
        argv = (
            "/usr/bin/git",
            "-c",
            f"safe.directory={checkout}",
            "--no-replace-objects",
            "-C",
            str(checkout),
            "show",
            "HEAD:tools/run_studio_external_acceptance.py",
        )
        reference = runner.command(argv, runner._ENV, "/", maximum=2 * runner._MIB)
        self.assertEqual(
            runner.command(
                argv,
                runner._ENV,
                "/",
                maximum=2 * runner._MIB,
                deadline_ns=monotonic_ns() + 2 * _SECOND,
            ),
            reference,
        )

    def test_git_reader_keeps_the_original_integer_cutoff_on_every_command(self):
        def command(*args, **kwargs):
            query = tuple(args[0][args[0].index("-C") + 2 :])
            return {
                ("rev-parse", "--show-toplevel"): b"/synthetic/source\n",
                ("rev-parse", "HEAD"): b"a" * 40 + b"\n",
                ("rev-parse", "--is-shallow-repository"): b"false\n",
                ("status", "--porcelain=v1", "--untracked-files=all"): b"",
                ("ls-files", "-v", "-z"): b"H reviewed.py\0",
                ("show", "HEAD:reviewed.py"): b"value",
            }[query]

        cutoff = monotonic_ns() + 3 * _SECOND + 7
        with patch.object(runner, "command", side_effect=command) as run:
            git = runner.clean_git(
                Path("/synthetic/source"), "a" * 40, deadline_ns=cutoff
            )
            self.assertEqual(git("show", "HEAD:reviewed.py"), b"value")
            self.assertEqual(len(run.call_args_list), 6)
            for call in run.call_args_list:
                self.assertEqual(call.kwargs["deadline_ns"], cutoff)
                self.assertIs(type(call.kwargs["deadline_ns"]), int)
                self.assertEqual(call.args[1]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(call.args[1]["GIT_ALLOW_PROTOCOL"], "")
        with patch.object(runner, "command", side_effect=command) as run:
            runner.clean_git(Path("/synthetic/source"), "a" * 40)
            self.assertTrue(
                all("deadline_ns" not in call.kwargs for call in run.call_args_list)
            )
            self.assertTrue(
                all(call.args[1] is runner._ENV for call in run.call_args_list)
            )

    def test_logind_uses_case_cutoff_only_when_supplied(self):
        cutoff = monotonic_ns() + _SECOND
        with patch.object(runner, "command", return_value=b"State=active\n") as command:
            self.assertEqual(
                deployment._logind(
                    runner,
                    Path("/usr/bin/loginctl"),
                    "show-user",
                    "1000",
                    ("State",),
                    deadline_ns=cutoff,
                ),
                {"State": "active"},
            )
            self.assertEqual(command.call_args.kwargs["deadline_ns"], cutoff)
            self.assertEqual(command.call_args.kwargs["seconds"], 5)
            deployment._logind(
                runner, Path("/usr/bin/loginctl"), "show-user", "1000", ("State",)
            )
            self.assertNotIn("deadline_ns", command.call_args.kwargs)

    def test_dispatch_rejects_a_different_cutoff_and_rechecks_both_phases(self):
        cutoff = monotonic_ns() + 5 * _SECOND + 7
        case = runner.GuestCase(
            "conversion-approve",
            123,
            124,
            (),
            (),
            "a" * 64,
            "b" * 64,
            "c" * 64,
        )
        invocation = SimpleNamespace(boot=b"test\n", interpreter_sha256="d" * 64)
        bound = SimpleNamespace(
            topology=SimpleNamespace(boot=b"b" * 16),
            measurements=SimpleNamespace(warm_sdk="e" * 64),
            deadline_ns=cutoff,
        )
        verify, receive, spawn = Mock(), Mock(), Mock()

        def run(**options):
            self.assertEqual(options["deadline_ns"], cutoff)
            recheck, dispatch = options["reviewed_guest"], options["dispatch"]
            with self.assertRaises(runner.Refused):
                recheck(deadline_ns=cutoff + 1)
            with self.assertRaises(runner.Refused):
                dispatch(spawn, cutoff + 1)
            self.assertTrue(recheck(deadline_ns=cutoff))
            self.assertIs(dispatch(spawn, cutoff), receive.return_value)
            self.assertTrue(recheck(deadline_ns=cutoff))
            return receive.return_value

        deployment = SimpleNamespace(
            run=run,
            supervisor=SimpleNamespace(CaseIdentity=Mock()),
            carrier=SimpleNamespace(OrderedPlan=Mock()),
        )
        with patch.object(runner, "_case_environment", return_value={}):
            self.assertIs(
                runner._dispatch_conversion_approval(
                    invocation,
                    case,
                    Path("/synthetic/batch"),
                    monotonic() + 8,
                    deployment=deployment,
                    bound=bound,
                    interpreter=None,
                    worker=None,
                    runner_path=None,
                    runner_sha="f" * 64,
                    worker_sha="0" * 64,
                    receive=receive,
                    recheck=verify,
                ),
                receive.return_value,
            )
        self.assertEqual(
            [call.kwargs for call in verify.call_args_list],
            [
                {"deadline_ns": cutoff, "initializing": True},
                {"deadline_ns": cutoff, "initializing": False},
            ],
        )
        receive.assert_called_once_with(spawn, cutoff)

    def test_guest_case_passes_exact_cutoff_to_each_strict_dependency(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, checkout, work = (
                root / name for name in ("source", "runner", "work")
            )
            for path in (source, checkout, work):
                path.mkdir(mode=0o700)
            batch = work / "studio-external-abcdefgh"
            case_inputs = batch / "inputs"
            installation = batch / "installation/bin"
            for path in (
                batch,
                case_inputs,
                batch / "installation",
                case_inputs / "live-fixtures",
                case_inputs / "provider-fixtures",
                installation,
                batch / "dist",
                batch / "home",
            ):
                path.mkdir(mode=0o700, parents=True)
            profile = contract.WORKSPACE_ONLY_V2_PROFILE
            digest = "b" * 64
            commit = "a" * 40
            info = {
                "source": {
                    "commit": commit,
                    "release_channel": "devel",
                    "version": "1.9.1.dev0",
                },
                "runner": {
                    "commit": commit,
                    "sha256": {"tools/run_studio_external_acceptance.py": digest},
                },
                "browsers": {
                    name: {"executable_sha256": digest} for name in runner._BROWSERS
                },
                "launcher_sha256": digest,
                **{
                    name + "_sha256": digest
                    for name in (
                        "exercise",
                        "manager_oracle",
                        "image_archive",
                        "preflight_image_archive",
                        "wheel",
                        "sdist",
                        "test_deps",
                        "security",
                        "native",
                        "podman_executable",
                    )
                },
            }
            receipt = batch / "admission.json"
            receipt.write_text(json.dumps(info))
            launcher = installation / "oc-box"
            wheel = batch / "dist/oc_box-1.9.1.dev0-py3-none-any.whl"
            sdist = batch / "dist/oc_box-1.9.1.dev0.tar.gz"
            for path in (
                launcher,
                wheel,
                sdist,
                *(
                    case_inputs / name
                    for name in (
                        "opencode",
                        "image.archive",
                        "preflight-image.archive",
                    )
                ),
            ):
                path.write_bytes(b"x")
                path.chmod(0o400)
            receipt.chmod(0o400)
            options = {
                "source": source,
                "work-dir": work,
                "expect-commit": commit,
                "expect-runner-commit": commit,
                "expect-channel": "devel",
                "wheel": wheel,
                "sdist": sdist,
                "opencode-v2": case_inputs / "opencode",
                "image-archive": case_inputs / "image.archive",
                "preflight-image-archive": case_inputs / "preflight-image.archive",
                **{name: root / name for name in runner._BROWSERS},
                **{
                    f"expect-{name}-sha256": digest
                    for name in (
                        "exercise",
                        "manager-oracle",
                        "image",
                        "preflight-image",
                        "wheel",
                        "sdist",
                        "test-deps",
                        "security",
                        *runner._BROWSERS,
                    )
                },
            }
            exercise = {
                "source": source,
                "expect-commit": commit,
                "runner": checkout,
                "batch": batch,
                "admission": receipt,
                "oc-box": launcher,
                "fixture-dir": case_inputs / "live-fixtures",
                "podman": "/usr/bin/podman",
                **{
                    name: options[name]
                    for name in (
                        "opencode-v2",
                        "image-archive",
                        "preflight-image-archive",
                        *runner._BROWSERS,
                    )
                },
            }

            def words(mapping):
                return tuple(
                    word
                    for name, value in mapping.items()
                    for word in ("--" + name, str(value))
                )

            case = runner.GuestCase(
                "conversion-approve",
                os.getuid(),
                os.getgid(),
                (*runner._CASE_SWITCHES[:2], *words(options)),
                (str(case_inputs / "exercise.py"), *words(exercise)),
                digest,
                digest,
                digest,
            )
            cutoff = monotonic_ns() + 5 * _SECOND + 7
            with (
                patch.object(
                    runner, "read_pin", return_value=(digest, receipt.read_bytes())
                ) as read,
                patch.object(runner, "clean_git") as git,
                patch.object(runner, "source_file") as source_file,
                patch.object(runner, "system_elf") as system,
                patch.object(runner, "_ordered_exercise_source") as exercise_source,
                patch.object(runner, "source_profile", return_value=profile),
                patch.object(contract, "require_workspace_only_handoff"),
            ):
                self.assertEqual(
                    runner._check_guest_case(
                        case, checkout, digest, digest, contract, deadline_ns=cutoff
                    ),
                    (receipt.read_bytes(), info, batch),
                )
                self.assertEqual(
                    [
                        item.call_count
                        for item in (read, git, source_file, system, exercise_source)
                    ],
                    [13, 2, 3, 3, 1],
                )
                for dependency in (read, git, source_file, system, exercise_source):
                    self.assertTrue(
                        all(
                            call.kwargs["deadline_ns"] == cutoff
                            for call in dependency.call_args_list
                        )
                    )
                    dependency.reset_mock()
                decline = case._replace(name="conversion-decline")
                with self.assertRaises(runner.Refused):
                    runner._check_guest_case(
                        decline, checkout, digest, digest, contract, deadline_ns=cutoff
                    )
                read.assert_not_called()
                runner._check_guest_case(decline, checkout, digest, digest, contract)
                for dependency in (read, git, source_file, system, exercise_source):
                    self.assertTrue(
                        all(
                            "deadline_ns" not in call.kwargs
                            for call in dependency.call_args_list
                        )
                    )
