"""Synthetic offer/PTY and readback tests; no installed run or Podman."""

from copy import deepcopy
from pathlib import Path
import os
import signal
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import entrypoint_migration as migration, history_recovery
from tools.studio_installed_fixture import conversion_owner as conversion


_STARTED = "2026-01-01T00:00:00Z"
_STOPPED = "2026-01-01T00:00:01Z"


class FixtureCase(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        self.volume = self.root / "volume"
        self.volume.mkdir()
        wid = "a" * 32
        self.box = SimpleNamespace(
            LABEL="io.oc-box.workspace", container_project=lambda data: data["project"]
        )
        self.data = {
            "id": wid,
            "project": str(self.project),
            "container": "oc-box-" + wid,
            "home": "/root",
            "home_volume": "oc-box-home-" + wid,
            "image": "b" * 64,
            "distro": "tumbleweed",
            "version": 2,
            "ready": True,
            "opencode_version": "2.4.1",
        }
        self.row = {
            "Name": self.data["container"],
            "Id": "c" * 64,
            "Image": self.data["image"],
            "Config": {
                "Labels": {self.box.LABEL: wid, "io.oc-box.managed": "true"},
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "exec sleep infinity"],
                "Env": ["PATH=" + history_recovery.history_reader.PATH],
            },
            "HostConfig": {"Init": False, "PidMode": "private"},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(self.project),
                    "Destination": str(self.project),
                },
                {
                    "Type": "volume",
                    "Source": str(self.volume),
                    "Name": self.data["home_volume"],
                    "Destination": self.data["home"],
                },
            ],
            "State": {
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Pid": 0,
                "Status": "exited",
                "StartedAt": _STARTED,
                "FinishedAt": _STOPPED,
            },
        }
        self.target = conversion.StoppedLegacy.bind(self.box, self.data, self.row)


class OwnerPTYTest(FixtureCase):
    def owner(self, script, *, approve=False):
        # This is a local subprocess using the production prompt function in
        # isolation. It never enters the launcher or invokes any native code.
        source = Path(__file__).resolve().parents[1] / "src"
        argv = [
            sys.executable,
            "-IBS",
            "-c",
            f"import sys; sys.path.insert(0, {str(source)!r})\n" + script,
        ]
        child = conversion._OwnerPTY(
            argv, {"PATH": os.defpath}, self.target, approve=approve
        )
        self.addCleanup(self.reap, child)
        return child

    def reap(self, child):
        child.interrupt()
        result = child.wait(deadline=monotonic() + 3)
        self.assertIsNotNone(result.exit_code)
        self.assertTrue(result.pty_eof)

    def test_exact_current_prompt_both_answers_and_real_exit(self):
        for approve, code in ((False, 37), (True, 0)):
            with self.subTest(approve=approve):
                answer = b"y\n" if approve else b"n\n"
                receipt = conversion._RETIREMENT.replace(b"\r\n", b"\n")
                child = self.owner(
                    f"""
from types import SimpleNamespace
from time import monotonic
from oc_box import studio_init_offer
import os

os.write(1, b'fixture noise\\n' * 32768)
view = SimpleNamespace(
    workspace_id={self.data["id"]!r},
    project={self.data["project"]!r},
    container_id={self.row["Id"]!r},
)
with studio_init_offer.terminal() as terminal:
    assert terminal is not None
    read = terminal.line
    def line(**options):
        answer = read(**options)
        assert answer == {answer!r}
        return answer
    terminal.line = line
    approved = studio_init_offer.confirm(
        terminal, view, deadline=monotonic() + 4, cancelled=lambda: False
    )
    assert approved is {approve!r}
if approved:
    os.write(1, {receipt!r})
raise SystemExit({code})
""",
                    approve=approve,
                )
                offered = child.answer_offer(deadline=monotonic() + 3)
                self.assertTrue(offered.offer_matched)
                self.assertTrue(offered.answer_written)
                self.assertIsNone(offered.exit_code)
                self.assertLess(len(child._tail), len(self.target._review()))
                with self.assertRaises(conversion.ConversionRefused):
                    child.answer_offer(deadline=monotonic() + 1)
                result = child.wait(deadline=monotonic() + 3)
                self.assertEqual(result.exit_code, code)
                self.assertTrue(result.ordinary_exit)
                self.assertEqual(result.retirement_reported_after_answer, approve)
                self.assertEqual(child._tail, b"")

    def test_wrong_extra_duplicate_and_expired_offers_get_no_answer(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        for output, expired, duplicate in (
            (b"Convert now? [y/N] ", False, False),
            (review.replace(self.target.original_id.encode(), b"e" * 64), False, False),
            (review + b"unrelated prompt ", False, False),
            (review * 2, False, True),
            (review, True, False),
        ):
            with self.subTest(expired=expired, duplicate=duplicate, length=len(output)):
                child = self.owner(
                    f"import os, select; os.write(1, {output!r}); "
                    "raise SystemExit(99 if select.select([0], [], [], 0.25)[0] else 7)",
                    approve=True,
                )
                if expired:
                    child._answer_until = monotonic() - 1
                self.assertFalse(
                    child.answer_offer(deadline=monotonic() + 1).answer_written
                )
                result = child.wait(deadline=monotonic() + 2)
                self.assertEqual(result.exit_code, 7)
                self.assertEqual(result.duplicate_offer, duplicate)
                self.assertFalse(result.ordinary_exit)

    def test_post_answer_duplicate_keeps_status_but_refuses_ordinary_exit(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"import os; os.write(1, {review!r}); assert os.read(0, 8) == b'n\\n'; "
            f"os.write(1, {review!r})"
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        result = child.wait(deadline=monotonic() + 2)
        self.assertFalse(result.ordinary_exit)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.duplicate_offer)

    def test_timeout_keeps_owner_and_delivers_one_interrupt(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal
signal.signal(signal.SIGINT, lambda *_: os._exit(7))
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
signal.pause()
"""
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        interim = child.wait(deadline=monotonic() + 0.1)
        self.assertIsNone(interim.exit_code)
        self.assertFalse(interim.pty_eof)
        with patch.object(conversion.os, "kill", wraps=os.kill) as send:
            child.interrupt()
            child.interrupt()
            send.assert_called_once_with(child._child.pid, signal.SIGINT)
        result = child.wait(deadline=monotonic() + 2)
        self.assertEqual(result.exit_code, 7)
        self.assertTrue(result.pty_eof)
        self.assertFalse(result.ordinary_exit)

    def test_exact_child_signal_is_measured_but_not_ordinary(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"import os, signal; os.write(1, {review!r}); "
            "assert os.read(0, 8) == b'n\\n'; os.kill(os.getpid(), signal.SIGTERM)"
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        result = child.wait(deadline=monotonic() + 2)
        self.assertEqual(result.exit_code, -signal.SIGTERM)
        self.assertFalse(result.ordinary_exit)

    def test_exact_exit_does_not_infer_pty_eof_from_a_live_descendant(self):
        release = self.root / "release-pty"
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal
from pathlib import Path
from time import monotonic, sleep
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
if os.fork() == 0:
    limit = monotonic() + 4
    while monotonic() < limit and not Path({str(release)!r}).exists():
        sleep(0.01)
    os._exit(0)
os._exit(19)
"""
        )
        try:
            self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
            interim = child.wait(deadline=monotonic() + 0.5)
            self.assertEqual(interim.exit_code, 19)
            self.assertFalse(interim.pty_eof)
            self.assertFalse(interim.ordinary_exit)
        finally:
            release.touch()
        final = child.wait(deadline=monotonic() + 1)
        self.assertTrue(final.pty_eof)
        self.assertEqual(final.exit_code, 19)


class InstalledInputTest(FixtureCase):
    def setUp(self):
        super().setUp()
        launcher = self.root / "oc-box"
        launcher.touch()
        self.podman = self.root / "podman"
        binary = Path(sys.executable).resolve()
        self.podman.symlink_to(binary)
        self.env = {
            "PATH": str(self.root),
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OC_BOX_UPDATE_CHECKED": "1",
        }
        for key in conversion._PRIVATE_DIRS:
            directory = self.root / key.lower()
            directory.mkdir(mode=0o700)
            self.env[key] = str(directory)
        for key in conversion._STORE_SELECTORS:
            selector = self.root / key.lower()
            selector.touch(mode=0o600)
            self.env[key] = str(selector)
        self.plan = conversion.InstalledStart(
            self.root, launcher, binary, self.env, self.target, False
        )

    def test_one_fixed_installed_start_after_recheck(self):
        deadline = monotonic() + 2
        read_deadlines = []

        def recheck(*, deadline):
            read_deadlines.append(deadline)
            return self.target

        with patch.object(conversion, "_OwnerPTY") as spawn:
            self.assertIs(
                self.plan.launch(recheck=recheck, deadline=deadline), spawn.return_value
            )
            self.assertEqual(read_deadlines, [deadline])
            spawn.assert_called_once_with(
                [
                    self.plan.launcher,
                    "start",
                    "--project",
                    str(self.project),
                    "--no-vault",
                ],
                self.env,
                self.target,
                approve=False,
            )
            with self.assertRaises(conversion.ConversionRefused):
                self.plan.launch(recheck=recheck, deadline=deadline)

    def test_recheck_wrong_engine_and_non_allowlisted_environment_prevent_spawn(self):
        wrapper = self.root / "engine-wrapper"
        wrapper.write_text("#!/bin/sh\nexit 1\n")
        wrapper.chmod(0o700)
        self.podman.unlink()
        self.podman.symlink_to(wrapper)
        for engine, extra, result in (
            (self.plan.engine, {}, self.target),
            (wrapper, {}, self.target),
            (self.plan.engine, {"OPENAI_API_KEY": "synthetic"}, self.target),
            (self.plan.engine, {"HOME": str(self.root)}, self.target),
            (self.plan.engine, {"CONTAINERS_CONF": str(self.podman)}, self.target),
            (self.plan.engine, {}, None),
        ):
            with self.subTest(
                engine=engine.name, secret=bool(extra), rechecked=result is not None
            ):
                plan = conversion.InstalledStart(
                    self.root,
                    self.plan.launcher,
                    engine,
                    {**self.env, **extra},
                    self.target,
                    True,
                )
                with patch.object(conversion, "_OwnerPTY") as spawn:
                    with self.assertRaisesRegex(
                        conversion.ConversionRefused,
                        "^conversion-start-input-unverified$",
                    ):
                        plan.launch(
                            recheck=lambda **_: result, deadline=monotonic() + 2
                        )
                    spawn.assert_not_called()
                if engine == wrapper:
                    self.podman.unlink()
                    self.podman.symlink_to(self.plan.engine)

    def test_expired_recheck_does_not_dispatch(self):
        with (
            patch.object(conversion, "monotonic", side_effect=[100.0, 102.0]),
            patch.object(conversion, "_OwnerPTY") as spawn,
        ):
            with self.assertRaises(conversion.ConversionRefused):
                self.plan.launch(recheck=lambda **_: self.target, deadline=101.0)
            spawn.assert_not_called()


class ContainerReadbackTest(FixtureCase):
    def decline(self, row, **inventory):
        expected = {
            "containers": {self.row["Id"]},
            "images": {self.data["image"]},
            "volumes": {self.data["home_volume"]},
        }
        return conversion.stopped_decline_readback(
            self.box, self.target, self.data, row, **(expected | inventory)
        )

    def test_decline_reads_unchanged_or_ordinarily_restarted_exact_legacy(self):
        self.assertFalse(self.decline(self.row).new_start_generation)
        after = deepcopy(self.row)
        after["State"].update(StartedAt=_STOPPED, FinishedAt="2026-01-01T00:00:02Z")
        self.assertTrue(self.decline(after).new_start_generation)
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after, images={self.data["image"], "d" * 64})
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after, containers={"e" * 64})
        after["State"]["Pid"] = 123
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after)
        self.volume.rename(self.root / "parked-volume")
        self.volume.mkdir()
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(self.row)

    def test_replacement_requires_exact_absence_receipt_and_nocopy_stopped_mounts(self):
        data, current = deepcopy(self.data), deepcopy(self.row)
        data["image"] = current["Image"] = "d" * 64
        current["Id"] = "e" * 64
        data[migration.RECEIPT] = {
            "id": current["Id"],
            "bootstrap": False,
            "volume": migration.volume_stamp(self.volume),
        }
        current["HostConfig"]["Init"] = True
        current["Config"].update(
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            CreateCommand=["--volume", f"{data['home_volume']}:/root:rw,nocopy"],
        )

        def verify(exists):
            return conversion.stopped_replacement_readback(
                self.box,
                self.target,
                data,
                current,
                containers={current["Id"]},
                volumes={data["home_volume"]},
                original_exists_exit=exists,
            )

        self.assertEqual(verify(1), current["Id"])
        for unknown in (None, True, 0, 125):
            with (
                self.subTest(unknown=unknown),
                self.assertRaises(conversion.ConversionRefused),
            ):
                verify(unknown)
        data[migration.RETIRE] = {}
        with self.assertRaises(conversion.ConversionRefused):
            verify(1)
        del data[migration.RETIRE]
        current["Config"]["CreateCommand"][1] = f"{data['home_volume']}:/root:rw"
        with self.assertRaises(conversion.ConversionRefused):
            verify(1)


if __name__ == "__main__":
    unittest.main()
