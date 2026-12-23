"""Check the ordinary-start Web Studio offer without opening user state."""

from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import termios
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import oc_box as box
from oc_box import studio_init_offer as offer
from oc_box import web_manager_foreground, workspace_control
from oc_box import web_studio_guest_resident_producer as producer


class _Terminal:
    def __init__(self, *answers):
        self.answers = iter(answers)
        self.writes = []
        self.flushed = 0

    def discard_typeahead(self):
        self.flushed += 1

    def write(self, text, *, deadline):
        self.writes.append(text)

    def line(self, *, deadline, cancelled):
        return None if cancelled() else next(self.answers)


class PinnedEngineTests(unittest.TestCase):
    """The offer runs Podman only through the executable it opened and checked."""

    def setUp(self):
        temporary = TemporaryDirectory(prefix="oc-box-engine-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.podman = self.directory / "podman"
        self.environment = {"PATH": str(self.directory)}
        self.install(b"\x7fELF synthetic engine")

    def install(self, content, mode=0o755):
        self.podman.write_bytes(content)
        self.podman.chmod(mode)

    def test_prefix_names_the_pinned_file_only_while_it_is_held(self):
        with producer._pin_engine(self.environment) as engine:
            executable, remote = engine()
            self.assertEqual(remote, "--remote=false")
            self.assertRegex(executable, rf"^/proc/{os.getpid()}/fd/[0-9]+$")
            self.assertEqual(Path(executable).read_bytes(), self.podman.read_bytes())
            self.assertEqual(engine.environment, tuple(self.environment.items()))
        with self.assertRaises(ValueError):
            engine()

    def test_rewritten_engine_is_refused(self):
        with producer._pin_engine(self.environment) as engine:
            self.install(b"\x7fELF another engine")
            with self.assertRaises(ValueError):
                engine()

    def test_scripts_and_unsafe_modes_are_refused(self):
        for content, mode in (
            (b"#!/bin/sh\n", 0o755),
            (b"\x7fELF", 0o775),
            (b"\x7fELF", 0o644),
        ):
            with self.subTest(content=content, mode=oct(mode)):
                self.install(content, mode)
                with self.assertRaises(ValueError):
                    with producer._pin_engine(self.environment):
                        self.fail("an unsafe engine was pinned")


class StudioInitOfferTests(unittest.TestCase):
    def setUp(self):
        self.review = SimpleNamespace(
            workspace_id="fixture", project="/synthetic/project", container_id="a" * 64
        )

    def confirm(self, tty, review, *, cancelled=lambda: False):
        return offer.confirm(tty, review, deadline=monotonic() + 2, cancelled=cancelled)

    def test_default_and_explicit_decline_do_not_prevent_next_offer(self):
        for reply in (b"\n", b"N\n", None, b"not now\n"):
            with self.subTest(reply=reply):
                tty = _Terminal(reply)
                self.assertFalse(self.confirm(tty, self.review))
                self.assertEqual(len(tty.writes), 1)
                self.assertIn("Convert now? [y/N]", tty.writes[0])

    def test_exact_review_requires_one_yes_and_no_second_prompt(self):
        tty = _Terminal(b"y\n")
        self.assertTrue(self.confirm(tty, self.review))
        self.assertEqual(tty.flushed, 1)
        self.assertEqual(len(tty.writes), 1)
        self.assertIn("/synthetic/project", tty.writes[0])
        self.assertIn("Convert now? [y/N]", tty.writes[0])
        self.assertFalse(self.confirm(_Terminal(b"y"), self.review))

    def test_no_offer_without_a_controlling_terminal_or_eligible_review(self):
        tty = _Terminal()
        with patch.object(offer.sys.stdin, "isatty", return_value=False):
            with offer.terminal() as selected:
                self.assertIsNone(selected)
        self.assertFalse(self.confirm(tty, None))
        self.assertFalse(self.confirm(None, self.review))
        self.assertEqual(tty.writes, [])

    def test_terminal_control_failure_does_not_admit_conversion(self):
        error = termios.error(5, "synthetic terminal loss")
        with (
            patch.dict(offer.os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(offer.sys.stdin, "isatty", return_value=True),
            patch.object(offer.sys.stdout, "isatty", return_value=True),
            patch.object(web_manager_foreground, "_terminal", side_effect=error),
        ):
            with offer.terminal() as selected:
                self.assertIsNone(selected)

        for operation in ("discard_typeahead", "write", "line"):
            with self.subTest(operation=operation):
                tty = _Terminal(b"y\n")
                with patch.object(tty, operation, side_effect=error):
                    self.assertFalse(self.confirm(tty, self.review))

    def test_affirmative_reply_must_still_be_current_at_prompt_deadline(self):
        for finished_at, accepted in ((1.5, True), (2, False)):
            with (
                self.subTest(finished_at=finished_at),
                patch.object(offer, "_ask", return_value=b"y\n") as ask,
                patch.object(offer, "monotonic", side_effect=[1, finished_at]),
            ):
                self.assertIs(
                    offer.confirm(
                        _Terminal(), self.review, deadline=2, cancelled=lambda: False
                    ),
                    accepted,
                )
                self.assertEqual(ask.call_args.kwargs["deadline"], 2)

    def test_exact_local_store_is_pinned_before_migration_review(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            store = {"graphDriverName": "overlay"}
            for key, name in (
                ("graphRoot", "graph"),
                ("runRoot", "run"),
                ("volumePath", "volumes"),
            ):
                path = root / name
                path.mkdir()
                store[key] = str(path)
            host = {"serviceIsRemote": False, "security": {"rootless": True}}
            info = {"host": host, "store": store}
            before = offer._store_roots(info)
            self.assertEqual(
                tuple(row[0] for row in before),
                tuple(
                    map(
                        Path,
                        (store["graphRoot"], store["runRoot"], store["volumePath"]),
                    )
                ),
            )
            replaced = root / "graph"
            replaced.rename(root / "old-graph")
            replaced.mkdir()
            self.assertNotEqual(offer._store_roots(info), before)
            link = root / "link"
            link.symlink_to(replaced)
            with self.assertRaises(ValueError):
                offer._store_roots(
                    {"host": host, "store": {**store, "graphRoot": str(link)}}
                )
            with self.assertRaises(ValueError):
                offer._store_roots(
                    {"host": {**host, "serviceIsRemote": True}, "store": store}
                )

    def test_one_decline_preserves_the_next_owning_offer(self):
        self.review._stop = "a" * 64
        environment = {"PATH": "/usr/bin"}
        args = SimpleNamespace(command="start", _opencode_release="2.4.1")
        data = {"opencode_version": "2.4.1"}
        path = Path("/synthetic/workspace.json")
        with (
            patch.object(
                offer,
                "qualified_review",
                side_effect=lambda *_, **__: nullcontext(
                    (self.review, object(), environment)
                ),
            ) as qualify,
            patch.object(workspace_control, "observe", return_value=self.review._stop),
        ):
            for value, expected in (
                (b"N\n", None),
                (b"y\n", (self.review, environment)),
            ):
                tty = _Terminal(value)
                with patch.object(offer, "terminal", return_value=nullcontext(tty)):
                    with offer.owning_review(object(), path, data, args) as selected:
                        self.assertEqual(selected, expected)
                self.assertEqual(len(tty.writes), 1)
            self.assertEqual(qualify.call_count, 2)

    def test_stop_during_qualification_is_not_an_ordinary_decline(self):
        args = SimpleNamespace(command="start", _opencode_release="2.4.1")
        tty = _Terminal()
        with (
            patch.object(offer, "terminal", return_value=nullcontext(tty)),
            patch.object(
                offer, "qualified_review", return_value=nullcontext(None)
            ) as qualify,
            patch.object(
                workspace_control, "observe", side_effect=[None, None, "a" * 64]
            ),
        ):
            with self.assertRaisesRegex(box.BoxError, "stop intent changed"):
                with offer.owning_review(
                    box,
                    Path("/synthetic/workspace.json"),
                    {"opencode_version": "2.4.1"},
                    args,
                ):
                    self.fail("Revoked optional review permitted ordinary startup")
        qualify.assert_called_once()
        self.assertEqual(tty.writes, [])

    def test_optional_version_probe_does_not_gate_ordinary_start(self):
        data = {"opencode_version": "2.4.1", "ready": True}
        path = Path("/synthetic/workspace.json")
        for foreground, flags, expected_probes in (
            (None, {}, 0),
            (_Terminal(), {"cpus": 2}, 0),
            (_Terminal(), {}, 1),
        ):
            args = SimpleNamespace(command="start", **flags)
            with (
                self.subTest(foreground=foreground is not None, flags=flags),
                patch.object(offer, "terminal", return_value=nullcontext(foreground)),
                patch.object(workspace_control, "observe", return_value=None),
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=box.BoxError("probe failed"),
                ) as probe,
                patch.object(offer, "qualified_review") as qualify,
                offer.owning_review(box, path, data, args) as selected,
            ):
                self.assertIsNone(selected)
                self.assertFalse(hasattr(args, "_opencode_release"))
                self.assertEqual(probe.call_count, expected_probes)
                qualify.assert_not_called()

    def test_locked_start_routes_only_an_accepted_review_to_the_shared_safeguard(self):
        class ContinueNormalStart(Exception):
            pass

        class BeginGuardedStart(Exception):
            pass

        data = {"opencode_version": "2.4.1", "ready": True}
        path = Path("/synthetic/workspace.json")
        args = box.parser().parse_args(["start"])
        env = {"PATH": "/usr/bin"}
        for answer in (None, (self.review, env)):
            with (
                self.subTest(accepted=answer is not None),
                ExitStack() as launch_context,
                patch.object(box.runtime_safeguard, "load", return_value=None),
                patch.object(
                    offer, "owning_review", return_value=nullcontext(answer)
                ) as review,
                patch.object(
                    box.runtime_safeguard, "admit", side_effect=BeginGuardedStart
                ) as admit,
                patch.object(
                    box, "workspace_ui_preferences", side_effect=ContinueNormalStart
                ),
            ):
                with self.assertRaises(
                    ContinueNormalStart if answer is None else BeginGuardedStart
                ):
                    box._locked_workspace_command(
                        path, data, args, launch_context, None
                    )
                review.assert_called_once_with(box, path, data, args)
                if answer is None:
                    admit.assert_not_called()
                else:
                    self.assertIs(admit.call_args.kwargs["studio_review"], self.review)
                    self.assertIs(admit.call_args.kwargs["engine_env"], env)

    def test_supervised_start_with_no_accepted_review_cannot_route_to_ordinary_start(
        self,
    ):
        data = {"opencode_version": "2.4.1", "ready": True}
        args = box.parser().parse_args(["start"])
        with (
            ExitStack() as context,
            patch.object(box.runtime_safeguard, "studio_supervised", return_value=True),
            patch.object(box.runtime_safeguard, "load", return_value=None),
            patch.object(offer, "owning_review", return_value=nullcontext(None)),
            patch.object(box.runtime_safeguard, "admit") as admit,
            patch.object(box, "workspace_ui_preferences") as ordinary,
            self.assertRaisesRegex(box.BoxError, "requires an accepted review"),
        ):
            box._locked_workspace_command(
                Path("/synthetic/workspace.json"), data, args, context, None
            )
        admit.assert_not_called()
        ordinary.assert_not_called()
