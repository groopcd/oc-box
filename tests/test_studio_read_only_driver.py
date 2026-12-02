import base64
from contextlib import contextmanager
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import run_studio_read_only_podman as driver
from tools import studio_read_only_observation as observations
from tools.studio_installed_fixture.stock_window import WindowUnverified


_PROJECT = Path("/fixture/project")
_WORKSPACE = {"id": "1" * 32, "project": str(_PROJECT)}
_ROOT = "ses_selection"
_REVIEW = (
    "Studio read review for workspace " + _WORKSPACE["id"] + "\r\n"
    "Project: '/fixture/project'\r\n"
    "Subject: original manager document and its read-only Chat and Original OpenCode views for session ses_selection.\r\n"
    "Read capabilities: logs, sessions, status, storage, storage-measure\r\n"
    "Type APPROVE and press Enter to allow these reads: "
).encode()


class ReadOnlyDriverTests(unittest.TestCase):
    def test_exact_native_route_uses_second_listener_on_same_generation(self):
        manager = f"http://manager.{'a' * 32}.localhost:12345/studio"
        line = manager.encode() + b"#" + b"A" * 43 + b"\r\n"
        invite = observations.INVITE.fullmatch(line)
        sockets = {(b"0100007F", 12345), (b"0100007F", 23456)}
        origin = f"http://native.{'a' * 32}.localhost:23456"
        route = base64.urlsafe_b64encode(origin.encode()).rstrip(b"=").decode()
        self.assertEqual(
            observations.native_route(invite, sockets, "ses_selection"),
            f"{origin}/server/{route}/session/ses_selection",
        )
        for bad in (
            {(b"0100007F", 12345)},
            {(b"0100007F", 23456), (b"0100007F", 34567)},
            {(b"0100007F", 12345), (b"00000000", 23456)},
            sockets | {(b"0100007F", 34567)},
        ):
            with self.subTest(sockets=bad), self.assertRaises(ValueError):
                observations.native_route(invite, bad, "ses_selection")

    def test_read_approval_needs_current_exact_project_workspace_and_root(self):
        owner = driver.OwnerPTY.__new__(driver.OwnerPTY)
        owner.output = bytearray(_REVIEW)
        self.assertTrue(owner.approval(_PROJECT, _WORKSPACE, _ROOT))
        self.assertFalse(owner.approval(_PROJECT, _WORKSPACE, "ses_another"))
        self.assertFalse(owner.approval(Path("/another/project"), _WORKSPACE, _ROOT))
        owner.output.extend(b"\r\nanother prompt")
        self.assertFalse(owner.approval(_PROJECT, _WORKSPACE, _ROOT))
        owner.output = bytearray(_REVIEW * 2)
        self.assertFalse(owner.approval(_PROJECT, _WORKSPACE, _ROOT))

    def test_oci_manifest_and_image_id_are_independent_pins(self):
        def encoded(value):
            payload = json.dumps(value).encode()
            return hashlib.sha256(payload).hexdigest(), payload

        config, config_body = encoded({"architecture": "amd64", "os": "linux"})
        manifest, manifest_body = encoded(
            {"schemaVersion": 2, "config": {"digest": f"sha256:{config}"}}
        )
        _, index_body = encoded(
            {"schemaVersion": 2, "manifests": [{"digest": f"sha256:{manifest}"}]}
        )
        with tempfile.TemporaryDirectory() as root:
            fixture = Path(root) / "fixture.tar"
            with tarfile.open(fixture, "w") as archive:
                for name, body in (
                    ("index.json", index_body),
                    ("blobs/sha256/" + manifest, manifest_body),
                    ("blobs/sha256/" + config, config_body),
                ):
                    member = tarfile.TarInfo(name)
                    member.size = len(body)
                    archive.addfile(member, io.BytesIO(body))
            driver.check_oci(fixture, manifest, config)
            for wrong in ((config, config), (manifest, manifest)):
                with self.subTest(pins=wrong), self.assertRaises(ValueError):
                    driver.check_oci(fixture, *wrong)


class ReadOnlyBrowserSequenceTests(unittest.TestCase):
    def exercise(self, *, failure=None, refused=None):
        manager = f"http://manager.{'a' * 32}.localhost:12345/studio"
        line = manager.encode() + b"#" + b"A" * 43 + b"\r\n"
        sockets = {(b"0100007F", 12345), (b"0100007F", 23456)}
        native = observations.native_route(
            observations.INVITE.fullmatch(line), sockets, _ROOT
        )
        confirmation = driver._APPROVED + driver._END
        owner = driver.OwnerPTY.__new__(driver.OwnerPTY)
        owner.master, owner.child, owner.eof = -1, SimpleNamespace(pid=123), False
        owner.output = bytearray(
            b"Open this one-use Studio link privately, then return here for read approval.\r\n"
            + line
            + (confirmation if failure == "stale confirmation" else b"")
            + (_REVIEW if failure != "missing review" else b"")
        )
        events, checks = [], {}
        terminal = io.StringIO()
        args = SimpleNamespace(browser="firefox", browser_elf=Path("/fixture/firefox"))
        workspace = SimpleNamespace(data=_WORKSPACE, root=_ROOT)
        browser = object()

        def until(read, _seconds):
            # One synthetic observation per stage; absent evidence never retries here.
            if value := read():
                return value
            raise TimeoutError()

        def pump(seconds):
            self.assertEqual(seconds, 0)
            events.append("refresh PTY review")
            if failure == "changed review":
                owner.output.extend(b"\r\nanother prompt")
            elif failure == "closed PTY":
                owner.eof = True

        def write(fd, text):
            self.assertEqual((fd, text), (owner.master, b"APPROVE\n"))
            events.append("approve PTY")
            if failure != "stale confirmation":
                owner.output.extend(confirmation)
            return len(text)

        def observe_chat(view, **kwargs):
            self.assertEqual(view, "chat")
            self.assertEqual(kwargs["root"], _ROOT)
            events.append("chat seed")
            return {"owner_tab_sha256": kwargs["owner_tab_sha256"]}

        def recheck_tab():
            events.append("recheck tab")
            if failure == "lost tab":
                raise WindowUnverified("stock-window-binding-changed")

        owner.until, owner.pump = until, pump
        bound = SimpleNamespace(
            recheck=recheck_tab,
            observe_rendered_turn=observe_chat,
        )

        @contextmanager
        def bind(name, process, elf, *, expected_url):
            self.assertEqual(
                (name, process, elf), (args.browser, browser, args.browser_elf)
            )
            self.assertEqual(expected_url, manager)
            events.append("bind tab")
            try:
                yield bound
            finally:
                events.append("release tab")

        stock = SimpleNamespace(bind_window=bind)

        def gate(reader, binding, *, stage):
            self.assertIs(reader, stock)
            self.assertIs(binding, bound)
            events.append(stage)
            return stage != failure

        original_path = ("manager", "main", "frame-host", "frame", "native")
        view_samples = {
            (None, "Synthetic Chat draft 47"): iter(("chat draft", "return to Chat")),
            (native, None): iter(("original root", "return to original root")),
            (native, "Synthetic Original draft 53"): iter(
                ("original draft", "returned draft")
            ),
        }

        def view(reader, binding, *, original_url=None, draft=None):
            self.assertIs(reader, stock)
            self.assertIs(binding, bound)
            stage = next(view_samples[(original_url, draft)])
            events.append(stage)
            if stage == failure:
                return None
            if original_url is None:
                return ("manager", "main", "chat", "draft")
            if draft is None or (stage == "original draft" and failure == "route only"):
                return original_path
            if stage == "returned draft" and failure == "replaced editor":
                return (*original_path, "replacement")
            return (*original_path, "editor")

        helpers = SimpleNamespace(
            stock=stock,
            observation=SimpleNamespace(
                INVITE=observations.INVITE,
                native_route=observations.native_route,
                listener_ports=lambda pid: sockets if pid == owner.child.pid else set(),
                observe_read_approval_gate=gate,
                stable_view=view,
            ),
        )
        with patch.object(driver.os, "write", side_effect=write):
            if refused is None:
                driver.observe_browser(
                    helpers, owner, browser, args, workspace, terminal, checks
                )
                self.assertEqual(owner.output, confirmation)
            else:
                with self.assertRaises(refused):
                    driver.observe_browser(
                        helpers, owner, browser, args, workspace, terminal, checks
                    )
        return events, checks, terminal.getvalue()

    def test_one_bound_tab_orders_both_approval_sources_and_draft_observations(self):
        events, checks, _ = self.exercise()
        self.assertEqual(
            events,
            [
                "bind tab",
                "awaiting-panels",
                "refresh PTY review",
                "approve PTY",
                "recheck tab",
                "panels-shown",
                "chat seed",
                "chat draft",
                "original root",
                "original draft",
                "return to Chat",
                "return to original root",
                "returned draft",
                "release tab",
            ],
        )
        self.assertEqual(
            checks,
            dict.fromkeys(
                (
                    "original_owner_listener_pair",
                    "original_foreground_read_approval",
                    "chat_seed_roles",
                    "exact_original_open",
                    "local_chat_draft_retained",
                    "original_return_same_root",
                    "original_stock_draft_retained",
                ),
                True,
            ),
        )

    def test_unavailable_or_stale_approval_does_not_authorize_later_effects(self):
        for failure, error, wrote, confirmed, offered in (
            ("missing review", TimeoutError, False, False, False),
            ("awaiting-panels", TimeoutError, False, False, False),
            ("changed review", ValueError, False, False, False),
            ("closed PTY", ValueError, False, False, False),
            ("stale confirmation", TimeoutError, True, False, False),
            ("lost tab", WindowUnverified, True, True, False),
            ("panels-shown", TimeoutError, True, True, True),
        ):
            with self.subTest(failure=failure):
                events, checks, text = self.exercise(failure=failure, refused=error)
                self.assertEqual(events.count("approve PTY"), int(wrote))
                self.assertEqual(
                    "original_foreground_read_approval" in checks, confirmed
                )
                self.assertEqual("select Show approved panels" in text, offered)
                self.assertNotIn("In Local Chat draft", text)
                self.assertNotIn("chat seed", events)
                self.assertNotIn("chat_seed_roles", checks)

    def test_original_root_alone_or_replaced_editor_never_proves_draft_retention(self):
        for failure, error, returned in (
            ("original draft", TimeoutError, False),
            ("route only", ValueError, False),
            ("returned draft", TimeoutError, True),
            ("replaced editor", ValueError, True),
        ):
            with self.subTest(failure=failure):
                events, checks, text = self.exercise(failure=failure, refused=error)
                self.assertTrue(checks["exact_original_open"])
                self.assertEqual("Click Chat, then leave it visible" in text, returned)
                self.assertEqual("return to original root" in events, returned)
                self.assertEqual("original_return_same_root" in checks, returned)
                self.assertNotIn("original_stock_draft_retained", checks)


if __name__ == "__main__":
    unittest.main()
