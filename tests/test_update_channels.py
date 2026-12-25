import gzip
from http.client import HTTPResponse, IncompleteRead
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from oc_box import update_channels as channels


class ChannelTests(unittest.TestCase):
    def test_numeric_version_order_and_strict_grammar(self):
        versions = ["1.6.99", "1.6.100", "1.7.1.dev0", "1.7.1", "1.7.2.dev0"]
        self.assertEqual(sorted(versions, key=channels.parse_version), versions)
        self.assertEqual(channels.parse_version("1.7.1.dev0+gabcdef0"), (1, 7, 1, 0))
        for invalid in (
            "v1.7.1",
            "1.7",
            "1.7.1.dev1",
            "1.7.1rc1",
            "1.7.01",
            "../master",
            None,
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaises(channels.ChannelError),
            ):
                channels.parse_version(invalid)

    def test_published_inventory_filters_and_orders_versions(self):
        def release(version, prerelease=False, draft=False):
            return {"tag_name": "v" + version, "prerelease": prerelease, "draft": draft}

        records = [
            release("1.6.99"),
            release("1.6.100"),
            release("1.7.1.dev0", True),
            release("9.0.0", draft=True),
            release("8.0.0", True),
            release("1.8.0.dev0", False),
            release("1.7.1.dev0+gfoo", True),
        ]
        with patch.object(channels, "fetch_json", return_value=records):
            result = channels.available_releases()
        self.assertEqual(result["stable"]["version"], "1.6.100")
        self.assertEqual(result["devel"]["version"], "1.7.1.dev0")

    def test_o1_early_stop_scaling_latest_and_tag_fallback(self):
        def release(version, prerelease=False, draft=False):
            return {"tag_name": "v" + version, "prerelease": prerelease, "draft": draft}

        # 1. Both channels on a full 30-item page -> stops immediately after page 1 (O(1) forever,
        # even when >1000 historical releases exist behind page 1).
        full_page = [
            release("1.8.1032"),
            release("1.9.841.dev0", True),
            *[release(f"1.9.{i}.dev0", True) for i in range(800, 828)],
        ]
        self.assertEqual(len(full_page), channels.DISCOVERY_PAGE_SIZE)
        with patch.object(channels, "fetch_json", return_value=full_page) as fetch:
            result = channels.available_releases()
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(
            fetch.call_args.args[0],
            channels.GITHUB_RELEASES
            + f"?per_page={channels.DISCOVERY_PAGE_SIZE}&page=1",
        )
        self.assertEqual(result["stable"]["version"], "1.8.1032")
        self.assertEqual(result["devel"]["version"], "1.9.841.dev0")

        # 2. 30 consecutive devel releases on page 1 -> resolves stable in O(1) via /latest
        # without scanning pages 2..10 (2 total HTTP requests).
        only_devel = [release(f"1.9.{i}.dev0", True) for i in range(810, 840)]
        stable_latest = release("1.8.1032")
        with patch.object(
            channels,
            "fetch_json",
            side_effect=[only_devel, stable_latest],
        ) as fetch:
            result = channels.available_releases()
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(result["stable"]["version"], "1.8.1032")
        self.assertEqual(result["devel"]["version"], "1.9.839.dev0")
        self.assertEqual(
            [call.args[0] for call in fetch.call_args_list],
            [
                channels.GITHUB_RELEASES
                + f"?per_page={channels.DISCOVERY_PAGE_SIZE}&page=1",
                channels.GITHUB_RELEASES + "/latest",
            ],
        )

        # 3. 300+ consecutive non-devel releases burying devel past page 10 -> resolves devel
        # via O(1) tag-verified /releases/tags/{tag} (ignoring draft tags) without crashing!
        only_stable = [release("1.8.1032")] * channels.DISCOVERY_PAGE_SIZE

        def fake_fetch(url):
            if "?per_page=" in url:
                return only_stable
            if url.endswith("/tags/v1.9.999.dev0"):
                return release("1.9.999.dev0", prerelease=True, draft=True)
            if url.endswith("/tags/v1.9.841.dev0"):
                return release("1.9.841.dev0", prerelease=True, draft=False)
            raise AssertionError(f"unexpected url: {url}")

        with (
            patch.object(channels, "fetch_json", side_effect=fake_fetch),
            patch.object(
                channels,
                "_list_remote_channel_tags",
                return_value=["v1.9.999.dev0", "v1.9.841.dev0"],
            ),
        ):
            result = channels.available_releases()
        self.assertEqual(result["stable"]["version"], "1.8.1032")
        self.assertEqual(result["devel"]["version"], "1.9.841.dev0")

        # 4. select_release_pages still enforces complete bounded pagination for check_release.
        empty = {"tag_name": "unrelated", "draft": False, "prerelease": False}
        self.assertEqual(
            channels.select_release_pages([[empty] * 100, []]),
            {"stable": None, "devel": None},
        )
        with self.assertRaisesRegex(channels.ChannelError, "pagination"):
            channels.select_release_pages([[empty] * 100] * 10)

    def test_preferences_are_private_scoped_and_preserve_unrelated_values(self):
        with (
            tempfile.TemporaryDirectory() as work,
            patch.dict(os.environ, {"XDG_CONFIG_HOME": work}),
        ):
            target = Path(work) / "oc-box/config.json"
            self.assertEqual(channels.selected_channel(), "stable")
            channels.save_settings({"pass_env": ["SETTING"], "auto_update": False})
            channels.remember_channel("devel")
            channels.remember_channel("stable", owner="package:fixture")
            self.assertEqual(channels.selected_channel(), "devel")
            self.assertEqual(
                channels.selected_channel(owner="package:fixture"), "stable"
            )
            self.assertEqual(channels.selected_channel("stable"), "stable")
            self.assertEqual(channels.selected_channel(), "devel")
            settings = json.loads(target.read_text())
            self.assertEqual(settings["pass_env"], ["SETTING"])
            self.assertIs(settings["auto_update"], False)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            for content in ('{"update_channel":"feature/x"}', "{broken", "[]"):
                target.write_text(content)
                with self.assertRaises(channels.ChannelError):
                    channels.selected_channel()
                self.assertEqual(target.read_text(), content)

    def test_an_empty_or_relative_config_home_uses_the_users_folder(self):
        home = Path("/home/example")
        with patch.object(Path, "home", return_value=home):
            for setting in ("", ".", "relative"):
                with (
                    self.subTest(setting=setting),
                    patch.dict(os.environ, {"XDG_CONFIG_HOME": setting}),
                ):
                    self.assertEqual(
                        channels.config_path(), home / ".config/oc-box/config.json"
                    )

    def test_anonymous_http_refuses_arbitrary_endpoints(self):
        for url in (
            None,
            123,
            "http://pypi.org/simple/oc-box/",
            "https://evil.invalid/",
            channels.GITHUB_RELEASES + "/../config",
            channels.GITHUB_RELEASES + "?per_page=30&page=\u0661",
            channels.GITHUB_RELEASES + "/tags/v1.9.\u0661.dev0",
        ):
            with self.subTest(url=url), self.assertRaises(channels.ChannelError):
                channels.fetch_json(url)

    def test_tag_fallback_git_ls_remote_is_isolated_from_local_repo_config(self):
        captured = {}

        def fake_run(argv, *, cwd=None, env=None, **_kwargs):
            captured["argv"] = argv
            captured["cwd"] = cwd
            captured["env"] = dict(env or {})
            return Mock(
                returncode=0,
                stdout=(
                    "a" * 40
                    + "\trefs/tags/v1.9.840.dev0\n"
                    + "b" * 40
                    + "\trefs/tags/v1.9.842.dev0\n"
                    + "c" * 40
                    + "\trefs/tags/v1.8.1032\n"
                ),
            )

        with patch.object(channels.subprocess, "run", side_effect=fake_run):
            tags = channels._list_remote_channel_tags("devel")
        self.assertEqual(tags, ["v1.9.842.dev0", "v1.9.840.dev0"])
        self.assertTrue(captured["cwd"].endswith("/work"))
        env = captured["env"]
        self.assertEqual(env["GIT_CEILING_DIRECTORIES"], env["HOME"])
        self.assertEqual(env["XDG_CONFIG_HOME"], str(Path(env["HOME"]) / "config"))
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("GH_TOKEN", env)

    def test_development_discovery_failure_does_not_block_stable(self):
        record = {"tag_name": "v1.6.100", "draft": False, "prerelease": False}
        with patch.object(
            channels,
            "fetch_json",
            side_effect=[channels.ChannelError("offline"), record],
        ):
            result = channels.available_releases()
        self.assertEqual(result["stable"]["version"], "1.6.100")
        self.assertIsNone(result["devel"])
        self.assertTrue(result["devel_check_failed"])

    def test_truncated_chunked_response_retries_once_and_fails_closed(self):
        # Persistent truncated chunked responses fail closed as ChannelError after 1 retry.
        def truncated_response(*_args, **_kwargs):
            wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n[]"
            sock = Mock()
            sock.makefile.return_value = io.BytesIO(wire)
            response = HTTPResponse(sock)
            response.begin()
            return response

        url = channels.GITHUB_RELEASES + "?per_page=30&page=1"
        with (
            patch.object(channels.request, "build_opener") as build_opener,
            patch.object(channels.time, "sleep") as sleep,
        ):
            build_opener.return_value.open.side_effect = truncated_response
            with self.assertRaisesRegex(
                channels.ChannelError,
                "Public release discovery failed; installation retained.",
            ) as raised:
                channels.fetch_json(url)
        self.assertIsInstance(raised.exception.__cause__, IncompleteRead)
        self.assertEqual(build_opener.return_value.open.call_count, 2)
        sleep.assert_called_once()

        # Single transient IncompleteRead followed by valid gzipped response succeeds cleanly.
        payload = [{"tag_name": "v1.9.842.dev0", "draft": False, "prerelease": True}]
        gz = gzip.compress(json.dumps(payload).encode("utf-8"))
        ok_wire = (
            f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {len(gz)}\r\n\r\n".encode()
            + gz
        )
        ok_sock = Mock()
        ok_sock.makefile.return_value = io.BytesIO(ok_wire)
        ok_resp = HTTPResponse(ok_sock)
        ok_resp.begin()
        with (
            patch.object(channels.request, "build_opener") as build_opener,
            patch.object(channels.time, "sleep"),
        ):
            build_opener.return_value.open.side_effect = [truncated_response(), ok_resp]
            self.assertEqual(channels.fetch_json(url), payload)
        self.assertEqual(build_opener.return_value.open.call_count, 2)

        # HTTP error codes (e.g. 403 rate limit) are NOT retried.
        http_403 = channels.url_error.HTTPError(url, 403, "rate limit", {}, None)
        with (
            patch.object(channels.request, "build_opener") as build_opener,
            patch.object(channels.time, "sleep") as sleep,
        ):
            build_opener.return_value.open.side_effect = http_403
            with self.assertRaises(channels.ChannelError):
                channels.fetch_json(url)
        self.assertEqual(build_opener.return_value.open.call_count, 1)
        sleep.assert_not_called()

    def test_gzip_response_bounded_decompression_and_fail_closed_errors(self):
        def make_response(body, *, encoding="gzip"):
            headers = f"Content-Encoding: {encoding}\r\n" if encoding else ""
            wire = (
                f"HTTP/1.1 200 OK\r\n{headers}Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            sock = Mock()
            sock.makefile.return_value = io.BytesIO(wire)
            response = HTTPResponse(sock)
            response.begin()
            return response

        url = channels.GITHUB_RELEASES + "?per_page=100&page=1"
        payload = [{"tag_name": "v1.9.841.dev0", "draft": False, "prerelease": True}]
        gz_ok = gzip.compress(json.dumps(payload).encode("utf-8"))
        seen_headers = {}

        def fake_open(req, timeout=None):
            seen_headers.update(req.header_items())
            return make_response(gz_ok, encoding="gzip")

        with patch.object(channels.request, "build_opener") as build_opener:
            build_opener.return_value.open.side_effect = fake_open
            decoded = channels.fetch_json(url)
        self.assertEqual(decoded, payload)
        self.assertEqual(seen_headers.get("Accept-encoding"), "gzip")

        # Gzip bomb (> 4 MiB decompressed from tiny wire bytes) fails closed with size limit error.
        bomb = gzip.compress(b" " * (4 * 1024 * 1024 + 64))
        self.assertLess(len(bomb), 32768)
        with patch.object(channels.request, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = make_response(
                bomb, encoding="gzip"
            )
            with self.assertRaisesRegex(
                channels.ChannelError, "exceeded its response limit"
            ):
                channels.fetch_json(url)

        # Truncated gzip stream (missing trailer / EOF) fails closed.
        with patch.object(channels.request, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = make_response(
                gz_ok[:-6], encoding="gzip"
            )
            with self.assertRaisesRegex(
                channels.ChannelError,
                "Public release discovery failed; installation retained.",
            ):
                channels.fetch_json(url)

        # Unsupported Content-Encoding fails closed.
        with patch.object(channels.request, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = make_response(
                b"[]", encoding="br"
            )
            with self.assertRaisesRegex(
                channels.ChannelError,
                "Public release discovery failed; installation retained.",
            ):
                channels.fetch_json(url)


if __name__ == "__main__":
    unittest.main()
