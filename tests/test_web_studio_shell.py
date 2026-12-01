import hashlib
import json
import unittest
from html.parser import HTMLParser
from unittest.mock import patch

from oc_box import web_sessions


URL = "http://127.0.0.1:12345"
ITEMS = [
    {"id": "ses_alpha", "title": "Synthetic <alpha>"},
    {"id": "ses_beta", "title": "Synthetic Beta"},
]


def fixture_state():
    state = web_sessions.catalog(URL, ITEMS, "valid")
    state.update(
        selection={**state["sessions"][0], "origin": "Synthetic explicit fixture"},
        selectionNotice="Synthetic selection",
    )
    return state


def fixture_document(state=None, addons=(), **options):
    return web_sessions.document(
        URL,
        ITEMS,
        "valid",
        state,
        addons,
        workspace_name="Synthetic workspace",
        **options,
    )


class Page(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.tags = []
        self.feed(body.decode())

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


class StudioShellMarkupTests(unittest.TestCase):
    def test_ordinary_shell_keeps_one_native_frame_with_the_reviewed_markup(self):
        state = fixture_state()
        # Pin the intentional browser-local Status follow/Favorites markup.
        # Native selection, bootstrap state and any attachment add-on remain
        # independent of the dormant first-party composer/manager paths.
        cases = (
            (
                None,
                (),
                "52ef69f0907ee3c3067f33713d702080736f21f8e6f9b16ee716c5e0ddacad88",
            ),
            (
                state,
                (),
                "48d3df4ca7e42546056bd7fafb44e0af6bbd7abc16a6d3665c3802a1911bf125",
            ),
            (
                state,
                ("/auth/oc-box-attachments.js",),
                "741cb02a42e82814f5c54d347d2b9ceab3317864784d5bb5ba3f74b159af2f9f",
            ),
        )
        for selection, addons, expected in cases:
            with self.subTest(selected=selection is not None, addons=bool(addons)):
                ordinary = fixture_document(selection, addons)
                self.assertEqual(hashlib.sha256(ordinary).hexdigest(), expected)
                self.assertNotIn(b"workspace-studio-center", ordinary)
                frames = [
                    attrs for name, attrs in Page(ordinary).tags if name == "iframe"
                ]
                self.assertEqual(len(frames), 1)
                self.assertEqual(frames[0]["id"], "native")
                self.assertEqual(
                    frames[0].get("src"),
                    None if selection is None else selection["selection"]["route"],
                )
                self.assertEqual("hidden" in frames[0], selection is None)

    def test_explicit_opt_in_adds_only_inert_mount_markup(self):
        state = fixture_state()
        ordinary = fixture_document(state)
        opted = fixture_document(state, first_party_studio=True)
        mounts = b"""
    <div id="workspace-studio-center" hidden>
      <div id="workspace-studio-transcript"></div>
      <div id="workspace-studio-composer" hidden></div>
    </div>"""
        self.assertIn(b"</iframe>" + mounts, opted)
        self.assertEqual(opted.replace(mounts, b"", 1), ordinary)
        for bad in (None, 1, "true"):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                fixture_document(state, first_party_studio=bad)
        with self.assertRaises(ValueError):
            fixture_document(
                state, ("/auth/oc-box-attachments.js",), first_party_studio=True
            )

    def test_explicit_named_uses_same_chrome_but_no_native_authority_or_route(self):
        private = "synthetic-never-disclosed-marker"
        sessions = [
            {
                **item,
                "route": "/server/" + private,
                "authorization": private,
                "location": {"directory": "/path/" + private},
            }
            for item in ITEMS
        ]
        with patch.object(
            web_sessions, "native_session_route", side_effect=AssertionError
        ):
            body = web_sessions.document(
                "http://" + private,
                sessions,
                "valid",
                workspace_name="Named <workspace>",
                named_studio=True,
            )
        self.assertNotIn(private.encode(), body)
        tags = Page(body).tags
        ids = {attrs["id"]: attrs for _, attrs in tags if "id" in attrs}
        self.assertIn("data-named-studio", ids["web-shell"])
        self.assertEqual(
            json.loads(ids["web-shell"]["data-bootstrap"]),
            {
                "status": "valid",
                "sessions": ITEMS,
                "selection": None,
                "selectionNotice": "Choose a verified session from this workspace.",
            },
        )
        for name in ("iframe", "a", "form", "textarea"):
            self.assertNotIn(name, [tag for tag, _ in tags])
        prefix = web_sessions.NAMED_STUDIO_ASSET_PREFIX
        self.assertEqual(
            [attrs["href"] for tag, attrs in tags if tag == "link"],
            [prefix + "web_sessions.css", prefix + "web_studio_shell.css"],
        )
        self.assertEqual(
            [attrs["src"] for tag, attrs in tags if tag == "script"],
            [prefix + "web_sessions.js"],
        )
        self.assertTrue(
            {
                "workspace-masthead",
                "workspace-library",
                "workspace-chat",
                "workspace-overview",
                "workspace-manager",
                "workspace-studio-center",
                "workspace-studio-composer",
                "workspace-studio-transcript",
            }
            <= ids.keys()
        )
        self.assertIn(b"Named &lt;workspace&gt;", body)
        self.assertIn(b"Native OpenCode: host terminal", body)
        self.assertNotIn("session-controls", ids)
        self.assertNotIn("fallback-links", ids)
        self.assertNotIn(b"/auth/", body)

    def test_named_refuses_legacy_authority_and_invalid_catalog(self):
        for options in (
            {"named_studio": "true"},
            {"named_studio": True, "first_party_studio": True},
            {"named_studio": True, "addons": ("/auth/oc-box-attachments.js",)},
            {"named_studio": True, "state": fixture_state()},
        ):
            with self.subTest(options=tuple(options)), self.assertRaises(ValueError):
                fixture_document(**options)
        for records, status in (
            (ITEMS + ITEMS, "valid"),
            ([{"id": "ses_escape\n"}], "valid"),
            (ITEMS, "missing"),
            (ITEMS, "unavailable"),
            ([], "unknown"),
        ):
            with self.subTest(status=status), self.assertRaises(ValueError):
                web_sessions.document(None, records, status, named_studio=True)


if __name__ == "__main__":
    unittest.main()
