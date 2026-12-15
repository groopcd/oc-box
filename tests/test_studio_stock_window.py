from base64 import urlsafe_b64encode
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from tools import studio_read_only_observation
from tools.studio_installed_fixture import draft_witness, stock_window


_GENERATION = "a" * 32
_MANAGER_URL = f"http://manager.{_GENERATION}.localhost:8000/studio"
_NATIVE_ORIGIN = f"http://native.{_GENERATION}.localhost:8001"
_SERVER_KEY = (
    urlsafe_b64encode(_NATIVE_ORIGIN.encode("ascii")).decode("ascii").rstrip("=")
)
_ORIGINAL_URL = f"{_NATIVE_ORIGIN}/server/{_SERVER_KEY}/session/sesSeed"
_BUS = (Path("/unused/at-spi/bus"), (1, 2))
_PID = 123


def _ref(node):
    return ":1.2", f"/org/a11y/atspi/accessible/{node}"


_APP = (":1.2", stock_window._ROOT)
_FRAME, _LIST, _TAB = _ref("frame"), _ref("tabs"), _ref("tab")
_OTHER_LIST, _OTHER_TAB = _ref("other_tabs"), _ref("other_tab")
_MANAGER, _OTHER_DOCUMENT = _ref("manager"), _ref("other_document")
_MAIN, _HOST = _ref("main"), _ref("host")
_IFRAME, _ORIGINAL = _ref("iframe"), _ref("original")
_CHAT, _DRAFT = _ref("chat"), _ref("draft")
_OTHER_HOST, _OTHER_IFRAME = _ref("other_host"), _ref("other_iframe")
_CHAT_DRAFT = "Synthetic Chat draft 47"
_ORIGINAL_DRAFT = "Synthetic Original draft 53"
_EDITOR_PARENT, _EDITOR = _ref("editor_parent"), _ref("editor")
_EXTRA_EDITOR = _ref("extra_editor")
_FOREIGN_EDITOR = (":1.3", _EDITOR[1])
_TEXT = "org.a11y.atspi.Text"
_BROWSERS = (
    ("brave", "URI", "DocURL", "Brave", "Studio manager - Brave"),
    ("firefox", "DocURL", "URI", "Firefox", "Studio manager — Firefox"),
)


class StockLaunchTests(unittest.TestCase):
    @contextmanager
    def firefox_files(self):
        with TemporaryDirectory() as work:
            launcher, binary = (
                Path(work) / name for name in ("firefox", "firefox-bin")
            )
            launcher.write_bytes(b"synthetic launcher")
            binary.write_bytes(b"synthetic native ELF")
            expected = tuple(
                (path, sha256(path.read_bytes()).hexdigest())
                for path in (launcher, binary)
            )
            with (
                patch.object(stock_window, "_DEBIAN_FIREFOX_LAUNCH", expected),
                patch.object(stock_window, "_safe_system_file") as safe,
            ):
                yield launcher, binary, safe

    def test_direct_elf_launch_still_needs_no_wrapper(self):
        expected = Path("/opt/example/stock-browser")
        with stock_window._launch_files("brave", str(expected), expected) as launch:
            self.assertEqual(launch, ())

    def test_exact_firefox_pair_pins_both_files(self):
        with self.firefox_files() as (launcher, binary, safe):
            with stock_window._launch_files("firefox", str(launcher), binary) as launch:
                self.assertEqual([path for path, _, _ in launch], [launcher, binary])
                for path, fd, stamp in launch:
                    self.assertEqual(stock_window._file_stamp(os.fstat(fd)), stamp)
                    self.assertEqual(stock_window._file_stamp(path.lstat()), stamp)
            self.assertEqual(safe.call_args_list, [call(launcher), call(binary)])
            for _, fd, _ in launch:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_other_browser_or_substituted_launch_bytes_refuse(self):
        with self.firefox_files() as (launcher, binary, _):
            with self.assertRaisesRegex(
                stock_window.WindowUnverified, "stock-window-admission-unverified"
            ):
                with stock_window._launch_files("brave", str(launcher), binary):
                    self.fail("An unrelated wrapper was admitted")
            launcher.write_bytes(b"substituted launcher")
            with self.assertRaisesRegex(
                stock_window.WindowUnverified, "stock-launch-files-unverified"
            ):
                with stock_window._launch_files("firefox", str(launcher), binary):
                    self.fail("A changed Firefox launcher was admitted")

    def test_wrong_image_pin_or_replaced_launcher_is_not_current(self):
        with self.firefox_files() as (launcher, binary, _):
            with stock_window._launch_files("firefox", str(launcher), binary) as launch:
                process = SimpleNamespace(pid=_PID)
                pending = stock_window._Owned(process, binary, launch[0][1], -1, launch)
                with self.assertRaisesRegex(
                    stock_window.WindowUnverified, "stock-launch-files-changed"
                ):
                    pending.check()
                launched = stock_window._Owned(
                    process, binary, launch[1][1], -1, launch
                )
                other = launcher.with_name("replacement")
                other.write_bytes(launcher.read_bytes())
                other.replace(launcher)
                with self.assertRaisesRegex(
                    stock_window.WindowUnverified, "stock-launch-files-changed"
                ):
                    launched.check()


@contextmanager
def _browser(app_label, frame_label, replies):
    children = {
        (stock_window._REGISTRY, stock_window._ROOT): [_APP],
        _APP: [_FRAME],
        _FRAME: [_LIST, _MANAGER],
        _LIST: [_TAB],
        _OTHER_LIST: [],
        _MANAGER: [_MAIN],
        _MAIN: [_HOST],
        _HOST: [_IFRAME],
        _IFRAME: [_ORIGINAL],
        _CHAT: [_DRAFT],
        _OTHER_HOST: [_IFRAME],
    }
    roles = {
        _APP: "application",
        _FRAME: "frame",
        _LIST: "page tab list",
        _TAB: "page tab",
        _OTHER_LIST: "page tab list",
        _OTHER_TAB: "page tab",
        _MANAGER: "document web",
        _OTHER_DOCUMENT: "document web",
        _MAIN: "landmark",
        _HOST: "section",
        _IFRAME: "internal frame",
        _ORIGINAL: "document web",
        _CHAT: "section",
        _DRAFT: "entry",
        _OTHER_HOST: "section",
        _OTHER_IFRAME: "embedded",
    }
    names = {
        _APP: app_label,
        _FRAME: frame_label,
        _TAB: "Studio manager",
        _OTHER_TAB: "Studio manager",
        _MANAGER: "Studio manager",
        _OTHER_DOCUMENT: "Studio manager",
        _IFRAME: "Original OpenCode",
        _CHAT: "Chat",
        _DRAFT: "Local Chat draft",
    }
    markup = {
        _MAIN: {"tag": "main"},
        _HOST: {"tag": "div", "id": "studio-frame"},
        _IFRAME: {"tag": "iframe"},
        _CHAT: {"tag": "section", "id": "studio-chat"},
        _DRAFT: {"tag": "textarea", "id": "studio-chat-draft"},
        _OTHER_HOST: {"tag": "div", "id": "studio-frame"},
        _OTHER_IFRAME: {"tag": "iframe"},
    }
    peers = {"GetConnectionUnixUser": os.getuid(), "GetConnectionUnixProcessID": _PID}
    shown = sum(
        1 << bit
        for bit in (
            stock_window._ACTIVE,
            stock_window._SELECTED,
            stock_window._SHOWING,
            stock_window._VISIBLE,
        )
    )
    states = {}

    def reply(_operation, ref, _interface, _method, _signature, _arg_type, key):
        return b'"' + replies.get((ref, key), "").encode("ascii") + b'"'

    query = Mock(side_effect=reply)
    with (
        patch.object(stock_window, "_socket_path", return_value=_BUS),
        patch.multiple(
            stock_window._Read,
            _query=query,
            bus_id=Mock(return_value="b" * 32),
            children=Mock(side_effect=children.__getitem__),
            markup=Mock(side_effect=markup.__getitem__),
            name=Mock(side_effect=names.__getitem__),
            peer=Mock(side_effect=lambda method, _name: peers[method]),
            role=Mock(side_effect=roles.__getitem__),
            state=Mock(side_effect=lambda ref: states.get(ref, shown)),
        ),
    ):
        yield SimpleNamespace(
            query=query,
            children=children,
            markup=markup,
            names=names,
            roles=roles,
            states=states,
            shown=shown,
        )


def _url_query(document, key):
    return call(
        "call", document, "org.a11y.atspi.Document", "GetAttributeValue", b"s", "s", key
    )


def _draft_queries(node, expected):
    length = str(len(expected))
    return (
        call("get-property", node, _TEXT, "CharacterCount", b"i"),
        call("call", node, _TEXT, "GetText", b"s", "ii", "0", length),
    )


def _text_queries(ax):
    return [query for query in ax.query.call_args_list if query.args[2] == _TEXT]


@contextmanager
def _original_editor(browser, key, app, frame, *, role="entry"):
    replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
    with _browser(app, frame, replies) as ax:
        ax.children.update(
            {_ORIGINAL: [_EDITOR_PARENT], _EDITOR_PARENT: [_EDITOR], _EDITOR: []}
        )
        ax.roles.update({_EDITOR_PARENT: "section", _EDITOR: role})
        ax.markup[_EDITOR_PARENT] = {"tag": "div"}
        class_literal = studio_read_only_observation._ORIGINAL_EDITOR_CLASS.encode(
            "ascii"
        )
        ax.markup[_EDITOR] = stock_window._markup(
            b'2 "tag" "div" "class" "' + class_literal + b'"'
        )
        ax.states[_EDITOR] = ax.shown | (1 << stock_window._EDITABLE)
        document_reply = ax.query.side_effect
        count, text = _draft_queries(_EDITOR, _ORIGINAL_DRAFT)
        ax.text_replies = {
            count.args: str(len(_ORIGINAL_DRAFT)).encode("ascii"),
            text.args: f'"{_ORIGINAL_DRAFT}"'.encode("ascii"),
        }

        def reply(*args):
            if args[2] == _TEXT:
                return ax.text_replies[args]
            return document_reply(*args)

        ax.query.side_effect = reply
        binding = stock_window._WindowBinding(
            Mock(pid=_PID), browser, _MANAGER_URL, _BUS
        )
        ax.query.reset_mock()
        yield ax, binding


class StockWindowDocumentURLTests(unittest.TestCase):
    def test_exact_key_at_bind_recheck_and_original_iframe(self):
        for browser, key, _, app, frame in _BROWSERS:
            replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
            with self.subTest(browser=browser), _browser(app, frame, replies) as ax:
                binding = stock_window._WindowBinding(
                    Mock(pid=_PID), browser, _MANAGER_URL, _BUS
                )
                manager_queries = [_url_query(_MANAGER, key)] * 2
                self.assertEqual(ax.query.call_args_list, manager_queries)

                ax.query.reset_mock()
                self.assertEqual(
                    studio_read_only_observation.stable_view(
                        stock_window, binding, original_url=_ORIGINAL_URL
                    ),
                    (_MANAGER, _MAIN, _HOST, _IFRAME, _ORIGINAL),
                )
                self.assertEqual(
                    ax.query.call_args_list,
                    (manager_queries + [_url_query(_ORIGINAL, key)] + manager_queries)
                    * 2,
                )

    def test_missing_or_wrong_value_does_not_try_the_other_key(self):
        for browser, key, other_key, app, frame in _BROWSERS:
            for manager_value, original_value in (
                ("", ""),
                (_MANAGER_URL + "/", _ORIGINAL_URL + "OtherRoot"),
            ):
                replies = {
                    (_MANAGER, key): _MANAGER_URL,
                    (_MANAGER, other_key): _MANAGER_URL,
                    (_ORIGINAL, key): original_value,
                    (_ORIGINAL, other_key): _ORIGINAL_URL,
                }
                with (
                    self.subTest(browser=browser, missing=not manager_value),
                    _browser(app, frame, replies) as ax,
                ):
                    child = Mock(pid=_PID)
                    binding = stock_window._WindowBinding(
                        child, browser, _MANAGER_URL, _BUS
                    )
                    query = ax.query
                    query.reset_mock()
                    self.assertIsNone(
                        studio_read_only_observation.stable_view(
                            stock_window, binding, original_url=_ORIGINAL_URL
                        )
                    )
                    self.assertIs(binding._child, child)
                    manager_queries = [_url_query(_MANAGER, key)] * 2
                    self.assertEqual(
                        query.call_args_list,
                        manager_queries
                        + [_url_query(_ORIGINAL, key)]
                        + manager_queries,
                    )

                    replies[(_MANAGER, key)] = manager_value
                    query.reset_mock()
                    with self.assertRaisesRegex(
                        stock_window.WindowUnverified,
                        "^stock-current-document-unverified$",
                    ):
                        binding.recheck()
                    self.assertIsNone(binding._child)
                    self.assertEqual(query.call_args_list, [_url_query(_MANAGER, key)])


class StockExistingTabTests(unittest.TestCase):
    def test_driver_operands_never_reach_window_admission(self):
        executable = Path("/opt/example/stock-browser")

        class BrowserProcess:
            args = [str(executable), "--alternate-profile"]

        with (
            patch.object(stock_window.os, "getuid", return_value=1000),
            patch.object(stock_window.os, "geteuid", return_value=1000),
            patch.object(stock_window.subprocess, "Popen", BrowserProcess),
            patch.object(stock_window, "_launch_files") as pin,
            self.assertRaisesRegex(
                stock_window.WindowUnverified, "admission-unverified"
            ),
        ):
            with stock_window.bind_existing_tab(
                "brave",
                BrowserProcess(),
                executable,
                expected_url=_MANAGER_URL,
                deadline=monotonic() + 10,
            ):
                self.fail("An argument-bearing browser launch was admitted")
        pin.assert_not_called()

    @contextmanager
    def fixture(self, spec, *, blank_url="about:blank"):
        browser, key, _, app, frame = spec
        replies = {(_MANAGER, key): _MANAGER_URL, (_OTHER_DOCUMENT, key): blank_url}
        child = Mock(pid=_PID)

        @contextmanager
        def admitted(name, process, elf, url, *, operand_free):
            self.assertEqual(
                (name, process, elf, url), (browser, child, None, _MANAGER_URL)
            )
            self.assertIs(operand_free, True)
            yield child, _BUS

        with (
            _browser(app, frame, replies) as ax,
            patch.object(stock_window, "_admit_window", side_effect=admitted),
        ):
            ax.children[_FRAME] = [_LIST, _OTHER_DOCUMENT]
            yield (
                ax,
                replies,
                stock_window.bind_existing_tab(
                    browser,
                    child,
                    None,
                    expected_url=_MANAGER_URL,
                    deadline=monotonic() + 10,
                ),
            )

    def test_existing_chrome_is_preserved_and_only_new_manager_document_is_bound(self):
        for spec in _BROWSERS:
            with self.subTest(browser=spec[0]), self.fixture(spec) as (ax, _, tab):
                # The blank page has no reliable title; this also asserts
                # that its title is never read even if one is exposed.
                for ref in (_FRAME, _TAB, _OTHER_DOCUMENT):
                    ax.names.pop(ref)
                with tab as existing:
                    existing.arm_navigation()
                    ax.children[_FRAME] = [_LIST, _MANAGER]
                    ax.names.update({_FRAME: spec[4], _TAB: "Studio manager"})
                    bound = existing.bind_manager()
                    self.assertEqual(bound._anchors.document, _MANAGER)
                    bound.recheck()
                    key = spec[1]
                    self.assertEqual(
                        ax.query.call_args_list,
                        [_url_query(_OTHER_DOCUMENT, key)] * 4
                        + [_url_query(_MANAGER, key)] * 4,
                    )
                with self.assertRaisesRegex(
                    stock_window.WindowUnverified, "binding-closed"
                ):
                    bound.recheck()

    def test_blank_state_must_be_unambiguous_before_arming(self):
        modal = _ref("modal")
        for case in (
            "unknown url",
            "extra hidden tab",
            "unselected tab",
            "shown modal",
        ):
            with (
                self.subTest(case=case),
                self.fixture(
                    _BROWSERS[1],
                    blank_url="about:newtab"
                    if case == "unknown url"
                    else "about:blank",
                ) as (ax, _, tab),
            ):
                if case == "extra hidden tab":
                    ax.children[_LIST].append(_OTHER_TAB)
                    ax.states[_OTHER_TAB] = 0
                elif case == "unselected tab":
                    ax.states[_TAB] = ax.shown & ~(1 << stock_window._SELECTED)
                elif case == "shown modal":
                    ax.children[_FRAME].append(modal)
                    ax.roles[modal] = "dialog"
                with self.assertRaises(stock_window.WindowUnverified), tab:
                    self.fail("An unqualified initial tab was admitted")

    def test_changes_or_uncertain_sequences_refuse_without_retry(self):
        for case in (
            "unarmed",
            "tab replaced",
            "unchanged document",
            "wrong url",
            "late",
        ):
            with (
                self.subTest(case=case),
                self.fixture(_BROWSERS[0]) as (ax, replies, tab),
            ):
                with tab as existing:
                    if case != "unarmed":
                        existing.arm_navigation()
                    ax.children[_FRAME] = [_LIST, _MANAGER]
                    key = _BROWSERS[0][1]
                    if case == "tab replaced":
                        ax.children[_LIST] = [_OTHER_TAB]
                    elif case == "unchanged document":
                        ax.children[_FRAME] = [_LIST, _OTHER_DOCUMENT]
                        ax.names[_OTHER_DOCUMENT] = "Studio manager"
                        replies[(_OTHER_DOCUMENT, key)] = _MANAGER_URL
                    elif case == "wrong url":
                        replies[(_MANAGER, key)] += "#unspent"

                    with (
                        patch.object(
                            stock_window,
                            "monotonic",
                            return_value=monotonic() + (20 if case == "late" else 0),
                        ),
                        self.assertRaises(stock_window.WindowUnverified),
                    ):
                        existing.bind_manager()
                    ax.query.reset_mock()
                    with self.assertRaises(stock_window.WindowUnverified):
                        existing.bind_manager()
                    ax.query.assert_not_called()

    def test_pre_dispatch_recheck_refuses_replaced_blank_document(self):
        spec = _BROWSERS[1]
        with self.fixture(spec) as (ax, replies, tab), tab as existing:
            replies[(_MANAGER, spec[1])] = "about:blank"
            ax.children[_FRAME] = [_LIST, _MANAGER]
            with self.assertRaisesRegex(
                stock_window.WindowUnverified, "binding-changed"
            ):
                existing.arm_navigation()
            with self.assertRaisesRegex(
                stock_window.WindowUnverified, "navigation-unavailable"
            ):
                existing.arm_navigation()


class StockOriginalDraftTests(unittest.TestCase):
    def observe(self, binding, *, url=_ORIGINAL_URL, draft=_ORIGINAL_DRAFT):
        return studio_read_only_observation.stable_view(
            stock_window, binding, original_url=url, draft=draft
        )

    def test_exact_source_signature_reads_only_the_bounded_editor_range(self):
        for (browser, key, _, app, frame), role in zip(
            _BROWSERS, ("text", "entry"), strict=True
        ):
            with (
                self.subTest(browser=browser, synthetic_role=role),
                _original_editor(browser, key, app, frame, role=role) as (ax, binding),
            ):
                path = (_MANAGER, _MAIN, _HOST, _IFRAME, _ORIGINAL)
                self.assertEqual(self.observe(binding, draft=None), path)
                self.assertEqual(_text_queries(ax), [])
                ax.query.reset_mock()
                self.assertEqual(
                    self.observe(binding), (*path, _EDITOR_PARENT, _EDITOR)
                )
                manager = [_url_query(_MANAGER, key)] * 2
                native = [_url_query(_ORIGINAL, key)]
                text = list(_draft_queries(_EDITOR, _ORIGINAL_DRAFT))
                self.assertEqual(
                    ax.query.call_args_list,
                    (manager + native * 2 + text + native + manager) * 2,
                )

    def test_ambiguous_or_unavailable_structure_stops_before_text(self):
        browser, key, _, app, frame = _BROWSERS[1]
        cases = (
            "missing",
            "class",
            "id",
            "tag",
            "role",
            "hidden",
            "non-editable",
            "hidden ancestor",
            "foreign",
            "nested document",
            "nested iframe",
            "duplicate",
            "other textbox",
        )
        for case in cases:
            with (
                self.subTest(case=case),
                _original_editor(browser, key, app, frame) as (ax, binding),
            ):
                if case == "missing":
                    ax.children[_EDITOR_PARENT] = []
                elif case == "class":
                    ax.markup[_EDITOR]["class"] += " extra"
                elif case == "id":
                    ax.markup[_EDITOR]["id"] = "synthetic-other"
                elif case == "tag":
                    ax.markup[_EDITOR]["tag"] = "textarea"
                elif case == "role":
                    ax.roles[_EDITOR] = "section"
                elif case == "hidden":
                    ax.states[_EDITOR] = 1 << stock_window._EDITABLE
                elif case == "non-editable":
                    ax.states[_EDITOR] = ax.shown
                elif case == "hidden ancestor":
                    ax.states[_EDITOR_PARENT] = 0
                elif case == "foreign":
                    ax.children[_EDITOR_PARENT] = [_FOREIGN_EDITOR]
                else:
                    ax.children[_EDITOR_PARENT].append(_EXTRA_EDITOR)
                    ax.children[_EXTRA_EDITOR] = []
                    ax.markup[_EXTRA_EDITOR] = ax.markup[_EDITOR].copy()
                    ax.roles[_EXTRA_EDITOR] = "entry"
                    ax.states[_EXTRA_EDITOR] = 0
                    if case == "nested document":
                        ax.roles[_EXTRA_EDITOR] = "document web"
                    elif case == "nested iframe":
                        ax.roles[_EXTRA_EDITOR] = "panel"
                        ax.markup[_EXTRA_EDITOR] = {"tag": "iframe"}
                    elif case == "other textbox":
                        ax.markup[_EXTRA_EDITOR] = {"tag": "input"}
                self.assertIsNone(self.observe(binding))
                self.assertEqual(_text_queries(ax), [])

    def test_wrong_expected_route_or_draft_stops_before_any_read(self):
        browser, key, _, app, frame = _BROWSERS[0]
        with _original_editor(browser, key, app, frame) as (ax, binding):
            self.assertIsNone(self.observe(binding, draft="Synthetic different draft"))
            self.assertIsNone(
                self.observe(binding, url=_ORIGINAL_URL.replace("a" * 32, "b" * 32))
            )
            self.assertIsNone(
                self.observe(binding, url=_ORIGINAL_URL.replace(_SERVER_KEY, "wrong"))
            )
            self.assertEqual(ax.query.call_args_list, [])

    def test_wrong_count_skips_get_text_and_wrong_text_is_unavailable(self):
        browser, key, _, app, frame = _BROWSERS[1]
        count, text = _draft_queries(_EDITOR, _ORIGINAL_DRAFT)
        with _original_editor(browser, key, app, frame) as (ax, binding):
            ax.text_replies[count.args] = b"4096"
            self.assertIsNone(self.observe(binding))
            self.assertEqual(_text_queries(ax), [count])
            ax.query.reset_mock()
            ax.text_replies[count.args] = str(len(_ORIGINAL_DRAFT)).encode("ascii")
            ax.text_replies[text.args] = b'"Synthetic Original draft 54"'
            self.assertIsNone(self.observe(binding))
            self.assertEqual(_text_queries(ax), [count, text])

    def test_walk_respects_the_depth_and_node_bounds(self):
        browser, key, _, app, frame = _BROWSERS[0]
        for limit, value in (("_DEPTH", 3), ("_TURN_NODES", 6)):
            with (
                self.subTest(limit=limit),
                _original_editor(browser, key, app, frame) as (ax, binding),
                patch.object(stock_window, limit, value),
            ):
                if limit == "_DEPTH":
                    outer, inner = _ref("outer"), _ref("inner")
                    ax.children.update(
                        {_EDITOR_PARENT: [outer], outer: [inner], inner: [_EDITOR]}
                    )
                    ax.roles.update({outer: "section", inner: "section"})
                    ax.markup.update({outer: {"tag": "div"}, inner: {"tag": "div"}})
                self.assertIsNone(self.observe(binding))
                self.assertIn(_url_query(_ORIGINAL, key), ax.query.call_args_list)
                self.assertEqual(_text_queries(ax), [])

    def test_editor_path_and_original_view_are_rechecked_around_text(self):
        browser, key, _, app, frame = _BROWSERS[1]
        for when in ("before text", "during text"):
            with (
                self.subTest(when=when),
                _original_editor(browser, key, app, frame) as (ax, binding),
            ):
                query = ax.query.side_effect
                native = _url_query(_ORIGINAL, key)
                count, text = _draft_queries(_EDITOR, _ORIGINAL_DRAFT)

                def change_path(*args):
                    if (
                        when == "before text"
                        and ax.query.call_args_list.count(native) == 2
                    ):
                        ax.children[_EDITOR_PARENT].clear()
                    elif when == "during text" and args == text.args:
                        ax.children[_MAIN] = [_OTHER_HOST]
                    return query(*args)

                ax.query.side_effect = change_path
                self.assertIsNone(self.observe(binding))
                self.assertEqual(
                    _text_queries(ax), [] if when == "before text" else [count, text]
                )


_DOCK, _INTERMEDIATE, _FORM, _TOOLBAR, _ACTIONS, _ALT, _TIP, _SEND = (
    _ref(node)
    for node in (
        "dock",
        "intermediate",
        "form",
        "toolbar",
        "actions",
        "alt",
        "tip",
        "send",
    )
)
_POINT = (300, 240)
_HIT = call(
    "call",
    _ORIGINAL,
    "org.a11y.atspi.Component",
    "GetAccessibleAtPoint",
    b"(so)",
    "iiu",
    "300",
    "240",
    "0",
)


@contextmanager
def _send_qualification(spec, *, bind=True):
    browser, key, _, app, frame = spec
    replies = {
        (_MANAGER, key): _MANAGER_URL,
        (_OTHER_DOCUMENT, key): "about:blank",
        (_ORIGINAL, key): _ORIGINAL_URL,
    }
    with _browser(app, frame, replies) as ax:
        ax.children.update(
            {
                _FRAME: [_LIST, _OTHER_DOCUMENT],
                _ORIGINAL: [_DOCK],
                _DOCK: [_INTERMEDIATE],
                _INTERMEDIATE: [_FORM],
                _FORM: [_EDITOR, _TOOLBAR],
                _TOOLBAR: [_ACTIONS],
                _ACTIONS: [_ALT, _TIP],
                _TIP: [_SEND],
            }
        )
        ax.roles.update(
            {
                _DOCK: "section",
                _INTERMEDIATE: "panel",
                _FORM: "form",
                _EDITOR: "entry",
                _TOOLBAR: "section",
                _ACTIONS: "section",
                _ALT: "push button",
                _TIP: "panel",
                _SEND: "push button",
            }
        )
        ax.markup.update(
            {
                _DOCK: {
                    "tag": "div",
                    "class": (
                        "w-full shrink-0 flex flex-col justify-center items-center "
                        "pb-3 pointer-events-none"
                    ),
                },
                _INTERMEDIATE: {"tag": "div"},
                _FORM: {
                    "tag": "form",
                    "class": (
                        "group/composer relative w-full overflow-clip rounded-xl "
                        "bg-v2-background-bg-base"
                    ),
                },
                _TOOLBAR: {
                    "tag": "div",
                    "class": "flex h-11 shrink-0 items-center px-2",
                },
                _ACTIONS: {"tag": "div", "class": "flex shrink-0 items-center"},
                _ALT: {
                    "tag": "button",
                    "class": "me-3 gap-1.5 px-1.5 ![font-weight:530]",
                },
                _TIP: {"tag": "div"},
                _SEND: {"tag": "button", "class": "size-7 rounded-md p-[6px]"},
            }
        )
        ax.names[_SEND] = "Send"
        enabled = (1 << stock_window._ENABLED) | (1 << stock_window._SENSITIVE)
        ax.states.update(dict.fromkeys((_ALT, _SEND), ax.shown | enabled))
        ax.hit = _SEND
        ax.parent_overrides = {}
        document_reply = ax.query.side_effect

        def reply(*args):
            if args == _HIT.args:
                ref = ax.hit
            elif args[:1] == ("get-property",) and args[2:] == (
                stock_window._AX,
                "Parent",
                b"(so)",
            ):
                node = args[1]
                ref = ax.parent_overrides.get(node)
                if ref is None:
                    (ref,) = (
                        parent for parent, kids in ax.children.items() if node in kids
                    )
            else:
                return document_reply(*args)
            return f'"{ref[0]}" "{ref[1]}"'.encode("ascii")

        ax.query.side_effect = reply
        tab = stock_window._ExistingTab(
            Mock(pid=_PID), browser, _MANAGER_URL, _BUS, monotonic() + 10
        )
        if bind:
            tab.arm_navigation()
            ax.children[_FRAME] = [_LIST, _MANAGER]
            tab.bind_manager()
        ax.query.reset_mock()
        stock_window._Read.children.reset_mock()
        stock_window._Read.name.reset_mock()
        yield ax, tab, replies


class InstalledDraftContinuityTests(unittest.TestCase):
    _TITLE = "Synthetic original root"

    @contextmanager
    def fixture(self, spec):
        with _send_qualification(spec) as (ax, tab, urls):
            transcript, heading, title, mount, compose = map(
                _ref, ("transcript", "heading", "title", "compose_mount", "compose")
            )
            ax.children.update(
                {
                    _MAIN: [_CHAT, _HOST],
                    _CHAT: [transcript, mount],
                    transcript: [heading],
                    heading: [title],
                    title: [],
                    mount: [compose],
                    compose: [_DRAFT],
                }
            )
            ax.roles.update(
                {
                    transcript: "section",
                    heading: "heading",
                    title: "static",
                    mount: "section",
                    compose: "panel",
                }
            )
            ax.markup.update(
                {
                    transcript: {"tag": "section"},
                    heading: {"tag": "h2", "id": "workspace-studio-transcript-title"},
                    mount: {"tag": "div", "id": "workspace-studio-composer"},
                    compose: {"tag": "div", "class": "compose"},
                    _DRAFT: {"tag": "textarea"},
                    _EDITOR: {
                        "tag": "div",
                        "class": studio_read_only_observation._ORIGINAL_EDITOR_CLASS,
                    },
                }
            )
            ax.names.update({title: self._TITLE, _DRAFT: "Message"})
            for node in (_DRAFT, _EDITOR):
                ax.states[node] = ax.shown | (1 << stock_window._EDITABLE)
            ax.hit = _EDITOR
            drafts = {_DRAFT: _CHAT_DRAFT, _EDITOR: _ORIGINAL_DRAFT}
            query = ax.query.side_effect

            def reply(*args):
                if args[2] != _TEXT:
                    return query(*args)
                text = drafts[args[1]]
                if args[3] == "CharacterCount":
                    return str(len(text)).encode("ascii")
                self.assertEqual(args[3:], ("GetText", b"s", "ii", "0", str(len(text))))
                return f'"{text}"'.encode("ascii")

            ax.query.side_effect = reply
            witness = draft_witness.DraftContinuity(
                tab,
                native_origin=_NATIVE_ORIGIN,
                root="sesSeed",
                seed_title=self._TITLE,
                chat=_CHAT_DRAFT,
                original=_ORIGINAL_DRAFT,
                deadline=monotonic() + 10,
            )

            def show(view):
                ax.states[_HOST] = ax.shown if view == "original" else 0
                ax.states[_CHAT] = ax.shown if view == "chat" else 0
                witness.observe(view, point=_POINT if view == "original" else None)

            yield ax, witness, show, drafts, urls

    def test_separate_drafts_survive_both_switches_on_the_same_native_frame(self):
        for browser in _BROWSERS:
            with (
                self.subTest(browser=browser[0]),
                self.fixture(browser) as (
                    ax,
                    witness,
                    show,
                    _,
                    _,
                ),
            ):
                for view in ("chat", "original", "chat", "original"):
                    show(view)
                self.assertIs(witness.complete(), True)
                reads = [entry.args[1] for entry in _text_queries(ax)]
                self.assertEqual(
                    reads, [_DRAFT] * 4 + [_EDITOR] * 4 + [_DRAFT] * 4 + [_EDITOR] * 4
                )

    def test_transferred_draft_or_changed_native_root_cannot_complete(self):
        for mode in ("transfer", "root"):
            with (
                self.subTest(mode=mode),
                self.fixture(_BROWSERS[0]) as (
                    _,
                    witness,
                    show,
                    drafts,
                    urls,
                ),
            ):
                show("chat")
                show("original")
                if mode == "transfer":
                    drafts[_DRAFT] = _ORIGINAL_DRAFT
                else:
                    show("chat")
                    urls[(_ORIGINAL, "URI")] = _ORIGINAL_URL.replace(
                        "sesSeed", "sesOther"
                    )
                with self.assertRaises(stock_window.WindowUnverified):
                    show("chat" if mode == "transfer" else "original")
                with self.assertRaises(stock_window.WindowUnverified):
                    witness.complete()

    def test_repeat_prompt_must_replace_the_chat_draft_after_both_samples(self):
        with self.fixture(_BROWSERS[0]) as (ax, witness, show, drafts, _):
            expected = "Synthetic reviewed repeat prompt."
            show("chat")
            with self.assertRaises(stock_window.WindowUnverified):
                witness.require_chat_prompt(expected)
            for view in ("original", "chat", "original"):
                show(view)
            self.assertTrue(witness.complete())
            ax.states[_CHAT], ax.states[_HOST] = ax.shown, 0
            with self.assertRaises(stock_window.WindowUnverified):
                witness.require_chat_prompt(expected)
            drafts[_DRAFT] = expected
            witness.require_chat_prompt(expected)
            self.assertEqual(drafts[_EDITOR], _ORIGINAL_DRAFT)


class InstalledManualEnrollmentTests(unittest.TestCase):
    def test_blank_tab_can_settle_once_without_redeeming_the_invitation_in_code(self):
        for spec in _BROWSERS:
            with (
                self.subTest(browser=spec[0]),
                _send_qualification(spec, bind=False) as (
                    ax,
                    tab,
                    _,
                ),
            ):
                tab.arm_navigation()
                self.assertFalse(tab.manager_ready())
                self.assertFalse(tab._spent)
                ax.children[_FRAME] = [_LIST, _MANAGER]
                self.assertTrue(tab.manager_ready())
                self.assertIs(tab.bind_manager(), tab._manager)
                with self.assertRaises(stock_window.WindowUnverified):
                    tab.manager_ready()


class StockOriginalSendQualificationTests(unittest.TestCase):
    def qualify(self, tab, **overrides):
        return tab.qualify_original_send(
            **{
                "native_origin": _NATIVE_ORIGIN,
                "root": "sesSeed",
                "point": _POINT,
                "deadline": monotonic() + 10,
                **overrides,
            }
        )

    def test_exact_native_hit_with_normal_only_sibling_is_read_twice(self):
        for spec in _BROWSERS:
            for flattened in (False, True):
                with (
                    self.subTest(browser=spec[0], flattened=flattened),
                    _send_qualification(spec) as (ax, tab, _),
                ):
                    if flattened:
                        ax.children[_ACTIONS][-1] = _SEND
                        del ax.children[_TIP]
                    target = self.qualify(tab)
                    self.assertEqual(target[1][-1], _SEND)
                    self.assertEqual(ax.query.call_args_list.count(_HIT), 2)
                    self.assertEqual(
                        ax.query.call_args_list.count(_url_query(_ORIGINAL, spec[1])), 4
                    )
                    self.assertEqual(_text_queries(ax), [])
                    self.assertNotIn(
                        call(_EDITOR), stock_window._Read.children.call_args_list
                    )
                    self.assertNotIn(
                        call(_EDITOR), stock_window._Read.name.call_args_list
                    )
                    self.assertNotIn(call(_ALT), stock_window._Read.name.call_args_list)
                    tab.original_send_remains(
                        target,
                        native_origin=_NATIVE_ORIGIN,
                        root="sesSeed",
                        deadline=monotonic() + 10,
                    )

    def test_unbound_tab_invalid_point_and_unbound_sibling_fail_before_reads(self):
        for bind, overrides in (
            (False, {}),
            (True, {"point": (True, 240)}),
            (True, {"native_origin": _NATIVE_ORIGIN.replace("a" * 32, "b" * 32)}),
            (True, {"native_origin": _NATIVE_ORIGIN.replace("8001", "8000")}),
            (True, {"root": "sesSeed?different"}),
            (True, {"deadline": 0}),
        ):
            with (
                self.subTest(bind=bind, overrides=overrides),
                _send_qualification(_BROWSERS[0], bind=bind) as (ax, tab, _),
            ):
                with self.assertRaises(stock_window.WindowUnverified):
                    self.qualify(tab, **overrides)
                ax.query.assert_not_called()

    def test_native_document_must_be_shown_at_the_exact_root_before_hit(self):
        spec = _BROWSERS[1]
        for case in (
            "wrong root",
            "hidden frame",
            "foreign child document",
            "Chat shown",
        ):
            with self.subTest(case=case), _send_qualification(spec) as (ax, tab, urls):
                if case == "wrong root":
                    urls[(_ORIGINAL, spec[1])] = _ORIGINAL_URL + "Other"
                elif case == "hidden frame":
                    ax.states[_IFRAME] = 0
                elif case == "foreign child document":
                    ax.children[_IFRAME] = [(":1.3", _ORIGINAL[1])]
                else:
                    ax.children[_MAIN].append(_CHAT)
                with self.assertRaises(stock_window.WindowUnverified):
                    self.qualify(tab)
                self.assertNotIn(_HIT, ax.query.call_args_list)

    def test_wrong_ancestry_or_unknown_mode_is_unavailable_without_text(self):
        for case in (
            "wrong ready dock",
            "duplicate ready dock",
            "flattened toolbar",
            "wrong form",
            "broken parent edge",
            "miss",
            "foreign hit",
            "null hit",
            "loop",
            "idle",
            "shell",
            "reordered controls",
            "duplicate Send",
            "disabled Send",
            "hidden normal marker",
            "wrong Send label",
        ):
            with (
                self.subTest(case=case),
                _send_qualification(_BROWSERS[0]) as (ax, tab, _),
            ):
                if case == "wrong ready dock":
                    ax.markup[_DOCK]["class"] = (
                        "w-full shrink-0 bg-v2-background-bg-base pb-3"
                    )
                elif case == "duplicate ready dock":
                    duplicate = _ref("duplicate_dock")
                    ax.children[_ORIGINAL].append(duplicate)
                    ax.roles[duplicate] = ax.roles[_DOCK]
                    ax.markup[duplicate] = ax.markup[_DOCK].copy()
                elif case == "flattened toolbar":
                    ax.children[_FORM] = [_EDITOR, _ACTIONS]
                    del ax.children[_TOOLBAR]
                elif case == "wrong form":
                    ax.markup[_FORM]["tag"] = "div"
                elif case == "broken parent edge":
                    ax.parent_overrides[_FORM] = _DOCK
                elif case == "miss":
                    ax.hit = _ALT
                elif case == "foreign hit":
                    ax.hit = (":1.3", _SEND[1])
                elif case == "null hit":
                    ax.hit = (_SEND[0], "/org/a11y/atspi/accessible/null")
                elif case == "loop":
                    ax.parent_overrides[_SEND] = _SEND
                elif case == "idle":
                    ax.children[_ACTIONS].remove(_ALT)
                elif case == "shell":
                    ax.markup[_ALT]["class"] = "me-3 gap-1.5 px-1.5"
                elif case == "reordered controls":
                    ax.children[_ACTIONS].reverse()
                elif case == "duplicate Send":
                    extra = _ref("duplicate_send")
                    ax.children[_ACTIONS].append(extra)
                    ax.roles[extra] = ax.roles[_SEND]
                    ax.markup[extra] = ax.markup[_SEND].copy()
                elif case == "disabled Send":
                    ax.states[_SEND] = ax.shown
                elif case == "hidden normal marker":
                    ax.states[_ALT] = 0
                else:
                    ax.names[_SEND] = "Stop"
                with self.assertRaises(stock_window.WindowUnverified):
                    self.qualify(tab)
                self.assertEqual(_text_queries(ax), [])

    def test_replacement_marker_frame_and_tab_refuse_the_second_sample(self):
        for replaced, reason in (
            ("normal marker", "stock-original-send-binding-changed"),
            ("native iframe", "stock-original-send-binding-changed"),
            ("tab", "stock-tab-unverified"),
        ):
            with (
                self.subTest(replaced=replaced),
                _send_qualification(_BROWSERS[0]) as (ax, tab, _),
            ):
                reply = ax.query.side_effect

                def change(*args):
                    if args == _HIT.args and ax.query.call_args_list.count(_HIT) == 2:
                        if replaced == "tab":
                            ax.children[_LIST].append(_OTHER_TAB)
                        elif replaced == "native iframe":
                            new = _ref("new_frame")
                            ax.children[_HOST] = [new]
                            ax.children[new] = [_ORIGINAL]
                            ax.roles[new] = ax.roles[_IFRAME]
                            ax.markup[new] = ax.markup[_IFRAME].copy()
                            ax.names[new] = ax.names[_IFRAME]
                        else:
                            new = _ref("new_alt")
                            ax.children[_ACTIONS][0] = new
                            ax.roles[new] = ax.roles[_ALT]
                            ax.markup[new] = ax.markup[_ALT].copy()
                            ax.states[new] = ax.states[_ALT]
                    return reply(*args)

                ax.query.side_effect = change
                with self.assertRaisesRegex(
                    stock_window.WindowUnverified, f"^{reason}$"
                ):
                    self.qualify(tab)
                self.assertEqual(_text_queries(ax), [])


_LAUNCH, _ANNOUNCEMENT, _APPROVAL, _PANELS = (
    _ref(node) for node in ("launch", "announcement", "approval", "panels")
)
_PANEL_BUTTONS = tuple(
    _ref(name.lower()) for name in ("Status", "Sessions", "Logs", "Storage")
)
_APPROVAL_MESSAGES = {
    "awaiting-panels": (
        "Manager document verified. Type APPROVE in the launcher terminal, "
        "then select Show approved panels here."
    ),
    "panels-unavailable": (
        "No approved panels are available yet. Check the launcher terminal before trying again."
    ),
    "panels-shown": "Approved workspace reads are available.",
}


@contextmanager
def _approval_browser(browser, key, app, frame, stage):
    with _browser(app, frame, {(_MANAGER, key): _MANAGER_URL}) as ax:
        ax.children.update(
            {
                _MAIN: [_HOST, _LAUNCH, _APPROVAL, _PANELS],
                _LAUNCH: [_ANNOUNCEMENT],
                _ANNOUNCEMENT: [],
                _PANELS: list(_PANEL_BUTTONS),
            }
        )
        ax.roles.update(
            {
                _LAUNCH: "status bar",
                _ANNOUNCEMENT: "static",
                _APPROVAL: "push button",
                _PANELS: "landmark",
                **dict.fromkeys(_PANEL_BUTTONS, "push button"),
            }
        )
        ax.markup.update(
            {
                _LAUNCH: {"tag": "p", "id": "studio-launch"},
                _APPROVAL: {"tag": "button", "id": "studio-approval-check"},
                _PANELS: {"tag": "nav", "id": "studio-approved-panels"},
                **{node: {"tag": "button"} for node in _PANEL_BUTTONS},
            }
        )
        ax.names.update(
            {
                _ANNOUNCEMENT: _APPROVAL_MESSAGES[stage],
                _APPROVAL: "Show approved panels",
                _PANELS: "Approved workspace panels",
                **dict(
                    zip(
                        _PANEL_BUTTONS,
                        ("Status", "Sessions", "Logs", "Storage"),
                        strict=True,
                    )
                ),
            }
        )
        enabled = (1 << stock_window._ENABLED) | (1 << stock_window._SENSITIVE)
        ax.states.update(
            dict.fromkeys((_APPROVAL, *_PANEL_BUTTONS), ax.shown | enabled)
        )
        ax.states[_APPROVAL if stage == "panels-shown" else _PANELS] = 0
        ax.states[_HOST] = 0
        binding = stock_window._WindowBinding(
            Mock(pid=_PID), browser, _MANAGER_URL, _BUS
        )
        ax.query.reset_mock()
        yield ax, binding


class StockReadApprovalGateTests(unittest.TestCase):
    def observe(self, binding, stage):
        return studio_read_only_observation.observe_read_approval_gate(
            stock_window, binding, stage=stage
        )

    def test_requires_the_exact_stage_and_reads_no_unrelated_branch(self):
        for browser, key, _, app, frame in _BROWSERS:
            for stage in _APPROVAL_MESSAGES:
                with (
                    self.subTest(browser=browser, stage=stage),
                    _approval_browser(browser, key, app, frame, stage) as (ax, binding),
                ):
                    # A hidden semantic node can be absent from an AX tree.
                    hidden = _APPROVAL if stage == "panels-shown" else _PANELS
                    ax.children[_MAIN].remove(hidden)
                    self.assertTrue(self.observe(binding, stage))
                    self.assertEqual(
                        ax.query.call_args_list, [_url_query(_MANAGER, key)] * 8
                    )
                    walked = {
                        args[0]
                        for args, _ in stock_window._Read.children.call_args_list
                    }
                    self.assertTrue(
                        walked.isdisjoint({_HOST, _IFRAME, _ORIGINAL, *_PANEL_BUTTONS})
                    )
                    self.assertEqual(_PANELS in walked, stage == "panels-shown")
                    for other in _APPROVAL_MESSAGES.keys() - {stage}:
                        self.assertFalse(self.observe(binding, other))
                    ax.query.reset_mock()
                    self.assertFalse(self.observe(binding, "operator-approved"))
                    self.assertEqual(ax.query.call_args_list, [])

    def test_missing_duplicated_or_premature_gate_nodes_fail_closed(self):
        browser, key, _, app, frame = _BROWSERS[1]
        for stage, required in (
            ("awaiting-panels", _APPROVAL),
            ("panels-unavailable", _APPROVAL),
            ("panels-shown", _PANELS),
        ):
            for failure in (
                "missing",
                "missing announcement",
                "duplicate",
                "other role",
                "flattened control",
                "both shown",
                "partly hidden",
            ):
                with (
                    self.subTest(stage=stage, failure=failure),
                    _approval_browser(browser, key, app, frame, stage) as (ax, binding),
                ):
                    hidden = _PANELS if required == _APPROVAL else _APPROVAL
                    if failure == "missing":
                        ax.children[_MAIN].remove(required)
                    elif failure == "missing announcement":
                        ax.children[_LAUNCH].clear()
                    elif failure in ("duplicate", "other role"):
                        duplicate = _ref("duplicate")
                        ax.children[_MAIN].append(duplicate)
                        ax.markup[duplicate] = ax.markup[required].copy()
                        ax.roles[duplicate] = (
                            ax.roles[required] if failure == "duplicate" else "section"
                        )
                        ax.states[duplicate] = 0
                    elif failure == "flattened control":
                        ax.children[_MAIN].append(_PANEL_BUTTONS[0])
                    else:
                        ax.states[hidden] = (
                            ax.shown
                            if failure == "both shown"
                            else 1 << stock_window._VISIBLE
                        )
                    self.assertFalse(self.observe(binding, stage))
                    if failure == "missing announcement":
                        self.assertTrue(
                            all(entry.args[1] == _LAUNCH for entry in _text_queries(ax))
                        )
                    else:
                        self.assertEqual(_text_queries(ax), [])

    def test_missing_duplicate_reordered_or_disabled_controls_are_unavailable(self):
        browser, key, _, app, frame = _BROWSERS[0]
        for failure in ("missing", "duplicate label", "reordered", "disabled"):
            with (
                self.subTest(failure=failure),
                _approval_browser(browser, key, app, frame, "panels-shown") as (
                    ax,
                    binding,
                ),
            ):
                if failure == "missing":
                    ax.children[_PANELS].pop()
                elif failure == "duplicate label":
                    ax.names[_PANEL_BUTTONS[-1]] = "Logs"
                elif failure == "reordered":
                    ax.children[_PANELS].reverse()
                else:
                    ax.states[_PANEL_BUTTONS[0]] = ax.shown
                self.assertFalse(self.observe(binding, "panels-shown"))

    def test_replaced_announcement_or_extra_tab_during_sample_refuses(self):
        browser, key, _, app, frame = _BROWSERS[1]
        for failure in ("announcement replaced", "duplicate announcement", "extra tab"):
            with (
                self.subTest(failure=failure),
                _approval_browser(browser, key, app, frame, "awaiting-panels") as (
                    ax,
                    binding,
                ),
            ):
                other = _ref("other_announcement")
                ax.roles[other] = ax.roles[_ANNOUNCEMENT]
                ax.names[other] = ax.names[_ANNOUNCEMENT]
                ax.children[other] = []

                def name(node):
                    if node == _ANNOUNCEMENT:
                        if failure == "announcement replaced":
                            ax.children[_LAUNCH] = [other]
                        elif failure == "duplicate announcement":
                            ax.children[_LAUNCH] = [_ANNOUNCEMENT, other]
                        else:
                            ax.children[_LIST] = [_TAB, _OTHER_TAB]
                    return ax.names[node]

                stock_window._Read.name.side_effect = name
                self.assertFalse(self.observe(binding, "awaiting-panels"))
                self.assertEqual(binding._child is None, failure == "extra tab")


class StockWindowObservationTests(unittest.TestCase):
    def test_return_compares_the_full_original_path_after_the_editable_chat_sample(
        self,
    ):
        browser, key, _, app, frame = _BROWSERS[1]
        replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
        with _browser(app, frame, replies) as ax:
            binding = stock_window._WindowBinding(
                Mock(pid=_PID), browser, _MANAGER_URL, _BUS
            )
            initial = studio_read_only_observation.stable_view(
                stock_window, binding, original_url=_ORIGINAL_URL
            )
            self.assertIsNotNone(initial)
            ax.children[_MAIN].append(_CHAT)
            ax.states[_HOST] = 0
            ax.states[_DRAFT] = ax.shown | (1 << stock_window._EDITABLE)
            document_reply = ax.query.side_effect
            draft_queries = {
                (
                    "get-property",
                    _DRAFT,
                    "org.a11y.atspi.Text",
                    "CharacterCount",
                    b"i",
                ): str(len(_CHAT_DRAFT)).encode("ascii"),
                (
                    "call",
                    _DRAFT,
                    "org.a11y.atspi.Text",
                    "GetText",
                    b"s",
                    "ii",
                    "0",
                    str(len(_CHAT_DRAFT)),
                ): f'"{_CHAT_DRAFT}"'.encode("ascii"),
            }

            def read_reply(*args):
                if args[2] == "org.a11y.atspi.Text":
                    return draft_queries[args]
                return document_reply(*args)

            ax.query.side_effect = read_reply
            ax.query.reset_mock()
            self.assertIsNone(
                studio_read_only_observation.stable_view(
                    stock_window, binding, draft="Not a fixture draft"
                )
            )
            self.assertEqual(
                studio_read_only_observation.stable_view(
                    stock_window, binding, draft=_CHAT_DRAFT
                ),
                (_MANAGER, _MAIN, _CHAT, _DRAFT),
            )
            self.assertEqual(
                [
                    query.args
                    for query in ax.query.call_args_list
                    if query.args[2] == "org.a11y.atspi.Text"
                ],
                list(draft_queries) * 2,
            )
            ax.states[_HOST] = ax.shown
            ax.states[_CHAT] = 0
            self.assertEqual(
                studio_read_only_observation.stable_view(
                    stock_window, binding, original_url=_ORIGINAL_URL
                ),
                initial,
            )

            # The iframe and native document still answer at the same refs and
            # URL. A different first-party host is not the original path.
            ax.children[_MAIN] = [_OTHER_HOST, _CHAT]
            returned = studio_read_only_observation.stable_view(
                stock_window, binding, original_url=_ORIGINAL_URL
            )
            self.assertEqual(
                returned, (_MANAGER, _MAIN, _OTHER_HOST, _IFRAME, _ORIGINAL)
            )
            self.assertNotEqual(returned, initial)

    def test_original_view_refuses_ambiguous_branches_before_reading_native_url(self):
        browser, key, _, app, frame = _BROWSERS[0]
        replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
        for parent, extra in (
            (_MAIN, _OTHER_IFRAME),
            (_MAIN, _CHAT),
            (_HOST, _OTHER_IFRAME),
            (_IFRAME, _OTHER_DOCUMENT),
        ):
            with self.subTest(extra=extra), _browser(app, frame, replies) as ax:
                binding = stock_window._WindowBinding(
                    Mock(pid=_PID), browser, _MANAGER_URL, _BUS
                )
                ax.children[parent].append(extra)
                self.assertIsNone(
                    studio_read_only_observation.stable_view(
                        stock_window, binding, original_url=_ORIGINAL_URL
                    )
                )
                self.assertNotIn(_url_query(_ORIGINAL, key), ax.query.call_args_list)

    def test_original_view_refuses_host_replacement_between_samples(self):
        browser, key, _, app, frame = _BROWSERS[0]
        replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
        with _browser(app, frame, replies) as ax:
            child = Mock(pid=_PID)
            binding = stock_window._WindowBinding(child, browser, _MANAGER_URL, _BUS)
            document_reply = ax.query.side_effect

            def replace_host_after_lookup(*args):
                if args[1] == _ORIGINAL:
                    ax.children[_MAIN] = [_OTHER_HOST]
                return document_reply(*args)

            ax.query.side_effect = replace_host_after_lookup
            self.assertIsNone(
                studio_read_only_observation.stable_view(
                    stock_window, binding, original_url=_ORIGINAL_URL
                )
            )
            self.assertEqual(
                ax.query.call_args_list.count(_url_query(_ORIGINAL, key)), 2
            )
            self.assertIs(binding._child, child)

    def test_original_view_refuses_extra_tab_or_ambiguous_list_at_either_boundary(self):
        browser, key, _, app, frame = _BROWSERS[1]
        replies = {(_MANAGER, key): _MANAGER_URL, (_ORIGINAL, key): _ORIGINAL_URL}
        for parent, extra in ((_LIST, _OTHER_TAB), (_FRAME, _OTHER_LIST)):
            for during_read in (False, True):
                with (
                    self.subTest(extra=extra, during_read=during_read),
                    _browser(app, frame, replies) as ax,
                ):
                    binding = stock_window._WindowBinding(
                        Mock(pid=_PID), browser, _MANAGER_URL, _BUS
                    )
                    ax.states[extra] = 0  # Hidden extra chrome still counts.
                    reply = ax.query.side_effect

                    def add_extra(*args):
                        if args[1] == _ORIGINAL:
                            ax.children[parent].append(extra)
                        return reply(*args)

                    if during_read:
                        ax.query.side_effect = add_extra
                    else:
                        ax.children[parent].append(extra)
                    self.assertIsNone(
                        studio_read_only_observation.stable_view(
                            stock_window, binding, original_url=_ORIGINAL_URL
                        )
                    )
                    self.assertEqual(
                        ax.query.call_args_list.count(_url_query(_ORIGINAL, key)),
                        int(during_read),
                    )
                    self.assertIsNone(binding._child)

    def test_original_view_refuses_document_replacement_or_lost_selection(self):
        browser, key, _, app, frame = _BROWSERS[1]
        replies = {
            (_MANAGER, key): _MANAGER_URL,
            (_OTHER_DOCUMENT, key): _MANAGER_URL,
            (_ORIGINAL, key): _ORIGINAL_URL,
        }
        for ref, lost_bit in (
            (_FRAME, stock_window._ACTIVE),
            (_TAB, stock_window._SELECTED),
            (_MANAGER, None),
        ):
            with self.subTest(ref=ref), _browser(app, frame, replies) as ax:
                binding = stock_window._WindowBinding(
                    Mock(pid=_PID), browser, _MANAGER_URL, _BUS
                )
                reply = ax.query.side_effect

                def change_anchor(*args):
                    if args[1] == _ORIGINAL:
                        if lost_bit is None:
                            # The old document still answers, but chrome now
                            # reports a different document with the same URL.
                            ax.children[_FRAME] = [_LIST, _OTHER_DOCUMENT]
                        else:
                            ax.states[ref] = ax.shown & ~(1 << lost_bit)
                    return reply(*args)

                ax.query.side_effect = change_anchor
                self.assertIsNone(
                    studio_read_only_observation.stable_view(
                        stock_window, binding, original_url=_ORIGINAL_URL
                    )
                )
                self.assertEqual(
                    ax.query.call_args_list.count(_url_query(_ORIGINAL, key)), 1
                )
                self.assertIsNone(binding._child)

    def test_send_target_and_rendered_turn_refuse_extra_tab_during_second_read(self):
        browser, key, _, app, frame = _BROWSERS[0]
        replies = {(_MANAGER, key): _MANAGER_URL}
        for reader, sample in (
            ("_chat_send_path", (_MAIN,)),
            ("_rendered_turn", ((_MAIN,), ("1" * 64, "2" * 64))),
        ):
            with self.subTest(reader=reader), _browser(app, frame, replies) as ax:
                binding = stock_window._WindowBinding(
                    Mock(pid=_PID), browser, _MANAGER_URL, _BUS
                )

                def observe(*_):
                    if content.call_count == 2:
                        ax.children[_LIST].append(_OTHER_TAB)
                    return sample

                with (
                    patch.object(stock_window, reader, side_effect=observe) as content,
                    self.assertRaisesRegex(
                        stock_window.WindowUnverified, "^stock-tab-unverified$"
                    ),
                ):
                    if reader == "_chat_send_path":
                        binding.acquire_send_control()
                    else:
                        binding.observe_rendered_turn(
                            "chat",
                            owner_tab_sha256="3" * 64,
                            root="sesSeed",
                            seed_title="Synthetic seed",
                            prompt_index=0,
                            prompt="Synthetic prompt",
                            reply="Synthetic reply",
                        )
                self.assertEqual(content.call_count, 2)
                self.assertIsNone(binding._child)
