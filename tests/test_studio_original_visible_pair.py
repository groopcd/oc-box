from contextlib import contextmanager
from hashlib import sha256
from time import monotonic
import unittest
from unittest.mock import Mock, call

import test_studio_stock_window as fx
from tools.studio_installed_fixture import original_visible_pair as pair
from tools.studio_installed_fixture import stock_window


_SEED = "Synthetic visible fixture title"
_PROMPT = "Synthetic visible prompt"
_REPLY = "Synthetic visible reply"
_SHA = "4" * 64
_SEED_POINT = (105, 28)
_COPY_POINT = (110, 211)
_CROPS = ((745, 103, 152, 38), (104, 176, 180, 22), (102, 206, 20, 20))


def _rgb(width, height, color):
    return bytearray(bytes((color, color, color)) * (width * height))


def _set_pixel(pixels, width, x, y, color):
    index = (x + y * width) * 3
    pixels[index : index + 3] = bytes((color, color, color))


def _capture(rects, *, deadline, pending=False, blank_copy=False, clipped=False):
    assert rects == _CROPS and monotonic() < deadline
    _, _, width, height = rects[0]
    bubble = _rgb(width, height, 255)
    for y in range(1, height - 1):
        for x in range(1, width - 1):
            dx = max(11 - x, x - (width - 12), 0)
            dy = max(11 - y, y - (height - 12), 0)
            if dx * dx + dy * dy < 100:
                _set_pixel(bubble, width, x, y, 250 if pending else 242)
    if clipped:
        _set_pixel(bubble, width, 75, 0, 242)
    for x in range(13, 135, 4):
        _set_pixel(bubble, width, x, 12, 22)
    text = _rgb(180, 22, 255)
    for x in range(1, 180, 4):
        _set_pixel(text, 180, x, 8, 22)
    glyph = _rgb(20, 20, 255)
    if not blank_copy:
        for x in range(4, 12):
            _set_pixel(glyph, 20, x, 4, 128)
        for y in range(4, 13):
            _set_pixel(glyph, 20, 4, y, 128)
        for y in range(4, 7):
            _set_pixel(glyph, 20, 11, y, 128)
        for x in range(4, 7):
            _set_pixel(glyph, 20, x, 12, 128)
        for y in range(7, 16):
            _set_pixel(glyph, 20, 8, y, 128)
            _set_pixel(glyph, 20, 15, y, 128)
        for x in range(8, 16):
            _set_pixel(glyph, 20, x, 7, 128)
            _set_pixel(glyph, 20, x, 15, 128)
    return tuple(map(bytes, (bubble, text, glyph)))


@contextmanager
def _fixture(spec):
    browser, key, _, app, frame = spec
    urls = {
        (fx._MANAGER, key): fx._MANAGER_URL,
        (fx._OTHER_DOCUMENT, key): "about:blank",
        (fx._ORIGINAL, key): fx._ORIGINAL_URL,
    }
    with fx._browser(app, frame, urls) as ax:
        ax.bounds = {fx._IFRAME: (0, 0, 1000, 640), fx._ORIGINAL: (0, 0, 1000, 640)}
        ax.hits = {}
        ax.refs = {}

        def node(
            name, parent, *, tag="div", role="section", css="", rect=None, label=None
        ):
            ref = fx._ref(name)
            ax.refs[name] = ref
            ax.children.setdefault(parent, []).append(ref)
            ax.children[ref] = []
            ax.roles[ref] = role
            ax.markup[ref] = {"tag": tag, **({"class": css} if css else {})}
            if rect is not None:
                ax.bounds[ref] = rect
            if label is not None:
                ax.names[ref] = label
            return ref

        timeline = node("timeline", fx._ORIGINAL, css="relative w-full h-full min-w-0")
        header = node(
            "header", timeline, css="pointer-events-none absolute inset-x-0 top-0 z-30"
        )
        heading = node(
            "heading",
            header,
            tag="h1",
            role="heading",
            css=(
                "session-title-rename w-fit text-[13px] font-[530] leading-4 "
                "tracking-[-0.04px] text-v2-text-text-base"
            ),
            rect=(90, 14, 240, 24),
        )
        ax.hits[_SEED_POINT] = node(
            "title",
            heading,
            tag="button",
            role="push button",
            css="truncate hover:bg-v2-overlay-simple-overlay-hover",
            rect=(94, 15, 230, 22),
            label=_SEED,
        )
        scroll = node(
            "scroll", timeline, css="scroll-view relative min-w-0 w-full h-full"
        )
        viewport = node(
            "viewport",
            scroll,
            css="scroll-view__viewport",
            rect=(0, 40, 1000, 580),
            label="scrollable content",
        )
        content = node("content", viewport)
        rail = node("rail", content, css="absolute inset-y-0")
        node("spacer", content, css="absolute top-0 left-0 w-full")

        def row(name, *, assistant, rect):
            outer = node(name, rail, rect=rect)
            measured = node(name + "_measure", outer)
            box = node(
                name + "_box",
                measured,
                css="min-w-0 w-full max-w-full" + (" pt-4" if assistant else ""),
            )
            turn = node(name + "_turn", box, css="min-w-0 w-full relative")
            lane = node(name + "_lane", turn, css="w-full px-4 md:px-6", rect=rect)
            branch = node(name + "_role", lane)
            return node(name + "_part", branch)

        user = row("user", assistant=False, rect=(80, 100, 840, 48))
        user_body = node("user_body", user)
        user_bubble = node("bubble", user_body, rect=(746, 104, 150, 36))
        user_leaf = node(
            "user_text",
            user_bubble,
            tag="",
            role="text",
            rect=(758, 112, 126, 20),
            label=_PROMPT,
        )
        assistant = row("assistant", assistant=True, rect=(80, 160, 840, 90))
        body = node("assistant_body", assistant, rect=(104, 176, 768, 22))
        markdown = node("markdown", body)
        paragraph = node(
            "paragraph", markdown, tag="p", role="paragraph", rect=(104, 176, 768, 22)
        )
        assistant_leaf = node(
            "assistant_text",
            paragraph,
            tag="",
            role="static",
            rect=(104, 176, 180, 22),
            label=_REPLY,
        )
        copy = node("copy", assistant)
        tooltip = node("tooltip", copy)
        ax.hits[_COPY_POINT] = node(
            "button",
            tooltip,
            tag="button",
            role="push button",
            rect=(102, 206, 20, 20),
            label="Copy response",
        )
        ax.hits.update(
            {
                (758, 122): user_leaf,
                (883, 122): user_bubble,
                (104, 187): assistant_leaf,
                (283, 187): paragraph,
            }
        )
        normal_reply = ax.query.side_effect

        def reply(*args):
            method, current = args[3], args[1]
            if method == "GetAccessibleAtPoint":
                assert current == fx._ORIGINAL and args[-1] == "0"
                ref = ax.hits[tuple(map(int, args[-3:-1]))]
            elif method == "Parent":
                (ref,) = (
                    parent for parent, kids in ax.children.items() if current in kids
                )
            elif method == "GetExtents":
                assert args[4:] == (b"(iiii)", "u", "0")
                return " ".join(map(str, ax.bounds[current])).encode("ascii")
            else:
                return normal_reply(*args)
            return f'"{ref[0]}" "{ref[1]}"'.encode("ascii")

        ax.query.side_effect = reply
        ax.children[fx._FRAME] = [fx._LIST, fx._OTHER_DOCUMENT]
        tab = stock_window._ExistingTab(
            Mock(pid=fx._PID), browser, fx._MANAGER_URL, fx._BUS, monotonic() + 10
        )
        tab.arm_navigation()
        ax.children[fx._FRAME] = [fx._LIST, fx._MANAGER]
        tab.bind_manager()
        ax.query.reset_mock()
        stock_window._Read.name.reset_mock()
        yield ax, tab, urls, node


class VisiblePairTests(unittest.TestCase):
    def observe(self, tab, capture, **changes):
        return pair.observe_visible_pair(
            tab,
            **{
                "native_origin": fx._NATIVE_ORIGIN,
                "root": "sesSeed",
                "owner_tab_sha256": _SHA,
                "seed_title": _SEED,
                "prompt": _PROMPT,
                "reply": _REPLY,
                "seed_point": _SEED_POINT,
                "copy_point": _COPY_POINT,
                "capture": capture,
                "deadline": monotonic() + 10,
                **changes,
            },
        )

    def assert_no_bodies(self, fixture):
        calls = stock_window._Read.name.call_args_list
        self.assertNotIn(call(fixture.refs["user_text"]), calls)
        self.assertNotIn(call(fixture.refs["assistant_text"]), calls)
        self.assertEqual(fx._text_queries(fixture), [])

    def test_proposes_the_exact_review_rectangles_without_reading_bodies(self):
        with _fixture(fx._BROWSERS[0]) as (ax, tab, _, _):
            self.assertEqual(
                pair.plan_visible_pair_crops(
                    tab,
                    native_origin=fx._NATIVE_ORIGIN,
                    root="sesSeed",
                    seed_point=_SEED_POINT,
                    copy_point=_COPY_POINT,
                    deadline=monotonic() + 10,
                ),
                _CROPS,
            )
            self.assert_no_bodies(ax)

    def test_scoped_pair_compares_twice_and_returns_only_digest_fields(self):
        for spec in fx._BROWSERS:
            with self.subTest(browser=spec[0]), _fixture(spec) as (ax, tab, _, add):
                # Another mounted row outside the measured interval is not a
                # hidden-history inference and is never visited for text.
                other = add("outside", ax.refs["rail"], rect=(80, 300, 840, 48))
                capture = Mock(side_effect=_capture)
                self.assertEqual(
                    self.observe(tab, capture),
                    pair.VisiblePair(
                        _SHA,
                        *(
                            sha256(text.encode()).hexdigest()
                            for text in ("sesSeed", _PROMPT, _REPLY)
                        ),
                    ),
                )
                self.assertEqual(capture.call_count, 2)
                self.assertNotIn(call(other), stock_window._Read.name.call_args_list)
                self.assertEqual(fx._text_queries(ax), [])

    def test_association_visibility_and_order_refuse_before_pixels_or_text(self):
        for case in (
            "other session",
            "flattened part",
            "wrong copy",
            "competing row",
            "overlap",
            "clipped body",
            "obstructed body",
            "unknown timeline",
        ):
            spec = fx._BROWSERS[0]
            with self.subTest(case=case), _fixture(spec) as (ax, tab, urls, add):
                nodes = ax.refs
                if case == "other session":
                    urls[(fx._ORIGINAL, spec[1])] = fx._ORIGINAL_URL + "Other"
                elif case == "flattened part":
                    ax.children[nodes["assistant_role"]] = ax.children.pop(
                        nodes["assistant_part"]
                    )
                elif case == "wrong copy":
                    ax.names[nodes["button"]] = "Copy message"
                elif case == "competing row":
                    extra = add("extra", nodes["rail"], rect=(80, 150, 840, 4))
                    ax.children[nodes["rail"]].insert(
                        1, ax.children[nodes["rail"]].pop()
                    )
                    self.assertEqual(ax.children[nodes["rail"]][1], extra)
                elif case == "overlap":
                    add("extra", nodes["rail"], rect=(80, 130, 840, 50))
                elif case == "clipped body":
                    ax.bounds[nodes["viewport"]] = (0, 40, 1000, 185)
                elif case == "obstructed body":
                    ax.hits[(758, 122)] = nodes["user_lane"]
                else:
                    ax.markup[nodes["assistant_box"]]["class"] = (
                        "min-w-0 w-full max-w-full"
                    )
                capture = Mock(side_effect=_capture)
                with self.assertRaises(stock_window.WindowUnverified):
                    self.observe(tab, capture)
                capture.assert_not_called()
                self.assert_no_bodies(ax)

    def test_pending_clipped_or_unpainted_control_is_unavailable_without_bodies(self):
        for failure in ("pending", "blank_copy", "clipped"):
            with (
                self.subTest(failure=failure),
                _fixture(fx._BROWSERS[1]) as (ax, tab, _, _),
            ):

                def capture(rects, *, deadline):
                    return _capture(rects, deadline=deadline, **{failure: True})

                with self.assertRaises(stock_window.WindowUnverified):
                    self.observe(tab, capture)
                self.assert_no_bodies(ax)

    def test_rebound_part_during_capture_is_refused_before_body_read(self):
        with _fixture(fx._BROWSERS[1]) as (ax, tab, _, _):

            def replace(rects, *, deadline):
                ax.children[ax.refs["assistant_part"]].reverse()
                return _capture(rects, deadline=deadline)

            with self.assertRaises(stock_window.WindowUnverified):
                self.observe(tab, replace)
            self.assert_no_bodies(ax)

    def test_same_url_in_replaced_iframe_cannot_reuse_first_pair_sample(self):
        with _fixture(fx._BROWSERS[0]) as (ax, tab, _, add):
            names = stock_window._Read.name
            reply = names.side_effect

            def replace_after_first_pair(node):
                if (
                    node == ax.refs["assistant_text"]
                    and fx._IFRAME in ax.children[fx._HOST]
                ):
                    new = add(
                        "replacement",
                        fx._HOST,
                        tag="iframe",
                        role="internal frame",
                        rect=ax.bounds[fx._IFRAME],
                        label="Original OpenCode",
                    )
                    ax.children[fx._HOST].remove(fx._IFRAME)
                    ax.children[new] = ax.children.pop(fx._IFRAME)
                return reply(node)

            names.side_effect = replace_after_first_pair
            capture = Mock(side_effect=_capture)
            with self.assertRaises(stock_window.WindowUnverified):
                self.observe(tab, capture)
            capture.assert_called_once()

    def test_capture_payload_errors_are_fixed_and_precede_body_reads(self):
        for capture in (
            Mock(return_value=(b"short",) * 3),
            Mock(side_effect=RuntimeError("arbitrary capture adapter data")),
        ):
            with _fixture(fx._BROWSERS[0]) as (ax, tab, _, _):
                with self.assertRaisesRegex(
                    stock_window.WindowUnverified, "^stock-original-.*unverified$"
                ):
                    self.observe(tab, capture)
                self.assert_no_bodies(ax)

    def test_exact_unshown_tail_nodes_are_not_body_or_role_candidates(self):
        for bad_tag in (False, True):
            with (
                self.subTest(bad_tag=bad_tag),
                _fixture(fx._BROWSERS[0]) as (ax, tab, _, add),
            ):
                for parent, tag in (
                    ("user_part", "div"),
                    ("bubble", "span"),
                    ("copy", "span"),
                ):
                    suffix = add(
                        f"{parent}_tail",
                        ax.refs[parent],
                        tag="p" if bad_tag else tag,
                    )
                    ax.states[suffix] = ax.shown
                capture = Mock(side_effect=_capture)
                if bad_tag:
                    with self.assertRaises(stock_window.WindowUnverified):
                        self.observe(tab, capture)
                    capture.assert_not_called()
                    self.assert_no_bodies(ax)
                else:
                    self.assertIsInstance(self.observe(tab, capture), pair.VisiblePair)

    def test_exact_seed_and_bodies_are_required_under_qualified_roles(self):
        for key in ("seed_title", "prompt", "reply"):
            with self.subTest(key=key), _fixture(fx._BROWSERS[0]) as (_, tab, _, _):
                capture = Mock(side_effect=_capture)
                with self.assertRaises(stock_window.WindowUnverified):
                    self.observe(tab, capture, **{key: "Synthetic mismatched text"})
                capture.assert_called_once()
