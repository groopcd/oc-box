"""Shape bounded untrusted bytes before a consented host file open."""

import re
import unicodedata
from bisect import bisect_left
from html import escape, unescape
from html.parser import HTMLParser
from types import MappingProxyType
from urllib.parse import urlsplit

if __package__:
    from . import file_preview_png
else:
    import file_preview_png


MIME_TYPES = MappingProxyType(
    {
        "png": frozenset({"image/png"}),
        "txt": frozenset({"text/plain"}),
        # shared-mime-info lists text/x-markdown as a text/markdown alias.
        "md": frozenset({"text/markdown", "text/x-markdown", "text/plain"}),
        "html": frozenset({"text/html"}),
    }
)
MAX_PNG_BYTES = file_preview_png.MAX_CANONICAL
MAX_TEXT_BYTES = 256 * 1024
# Escaping an ampersand expands it fivefold. Leave room for the fixed shell.
MAX_HTML_OUTPUT_BYTES = 6 * MAX_TEXT_BYTES
MAX_MD_OUTPUT_BYTES = 6 * MAX_TEXT_BYTES
_MAX_HTML_DEPTH = 64
_CONTROL_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})
_DESKTOP_ENTRY = re.compile(r"\[\s*(?:kde\s+)?desktop\s+entry\s*\]", re.IGNORECASE)
_MD_BACKSLASH_ESCAPE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")
_MD_SAFE_FRAGMENT = re.compile(r"#[A-Za-z0-9._~-]*")
_MD_CONTAINER_LEAD = re.compile(r"^[ \t]*(?:(?:>|[-*+]|\d{1,9}[.)])[ \t]*)*")
_MD_LINE = re.compile(r"([^\r\n]*)(?:\r\n?|\n|\Z)")
_MD_QUOTES = re.compile(r"(?:[ \t]*>)*[ \t]*")
_MD_FENCE = re.compile(r"(`{3,})[^`]*\Z|(~{3,})")
_MD_HEADING = re.compile(r"#{1,6}(?:[ \t]|\Z)")
_MD_RULE = re.compile(r"(?:[-*_=][ \t]*)+\Z")
_MD_LIST_ITEM = re.compile(r"(?:[-*+]|\d{1,9}[.)])(?:[ \t]|\Z)")
_MD_TABLE_DELIMITER = re.compile(r"[ \t]*:?-+:?[ \t]*\Z")
_MD_THEMATIC_BREAK = re.compile(r"([-*_])[ \t]*(?:\1[ \t]*){2,}\Z")
_MD_CELL_PIPE = re.compile(r"(?<!\\)\|")
_MAX_MD_PASSES = 8
_MAX_MD_PAREN_DEPTH = 32

_HTML_BEGIN = (
    '<!doctype html>\n<html><head><meta charset="utf-8">\n'
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; base-uri 'none'; form-action 'none'\">\n"
    "<title>Workspace file</title></head><body>\n"
)
_HTML_END = "\n</body></html>\n"
_STRUCTURAL_TAGS = frozenset(
    """
    article section main header footer aside nav div span
    h1 h2 h3 h4 h5 h6 p blockquote pre code kbd samp
    strong em b i u s small sub sup mark
    ol ul li dl dt dd figure figcaption
    table caption thead tbody tfoot tr th td
    """.split()
)
_VOID_TAGS = frozenset({"br", "hr"})
_DISCARD_CONTENT = frozenset(
    """
    head title script style iframe object template svg math textarea
    xmp plaintext noembed noframes noscript
    """.split()
)


class InvalidFormat(ValueError):
    """Fixed refusal messages that never contain source bytes or markup."""


def _check_controls(text):
    if any(
        char not in "\t\r\n" and unicodedata.category(char) in _CONTROL_CATEGORIES
        for char in text
    ):
        raise InvalidFormat("File contains disallowed Unicode controls")


def _check_text_header(text, *, script_allowed=False):
    """Refuse executable headers; return whether an allowed script line leads."""
    # Blank lines and comments must not conceal a desktop-entry group header.
    script = False
    for line in text.splitlines():
        first = line.lstrip()
        shebang = first.startswith("#!")
        if (
            (shebang and not script_allowed)
            or first.startswith("%!PS")
            or _DESKTOP_ENTRY.match(first)
        ):
            raise InvalidFormat("File has an executable or desktop-entry header")
        script = script or shebang
        if first and not first.startswith("#"):
            break
    return script


class _StaticHTML(HTMLParser):
    """Project parser events onto a fixed vocabulary, never copying source tags."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._output = bytearray(_HTML_BEGIN, "utf-8")
        self._open_tags = []
        self._discard_tag = None
        self._discard_depth = 0

    def _emit(self, markup):
        data = markup.encode("utf-8")
        if len(self._output) + len(data) > MAX_HTML_OUTPUT_BYTES:
            raise InvalidFormat("Static HTML exceeds the output byte limit")
        self._output.extend(data)

    def handle_starttag(self, tag, attrs):
        if self._discard_tag is not None:
            if tag == self._discard_tag:
                self._discard_depth += 1
        elif tag in _DISCARD_CONTENT:
            self._discard_tag = tag
            self._discard_depth = 1
        elif tag in _STRUCTURAL_TAGS:
            if len(self._open_tags) >= _MAX_HTML_DEPTH:
                raise InvalidFormat("Static HTML exceeds the nesting limit")
            self._open_tags.append(tag)
            self._emit(f"<{tag}>")
        elif tag in _VOID_TAGS:
            self._emit(f"<{tag}>")
        # All other tags are unwrapped: a link can leave text, but not a link.

    def handle_endtag(self, tag):
        if self._discard_tag is not None:
            if tag == self._discard_tag:
                self._discard_depth -= 1
                if not self._discard_depth:
                    self._discard_tag = None
        elif tag in self._open_tags:
            while self._open_tags:
                closing = self._open_tags.pop()
                self._emit(f"</{closing}>")
                if closing == tag:
                    break

    def handle_startendtag(self, tag, attrs):
        if self._discard_tag is None and (tag in _STRUCTURAL_TAGS or tag in _VOID_TAGS):
            self.handle_starttag(tag, attrs)
            self.handle_endtag(tag)

    def handle_data(self, data):
        if self._discard_tag is None:
            # Character references can introduce controls absent in the source.
            _check_controls(data)
            self._emit(escape(data, quote=False))

    def result(self):
        while self._open_tags:
            self._emit(f"</{self._open_tags.pop()}>")
        self._emit(_HTML_END)
        return bytes(self._output)


def _safe_markdown_url(raw: str) -> str | None:
    """Allow only safe intra-document fragments and clean http(s) URLs."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    if candidate.startswith("<") and candidate.endswith(">") and len(candidate) >= 2:
        candidate = candidate[1:-1].strip()
    if not candidate:
        return None
    decoded = candidate
    for _ in range(3):
        next_val = unescape(decoded)
        if next_val == decoded:
            break
        decoded = next_val
    decoded = _MD_BACKSLASH_ESCAPE.sub(r"\1", decoded).strip()
    if (
        not decoded
        or "\\" in decoded
        or "<" in decoded
        or ">" in decoded
        or '"' in decoded
        or "'" in decoded
        or any(
            ch.isspace()
            or ord(ch) < 0x20
            or ord(ch) == 0x7F
            or unicodedata.category(ch) in _CONTROL_CATEGORIES
            for ch in decoded
        )
    ):
        return None
    if _MD_SAFE_FRAGMENT.fullmatch(decoded):
        return decoded
    parsed = urlsplit(decoded)
    if (
        parsed.scheme.lower() in ("http", "https")
        and parsed.netloc
        and not any(ch in parsed.netloc for ch in ("\\", "<", ">", '"', "'"))
        and decoded.lower().startswith(("http://", "https://"))
    ):
        return decoded
    return None


def _skip_md_ws(text: str, cursor: int, length: int) -> int:
    """Advance over Markdown horizontal whitespace and at most one line break."""
    while cursor < length and text[cursor] in " \t":
        cursor += 1
    if cursor < length and text[cursor] in "\r\n":
        if text[cursor : cursor + 2] == "\r\n":
            cursor += 2
        else:
            cursor += 1
        while cursor < length and text[cursor] in " \t":
            cursor += 1
    return cursor


def _parse_md_title(
    text: str, cursor: int, length: int, no_quote_eof: dict[str, int]
) -> int | None:
    """Parse a CommonMark link title ('...', "...", or (...)) in amortized O(1)."""
    if cursor >= length:
        return None
    opener = text[cursor]
    if opener in ('"', "'"):
        fail_at = no_quote_eof[opener]
        if fail_at != -1 and cursor >= fail_at:
            return None
        pos = cursor + 1
        while pos < length:
            ch = text[pos]
            if ch == "\\" and pos + 1 < length:
                pos += 2
                continue
            if ch == opener:
                return pos + 1
            if ch in "\r\n":
                pos = pos + 2 if text[pos : pos + 2] == "\r\n" else pos + 1
                while pos < length and text[pos] in " \t":
                    pos += 1
                if pos < length and text[pos] in "\r\n":
                    return None
                continue
            pos += 1
        if fail_at == -1 or cursor + 1 < fail_at:
            no_quote_eof[opener] = cursor + 1
        return None
    if opener == "(":
        pos = cursor + 1
        while pos < length:
            ch = text[pos]
            if ch == "\\" and pos + 1 < length:
                pos += 2
                continue
            if ch == ")":
                return pos + 1
            if ch == "(":
                return None
            if ch in "\r\n":
                pos = pos + 2 if text[pos : pos + 2] == "\r\n" else pos + 1
                while pos < length and text[pos] in " \t":
                    pos += 1
                if pos < length and text[pos] in "\r\n":
                    return None
                continue
            pos += 1
    return None


def _parse_ref_tail(text: str, start: int, end: int) -> tuple[str, bool] | None:
    """Parse the destination and optional same-line title in text[start:end] in O(1) slice cost."""
    cursor = start
    while cursor < end and text[cursor] in " \t":
        cursor += 1
    if cursor >= end:
        return None
    if text[cursor] == "<":
        gt = cursor + 1
        while gt < end:
            ch = text[gt]
            if ch == "\\" and gt + 1 < end:
                gt += 2
                continue
            if ch == ">":
                break
            if ch in "<\r\n":
                return ("", False)
            gt += 1
        if gt >= end or text[gt] != ">":
            return ("", False)
        dest = text[cursor : gt + 1]
        cursor = gt + 1
    else:
        dest_start = cursor
        while (
            cursor < end
            and text[cursor] not in " \t\r\n"
            and ord(text[cursor]) >= 0x20
            and ord(text[cursor]) != 0x7F
        ):
            cursor += 1
        dest = text[dest_start:cursor]
    after_dest = cursor
    while cursor < end and text[cursor] in " \t":
        cursor += 1
    if cursor >= end:
        return (dest, True)
    if cursor == after_dest:
        return (dest, False)
    title_end = _parse_md_title(text, cursor, end, {'"': -1, "'": -1})
    if title_end is None:
        return (dest, False)
    while title_end < end and text[title_end] in " \t":
        title_end += 1
    return (dest, title_end == end)


def _find_line_end(text: str, start: int, length: int) -> int:
    nl = text.find("\n", start)
    cr = text.find("\r", start)
    if nl == -1:
        return length if cr == -1 else cr
    if cr == -1:
        return nl
    return nl if nl < cr else cr


def _sanitize_markdown_references(text: str) -> str:
    """Neutralize all CommonMark reference link definitions in strictly O(N) time."""
    if "]:" not in text:
        return text
    output = []
    index = 0
    length = len(text)
    line_end = -1
    while index < length:
        ch = text[index]
        if ch == "\\" and index + 1 < length:
            output.append(text[index : index + 2])
            index += 2
            continue
        if ch == "]" and index + 1 < length and text[index + 1] == ":":
            if line_end < index + 2:
                line_end = _find_line_end(text, index + 2, length)
            parsed = _parse_ref_tail(text, index + 2, line_end)
            if parsed is not None:
                dest, valid_tail = parsed
                safe = _safe_markdown_url(dest)
                if safe is not None and valid_tail:
                    output.append(f"]: {safe}")
                    index = line_end
                    continue
                if safe is None:
                    output.append("]\\:")
                    index = line_end
                    continue
                output.append("]\\:")
                index += 2
                continue
            if line_end < length:
                eol_end = (
                    line_end + 2
                    if text[line_end : line_end + 2] == "\r\n"
                    else line_end + 1
                )
                next_end = _find_line_end(text, eol_end, length)
                next_lead = _MD_CONTAINER_LEAD.match(text, eol_end, next_end)
                next_start = next_lead.end() if next_lead else eol_end
                parsed = _parse_ref_tail(text, next_start, next_end)
                if parsed is not None:
                    dest, valid_tail = parsed
                    safe = _safe_markdown_url(dest)
                    if safe is not None and valid_tail:
                        output.append(f"]: {safe}")
                        index = next_end
                        line_end = next_end
                        continue
                    if safe is None:
                        output.append("]\\:" + text[line_end:eol_end])
                        index = next_end
                        line_end = next_end
                        continue
            output.append("]\\:")
            index += 2
            continue
        output.append(ch)
        index += 1
    return "".join(output)


def _parse_inline_link(
    text: str, open_idx: int, no_quote_eof: dict[str, int]
) -> tuple[str, int] | None:
    """Parse CommonMark '( [ws] dest [ws title] [ws] )' in O(N) total across a pass."""
    length = len(text)
    cursor = _skip_md_ws(text, open_idx + 1, length)
    if cursor >= length:
        return None
    if text[cursor] == ")":
        return ("", cursor)
    if text[cursor] == "<":
        gt = cursor + 1
        while gt < length:
            ch = text[gt]
            if ch == "\\" and gt + 1 < length:
                gt += 2
                continue
            if ch == ">":
                break
            if ch in "<\r\n":
                return None
            gt += 1
        if gt >= length or text[gt] != ">":
            return None
        raw_dest = text[cursor : gt + 1]
        cursor = gt + 1
    else:
        start = cursor
        depth = 0
        while cursor < length:
            ch = text[cursor]
            if ch == "\\" and cursor + 1 < length:
                cursor += 2
                continue
            if ch in " \t\r\n" or ord(ch) < 0x20 or ord(ch) == 0x7F:
                break
            if ch == "(":
                depth += 1
                if depth > _MAX_MD_PAREN_DEPTH:
                    return None
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            cursor += 1
        if depth != 0:
            return None
        raw_dest = text[start:cursor]
    after_dest = cursor
    cursor = _skip_md_ws(text, cursor, length)
    if cursor >= length:
        return None
    if text[cursor] == ")":
        return (raw_dest, cursor)
    if cursor == after_dest:
        return None
    title_end = _parse_md_title(text, cursor, length, no_quote_eof)
    if title_end is None:
        return None
    cursor = _skip_md_ws(text, title_end, length)
    if cursor < length and text[cursor] == ")":
        return (raw_dest, cursor)
    return None


def _index_backtick_runs(text: str) -> dict[int, list[tuple[int, int]]]:
    """Index all backtick runs by length in a single O(N) pass."""
    runs: dict[int, list[tuple[int, int]]] = {}
    pos = 0
    length = len(text)
    while pos < length:
        pos = text.find("`", pos)
        if pos == -1:
            break
        end = pos + 1
        while end < length and text[end] == "`":
            end += 1
        runs.setdefault(end - pos, []).append((pos, end))
        pos = end
    return runs


def _markdown_cells(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Offsets bounding each cell of a table row, split as GFM does."""
    while start < end and text[start] in " \t":
        start += 1
    while end > start and text[end - 1] in " \t":
        end -= 1
    pipes = [pipe.start() for pipe in _MD_CELL_PIPE.finditer(text, start, end)]
    edges = [start - 1, *pipes, end]
    if pipes and pipes[0] == start:
        del edges[0]
    if pipes and pipes[-1] == end - 1 and len(edges) > 2:
        del edges[-1]
    return list(zip(edges, edges[1:]))


def _link_cell_edges(text: str, start: int, end: int, columns: int) -> list[int]:
    """Pipes around the rendered cells that could hold a link of their own."""
    edges = []
    for left, right in _markdown_cells(text, start, end)[:columns]:
        opening = text.find("[", left + 1, right)
        if opening != -1 and text.find("](", opening, right) != -1:
            edges.extend(at for at in (left, right) if text[at : at + 1] == "|")
    return edges


def _markdown_blocks(text: str) -> tuple[list[int], dict[int, int]]:
    """Offsets no code span may cross, and backtick fences as start to end."""
    breaks: list[int] = []
    fences: dict[int, int] = {}
    fence = None  # (marker, length, quote depth, start, list item column)
    previous = None  # (start, end, depth) of the preceding paragraph or table line
    table = None  # (columns, quote depth, indented)
    for line in _MD_LINE.finditer(text):
        start, end = line.span(1)
        quotes = _MD_QUOTES.match(text, start, end)
        body = text[quotes.end() : end]
        depth = quotes[0].count(">")
        indent = len(quotes[0]) - len(quotes[0].rstrip(" \t"))
        if fence is not None and depth >= fence[2] and (not body or indent >= fence[4]):
            closer = body.rstrip(" \t")
            if (
                depth == fence[2]
                and indent <= fence[4] + 3 + bool(depth)
                and len(closer) >= fence[1]
                and closer == fence[0] * len(closer)
            ):
                if fence[0] == "`":
                    fences[fence[3]] = quotes.end() + len(closer)
                fence = None
            breaks.append(end)
            previous = None
            continue
        fence = None
        lead = start + _MD_CONTAINER_LEAD.match(text[start:end]).end()
        content = text[lead:end]
        item = _MD_LIST_ITEM.match(body)
        at = lead if item else quotes.end()
        opener = _MD_FENCE.match(text, at, end)
        if opener and indent <= 3 + bool(depth):
            marks = opener[1] or opener[2]
            fence = (marks[0], len(marks), depth, at, at - quotes.end())
        rule = _MD_RULE.match(body)
        # A line that starts its own block ends the paragraph before it.
        if previous and (
            not body
            or opener
            or rule
            or depth > previous[2]
            or _MD_HEADING.match(body)
            or item
        ):
            breaks.append(previous[1])
        if table and (
            not body
            or depth != table[1]
            or (table[2] and indent < 4)
            # Indented this far, a marker is still part of a row.
            or (indent < 4 or table[2])
            and (
                opener
                or item
                or _MD_THEMATIC_BREAK.match(body)
                or _MD_HEADING.match(body)
            )
        ):
            table = None
        if table:
            breaks.extend(_link_cell_edges(text, at, end, table[0]))
        elif previous and "|" in body:
            cells = _markdown_cells(text, quotes.end(), end)
            if all(
                _MD_TABLE_DELIMITER.match(text, left + 1, right)
                for left, right in cells
            ) and len(cells) == len(_markdown_cells(text, previous[0], previous[1])):
                table = (len(cells), depth, indent >= 4)
                breaks.extend(_link_cell_edges(text, *previous[:2], len(cells)))
        if not body or opener or rule or table or _MD_HEADING.match(content):
            breaks.append(end)
            previous = None if not table else (at, end, depth)
        else:
            previous = (at, end, depth)
    breaks.sort()
    return breaks, fences


def _sanitize_markdown_links(text: str) -> str:
    """Neutralize all Markdown images and unsafe links outside code."""
    spans: dict[int, int] = {}
    output = _rewrite_markdown_links(text, spans, None)
    if not spans:
        return output
    # Renderers pair backticks within one block only. Narrow the whole-text
    # pairing to that, so this never skips anything the pairing did not.
    breaks, fences = _markdown_blocks(text)
    code = {
        start: end
        for start, end in spans.items()
        if fences.get(start) == end
        or bisect_left(breaks, start) == bisect_left(breaks, end)
    }
    if len(code) == len(spans):
        return output
    return _rewrite_markdown_links(text, None, code)


def _rewrite_markdown_links(
    text: str, spans: dict[int, int] | None, code: dict[int, int] | None
) -> str:
    """One strictly-O(N) pass that records code spans, or copies only those given."""
    if "![" not in text and "](" not in text:
        return text
    no_quote_eof = {'"': -1, "'": -1}
    bt_runs = _index_backtick_runs(text) if code is None and "`" in text else {}
    bt_cursor: dict[int, int] = {}
    tokens: list[str] = []
    markers: list[tuple[int, bool]] = []
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch == "\\" and index + 1 < length:
            tokens.append(text[index : index + 2])
            index += 2
            continue
        if ch == "`":
            run_end = index + 1
            while run_end < length and text[run_end] == "`":
                run_end += 1
            ticks = run_end - index
            positions = bt_runs.get(ticks, ())
            cur = bt_cursor.get(ticks, 0)
            while cur < len(positions) and positions[cur][0] < run_end:
                cur += 1
            bt_cursor[ticks] = cur
            close_end = None
            if code is not None:
                close_end = code.get(index)
            elif cur < len(positions):
                close_end = positions[cur][1]
                bt_cursor[ticks] = cur + 1
                spans[index] = close_end
            if close_end is not None:
                tokens.append(text[index:close_end])
                index = close_end
            else:
                tokens.append(text[index:run_end])
                index = run_end
            continue
        if ch == "!" and index + 1 < length and text[index + 1] == "[":
            markers.append((len(tokens), True))
            tokens.append("!\\[")
            index += 2
            continue
        if ch == "[":
            markers.append((len(tokens), False))
            tokens.append("[")
            index += 1
            continue
        if ch == "]":
            if markers:
                open_idx, is_image = markers.pop()
                if index + 1 < length and text[index + 1] == "(":
                    parsed = _parse_inline_link(text, index + 1, no_quote_eof)
                    if parsed is not None:
                        raw_dest, end = parsed
                        if is_image:
                            # Drop image URL completely; opener is already '!\\['.
                            tokens.append("]")
                        else:
                            safe = _safe_markdown_url(raw_dest)
                            if safe is not None:
                                tokens.append(f"]({safe})")
                            else:
                                # Unwrap in O(1) without re-copying inner tokens.
                                tokens[open_idx] = ""
                        index = end + 1
                        continue
                    # Fail closed: neutralize any '](' after '[...]' that cannot be
                    # parsed as an allowlisted inline link.
                    tokens.append("]\\(")
                    index += 2
                    continue
                tokens.append("]")
                index += 1
                continue
            if index + 1 < length and text[index + 1] == "(":
                # Defense in depth: neutralize any orphan '](' whose target is not allowlisted.
                parsed = _parse_inline_link(text, index + 1, no_quote_eof)
                if parsed is not None:
                    raw_dest, end = parsed
                    safe = _safe_markdown_url(raw_dest)
                    if safe is not None:
                        tokens.append(f"]({safe})")
                        index = end + 1
                        continue
                tokens.append("]\\(")
                index += 2
                continue
        tokens.append(ch)
        index += 1
    return "".join(tokens)


def _fail_closed_markdown(text: str) -> str:
    """Escape remaining unescaped link/reference syntax if passes do not converge."""
    output = []
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch == "\\" and index + 1 < length:
            output.append(text[index : index + 2])
            index += 2
            continue
        if ch == "[":
            output.append("\\[")
            index += 1
            continue
        if ch == "]" and index + 1 < length and text[index + 1] in "(:":
            output.append("]\\" + text[index + 1])
            index += 2
            continue
        output.append(ch)
        index += 1
    return "".join(output)


def _sanitize_markdown(text: str) -> bytes:
    """Neutralize active HTML, image embeds, and unsafe URIs while keeping valid Markdown."""
    _check_text_header(text)
    sanitized = text
    converged = False
    for _ in range(_MAX_MD_PASSES):
        updated = _sanitize_markdown_references(sanitized)
        updated = _sanitize_markdown_links(updated)
        updated = _sanitize_markdown_references(updated)
        if updated == sanitized:
            converged = True
            break
        sanitized = updated
    if not converged:
        sanitized = _fail_closed_markdown(sanitized)
    # Ironclad post-conditions: no Markdown image introducer or raw HTML/autolink opener.
    sanitized = sanitized.replace("![", "!\\[")
    sanitized = sanitized.replace("<", "&lt;")
    _check_text_header(sanitized)
    output = sanitized.encode("utf-8")
    if len(output) > MAX_MD_OUTPUT_BYTES:
        raise InvalidFormat("Prepared Markdown exceeds the output byte limit")
    return output


def prepare(kind: str, data: bytes | bytearray) -> bytes:
    """Validate a PNG, preserve safe text, sanitize Markdown, or rebuild static HTML.

    The caller must still verify the prepared file's desktop MIME against
    MIME_TYPES[kind]. This function performs no I/O or desktop detection.
    """
    if not isinstance(kind, str) or kind not in MIME_TYPES:
        raise InvalidFormat("Unsupported file kind")
    limit = MAX_PNG_BYTES if kind == "png" else MAX_TEXT_BYTES
    if not isinstance(data, (bytes, bytearray)) or len(data) > limit:
        raise InvalidFormat("Invalid file bytes or input byte limit exceeded")
    data = bytes(data)
    if kind == "png":
        try:
            file_preview_png.validate_canonical(data)
        except file_preview_png.InvalidPNG:
            raise InvalidFormat("Invalid canonical PNG") from None
        return data

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidFormat("File is not valid UTF-8") from None
    _check_controls(text)
    if kind == "txt":
        # A script is opened to be read. Behind an empty line, nothing takes the
        # copy for a program from its first bytes.
        if _check_text_header(text, script_allowed=True):
            return b"\n" + data
        return data
    if kind == "md":
        return _sanitize_markdown(text)

    parser = _StaticHTML()
    try:
        parser.feed(text)
        parser.close()
    except InvalidFormat:
        raise
    except (AssertionError, ValueError, OverflowError):
        # Older HTMLParser versions may raise on malformed declarations or
        # oversized numeric references. Do not surface parser/source details.
        raise InvalidFormat("Malformed HTML file") from None
    return parser.result()
