"""Opt-in terminal framing for host pathname paste and private OSC 72 packets.

This is not evidence that a paste came from a drag, that the composer is idle,
or that the bytes were not a terminal reply. Only the host-input relay may use
``PasteInput``; child output belongs to the separate ``OutputFilter``. Neither
class reads files, consults UI state, decodes with replacement, or uses timers.
Callbacks are trusted policy code, not a way to establish input provenance.
"""

import re


_ESC = 0x1B
_BEL = 0x07
_CAN = 0x18
_SUB = 0x1A
_DEL = 0x7F
_CSI = 0x9B
_ST = 0x9C
_OSC = 0x9D
_STRINGS = {0x90: "dcs", 0x98: "sos", _OSC: "osc", 0x9E: "pm", 0x9F: "apc"}
_ESC_STRINGS = {
    ord("P"): "dcs",
    ord("X"): "sos",
    ord("]"): "osc",
    ord("^"): "pm",
    ord("_"): "apc",
}
_PASTE_START = b"\x1b[200~"
_PASTE_END = b"\x1b[201~"

# Explicit Ctrl+Y only. CSI-u press events grant a clipboard read;
# repeat/release events consume the reserved shortcut without granting again.
# Legacy Ctrl+Y is the C0 byte 0x19, accepted only at top-level host input.
# Legacy/ModifyOtherKeys have no separate event type. No printable-text guesses
# or aliases for the earlier Ctrl+Alt+Shift+V shortcut.
_CLIPBOARD_CONTROL = b"\x19"
_CLIPBOARD_KEYS = {
    **{
        key + b";" + modifiers + suffix: event in (b"", b":1")
        for key in (b"121", b"121:89", b"121:89:121")
        for modifiers in (b"5", b"69", b"133", b"197")  # Optional Caps/Num Lock.
        for event, suffix in (
            (b"", b"u"),
            (b":1", b":1u"),
            (b":2", b":2u"),
            (b":3", b":3u"),
        )
    },
    b"27;5;121~": True,
}
_MOUSE_PARAMETERS = frozenset(b"<;0123456789")
_RECOVERY_MOUSE = re.compile(
    rb"<(?:0|[1-9][0-9]{0,2});[1-9][0-9]{0,4};[1-9][0-9]{0,4}[Mm]"
)
_RECOVERY_CSI = frozenset(
    (b"A", b"B", b"C", b"D", b"F", b"H", b"I", b"O", b"Z", b"200~", *_CLIPBOARD_KEYS)
)
_RECOVERY_CSI_PREFIXES = frozenset(
    value[:index] for value in _RECOVERY_CSI for index in range(1, len(value) + 1)
)
_RECOVERY_CSI_KEY = re.compile(
    rb"(?:"
    # Modified arrows/Home/End and F1–F4.
    rb"1;[1-9][0-9]{0,2}(?::[123])?[ABCDFHPQRS]"
    # Navigation and function keys. In particular, no paste aliases.
    rb"|(?:[1-8]|1[579]|2[0134689]|3[1-4])(?:;[1-9][0-9]{0,2}(?::[123])?)?~"
    # A complete CSI-u key report with optional alternate key and event type.
    rb"|[0-9]{1,7}(?::[0-9]{1,7}){0,2}(?:;[1-9][0-9]{0,2}(?::[123])?)?u"
    rb")"
)
_RECOVERY_CSI_PARAMETERS = frozenset(b"0123456789;:")
_RECOVERY_CSI_MAX = 32
_RECOVERY_SS3_FINALS = frozenset(b"ABCDFHPQRS")
# Common control keys may arrive while an Escape is pending. None is an ESC
# final (or CAN/SUB). Pass them to the native client, but don't authorize
# anything until a complete subsequent frame resolves the pending Escape.
_ESCAPE_PASSTHROUGH_KEYS = frozenset(b"\x03\b\t\n\r\x16\x19\x7f")

# Includes the ASCII "72;" selector, but not the introducer or terminator.
# The broker must independently validate its protocol/chunk/session limits.
MAX_OSC72 = 8192

# Kitty v0.50.0 vt-parser.c dispatch_osc() reads MIN(limit, 5u) digits.
# This bounded accumulator cannot overflow; do not emulate integer wrapping or
# mistake arbitrarily long leading-zero strings for its numeric selector 72.
_OSC_SELECTOR_DIGITS = 5
# VT500 osc_string state ignores these C0/DEL bytes without terminating or
# flushing an OSC selector (excludes BEL 0x07, CAN 0x18, SUB 0x1A, ESC 0x1B).
_OSC_IGNORED_C0 = frozenset(
    (*range(0x00, 0x07), *range(0x08, 0x18), 0x19, *range(0x1C, 0x20), _DEL)
)


class _Units:
    """Yield (code point, original bytes), with None for malformed encoding.

    Standalone 8-bit C1 controls and UTF-8 encoded C1 controls are both framed.
    A valid UTF-8 continuation never independently becomes a C1 control.
    Malformed multibyte sequences retain their continuation bytes as one invalid
    unit; those bytes are never reparsed as C1 terminators. A non-continuation
    which invalidates a prefix is processed separately, so a following actual
    ESC introducer can still be filtered. At most three bytes remain pending.
    """

    def __init__(self):
        self.pending = bytearray()
        self.remaining = 0
        self.low = 0x80
        self.high = 0xBF
        self.code = 0
        self.invalid = False

    def feed(self, content):
        for value in content:
            if self.pending:
                if 0x80 <= value <= 0xBF:
                    self.pending.append(value)
                    if not self.low <= value <= self.high:
                        self.invalid = True
                    self.code = (self.code << 6) | (value & 0x3F)
                    self.remaining -= 1
                    self.low, self.high = 0x80, 0xBF
                    if not self.remaining:
                        raw = bytes(self.pending)
                        self.pending.clear()
                        yield None if self.invalid else self.code, raw
                    continue
                raw = bytes(self.pending)
                self.pending.clear()
                self.remaining = 0
                yield None, raw
            if value <= 0x9F:
                yield value, bytes((value,))
            elif 0xC0 <= value <= 0xDF:
                self.pending.append(value)
                self.remaining, self.code = 1, value & 0x1F
                self.low, self.high = 0x80, 0xBF
                self.invalid = value < 0xC2
            elif 0xE0 <= value <= 0xEF:
                self.pending.append(value)
                self.remaining, self.code = 2, value & 0x0F
                self.low = 0xA0 if value == 0xE0 else 0x80
                self.high = 0x9F if value == 0xED else 0xBF
                self.invalid = False
            elif 0xF0 <= value <= 0xF7:
                self.pending.append(value)
                self.remaining, self.code = 3, value & 0x07
                self.low = 0x90 if value == 0xF0 else 0x80
                self.high = 0x8F if value == 0xF4 else 0xBF
                self.invalid = value > 0xF4
            else:
                yield None, bytes((value,))

    def finish(self):
        raw = bytes(self.pending)
        self.pending.clear()
        self.remaining = 0
        return raw


class _Framing:
    """Shared bounded framing, with disjoint input and output actions."""

    def __init__(
        self,
        *,
        output_filter,
        transform=None,
        on_osc72=None,
        on_clipboard=None,
        on_host_mouse=None,
        on_mouse_boundary=None,
        max_paste=0,
        reserve_osc72=False,
    ):
        # Direction is immutable. Disabling input callbacks must not switch
        # host replies to the child-output terminal's more permissive framing.
        self._child_output = output_filter
        self._reserve_osc72 = reserve_osc72
        self._transform = transform
        self._on_osc72 = on_osc72
        self._on_clipboard = on_clipboard
        self._on_host_mouse = on_host_mouse
        self._on_mouse_boundary = on_mouse_boundary
        self._max_paste = max_paste
        self._units = _Units()
        self._state = "text"
        self._held = bytearray()
        self._closed = False
        self._disabled = False
        self._disable_reason = None
        self._framing_detail = None
        self._opaque_frame = False
        self._recovered_framing = False
        self._string_kind = None
        self._string_escape = False
        self._osc_probe = None
        self._osc_number = 0
        self._osc_target = False
        self._osc_discard = False
        self._osc_intro_length = 0
        self._csi_candidate = None
        self._csi_ascii = False
        self._csi_intermediate = False
        self._csi_number = None
        self._escape_report = bytearray()
        self._paste_length = 0
        self._paste_end = 0
        self._paste_passthrough = False

    def feed(self, content):
        if self._closed:
            raise ValueError("terminal framing stream is finished")
        if self._disabled and not self._reserve_osc72:
            return content
        output = bytearray()
        for code, raw in self._units.feed(content):
            if self._disabled and not self._reserve_osc72:
                output.extend(raw)
            elif code is None:
                if self._child_output or self._reserve_osc72:
                    if not self._child_output:
                        self._disable_callbacks(detail="invalid-utf8")
                    if self._state == "paste":
                        self._leave_paste(output)
                    self._invalid_output(raw, output)
                else:
                    self._disable(output, raw, detail="invalid-utf8")
            else:
                self._consume(code, raw, output)
        if self._disabled and not self._reserve_osc72:
            output.extend(self._units.finish())
        return bytes(output)

    def finish(self):
        if self._closed:
            return b""
        self._closed = True
        pending = self._units.finish()
        # A truncated reserved OSC selector/packet must not disclose its body.
        discard = (
            (self._child_output or self._reserve_osc72)
            and self._state == "string"
            and (self._osc_target or self._reserved_selector())
        )
        result = b"" if discard else bytes(self._held) + pending
        self._held.clear()
        if self._transform is not None:
            if self._state != "text" or pending:
                self._disable_callbacks("input-incomplete")
            self._disabled = True
        return result

    def _flush(self, output, raw=b""):
        output.extend(self._held)
        self._held.clear()
        output.extend(raw)

    def _end_frame(self):
        self._state = "text"
        if self._opaque_frame:
            self._opaque_frame = False
            if not self._disabled:
                self._recovered_framing = True

    def _disable(self, output, raw=b"", *, detail=None):
        self._flush(output, raw)
        self._disable_callbacks(detail=detail)
        self._state = "text"

    def _disable_callbacks(self, reason="input-framing", *, detail=None):
        self._disabled = True
        if self._disable_reason is None:
            self._disable_reason = reason
            if reason == "input-framing":
                self._framing_detail = detail or {
                    "escape": "escape-prefix",
                    "intermediate": "escape-intermediate",
                    "escape-report-intro": "escape-report-prefix",
                    "escape-report-csi": "escape-report-csi",
                    "escape-report-ss3": "escape-report-ss3",
                    "csi": "csi",
                    "paste": "bracketed-paste",
                    "string": "control-string",
                }.get(self._state, "other")
        if self._reserve_osc72 and self._state == "string" and self._osc_target:
            self._osc_discard = True
            self._held.clear()

    def _framing_only(self):
        return self._child_output or self._disabled

    def _reserved_selector(self):
        return self._osc_probe is not None and self._osc_number == 72

    def _leave_paste(self, output):
        # Only the already-recognized, at-most-five-byte closing-marker prefix
        # can contain a held introducer. Carry it into framing-only recovery,
        # not into another paste/path callback or a scan of the paste body.
        suffix_length = self._paste_end
        suffix = bytes(self._held[-suffix_length:]) if suffix_length else b""
        if suffix_length:
            output.extend(self._held[:-suffix_length])
            self._held.clear()
        else:
            self._flush(output)
        self._state = "text"
        self._paste_end = 0
        self._paste_passthrough = False
        for value in suffix:
            self._consume(value, bytes((value,)), output)

    def _refuse_unit(self, code, raw, output):
        if not self._reserve_osc72:
            self._disable(output, raw)
            return
        self._disable_callbacks()
        if self._state == "string" and self._osc_target:
            self._string_unit(code, raw, output)
        elif self._state in ("escape", "intermediate", "escape-report-intro"):
            self._escape_unit(code, raw, output)
        elif self._state == "csi":
            self._csi_unit(code, raw, output)
        else:
            if self._state == "paste":
                self._leave_paste(output)
            else:
                self._flush(output)
                self._state = "text"
            self._consume(code, raw, output)

    def _invalid_output(self, raw, output):
        if self._state == "string":
            if self._reserved_selector() and (
                self._child_output or self._reserve_osc72
            ):
                # Missing-separator reservation also applies when that first
                # body unit is malformed UTF-8 rather than an ASCII token.
                self._osc_probe = None
                self._osc_target = True
                if not self._child_output:
                    self._disable_callbacks()
                self._osc_discard = True
                self._held.clear()
            if not self._osc_target:
                self._flush(output, raw)
                self._osc_probe = None
            self._string_escape = False
        else:
            if len(raw) > 1 and raw.endswith(b"\x9d"):
                # A malformed UTF-8 unit cannot establish that its last byte
                # was merely a continuation, rather than a raw OSC introducer.
                # Preserve the bad prefix and probe only that OSC boundary.
                # Never do this inside a string: reinterpreting a bad unit's
                # C1 ST there could expose a reserved packet's remaining body.
                self._flush(output, raw[:-1])
                self._start_string("osc", raw[-1:], output)
            else:
                self._flush(output, raw)
                self._state = "text"

    def _start_csi(self, prefix):
        self._state = "csi"
        self._held[:] = prefix
        self._csi_candidate = b""
        self._csi_ascii = prefix == b"\x1b["
        self._csi_intermediate = False
        self._csi_number = 0

    def _start_string(self, kind, prefix, output, *, probe=True):
        self._state = "string"
        self._string_kind = kind
        self._string_escape = False
        self._osc_target = False
        self._osc_discard = False
        self._osc_number = 0
        self._osc_intro_length = len(prefix)
        self._osc_probe = (
            b""
            if probe
            and kind == "osc"
            and (self._child_output or self._reserve_osc72 or self._on_osc72)
            else None
        )
        if self._osc_probe is None:
            output.extend(prefix)
        else:
            self._held[:] = prefix

    def _consume(self, code, raw, output):
        if (
            self._on_mouse_boundary is not None
            and self._state == "text"
            and code != _ESC
        ):
            self._on_mouse_boundary()
        if self._state == "paste":
            self._paste_unit(code, raw, output)
        elif self._state == "string":
            self._string_unit(code, raw, output)
        elif self._state in ("escape", "intermediate"):
            self._escape_unit(code, raw, output)
        elif self._state == "csi":
            self._csi_unit(code, raw, output)
        elif self._state in (
            "escape-report-intro",
            "escape-report-csi",
            "escape-report-ss3",
        ):
            self._recover_escape_report(code, raw, output)
        elif code == _ESC:
            self._state = "escape"
            self._held[:] = raw
        elif code == _CSI:
            self._start_csi(raw)
        elif code in _STRINGS:
            self._start_string(_STRINGS[code], raw, output)
        elif (
            not self._framing_only()
            and self._on_clipboard is not None
            and raw == _CLIPBOARD_CONTROL
        ):
            self._clipboard_press(raw, output)
        else:
            output.extend(raw)

    def _clipboard_press(self, original, output):
        try:
            replacement = self._on_clipboard()
        except Exception:
            self._disable_callbacks("clipboard-callback")
            output.extend(original)
            return
        if isinstance(replacement, bytes):
            output.extend(_PASTE_START + replacement + _PASTE_END)
        elif replacement is not None:
            self._disable_callbacks("clipboard-callback")
            output.extend(original)

    def _escape_unit(self, code, raw, output):
        if self._state == "escape":
            if code == ord("["):
                prefix = bytes(self._held) + raw
                self._start_csi(prefix)
                return
            if self._on_mouse_boundary is not None:
                self._on_mouse_boundary()
            if code == _ESC and not self._framing_only():
                self._escape_overlap(raw, output)
                return
            if code in _ESCAPE_PASSTHROUGH_KEYS and not self._framing_only():
                self._flush(output, raw)
                self._state = "escape-report-intro"
                return
            if code in _ESC_STRINGS:
                prefix = bytes(self._held) + raw
                self._held.clear()
                self._start_string(_ESC_STRINGS[code], prefix, output)
                return
        if 0x20 <= code <= 0x2F:
            self._flush(output, raw)
            self._state = "intermediate"
        elif 0x30 <= code <= 0x7E:
            self._flush(output, raw)
            self._state = "text"
        elif not self._framing_only():
            self._refuse_unit(code, raw, output)
        elif code < 0x20 and code != _ESC:
            # C0 execution does not end an escape sequence. The already emitted
            # introducer cannot be retracted, but no reserved body is emitted.
            self._flush(output, raw)
        else:
            self._flush(output)
            self._state = "text"
            self._consume(code, raw, output)

    def _escape_overlap(self, raw, output):
        # A run of Escapes needs no counter or time-based guess. Only the
        # last introducer may be needed for reserved OSC 72; it cannot grant.
        if self._reserve_osc72:
            self._flush(output)
            self._held.extend(raw)
        else:
            self._flush(output, raw)
        self._state = "escape-report-intro"
        self._escape_report.clear()

    def _recover_escape_report(self, code, raw, output):
        if self._state == "escape-report-intro":
            if code == _ESC:
                self._escape_overlap(raw, output)
            elif code in _ESCAPE_PASSTHROUGH_KEYS:
                # A second control key (including Ctrl+Y) is not a boundary
                # either. Leave the recovery state open and forward in order.
                self._flush(output, raw)
            elif code == ord("["):
                self._state = "escape-report-csi"
                self._flush(output, raw)
            elif code == ord("O"):
                self._state = "escape-report-ss3"
                self._flush(output, raw)
            elif code in _ESC_STRINGS:
                if self._reserve_osc72 and code == ord("]"):
                    # Preserve the old reservation after an ambiguous OSC
                    # introducer: no private packet can reach either callback
                    # or the child. Do not recover inside a control string.
                    self._disable_callbacks()
                    self._state = "escape"
                    self._escape_unit(code, raw, output)
                else:
                    self._flush(output, raw)
                    self._opaque_frame = True
                    self._start_string(_ESC_STRINGS[code], b"", output, probe=False)
            elif 0x30 <= code <= 0x7E and code not in b"NOYZ":
                # This is a complete ESC final without a further payload.
                self._flush(output, raw)
                self._opaque_frame = True
                self._end_frame()
            else:
                self._refuse_unit(code, raw, output)
            return

        if self._state == "escape-report-ss3":
            if code in _RECOVERY_SS3_FINALS:
                output.extend(raw)
                self._opaque_frame = True
                self._end_frame()
            else:
                self._refuse_unit(code, raw, output)
            return

        self._escape_report.extend(raw)
        candidate = bytes(self._escape_report)
        final = 0x40 <= code <= 0x7E
        if final and (
            candidate in _RECOVERY_CSI
            or _RECOVERY_MOUSE.fullmatch(candidate)
            or _RECOVERY_CSI_KEY.fullmatch(candidate)
        ):
            output.extend(raw)
            self._escape_report.clear()
            self._opaque_frame = True
            if candidate == b"200~":
                # The start is exact, but the overlap is not an import
                # gesture. Stay opaque until the exact paste end.
                self._state = "paste"
                self._paste_length = self._paste_end = 0
                self._paste_passthrough = True
            else:
                self._end_frame()
            return
        if not final and (
            candidate in _RECOVERY_CSI_PREFIXES
            or (
                candidate.startswith(b"<")
                and len(candidate) <= 16
                and all(byte in _MOUSE_PARAMETERS for byte in candidate)
            )
            or (
                len(candidate) < _RECOVERY_CSI_MAX
                and all(byte in _RECOVERY_CSI_PARAMETERS for byte in candidate)
            )
        ):
            output.extend(raw)
            return
        self._escape_report.clear()
        self._refuse_unit(code, raw, output)

    def _csi_unit(self, code, raw, output):
        parameter = 0x30 <= code <= 0x3F and not self._csi_intermediate
        intermediate = 0x20 <= code <= 0x2F
        final = 0x40 <= code <= 0x7E
        if not (parameter or intermediate or final):
            if self._on_mouse_boundary is not None:
                self._on_mouse_boundary()
            if (
                not self._framing_only()
                and self._csi_ascii
                and (code < 0x20 or code == _DEL)
                and code not in (_ESC, _CAN, _SUB)
            ):
                # A non-cancelling C0 or DEL cannot be a CSI final. It is
                # native input, not a shortcut; this CSI can no longer grant.
                self._opaque_frame = True
                self._csi_candidate = None
                self._flush(output, raw)
            elif not self._framing_only():
                self._refuse_unit(code, raw, output)
            elif code < 0x20 and code != _ESC:
                self._flush(output, raw)
                self._csi_candidate = None
            else:
                self._flush(output)
                self._state = "text"
                self._consume(code, raw, output)
            return
        if intermediate:
            self._csi_intermediate = True
        if not final:
            if parameter and ord("0") <= code <= ord("9"):
                if self._csi_number is not None:
                    self._csi_number = min(
                        1000, self._csi_number * 10 + code - ord("0")
                    )
            else:
                self._csi_number = None
        candidate = None
        if self._csi_candidate is not None:
            candidate = self._csi_candidate + raw
            candidates = (b"200~", b"201~")
            if self._on_clipboard is not None and not self._child_output:
                candidates += tuple(_CLIPBOARD_KEYS)
            mouse = (
                self._on_host_mouse is not None
                and candidate.startswith(b"<")
                and len(candidate) <= 32
                and all(
                    byte in _MOUSE_PARAMETERS
                    for byte in (candidate[:-1] if final else candidate)
                )
                and (not final or candidate[-1] in b"Mm")
            )
            if not mouse and not any(
                value.startswith(candidate) for value in candidates
            ):
                candidate = None
        self._csi_candidate = candidate
        if candidate is None:
            self._flush(output, raw)
        else:
            self._held.extend(raw)
        if not final:
            return
        if self._opaque_frame and not self._framing_only():
            if code in b"~M[":
                # Do not recover on possible paste, mouse or legacy function
                # key prefixes. Those may have a body beyond the CSI final.
                self._disable(output)
            else:
                self._end_frame()
            return
        if (
            not self._framing_only()
            and self._csi_ascii
            and self._on_host_mouse is not None
            and candidate is not None
            and candidate.startswith(b"<")
        ):
            original = bytes(self._held)
            self._held.clear()
            self._state = "text"
            try:
                replacement = self._on_host_mouse(original)
                if not isinstance(replacement, bytes):
                    raise TypeError("invalid host mouse observer reply")
            except Exception:
                self._on_host_mouse = None
                replacement = original
            output.extend(replacement)
            return
        if self._on_mouse_boundary is not None:
            self._on_mouse_boundary()
        if (
            not self._framing_only()
            and self._csi_ascii
            and self._on_clipboard is not None
            and candidate in _CLIPBOARD_KEYS
        ):
            original = bytes(self._held)
            self._held.clear()
            self._state = "text"
            if not _CLIPBOARD_KEYS[candidate]:
                return
            self._clipboard_press(original, output)
            return
        if (
            not self._framing_only()
            and code == ord("~")
            and self._csi_number in (200, 201)
        ):
            if candidate != b"200~" or not self._csi_ascii:
                # This includes orphan ends, raw/encoded C1 paste markers and
                # numerically equivalent markers with leading zeroes. Never
                # re-arm inside a possible paste interpreted by another client.
                self._disable(output)
            else:
                self._state = "paste"
                self._paste_length = 0
                self._paste_end = 0
                self._paste_passthrough = False
            return
        self._flush(output)
        self._state = "text"

    def _paste_unit(self, code, raw, output):
        if self._paste_end or code == _ESC:
            if raw != _PASTE_END[self._paste_end : self._paste_end + 1]:
                self._refuse_unit(code, raw, output)
                return
            self._held.extend(raw)
            self._paste_end += 1
            if self._paste_end == len(_PASTE_END):
                self._end_frame()
                if self._paste_passthrough:
                    self._flush(output)
                    self._paste_passthrough = False
                    return
                original = bytes(self._held)
                payload = original[len(_PASTE_START) : -len(_PASTE_END)]
                self._held.clear()
                try:
                    replacement = self._transform(payload)
                except Exception:
                    self._disable_callbacks("paste-callback")
                    output.extend(original)
                    return
                if replacement is None:
                    output.extend(original)
                elif isinstance(replacement, bytes):
                    output.extend(_PASTE_START)
                    output.extend(replacement)
                    output.extend(_PASTE_END)
                else:
                    self._disable_callbacks("paste-callback")
                    output.extend(original)
            return
        if 0x80 <= code <= 0x9F:
            self._refuse_unit(code, raw, output)
            return
        if (code < 0x20 and code not in (0x09, 0x0A, 0x0D)) or code == _DEL:
            # These bytes cannot open or close a paste. Stream this paste
            # without using it for import; only the exact end rearms input.
            self._opaque_frame = self._paste_passthrough = True
            self._flush(output, raw)
            return
        if self._paste_passthrough:
            output.extend(raw)
        elif self._paste_length + len(raw) > self._max_paste:
            # The path-capture limit is not a framing error. Stream the
            # remaining ordinary paste without a callback, but stay opaque
            # until its canonical end. Only a partial terminator is held.
            self._flush(output, raw)
            self._paste_passthrough = True
        else:
            self._held.extend(raw)
            self._paste_length += len(raw)

    def _selector_unit(self, code, raw, output):
        extra = raw
        if ord("0") <= code <= ord("9"):
            self._held.extend(raw)
            self._osc_probe += raw
            self._osc_number = self._osc_number * 10 + code - ord("0")
            if len(self._osc_probe) < _OSC_SELECTOR_DIGITS:
                return
            # The fifth digit ends Kitty's selector even if more digits follow.
            extra = b""
        canonical = self._osc_probe == b"72" and extra == b";"
        reserved = self._reserved_selector() and (
            self._child_output or self._reserve_osc72
        )
        self._osc_probe = None
        if not (canonical or reserved):
            self._flush(output, extra)
            return
        self._osc_target = True
        if reserved and not canonical and not self._child_output:
            # Only canonical ASCII 72; is a callback/authorization packet.
            self._disable_callbacks()
        self._osc_discard = self._child_output or (
            self._reserve_osc72 and self._disabled
        )
        if self._osc_discard:
            self._held.clear()
        else:
            self._held.extend(extra)

    def _string_unit(self, code, raw, output):
        escaped_st = self._string_escape and code == ord("\\")
        if (
            self._osc_target
            and not self._osc_discard
            and self._string_escape
            and not escaped_st
        ):
            self._refuse_unit(code, raw, output)
            return
        terminator = (
            code == _ST
            or (code == _BEL and (self._string_kind == "osc" or self._child_output))
            or escaped_st
        )
        if terminator:
            reserved_selector = self._reserved_selector() and (
                self._child_output or self._reserve_osc72
            )
            if self._reserve_osc72 and reserved_selector:
                self._disable_callbacks()
            if self._osc_target and not self._osc_discard:
                original = bytes(self._held) + raw
                content = bytes(self._held)[
                    self._osc_intro_length : -1 if escaped_st else None
                ]
                self._held.clear()
                self._state = "text"
                try:
                    consumed = (
                        self._on_osc72(content) if self._on_osc72 is not None else False
                    )
                except Exception:
                    consumed = None
                if consumed is True:
                    pass
                elif consumed is False:
                    if not self._reserve_osc72:
                        output.extend(original)
                elif isinstance(consumed, bytes):
                    output.extend(consumed)
                else:
                    if not self._reserve_osc72:
                        output.extend(original)
                    self._disable_callbacks("osc72-callback")
                return
            if self._osc_discard or reserved_selector:
                self._held.clear()
            else:
                self._flush(output, raw)
            self._end_frame()
            return
        if self._osc_target:
            if not self._osc_discard:
                if (
                    self._string_escape
                    or (code < 0x20 and code != _ESC)
                    or 0x7F <= code <= 0x9F
                    or (
                        len(self._held) - self._osc_intro_length + len(raw)
                        > MAX_OSC72 + (1 if code == _ESC else 0)
                    )
                ):
                    self._refuse_unit(code, raw, output)
                    return
                self._held.extend(raw)
        elif self._osc_probe is not None:
            self._selector_unit(code, raw, output)
        else:
            output.extend(raw)
        # Interior ESC/CSI do not cancel opaque strings. BEL is deliberately
        # direction-specific: Kitty child output ends every string on BEL,
        # while host input keeps non-OSC replies opaque through ST. Consecutive
        # ESC bytes allow only the last ESC followed by backslash to end them.
        self._string_escape = code == _ESC


class PasteInput(_Framing):
    """Intercept complete ASCII, top-level bracketed pastes on host stdin only.

    ``transform(payload)`` returns replacement bytes or None to retain the
    original frame. ``on_osc72(content)`` receives the complete content beginning
    with ASCII ``72;``; exactly True consumes it, False retains the packet, and
    bytes replace it in place (including b"" to consume). Replacement precedes
    following keys in the same feed() call; no wrapper append/reordering occurs.
    Policy callbacks must validate their own paths, metadata and replacement.
    Exceptions/invalid return types disable interception.

    Ambiguous encoding or paste/control framing permanently sets ``disabled``.
    Normally the original and subsequent bytes pass unchanged. Embedded C0/DEL
    in a recognized paste or non-cancelling C0/DEL in ASCII CSI are forwarded
    opaquely; only an unambiguous frame end permits interception of later input.
    Overlapping top-level Escapes and select control keys after a pending
    Escape recover at the end of complete recognized keys, reports, ordinary
    control strings or canonical paste frames. None of the recovery bytes
    authorize actions, including any Ctrl+Y before the boundary.
    There is no interior rescan or timing-based re-arm. Over-limit ordinary
    pastes also stream unchanged until their exact canonical end.
    With ``reserve_osc72=True``, refused/malformed/oversized private packets and
    partial private packets at EOF are discarded, never forwarded to the child.
    After failure only framing/reservation continues, with all authorization
    callbacks disabled. In reserve mode False also consumes; bytes still replace
    in place. Default False retains the generic callback's forwarding contract.
    Numeric selector aliases recognized by Kitty's five-digit dispatcher are
    discarded in reserve mode, never passed to the canonical-packet callback.
    Input's non-OSC replies stay opaque through ST even after failure.
    Ordinary opaque strings stream without accumulating their bodies. At most
    ``max(max_paste + 12, MAX_OSC72 + 3)`` original bytes are held, plus at most
    three pending UTF-8 bytes and constant framing state, in persistent parser
    state. Input/output and temporary callback/frame copies are also bounded by
    the supplied chunk and frame limits (callback-return size is trusted).
    finish() flushes incomplete ordinary input without granting, discards partial
    reserved packets, and seals the stream; repeated finish() is harmless.
    """

    def __init__(
        self,
        transform,
        *,
        on_osc72=None,
        on_clipboard=None,
        on_host_mouse=None,
        on_mouse_boundary=None,
        max_paste=16384,
        reserve_osc72=False,
    ):
        if not callable(transform):
            raise TypeError("transform must be callable")
        if on_osc72 is not None and not callable(on_osc72):
            raise TypeError("on_osc72 must be callable or None")
        if on_clipboard is not None and not callable(on_clipboard):
            raise TypeError("on_clipboard must be callable or None")
        if on_host_mouse is not None and not callable(on_host_mouse):
            raise TypeError("on_host_mouse must be callable or None")
        if (
            isinstance(max_paste, bool)
            or not isinstance(max_paste, int)
            or max_paste < 0
        ):
            raise ValueError("max_paste must be a nonnegative integer")
        if not isinstance(reserve_osc72, bool):
            raise TypeError("reserve_osc72 must be a boolean")
        super().__init__(
            output_filter=False,
            transform=transform,
            on_osc72=on_osc72,
            on_clipboard=on_clipboard,
            on_host_mouse=on_host_mouse,
            on_mouse_boundary=on_mouse_boundary,
            max_paste=max_paste,
            reserve_osc72=reserve_osc72,
        )

    @property
    def disabled(self):
        """Whether interception is permanently refused for this input stream."""
        return self._disabled

    @property
    def disable_reason(self):
        """First fixed reason for failing closed, not normal stream closure."""
        return self._disable_reason

    @property
    def framing_detail(self):
        """Fixed parser category, never a byte sequence or paste content."""
        return self._framing_detail

    @property
    def recovered_framing(self):
        """Whether any opaque control/paste recovered at a known frame end."""
        return self._recovered_framing

    def set_host_mouse(self, callback, boundary):
        """Install a relay-owned observer before reading any host input."""
        self._on_host_mouse = callback
        self._on_mouse_boundary = boundary

    def safe_to_pause(self):
        """Do not interrupt an incomplete terminal reply, paste or key frame."""
        return not self._closed and self._state == "text" and not self._units.pending


MAX_OUTPUT_CONTROL = 262144 - 256
MAX_OUTPUT_PRIVATE = 65536
_OUTPUT_NEUTRAL = b" \x1b\\"
_CSI_EMBEDDED = frozenset((7, 8, 9, 10, 11, 12, 13, 14, 15))


class ReservationError(RuntimeError):
    """The opted-in Kitty relay must stop, never continue unfiltered."""


class _KittyBoundary:
    """Bounded C0 framing of emitted bytes, not terminal actions or C1 grammar.

    Kitty v0.50.0 consumes an unknown byte after ESC and returns to normal,
    including NUL and a second ESC. Its charset/designation forms consume one
    more byte. CSI ordering follows the three source framing states, with a
    conservative separator guard below its 256-parameter recovery boundary.
    """

    def __init__(self):
        self.state = "text"
        self.units = _Units()
        self.length = 0
        self.string_escape = False
        self.csi_digits = False
        self.csi_separators = 0

    def consume(self, value):
        if self.state == "text":
            # Only literal C0 ESC changes Kitty's normal-mode grammar. Raw and
            # UTF-8 C1 values are text here; pending UTF-8 still fences injection.
            for code, _ in self.units.feed(bytes((value,))):
                if code == _ESC:
                    self.state = "escape"
                    self.length = 1
            return
        self.length += 1
        if self.length > MAX_OUTPUT_CONTROL:
            raise ReservationError("host-drop output control limit exceeded")
        if self.state == "escape":
            if value == ord("["):
                self.state = "csi_start"
                self.csi_digits = False
                self.csi_separators = 0
            elif value in b"]PX^_":
                self.state = "string"
                self.string_escape = False
            elif value in b"%()*+-./ #":
                self.state = "extra"
            else:
                # Do not reinterpret ESC ESC as a new escape introducer.
                self.state = "text"
        elif self.state == "extra":
            self.state = "text"
        elif self.state == "string":
            if value == _BEL or (self.string_escape and value == ord("\\")):
                self.state = "text"
            else:
                self.string_escape = value == _ESC
        elif value not in _CSI_EMBEDDED:
            if value in b";:":
                self.csi_separators += 1
                if self.csi_separators > 64:
                    raise ReservationError("host-drop output CSI limit exceeded")
            digit = ord("0") <= value <= ord("9")
            secondary = 0x20 <= value <= 0x2F
            if self.state == "csi_start":
                if digit or value in b";?><=" or value == ord("-"):
                    self.state = "csi_body"
                    self.csi_digits = digit or value == ord("-")
                elif secondary:
                    self.state = "csi_post"
                else:
                    self.state = "text"
            elif self.state == "csi_body":
                if digit:
                    self.csi_digits = True
                elif value in b";:":
                    self.csi_digits = False
                elif secondary:
                    if value == ord("-") and not self.csi_digits:
                        self.csi_digits = True
                    else:
                        self.state = "csi_post"
                else:
                    self.state = "text"
            else:  # csi_post: final or invalid byte is consumed, not restarted.
                self.state = "text"
        if self.state == "text":
            self.length = 0


MAX_OSC52_WRITE_BASE64 = 4 * ((1024 * 1024 + 2) // 3)
MAX_KITTY_OSC52_WRITE_BASE64 = MAX_OUTPUT_CONTROL - 64
_OSC52_SELECTION_BYTES = frozenset(b"cpsq01234567")
_OSC52_MAX_SELECTION = 8
# OSC selectors the output filters act on. Only a canonical 52 write may pass;
# Kitty's file transfer (5113) and clipboard protocol (5522) never do.
_BLOCKED_SELECTORS = (b"52", b"5113", b"5522")
# Bytes which no well-formed UTF-8 text holds.
_NOT_UTF8 = frozenset((0xC0, 0xC1, *range(0xF5, 0x100)))


def _number_too_large(digits):
    """Whether a selector is beyond 16 bits; no terminal string uses one."""
    return len(digits) > 5 or (len(digits) == 5 and bytes(digits) > b"65535")


def _may_be_blocked(digits):
    return any(selector.startswith(digits) for selector in _BLOCKED_SELECTORS)


# Not part of an introducer, like high bytes: these C0 bytes, BEL included, and DEL.
_ESCAPE_IGNORED_C0 = _OSC_IGNORED_C0 | {_BEL}
_C1_DCS = 0x90
# Replaces an 8-bit DCS introducer; its body then stays ordinary text.
_C1_REPLACEMENT = "\ufffd".encode()
_MAX_DCS_QUERY = 256
_DCS_QUERY_DATA = frozenset(b"0123456789abcdefABCDEF;")
_SIXEL_PARAMETERS = frozenset(b"0123456789;")
_SIXEL_DATA = frozenset((*range(0x20, 0x7F), 0x0A, 0x0D))


class _DcsString:
    """The rest of one ``ESC P`` device control string.

    Only what native OpenCode sends passes: XTGETTCAP queries and Sixel images.
    Everything else is dropped up to its terminator, including Kitty remote
    control (``@kitty-``) and tmux or screen passthrough.
    """

    __slots__ = ("_body", "_ends", "_escape", "_phase", "_sixel", "emitted")

    def __init__(self, *, canonical, sixel, bel_ends=False):
        self._body = bytearray()
        self._phase = "header" if canonical else "drop"
        self._sixel = sixel
        # CAN, SUB and C1 ST abort a DCS; Kitty also ends one at BEL.
        self._ends = (0x18, 0x1A, _ST) + ((_BEL,) if bel_ends else ())
        self._escape = False
        self.emitted = False

    def _write(self, data, output):
        output.extend(data)
        self.emitted = True

    def close(self, output):
        """End an image the terminal already started to receive."""
        if self._phase == "image":
            self._write(b"\x1b\\", output)
        self._phase = "drop"

    def feed(self, code, raw, output):
        """Consume one unit (code None: not ASCII or C1); True once ended."""
        if code in self._ends:
            self.close(output)
            return True
        if self._escape:
            self._escape = False
            if code == ord("\\"):
                if self._phase == "query" and len(self._body) > 2:
                    self._write(b"\x1bP" + self._body + b"\x1b\\", output)
                self.close(output)
                return True
            # tmux doubles every ESC it wraps, so a pair ends nothing.
            self.close(output)
        elif code == _ESC:
            self._escape = True
        elif self._phase == "image":
            if code in _SIXEL_DATA:
                self._write(raw, output)
            else:
                self.close(output)
        elif self._phase == "query":
            if (
                code == ord("q")
                if len(self._body) == 1
                else code in _DCS_QUERY_DATA and len(self._body) < _MAX_DCS_QUERY
            ):
                self._body.append(code)
            else:
                self._phase = "drop"
        elif self._phase == "header":
            if code == ord("+") and not self._body:
                self._body.append(code)
                self._phase = "query"
            elif code in _SIXEL_PARAMETERS and len(self._body) < 16:
                self._body.append(code)
            elif code == ord("q") and self._sixel:
                self._write(b"\x1bP" + self._body + b"q", output)
                self._phase = "image"
            else:
                self._phase = "drop"
        return False


_OSC52_BASE64_DATA = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


class _Osc52WriteBuffer:
    """Bounded validator for one canonical C0 OSC 52 clipboard write body.

    Accepts only strict ``<selection>;<base64><C0-BEL|C0-ST>`` after an exact
    canonical ``ESC ] 52 ;`` header. Rejects read queries (``?``), non-base64
    bytes, invalid padding, non-C0 terminators, and payloads exceeding
    ``max_base64`` so callers can immediately release the buffer and stream the
    rest of the rejected sequence to discard in O(1) memory.
    """

    __slots__ = ("_max_base64", "_phase", "_sel", "_payload", "_pad_count", "_esc")

    def __init__(self, max_base64):
        self._max_base64 = max_base64
        self._phase = "sel"
        self._sel = bytearray()
        self._payload = bytearray()
        self._pad_count = 0
        self._esc = False

    def feed_unit(self, code):
        """Consume one decoded unit.

        Returns:
            (status, frame):
            - ("more", None): keep buffering
            - ("emit", bytes): complete valid canonical C0 OSC 52 write
            - ("drop", None): terminated invalid sequence (already closed)
            - ("reject", bool): invalid before termination; caller must switch
              to O(1) discard and replay the current unit (bool is prior esc)
        """
        if code is None:
            return "reject", self._esc
        if self._esc:
            self._esc = False
            if code == ord("\\"):
                if self._is_complete():
                    return "emit", self._build(b"\x1b\\")
                return "drop", None
            return "reject", True

        if self._phase == "sel":
            if code == ord(";"):
                self._phase = "b64"
                return "more", None
            if code in _OSC52_SELECTION_BYTES and len(self._sel) < _OSC52_MAX_SELECTION:
                self._sel.append(code)
                return "more", None
            return "reject", False

        if code == _BEL:
            if self._is_complete():
                return "emit", self._build(b"\x07")
            return "drop", None
        if code == _ESC:
            self._esc = True
            return "more", None
        if (
            code in _OSC52_BASE64_DATA
            and self._pad_count == 0
            and len(self._payload) < self._max_base64
        ):
            self._payload.append(code)
            return "more", None
        if (
            code == ord("=")
            and self._pad_count < 2
            and len(self._payload) > 0
            and len(self._payload) < self._max_base64
        ):
            self._pad_count += 1
            self._payload.append(code)
            return "more", None
        return "reject", False

    def _is_complete(self):
        if self._phase != "b64":
            return False
        length = len(self._payload)
        return length == 0 or length % 4 == 0

    def _build(self, terminator):
        return b"\x1b]52;" + bytes(self._sel) + b";" + bytes(self._payload) + terminator


class Osc52Filter:
    """Filter OSC 52 clipboard sequences on PTY output.

    By default (``allow_writes=True``), forwards only bounded, canonical C0
    clipboard writes (``ESC ] 52 ; <selection> ; <strict-base64> (BEL | ESC \\)``
    up to 1 MiB UTF-8 decoded, or an empty clipboard-clear payload) emitted from
    a clean text context. Always strips clipboard read queries (``?``), raw and
    UTF-8 C1 OSC 52 sequences, leading-zero / VT500-C0-obfuscated selectors,
    oversized or malformed payloads, unterminated sequences, and ESC/OSC splice
    attempts in O(1) memory without interrupting the relay.

    Kitty's OSC 5113 file transfer and OSC 5522 clipboard protocol are stripped
    the same way, writes included.

    Device control strings pass only as ``_DcsString`` allows, and a C1 DCS
    introducer is replaced.

    Preserves all other sequences byte-exact (SGR, OSC 0/2/8 hyperlinks,
    Kitty graphics APC, keyboard CSI, PM/SOS, and UTF-8 text whose
    continuation bytes happen to equal 0x90, 0x9c or 0x9d).
    """

    _MAX_LEADING_ZEROS = 1024

    def __init__(self, *, allow_writes=True, max_write_base64=MAX_OSC52_WRITE_BASE64):
        self._units = _Units()
        self._allow_writes = bool(allow_writes)
        self._max_write_base64 = max_write_base64
        self._state = "text"
        self._held = bytearray()
        self._zeros = 0
        self._sig = bytearray()
        self._header_dirty = False
        self._osc52_esc = False
        self._osc52_write = None
        self._dcs = None
        # Track whether the immediately preceding emitted bytes ended in an
        # unclosed ESC or an incomplete OSC numeric selector (e.g. "\x1b]5").
        self._prev_kind = "text"
        self._closed = False

    def _emit_text(self, raw, output):
        if raw:
            output.extend(raw)
            self._prev_kind = "text"

    def _emit_st_if_needed(self, output):
        if self._prev_kind == "esc":
            output.extend(b"\\")
            self._prev_kind = "text"
        elif self._prev_kind == "osc_digits":
            output.extend(b"\x1b\\")
            self._prev_kind = "text"

    def _enter_header(self, intro, *, dirty=False):
        self._state = "header"
        self._held[:] = intro
        self._zeros = 0
        self._sig.clear()
        self._header_dirty = dirty

    def _enter_osc52(self, *, canonical_write=False):
        self._state = "osc52"
        self._held.clear()
        self._zeros = 0
        self._sig.clear()
        self._header_dirty = False
        self._osc52_esc = False
        self._osc52_write = (
            _Osc52WriteBuffer(self._max_write_base64)
            if canonical_write and self._allow_writes and self._prev_kind == "text"
            else None
        )

    def _flush_header_bytes(self):
        return bytes(self._held) + (b"0" * self._zeros) + bytes(self._sig)

    def _consume_osc52(self, code, raw, output):
        if self._osc52_write is not None:
            status, result = self._osc52_write.feed_unit(code)
            if status == "more":
                return
            self._osc52_write = None
            if status == "emit":
                self._emit_text(result, output)
                self._state = "text"
                self._osc52_esc = False
                return
            if status == "drop":
                self._emit_st_if_needed(output)
                self._state = "text"
                self._osc52_esc = False
                return
            # Rejected before termination: replay unit in O(1) discard mode.
            self._osc52_esc = bool(result)
        if code is None:
            # Never let a malformed UTF-8 trailing 0x9c prematurely end discard.
            self._osc52_esc = False
            return
        escaped_st = self._osc52_esc and code == ord("\\")
        if code == _BEL or code == _ST or escaped_st:
            self._emit_st_if_needed(output)
            self._state = "text"
            self._osc52_esc = False
        else:
            self._osc52_esc = code == _ESC

    def _end_dcs(self, output):
        if self._dcs.emitted:
            self._prev_kind = "text"
        else:
            self._emit_st_if_needed(output)
        self._dcs = None
        self._state = "text"

    def _consume_unit(self, code, raw, output):
        if self._state == "dcs":
            if self._dcs.feed(code, raw, output):
                self._end_dcs(output)
            return
        if self._state == "osc52":
            self._consume_osc52(code, raw, output)
            return
        if self._state == "escape" and (
            code is None or code >= 0x80 or code in _ESCAPE_IGNORED_C0
        ):
            self._header_dirty = True
            return
        if self._state == "header" and (
            # Stray bytes neither belong to a selector nor end it.
            code is None
            or code in _OSC_IGNORED_C0
            or (len(raw) == 1 and code >= 0x80 and code != _ST)
        ):
            self._header_dirty = True
            if self._sig in _BLOCKED_SELECTORS:
                self._enter_osc52()
            return
        if code is None:
            if len(raw) > 1 and raw.endswith(b"\x9d"):
                # Malformed UTF-8 ending in raw 0x9d may introduce C1 OSC 52.
                self._emit_text(raw[:-1], output)
                self._enter_header(raw[-1:])
            else:
                if raw.endswith(b"\x90"):
                    raw = raw[:-1] + _C1_REPLACEMENT
                self._emit_text(raw, output)
            return

        if self._state == "header":
            if code == _ST and _may_be_blocked(self._sig):
                self._enter_osc52()
                self._consume_osc52(code, raw, output)
                return
            if ord("0") <= code <= ord("9"):
                if not self._sig and code == ord("0"):
                    self._zeros += 1
                    if self._zeros > self._MAX_LEADING_ZEROS:
                        self._enter_osc52()
                        return
                else:
                    self._sig.append(code)
                total_digits = self._zeros + len(self._sig)
                # Kitty reads at most 5 selector digits (e.g. "000520;" -> 52).
                if (
                    total_digits == _OSC_SELECTOR_DIGITS
                    and self._sig in _BLOCKED_SELECTORS
                ):
                    self._enter_osc52()
                    return
                # The number is held until it ends, so it is judged whole.
                if _number_too_large(self._sig):
                    self._enter_osc52()
                return
            if self._sig in _BLOCKED_SELECTORS:
                is_canonical = (
                    self._sig == b"52"
                    and code == ord(";")
                    and self._held == b"\x1b]"
                    and not self._header_dirty
                    and self._zeros == 0
                )
                self._enter_osc52(canonical_write=is_canonical)
                if not is_canonical:
                    self._consume_osc52(code, raw, output)
                return
            output.extend(self._flush_header_bytes())
            self._held.clear()
            self._zeros = 0
            self._sig.clear()
            self._header_dirty = False
            self._state = "text"
            self._prev_kind = "osc_digits"
            self._consume_unit(code, raw, output)
            return

        if self._state == "escape":
            if code == ord("P"):
                self._dcs = _DcsString(canonical=not self._header_dirty, sixel=True)
                self._held.clear()
                self._header_dirty = False
                self._state = "dcs"
                return
            if code == ord("]"):
                intro = bytes(self._held) + raw
                dirty = self._header_dirty
                self._held.clear()
                self._enter_header(intro, dirty=dirty)
                return
            output.extend(self._held)
            self._held.clear()
            self._header_dirty = False
            self._state = "text"
            self._prev_kind = "esc"
            self._consume_unit(code, raw, output)
            return

        if code == _ESC:
            self._held[:] = raw
            self._header_dirty = False
            self._state = "escape"
        elif code == _OSC:
            self._enter_header(raw)
        elif code == _C1_DCS:
            self._emit_st_if_needed(output)
            self._emit_text(_C1_REPLACEMENT, output)
        else:
            self._emit_text(raw, output)

    def feed(self, content):
        if self._closed:
            raise ValueError("terminal framing stream is finished")
        output = bytearray()
        for code, raw in self._units.feed(content):
            self._consume_unit(code, raw, output)
        return bytes(output)

    def finish(self):
        if self._closed:
            return b""
        self._closed = True
        pending = self._units.finish()
        output = bytearray()
        if self._state == "dcs":
            self._dcs.close(output)
            self._end_dcs(output)
        elif self._state == "osc52" or (
            self._state == "header" and self._sig in _BLOCKED_SELECTORS
        ):
            self._emit_st_if_needed(output)
        elif self._state == "header":
            output.extend(self._flush_header_bytes())
            output.extend(pending)
        else:
            output.extend(self._held)
            output.extend(pending)
        self._held.clear()
        self._zeros = 0
        self._sig.clear()
        self._header_dirty = False
        self._osc52_write = None
        self._state = "text"
        return bytes(output)

    def safe_to_draw(self):
        return (
            not self._closed
            and self._state == "text"
            and not self._held
            and not self._units.pending
        )

    def safe_to_inject(self):
        return self.safe_to_draw()


class OutputFilter:
    """Kitty-only conservative C0 OSC72 wire reservation plus OSC 52 filtering.

    Every literal ESC ] numeric-72 header is reserved, even inside another
    string. Kitty's five-digit selector/optional separator rules apply. Valid
    graphics base64 and keyboard CSI contain no such literal private pattern;
    other bytes pass unchanged, except as below.

    For OSC 52 clipboard sequences, bounded canonical C0 writes up to
    ``MAX_KITTY_OSC52_WRITE_BASE64`` (strictly below ``MAX_OUTPUT_CONTROL``)
    from a clean top-level text boundary are forwarded when ``allow_writes=True``
    (default). Clipboard read queries (``?``), C1 OSC 52 sequences, leading-zero
    or obfuscated selectors, malformed/oversized writes, and splice attempts are
    stripped in O(1) memory without raising ``ReservationError``. So is every
    Kitty OSC 5113 (file transfer) and OSC 5522 (clipboard protocol) sequence,
    in either direction.

    Device control strings pass only as ``_DcsString`` allows, without Sixel,
    which Kitty does not draw. A C1 DCS introducer is replaced.

    A blocked OSC 72 span becomes SPACE + C0 ST, not empty output: the space
    prevents numeric-header joins and ST closes known C0 string contexts.
    Injection readiness monitors the actual emitted stream, including that
    replacement. No input parser, callback, or renderer is involved.

    Headers hold at most seven bytes. Private bodies are streamed to discard.
    Raw emitted control spans are capped at MAX_OUTPUT_CONTROL, with a 256-byte
    margin below Kitty's 262144-byte recovery threshold. Discarded private
    packets have the separate, lower MAX_OUTPUT_PRIVATE cap; CSI separators
    are capped at 64, below its parameter recovery boundary. Exceeding a cap
    raises sticky ReservationError before feed() can return that unsafe chunk.
    This class is not used by the byte-transparent Konsole profile.
    """

    def __init__(
        self, *, allow_writes=True, max_write_base64=MAX_KITTY_OSC52_WRITE_BASE64
    ):
        self._boundary = _KittyBoundary()
        self._units = self._boundary.units
        self._osc52_units = _Units()
        self._allow_writes = bool(allow_writes)
        self._max_write_base64 = min(max_write_base64, MAX_KITTY_OSC52_WRITE_BASE64)
        self._held = bytearray()
        self._state = "text"
        self._zeros = 0
        self._sig = bytearray()
        self._header_dirty = False
        self._private_length = 0
        self._private_escape = False
        self._osc52_escape = False
        self._osc52_write = None
        self._dcs = None
        self._c1_header_open = False
        self._utf8_need = 0
        self._closed = False
        self._failed = False

    def _clear_header(self):
        self._held.clear()
        self._zeros = 0
        self._sig.clear()
        self._header_dirty = False

    def _flush_header_bytes(self):
        return bytes(self._held) + (b"0" * self._zeros) + bytes(self._sig)

    def _enter_private(self, length):
        self._state = "private"
        self._private_length = length
        self._private_escape = False
        self._clear_header()

    def _enter_osc52(self, *, canonical_write=False):
        self._state = "osc52"
        self._osc52_escape = False
        self._osc52_units.finish()
        self._osc52_write = (
            _Osc52WriteBuffer(self._max_write_base64)
            if canonical_write
            and self._allow_writes
            and self._boundary.state == "text"
            and not self._c1_header_open
            else None
        )
        self._clear_header()

    def _emit(self, content, output):
        for value in content:
            self._boundary.consume(value)
            output.append(value)

    def _emit_guard(self, output):
        if self._boundary.state == "escape":
            self._emit(b"\\", output)
        elif self._boundary.state != "text" or self._c1_header_open:
            self._emit(b"\x1b\\", output)
        self._c1_header_open = False

    def _discard(self, value, output):
        self._private_length += 1
        if self._private_length > MAX_OUTPUT_PRIVATE:
            raise ReservationError("host-drop private output limit exceeded")
        if value == _BEL or (self._private_escape and value == ord("\\")):
            self._emit(_OUTPUT_NEUTRAL, output)
            self._c1_header_open = False
            self._state = "text"
        else:
            self._private_escape = value == _ESC

    def _discard_osc52(self, value, output):
        for code, _ in self._osc52_units.feed(bytes((value,))):
            if self._osc52_write is not None:
                status, result = self._osc52_write.feed_unit(code)
                if status == "more":
                    continue
                self._osc52_write = None
                if status == "emit":
                    self._emit(result, output)
                    self._osc52_escape = False
                    self._osc52_units.finish()
                    self._state = "text"
                    return
                if status == "drop":
                    self._emit_guard(output)
                    self._osc52_escape = False
                    self._osc52_units.finish()
                    self._state = "text"
                    return
                self._osc52_escape = bool(result)
            if code is None:
                self._osc52_escape = False
                continue
            escaped_st = self._osc52_escape and code == ord("\\")
            if code == _BEL or code == _ST or escaped_st:
                self._emit_guard(output)
                self._osc52_escape = False
                self._osc52_units.finish()
                self._state = "text"
                return
            self._osc52_escape = code == _ESC

    def _is_valid_utf8_continuation(self, value):
        return (
            bool(self._units.pending)
            and not self._units.invalid
            and self._units.low <= value <= self._units.high
        )

    def _end_dcs(self, output):
        if not self._dcs.emitted:
            self._emit_guard(output)
        self._dcs = None
        self._state = "text"

    def _consume(self, value, output):
        if self._state == "dcs":
            produced = bytearray()
            code = value if value < 0x80 else None
            done = self._dcs.feed(code, bytes((value,)), produced)
            self._emit(produced, output)
            if done:
                self._end_dcs(output)
        elif self._state == "private":
            self._discard(value, output)
        elif self._state == "osc52":
            self._discard_osc52(value, output)
        elif self._state in ("header", "c1_header"):
            is_c1 = self._state == "c1_header"
            total_digits = self._zeros + len(self._sig)
            # After a C1 introducer, high bytes may be the rest of UTF-8 text,
            # unless no text can hold them there.
            stray = (
                value >= 0x80
                and value != _ST
                and (
                    not is_c1
                    or value in _NOT_UTF8
                    or (value < 0xC0 and value != _OSC and total_digits > 0)
                )
            )
            if value in _OSC_IGNORED_C0 or stray:
                self._header_dirty = True
                if (
                    not is_c1
                    and self._sig == b"72"
                    and total_digits <= _OSC_SELECTOR_DIGITS
                ):
                    self._enter_private(len(self._held) + total_digits)
                    self._discard(value, output)
                elif self._sig in _BLOCKED_SELECTORS:
                    self._enter_osc52()
                return
            if value == _ST and (self._sig or not is_c1) and _may_be_blocked(self._sig):
                self._enter_osc52()
                self._discard_osc52(value, output)
                return
            if ord("0") <= value <= ord("9"):
                if not self._sig and value == ord("0"):
                    self._zeros += 1
                    if is_c1:
                        if self._zeros > Osc52Filter._MAX_LEADING_ZEROS:
                            self._enter_osc52()
                            return
                    elif (
                        self._boundary.length + len(self._held) + self._zeros
                        > MAX_OUTPUT_CONTROL
                    ):
                        raise ReservationError(
                            "host-drop output control limit exceeded"
                        )
                else:
                    self._sig.append(value)
                    if (
                        not is_c1
                        and self._boundary.length
                        + len(self._held)
                        + self._zeros
                        + len(self._sig)
                        > MAX_OUTPUT_CONTROL
                    ):
                        raise ReservationError(
                            "host-drop output control limit exceeded"
                        )
                total_digits = self._zeros + len(self._sig)
                if (
                    not is_c1
                    and total_digits == _OSC_SELECTOR_DIGITS
                    and self._sig == b"72"
                ):
                    self._enter_private(len(self._held) + total_digits)
                    return
                if (
                    total_digits == _OSC_SELECTOR_DIGITS
                    and self._sig in _BLOCKED_SELECTORS
                ):
                    self._enter_osc52()
                    return
                if _number_too_large(self._sig):
                    self._enter_osc52()
                return
            if (
                not is_c1
                and self._sig == b"72"
                and total_digits <= _OSC_SELECTOR_DIGITS
            ):
                self._enter_private(len(self._held) + total_digits)
                self._discard(value, output)
            elif self._sig in _BLOCKED_SELECTORS:
                is_canonical = (
                    self._sig == b"52"
                    and not is_c1
                    and value == ord(";")
                    and self._held == b"\x1b]"
                    and not self._header_dirty
                    and self._zeros == 0
                )
                self._enter_osc52(canonical_write=is_canonical)
                if not is_canonical:
                    self._discard_osc52(value, output)
            else:
                self._emit(self._flush_header_bytes(), output)
                self._clear_header()
                self._c1_header_open = is_c1
                self._state = "text"
                self._consume(value, output)
        elif self._state == "escape":
            if value >= 0x80 or value in _ESCAPE_IGNORED_C0:
                self._header_dirty = True
            elif value == ord("]"):
                self._held.append(value)
                self._state = "header"
                self._zeros = 0
                self._sig.clear()
            elif value == ord("P"):
                self._dcs = _DcsString(
                    canonical=not self._header_dirty, sixel=False, bel_ends=True
                )
                self._held.clear()
                self._state = "dcs"
            else:
                self._emit(self._held, output)
                self._held.clear()
                self._state = "text"
                self._consume(value, output)
        elif self._state == "utf8_9d":
            if 0x80 <= value <= 0xBF:
                self._held.append(value)
                self._utf8_need -= 1
                if self._utf8_need == 0:
                    self._emit(self._held, output)
                    self._held.clear()
                    self._state = "text"
            elif self._held and self._held[-1] == _OSC:
                if len(self._held) > 1:
                    self._emit(self._held[:-1], output)
                self._held[:] = b"\x9d"
                self._state = "c1_header"
                self._zeros = 0
                self._sig.clear()
                self._header_dirty = False
                self._consume(value, output)
            else:
                self._emit(self._held, output)
                self._held.clear()
                self._state = "text"
                self._consume(value, output)
        elif self._state == "c2":
            if value == _OSC:
                self._held.append(value)
                self._state = "c1_header"
                self._zeros = 0
                self._sig.clear()
                self._header_dirty = False
            elif value == _C1_DCS:
                self._held.clear()
                self._state = "text"
                self._c1_header_open = False
                self._emit(_C1_REPLACEMENT, output)
            else:
                self._emit(self._held, output)
                self._held.clear()
                self._state = "text"
                self._consume(value, output)
        elif value == _ESC:
            self._held.append(value)
            self._header_dirty = False
            self._state = "escape"
        elif value == 0xC2 and not self._is_valid_utf8_continuation(value):
            self._held.append(value)
            self._state = "c2"
        elif value == _OSC:
            if not self._is_valid_utf8_continuation(value):
                self._held.append(value)
                self._state = "c1_header"
                self._zeros = 0
                self._sig.clear()
                self._header_dirty = False
            elif self._units.remaining > 1:
                self._held.append(value)
                self._utf8_need = self._units.remaining - 1
                self._state = "utf8_9d"
            else:
                self._c1_header_open = False
                self._emit(bytes((value,)), output)
        elif value == _C1_DCS and not self._is_valid_utf8_continuation(value):
            self._c1_header_open = False
            self._emit(_C1_REPLACEMENT, output)
        else:
            self._c1_header_open = False
            self._emit(bytes((value,)), output)

    def _check_open(self):
        if self._failed:
            raise ReservationError("host-drop output reservation stopped")
        if self._closed:
            raise ValueError("terminal framing stream is finished")

    def feed(self, content):
        self._check_open()
        output = bytearray()
        try:
            for value in content:
                self._consume(value, output)
        except ReservationError:
            self._failed = True
            raise
        return bytes(output)

    def finish(self):
        if self._failed:
            raise ReservationError("host-drop output reservation stopped")
        if self._closed:
            return b""
        output = bytearray()
        try:
            total_digits = self._zeros + len(self._sig)
            if self._state == "dcs":
                produced = bytearray()
                self._dcs.close(produced)
                self._emit(produced, output)
                self._end_dcs(output)
            elif self._state == "private" or (
                self._state == "header"
                and self._sig == b"72"
                and total_digits <= _OSC_SELECTOR_DIGITS
            ):
                self._emit(_OUTPUT_NEUTRAL, output)
            elif self._state == "osc52" or (
                self._state in ("header", "c1_header")
                and self._sig in _BLOCKED_SELECTORS
            ):
                self._emit_guard(output)
            elif self._state in ("header", "c1_header"):
                self._emit(self._flush_header_bytes(), output)
            else:
                self._emit(self._held, output)
        except ReservationError:
            self._failed = True
            raise
        self._clear_header()
        self._osc52_write = None
        self._osc52_units.finish()
        self._closed = True
        return bytes(output)

    def safe_to_inject(self):
        """A boundary in emitted Kitty C0 output, not composer/UI readiness."""
        return (
            not self._closed
            and not self._failed
            and self._state == "text"
            and not self._held
            and self._boundary.state == "text"
            and not self._units.pending
        )
