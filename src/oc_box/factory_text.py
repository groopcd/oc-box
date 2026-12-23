"""One rule for showing untrusted text that a user approves or compares.

Invisible, default-ignorable and right-to-left characters can disguise or reorder
a command, path or diff. The engine, the coordinator and the screens show such
text through ``visible``, so what is read is what is there.
"""

import unicodedata

# Unicode's Default_Ignorable_Code_Point, which Python does not expose, and the
# printable characters that draw nothing.
_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),  # blank braille pattern
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0xFFFC, 0xFFFC),  # object replacement
    (0x16FE4, 0x16FE4),  # Khitan filler
    (0x1BCA0, 0x1BCA3),
    (0x1D159, 0x1D159),  # null notehead
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_RIGHT_TO_LEFT = frozenset({"R", "AL", "AN"})
# Starts every escape. It is rare in real text and, where that does have it, it is
# written out itself, so an escape and the same letters typed never look alike.
_MARK = "\u27e6"  # as in \u27e6U+202E\u27e7


def _readable(char, prose):
    if char == "\n":
        return True
    if not char.isprintable():  # controls, formats, odd spaces, unassigned
        return False
    code = ord(char)
    if any(low <= code <= high for low, high in _IGNORABLE):
        return False
    return prose or unicodedata.bidirectional(char) not in _RIGHT_TO_LEFT


def _escape(char):
    return f"{_MARK}U+{ord(char):04X}\u27e7"


def visible(text, *, prose=False, raw=False):
    """``text`` with what a reader could miss or misread written as an escape,
    such as ``\u27e6U+3164\u27e7``.

    For commands, patterns, paths, hosts, diffs and names, which are approved or
    compared, that is every invisible, default-ignorable and right-to-left
    character. ``prose`` keeps right-to-left letters. Newlines stay and tabs
    become spaces.

    ``raw`` marks the one first pass over text that never went through here: it
    also writes out the escape mark itself. Without it, applying this to shown
    text changes nothing, as screens may.
    """
    text = text.replace("\t", "    ")
    if text.isascii() and text.replace("\n", "").isprintable():
        return text
    return "".join(
        char
        if _readable(char, prose) and not (raw and char == _MARK)
        else _escape(char)
        for char in text
    )
