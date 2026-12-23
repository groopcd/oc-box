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


def _readable(char, prose):
    if char == "\n":
        return True
    if not char.isprintable():  # controls, formats, odd spaces, unassigned
        return False
    code = ord(char)
    if any(low <= code <= high for low, high in _IGNORABLE):
        return False
    return prose or unicodedata.bidirectional(char) not in _RIGHT_TO_LEFT


def visible(text, *, prose=False):
    """``text`` with what a reader could miss or misread written as an escape,
    such as ``\\u3164``.

    For commands, patterns, paths, hosts, diffs and names, which are approved or
    compared, that is every invisible, default-ignorable and right-to-left
    character. ``prose`` keeps right-to-left letters. Newlines stay and tabs
    become spaces. Applying it twice changes nothing more.
    """
    text = text.replace("\t", "    ")
    if text.isascii() and text.replace("\n", "").isprintable():
        return text
    return "".join(
        char
        if _readable(char, prose)
        else char.encode("unicode_escape").decode("ascii")
        for char in text
    )
