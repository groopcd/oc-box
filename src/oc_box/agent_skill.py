"""The ``oc-box`` agent skill: a short guide plus the installed manual by topic.

It is written into each workspace's OpenCode config at launch, so it describes
the installed version. The reference files are split from the shipped manuals
rather than kept as a second copy.
"""

import json
import posixpath
import re

if __package__:
    from .paths import runtime_root, source_root
else:
    from paths import runtime_root, source_root

# A reserved ID: OpenCode picks one skill per ID and ranks this folder above a
# user's ~/.claude, ~/.agents and project .claude skills, so "oc-box" would hide
# a skill of theirs. sync_config owns the same folder.
SKILL_ID = "oc-box-guide"
SKILL_DIR = "skills/" + SKILL_ID
GUIDE = "agent_skill.md"
MANUAL = "cli.md"
MANUAL_SOURCE = "docs/" + MANUAL
# Shipped user manuals copied whole next to the split command reference.
GUIDES = (
    "tui.md",
    "web-shell.md",
    "update-channels.md",
    "ui-state.md",
    "host-plugins.md",
    "opencode-2.md",
    "host-clipboard-testing.md",
    "installation.md",
    "concepts.md",
    "web-studio.md",
)
# Installed beside the manuals rather than under docs/.
SECURITY = "SECURITY.md"
# ``##`` manual sections whose ``###`` headings each become one file.
SPLIT_SECTIONS = {"Commands": "commands", "Options": "options"}
ONLINE = "https://github.com/groopcd/oc-box/blob/devel/"
# Inline code is matched first so that example links inside it stay as written.
_LINK = re.compile(r"(`[^`\n]*`)|\]\(([^)\s]*?)(#[^)\s]*)?\)")


def _slug(title):
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or "section"


def _anchor(title):
    """GitHub's heading anchor, which the manuals' internal links use."""
    return re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")


def _headings(text):
    """Yield ``(level, title, line)``; level 0 marks ordinary and fenced lines."""
    fence = None
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence:
            if stripped.startswith(fence):
                fence = None
        elif stripped.startswith(("```", "~~~")):
            fence = stripped[:3]
        else:
            match = re.match(r"(#{1,6}) +(.+?)\s*$", line)
            if match:
                yield len(match[1]), match[2], line
                continue
        yield 0, None, line


def split_manual(text):
    """Return ``{path: (title, lines)}`` and ``{anchor: path}`` for the manual."""
    pages, anchors = {}, {}
    section = current = None
    for level, title, line in _headings(text):
        if level == 2:
            section = title
            folder = SPLIT_SECTIONS.get(title)
            current = f"topics/{_slug(title)}.md"
            pages[current] = (title, ["# " + title])
            anchors.setdefault(_anchor(title), current)
            continue
        if level == 3 and section in SPLIT_SECTIONS:
            folder = SPLIT_SECTIONS[section]
            # "web — Studio browser interface" is found as web.md; further
            # headings of one command keep their full name.
            short = f"{folder}/{_slug(title.split(' — ')[0])}.md"
            current = f"{folder}/{_slug(title)}.md" if short in pages else short
            number = 2
            while current in pages:
                current = f"{folder}/{_slug(title)}-{number}.md"
                number += 1
            pages[current] = (title, ["# " + title])
            anchors.setdefault(_anchor(title), current)
            continue
        if level > 2 and current:
            anchors.setdefault(_anchor(title), current)
        if current:
            pages[current][1].append(line)
    # A split section with no introduction of its own adds nothing.
    for name in SPLIT_SECTIONS:
        path = f"topics/{_slug(name)}.md"
        if path in pages and not "".join(pages[path][1][1:]).strip():
            del pages[path]
    return pages, anchors


def _relink(text, source, path, anchors):
    """Keep links working when ``source`` moves to ``references/path``."""

    def replace(match):
        code, target, anchor = match[1], match[2], match[3] or ""
        if code or "://" in target or target.startswith("mailto:"):
            return match[0]
        if not target:
            # A copied guide keeps its own anchors; manual ones may have moved.
            destination = anchors.get(anchor[1:]) if source == MANUAL_SOURCE else None
            if destination is None:
                return match[0]
        else:
            full = posixpath.normpath(
                posixpath.join(posixpath.dirname(source), target)
            )
            if full == MANUAL_SOURCE:
                destination = anchors.get(anchor[1:], "index.md")
            elif full == SECURITY:
                destination = "guides/security.md"
            elif full.startswith("docs/") and full[5:] in GUIDES:
                destination = "guides/" + full[5:]
            else:
                # Not shipped with the skill (screenshots, other documents).
                return "](" + ONLINE + full + anchor + ")"
        if destination == path:
            return "](" + (anchor or posixpath.basename(path)) + ")"
        relative = posixpath.relpath(destination, posixpath.dirname(path) or ".")
        return "](" + relative + anchor + ")"

    fence, lines = None, []
    for line in text.split("\n"):
        stripped = line.lstrip()
        if fence:
            fence = None if stripped.startswith(fence) else fence
        elif stripped.startswith(("```", "~~~")):
            fence = stripped[:3]
        else:
            line = _LINK.sub(replace, line)
        lines.append(line)
    return "\n".join(lines)


def _read(path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def references(root):
    """Return ``{path: text}`` for every reference file available in ``root``."""
    base = source_root(root)
    docs = base / "docs"
    manual = _read(docs / MANUAL)
    pages, anchors = split_manual(manual) if manual else ({}, {})
    files = {
        path: _relink(
            "\n".join(lines).rstrip() + "\n", MANUAL_SOURCE, path, anchors
        )
        for path, (_, lines) in pages.items()
    }
    titles = {path: title for path, (title, _) in pages.items()}
    for source, name in (
        *(("docs/" + name, name) for name in GUIDES),
        (SECURITY, "security.md"),
    ):
        text = _read(base / source)
        if text is None:
            continue
        path = "guides/" + name
        files[path] = _relink(text, source, path, anchors)
        titles[path] = next(
            (title for level, title, _ in _headings(text) if level == 1), name
        )
    if files:
        index = ["# oc-box reference index", ""]
        for folder, heading in (
            ("commands", "Commands"),
            ("options", "Options"),
            ("topics", "Topics"),
            ("guides", "Guides"),
        ):
            listed = [path for path in titles if path.startswith(folder + "/")]
            if listed:
                index += ["## " + heading, ""]
                index += [f"- [{titles[path]}]({path})" for path in listed]
                index.append("")
        files["index.md"] = "\n".join(index)
    return files


def _version(root):
    """The embedded release identity, without running git during a launch."""
    text = _read(source_root(root) / "build-info.json")
    try:
        value = json.loads(text)["version"] if text else None
    except (ValueError, KeyError, TypeError):
        value = None
    return value if isinstance(value, str) else "a source checkout"


def skill_files(root, version=None):
    """Return ``{config-relative path: bytes}``, or nothing if unavailable.

    A missing or unreadable guide or manual must never stop a launch.
    """
    try:
        guide = _read(runtime_root(root) / GUIDE)
        pages = references(root)
    except (OSError, ValueError):
        return {}
    if guide is None or not pages:
        return {}
    guide = guide.replace("{{VERSION}}", version or _version(root))
    files = {f"{SKILL_DIR}/SKILL.md": guide.encode()}
    for path, text in pages.items():
        files[f"{SKILL_DIR}/references/{path}"] = text.encode()
    return files
