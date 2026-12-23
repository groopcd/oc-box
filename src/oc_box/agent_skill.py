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

SKILL_ID = "oc-box"
# OpenCode takes a skill's ID from the folder holding SKILL.md. The outer folder
# is oc-box's own, so a standalone sync can replace it without touching a skill
# the user wrote (sync_config names the same folder).
SKILL_DIR = "skills/oc-box-managed/" + SKILL_ID
GUIDE = "agent_skill.md"
MANUAL = "cli.md"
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
ONLINE_DOCS = "https://github.com/groopcd/oc-box/blob/devel/docs/"
_LINK = re.compile(r"\]\(([^)\s]*?)(#[^)\s]*)?\)")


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


def _relink(text, path, anchors):
    """Keep manual links working from their new place under ``references/``."""

    def replace(match):
        target, anchor = match[1], match[2] or ""
        if "://" in target or target.startswith("mailto:"):
            return match[0]
        name = posixpath.basename(target)
        if not target or name == MANUAL:
            destination = anchors.get(anchor[1:], "index.md")
        elif name in GUIDES:
            destination = "guides/" + name
        elif name == SECURITY:
            destination = "guides/security.md"
        else:
            # Not shipped with the skill (screenshots, internal documents).
            return "](" + ONLINE_DOCS + posixpath.normpath(target) + anchor + ")"
        if destination == path:
            return "](" + (anchor or posixpath.basename(path)) + ")"
        relative = posixpath.relpath(destination, posixpath.dirname(path) or ".")
        return "](" + relative + anchor + ")"

    return _LINK.sub(replace, text)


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
        path: _relink("\n".join(lines).rstrip() + "\n", path, anchors)
        for path, (_, lines) in pages.items()
    }
    titles = {path: title for path, (title, _) in pages.items()}
    for source, name in (
        *((docs / name, name) for name in GUIDES),
        (base / SECURITY, "security.md"),
    ):
        text = _read(source)
        if text is None:
            continue
        path = "guides/" + name
        files[path] = _relink(text, path, anchors)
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
