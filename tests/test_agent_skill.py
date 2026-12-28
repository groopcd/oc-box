import ast
import io
import json
import os
from pathlib import Path
import posixpath
import re
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from oc_box import agent_skill, installation, oc_box as box, sync_config
from oc_box import workspace_preferences


APP = Path(__file__).resolve().parents[1]
PREFIX = agent_skill.SKILL_DIR + "/"


def _members(payload):
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        return {
            member.name: archive.extractfile(member).read().decode("utf-8")
            for member in archive.getmembers()
        }


def _archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def _commands():
    action = next(a for a in box.parser()._actions if a.dest == "command")
    return set(action.choices)


def _options():
    """Every long option any launcher parser declares, including sub-commands."""
    # --uninstall is dispatched before argparse ever sees the arguments.
    found = {"--help", "--uninstall"}
    # Preference options come from their registry, not from literal arguments.
    found.update(
        value
        for action in workspace_preferences.parser()._actions
        for value in action.option_strings
    )
    for source in (APP / "src/oc_box").glob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"
            ):
                found.update(
                    arg.value
                    for arg in node.args
                    if isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and arg.value.startswith("--")
                )
    return found


class SkillContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.references = agent_skill.references(APP)
        files = agent_skill.skill_files(APP, "9.9.999")
        cls.guide = files[PREFIX + "SKILL.md"].decode()

    def test_guide_is_a_discoverable_managed_skill(self):
        self.assertTrue(self.guide.startswith("---\nname: "))
        frontmatter = self.guide.split("---\n", 2)[1]
        self.assertRegex(frontmatter, r"(?m)^description: \S.{80,}$")
        self.assertIn("9.9.999", self.guide)
        self.assertNotIn("{{", self.guide)
        # A reserved ID, so it never hides a user's own "oc-box" skill; the
        # standalone sync must own the same folder the launcher writes.
        self.assertNotIn("env |", self.guide)
        self.assertEqual(posixpath.basename(agent_skill.SKILL_DIR), "oc-box-guide")
        self.assertIn(
            f'"{agent_skill.SKILL_DIR}"', Path(sync_config.__file__).read_text()
        )

    def test_guide_covers_every_command_and_names_nothing_else(self):
        # Commands are always written as code; prose may say "oc-box" freely.
        named = set(re.findall(r"`oc-box ([a-z][a-z-]*)", self.guide))
        self.assertEqual(sorted(_commands() - named), [])
        self.assertEqual(sorted(named - _commands()), [])
        unknown = set(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*", self.guide))
        self.assertEqual(sorted(unknown - _options()), [])

    def test_guide_links_resolve(self):
        links = re.findall(r"\breferences/([\w./-]+\.md)", self.guide)
        self.assertGreater(len(links), 40)
        self.assertEqual(sorted(set(links) - set(self.references)), [])

    def test_guide_names_every_command_page(self):
        # A new page the guide never names is one an agent does not know to read.
        links = set(re.findall(r"\breferences/([\w./-]+\.md)", self.guide))
        pages = {name for name in self.references if name.startswith("commands/")}
        self.assertEqual(sorted(pages - links), [])

    def test_references_hold_the_whole_manual_with_working_links(self):
        manual = (APP / "docs/cli.md").read_text(encoding="utf-8")
        combined = "\n".join(self.references.values())
        lost = [
            line
            for line in manual.splitlines()
            if line.strip()
            and not line.startswith("#")
            and "](" not in line
            and line not in combined
        ]
        self.assertEqual(lost, [])
        sections = set(re.findall(r"(?m)^### (.+?)\s*$", manual))
        titles = {text.split("\n", 1)[0][2:] for text in self.references.values()}
        commands = manual.split("\n## Commands", 1)[1].split("\n## Options", 1)[0]
        for title in re.findall(r"(?m)^### (.+?)\s*$", commands):
            self.assertIn(title, sections)
            self.assertIn(title, titles)
        headings = {
            path: {
                agent_skill._anchor(title)
                for level, title, _ in agent_skill._headings(text)
                if level
            }
            for path, text in self.references.items()
        }
        for path, text in self.references.items():
            prose = re.sub(r"(?ms)^\s*(```|~~~).*?^\s*\1\s*$|`[^`\n]*`", "", text)
            for target in re.findall(r"\]\(([^)\s]+)\)", prose):
                if "://" in target or target.startswith("mailto:"):
                    continue
                name, _, anchor = target.partition("#")
                resolved = (
                    posixpath.normpath(posixpath.join(posixpath.dirname(path), name))
                    if name
                    else path
                )
                with self.subTest(path=path, target=target):
                    self.assertIn(resolved, self.references)
                    if anchor and not re.search(r"-\d+$", anchor):
                        self.assertIn(anchor, headings[resolved])
        self.assertNotIn("docs/docs/", "".join(self.references.values()))

    def test_splitting_ignores_headings_inside_code_blocks(self):
        pages, anchors = agent_skill.split_manual(
            "# T\n## Commands\n### start\n```sh\n## not a heading\n```\n"
            "#### Deep part\ntext\n## Other\nbody\n"
        )
        self.assertEqual(sorted(pages), ["commands/start.md", "topics/other.md"])
        self.assertIn("## not a heading", pages["commands/start.md"][1])
        self.assertEqual(anchors["deep-part"], "commands/start.md")

    def test_missing_manual_or_guide_yields_no_skill_and_no_error(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(agent_skill.skill_files(empty, "1"), {})

    def test_skill_sources_are_installed_and_packaged(self):
        for name in ("agent_skill.py", "agent_skill.md"):
            self.assertIn(name, installation.CORE_RUNTIME_FILES)
        self.assertIn(agent_skill.MANUAL, installation.MANUAL_FILES)
        self.assertLessEqual(set(agent_skill.GUIDES), set(installation.MANUAL_FILES))

    @unittest.skipIf(sys.version_info < (3, 11), "reads pyproject.toml with tomllib")
    def test_skill_guide_is_package_data(self):
        import tomllib

        project = tomllib.loads((APP / "pyproject.toml").read_text())
        self.assertIn(
            "agent_skill.md", project["tool"]["setuptools"]["package-data"]["oc_box"]
        )


class SkillDeliveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-skill-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.host = self.root / "xdg/opencode"
        self.host.mkdir(parents=True, mode=0o700)
        environment = patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.host.parent)})
        environment.start()
        self.addCleanup(environment.stop)

    def payload(self, release="2.5.1", **options):
        data = {"home": "/home/example", "opencode_version": release}
        return box.config_archive(data, **options)

    def test_every_launch_payload_carries_the_skill_and_points_to_it(self):
        for release in ("1.19.5", "2.5.1"):
            for options in ({}, {"standalone": True}, {"history_only": True}):
                with self.subTest(release=release, options=options):
                    members = _members(self.payload(release, **options))
                    self.assertIn("name: oc-box-guide", members[PREFIX + "SKILL.md"])
                    self.assertIn(PREFIX + "references/index.md", members)
                    note = members["AGENTS.md"]
                    self.assertIn("Load the `oc-box-guide` skill", note)
                    self.assertIn("run on the user's computer", note)

    def test_user_skills_are_kept_and_the_built_in_yields_its_own_name(self):
        for name, added in (
            ("skills/oc-box/SKILL.md", True),
            ("skills/oc-box.md", True),
            ("skills/oc-box-guide/SKILL.md", False),
            ("skills/oc-box-guide.md", False),
            ("skills", False),
        ):
            with self.subTest(name=name):
                target = self.host / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# Mine\n")
                members = _members(self.payload())
                self.assertEqual(members[name], "# Mine\n")
                self.assertEqual(PREFIX + "references/index.md" in members, added)
                target.unlink()
                if (self.host / "skills").is_dir():
                    for leftover in sorted((self.host / "skills").rglob("*"))[::-1]:
                        leftover.rmdir()
                    (self.host / "skills").rmdir()

    def test_a_standalone_note_written_before_the_skill_gains_the_pointer_once(self):
        home = self.root / "older"
        agents = home / ".config/opencode/AGENTS.md"
        agents.parent.mkdir(parents=True)
        before = "# Mine\n\n# oc-box environment for this launch\nOld note, edited.\n"
        agents.write_text(before)
        payload = self.payload(standalone=True)
        for _ in range(2):
            sync_config.sync_config(home, payload, "2.5.1", standalone=True)
        text = agents.read_text()
        self.assertTrue(text.startswith(before))
        self.assertEqual(text.count("Load the `oc-box-guide` skill"), 1)
        self.assertEqual(text.count("run on the user's computer"), 1)
        self.assertEqual(text.count("# oc-box environment for this launch"), 1)

    def test_standalone_sync_updates_the_skill_and_never_fails_on_odd_paths(self):
        def sync(home, text):
            sync_config.sync_config(
                home,
                _archive(
                    {
                        PREFIX + "SKILL.md": text.encode(),
                        PREFIX + f"references/{text}.md": text.encode(),
                    }
                ),
                "2.5.1",
                standalone=True,
            )

        home = self.root / "managed"
        config = home / ".config/opencode"
        (config / "skills/oc-box").mkdir(parents=True)
        (config / "skills/oc-box/SKILL.md").write_text("mine\n")
        sync(home, "old")
        sync(home, "new")
        skill = config / agent_skill.SKILL_DIR
        self.assertIn("new", (skill / "SKILL.md").read_text())
        self.assertEqual(
            sorted(p.name for p in (skill / "references").iterdir()), ["new.md"]
        )
        self.assertEqual((config / "skills/oc-box/SKILL.md").read_text(), "mine\n")

        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        for kind in ("skills-file", "skills-link", "guide-file", "guide-link"):
            with self.subTest(kind=kind):
                home = self.root / kind
                config = home / ".config/opencode"
                config.mkdir(parents=True)
                odd = config / (
                    "skills" if kind.startswith("skills") else agent_skill.SKILL_DIR
                )
                odd.parent.mkdir(exist_ok=True)
                if kind.endswith("file"):
                    odd.write_text("mine\n")
                else:
                    odd.symlink_to(elsewhere)
                sync(home, "new")
                self.assertTrue(odd.is_symlink() or odd.read_text() == "mine\n")
                self.assertEqual(list(elsewhere.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
