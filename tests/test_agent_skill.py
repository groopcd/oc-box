import ast
import io
import json
import os
from pathlib import Path
import posixpath
import re
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from oc_box import agent_skill, installation, oc_box as box, sync_config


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
        # OpenCode names the skill after the folder holding SKILL.md, and the
        # standalone sync must own the same outer folder the launcher writes.
        self.assertEqual(posixpath.basename(agent_skill.SKILL_DIR), "oc-box")
        outer = posixpath.basename(posixpath.dirname(agent_skill.SKILL_DIR))
        self.assertIn(f'"{outer}"', Path(sync_config.__file__).read_text())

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
        for path, text in self.references.items():
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if "://" in target or target.startswith(("#", "mailto:")):
                    continue
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(path), target.split("#")[0])
                )
                with self.subTest(path=path, target=target):
                    self.assertIn(resolved, self.references)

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
        project = tomllib.loads((APP / "pyproject.toml").read_text())
        self.assertIn(
            "agent_skill.md", project["tool"]["setuptools"]["package-data"]["oc_box"]
        )
        self.assertIn(agent_skill.MANUAL, installation.MANUAL_FILES)
        self.assertLessEqual(set(agent_skill.GUIDES), set(installation.MANUAL_FILES))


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
                    self.assertIn("name: oc-box", members[PREFIX + "SKILL.md"])
                    self.assertIn(PREFIX + "references/index.md", members)
                    note = members["AGENTS.md"]
                    self.assertIn("Load the `oc-box` skill", note)
                    self.assertIn("run on the user's computer", note)

    def test_a_host_skill_of_the_same_name_is_left_as_the_user_wrote_it(self):
        for name in ("skills/oc-box/SKILL.md", "skills/oc-box.md"):
            with self.subTest(name=name):
                target = self.host / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# Mine\n")
                members = _members(self.payload())
                mine = {k: v for k, v in members.items() if k.startswith("skills/")}
                self.assertEqual(mine, {name: "# Mine\n"})
                target.unlink()

    def test_standalone_sync_updates_its_own_skill_and_keeps_a_user_skill(self):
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
        skill = home / ".config/opencode" / agent_skill.SKILL_DIR
        sync(home, "old")
        sync(home, "new")
        self.assertIn("new", (skill / "SKILL.md").read_text())
        self.assertEqual(
            sorted(p.name for p in (skill / "references").iterdir()), ["new.md"]
        )
        for kind in ("directory", "file", "link", "linked-skills-folder"):
            with self.subTest(kind=kind):
                home = self.root / kind
                skills = home / ".config/opencode/skills"
                if kind == "linked-skills-folder":
                    (self.root / "shared").mkdir()
                    skills.parent.mkdir(parents=True)
                    skills.symlink_to(self.root / "shared")
                else:
                    skills.mkdir(parents=True)
                if kind == "linked-skills-folder":
                    mine = self.root / "shared/keep.md"
                elif kind == "directory":
                    (skills / "oc-box").mkdir()
                    mine = skills / "oc-box/SKILL.md"
                elif kind == "file":
                    mine = skills / "oc-box.md"
                else:
                    (self.root / "elsewhere").mkdir()
                    (skills / "oc-box").symlink_to(self.root / "elsewhere")
                    mine = self.root / "elsewhere/SKILL.md"
                mine.write_text("mine\n")
                sync(home, "new")
                self.assertEqual(mine.read_text(), "mine\n")
                # No second skill of the same name is added beside the user's.
                self.assertFalse((skills / "oc-box-managed").exists())


if __name__ == "__main__":
    unittest.main()
