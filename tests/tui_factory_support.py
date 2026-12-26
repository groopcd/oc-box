"""The dashboard backend the Textual Factory tests share."""

import importlib.util
from types import SimpleNamespace

from oc_box.tui import DemoBackend

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))

WORKSPACE = "a" * 32
OTHER = "c" * 32


class _Backend(DemoBackend):
    def __init__(self, root):
        self.root = root
        self.box = SimpleNamespace(
            state_root=lambda: root, find_workspace=self.find_workspace
        )
        self.state = "running"

    def find_workspace(self, *, workspace_id):
        return self.root / "workspace.json", {"id": workspace_id}

    def collect(self, *, scan_storage=False):
        report = super().collect(scan_storage=scan_storage)
        first = report["workspaces"][0]
        first["state"] = self.state
        report["workspaces"].append(
            dict(
                first,
                workspace_id=OTHER,
                project="/home/demo/projects/other",
                state="running",
            )
        )
        return report
