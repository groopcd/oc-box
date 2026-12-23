"""Write the run facts a stopped coordinator leaves in the workspace registry."""

import json
import os

READY, FAILED = "F-" + "a" * 16, "F-" + "b" * 16


def save_runs(registration_folder):
    """Save one ready and one failed run beside ``workspace.json``."""
    facts = {
        "reason": None,
        "source": "textual",
        "created_at": 1_700_000_000,
        "base": "a" * 40,
        "head": "b" * 40,
        "approval": "ask",
        "permissions": "ask",
        "max_agents": 3,
        "models": dict.fromkeys(("planner", "builder", "reviewer"), "example/model"),
        "paused": False,
        "checks_passed": True,
        "reviews": [],
        "agents": [],
        "removed": False,
    }
    runs = [
        {**facts, "id": FAILED, "state": "failed", "reason": "checks"},
        {**facts, "id": READY, "state": "ready"},
    ]
    folder = registration_folder / "factory"
    folder.mkdir(mode=0o700)
    path = folder / "orch-v1.json"
    path.write_text(json.dumps({"version": 1, "runs": runs}))
    os.chmod(path, 0o600)
    return path
