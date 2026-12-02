"""Optional host control center entrypoint; importing this needs only stdlib."""

import argparse
import importlib.util
import os
from pathlib import Path
import sys


def parser():
    result = argparse.ArgumentParser(
        prog="oc-box tui",
        description="Browse workspace resources, sessions, terminals, logs, storage and backups in the dashboard. Requires the optional TUI extra and an interactive terminal.",
    )
    selectors = result.add_mutually_exclusive_group()
    selectors.add_argument(
        "--project",
        type=Path,
        metavar="PATH",
        help="initially select a registered host project directory",
    )
    selectors.add_argument(
        "--workspace",
        metavar="ID",
        help="initially select a registered workspace by ID",
    )
    result.add_argument(
        "--read-only",
        action="store_true",
        help="disable session/storage changes, backup mutations and terminal attachment; allow archive inspection",
    )
    result.add_argument(
        "--demo",
        action="store_true",
        help="run a synthetic read-only preview; ignores workspace selectors and also works inside oc-box",
    )
    return result


def cli(box, arguments):
    args = parser().parse_args(arguments)
    if not args.demo and os.environ.get("OC_BOX_CONTAINER") == "1":
        raise box.BoxError(
            "Run 'oc-box tui' on the host; --demo previews synthetic data only."
        )
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise box.BoxError("oc-box tui requires an interactive terminal (TTY).")
    if not args.demo and os.geteuid() == 0:
        raise box.BoxError("Run oc-box tui as your regular host user, without sudo.")
    # GitHub releases have an explicit, immutable optional dependency directory.
    bundled = box.PACKAGE / "tui-deps"
    if bundled.is_dir() and not bundled.is_symlink():
        sys.path.insert(0, str(bundled))
    if any(importlib.util.find_spec(name) is None for name in ("textual", "pyte")):
        raise box.BoxError(
            "Optional TUI dependencies are missing. Install 'oc-box[tui]' with uv/pipx, "
            "or run 'oc-box upgrade --devel --tui'. No packages were installed."
        )
    try:
        if __package__:
            from .tui_app import DashboardApp
            from .tui_backend import DashboardBackend
        else:
            from tui_app import DashboardApp
            from tui_backend import DashboardBackend
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.split(".")[0] in ("textual", "rich", "pyte"):
            raise box.BoxError(
                "Optional TUI dependencies are missing. Install 'oc-box[tui]' with uv/pipx, "
                "or run 'oc-box upgrade --devel --tui'. No packages were installed."
            ) from None
        raise
    backend = PressureDemoBackend() if args.demo else DashboardBackend(box)
    selected = None
    if not args.demo and (args.workspace or args.project):
        _path, data = box.find_workspace(args.project, args.workspace)
        if data is None:
            raise box.BoxError("No registered workspace matches the TUI selector.")
        selected = data["id"]
    return (
        DashboardApp(
            backend,
            read_only=args.read_only or args.demo,
            selected=selected,
            demo=args.demo,
        ).run()
        or 0
    )


class DemoBackend:
    """Fixed sample readings; never touches real workspace or host collectors."""

    box = None

    def inventory(self):
        return []

    def collect(self, *, scan_storage=False):
        from datetime import datetime, timezone

        gib = 1024**3
        return {
            "sampled_at": datetime.now(timezone.utc).isoformat(),
            "host": {
                "cpu_percent": 24,
                "memory_bytes": 6 * gib,
                "memory_total_bytes": 16 * gib,
                "swap_bytes": 0,
                "swap_total_bytes": 2 * gib,
                "filesystem": {
                    "total_bytes": 256 * gib,
                    "used_bytes": 90 * gib,
                    "free_bytes": 166 * gib,
                },
            },
            "workspaces": [
                {
                    "workspace_id": "a" * 32,
                    "project": "/home/demo/projects/example",
                    "container_project": "/home/demo/projects/example",
                    "distro": "debian",
                    "state": "running",
                    "project_status": "present",
                    "container_id": "b" * 64,
                    "container_name": "oc-box-example",
                    "image": "debian:stable",
                    "session_id": "ses_demo",
                    "recorded_sessions": 12,
                    "limits": {"cpu_cores": 4, "memory_bytes": 8 * gib, "pids": 2048},
                    "configured_limits": {
                        "cpu_cores": "4",
                        "memory_bytes": 8 * gib,
                        "pids": 2048,
                    },
                    "effective_limits": {
                        "cpu_cores": 4,
                        "memory_bytes": 8 * gib,
                        "pids": 2048,
                    },
                    "metrics": {"cpu_percent": 42, "memory_bytes": 2 * gib, "pids": 32},
                    "storage": {
                        "project_bytes": 2 * gib if scan_storage else None,
                        "private_home_bytes": 4 * gib if scan_storage else None,
                        "writable_layer_bytes": gib if scan_storage else None,
                        "project_filesystem": {
                            "free_bytes": 166 * gib,
                            "total_bytes": 256 * gib,
                        },
                    },
                    "mounts": [
                        {
                            "type": "bind",
                            "source": "/home/demo/projects/example",
                            "destination": "/home/demo/projects/example",
                            "writable": True,
                        }
                    ],
                    "notes": [
                        "Synthetic preview. No host resources or sessions were accessed."
                    ],
                }
            ],
        }

    def scan_storage(self, workspace):
        return self.collect(scan_storage=True)["workspaces"][0]

    def logs(self, workspace=None):
        if __package__:
            from .tui_logs import LogEntry
        else:
            from tui_logs import LogEntry
        return [
            LogEntry(
                "2026-01-01T12:00:00Z", "oc-box", "info", "Synthetic dashboard started"
            ),
            LogEntry(
                "2026-01-01T12:00:01Z", "podman", "info", "Synthetic container ready"
            ),
        ]


class PressureDemoBackend(DemoBackend):
    """Illustrate both pressure views without changing the report contract."""

    def collect(self, *, scan_storage=False):
        from copy import deepcopy
        from datetime import datetime

        gib = 1024**3
        started = "2026-01-01T12:00:00+00:00"
        observed = "2026-01-01T12:01:00+00:00"
        observed_at = int(datetime.fromisoformat(observed).timestamp())
        report = super().collect(scan_storage=scan_storage)
        report["sampled_at"] = observed
        report["host"].update(memory_bytes=15 * gib, memory_total_bytes=32 * gib)
        template = report["workspaces"].pop()

        def reading(
            used, limit, level="healthy", *, peak=None, saved=None, ceiling=None
        ):
            return {
                "used": used,
                "limit": limit,
                "headroom": None if limit is None else limit - used,
                "limit_kind": "unlimited" if limit is None else "finite",
                "level": level,
                "peak": peak,
                "saved": limit if saved is None else saved,
                "mode": "auto" if ceiling is not None else "off",
                **({"ceiling": ceiling} if ceiling is not None else {}),
            }

        samples = (
            (
                "api-gateway",
                "debian",
                "critical",
                {
                    "tasks": {
                        **reading(
                            3980, 4096, "critical", peak=4096, saved=2048, ceiling=4608
                        ),
                        "denials": 75,
                        "new_denials": 3,
                        "denial_scope": "local",
                        "increase_room": 1024,
                    },
                    "cpu": reading(2750, 4000, saved=3500, ceiling=6000),
                    "memory": reading(5 * gib, 8 * gib, peak=6 * gib),
                    "swap": reading(0, gib),
                },
                {"resource": "tasks", "outcome": "applied"},
            ),
            (
                "build-runner",
                "fedora",
                "warning",
                {
                    "tasks": reading(184, 2048, peak=212),
                    "cpu": reading(1850, 4000),
                    "memory": reading(
                        7 * gib, 8 * gib, "warning", peak=7 * gib, ceiling=12 * gib
                    )
                    | {"increase_room": 2 * gib},
                    "swap": reading(gib // 2, 2 * gib),
                },
                None,
            ),
            (
                "docs-site",
                "alpine",
                "healthy",
                {
                    "tasks": reading(32, 2048, peak=38),
                    "cpu": reading(420, 4000),
                    "memory": reading(2 * gib, 8 * gib, peak=3 * gib),
                    "swap": reading(0, None),
                },
                None,
            ),
            ("gpu-worker", "ubuntu", "unavailable", None, None),
            (
                "archived-job",
                "debian",
                None,
                {
                    "tasks": reading(64, 2048),
                    "cpu": reading(980, 4000),
                    "memory": reading(7 * gib, 8 * gib, "warning", peak=7 * gib),
                    "swap": reading(0, gib),
                },
                None,
            ),
        )
        for index, (name, distro, level, resources, action) in enumerate(samples, 1):
            item = deepcopy(template)
            project = "/home/demo/projects/" + name
            item.update(
                workspace_id=f"{index:032x}",
                project=project,
                container_project=project,
                distro=distro,
                state="running" if level else "stopped",
                container_id=f"{index:064x}",
                container_name="oc-box-" + name,
                image=distro + ":synthetic",
                session_id="ses_demo_" + name.replace("-", "_"),
                started_at=started,
                pressure=None,
                metrics=None,
            )
            item["mounts"][0].update(source=project, destination=project)
            if resources is not None:
                tasks, cpu, memory = (
                    resources[key] for key in ("tasks", "cpu", "memory")
                )
                for key in ("limits", "effective_limits", "configured_limits"):
                    field = "saved" if key == "configured_limits" else "limit"
                    item[key] = {
                        "cpu_cores": cpu[field] / 1000,
                        "memory_bytes": memory[field],
                        "pids": tasks[field],
                        "swap_bytes": resources["swap"][field],
                    }
                if level:
                    item["metrics"] = {
                        "cpu_percent": cpu["used"] / 10,
                        "memory_bytes": memory["used"],
                        "pids": tasks["used"],
                    }
                item["pressure" if level else "last_pressure"] = {
                    "version": 1,
                    "container": item["container_id"],
                    "started_at": started,
                    "observed_at": observed_at,
                    "status": level or "warning",
                    "resources": resources,
                    **({"action": action} if action else {}),
                }
            report["workspaces"].append(item)
        return report

    def scan_storage(self, workspace):
        return next(
            item
            for item in self.collect(scan_storage=True)["workspaces"]
            if item["workspace_id"] == workspace
        )
