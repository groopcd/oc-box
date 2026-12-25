"""Call the host-open mount check step by step and time every Podman query.

Run with PYTHONPATH pointing at the oc-box source under test.
usage: diagnose.py PROJECT
"""

import inspect
import json
import os
import sys
import time
import traceback

from oc_box import file_preview, file_preview_host, history_recovery
from oc_box import oc_box as box

project = os.path.realpath(sys.argv[1])
data = next(
    record
    for record in (box.read_json(path) for path in box.workspace_paths())
    if record.get("project") == project
)
print("opencode", data.get("opencode_version"), "ready", data.get("ready"))
original = box.podman


def timed(*args, **kwargs):
    start = time.monotonic()
    what = " ".join(str(a) for a in args[:3] if len(str(a)) < 40)
    try:
        result = original(*args, **kwargs)
    except BaseException as error:
        print(
            f"  podman {what}: {type(error).__name__} after {time.monotonic() - start:.2f}s"
        )
        raise
    print(
        f"  podman {what}: rc={result.returncode} {time.monotonic() - start:.2f}s"
        f" limit={kwargs.get('timeout')}"
    )
    return result


box.podman = timed


def call(function, *args, **kwargs):
    accepted = inspect.signature(function).parameters
    return function(*args, **{k: v for k, v in kwargs.items() if k in accepted})


connection = {"version": data["opencode_version"], "workspace": data["id"]}
for label, seconds in (("unlimited", 600), ("Studio limit 10s", 10)):
    print(f"--- {label}")
    start = time.monotonic()
    try:
        with history_recovery.budget(seconds):
            binding = call(
                file_preview.client_binding, box, data, connection, notify=False
            )
            print("binding verified:", binding is not None)
            if binding is not None:
                refusals = []
                sources = call(
                    file_preview.host_export_mounts,
                    box,
                    data,
                    binding[0],
                    refusals=refusals,
                )
                print(
                    "mount sources:",
                    None if sources is None else len(sources),
                    "refusals:",
                    refusals,
                )
                if sources is not None:
                    print(
                        "staging readiness:",
                        file_preview_host.readiness_reason(host_mounts=sources),
                    )
    except Exception:
        traceback.print_exc()
    print(f"{label}: total {time.monotonic() - start:.2f}s")

print("--- containers")
box.podman = original
listing = box.podman(
    "ps", "--all", "--quiet", "--no-trunc", capture=True, check=False, private=True
)
for ident in listing.stdout.splitlines():
    result = box.podman(
        "container", "inspect", ident, capture=True, check=False, private=True
    )
    item = json.loads(result.stdout)[0]
    state = item["State"]
    print("container", state.get("Status"), "pid", state.get("Pid"))
    for mount in item.get("Mounts", []):
        print(
            "  mount",
            mount.get("Type"),
            mount.get("Destination"),
            "<-",
            mount.get("Source"),
            "rw" if mount.get("RW") else "ro",
        )
    exposure = getattr(file_preview_host, "staging_exposure", None)
    if exposure and state.get("Pid"):
        try:
            print("  staging exposed:", exposure(state["Pid"]))
        except Exception:
            traceback.print_exc()
