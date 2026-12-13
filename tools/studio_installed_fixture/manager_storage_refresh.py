"""Separate read-only Storage inventory and measurement actions on the stock tab.

The browser display is informational only. Independent host evidence verifies
the actual workspace/volume/store inventory, byte counts (strictly separating
Unknown from 0), running container generation, and absence of removal controls.
"""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import re
from time import monotonic, sleep
from weakref import finalize, ref

from . import stock_window as ax
from .x11_delivery import Target
from .xorg_click_supervisor import _STORAGE_MEASURE_ROLE as MEASURE_ROLE
from .xorg_click_supervisor import _STORAGE_REFRESH_ROLE as ROLE
from .xorg_click_trace import RoutedClick


LABEL = "Refresh storage"
MEASURE_LABEL = "Measure usage"
_CATEGORY = "stock-storage-view-unverified"
_HOST_CATEGORY = "stock-storage-host-scan-evidence-unavailable"
_IDLE = "No snapshot requested."
_PENDING = "Reading workspace snapshot…"
_DONE = "Snapshot returned."
_MEASURING = "Measuring workspace usage…"
_MEASURED = "Storage measurement returned. Unknown sizes have no verified reading."
_PENDING_STATES = (_PENDING, _MEASURING)
_RESULT_STATES = (_DONE, _MEASURED)
_WAIT = 12
_MAX_DRIFT_BYTES = 64 * 1024 * 1024
_MAX_SAFE_INT = 2**53 - 1
_HEX64 = re.compile(r"[a-f0-9]{64}")
_ROOTS = (
    ax.MarkupStep("div", ax._STRUCTURE, ("id", "studio-status")),
    ax.MarkupStep("section", ax._STRUCTURE),
)
_CARD = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-card"), True)
_HEAD = ax.MarkupStep("header", ax._STRUCTURE, ("class", "workspace-manager-view-head"))
_BAR = ax.MarkupStep("div", ax._STRUCTURE, ("class", "workspace-manager-toolbar"), True)
_BUTTON = {"tag": "button", "class": "workspace-action"}
_TABLE = ax.MarkupStep(
    "table", frozenset({"table"}), ("class", "workspace-manager-table")
)
_SCROLL = ax.MarkupStep(
    "div",
    ax._STRUCTURE | {"scroll pane"},
    ("class", "workspace-manager-table-scroll"),
    True,
)
_READINGS = (
    "Sampled (UTC)",
    "Project directory",
    "Private home",
    "Writable container layer",
    "Root filesystem (may include shared layers)",
    "Private home size",
    "Project size",
)
_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})? UTC"
)
_AMOUNT = re.compile(r"(0|[1-9][0-9]{0,15}) B")
_HUMAN_AMOUNT = re.compile(r"([0-9]+(?:\.[0-9]{1,2})?) (KiB|MiB|GiB|TiB|PiB)")
_UNIT_SCALE = {
    "KiB": 1024,
    "MiB": 1024**2,
    "GiB": 1024**3,
    "TiB": 1024**4,
    "PiB": 1024**5,
}

_BROWSER_MEASUREMENTS: dict[int, tuple[ref, tuple]] = {}
_HOST_EVIDENCE: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_STORAGE: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_REMOVAL: dict[int, tuple[ref, tuple]] = {}


def _record(store, obj, provenance):
    key = id(obj)
    store[key] = (ref(obj), provenance)
    finalize(obj, store.pop, key, None)


def _lookup(store, obj):
    entry = store.get(id(obj))
    if entry is None:
        return None
    owner, provenance = entry
    return provenance if owner() is obj else None


def is_verified_host_evidence(obj):
    return type(obj) is HostStorageEvidence and _lookup(_HOST_EVIDENCE, obj) is not None


def is_verified_storage_measurement(obj):
    return (
        type(obj) is VerifiedStorageMeasurement
        and _lookup(_VERIFIED_STORAGE, obj) is not None
    )


def is_verified_removal_no_effect(obj):
    return (
        type(obj) is StorageRemovalNoEffectObservation
        and _lookup(_VERIFIED_REMOVAL, obj) is not None
    )


class StorageHostEvidenceUnavailable(ValueError):
    """Independent host storage inventory/size-scan evidence is missing or mismatched."""


@dataclass(frozen=True, repr=False)
class HostStorageEvidence:
    """Independent host measurement of the exact pinned workspace and store."""

    workspace_id: str
    container_id: str
    generation: tuple[str, int]
    project_present: bool
    private_home_present: bool
    writable_layer_bytes: int | None
    rootfs_bytes: int | None
    private_home_bytes: int | None
    project_bytes: int | None

    def sizes(self):
        return (
            self.writable_layer_bytes,
            self.rootfs_bytes,
            self.private_home_bytes,
            self.project_bytes,
        )


@dataclass(frozen=True)
class VerifiedStorageMeasurement:
    """Confirmed match between browser Storage display and independent host scan."""

    workspace_id: str
    container_id: str
    generation: tuple[str, int]
    writable_layer_reported: bool
    root_filesystem_reported: bool
    private_home_reported: bool
    project_reported: bool


@dataclass(frozen=True)
class StorageRemovalNoEffectObservation:
    """Confirmed absence of Storage removal controls and exact resource survival."""

    workspace_id: str
    container_id: str
    generation: tuple[str, int]
    no_removal_control: bool
    resources_preserved: bool


@dataclass(frozen=True)
class BrowserStorageMeasurement:
    """Which numeric fields the Stock panel displayed; no byte counts in repr."""

    writable_layer_reported: bool
    root_filesystem_reported: bool
    private_home_reported: bool
    project_reported: bool

    def __post_init__(self):
        if not all(
            type(value) is bool
            for value in (
                self.writable_layer_reported,
                self.root_filesystem_reported,
                self.private_home_reported,
                self.project_reported,
            )
        ):
            raise ValueError("stock-storage-browser-projection-unverified")

    def require_host_evidence(self, host_evidence=None, *, max_drift_bytes=0):
        """Compare browser Storage readings against independent host measurements.

        Strictly distinguishes Unknown (None) from 0 B (0), rejects unissued or
        hand-constructed measurements/evidence, and fails closed on mismatch or
        when no actual size reading was verified.
        """
        browser_provenance = _lookup(_BROWSER_MEASUREMENTS, self)
        host_provenance = (
            _lookup(_HOST_EVIDENCE, host_evidence)
            if type(host_evidence) is HostStorageEvidence
            else None
        )
        if (
            browser_provenance is None
            or host_provenance is None
            or type(max_drift_bytes) is not int
            or not 0 <= max_drift_bytes <= _MAX_DRIFT_BYTES
            or host_evidence.project_present is not True
            or host_evidence.private_home_present is not True
        ):
            raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
        browser_sizes, reported = browser_provenance
        expected_reported = (
            self.writable_layer_reported,
            self.root_filesystem_reported,
            self.private_home_reported,
            self.project_reported,
        )
        host_sizes = host_evidence.sizes()
        if (
            reported != expected_reported
            or tuple(value is not None for value in browser_sizes) != expected_reported
            or not any(value is not None for value in host_sizes)
        ):
            raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
        for browser_value, host_value in zip(browser_sizes, host_sizes, strict=True):
            if (browser_value is None) != (host_value is None):
                raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
            if host_value is None:
                continue
            if (
                type(browser_value) is not int
                or type(host_value) is not int
                or not 0 <= browser_value <= _MAX_SAFE_INT
                or not 0 <= host_value <= _MAX_SAFE_INT
                or (browser_value == 0) != (host_value == 0)
                or abs(browser_value - host_value) > max_drift_bytes
            ):
                raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
        verified = VerifiedStorageMeasurement(
            workspace_id=host_evidence.workspace_id,
            container_id=host_evidence.container_id,
            generation=host_evidence.generation,
            writable_layer_reported=self.writable_layer_reported,
            root_filesystem_reported=self.root_filesystem_reported,
            private_home_reported=self.private_home_reported,
            project_reported=self.project_reported,
        )
        _record(
            _VERIFIED_STORAGE,
            verified,
            (
                host_evidence.workspace_id,
                host_evidence.container_id,
                host_evidence.generation,
            ),
        )
        return verified


def _require(ok):
    ax._require(ok, _CATEGORY)


def _checked_bytes(value):
    if type(value) is int and 0 <= value <= _MAX_SAFE_INT:
        return value
    return None


def sample_host_storage(
    original, *, podman_sha256, deadline, engine=None, measure_directory=None
):
    """Independently measure the pinned workspace's container, volume, and directories."""
    from contextlib import ExitStack
    import os
    from pathlib import Path
    import subprocess

    from oc_box import (
        entrypoint_migration,
        history_overlap_engine,
        history_recovery,
        oc_box as box,
        status_report,
    )

    from . import provider_profile as profile
    from .workspace_setup import PreparedSendWorkspace, _require_engine

    def fail():
        raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)

    try:
        if (
            type(original) is not PreparedSendWorkspace
            or type(podman_sha256) is not str
            or _HEX64.fullmatch(podman_sha256) is None
            or type(deadline) not in (int, float)
            or monotonic() >= deadline
        ):
            fail()
        stage = original.staged
        directory, home = stage._paths
        deadline = min(deadline, monotonic() + 20)
        binding = stage.binding()

        def check_registration(active_engine, *, with_size):
            path, data = box.find_workspace(directory)
            if not (
                path == original.path
                and data["id"] == original.workspace_id
                and data["project"] == directory
                and data["image"] == stage._image
                and data["opencode_version"] == "2.4.1"
                and data["ready"] is True
                and Path(home).parts[-2:] == (data["home_volume"], "_data")
                and status_report.project_condition(data)
                == ("present", original.workspace_id)
            ):
                fail()
            active_engine.recheck()
            row = None
            if with_size and hasattr(active_engine, "_json"):
                try:
                    rows = active_engine._json(
                        ("container", "inspect", "--size", "--", original.container_id),
                        deadline,
                    )
                    if type(rows) is list and len(rows) == 1 and type(rows[0]) is dict:
                        row = rows[0]
                except Exception:
                    row = None
            if row is None:
                row = active_engine.inspect(original.container_id, deadline)
            if not (
                type(row) is dict
                and row.get("Id") == original.container_id
                and row.get("Name") == data["container"]
                and row.get("Image", "").removeprefix("sha256:") == stage._image
                and history_recovery.verified_container_state(row, running=True)
                and type(row["State"]["StartedAt"]) is str
                and bool(row["State"]["StartedAt"])
                and type(row["State"]["Pid"]) is int
                and row["State"]["Pid"] > 1
                and row["HostConfig"]["NetworkMode"] == "none"
                and len(row["Mounts"]) == 2
                and all(mount["RW"] is True for mount in row["Mounts"])
                and history_recovery.passive_workspace_mounts(box, data, row)
                == (directory, directory, home, data["home"])
            ):
                fail()
            volume = active_engine.inspect_volume(data["home_volume"], deadline)
            if not (
                type(volume) is dict
                and volume.get("Name") == data["home_volume"]
                and volume.get("Driver") == "local"
                and volume.get("Mountpoint") == home
                and (volume.get("Labels") or {}).get(box.LABEL) == original.workspace_id
                and volume.get("Options") in (None, {})
            ):
                fail()
            return data, row, (row["State"]["StartedAt"], row["State"]["Pid"])

        def pinned_measure(active_engine, path_str, *, private):
            if measure_directory is not None:
                value = measure_directory(path_str, private=private)
                if type(value) is tuple and len(value) == 2:
                    value = value[0]
                return _checked_bytes(value)
            target = Path(path_str)
            if not target.is_absolute() or ".." in target.parts:
                fail()
            flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
            fd = os.open("/", flags)
            try:
                for part in target.parts[1:]:
                    next_fd = os.open(part, flags, dir_fd=fd)
                    os.close(fd)
                    fd = next_fd
                pinned = os.fstat(fd)
                if not os.path.samestat(
                    pinned, os.stat(path_str, follow_symlinks=False)
                ):
                    fail()

                def run(command, *, timeout, **_):
                    remaining = min(timeout, deadline - monotonic())
                    if remaining <= 0:
                        fail()
                    argv = [*command[:-1], "."]
                    if (
                        private
                        and argv
                        and argv[0] == "podman"
                        and hasattr(active_engine, "command_path")
                    ):
                        argv[0] = active_engine.command_path()
                    env = (
                        dict(active_engine.environment)
                        if hasattr(active_engine, "environment")
                        else None
                    )
                    proc = subprocess.run(
                        argv,
                        cwd=f"/proc/self/fd/{fd}",
                        pass_fds=(fd,),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=remaining,
                        stdin=subprocess.DEVNULL,
                    )
                    if not os.path.samestat(
                        pinned, os.stat(path_str, follow_symlinks=False)
                    ):
                        fail()
                    if (
                        proc.returncode
                        or re.fullmatch(r"[0-9]{1,16}\t\.\n", proc.stdout) is None
                    ):
                        return subprocess.CompletedProcess(command, 1, stdout="")
                    return proc

                measured, _ = status_report.directory_bytes(
                    path_str, private=private, run=run
                )
                return _checked_bytes(measured)
            finally:
                os.close(fd)

        with ExitStack() as stack:
            if engine is None:
                active = stack.enter_context(
                    history_overlap_engine.pin_local_witness_engine(
                        entrypoint_migration.engine_environment(box)
                    )
                )
                _require_engine(active, original.store, podman_sha256)
            else:
                active = engine
            _, row_before, generation = check_registration(active, with_size=True)
            writable = _checked_bytes(row_before.get("SizeRw"))
            rootfs = _checked_bytes(row_before.get("SizeRootFs"))
            with profile.pin_staged_profile(
                directory,
                home,
                workspace_id=original.workspace_id,
                image_id=stage._image,
                expected=binding,
                deadline=deadline,
            ):
                project_bytes = pinned_measure(active, directory, private=False)
                home_bytes = pinned_measure(active, home, private=True)
                if stage.binding() != binding:
                    fail()
            _, _, generation_after = check_registration(active, with_size=False)
            if generation_after != generation or monotonic() >= deadline:
                fail()
        evidence = HostStorageEvidence(
            workspace_id=original.workspace_id,
            container_id=original.container_id,
            generation=generation,
            project_present=True,
            private_home_present=True,
            writable_layer_bytes=writable,
            rootfs_bytes=rootfs,
            private_home_bytes=home_bytes,
            project_bytes=project_bytes,
        )
        _record(
            _HOST_EVIDENCE,
            evidence,
            (original.workspace_id, original.container_id, generation),
        )
        return evidence
    except StorageHostEvidenceUnavailable:
        raise
    except Exception:
        raise StorageHostEvidenceUnavailable(_HOST_CATEGORY) from None


def _card(tree, document, original):
    read = tree.read
    scope = ax._studio_view_path(tree, document, original)
    mount, panel = tree.path(scope[1], _ROOTS)[1:]
    header = tree.locate(panel, _HEAD)
    parent = panel if header is None else header
    heading = tree.path(parent, (ax.MarkupStep("h2", frozenset({"heading"})),))[-1]
    _require(
        (header is None or ax._shown(read, header)) and read.name(heading) == "Storage"
    )
    card = tree.locate(panel, _CARD)
    if card is None:
        card = panel
    else:
        _require(ax._shown(read, card))
    bar = tree.path(card, (_BAR,))[-1]
    choices = {}
    for node, role in tree.children(bar):
        if (
            role == "push button"
            and read.markup(node) == _BUTTON
            and ax._shown(read, node)
        ):
            label = read.name(node)
            if label in (LABEL, MEASURE_LABEL):
                _require(label not in choices)
                choices[label] = node
    _require(choices.keys() == {LABEL, MEASURE_LABEL})
    return scope, mount, card, heading, bar, choices[LABEL], choices[MEASURE_LABEL]


def _notice(tree, card):
    nodes = [
        node
        for node, role in tree.children(card)
        if role == "status bar"
        and tree.read.markup(node) == {"tag": "p"}
        and ax._shown(tree.read, node)
    ]
    _require(len(nodes) == 1)
    (node,) = nodes
    text = _cell(tree, node)
    _require(text in (_IDLE, *_PENDING_STATES, *_RESULT_STATES))
    return node, text


def _readiness(read, button, measure, text):
    ready = (ax._ENABLED, ax._SENSITIVE)
    for node in (button, measure):
        state = read.state(node)
        _require(
            tuple(ax._has(state, bit) for bit in ready)
            == (text not in _PENDING_STATES,) * 2
        )


def hit(binding, target, deadline, *, original_url, enabled, previous=None):
    """Check the literal inventory action; never select Measure usage."""
    return _hit(
        binding, target, deadline, original_url, enabled, previous, measure=False
    )


def hit_measure(binding, target, deadline, *, original_url, enabled, previous=None):
    """Check the distinct measure action only after this card's inventory."""
    return _hit(
        binding, target, deadline, original_url, enabled, previous, measure=True
    )


def _hit(binding, target, deadline, original_url, enabled, previous, *, measure):
    _require(type(original_url) is str and type(enabled) is bool)
    with binding._observation(deadline=deadline) as read:
        document = binding._anchors.document
        tree = ax._TurnTree(read, document)
        path = _card(tree, document, original_url)
        card = path[2]
        refresh_, measure_ = path[-2:]
        notice, text = _notice(tree, card)
        _readiness(read, refresh_, measure_, text)
        result = (*path, notice)
        prior, pending, done = (
            (_DONE, _MEASURING, _MEASURED) if measure else (_IDLE, _PENDING, _DONE)
        )
        _require(
            text in ((prior,) if enabled else (prior, pending, done))
            and read.at_point(document, (target.root_x, target.root_y))
            == (measure_ if measure else refresh_)
            and (previous is None or result == previous)
        )
        if measure and enabled:
            _snapshot(tree, card, measured=False)
        return result


def _cell(tree, cell):
    read = tree.read
    _require(ax._shown(read, cell))
    children = tree.children(cell)
    if children:
        _require(len(children) == 1 and children[0][1] in ("static", "text"))
        leaf = children[0][0]
        _require(ax._shown(read, leaf) and not tree.children(leaf))
        return read.name(leaf)
    name = read.name(cell)
    if not name and getattr(read, "_document_url_attribute", None) == "DocURL":
        return read.text(cell)
    return name


def _snapshot_values(tree, card, *, measured):
    # The result has an anonymous wrapper; both it and the table's scrolling
    # wrapper may flatten. No traversal into any other panel or editor.
    wrapper = [
        node
        for node, role in tree.children(card)
        if role in ax._STRUCTURE and tree.read.markup(node) == {"tag": "div"}
    ]
    _require(len(wrapper) <= 1)
    parent = wrapper[0] if wrapper else card
    _require(ax._shown(tree.read, parent))
    table = tree.path(parent, (_SCROLL, _TABLE))[-1]
    read = tree.read
    _require(read.name(table) == "Workspace storage snapshot")
    rows = []
    for ref_node, role in tree.children(table):
        if role == "table row":
            rows.append(ref_node)
        elif role in ax._STRUCTURE | {"table row group"} and read.markup(ref_node).get(
            "tag"
        ) in (
            "thead",
            "tbody",
        ):
            children = tree.children(ref_node)
            _require(all(kind == "table row" for _, kind in children))
            rows.extend(child for child, _ in children)
        else:
            raise ax.WindowUnverified(_CATEGORY)
    _require(len(rows) == len(_READINGS) + 1)
    values = []
    for index, row in enumerate(rows):
        cells = tree.children(row)
        actual_roles = tuple(role for _, role in cells)
        if index == 0:
            _require(actual_roles == ("column header", "column header"))
        else:
            _require(
                actual_roles in (("row header", "table cell"), ("row header", "cell"))
            )
        heading, value = (_cell(tree, ref_node) for ref_node, _ in cells)
        if index == 0:
            _require((heading, value) == ("Reading", "Value"))
        else:
            _require(heading == _READINGS[index - 1])
            values.append(value)
    stamp, project, home, *sizes = values
    _require(_UTC.fullmatch(stamp) and project == home == "Present")
    parsed = []
    if measured:
        for size in sizes:
            if size == "Unknown":
                parsed.append(None)
            else:
                amount = _AMOUNT.fullmatch(size)
                if amount is not None:
                    exact = int(amount[1])
                else:
                    human = _HUMAN_AMOUNT.fullmatch(size)
                    _require(human is not None)
                    exact = round(float(human[1]) * _UNIT_SCALE[human[2]])
                _require(0 <= exact <= _MAX_SAFE_INT)
                parsed.append(exact)
    else:
        _require(sizes == ["Unknown"] * 4)
        parsed = [None, None, None, None]
    try:
        datetime.fromisoformat(stamp.removesuffix(" UTC"))
    except ValueError:
        raise ax.WindowUnverified(_CATEGORY) from None
    digest = sha256("\0".join((stamp, *sizes)).encode("ascii")).digest()
    reported = tuple(value is not None for value in parsed)
    return (table, tuple(rows), digest, reported), tuple(parsed)


def _snapshot(tree, card, *, measured):
    summary, _ = _snapshot_values(tree, card, measured=measured)
    return summary


def _state(tree, document, original, initial, *, with_sizes=False):
    path = _card(tree, document, original)
    _, mount, card, heading, _, refresh_, measure = path
    notice, text = _notice(tree, card)
    _readiness(tree.read, refresh_, measure, text)
    _require(
        (mount, card, heading, (refresh_, measure)) == initial[:4]
        and initial[4][0] == notice
    )
    sizes = None
    if text in _RESULT_STATES:
        data, sizes = _snapshot_values(tree, card, measured=text == _MEASURED)
    else:
        data = None
    row = (*path, notice), text, data
    return (row, sizes) if with_sizes else row


def rendered_storage(tree, document, original, initial):
    """Check the retained Storage view while the next panel is settling."""
    scope = ax._studio_view_path(tree, document, original)
    mount = tree.locate(scope[1], _ROOTS[0])
    if mount is None or not ax._shown(tree.read, mount):
        return None
    panel = tree.locate(mount, _ROOTS[1])
    if panel is None:
        return None
    card = tree.locate(panel, _CARD)
    if (panel if card is None else card) != initial[1]:
        return None
    path, text, data = _state(tree, document, original, initial)
    _require(text in _RESULT_STATES)
    return path, text, data


def refresh(witness, clicks, held, initial, point, xid, *, deadline):
    """Trace one click and prove an inventory-only table in the held panel."""
    rendered, _ = _act(witness, clicks, held, initial, point, xid, deadline, prior=None)
    return rendered


def measure(witness, clicks, held, initial, point, xid, *, inventory, deadline):
    """Trace one separate measurement against the retained inventory panel."""
    _require(inventory is not None)
    rendered, parsed_sizes = _act(
        witness, clicks, held, initial, point, xid, deadline, prior=inventory
    )
    reported = rendered[2][-1]
    measurement = BrowserStorageMeasurement(*reported)
    _record(_BROWSER_MEASUREMENTS, measurement, (parsed_sizes, reported))
    return rendered, measurement


def verify_removal_no_effect(
    witness,
    clicks,
    held,
    initial,
    *,
    original,
    podman_sha256,
    prior_evidence,
    deadline,
    engine=None,
    measure_directory=None,
):
    """Verify Storage exposes no removal control and the exact workspace survived."""
    if (
        type(prior_evidence) is not HostStorageEvidence
        or _lookup(_HOST_EVIDENCE, prior_evidence) is None
        or prior_evidence.workspace_id != original.workspace_id
        or prior_evidence.container_id != original.container_id
    ):
        raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
    binding = witness._binding
    held._live()
    witness._current()
    _require(
        clicks._foreground.process is held._process and clicks._tab is witness._tab
    )

    def sample_controls():
        with binding._observation(deadline=deadline) as read:
            document = binding._anchors.document
            tree = ax._TurnTree(read, document)
            path, text, _ = _state(tree, document, witness._original, initial)
            _require(path[0] == witness._root_path and text in _RESULT_STATES)
            card = path[2]
            buttons = []
            todo = [(card, 0)]
            seen = {card}
            while todo:
                node, depth = todo.pop()
                _require(depth <= 10 and len(seen) <= 256)
                for child, role in tree.children(node):
                    if child in seen:
                        continue
                    seen.add(child)
                    if (
                        role in ("entry", "text")
                        or read.markup(child).get("tag") in ("input", "textarea")
                        or not ax._shown(read, child)
                    ):
                        continue
                    if role in ("push button", "toggle button", "button"):
                        buttons.append(read.name(child))
                    else:
                        todo.append((child, depth + 1))
            _require(tuple(sorted(buttons)) == tuple(sorted((LABEL, MEASURE_LABEL))))
            return path, text, tuple(buttons)

    first = sample_controls()
    _require(sample_controls() == first)
    after = sample_host_storage(
        original,
        podman_sha256=podman_sha256,
        deadline=deadline,
        engine=engine,
        measure_directory=measure_directory,
    )
    if (
        after.workspace_id != prior_evidence.workspace_id
        or after.container_id != prior_evidence.container_id
        or after.generation != prior_evidence.generation
        or after.project_present is not True
        or after.private_home_present is not True
    ):
        raise StorageHostEvidenceUnavailable(_HOST_CATEGORY)
    result = StorageRemovalNoEffectObservation(
        workspace_id=original.workspace_id,
        container_id=original.container_id,
        generation=after.generation,
        no_removal_control=True,
        resources_preserved=True,
    )
    _record(
        _VERIFIED_REMOVAL,
        result,
        (original.workspace_id, original.container_id, after.generation),
    )
    return result


def _act(witness, clicks, held, initial, point, xid, deadline, *, prior):
    binding = witness._binding

    def sample(until):
        held._live()
        witness._current()
        _require(
            clicks._foreground.process is held._process and clicks._tab is witness._tab
        )
        with binding._observation(deadline=until) as read:
            document = binding._anchors.document
            tree = ax._TurnTree(read, document)
            row, sizes = _state(
                tree, document, witness._original, initial, with_sizes=True
            )
            _require(row[0][0] == witness._root_path)
        held._live()
        witness._current()
        return row, sizes

    initial_state, _ = sample(deadline)
    before, text, previous_table = initial_state
    if prior is None:
        _require(text == _IDLE)
        route, pending, done = clicks.storage_refresh, _PENDING, _DONE
    else:
        _require(text == _DONE and initial_state == prior)
        route, pending, done = clicks.storage_measure, _MEASURING, _MEASURED
    _require(sample(deadline)[0] == initial_state)
    routed = route(point, window=xid, deadline=deadline)
    _require(
        type(routed) is RoutedClick
        and type(routed.target) is Target
        and (routed.target.pid, routed.target.window) == (witness._tab._child.pid, xid)
        and (routed.target.root_x, routed.target.root_y) == point
    )
    until = min(deadline, monotonic() + _WAIT)
    while monotonic() < until:
        row, sizes = sample(until)
        _require(row[0] == before)
        if row[1] == done:
            _require(previous_table is None or row[2][0] != previous_table[0])
            second_row, second_sizes = sample(until)
            _require(second_row == row and second_sizes == sizes)
            return row, sizes
        _require(row == initial_state or row[1] == pending)
        sleep(min(0.025, max(0, until - monotonic())))
    raise ax.WindowUnverified(_CATEGORY)
