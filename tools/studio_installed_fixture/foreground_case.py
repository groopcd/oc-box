"""Use the staged fixture profile in each authenticated installed foreground."""

from contextlib import contextmanager
import json
from pathlib import Path
from time import monotonic

from oc_box import oc_box as box

from .foreground_controls import _CASE_MAX, _TERMINAL_CASE_PREFIX
from . import foreground_send_service as send
from . import provider_profile as profile
from . import provider_role_wire as wire


ROOT = wire.legacy.GUEST_SESSION


def _encode(plan):
    return json.dumps(plan, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _decode(data, podman):
    send._require(type(data) is bytes and 0 < len(data) <= _CASE_MAX)
    data = data.removeprefix(_TERMINAL_CASE_PREFIX)
    browser, project, home, image, binding, *rows = json.loads(data.decode("ascii"))
    send._require(
        type(browser) is str
        and browser in ("brave", "firefox")
        and all(type(value) is str for value in (project, home))
        and send.release._sha(image)
        and send.release._sha(binding)
        and len(rows) == 3
        and _encode([browser, project, home, image, binding, *rows]) == data
    )
    reviews = []
    for row in rows:
        send._require(type(row) is list and len(row) == 2)
        path, digest = row
        send._require(
            type(path) is str
            and len(path) <= 4096
            and "\0" not in path
            and str(Path(path)) == path
            and Path(path).is_relative_to("/usr")
            and ".." not in Path(path).parts
            and send.release._sha(digest)
        )
        reviews.append((path, digest))
    send._require(reviews[0] == podman and len({path for path, _ in reviews}) == 3)
    return browser, project, home, image, binding, send.ReviewedArtifacts(*reviews)


def _podman(handoff):
    return str(handoff.args.podman), handoff.receipt["podman_executable_sha256"]


def claim_stage(handoff, staged, *, browser, artifacts, terminal_identity=False):
    """Spend one freshly staged profile on a single case plan."""
    send._require(
        type(staged) is profile._StagedProfile
        and staged._unused_case
        and type(artifacts) is send.ReviewedArtifacts
        and type(terminal_identity) is bool
    )
    staged._unused_case = False
    binding = staged.binding()
    plan = _encode(
        [
            browser,
            *staged._paths,
            staged._image,
            binding,
            artifacts.podman,
            artifacts.conmon,
            artifacts.crun,
        ]
    )
    if terminal_identity:
        plan = _TERMINAL_CASE_PREFIX + plan
    _decode(plan, _podman(handoff))
    return plan, binding


def verify_stage(staged, binding, *, deadline):
    send._require(staged.binding() == binding)
    with profile.pin_staged_profile(
        *staged._paths,
        workspace_id=staged._workspace,
        image_id=staged._image,
        expected=binding,
        deadline=min(deadline, monotonic() + 10),
    ):
        send._require(staged.binding() == binding)


def _sources(handoff):
    batch = handoff.args.batch
    donors = handoff.receipt["exercise_provider_donors_sha256"]
    fixtures = handoff.receipt["exercise_fixtures_sha256"]
    names = (
        (batch / "inputs/provider-fixtures", donors, "studio_fixture_provider.py"),
        (handoff.args.fixture_dir, fixtures, "provider_role_wire.py"),
        (handoff.args.fixture_dir, fixtures, "provider_role_child.py"),
    )
    return send.ProviderSources(
        *(
            handoff.runner.read_pin(
                directory / name, maximum=64 * 1024, expected=pins[name], read=True
            )[1]
            for directory, pins, name in names
        )
    )


@contextmanager
def observe_console(handoff, controls, plan, *, workspace, root, result):
    """Run one owner-thread observation and publish its finalized fields."""
    browser, project, home, image, binding, artifacts = _decode(plan, _podman(handoff))
    transfer_terminal = (
        plan.startswith(_TERMINAL_CASE_PREFIX) and controls.role == "primary"
    )
    send._require(root == ROOT and (browser == "brave" or controls.role == "primary"))
    path, data = box.find_workspace(workspace_id=workspace)
    send._require(
        path == box.state_root() / "workspaces" / workspace / "workspace.json"
        and data["id"] == workspace
        and data["project"] == project
        and data["ready"] is True
        and data["opencode_version"] == "2.4.1"
    )

    observe = None

    def observe_profile(identity, deadline):
        nonlocal observe
        if observe is None:
            # The installed wait has already recorded the exact original run.
            observe = staged.observe_profile(observation._launch)
        return observe(identity, deadline)

    with (
        profile.pin_staged_profile(
            project,
            home,
            workspace_id=workspace,
            image_id=image,
            expected=binding,
            deadline=min(controls.deadline, monotonic() + 10),
        ) as staged,
        send.ForegroundSendService(
            controls,
            scope=controls.scope,
            root=root,
            browser=browser,
            sources=_sources(handoff),
            artifacts=artifacts,
            image_id=image,
            observe_profile=observe_profile,
        ) as service,
    ):

        def service_with_prepared_terminal(run, *, deadline):
            # Keep both Send slots and their runtime gates. The extra frame
            # is published only once from this same installed wait callback.
            if not service.service(run, deadline=deadline):
                return False
            from . import prepared_terminal_identity as prepared_terminal

            prepared_terminal.publish(result, service, run, deadline=deadline)
            return True

        try:
            with send.installed._observe_installed_workspace(
                handoff.args.oc_box,
                path,
                root,
                deadline=controls.deadline,
                service=service_with_prepared_terminal
                if transfer_terminal
                else service.service,
            ) as observation:
                yield
        except SystemExit as exit_status:
            # None, False, and integers truncated by wait status can also
            # exit zero. Only the exact installed integer result is evidence.
            if type(exit_status.code) is not int or not 0 <= exit_status.code <= 255:
                raise send.ForegroundSendRefused(
                    "installed-foreground-send-unverified"
                ) from None
            if exit_status.code == 0:
                result.publish(browser=browser, evidence=service.finalize(observation))
            raise
        # The installed console must return its actual exit through SystemExit.
        raise send.ForegroundSendRefused("installed-foreground-send-unverified")
