import unittest
from contextlib import contextmanager
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import test_studio_stock_window as fx

from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import archive_result_witness as archive
from tools.studio_installed_fixture import archive_workspace_button as proposal
from tools.studio_installed_fixture import archive_session_button
from tools.studio_installed_fixture import stock_window as ax


_MOUNT, _CARD, _STATUS, _TEXT = map(fx._ref, ("mount", "card", "status", "text"))
_OTHER_STATUS = fx._ref("other-status")
_TOOLBAR, _BACKUP, _OTHER_BACKUP = map(fx._ref, ("toolbar", "backup", "other-backup"))
_WAITING = (
    "Request received. Check status for the host’s response. "
    "Waiting for the verified archive result."
)
_COMPLETED = "The host verified completion."


@contextmanager
def _tab(spec, mount_id):
    browser, attribute, _, app, frame = spec
    urls = {
        (fx._OTHER_DOCUMENT, attribute): ax._BLANK_URL,
        (fx._MANAGER, attribute): fx._MANAGER_URL,
    }
    with fx._browser(app, frame, urls) as tree:
        tree.children[fx._FRAME] = [fx._LIST, fx._OTHER_DOCUMENT]
        tab = ax._ExistingTab(
            Mock(pid=fx._PID), browser, fx._MANAGER_URL, fx._BUS, monotonic() + 10
        )
        tab.arm_navigation()
        tree.children[fx._FRAME] = [fx._LIST, fx._MANAGER]
        tab.bind_manager()
        tree.children.update(
            {
                fx._MAIN: [_OTHER_STATUS, _MOUNT],
                _MOUNT: [_CARD],
                _CARD: [_STATUS],
                _STATUS: [_TEXT],
                _TEXT: [],
            }
        )
        tree.roles.update(
            {
                _OTHER_STATUS: "status bar",
                _MOUNT: "section",
                _CARD: "section",
                _STATUS: "status bar",
                _TEXT: "static",
            }
        )
        tree.markup.update(
            {
                _OTHER_STATUS: {"tag": "p"},
                _MOUNT: {"tag": "div", "id": mount_id},
                _CARD: {"tag": "section", "class": "workspace-manager-card"},
                _STATUS: {"tag": "p"},
            }
        )
        yield tree, tab


class ArchiveResultWitnessTests(unittest.TestCase):
    def test_exact_operation_result_in_the_original_status_node(self):
        for spec in fx._BROWSERS:
            for operation, label, mount in (
                ("workspace-backup", "Back up workspace", "studio-workspace-actions"),
                ("workspace-restore", "Restore workspace", "studio-workspace-actions"),
                ("session-backup", "Back up sessions", "studio-session-backup-result"),
            ):
                with (
                    self.subTest(browser=spec[0], operation=operation),
                    _tab(spec, mount) as (tree, tab),
                ):
                    tree.names[_TEXT] = f"{label}: {_WAITING}"
                    witness = archive.ArchiveResultWitness(
                        tab, operation, deadline=monotonic() + 10
                    )
                    tree.names[_TEXT] = f"{label}: {_COMPLETED}"
                    self.assertTrue(witness.observe_completed())
                    self.assertNotIn(call(_OTHER_STATUS), ax._Read.name.call_args_list)
                    with self.assertRaises(ax.WindowUnverified):
                        witness.observe_completed()

    def test_waits_only_for_the_exact_original_backup_request_transition(self):
        for replacement in (False, True):
            with (
                self.subTest(replacement=replacement),
                _tab(fx._BROWSERS[0], "studio-workspace-actions") as (tree, tab),
            ):
                tree.names[_TEXT] = archive._BACKUP_REQUEST_PENDING

                def settle(_):
                    tree.names[_TEXT] = "Back up workspace: " + _WAITING
                    if replacement:
                        tree.children[_CARD] = [_OTHER_STATUS]
                        tree.children[_OTHER_STATUS] = [_TEXT]

                with patch.object(archive, "sleep", side_effect=settle):
                    args = dict(deadline=monotonic() + 10, settle_until=monotonic() + 5)
                    if replacement:
                        with self.assertRaises(ax.WindowUnverified):
                            archive.ArchiveResultWitness(
                                tab, "workspace-backup", **args
                            )
                    else:
                        witness = archive.ArchiveResultWitness(
                            tab, "workspace-backup", **args
                        )
                        tree.names[_TEXT] = "Back up workspace: " + _COMPLETED
                        self.assertTrue(witness.observe_completed())

    def test_installed_backup_keeps_writer_and_original_tab_delivery_separate(self):
        with _tab(fx._BROWSERS[0], "studio-workspace-actions") as (tree, tab):
            tree.names[_TEXT] = f"Back up workspace: {_WAITING}"
            case = object.__new__(exercise.InstalledWorkspaceBackup)
            case._history_check = None
            case._owned = Mock()  # The process tests cover sealed launch custody.
            case._phase = "proposed"
            case._deadline = monotonic() + 10
            case._loader = Mock()
            case._loader.load.return_value = archive
            case._stock_browser = object()
            case._tab = tab
            case._manager_url = fx._MANAGER_URL
            case._browser = fx._BROWSERS[0][0]
            case._original = Mock()
            result = Mock()
            result.collect.return_value = True
            case.foreground = SimpleNamespace(_archive_result=result)

            with patch.object(exercise, "_bound_manager_tab") as bound:
                case.arm_delivery()
                tree.names[_TEXT] = f"Back up workspace: {_COMPLETED}"
                with self.assertRaises(ValueError):
                    case.observe_delivery()
                result.collect.assert_not_called()
                self.assertTrue(case.collect_writer())
                case._original.require_stopped.assert_called_once_with(
                    deadline=case._deadline
                )
                self.assertTrue(case.observe_delivery())
                with self.assertRaises(ValueError):
                    case.observe_delivery()
            self.assertEqual(
                bound.call_args_list,
                [
                    call(
                        case._loader,
                        case._stock_browser,
                        tab,
                        fx._MANAGER_URL,
                        case._browser,
                    )
                ]
                * 2,
            )

    def test_backup_proposal_hit_requires_the_original_idle_button_and_exact_card(self):
        with _tab(fx._BROWSERS[0], "studio-workspace-actions") as (tree, tab):
            tree.children[_CARD].append(_TOOLBAR)
            tree.children.update(
                {_TOOLBAR: [_BACKUP, _OTHER_BACKUP], _BACKUP: [], _OTHER_BACKUP: []}
            )
            tree.roles.update(
                {
                    _TOOLBAR: "section",
                    _BACKUP: "push button",
                    _OTHER_BACKUP: "push button",
                }
            )
            tree.markup.update(
                {
                    _TOOLBAR: {"tag": "div", "class": "workspace-manager-toolbar"},
                    _BACKUP: {"tag": "button"},
                    _OTHER_BACKUP: {"tag": "button"},
                }
            )
            tree.names.update(
                {
                    _TEXT: "No operation requested.",
                    _BACKUP: "Request: Back up workspace",
                    _OTHER_BACKUP: "Request: Restore workspace",
                }
            )
            tree.states[_BACKUP] = sum(
                1 << bit
                for bit in (ax._ENABLED, ax._SENSITIVE, ax._SHOWING, ax._VISIBLE)
            )
            with patch.object(ax._Read, "at_point", return_value=_BACKUP) as hit:
                target = SimpleNamespace(root_x=30, root_y=45)
                end = monotonic() + 5
                path = proposal.hit(
                    tab._manager, target, end, enabled=True, previous=None
                )
                tree.names[_TEXT] = "Back up workspace: " + _WAITING
                self.assertEqual(
                    proposal.hit(
                        tab._manager, target, end, enabled=False, previous=path
                    ),
                    path,
                )
                with self.assertRaises(ax.WindowUnverified):
                    proposal.hit(tab._manager, target, end, enabled=True, previous=path)
                hit.return_value = _OTHER_BACKUP
                with self.assertRaises(ax.WindowUnverified):
                    proposal.hit(
                        tab._manager, target, end, enabled=False, previous=path
                    )

    def test_session_request_cannot_use_the_workspace_archive_card(self):
        for mount in ("studio-session-backup-result", "studio-workspace-actions"):
            with self.subTest(mount=mount), _tab(fx._BROWSERS[0], mount) as (tree, tab):
                tree.children[_CARD].append(_TOOLBAR)
                tree.children[_TOOLBAR] = [_BACKUP]
                tree.roles.update({_TOOLBAR: "section", _BACKUP: "push button"})
                tree.markup.update(
                    {
                        _TOOLBAR: {"tag": "div", "class": "workspace-manager-toolbar"},
                        _BACKUP: {"tag": "button"},
                    }
                )
                tree.names.update(
                    {
                        _BACKUP: "Request: Back up sessions",
                        _TEXT: "No operation requested.",
                    }
                )
                tree.states[_BACKUP] = sum(
                    1 << bit
                    for bit in (ax._ENABLED, ax._SENSITIVE, ax._SHOWING, ax._VISIBLE)
                )
                options = dict(enabled=True, previous=None)
                with patch.object(ax._Read, "at_point", return_value=_BACKUP):
                    args = (
                        tab._manager,
                        SimpleNamespace(root_x=30, root_y=45),
                        monotonic() + 5,
                    )
                    if mount == "studio-session-backup-result":
                        self.assertEqual(
                            archive_session_button.hit_request(*args, **options)[-1],
                            _BACKUP,
                        )
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            archive_session_button.hit_request(*args, **options)

    def test_status_copy_alone_does_not_establish_delivery(self):
        for change in (
            "already-complete",
            "other-operation",
            "hidden",
            "replaced",
            "rebound-tab",
        ):
            with (
                self.subTest(change=change),
                _tab(fx._BROWSERS[0], "studio-workspace-actions") as (tree, tab),
            ):
                tree.names[_TEXT] = f"Back up workspace: {_WAITING}"
                if change == "already-complete":
                    tree.names[_TEXT] = f"Back up workspace: {_COMPLETED}"
                    with self.assertRaises(ax.WindowUnverified):
                        archive.ArchiveResultWitness(
                            tab, "workspace-backup", deadline=monotonic() + 10
                        )
                    continue
                witness = archive.ArchiveResultWitness(
                    tab, "workspace-backup", deadline=monotonic() + 10
                )
                tree.names[_TEXT] = f"Back up workspace: {_COMPLETED}"
                if change == "other-operation":
                    tree.names[_TEXT] = f"Restore workspace: {_COMPLETED}"
                elif change == "hidden":
                    tree.states[_STATUS] = 0
                elif change == "replaced":
                    tree.children[_CARD] = [_OTHER_STATUS]
                    tree.children[_OTHER_STATUS] = [_TEXT]
                elif change == "rebound-tab":
                    tab._manager = Mock()
                with self.assertRaises(ax.WindowUnverified):
                    witness.observe_completed()
