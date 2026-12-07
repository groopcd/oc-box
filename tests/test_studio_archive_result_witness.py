import unittest
from contextlib import contextmanager
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import test_studio_stock_window as fx

from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import archive_result_witness as archive
from tools.studio_installed_fixture import stock_window as ax


_MOUNT, _CARD, _STATUS, _TEXT = map(fx._ref, ("mount", "card", "status", "text"))
_OTHER_STATUS = fx._ref("other-status")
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

    def test_installed_backup_keeps_writer_and_original_tab_delivery_separate(self):
        with _tab(fx._BROWSERS[0], "studio-workspace-actions") as (tree, tab):
            tree.names[_TEXT] = f"Back up workspace: {_WAITING}"
            case = object.__new__(exercise.InstalledWorkspaceBackup)
            case._owned = Mock()  # The process tests cover sealed launch custody.
            case._phase = "ready"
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
