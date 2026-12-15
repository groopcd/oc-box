"""Manual link enrollment with the unchanged stock browser and original tab."""

from contextlib import contextmanager
from time import monotonic, sleep

from . import (
    foreground_invitation as foreground,
    operator_coordination,
    stock_browser,
    stock_window,
)


_CATEGORY = "installed-stock-tab-enrollment-unverified"
_OWNERS = {
    "brave": ("earlier", "primary", "repeat", "backup", "restore", "session-backup"),
    "firefox": ("earlier", "primary", "backup", "restore", "session-backup"),
}


def _require(ok):
    stock_window._require(ok, _CATEGORY)


@contextmanager
def enroll(browser, invitation, operator, *, owner_role, deadline):
    """Bind one existing blank tab, then display its invitation to the operator.

    The relay sends only the one-use link to its private operator TTY. This
    function waits for read-only proof that the user opened it in the same
    ordinary browser tab, without invoking navigation or retrying the link.
    """
    _require(
        type(browser) is stock_browser.StockBrowser
        and type(invitation) is foreground._Invitation
        and invitation.native_origin is not None
        and type(operator) is operator_coordination.ExerciseOperator
        and type(owner_role) is str
        and owner_role in _OWNERS.get(browser._browser, ())
        and operator._scope.browser == browser._browser
        and operator._scope.owner_role == owner_role
        and type(deadline) in (int, float)
        and 0 < deadline - monotonic() <= 600
    )
    # Keep the original blank-tab binding across the manual navigation. A
    # failed settled sample does not retry or redeem the private invitation.
    with browser.bind_existing_tab(
        expected_url=invitation.manager_url, deadline=deadline
    ) as tab:
        tab.arm_navigation()
        operator.invitation(
            operator_coordination.Invitation(invitation.take()), deadline=deadline
        )
        while monotonic() < deadline:
            browser.check_current()
            if tab.manager_ready():
                tab.bind_manager()
                yield tab
                return
            sleep(min(0.1, max(0, deadline - monotonic())))
    raise stock_window.WindowUnverified(_CATEGORY)
