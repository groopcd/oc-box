"""Drive reviewed Settings on the already-held Studio foreground terminal."""

from time import monotonic

if __package__:
    from .web_manager_operations import State, Status
    from .web_manager_settings import LocalSettingsReview
    from .workspace_preferences import BOOLEAN_FIELDS
else:
    from web_manager_operations import State, Status
    from web_manager_settings import LocalSettingsReview
    from workspace_preferences import BOOLEAN_FIELDS


_SLICE = 0.1
_RESULTS = {
    State.COMPLETED: "Workspace preferences saved and verified for future clients.",
    State.REFUSED: "Settings request refused before a save was admitted.",
    State.CANCELLED: "Settings review cancelled before dispatch.",
    State.EXPIRED: "Settings review expired before dispatch.",
    State.FAILED: "Settings did not complete. Check the saved choices on the host.",
    State.UNCERTAIN: "The Settings save could not be verified. No retry; check on the host.",
}


def _changes(review):
    if tuple(name for name, _ in review.saved) != BOOLEAN_FIELDS:
        return None
    saved = dict(review.saved)
    if any(value is not None and type(value) is not bool for value in saved.values()):
        return None
    proposed = {}
    for name, old, new in review.changes:
        if (
            name not in saved
            or name in proposed
            or old is not saved[name]
            or type(new) is not bool
        ):
            return None
        proposed[name] = new
    if not proposed:
        return None

    def display(value):
        return (
            "not explicitly saved (inherit)"
            if value is None
            else "on"
            if value
            else "off"
        )

    return "".join(
        f"  {name}: {display(old)} -> "
        + (display(proposed[name]) if name in proposed else "unchanged")
        + "\n"
        for name, old in review.saved
    )


def wait(terminal, broker, grant, *, identity, held, service_session=None):
    """Service proven proposals between short waits, on the same foreground."""

    def confirm(review, *, deadline, cancelled):
        def stop():
            return not held() or cancelled() or monotonic() >= deadline

        if (
            type(review) is not LocalSettingsReview
            or review.workspace != identity.workspace_id
            or stop()
        ):
            return None
        changes = _changes(review)
        if changes is None:
            return None
        terminal.discard_typeahead()
        terminal.write(
            f"\nStudio Settings save review for workspace {review.workspace}\n"
            "Saved preference -> proposed preference (future clients only):\n"
            + changes
            + "Type SAVE SETTINGS and press Enter to approve this exact save; Enter alone declines: ",
            deadline=deadline,
        )
        answer = terminal.line(deadline=deadline, cancelled=stop)
        return (
            review
            if answer in (b"SAVE SETTINGS\n", b"SAVE SETTINGS\r\n") and not stop()
            else None
        )

    while held() and monotonic() < grant.expires_at:
        if service_session is not None:
            handoff = service_session()
            if handoff is not None:
                return handoff  # Original foreground must stop serving now.
        result = (
            broker.review_local(confirm_local=confirm) if broker is not None else None
        )
        if type(result) is Status and result.state in _RESULTS:
            terminal.write(
                "\n" + _RESULTS[result.state] + "\n", deadline=monotonic() + 3
            )
        if not held() or monotonic() >= grant.expires_at:
            break
        line = terminal.line(
            deadline=min(grant.expires_at, monotonic() + _SLICE),
            cancelled=lambda: not held(),
        )
        if line is not None:
            return line
    return None
