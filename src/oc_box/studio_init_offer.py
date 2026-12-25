"""The controlling terminal live Studio borrows for host confirmations."""

from contextlib import ExitStack, contextmanager
import os
import sys
import termios


@contextmanager
def terminal():
    """Yield the foreground terminal, or None when piped or in a container."""
    if (
        os.environ.get("OC_BOX_CONTAINER") == "1"
        or not sys.stdin.isatty()
        or not sys.stdout.isatty()
    ):
        yield None
        return
    if __package__:
        from .web_manager_foreground import _terminal
    else:
        from web_manager_foreground import _terminal

    with ExitStack() as stack:
        try:
            foreground = stack.enter_context(_terminal())
        except (OSError, termios.error):
            foreground = None
        yield foreground
