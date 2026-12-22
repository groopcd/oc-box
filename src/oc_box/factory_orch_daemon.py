"""Start the detached Factory coordinator. Not built yet: it refuses."""

if __package__:
    from .factory_client import FactoryError
else:
    from factory_client import FactoryError


def ensure(box, path, data):
    """Make sure this workspace's coordinator runs, on an explicit user action.

    Returns None once it answers, or raises ``FactoryError``.
    """
    raise FactoryError("unavailable")
