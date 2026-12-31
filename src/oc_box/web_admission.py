"""The browser identity of one live Studio grant."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class BrowserSession:
    """A lookup snapshot, not connection admission. Its identity is the generation."""

    principal: str
    expires_at: float
    _token: str
