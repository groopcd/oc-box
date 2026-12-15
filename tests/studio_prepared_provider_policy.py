"""Closed native config for the disposable prepared Studio fixture only."""

import hashlib
import json

from studio_fixture_provider import guest_config


_AUDITED = {
    "automations": False,
    "snapshots": False,
    "formatter": False,
    "update": "disable",
    "warming": False,
    "policies": [
        {"action": action, "resource": "*", "effect": "deny"}
        for action in ("plugin.use", "provider.use", "tool.use")
    ],
}
FIXTURE_CONTENT_SHA256 = (
    "614c1ce5051fc64659a943d127358d6835989d8a46bbcdf8117e9110b18e5d8b"
)


def _encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def fixture_content(ordinary_content):
    """Derive one fixed overlay, never merge caller or workspace config.

    The baseline must be the exact audited prepared supervisor overlay. Keep
    its denials and other fences. The reviewed native fixture helper adds the
    sole `provider.use` exception, for its fixed loopback provider and model.
    """
    if type(ordinary_content) is not str or ordinary_content != _encode(_AUDITED):
        raise ValueError("Studio fixture native policy was not verified.")
    content = _encode(guest_config(_AUDITED))
    if hashlib.sha256(content.encode("ascii")).hexdigest() != FIXTURE_CONTENT_SHA256:
        raise ValueError("Studio fixture native policy was not verified.")
    return content
