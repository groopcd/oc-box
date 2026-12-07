"""Closed synthetic session-tree shape and private content comparisons."""

from dataclasses import dataclass
from hashlib import sha256

from oc_box import session_backups


ROOT = "ses_studio_backup_root"
CHILD = "ses_studio_backup_child"
MEMBERS = (ROOT, CHILD)
TITLE = "Synthetic Studio encrypted tree"


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Seed:
    chat: str
    project: str
    directory: str
    members: tuple
    messages: tuple


def sha256_payload(payload):
    return sha256(session_backups._json(payload)).digest()
