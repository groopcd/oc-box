"""Independent authentication of the exact archive from the reviewed native tree."""

from hashlib import sha256

from oc_box import backup_crypto, session_backups

from . import archive_backup_artifact as archive, archive_session_scope as scope


_LIMITS = dict(
    zip(
        session_backups.ENTRIES,
        (session_backups.MAX_KEY, session_backups.MAX_METADATA, archive._MAX_ARCHIVE),
        strict=True,
    )
)


class SessionArchiveUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-session-backup-artifact-unverified")


def destination(batch):
    return archive._new_destination(batch, "session-backup", "tree.ocsession")


def verify(output, *, age, passphrase, expected, workspace, checked_digest, deadline):
    """Authenticate all entries and compare the ordered, full native exports."""
    try:
        with output.open_published() as (stream, size):
            parts = archive._components(
                stream,
                size,
                deadline,
                names=session_backups.ENTRIES,
                limits=_LIMITS,
                strict_padding=True,
            )
            private = archive._unwrap(age, parts["key.age"], passphrase, deadline)
            with backup_crypto.memory_file(private) as identity:
                manifest = session_backups._decode(
                    archive._decrypt(
                        age,
                        identity,
                        parts["manifest.age"],
                        deadline,
                    )
                )
                payload = session_backups._decode(
                    archive._decrypt(
                        age,
                        identity,
                        parts["sessions.age"],
                        deadline,
                    )
                )
            wanted = {
                "format": session_backups.FORMAT,
                "format_version": session_backups.VERSION,
                "components": {
                    name: {
                        "sha256": sha256(parts[name]).hexdigest(),
                        "bytes": len(parts[name]),
                    }
                    for name in ("key.age", "sessions.age")
                },
                "review": session_backups._review(payload),
            }
            if not (
                session_backups._json(manifest) == session_backups._json(wanted)
                and payload["source"]
                == {"origin": "workspace", "store": workspace, "id": scope.ROOT}
                and scope.sha256_payload(payload) == checked_digest
                and tuple(
                    (
                        info["id"],
                        info.get("parentID"),
                        info["projectID"],
                        info["location"]["directory"],
                        info.get("subpath"),
                        info.get("workspaceID"),
                    )
                    for row in payload["sessions"]
                    for info in (row["info"],)
                )
                == expected.members
                and tuple(
                    sha256(session_backups._json(row["messages"])).digest()
                    for row in payload["sessions"]
                )
                == expected.messages
            ):
                raise SessionArchiveUnverified()
    except Exception:
        raise SessionArchiveUnverified() from None
