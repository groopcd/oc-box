"""Offline coverage of the ordered guest entry and its process boundary."""

from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import tarfile
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import run_studio_external_acceptance as runner
from tools import studio_external_acceptance_contract as contract
from tools import studio_guest_deployment as guest
from tools.studio_installed_fixture import case_worker_coordination as workers


def _blob(value, media):
    data = value if type(value) is bytes else json.dumps(value).encode()
    digest = sha256(data).hexdigest()
    return (
        {"digest": "sha256:" + digest, "size": len(data), "mediaType": media},
        ("blobs/sha256/" + digest, data),
    )


def _image(path, *, corrupt_layer=False, extra=False):
    layer, contents = _blob(
        b"fake compressed synthetic layer",
        "application/vnd.oci.image.layer.v1.tar+gzip",
    )
    config, settings = _blob(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "2" * 64]},
        },
        "application/vnd.oci.image.config.v1+json",
    )
    manifest, manifest_data = _blob(
        {
            "schemaVersion": 2,
            "config": config,
            "layers": [layer],
        },
        "application/vnd.oci.image.manifest.v1+json",
    )
    records = [
        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        (
            "index.json",
            json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode(),
        ),
        manifest_data,
        settings,
        (contents[0], b"x" * len(contents[1])) if corrupt_layer else contents,
    ]
    if extra:
        records.append(("blobs/sha256/" + "4" * 64, b"unused"))
    with tarfile.open(path, "w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in records:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return (
        manifest["digest"][7:],
        config["digest"][7:],
        sha256(path.read_bytes()).hexdigest(),
    )


class GuestAdmissionTests(unittest.TestCase):
    def test_pinned_platform_manifest_is_read_from_the_exact_source_expression(self):
        real = Path(guest._NATIVE_PREFLIGHT).read_bytes()
        self.assertEqual(
            guest._stage_manifest(real),
            "docker.io/library/node@sha256:" + guest._PREFLIGHT_MANIFEST,
        )
        with self.assertRaises(ValueError):
            guest._stage_manifest(real + b"\nSTAGE_IMAGES = {}\n")

    def test_preflight_requires_exact_archive_platform_and_all_referenced_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "stage.oci"
            manifest, config, digest = _image(archive)
            with patch.object(guest, "_PREFLIGHT_MANIFEST", manifest):
                self.assertEqual(
                    guest._preflight_image(
                        runner, contract, archive, digest, monotonic() + 5
                    ),
                    config,
                )
                with self.assertRaises(ValueError):
                    guest._preflight_image(
                        runner, contract, archive, "0" * 64, monotonic() + 5
                    )
                for change in ("corrupt_layer", "extra"):
                    with self.subTest(change=change):
                        _, _, changed = _image(archive, **{change: True})
                        with self.assertRaises(ValueError):
                            guest._preflight_image(
                                runner, contract, archive, changed, monotonic() + 5
                            )

    def test_only_case_work_path_changes_in_the_reviewed_launch_options(self):
        options = {
            "--confirm-disposable-host": True,
            "--ordered-disposable-guest": True,
            "--expect-worker-sha256": "a" * 64,
            "--work-dir": "/original/work",
            "--opencode-v2": "/reviewed/native/ELF",
            "--preflight-image-archive": "/reviewed/node.oci",
        }
        words = guest._runner_argv(options, Path("/case/work"))
        measured = runner._case_options(words, switches=runner._CASE_SWITCHES)
        self.assertEqual(
            measured,
            {
                "--confirm-disposable-host": True,
                "--work-dir": "/case/work",
                "--opencode-v2": "/reviewed/native/ELF",
                "--preflight-image-archive": "/reviewed/node.oci",
            },
        )
        with_pin = guest._runner_argv(options, Path("/case/work"), guest=True)
        self.assertIn("--expect-worker-sha256", with_pin)
        self.assertNotIn("--expect-worker-sha256", words)

    def test_only_setup_schema_can_be_accepted_on_the_setup_channel(self):
        admission = {
            "admission": "1" * 64,
            "launcher": "2" * 64,
            "checks": {"wheel_matches_source_and_noneditable_install": "passed"},
            "security": None,
        }
        guest._validate_preparation(
            runner, contract, admission, full=False, security_pin="3" * 64
        )
        for change in (
            {"verdict": "PASS"},
            {"path": "/retained/result.json"},
            {"checks": {}},
        ):
            with self.assertRaises(ValueError):
                guest._validate_preparation(
                    runner,
                    contract,
                    {**admission, **change},
                    full=False,
                    security_pin="3" * 64,
                )

    def test_standalone_internal_stage_refuses_without_inherited_socket(self):
        with patch.object(runner, "_require_guest") as gate:
            self.assertEqual(
                runner.main([runner._GUEST_STAGE, "0", "full", "b", "d"]), 1
            )
        gate.assert_not_called()

    def test_short_layout_fits_full_conversion_controller_path(self):
        work = Path("/srv/studio")
        with tempfile.TemporaryDirectory() as temporary:
            # Use the real allocator and permission changes, with only the
            # disposable filesystem proof replaced by an offline stand-in.
            disk = ("test-mount", 42)
            with (
                patch.object(guest, "_disk", return_value=disk),
                guest._new_run(Path(temporary), disk) as (run, output, recheck),
            ):
                self.assertRegex(run.name, r"^so-[a-z0-9_]{8}$")
                self.assertEqual(stat.S_IMODE(run.stat().st_mode), 0o711)
                self.assertEqual(run.stat().st_uid, os.getuid())
                self.assertEqual(output, run / "result")
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
                self.assertEqual(output.stat().st_uid, os.getuid())
                account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
                cases = {
                    name: guest._new_case(run, name, account, disk)
                    for name in guest._ORDER
                }
                self.assertEqual(
                    [batch.parent.name for batch in cases.values()],
                    ["b", "f", "d", "a"],
                )
                for batch in cases.values():
                    self.assertRegex(batch.name, r"^studio-external-[a-z0-9_]{8}$")
                    for path in (batch, batch.parent):
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                        self.assertEqual(path.stat().st_uid, account.pw_uid)
                recheck()
                for name, component in (
                    ("conversion-decline", "d"),
                    ("conversion-approve", "a"),
                ):
                    batch = work / cases[name].relative_to(temporary)
                    uid = 4294967294  # Widest possible admitted Linux UID.
                    address = (
                        batch
                        / component
                        / "r"
                        / f"oc-box-live-{uid}"
                        / ("0" * 24 + ".sock")
                    )
                    self.assertEqual(len(os.fsencode(address)), 107)
                    guest._require_conversion_socket(batch, name, uid)
                    too_long = Path("/srv/studiox") / batch.relative_to(work)
                    with self.assertRaisesRegex(
                        guest._ConversionSocketTooLong, "controller socket.*too long"
                    ):
                        guest._require_conversion_socket(too_long, name, uid)

        former = Path(
            "/s/studio-ordered-01234567/conversion-decline/studio-external-01234567"
        )
        with self.assertRaisesRegex(
            guest._ConversionSocketTooLong, "controller socket.*too long"
        ):
            guest._require_conversion_socket(former, "conversion-decline", 1000)

    def test_preparation_checks_both_account_uids_and_filesystem_bytes(self):
        # Same number of characters as /srv/studio, but a larger byte count.
        run = Path("/srv/studié/so-01234567")
        accounts = {
            "brave": (SimpleNamespace(pw_uid=1000),),
            "firefox": (SimpleNamespace(pw_uid=4294967294),),
        }
        guest._require_conversion_placement(Path("/s/so-01234567"), accounts)
        for browser in ("brave", "firefox"):
            with self.subTest(browser=browser):
                other = "firefox" if browser == "brave" else "brave"
                check = {
                    browser: accounts["firefox"],
                    other: accounts["brave"],
                }
                with self.assertRaisesRegex(
                    guest._ConversionSocketTooLong, "controller socket.*too long"
                ):
                    guest._require_conversion_placement(run, check)

    def test_conversion_store_is_fresh_then_current_boot_without_identity_change(self):
        boot = workers._read_boot_id()
        with tempfile.TemporaryDirectory() as temporary:

            def prepare(parent):
                root = parent / runner._CONVERSION_STORE
                root.mkdir(mode=0o700, parents=True)
                for relative in runner._CONVERSION_DIRS:
                    path = root / relative
                    path.mkdir(mode=0o700, parents=True)
                    for directory in (path, *path.parents):
                        if directory == root:
                            break
                        directory.chmod(0o700)
                return root

            case = SimpleNamespace(name="conversion-decline", uid=os.getuid())
            root = prepare(Path(temporary) / "decline")
            other = prepare(Path(temporary) / "approve")
            pin = runner._conversion_case_identity(
                workers, case, boot, root, initializing=True
            )
            second = runner._conversion_case_identity(
                workers, case, boot, other, initializing=True
            )
            self.assertNotEqual(pin[1], second[1])
            self.assertTrue(set(pin[0].directories).isdisjoint(second[0].directories))
            marker = root / "podman-tmp/alive"
            marker.write_bytes(boot)
            marker.chmod(0o400)
            with self.assertRaises(ValueError):
                runner._conversion_case_identity(
                    workers, case, boot, root, initializing=True
                )
            self.assertEqual(
                runner._conversion_case_identity(workers, case, boot, root), pin
            )
            marker.chmod(0o600)
            marker.write_bytes(b"stale")
            with self.assertRaises(ValueError):
                runner._conversion_case_identity(workers, case, boot, root)


_CHILD = """
import os, socket, struct, sys
at = sys.argv.index('--internal-ordered-stage-fd')
fd = int(sys.argv[at + 1])
with socket.socket(fileno=fd) as wire:
    os.set_inheritable(fd, False)
    frame = wire.recv(4096)
    assert frame[:4] == b'OGP2' and wire.recv(4096) == b''
    assert not os.getgroups() and os.getuid() != 0
    wire.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
    mode = sys.argv[sys.argv.index('--fixture-mode') + 1]
    reply = b'OGR2' + frame[4:] + struct.pack('!II', os.getuid(), os.getgid())
    if mode == 'wrong-nonce':
        reply = reply[:4] + bytes([reply[4] ^ 1]) + reply[5:]
    if mode != 'missing':
        wire.send(reply)
    if mode == 'extra':
        wire.send(reply)
    if mode == 'retained':
        if os.fork() == 0:
            import time
            time.sleep(1)
            os._exit(0)
"""


@unittest.skipUnless(
    os.getuid() == 0 and hasattr(os, "pidfd_open"),
    "Linux supervisor credential drop",
)
class PreparationProcessTests(unittest.TestCase):
    def test_stage_channel_reaps_each_exact_child_and_refuses_wrong_or_surplus_packets(
        self,
    ):
        with tempfile.TemporaryDirectory(
            dir="/tmp", prefix="studio-preparation-test-"
        ) as temporary:
            parent = Path(temporary)
            parent.chmod(0o755)
            script = parent / "synthetic_stage.py"
            script.write_text(_CHILD)
            script.chmod(0o444)
            batch = parent / "new-case"
            batch.mkdir()
            fixture_runner = SimpleNamespace(
                __file__=str(script), _case_environment=lambda *_: {}
            )
            for uid in (62003, 62004):
                account = SimpleNamespace(pw_uid=uid, pw_gid=uid)
                for mode in ("good", "wrong-nonce", "missing", "extra", "retained"):
                    with self.subTest(uid=uid, mode=mode):
                        options = {
                            "--work-dir": str(parent),
                            "--expect-worker-sha256": "2" * 64,
                            "--fixture-mode": mode,
                        }
                        if mode == "good":
                            receipt = guest._prepare(
                                fixture_runner,
                                workers,
                                sys.executable,
                                options,
                                account,
                                batch,
                                "install",
                                workers._read_boot_id(),
                            )
                            self.assertEqual(struct.unpack("!II", receipt), (uid, uid))
                        else:
                            with self.assertRaises((ValueError, BlockingIOError)):
                                guest._prepare(
                                    fixture_runner,
                                    workers,
                                    sys.executable,
                                    options,
                                    account,
                                    batch,
                                    "install",
                                    workers._read_boot_id(),
                                )


if __name__ == "__main__":
    unittest.main()
