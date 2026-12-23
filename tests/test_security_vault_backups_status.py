"""Security regression tests for Track D (vault, backups, status, prompts, logs)."""

import bz2
import contextlib
import errno
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

from oc_box import (
    activity_log,
    backup_archive,
    backup_crypto as crypto,
    backups,
    host_backup_auth,
    oc_box as box,
    secret_prompt,
    status_report,
    vault,
)


def _tar_bytes(entries):
    """Build a raw tar archive from (name, kind, payload_or_linkname) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, kind, value in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                data = value if isinstance(value, bytes) else value.encode("utf-8")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            elif kind == tarfile.DIRTYPE:
                info.size = 0
                archive.addfile(info)
            else:
                info.linkname = value
                info.size = 0
                archive.addfile(info)
    return buf.getvalue()


def _make_oci_archive(
    *,
    layer_payload=None,
    layer_media="application/vnd.oci.image.layer.v1.tar",
    annotations=None,
    top_annotations=None,
    extra_entries=(),
    extra_manifests=(),
    corrupt_blob_digest=False,
    duplicate_layer_refs=1,
):
    if layer_payload is None:
        layer_payload = _tar_bytes([("hello.txt", tarfile.REGTYPE, b"hello")])
    config = b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}'
    config_hex = hashlib.sha256(config).hexdigest()
    layer_hex = hashlib.sha256(layer_payload).hexdigest()
    manifest_doc = {
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": "sha256:" + config_hex,
            "size": len(config),
        },
        "layers": [
            {
                "mediaType": layer_media,
                "digest": "sha256:" + layer_hex,
                "size": len(layer_payload),
            }
            for _ in range(duplicate_layer_refs)
        ],
    }
    manifest_bytes = json.dumps(manifest_doc, separators=(",", ":")).encode("utf-8")
    manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()
    descriptor = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": "sha256:" + manifest_hex,
        "size": len(manifest_bytes),
    }
    if annotations is not None:
        descriptor["annotations"] = dict(annotations)
    index_doc = {"schemaVersion": 2, "manifests": [descriptor, *extra_manifests]}
    if top_annotations is not None:
        index_doc["annotations"] = dict(top_annotations)
    index_bytes = json.dumps(index_doc, separators=(",", ":")).encode("utf-8")
    layout_bytes = b'{"imageLayoutVersion":"1.0.0"}'
    layer_body = (
        (layer_payload[:-1] + bytes([layer_payload[-1] ^ 1]))
        if corrupt_blob_digest and layer_payload
        else layer_payload
    )
    entries = [
        ("oci-layout", tarfile.REGTYPE, layout_bytes),
        ("blobs", tarfile.DIRTYPE, ""),
        ("blobs/sha256", tarfile.DIRTYPE, ""),
        ("blobs/sha256/" + config_hex, tarfile.REGTYPE, config),
        ("blobs/sha256/" + layer_hex, tarfile.REGTYPE, layer_body),
        ("blobs/sha256/" + manifest_hex, tarfile.REGTYPE, manifest_bytes),
        ("index.json", tarfile.REGTYPE, index_bytes),
        *extra_entries,
    ]
    return _tar_bytes(entries), config_hex


def _make_docker_archive(*, repo_tags=None, extra_images=0, layer_payload=None):
    if layer_payload is None:
        layer_payload = gzip.compress(
            _tar_bytes([("hello.txt", tarfile.REGTYPE, b"hello")])
        )
    config = b'{"architecture":"amd64","os":"linux"}'
    config_hex = hashlib.sha256(config).hexdigest()
    layer_dir = "d" * 64
    layer_path = f"{layer_dir}/layer.tar"
    config_path = f"{config_hex}.json"
    manifest_list = [
        {
            "Config": config_path,
            "RepoTags": ["ubuntu:24.04", "fedora:latest"]
            if repo_tags is None
            else list(repo_tags),
            "Layers": [layer_path],
        }
    ]
    for _ in range(extra_images):
        manifest_list.append(dict(manifest_list[0]))
    entries = [
        (config_path, tarfile.REGTYPE, config),
        (layer_dir, tarfile.DIRTYPE, ""),
        (layer_path, tarfile.REGTYPE, layer_payload),
        (f"{layer_dir}/VERSION", tarfile.REGTYPE, b"1.0"),
        (f"{layer_dir}/json", tarfile.REGTYPE, b"{}"),
        (
            "repositories",
            tarfile.REGTYPE,
            json.dumps({"ubuntu": {"24.04": layer_dir}}).encode("utf-8"),
        ),
        ("manifest.json", tarfile.REGTYPE, json.dumps(manifest_list).encode("utf-8")),
    ]
    return _tar_bytes(entries), config_hex


class ImageArchiveSecurityTests(unittest.TestCase):
    """H-06: Image archive validation, tag stripping, decompression limits, rollback."""

    def test_oci_archive_strips_external_tag_annotations_and_preserves_image(self):
        layer_gz = gzip.compress(
            _tar_bytes([("file.txt", tarfile.REGTYPE, b"payload")])
        )
        raw, image_id = _make_oci_archive(
            layer_payload=layer_gz,
            layer_media="application/vnd.oci.image.layer.v1.tar+gzip",
            annotations={
                "org.opencontainers.image.ref.name": "ubuntu:24.04",
                "io.containerd.image.name": "docker.io/library/fedora:latest",
            },
            top_annotations={"org.opencontainers.image.ref.name": "alpine:latest"},
        )
        out = io.BytesIO()
        backup_archive.sanitize_image_archive(
            io.BytesIO(raw),
            out,
            expected_image_id="sha256:" + image_id,
            archive_limit=10 * 1024 * 1024,
            decompressed_limit=10 * 1024 * 1024,
        )
        result = out.getvalue()
        self.assertNotIn(b"ubuntu:24.04", result)
        self.assertNotIn(b"fedora:latest", result)
        self.assertNotIn(b"alpine:latest", result)
        with tarfile.open(fileobj=io.BytesIO(result), mode="r:") as archive:
            names = set(archive.getnames())
            self.assertIn("oci-layout", names)
            self.assertIn("index.json", names)
            self.assertIn("blobs/sha256/" + image_id, names)
            index = json.loads(archive.extractfile("index.json").read())
            self.assertEqual(len(index["manifests"]), 1)
            self.assertNotIn("annotations", index)
            self.assertNotIn("annotations", index["manifests"][0])

    def test_docker_archive_strips_repotags_and_drops_repositories(self):
        raw, image_id = _make_docker_archive(
            repo_tags=["ubuntu:24.04", "registry.example/prod:latest"]
        )
        out = io.BytesIO()
        backup_archive.sanitize_image_archive(
            io.BytesIO(raw),
            out,
            expected_image_id=image_id,
            archive_limit=10 * 1024 * 1024,
            decompressed_limit=10 * 1024 * 1024,
        )
        result = out.getvalue()
        self.assertNotIn(b"ubuntu:24.04", result)
        self.assertNotIn(b"registry.example/prod:latest", result)
        with tarfile.open(fileobj=io.BytesIO(result), mode="r:") as archive:
            names = set(archive.getnames())
            self.assertIn("manifest.json", names)
            self.assertNotIn("repositories", names)
            manifest = json.loads(archive.extractfile("manifest.json").read())
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0]["RepoTags"], [])

    def test_rejects_multi_image_wrong_digest_and_unreferenced_blobs(self):
        raw_ok, image_id = _make_oci_archive()
        extra_hex = hashlib.sha256(b"extra-blob").hexdigest()
        raw_extra, extra_id = _make_oci_archive(
            extra_entries=[
                ("blobs/sha256/" + extra_hex, tarfile.REGTYPE, b"extra-blob")
            ]
        )
        raw_corrupt, corrupt_id = _make_oci_archive(corrupt_blob_digest=True)
        raw_two_oci, two_oci_id = _make_oci_archive(
            extra_manifests=[
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + "a" * 64,
                    "size": 10,
                }
            ]
        )
        raw_two_docker, two_docker_id = _make_docker_archive(extra_images=1)
        cases = [
            ("wrong-oci-id", raw_ok, "0" * 64),
            ("extra-blob", raw_extra, extra_id),
            ("corrupt-blob-digest", raw_corrupt, corrupt_id),
            ("two-oci-images", raw_two_oci, two_oci_id),
            ("two-docker-images", raw_two_docker, two_docker_id),
            ("wrong-docker-id", _make_docker_archive()[0], "f" * 64),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(payload),
                        out,
                        expected_image_id=expected,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=10 * 1024 * 1024,
                    )
                # Metadata manifests must never be emitted on failure.
                self.assertNotIn(b"index.json", out.getvalue())
                self.assertNotIn(b"manifest.json", out.getvalue())

    def test_rejects_symlinks_hardlinks_specials_traversal_and_chained_pax_gnu(self):
        _, image_id = _make_oci_archive()
        bad_entries = {
            "symlink": ("blobs/sha256/link", tarfile.SYMTYPE, "/etc/passwd"),
            "hardlink": ("blobs/sha256/hard", tarfile.LNKTYPE, "oci-layout"),
            "fifo": ("blobs/sha256/fifo", tarfile.FIFOTYPE, ""),
            "chardev": ("blobs/sha256/dev", tarfile.CHRTYPE, ""),
            "traversal": ("../escape", tarfile.REGTYPE, b"bad"),
            "absolute": ("/etc/evil", tarfile.REGTYPE, b"bad"),
        }
        for label, entry in bad_entries.items():
            with self.subTest(label=label):
                raw, cfg_id = _make_oci_archive(extra_entries=[entry])
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(raw),
                        out,
                        expected_image_id=cfg_id,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=10 * 1024 * 1024,
                    )
                self.assertNotIn(b"index.json", out.getvalue())

        # Chained PAX, global PAX, chained GNU longname, and GNU longlink.
        pax_body = b"13 comment=x\n"
        pax_hdr = tarfile.TarInfo("PaxHeaders/x")
        pax_hdr.type = tarfile.XHDTYPE
        pax_hdr.size = len(pax_body)
        pax_block = (
            pax_hdr.tobuf(tarfile.PAX_FORMAT) + pax_body + bytes(512 - len(pax_body))
        )

        g_hdr = tarfile.TarInfo("GlobalPax")
        g_hdr.type = tarfile.XGLTYPE
        g_hdr.size = len(pax_body)
        g_block = (
            g_hdr.tobuf(tarfile.PAX_FORMAT) + pax_body + bytes(512 - len(pax_body))
        )

        long_name = b"oci-layout\x00"
        l_hdr = tarfile.TarInfo("././@LongLink")
        l_hdr.type = tarfile.GNUTYPE_LONGNAME
        l_hdr.size = len(long_name)
        l_block = (
            l_hdr.tobuf(tarfile.GNU_FORMAT) + long_name + bytes(512 - len(long_name))
        )

        k_hdr = tarfile.TarInfo("././@LongLink")
        k_hdr.type = tarfile.GNUTYPE_LONGLINK
        k_hdr.size = len(long_name)
        k_block = (
            k_hdr.tobuf(tarfile.GNU_FORMAT) + long_name + bytes(512 - len(long_name))
        )

        reg = tarfile.TarInfo("oci-layout")
        reg.size = 2
        reg_block = reg.tobuf(tarfile.GNU_FORMAT) + b"{}" + bytes(510) + bytes(1024)

        for label, stream in (
            ("chained-pax", pax_block + pax_block + reg_block),
            ("global-pax", g_block + reg_block),
            ("chained-gnu-longname", l_block + l_block + reg_block),
            ("gnu-longlink", k_block + reg_block),
        ):
            with self.subTest(label=label):
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(stream),
                        out,
                        expected_image_id=image_id,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=10 * 1024 * 1024,
                    )
                self.assertNotIn(b"index.json", out.getvalue())

    def test_rejects_decompression_bombs_and_unverifiable_zstd(self):
        zeros = b"\x00" * (2 * 1024 * 1024)
        cases = [
            (
                "gzip-bomb",
                gzip.compress(zeros),
                "application/vnd.oci.image.layer.v1.tar+gzip",
                1,
            ),
            (
                "concatenated-gzip-bomb",
                gzip.compress(b"small") + gzip.compress(zeros),
                "application/vnd.oci.image.layer.v1.tar+gzip",
                1,
            ),
            (
                "bz2-bomb",
                bz2.compress(zeros),
                "application/vnd.oci.image.layer.v1.tar",
                1,
            ),
            (
                "xz-bomb",
                lzma.compress(zeros),
                "application/vnd.oci.image.layer.v1.tar",
                1,
            ),
            (
                "duplicate-layer-amplification",
                gzip.compress(b"\x00" * (128 * 1024)),
                "application/vnd.oci.image.layer.v1.tar+gzip",
                4,
            ),
            (
                "zstd-unverifiable",
                b"\x28\xb5\x2f\xfd\x24\x00\x01\x00\x00",
                "application/vnd.oci.image.layer.v1.tar+zstd",
                1,
            ),
        ]
        for label, layer, media, dup in cases:
            with self.subTest(label=label):
                raw, image_id = _make_oci_archive(
                    layer_payload=layer,
                    layer_media=media,
                    duplicate_layer_refs=dup,
                )
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(raw),
                        out,
                        expected_image_id=image_id,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=256 * 1024,
                    )
                self.assertNotIn(b"index.json", out.getvalue())

        # Raw archive byte bound enforcement.
        raw_big, big_id = _make_oci_archive(layer_payload=b"x" * 16384)
        with self.assertRaisesRegex(ValueError, "byte bound"):
            backup_archive.sanitize_image_archive(
                io.BytesIO(raw_big),
                io.BytesIO(),
                expected_image_id=big_id,
                archive_limit=4096,
                decompressed_limit=10 * 1024 * 1024,
            )

    def test_rejects_json_case_folding_duplicate_keys_disallowed_fields_and_self_refs(
        self,
    ):
        """FVP-02: Go encoding/json case-folding & duplicate-key differential defenses."""
        layer_bytes = _tar_bytes([("hello.txt", tarfile.REGTYPE, b"hello")])
        layer_hex = hashlib.sha256(layer_bytes).hexdigest()
        config_bytes = b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}'
        config_hex = hashlib.sha256(config_bytes).hexdigest()
        valid_config_desc = (
            '{"mediaType":"application/vnd.oci.image.config.v1+json",'
            f'"digest":"sha256:{config_hex}","size":{len(config_bytes)}}}'
        )
        valid_layer_desc = (
            '{"mediaType":"application/vnd.oci.image.layer.v1.tar",'
            f'"digest":"sha256:{layer_hex}","size":{len(layer_bytes)}}}'
        )

        def build_raw_oci(
            manifest_raw,
            *,
            layout_raw=b'{"imageLayoutVersion":"1.0.0"}',
            index_raw=None,
            cfg_raw=config_bytes,
            extra_blobs=(),
        ):
            m_bytes = (
                manifest_raw.encode("utf-8")
                if isinstance(manifest_raw, str)
                else manifest_raw
            )
            m_hex = hashlib.sha256(m_bytes).hexdigest()
            cfg_h = hashlib.sha256(cfg_raw).hexdigest()
            if index_raw is None:
                index_doc = {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [
                        {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": "sha256:" + m_hex,
                            "size": len(m_bytes),
                            "platform": {"architecture": "amd64", "os": "linux"},
                        }
                    ],
                }
                idx_bytes = json.dumps(index_doc, separators=(",", ":")).encode("utf-8")
            else:
                idx_bytes = (
                    index_raw.encode("utf-8")
                    if isinstance(index_raw, str)
                    else index_raw
                )
            entries = [
                ("oci-layout", tarfile.REGTYPE, layout_raw),
                ("blobs", tarfile.DIRTYPE, ""),
                ("blobs/sha256", tarfile.DIRTYPE, ""),
                ("blobs/sha256/" + cfg_h, tarfile.REGTYPE, cfg_raw),
                ("blobs/sha256/" + layer_hex, tarfile.REGTYPE, layer_bytes),
                ("blobs/sha256/" + m_hex, tarfile.REGTYPE, m_bytes),
                *extra_blobs,
                ("index.json", tarfile.REGTYPE, idx_bytes),
            ]
            return _tar_bytes(entries), cfg_h

        # Positive control: standard podman save --format oci-archive manifest succeeds.
        podman_manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": "sha256:" + config_hex,
                    "size": len(config_bytes),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "digest": "sha256:" + layer_hex,
                        "size": len(layer_bytes),
                        "annotations": {"org.opencontainers.image.title": "layer.tar"},
                    }
                ],
                "annotations": {
                    "org.opencontainers.image.created": "2026-12-15T00:00:00Z"
                },
            },
            separators=(",", ":"),
        )
        ok_tar, ok_id = build_raw_oci(podman_manifest)
        ok_out = io.BytesIO()
        backup_archive.sanitize_image_archive(
            io.BytesIO(ok_tar),
            ok_out,
            expected_image_id=ok_id,
            archive_limit=10 * 1024 * 1024,
            decompressed_limit=10 * 1024 * 1024,
        )
        self.assertIn(b"index.json", ok_out.getvalue())

        # Empirical Go encoding/json case-collision payloads: "Config" + 500x "Layers" + "Digest"
        evil_cfg = b'{"architecture":"arm64","os":"linux"}'
        evil_cfg_hex = hashlib.sha256(evil_cfg).hexdigest()
        evil_cfg_desc = (
            '{"mediaType":"application/vnd.oci.image.config.v1+json",'
            f'"digest":"sha256:{evil_cfg_hex}","size":{len(evil_cfg)}}}'
        )
        five_hundred_layers = ",".join([valid_layer_desc] * 500)
        layer_digest_collision = (
            '{"mediaType":"application/vnd.oci.image.layer.v1.tar",'
            f'"digest":"sha256:{layer_hex}","Digest":"sha256:{config_hex}",'
            f'"size":{len(layer_bytes)}}}'
        )
        config_digest_collision = (
            '{"mediaType":"application/vnd.oci.image.config.v1+json",'
            f'"digest":"sha256:{config_hex}","Digest":"sha256:{evil_cfg_hex}",'
            f'"size":{len(config_bytes)}}}'
        )
        config_as_layer = (
            '{"mediaType":"application/vnd.oci.image.layer.v1.tar",'
            f'"digest":"sha256:{config_hex}","size":{len(config_bytes)}}}'
        )
        base_manifest = (
            f'{{"schemaVersion":2,"config":{valid_config_desc},'
            f'"layers":[{valid_layer_desc}]}}'
        )

        # Build malformed manifests and outer metadata variants.
        bad_oci_cases = [
            (
                "combined-Config-500x-Layers-Digest",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"Config":{evil_cfg_desc},'
                    f'"layers":[{layer_digest_collision}],'
                    f'"Layers":[{five_hundred_layers}]}}',
                    extra_blobs=[
                        ("blobs/sha256/" + evil_cfg_hex, tarfile.REGTYPE, evil_cfg)
                    ],
                ),
            ),
            (
                "case-collision-Config",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"Config":{evil_cfg_desc},"layers":[{valid_layer_desc}]}}',
                    extra_blobs=[
                        ("blobs/sha256/" + evil_cfg_hex, tarfile.REGTYPE, evil_cfg)
                    ],
                ),
            ),
            (
                "case-collision-500x-Layers",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}],'
                    f'"Layers":[{five_hundred_layers}]}}'
                ),
            ),
            (
                "unicode-equalfold-long-s-layers",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}],'
                    f'"layer\u017f":[{five_hundred_layers}]}}'
                ),
            ),
            (
                "case-collision-layer-Digest",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{layer_digest_collision}]}}'
                ),
            ),
            (
                "case-collision-config-Digest",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{config_digest_collision},'
                    f'"layers":[{valid_layer_desc}]}}'
                ),
            ),
            (
                "exact-duplicate-layers",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}],"layers":[{five_hundred_layers}]}}'
                ),
            ),
            (
                "capitalized-only-Config",
                build_raw_oci(
                    f'{{"schemaVersion":2,"Config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}]}}'
                ),
            ),
            (
                "unknown-manifest-key",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}],"extraField":1}}'
                ),
            ),
            (
                "descriptor-urls-in-layer",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar",'
                    f'"digest":"sha256:{layer_hex}","size":{len(layer_bytes)},'
                    '"urls":["https://evil.example/layer.tar"]}]}}'
                ),
            ),
            (
                "descriptor-data-in-config",
                build_raw_oci(
                    '{"schemaVersion":2,"config":'
                    '{"mediaType":"application/vnd.oci.image.config.v1+json",'
                    f'"digest":"sha256:{config_hex}","size":{len(config_bytes)},'
                    f'"data":"e30="}},"layers":[{valid_layer_desc}]}}'
                ),
            ),
            (
                "config-descriptor-annotations-forbidden",
                build_raw_oci(
                    '{"schemaVersion":2,"config":'
                    '{"mediaType":"application/vnd.oci.image.config.v1+json",'
                    f'"digest":"sha256:{config_hex}","size":{len(config_bytes)},'
                    f'"annotations":{{"a":"b"}}}},"layers":[{valid_layer_desc}]}}'
                ),
            ),
            (
                "manifest-external-ref-annotation",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc}],'
                    '"annotations":{"org.opencontainers.image.ref.name":"ubuntu:24.04"}}'
                ),
            ),
            (
                "layer-external-ref-annotation-upper",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar",'
                    f'"digest":"sha256:{layer_hex}","size":{len(layer_bytes)},'
                    '"annotations":{"ORG.OPENCONTAINERS.IMAGE.REF.NAME":"ubuntu:24.04"}}]}}'
                ),
            ),
            (
                "config-blob-referenced-in-layers",
                build_raw_oci(
                    f'{{"schemaVersion":2,"config":{valid_config_desc},'
                    f'"layers":[{valid_layer_desc},{config_as_layer}]}}'
                ),
            ),
            (
                "oci-layout-case-collision",
                build_raw_oci(
                    base_manifest,
                    layout_raw=b'{"imageLayoutVersion":"1.0.0","imagelayoutversion":"1.0.0"}',
                ),
            ),
            (
                "oci-config-doc-case-collision",
                build_raw_oci(
                    base_manifest,
                    cfg_raw=b'{"architecture":"amd64","Architecture":"arm64","os":"linux"}',
                ),
            ),
            (
                "index-json-case-collision",
                build_raw_oci(
                    base_manifest,
                    index_raw=(
                        '{"schemaVersion":2,"SchemaVersion":2,"manifests":[{'
                        '"mediaType":"application/vnd.oci.image.manifest.v1+json",'
                        f'"digest":"sha256:{hashlib.sha256(base_manifest.encode()).hexdigest()}",'
                        f'"size":{len(base_manifest)}}}]}}'
                    ),
                ),
            ),
        ]

        # Also check manifest_hex referenced inside layers (self-referential manifest
        # cannot match its own sha256, so test config_hex == manifest_hex directly via
        # _sanitize_oci_metadata, plus Docker manifest.json and config_doc collisions).
        for label, (payload, expected) in bad_oci_cases:
            with self.subTest(case=label):
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(payload),
                        out,
                        expected_image_id=expected,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=10 * 1024 * 1024,
                    )
                self.assertNotIn(b"index.json", out.getvalue())

        # Direct check that _sanitize_oci_metadata rejects manifest_hex in layers.
        fake_m_hex = "a" * 64
        m_self_layer = json.dumps(
            {
                "schemaVersion": 2,
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": "sha256:" + config_hex,
                    "size": len(config_bytes),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "digest": "sha256:" + fake_m_hex,
                        "size": 100,
                    }
                ],
            }
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "cannot reference config or manifest"):
            backup_archive._sanitize_oci_metadata(
                {
                    "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                    "index.json": json.dumps(
                        {
                            "schemaVersion": 2,
                            "manifests": [
                                {
                                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                    "digest": "sha256:" + fake_m_hex,
                                    "size": len(m_self_layer),
                                }
                            ],
                        }
                    ).encode("utf-8"),
                },
                {
                    fake_m_hex: (len(m_self_layer), "plain", len(m_self_layer)),
                    config_hex: (len(config_bytes), "plain", len(config_bytes)),
                },
                {fake_m_hex: m_self_layer, config_hex: config_bytes},
                config_hex,
                10 * 1024 * 1024,
            )

        # Docker archive case-collision in manifest.json, config_doc, and config in Layers.
        layer_dir = "d" * 64
        layer_path = f"{layer_dir}/layer.tar"
        cfg_path = f"{config_hex}.json"
        docker_cases = [
            (
                "docker-manifest-case-collision",
                config_bytes,
                f'[{{"Config":"{cfg_path}","config":"{cfg_path}","Layers":["{layer_path}"],"RepoTags":[]}}]',
            ),
            (
                "docker-manifest-500x-layers-collision",
                config_bytes,
                f'[{{"Config":"{cfg_path}","Layers":["{layer_path}"],'
                f'"layers":[{",".join([json.dumps(layer_path)] * 500)}],"RepoTags":[]}}]',
            ),
            (
                "docker-config-in-layers",
                config_bytes,
                json.dumps(
                    [
                        {
                            "Config": cfg_path,
                            "Layers": [cfg_path, layer_path],
                            "RepoTags": [],
                        }
                    ]
                ),
            ),
            (
                "docker-config-doc-case-collision",
                b'{"architecture":"amd64","Architecture":"arm64","os":"linux"}',
                None,
            ),
        ]
        for label, d_cfg, d_manifest in docker_cases:
            with self.subTest(case=label):
                d_cfg_hex = hashlib.sha256(d_cfg).hexdigest()
                d_cfg_path = f"{d_cfg_hex}.json"
                m_text = (
                    d_manifest
                    if d_manifest is not None
                    else json.dumps(
                        [
                            {
                                "Config": d_cfg_path,
                                "Layers": [layer_path],
                                "RepoTags": [],
                            }
                        ]
                    )
                )
                d_tar = _tar_bytes(
                    [
                        (d_cfg_path, tarfile.REGTYPE, d_cfg),
                        (layer_dir, tarfile.DIRTYPE, ""),
                        (layer_path, tarfile.REGTYPE, layer_bytes),
                        ("manifest.json", tarfile.REGTYPE, m_text.encode("utf-8")),
                    ]
                )
                out = io.BytesIO()
                with self.assertRaises(ValueError):
                    backup_archive.sanitize_image_archive(
                        io.BytesIO(d_tar),
                        out,
                        expected_image_id=d_cfg_hex,
                        archive_limit=10 * 1024 * 1024,
                        decompressed_limit=10 * 1024 * 1024,
                    )
                self.assertNotIn(b"manifest.json", out.getvalue())

    def test_rollback_removes_only_newly_loaded_image_and_preserves_preexisting(self):
        for existed_before in (False, True):
            with self.subTest(existed_before=existed_before):
                with tempfile.TemporaryDirectory(prefix="oc-box-img-rb-") as tmp:
                    root = Path(tmp)
                    reg_dir = root / "ws"
                    reg_dir.mkdir(mode=0o700)
                    record_path = reg_dir / "workspace.json"
                    img_id = "e" * 64
                    data = {
                        "id": "a" * 32,
                        "project": str(root / "dest"),
                        "container": "oc-box-" + "a" * 32,
                        "home_volume": "oc-box-home-" + "a" * 32,
                        "image": img_id,
                        "restore_incomplete": True,
                    }
                    record_path.write_text(json.dumps(data))
                    reg_id = backups._entry_identity(reg_dir.lstat())
                    calls = []

                    def fake_cmd(_box, *args, check=True, timeout=60):
                        calls.append(args)
                        if args[:2] == ("image", "exists"):
                            return subprocess.CompletedProcess(args, 0, "", "")
                        if args[:2] == ("image", "inspect"):
                            return subprocess.CompletedProcess(
                                args, 0, json.dumps([{"Id": "sha256:" + img_id}]), ""
                            )
                        return subprocess.CompletedProcess(args, 0, "", "")

                    with patch.object(backups, "command", side_effect=fake_cmd):
                        backups._rollback_restore(
                            box,
                            data,
                            record_path,
                            reg_id,
                            root / "staged",
                            root / "dest",
                            stage_attempted=False,
                            stage_identity=None,
                            project_extracted=False,
                            activation_attempted=False,
                            completion_attempted=False,
                            create_returned=set(),
                            interaction=None,
                            image_rollback_id=None if existed_before else img_id,
                        )
                    rm_calls = [c for c in calls if c[:2] == ("image", "rm")]
                    if existed_before:
                        self.assertEqual(rm_calls, [])
                    else:
                        self.assertEqual(rm_calls, [("image", "rm", img_id)])

    @unittest.skipUnless(
        shutil.which("age") and shutil.which("age-keygen"),
        "optional age host tools unavailable",
    )
    def test_full_restore_workspace_records_preexisting_image_and_rolls_back_only_new(
        self,
    ):
        import platform

        for existed_before in (False, True):
            with (
                self.subTest(existed_before=existed_before),
                tempfile.TemporaryDirectory(prefix="oc-box-full-rb-") as tmp,
            ):
                root = Path(tmp)
                raw_oci, image_id = _make_oci_archive(
                    annotations={"org.opencontainers.image.ref.name": "ubuntu:24.04"}
                )
                src_id = "1" * 32
                src_project = "/work/source-project"
                proj_tar = _tar_bytes([(".oc-box-id", tarfile.REGTYPE, src_id + "\n")])
                home_tar = _tar_bytes([("note.txt", tarfile.REGTYPE, b"home")])
                record = json.dumps({"id": src_id, "project": src_project})
                reg_tar = _tar_bytes([("workspace.json", tarfile.REGTYPE, record)])

                private, recipient = crypto.generate_identity()
                enc_dir = root / "enc"
                enc_dir.mkdir(mode=0o700)
                for name, payload in (
                    ("project.age", proj_tar),
                    ("home.age", home_tar),
                    ("registry.age", reg_tar),
                    ("image.age", raw_oci),
                ):
                    crypto.encrypt_bytes(payload, recipient, enc_dir / name)

                manifest = {
                    "format": "oc-box-backup",
                    "format_version": 1,
                    "kind": "full",
                    "created_at": "2026-12-15T00:00:00Z",
                    "architecture": platform.machine(),
                    "source_workspace_id": src_id,
                    "project": src_project,
                    "container_project": src_project,
                    "configuration": {
                        "distro": "tumbleweed",
                        "image": "example.org/tumbleweed:latest",
                        "home": "/home/workspace",
                        "cpus": "2",
                        "memory": "4g",
                        "pids": 64,
                        "created": 1767323045,
                        "ready": True,
                        "devices": [],
                        "podman_args": [],
                        "credentials": {"mode": "env", "env": [], "vault": []},
                    },
                    "sessions": {"sessions": [], "last": None},
                    "image_id": image_id,
                    "components": {
                        name: crypto.digest(enc_dir / name)
                        for name in (
                            "project.age",
                            "home.age",
                            "registry.age",
                            "image.age",
                        )
                    },
                    "expanded_byte_limit": 10 * 1024 * 1024,
                }
                loaded_images = {image_id} if existed_before else set()
                created_containers = {}
                volumes = {}
                labels = {}
                ops = []

                def fake_podman(_box, *args, check=True, timeout=60):
                    ops.append(args)
                    if args[:2] == ("volume", "exists"):
                        return subprocess.CompletedProcess(
                            args, 0 if args[2] in volumes else 1, "", ""
                        )
                    if args[:2] == ("container", "exists"):
                        return subprocess.CompletedProcess(
                            args, 0 if args[2] in created_containers else 1, "", ""
                        )
                    if args[:2] == ("container", "inspect"):
                        name = args[2]
                        cid = created_containers[name]
                        return subprocess.CompletedProcess(
                            args,
                            0,
                            json.dumps(
                                [
                                    {
                                        "Id": cid * 2,
                                        "Config": {"Labels": {box.LABEL: cid}},
                                    }
                                ]
                            ),
                            "",
                        )
                    if args[:2] == ("container", "rm"):
                        target = args[-1]
                        for name, cid in list(created_containers.items()):
                            if target in (name, cid * 2):
                                created_containers.pop(name)
                        return subprocess.CompletedProcess(args, 0, "", "")
                    if args[:2] == ("volume", "create"):
                        vol = root / args[-1]
                        vol.mkdir(mode=0o700)
                        volumes[args[-1]] = vol
                        labels[args[-1]] = args[3].split("=", 1)[1]
                        return subprocess.CompletedProcess(args, 0, "", "")
                    if args[:2] == ("volume", "inspect"):
                        name = args[2]
                        return subprocess.CompletedProcess(
                            args,
                            0,
                            json.dumps(
                                [
                                    {
                                        "Labels": {box.LABEL: labels[name]},
                                        "Mountpoint": str(volumes[name]),
                                    }
                                ]
                            ),
                            "",
                        )
                    if args[:2] == ("volume", "rm"):
                        shutil.rmtree(volumes.pop(args[2]))
                        labels.pop(args[2])
                        return subprocess.CompletedProcess(args, 0, "", "")
                    if args[:2] == ("image", "exists"):
                        return subprocess.CompletedProcess(
                            args, 0 if args[-1] in loaded_images else 1, "", ""
                        )
                    if args[:2] == ("image", "inspect"):
                        return subprocess.CompletedProcess(
                            args, 0, json.dumps([{"Id": "sha256:" + image_id}]), ""
                        )
                    if args[:2] == ("image", "rm"):
                        loaded_images.discard(args[-1])
                        return subprocess.CompletedProcess(args, 0, "", "")
                    return subprocess.CompletedProcess(args, 0, "", "")

                def partial_create(_record_path, data, **_kwargs):
                    created_containers[data["container"]] = data["id"]
                    raise box.BoxError("simulated create failure")

                real_decrypt = crypto.decrypt_stream
                real_arch_cmd = backups.archive_command

                def fake_decrypt(path, key, consumer, **kwargs):
                    if consumer[:2] == ["podman", "load"]:
                        loaded_images.add(image_id)
                        consumer = [
                            sys.executable,
                            "-c",
                            "import sys; assert b'ubuntu:24.04' not in sys.stdin.buffer.read()",
                        ]
                    return real_decrypt(path, key, consumer, **kwargs)

                def no_unshare(b, action, r, **kwargs):
                    kwargs["private"] = False
                    return real_arch_cmd(b, action, r, **kwargs)

                dest = root / "restored-dest"
                with (
                    patch.dict(
                        os.environ,
                        {
                            "OC_BOX_STATE_HOME": str(root / "state"),
                            "XDG_CONFIG_HOME": str(root / "cfg"),
                            "XDG_DATA_HOME": str(root / "data"),
                        },
                    ),
                    patch.object(backups, "command", side_effect=fake_podman),
                    patch.object(backups, "archive_command", side_effect=no_unshare),
                    patch.object(crypto, "decrypt_stream", side_effect=fake_decrypt),
                    patch.object(box, "create_container", side_effect=partial_create),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaisesRegex(box.BoxError, "simulated create failure"),
                ):
                    backups._restore_workspace(box, dest, (manifest, enc_dir, private))
                rm_calls = [c for c in ops if c[:2] == ("image", "rm")]
                if existed_before:
                    self.assertEqual(rm_calls, [])
                    self.assertIn(image_id, loaded_images)
                else:
                    self.assertEqual(rm_calls, [("image", "rm", image_id)])
                    self.assertNotIn(image_id, loaded_images)
                self.assertFalse(dest.exists())

    @unittest.skipUnless(
        shutil.which("age") and shutil.which("age-keygen"),
        "optional age host tools unavailable",
    )
    def test_decrypt_stream_pipeline_sanitizes_valid_and_rejects_bomb_image_age(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-img-pipe-") as tmp:
            root = Path(tmp)
            private, recipient = crypto.generate_identity()

            # Valid tagged OCI image -> untagged cleanly through 3-stage pipeline.
            raw_valid, image_id = _make_oci_archive(
                annotations={"org.opencontainers.image.ref.name": "ubuntu:24.04"}
            )
            valid_age = root / "valid.age"
            crypto.encrypt_bytes(raw_valid, recipient, valid_age)
            captured = root / "captured.tar"
            consumer = [
                sys.executable,
                "-c",
                f"import pathlib, sys; pathlib.Path({str(captured)!r}).write_bytes(sys.stdin.buffer.read())",
            ]
            crypto.decrypt_stream(
                valid_age,
                private,
                consumer,
                filter_command=backups.image_sanitize_command(
                    box,
                    image_id,
                    limit=10 * 1024 * 1024,
                    decompressed_limit=10 * 1024 * 1024,
                ),
            )
            self.assertNotIn(b"ubuntu:24.04", captured.read_bytes())

            # Gzip bomb -> rejected with BackupError, consumer never sees index.json.
            raw_bomb, bomb_id = _make_oci_archive(
                layer_payload=gzip.compress(b"\x00" * (2 * 1024 * 1024)),
                layer_media="application/vnd.oci.image.layer.v1.tar+gzip",
            )
            bomb_age = root / "bomb.age"
            crypto.encrypt_bytes(raw_bomb, recipient, bomb_age)
            bomb_out = root / "bomb.tar"
            consumer_bomb = [
                sys.executable,
                "-c",
                f"import pathlib, sys; pathlib.Path({str(bomb_out)!r}).write_bytes(sys.stdin.buffer.read())",
            ]
            with self.assertRaisesRegex(crypto.BackupError, "image archive validation"):
                crypto.decrypt_stream(
                    bomb_age,
                    private,
                    consumer_bomb,
                    filter_command=backups.image_sanitize_command(
                        box,
                        bomb_id,
                        limit=10 * 1024 * 1024,
                        decompressed_limit=256 * 1024,
                    ),
                )
            if bomb_out.exists():
                self.assertNotIn(b"index.json", bomb_out.read_bytes())


class StatusReportSecurityTests(unittest.TestCase):
    """M-04b & M-08: Safe .oc-box-id read, podman_args redaction, terminal sanitization."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="oc-box-sec-status-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(self.root / "registry")})
        env.start()
        self.addCleanup(env.stop)
        self.project = self.root / "proj"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")

    def test_project_condition_rejects_fifo_hardlink_oversized_and_symlink_dir(self):
        marker = self.project / ".oc-box-id"

        # Valid marker still succeeds.
        self.assertEqual(
            status_report.project_condition(self.data), ("present", self.data["id"])
        )

        # FIFO must fail closed immediately without blocking.
        marker.unlink()
        os.mkfifo(marker)
        started = time.monotonic()
        self.assertEqual(
            status_report.project_condition(self.data), ("invalid marker", None)
        )
        self.assertLess(time.monotonic() - started, 2.0)

        # Hardlinked marker (st_nlink == 2).
        marker.unlink()
        other = self.root / "other-marker"
        other.write_text(self.data["id"] + "\n")
        os.link(other, marker)
        self.assertEqual(
            status_report.project_condition(self.data), ("invalid marker", None)
        )

        # Oversized marker (> 128 bytes).
        marker.unlink()
        marker.write_text(self.data["id"] + " " * 200)
        self.assertEqual(
            status_report.project_condition(self.data), ("invalid marker", None)
        )

        # Symlink marker.
        marker.unlink()
        marker.symlink_to(other)
        self.assertEqual(
            status_report.project_condition(self.data), ("invalid marker", None)
        )

        # Symlink project directory (both valid target and dangling).
        real_copy = self.root / "real-copy"
        real_copy.mkdir()
        link_proj = self.root / "link-proj"
        link_proj.symlink_to(real_copy)
        self.assertEqual(
            status_report.project_condition({**self.data, "project": str(link_proj)}),
            ("replaced directory", None),
        )
        dangling = self.root / "dangling-proj"
        dangling.symlink_to(self.root / "does-not-exist")
        self.assertEqual(
            status_report.project_condition({**self.data, "project": str(dangling)}),
            ("replaced directory", None),
        )

        # Regular file replacing project directory.
        file_proj = self.root / "file-proj"
        file_proj.write_text("not a dir")
        self.assertEqual(
            status_report.project_condition({**self.data, "project": str(file_proj)}),
            ("replaced directory", None),
        )

    def test_collect_workspace_redacts_podman_args_for_json_and_text(self):
        self.data["podman_args"] = [
            "--env=API_KEY=super-secret-value",
            "--http-proxy=http://user:pass@proxy.example:8080",
            "--privileged",
            "bare-secret-token",
        ]
        podman_missing = lambda *args, **_kw: subprocess.CompletedProcess(
            args, 1 if args[1] == "exists" else 125, "", ""
        )
        report = status_report.collect_reports(
            [(self.path, self.data)],
            podman=podman_missing,
            session_state=lambda _p: {"sessions": [], "last": None},
            include_storage=False,
        )
        item = report["workspaces"][0]
        self.assertEqual(
            item["podman_args"],
            [
                "--env=[value omitted]",
                "--http-proxy=[value omitted]",
                "[option omitted]",
                "[option omitted]",
            ],
        )
        dumped = json.dumps(report)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status_report.print_report(report)
        text = out.getvalue()
        for secret in (
            "super-secret-value",
            "user:pass",
            "API_KEY",
            "bare-secret-token",
        ):
            self.assertNotIn(secret, dumped)
            self.assertNotIn(secret, text)

    def test_print_report_and_print_table_sanitize_terminal_escapes_and_bidi(self):
        poison = "a\x1b[31m\x1b]0;pwn\x07\x9b31m\r\u202eb"
        report = {
            "sampled_at": "2026-12-15T00:00:00Z" + poison,
            "workspaces": [
                {
                    "workspace_id": "id-" + poison,
                    "distro": "ubuntu-" + poison,
                    "standalone": True,
                    "opencode_version": "2.4.1" + poison,
                    "verify_runtime": False,
                    "runtime_digest": None,
                    "project": "/work/" + poison,
                    "container_project": "/container/" + poison,
                    "project_status": "present-" + poison,
                    "container_name": "oc-box-" + poison,
                    "container_id": "cid-" + poison,
                    "state": "running-" + poison,
                    "image": "img-" + poison,
                    "storage_driver": "overlay-" + poison,
                    "devices": ["/dev/gpu-" + poison],
                    "podman_args": ["--env=SECRET=raw-" + poison],
                    "created_at": "2026-12-15-" + poison,
                    "started_at": None,
                    "uptime_seconds": 60,
                    "exit_code": 0,
                    "oom_killed": False,
                    "health": "healthy-" + poison,
                    "restarts": 1,
                    "limits": {"cpu_cores": 2, "memory_bytes": 1024, "pids": 64},
                    "metrics": {
                        "cpu_percent": 1.0,
                        "memory_bytes": 512,
                        "memory_limit_bytes": 1024,
                        "pids": 4,
                        "block_read_bytes": 0,
                        "block_write_bytes": 0,
                    },
                    "storage": {
                        "writable_layer_bytes": 100,
                        "rootfs_bytes": 200,
                        "private_home_bytes": 300,
                        "project_bytes": 400,
                        "project_filesystem": None,
                        "home_filesystem": None,
                    },
                    "session_id": "ses_" + poison,
                    "recorded_sessions": 1,
                    "host_archive_id": "arch_" + poison,
                    "notes": ["note-" + poison],
                }
            ],
        }
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status_report.print_report(report)
        rendered = out.getvalue()
        for bad in ("\x1b", "\x9b", "\x07", "\r", "\u202e"):
            self.assertNotIn(bad, rendered)
        self.assertNotIn("SECRET=raw", rendered)
        self.assertIn("--env=[value omitted]", rendered)

    def test_validate_manifest_rejects_control_ansi_c1_and_bidi_chars(self):
        base = {
            "format": "oc-box-backup",
            "format_version": 1,
            "kind": "portable",
            "created_at": "2026-12-15T00:00:00Z",
            "architecture": "x86_64",
            "source_workspace_id": "a" * 32,
            "project": "/work/example",
            "container_project": "/work/container",
            "configuration": {
                "distro": "tumbleweed",
                "image": "example.org/tumbleweed:latest",
                "home": "/home/workspace",
                "cpus": "2",
                "memory": "4g",
                "pids": 64,
                "created": 1767323045,
                "ready": True,
                "devices": ["/dev/accel/accel0"],
                "podman_args": ["--privileged"],
                "credentials": {"mode": "env", "env": [], "vault": []},
            },
            "sessions": {"sessions": [], "last": None},
            "image_id": None,
            "components": {},
            "expanded_byte_limit": 4096,
        }
        backups.validate_manifest(box, base)
        payloads = ("\x1b[31m", "\x9b31m", "\r", "\x07", "\u202e", "\u2066", "\x00")
        mutators = {
            "project": lambda m, p: m.__setitem__("project", "/work/bad" + p),
            "container_project": lambda m, p: m.__setitem__(
                "container_project", "/work/bad" + p
            ),
            "home": lambda m, p: m["configuration"].__setitem__("home", "/home/ws" + p),
            "devices": lambda m, p: m["configuration"].__setitem__(
                "devices", ["/dev/accel" + p]
            ),
            "podman_args": lambda m, p: m["configuration"].__setitem__(
                "podman_args", ["--env=A=" + p]
            ),
            "architecture": lambda m, p: m.__setitem__("architecture", "x86_64" + p),
            "created_at": lambda m, p: m.__setitem__(
                "created_at", "2026-12-15T00:00:00Z" + p
            ),
        }
        for field_name, mutate in mutators.items():
            for payload in payloads:
                with self.subTest(field=field_name, payload=repr(payload)):
                    changed = json.loads(json.dumps(base))
                    mutate(changed, payload)
                    with self.assertRaises(crypto.BackupError):
                        backups.validate_manifest(box, changed)


class XdgAndConfigHardeningTests(unittest.TestCase):
    """M-09: Empty/relative XDG & OC_BOX_STATE_HOME + safe config.json reads."""

    def test_empty_and_relative_xdg_vars_fall_back_to_home(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-xdg-") as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            (home / ".config/oc-box").mkdir(parents=True)
            cfg = home / ".config/oc-box/config.json"
            cfg.write_text('{"vault_min_passphrase_length": 15}')
            cfg.chmod(0o600)
            for bad in ("", "relative/path", "./local", "../escape", "/abs/../escape"):
                with (
                    self.subTest(bad=bad),
                    patch.object(Path, "home", return_value=home),
                    patch.dict(
                        os.environ,
                        {
                            "XDG_DATA_HOME": bad,
                            "XDG_CONFIG_HOME": bad,
                            "XDG_STATE_HOME": bad,
                        },
                        clear=True,
                    ),
                ):
                    self.assertEqual(
                        vault.vault_path(),
                        home / ".local/share/oc-box/credentials/vault.json",
                    )
                    self.assertEqual(
                        activity_log._root(None), home / ".local/state/oc-box"
                    )
                    self.assertEqual(secret_prompt.passphrase_minimum("vault"), 15)

    def test_empty_and_relative_oc_box_state_home_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-state-cwd-") as tmp:
            cwd = Path(tmp)
            for bad in ("", "relative/state", "../escape", "/abs/../escape"):
                with (
                    self.subTest(bad=bad),
                    patch.dict(os.environ, {"OC_BOX_STATE_HOME": bad}, clear=True),
                ):
                    with self.assertRaisesRegex(
                        ValueError, "Invalid activity directory"
                    ):
                        activity_log._root(None)
                    self.assertFalse(activity_log.record_event("tui.started"))
                    self.assertEqual(activity_log.read_events(), [])
            self.assertEqual(list(cwd.iterdir()), [])

    def test_passphrase_minimum_rejects_unsafe_config_files_and_dirs(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-cfg-sec-") as tmp:
            base = Path(tmp)
            cfg_dir = base / "oc-box"
            cfg_dir.mkdir(mode=0o700)
            cfg = cfg_dir / "config.json"
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(base)}):
                # Symlink config.json.
                target = base / "real.json"
                target.write_text('{"backup_min_passphrase_length": 16}')
                cfg.symlink_to(target)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")
                cfg.unlink()

                # Oversized (> 64 KiB).
                cfg.write_bytes(b"{" + b" " * (65 * 1024) + b"}")
                cfg.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")
                cfg.unlink()

                # Hardlink (nlink == 2).
                os.link(target, cfg)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")
                cfg.unlink()

                # World-writable config file.
                cfg.write_text('{"backup_min_passphrase_length": 16}')
                cfg.chmod(0o666)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")
                cfg.chmod(0o600)
                self.assertEqual(secret_prompt.passphrase_minimum("backup"), 16)

                # FIFO must fail closed without blocking.
                cfg.unlink()
                os.mkfifo(cfg)
                started = time.monotonic()
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")
                self.assertLess(time.monotonic() - started, 2.0)
                cfg.unlink()

                # Group/world-writable parent oc-box directory.
                cfg.write_text('{"backup_min_passphrase_length": 16}')
                cfg.chmod(0o600)
                cfg_dir.chmod(0o777)
                try:
                    with self.assertRaisesRegex(ValueError, "Cannot read"):
                        secret_prompt.passphrase_minimum("backup")
                finally:
                    cfg_dir.chmod(0o700)

                # Symlink oc-box directory.
                cfg.unlink()
                cfg_dir.rmdir()
                real_dir = base / "real-oc-box"
                real_dir.mkdir(mode=0o700)
                (real_dir / "config.json").write_text(
                    '{"backup_min_passphrase_length": 16}'
                )
                cfg_dir.symlink_to(real_dir)
                with self.assertRaisesRegex(ValueError, "Cannot read"):
                    secret_prompt.passphrase_minimum("backup")


class BackupCryptoAndArchiveHardeningTests(unittest.TestCase):
    """L-08: Controlling-TTY enforcement in small(), PAX depth bound, strict envelope."""

    def test_small_tty_errors_fails_closed_when_dev_tty_unavailable(self):
        with (
            patch.object(crypto.secret_prompt, "operation_active", return_value=False),
            patch.object(
                crypto.os,
                "open",
                side_effect=OSError(errno.ENXIO, "no controlling tty"),
            ),
            patch.object(crypto, "small_capture") as capture,
        ):
            with self.assertRaisesRegex(
                crypto.BackupError, "controlling host terminal"
            ):
                crypto.small(["age", "--decrypt", "x.age"], tty_errors=True)
            capture.assert_not_called()

    def test_small_tty_errors_flushes_tty_and_binds_stdin_devnull(self):
        attrs = [0, 0, 0, termios.ECHO, 0, 0, [0] * termios.NCCS]
        completed = subprocess.CompletedProcess(["age"], 0, b"", b"")
        with (
            patch.object(crypto.secret_prompt, "operation_active", return_value=False),
            patch.object(crypto.os, "open", return_value=99),
            patch.object(crypto.os, "isatty", return_value=True),
            patch.object(crypto.os, "close") as close_fd,
            patch.object(crypto.termios, "tcgetattr", return_value=attrs),
            patch.object(crypto.termios, "tcflush") as tcflush,
            patch.object(crypto.termios, "tcsetattr") as tcsetattr,
            patch.object(crypto.subprocess, "run", return_value=completed) as run,
        ):
            crypto.small(["age", "--decrypt", "x.age"], tty_errors=True)
        tcflush.assert_called_once_with(99, termios.TCIFLUSH)
        tcsetattr.assert_called_once_with(99, termios.TCSAFLUSH, attrs)
        close_fd.assert_called_once_with(99)
        self.assertEqual(run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertNotIn("input", run.call_args.kwargs)

    def test_bounded_tar_info_limits_consecutive_extended_headers(self):
        pax_body = b"13 comment=x\n"
        pax_hdr = tarfile.TarInfo("PaxHeaders/x")
        pax_hdr.type = tarfile.XHDTYPE
        pax_hdr.size = len(pax_body)
        pax_block = (
            pax_hdr.tobuf(tarfile.PAX_FORMAT) + pax_body + bytes(512 - len(pax_body))
        )
        reg = tarfile.TarInfo("ok.txt")
        reg.size = 2
        reg_block = reg.tobuf(tarfile.GNU_FORMAT) + b"hi" + bytes(510) + bytes(1024)

        with tempfile.TemporaryDirectory(prefix="oc-box-pax-ok-") as dest:
            backup_archive.extract(
                Path(dest), 1024, stream=io.BytesIO(pax_block * 8 + reg_block)
            )
            self.assertEqual((Path(dest) / "ok.txt").read_bytes(), b"hi")

        for count in (9, 1500):
            with (
                self.subTest(pax_count=count),
                tempfile.TemporaryDirectory(prefix="oc-box-pax-bad-") as dest,
            ):
                with self.assertRaisesRegex(ValueError, "Nested archive metadata"):
                    backup_archive.extract(
                        Path(dest),
                        1024 * 1024,
                        stream=io.BytesIO(pax_block * count + reg_block),
                    )

        # Also test chained GNU longname headers.
        long_body = b"ok.txt\x00"
        gnu_hdr = tarfile.TarInfo("././@LongLink")
        gnu_hdr.type = tarfile.GNUTYPE_LONGNAME
        gnu_hdr.size = len(long_body)
        gnu_block = (
            gnu_hdr.tobuf(tarfile.GNU_FORMAT) + long_body + bytes(512 - len(long_body))
        )
        with tempfile.TemporaryDirectory(prefix="oc-box-gnu-bad-") as dest:
            with self.assertRaisesRegex(ValueError, "Nested archive metadata"):
                backup_archive.extract(
                    Path(dest),
                    1024 * 1024,
                    stream=io.BytesIO(gnu_block * 9 + reg_block),
                )

    def test_opened_rejects_outer_pax_gnu_headers_and_catches_recursion_error(self):
        pax_body = b"13 comment=x\n"
        long_body = b"key.age\x00"
        reg = tarfile.TarInfo("key.age")
        reg.size = 4
        reg_block = reg.tobuf(tarfile.GNU_FORMAT) + b"data" + bytes(508) + bytes(1024)

        def make_ext(kind, body, fmt):
            hdr = tarfile.TarInfo("ext")
            hdr.type = kind
            hdr.size = len(body)
            return hdr.tobuf(fmt) + body + bytes(512 - len(body))

        envelopes = {
            "pax-x": make_ext(tarfile.XHDTYPE, pax_body, tarfile.PAX_FORMAT)
            + reg_block,
            "pax-g": make_ext(tarfile.XGLTYPE, pax_body, tarfile.PAX_FORMAT)
            + reg_block,
            "gnu-L": make_ext(tarfile.GNUTYPE_LONGNAME, long_body, tarfile.GNU_FORMAT)
            + reg_block,
            "gnu-K": make_ext(tarfile.GNUTYPE_LONGLINK, long_body, tarfile.GNU_FORMAT)
            + reg_block,
        }
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-env-pax-") as tmp,
            patch.object(crypto, "tools"),
        ):
            for label, payload in envelopes.items():
                with self.subTest(label=label):
                    archive = Path(tmp) / f"{label}.ocbox"
                    archive.write_bytes(payload)
                    with self.assertRaisesRegex(
                        crypto.BackupError, "Invalid or truncated backup envelope"
                    ):
                        with crypto.opened(archive, []):
                            pass

            # Verify RecursionError is also caught and converted to BackupError.
            plain = Path(tmp) / "plain.ocbox"
            plain.write_bytes(reg_block)
            with patch.object(
                crypto.tarfile, "open", side_effect=RecursionError("deep")
            ):
                with self.assertRaisesRegex(
                    crypto.BackupError, "Invalid or truncated backup envelope"
                ):
                    with crypto.opened(plain, []):
                        pass

    def test_passphrase_tool_isolates_python_pins_cwd_and_blocks_cwd_hijack(self):
        """FVP-01: _passphrase_tool uses -I -S -B with cwd='/' and blocks CWD hijack."""
        with tempfile.TemporaryDirectory(
            prefix="oc-box-fvp01-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as tmp:
            evil_cwd = Path(tmp) / "evil"
            evil_cwd.mkdir()
            (evil_cwd / "rel").mkdir()
            hijack_marker = Path(tmp) / "hijacked.txt"
            for mod in ("fcntl.py", "termios.py", "sitecustomize.py"):
                (evil_cwd / mod).write_text(
                    f"from pathlib import Path\n"
                    f"Path({str(hijack_marker)!r}).write_text({mod!r})\n",
                    encoding="utf-8",
                )
            fake_age = evil_cwd / "fake-age"
            fake_age.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, sys\n"
                "argv = sys.argv[1:]\n"
                "out_idx = argv.index('--output') + 1\n"
                "out_path = argv[out_idx]\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'Enter passphrase: ')\n"
                "    first = tty.readline().decode('utf-8').rstrip('\\r\\n')\n"
                "    tty.write(b'Confirm passphrase: ')\n"
                "    second = tty.readline().decode('utf-8').rstrip('\\r\\n')\n"
                "assert first == second == 'FVP01-secret-passphrase'\n"
                "report = json.dumps({'cwd': os.getcwd(), 'out_path': out_path})\n"
                "pathlib.Path(out_path).write_text(report, encoding='utf-8')\n"
                "sys.stdout.write(report)\n",
                encoding="utf-8",
            )
            fake_age.chmod(0o755)

            prev_cwd = os.getcwd()
            try:
                os.chdir(evil_cwd)
                with patch.dict(
                    os.environ,
                    {
                        "PYTHONPATH": str(evil_cwd),
                        "PYTHONSTARTUP": str(evil_cwd / "sitecustomize.py"),
                    },
                ):
                    result = crypto._passphrase_tool(
                        ["./fake-age", "--output", "rel/out.age"],
                        "FVP01-secret-passphrase",
                        prompts=(b"Enter passphrase", b"Confirm passphrase"),
                    )
            finally:
                os.chdir(prev_cwd)

            self.assertFalse(
                hijack_marker.exists(),
                "malicious CWD fcntl.py/termios.py/sitecustomize.py must never run",
            )
            observed = json.loads(result.decode("utf-8"))
            self.assertEqual(observed["cwd"], "/")
            expected_out = str((evil_cwd / "rel" / "out.age").absolute())
            self.assertEqual(observed["out_path"], expected_out)
            self.assertEqual(
                json.loads((evil_cwd / "rel" / "out.age").read_text(encoding="utf-8")),
                observed,
            )

        # Also assert exact Popen isolation flags and cwd='/'.
        captured = {}

        def fake_popen(argv, **kwargs):
            captured["argv"] = list(argv)
            captured["kwargs"] = dict(kwargs)
            raise OSError("stop-after-capture")

        with (
            patch.object(crypto.subprocess, "Popen", side_effect=fake_popen),
            self.assertRaises(crypto.BackupError),
        ):
            crypto._passphrase_tool(
                ["age", "--encrypt", "--passphrase", "--output", "key.age"],
                "synthetic-passphrase",
            )
        self.assertEqual(captured["argv"][:5], [sys.executable, "-I", "-S", "-B", "-c"])
        self.assertEqual(captured["kwargs"].get("cwd"), "/")
        self.assertTrue(os.path.isabs(captured["argv"][-1]))

    def test_archive_command_isolates_python_in_all_modes(self):
        """FVP-09: backups.archive_command passes -I -B in both unpinned and pinned modes."""
        root = Path("/tmp/example-root")
        for action, private, pinned, limit in (
            ("create", False, False, None),
            ("create", True, False, None),
            ("extract", False, False, 4096),
            ("extract", True, False, 4096),
            ("extract", False, True, 4096),
        ):
            with self.subTest(action=action, private=private, pinned=pinned):
                cmd = backups.archive_command(
                    box,
                    action,
                    root,
                    private=private,
                    pinned=pinned,
                    limit=limit,
                )
                idx = cmd.index(sys.executable)
                self.assertEqual(cmd[idx : idx + 3], [sys.executable, "-I", "-B"])


class HostAuthProcessGroupCleanupTests(unittest.TestCase):
    """L-09a: Orphan native server process group cleanup on timeout/failure/interrupt."""

    def _make_store(self, root, script_body):
        stage = root / "stage"
        (stage / "cwd").mkdir(parents=True)
        binary = root / "fake-opencode"
        binary.write_text(f"#!{sys.executable}\n{script_body}\n")
        binary.chmod(0o700)
        return host_backup_auth._Native(binary, stage, {"PATH": os.environ["PATH"]})

    def _wait_dead(self, pid, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.02)
        return False

    def test_orphan_grandchild_process_group_is_killed_on_post_exit_timeout(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-pg-timeout-") as tmp:
            root = Path(tmp)
            pid_file = root / "grandchild.pid"
            script = (
                "import os, subprocess, sys\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"with open({str(pid_file)!r}, 'w') as out:\n"
                "    out.write(str(child.pid))\n"
            )
            store = self._make_store(root, script)
            with (
                patch.object(host_backup_auth, "_system_config"),
                self.assertRaises(crypto.BackupError),
            ):
                store.call("auth", "export")

            grandchild_pid = int(pid_file.read_text().strip())
            try:
                self.assertTrue(
                    self._wait_dead(grandchild_pid),
                    f"orphan grandchild {grandchild_pid} survived timeout",
                )
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(grandchild_pid, signal.SIGKILL)

    def test_orphan_grandchild_process_group_is_killed_on_keyboard_interrupt(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-pg-int-") as tmp:
            root = Path(tmp)
            pid_file = root / "grandchild.pid"
            script = (
                "import subprocess, sys\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"with open({str(pid_file)!r}, 'w') as out:\n"
                "    out.write(str(child.pid))\n"
            )
            store = self._make_store(root, script)
            real_killpg = os.killpg

            def interrupt_probe(pgid, sig):
                if sig == 0:
                    raise KeyboardInterrupt
                return real_killpg(pgid, sig)

            with (
                patch.object(host_backup_auth, "_system_config"),
                patch.object(
                    host_backup_auth.os, "killpg", side_effect=interrupt_probe
                ),
                self.assertRaises(KeyboardInterrupt),
            ):
                store.call("auth", "export")

            grandchild_pid = int(pid_file.read_text().strip())
            try:
                self.assertTrue(
                    self._wait_dead(grandchild_pid),
                    f"orphan grandchild {grandchild_pid} survived KeyboardInterrupt",
                )
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(grandchild_pid, signal.SIGKILL)


class SecretPromptBufferZeroingTests(unittest.TestCase):
    """L-09b: Mutable plaintext buffers are zeroed/cleared in finally blocks."""

    def test_zero_bytes_overwrites_in_place_before_clearing(self):
        buf = bytearray(b"top-secret-passphrase")
        observed_before_clear = []

        class TrackedBytearray(bytearray):
            def clear(self):
                observed_before_clear.append(bytes(self))
                super().clear()

        tracked = TrackedBytearray(b"top-secret-passphrase")
        secret_prompt._zero_bytes(tracked)
        self.assertEqual(observed_before_clear, [b"\x00" * len(buf)])
        self.assertEqual(len(tracked), 0)

        chars = list("secret")
        secret_prompt._clear_chars(chars)
        self.assertEqual(chars, [])

    def test_read_secret_and_view_secret_clear_buffers_on_accept_and_interrupt(self):
        attributes = [0, 0, 0, termios.ECHO, 0, 0, [0] * termios.NCCS]
        editors = []
        viewers = []
        zeroed = []

        class TrackedEditor(secret_prompt.Editor):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                editors.append(self)

        class TrackedViewer(secret_prompt.Viewer):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                viewers.append(self)

        real_zero = secret_prompt._zero_bytes

        def spy_zero(buf):
            if buf is not None:
                zeroed.append(len(buf))
            return real_zero(buf)

        # 1. read_secret normal accept (with bracketed paste).
        paste_seq = (
            secret_prompt.PASTE_START
            + b"pasted-secret"
            + secret_prompt.PASTE_END
            + b"\n"
        )
        with (
            patch.object(secret_prompt, "Editor", TrackedEditor),
            patch.object(secret_prompt, "_zero_bytes", side_effect=spy_zero),
            patch.object(os, "open", return_value=7),
            patch.object(os, "close"),
            patch.object(os, "isatty", return_value=True),
            patch.object(
                os, "get_terminal_size", return_value=os.terminal_size((80, 24))
            ),
            patch.object(os, "read", return_value=paste_seq),
            patch.object(termios, "tcgetattr", return_value=attributes),
            patch.object(termios, "tcsetattr"),
            patch.object(signal, "signal"),
            patch.object(select, "select", return_value=([7], [], [])),
            patch.object(secret_prompt, "write"),
        ):
            result = secret_prompt.read_secret("Passphrase: ")
        self.assertEqual(result, "pasted-secret")
        self.assertEqual(editors[-1].chars, [])
        self.assertTrue(any(size > 0 for size in zeroed))

        # 2. read_secret interrupted mid-paste (pasted buffer non-empty!).
        zeroed.clear()
        chunks = iter([secret_prompt.PASTE_START + b"partial-secret", b""])
        with (
            patch.object(secret_prompt, "Editor", TrackedEditor),
            patch.object(secret_prompt, "_zero_bytes", side_effect=spy_zero),
            patch.object(os, "open", return_value=7),
            patch.object(os, "close"),
            patch.object(os, "isatty", return_value=True),
            patch.object(
                os, "get_terminal_size", return_value=os.terminal_size((80, 24))
            ),
            patch.object(os, "read", side_effect=lambda *_a: next(chunks)),
            patch.object(termios, "tcgetattr", return_value=attributes),
            patch.object(termios, "tcsetattr"),
            patch.object(signal, "signal"),
            patch.object(select, "select", return_value=([7], [], [])),
            patch.object(secret_prompt, "write"),
            self.assertRaises(EOFError),
        ):
            secret_prompt.read_secret("Passphrase: ")
        self.assertEqual(editors[-1].chars, [])
        self.assertTrue(any(size > 0 for size in zeroed))

        # 3. view_secret closes and clears viewer.chars and pending.
        zeroed.clear()
        with (
            patch.object(secret_prompt, "Viewer", TrackedViewer),
            patch.object(secret_prompt, "_zero_bytes", side_effect=spy_zero),
            patch.object(os, "open", return_value=8),
            patch.object(os, "close"),
            patch.object(os, "isatty", return_value=True),
            patch.object(
                os, "get_terminal_size", return_value=os.terminal_size((80, 24))
            ),
            patch.object(os, "read", return_value=b"q"),
            patch.object(termios, "tcgetattr", return_value=attributes),
            patch.object(termios, "tcsetattr"),
            patch.object(signal, "signal"),
            patch.object(select, "select", return_value=([8], [], [])),
            patch.object(secret_prompt, "write"),
        ):
            secret_prompt.view_secret("Token: ", "visible-secret-value")
        self.assertEqual(viewers[-1].chars, [])
        self.assertGreaterEqual(len(zeroed), 1)


if __name__ == "__main__":
    unittest.main()
