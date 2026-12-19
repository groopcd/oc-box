#!/usr/bin/env python3
"""Offline native OpenCode 2.x Studio live attach & full-panel smoke.

Starts one unmodified native OpenCode 2.x server in isolated temporary storage,
binds `AttachedStudioOwner` + `OriginalPairTransport` over a local loopback
relay (no Podman), completes Studio's cryptographic dual-origin enrollment
handshake, verifies Chat transcript, Status/Sessions/
Logs/Storage reads, Session archive/unarchive, Settings availability, and
honest stopped-only backup/purge refusal.
"""

import argparse
import base64
import contextlib
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from oc_box import (  # noqa: E402
    oc_box as box,
    web_guest_duplex_exec as duplex_exec,
    web_guest_duplex_worker as duplex_worker,
    web_manager_access as access,
    web_manager_native_pair as pairing,
    web_manager_operations as operations,
    web_manager_reservations as ports,
    web_named_protocol,
    web_studio_attach as attach,
    workspace_control,
    workspace_service as service,
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_dec(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(key, domain, *parts):
    return hmac.digest(key, domain + b"".join(parts), "sha256")


def http_req(host, port, method, path, *, headers=None, body=None, timeout=15):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = {"Host": host}
    if headers:
        hdrs.update(headers)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def start_native_server(opencode_bin, home, project):
    password = secrets.token_urlsafe(32)
    env = {
        "PATH": f"{Path(opencode_bin).parent}:/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "OPENCODE_PASSWORD": password,
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_CONFIG_CONTENT": json.dumps(
            {"update": "disable", "automations": False, "snapshots": False}
        ),
    }
    proc = subprocess.Popen(
        [opencode_bin, "serve", "--stdio", "--port", "0"],
        cwd=str(project),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 20
    address = None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("Native OpenCode server exited before announcing URL.")
        text = line.decode("utf-8", errors="replace").strip()
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and isinstance(payload.get("url"), str):
            address = payload["url"]
            break
    require(address is not None, "Timed out waiting for native OpenCode serve URL.")
    return proc, address, password


def native_api(url, password, method, path, payload=None):
    parsed = urlsplit(url)
    auth = "Basic " + base64.b64encode(f"opencode:{password}".encode()).decode("ascii")
    headers = {"Authorization": auth, "Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    status, _, raw = http_req(
        parsed.netloc, parsed.port, method, path, headers=headers, body=body
    )
    require(200 <= status < 300, f"Native API {method} {path} failed: HTTP {status}")
    return json.loads(raw.decode("utf-8")) if raw else None


def seed_studio_history(url, password, project, session, title, *, count=96):
    location = {"directory": str(project)}
    native_api(
        url,
        password,
        "POST",
        "/api/experimental/session/import",
        {
            "location": location,
            "info": {
                "id": session,
                "projectID": "global",
                "title": title,
                "cost": 0,
                "tokens": {
                    "input": 0,
                    "output": 0,
                    "reasoning": 0,
                    "cache": {"read": 0, "write": 0},
                },
                "time": {"created": 1, "updated": count},
                "location": location,
            },
            "messages": [
                {
                    "id": f"msg_studio_history_{n:03}",
                    "type": "user",
                    "time": {"created": n},
                    "text": f"History fixture message {n:03}",
                }
                for n in range(1, count + 1)
            ],
        },
    )
    return session


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", required=True)
    args = parser.parse_args()
    opencode_bin = str(Path(args.opencode).resolve())
    require(os.access(opencode_bin, os.X_OK), f"Not executable: {opencode_bin}")

    with tempfile.TemporaryDirectory(prefix="oc-box-studio-live-v2-") as td:
        root = Path(td)
        home = root / "home"
        project = root / "project"
        state = root / "state"
        for d in (home, project, state):
            d.mkdir(parents=True)

        proc, native_url, password = start_native_server(opencode_bin, home, project)
        try:
            info = native_api(native_url, password, "GET", "/api/info")
            version = info["version"]
            created = native_api(
                native_url,
                password,
                "POST",
                "/api/session",
                {"location": {"directory": str(project)}},
            )
            session_id = created["data"]["id"]
            require(
                session_id.startswith("ses"), f"Unexpected session ID: {session_id}"
            )

            with patch.dict(
                os.environ, {"OC_BOX_STATE_HOME": str(state), "OC_BOX_CONTAINER": ""}
            ):
                ws_path, ws_data = box.create_workspace(project, "tumbleweed")
                ws_data.update(ready=True, opencode_version=version)
                box.atomic_json(ws_path, ws_data)
                workspace_control.capture(ws_path)

                connection = {
                    "url": native_url,
                    "password": password,
                    "workspace": ws_data["id"],
                    "version": version,
                    "session": session_id,
                }
                cid = "a" * 64
                started_at = "2026-12-13T00:00:00Z"

                def local_api(
                    _box, _data, conn, method, path, payload=None, *, timeout=None
                ):
                    return native_api(
                        conn["url"], conn["password"], method, path, payload
                    )

                def local_duplex_command(binding):
                    port = urlsplit(binding.identity.endpoint).port
                    source = Path(duplex_worker.__file__).read_text(encoding="utf-8")
                    return box.ContainerCommand(
                        [sys.executable, "-I", "-S", "-B", "-c", source, str(port)],
                        {"PATH": "/usr/bin:/bin"},
                    )

                with (
                    patch.object(
                        web_named_protocol,
                        "_running_instance",
                        return_value=(cid, started_at),
                    ),
                    patch.object(service, "api", side_effect=local_api),
                    patch.object(
                        duplex_exec, "_command", side_effect=local_duplex_command
                    ),
                ):
                    attached = attach.AttachedStudioOwner(
                        box, ws_path, ws_data, connection, owning=False
                    )
                    require(
                        attached.resolve_session(session_id) == session_id,
                        "Explicit session lookup failed on real OpenCode envelope.",
                    )
                    require(
                        attached.resolve_session(None) == session_id,
                        "Auto-resolved session did not match active root.",
                    )
                    allocation = ports.DualReservations()
                    pair = allocation.take()
                    transport = pairing.OriginalPairTransport(
                        attached, allocation, pair
                    )
                    attached._reviewed_gateway = transport
                    state_obj = transport.bind(
                        before_mount=True,
                        stock_session=session_id,
                        manager_page=True,
                        manager_workspace_reads=True,
                        manager_settings=True,
                        chat=True,
                        manager_terminal=True,
                        auto_panels=True,
                        single_lifetime_terminal=False,
                        grant_seconds=attach.LIVE_GRANT_SECONDS,
                    )
                    try:
                        require(
                            state_obj.coordinator.start(),
                            "Studio coordinator failed to start.",
                        )
                        invite = state_obj.take_invitation()
                        require(invite is not None, "Missing Studio invitation.")

                        mgr_host = pair.manager.authority
                        mgr_port = pair.manager.address[1]
                        mgr_origin = pair.manager.origin
                        nat_host = pair.native.authority
                        nat_port = pair.native.address[1]
                        nat_origin = pair.native.origin

                        # 1. Fetch manager document and verify auto-panels + reattach markers
                        st, _, html = http_req(mgr_host, mgr_port, "GET", "/studio")
                        require(st == 200, f"GET /studio -> {st}")
                        require(
                            b'data-auto-panels="true"' in html
                            and b'data-reattach="true"' in html
                            and b'data-live-operations="true"' in html,
                            "Manager HTML missing live Studio markers.",
                        )

                        # 2. Complete exact browser cryptographic enrollment & cross-origin pairing
                        seed = secrets.token_bytes(32)
                        st, _, slot_raw = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/studio",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"invite={b64u(invite)}&key={b64u(seed)}".encode(),
                        )
                        require(st == 200, f"POST /studio enroll -> {st}")
                        slot_str = slot_raw.decode("ascii")
                        slot = b64u_dec(slot_str)

                        # Frame document + commitment + PIN + REDEEM + before-mount
                        st, _, _ = http_req(
                            nat_host, nat_port, "GET", "/oc-box/studio/frame"
                        )
                        require(st == 200, f"GET native frame -> {st}")
                        st, _, _ = http_req(
                            nat_host,
                            nat_port,
                            "GET",
                            "/oc-box/studio/frame-bootstrap.mjs",
                        )
                        require(st == 200, f"GET frame bootstrap -> {st}")

                        opening = secrets.token_bytes(32)
                        commitment = hashlib.sha256(
                            b"studio-tab-fixture/v1/frame\0" + slot + opening
                        ).digest()
                        pin = sign(
                            seed, b"studio-tab-fixture/v1/pin\0", slot, commitment
                        )
                        st, _, binding_raw = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/studio",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"slot={slot_str}&commitment={b64u(commitment)}&proof={b64u(pin)}".encode(),
                        )
                        require(st == 200, f"POST /studio pin -> {st}")
                        binding_str = binding_raw.decode("ascii")

                        st, hdrs, _ = http_req(
                            nat_host,
                            nat_port,
                            "POST",
                            "/oc-box/studio/frame",
                            headers={
                                "Origin": nat_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"binding={binding_str}&opening={b64u(opening)}".encode(),
                        )
                        require(st == 302, f"POST native redeem -> {st}")
                        set_cookie = next(
                            (v for k, v in hdrs.items() if k.lower() == "set-cookie"),
                            None,
                        )
                        require(
                            set_cookie is not None, "Native redeem issued no cookie."
                        )
                        cookie_pair = set_cookie.split(";", 1)[0]

                        # before-mount challenge & confirm
                        st, _, mc_raw = http_req(
                            nat_host,
                            nat_port,
                            "POST",
                            "/oc-box/studio/before-mount/challenge",
                            headers={
                                "Origin": nat_origin,
                                "Cookie": cookie_pair,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"slot={slot_str}".encode(),
                        )
                        require(st == 200, f"before-mount challenge -> {st}")
                        mc_str = mc_raw.decode("ascii")
                        mc_proof = sign(
                            opening,
                            b"oc-box/studio-manager/before-mount/v1\0",
                            slot,
                            b64u_dec(mc_str),
                        )
                        st, _, _ = http_req(
                            nat_host,
                            nat_port,
                            "POST",
                            "/oc-box/studio/before-mount/confirm",
                            headers={
                                "Origin": nat_origin,
                                "Cookie": cookie_pair,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"challenge={mc_str}&proof={b64u(mc_proof)}".encode(),
                        )
                        require(st == 204, f"before-mount confirm -> {st}")

                        # Document challenge & proof
                        doc_key = sign(
                            seed, b"oc-box/studio-manager/document-key/v1\0", slot
                        )
                        read_key = sign(
                            seed, b"oc-box/studio-manager/read-key/v1\0", slot
                        )
                        chat_key = sign(
                            seed, b"oc-box/studio-manager/chat-key/v1\0", slot
                        )
                        settings_key = sign(
                            seed, b"oc-box/studio-manager/settings-key/v1\0", slot
                        )

                        st, _, dc_raw = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/document",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"slot={slot_str}".encode(),
                        )
                        require(st == 200, f"document challenge -> {st}")
                        dc_str = dc_raw.decode("ascii")
                        dp = sign(
                            doc_key,
                            b"oc-box/studio-manager/document-proof/v1\0",
                            b64u_dec(dc_str),
                        )
                        st, _, _ = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/document",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"challenge={dc_str}&proof={b64u(dp)}".encode(),
                        )
                        require(st == 204, f"document proof -> {st}")

                        # The native launch cookie still cannot open the stock view.
                        snapshot = state_obj._snapshot
                        require(
                            not snapshot.stock_mount,
                            "Live Studio enabled stock mounting.",
                        )
                        for path in (
                            "/oc-box/studio/original-frame",
                            "/oc-box/studio/original-bootstrap.mjs",
                        ):
                            try:
                                http_req(
                                    nat_host,
                                    nat_port,
                                    "GET",
                                    path,
                                    headers={"Cookie": cookie_pair},
                                    timeout=5,
                                )
                            except http.client.RemoteDisconnected:
                                pass
                            else:
                                raise AssertionError(
                                    "Live Studio served an original-view route."
                                )

                        # 3. Auto-approve read capabilities + arm all panels immediately
                        grant = state_obj.approve_manager_reads(
                            attach._LIVE_CAPABILITIES,
                            confirm_local=lambda review, **_: review,
                            grant_seconds=attach.LIVE_GRANT_SECONDS,
                        )
                        require(grant is not None, "Auto-approval returned None.")
                        session_actions = state_obj._reads.arm_session_actions(grant)
                        settings_broker = attach._auto_arm_settings(state_obj, grant)
                        require(
                            session_actions is not None and settings_broker is not None,
                            "Failed to arm full Studio brokers.",
                        )

                        # 4. Signed approval discovery reports capabilities without Backup/Restore workspaceActions
                        st, _, ac_raw = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/read/challenge/approval",
                            headers={"Origin": mgr_origin, "Content-Length": "0"},
                        )
                        require(st == 200, f"approval challenge -> {st}")
                        ac_str = ac_raw.decode("ascii")
                        ap = sign(
                            read_key,
                            b"oc-box/studio-manager/read-proof/v1\0approval\0",
                            b64u_dec(ac_str),
                        )
                        st, _, approval_body = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/read/confirm/approval",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"challenge={ac_str}&proof={b64u(ap)}".encode(),
                        )
                        require(st == 200, f"approval -> {st}")
                        approved_json = json.loads(approval_body.decode("ascii"))
                        require(
                            "workspaceActions" not in approved_json
                            and set(approved_json["capabilities"])
                            == {
                                "logs",
                                "sessions",
                                "status",
                                "storage",
                                "storage-measure",
                            },
                            f"Unexpected approval payload: {approved_json}",
                        )

                        # 5. Settings availability returns verified HMAC immediately
                        snonce = secrets.token_bytes(32)
                        sproof = sign(
                            settings_key,
                            b"oc-box/studio-manager/settings-availability-request/v1\0",
                            snonce,
                        )
                        st, _, savail = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/settings/availability",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"challenge={b64u(snonce)}&proof={b64u(sproof)}".encode(),
                        )
                        require(st == 200, f"settings availability -> {st}")
                        expected_stag = sign(
                            settings_key,
                            b"oc-box/studio-manager/settings-availability-armed/v1\0",
                            snonce,
                        )
                        require(
                            hmac.compare_digest(
                                b64u_dec(savail.decode("ascii")), expected_stag
                            ),
                            "Settings availability HMAC mismatch.",
                        )

                        # 6. Signed Sessions read returns seeded session + archive/tree/delete/backup reviews
                        st, _, sc_raw = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/read/challenge/sessions",
                            headers={"Origin": mgr_origin, "Content-Length": "0"},
                        )
                        require(st == 200, f"sessions challenge -> {st}")
                        sc_str = sc_raw.decode("ascii")
                        sp = sign(
                            read_key,
                            b"oc-box/studio-manager/read-proof/v1\0sessions\0",
                            b64u_dec(sc_str),
                        )
                        st, _, sessions_body = http_req(
                            mgr_host,
                            mgr_port,
                            "POST",
                            "/oc-box/studio/read/confirm/sessions",
                            headers={
                                "Origin": mgr_origin,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            body=f"challenge={sc_str}&proof={b64u(sp)}".encode(),
                        )
                        require(st == 200, f"sessions read -> {st}")
                        sess_json = json.loads(sessions_body.decode("utf-8"))
                        ids = [row["id"] for row in sess_json["sessions"]]
                        require(
                            session_id in ids
                            and "archiveReview" in sess_json
                            and "treeReview" in sess_json
                            and "deleteReview" in sess_json
                            and "sessionBackupReview" not in sess_json,
                            f"Sessions payload missing expected reviews: {sess_json}",
                        )

                        # 7. Signed Chat read returns native conversation for the active session
                        def chat_action(ordinal, kind, value=None):
                            payload = (
                                b""
                                if value is None
                                else (
                                    value.encode()
                                    if isinstance(value, str)
                                    else json.dumps(value).encode()
                                )
                            )
                            prefix = ordinal.to_bytes(4, "big") + bytes((kind,))
                            proof = sign(
                                chat_key,
                                b"oc-box/studio-manager/chat-action/v1\0",
                                prefix,
                                payload,
                            )
                            status, _, reply = http_req(
                                mgr_host,
                                mgr_port,
                                "POST",
                                "/oc-box/studio/chat",
                                headers={
                                    "Origin": mgr_origin,
                                    "Content-Type": "application/octet-stream",
                                },
                                body=prefix + proof + payload,
                            )
                            require(
                                status == 200, f"Studio chat action {kind} -> {status}"
                            )
                            return json.loads(reply)

                        chat_json = chat_action(1, 1)
                        require(
                            chat_json.get("sessionID") == session_id
                            and chat_json.get("messages") == [],
                            f"Unexpected chat payload: {chat_json}",
                        )

                        # 7a. The native inbox has queued prompts before history does.
                        route = f"/api/session/{session_id}"
                        expected_items = []
                        large_data = base64.b64encode(b"x" * (1650 * 1024)).decode(
                            "ascii"
                        )
                        for label, files in (
                            ("Undo me offline", []),
                            (
                                "Delete me offline",
                                [
                                    {
                                        "name": "synthetic.txt",
                                        "uri": "data:text/plain;base64," + large_data,
                                    }
                                ],
                            ),
                        ):
                            item = native_api(
                                native_url,
                                password,
                                "POST",
                                route + "/prompt",
                                {
                                    "text": label,
                                    "delivery": "queue",
                                    "resume": False,
                                    "files": files,
                                },
                            )["data"]
                            expected_items.append((item["id"], label))
                        queue = chat_action(2, 17)
                        require(
                            queue["sessionID"] == session_id and queue["count"] == 2,
                            "Wrong queue scope or size",
                        )
                        require(
                            [(row["id"], row["text"]) for row in queue["items"]]
                            == expected_items,
                            "Pending prompts do not match native inbox order",
                        )
                        require(
                            chat_action(3, 1)["messages"] == [],
                            "Pending prompts leaked into delivered history",
                        )
                        undo, delete = queue["items"]
                        require(
                            undo["undoable"] and not delete["undoable"],
                            "Queue did not distinguish an attachment from plain text",
                        )
                        require(
                            "data:text/plain" not in json.dumps(queue),
                            "Queue disclosed native attachment data",
                        )

                        def queue_payload(item, action):
                            return {
                                "sessionID": session_id,
                                "id": item["id"],
                                "revision": item["revision"],
                                "action": action,
                            }

                        stale = {**queue_payload(undo, "undo"), "revision": "0" * 64}
                        require(
                            chat_action(4, 18, stale) == {"status": "refused"},
                            "Stale Undo was admitted",
                        )
                        require(
                            chat_action(5, 18, queue_payload(undo, "undo"))
                            == {
                                "status": "settled",
                                "text": expected_items[0][1],
                            },
                            "Undo did not confirm cancellation and restore exact text",
                        )
                        require(
                            chat_action(6, 18, queue_payload(delete, "delete"))
                            == {"status": "settled"},
                            "Delete did not settle",
                        )
                        require(
                            chat_action(7, 17)["count"] == 0,
                            "Queue retained removed prompts",
                        )
                        require(
                            chat_action(8, 1)["messages"] == [],
                            "Undo or Delete delivered a prompt",
                        )

                        other = native_api(
                            native_url,
                            password,
                            "POST",
                            "/api/session",
                            {
                                "location": {"directory": str(project)},
                            },
                        )["data"]["id"]
                        other_route = f"/api/session/{other}"
                        for text in (
                            "Other tab's queued prompt",
                            "Undo with no receipt",
                        ):
                            native_api(
                                native_url,
                                password,
                                "POST",
                                other_route + "/prompt",
                                {"text": text, "delivery": "queue", "resume": False},
                            )
                        require(
                            chat_action(9, 17)["count"] == 0,
                            "Queue included another session's prompt",
                        )
                        require(
                            chat_action(10, 4, other)["sessionID"] == other,
                            "Could not switch queue scope",
                        )
                        other_queue = chat_action(11, 17)
                        require(
                            other_queue["sessionID"] == other
                            and other_queue["count"] == 2,
                            "Queue did not follow selection",
                        )
                        pending, uncertain = other_queue["items"]
                        require(
                            chat_action(12, 18, queue_payload(pending, "undo"))
                            == {
                                "status": "refused",
                            },
                            "A queue action crossed session scope",
                        )

                        @contextlib.contextmanager
                        def delivered_receipt(*args, **kwargs):
                            yield lambda: "delivered"

                        with patch.object(
                            pairing.OriginalPairTransport,
                            "_queue_outcome",
                            delivered_receipt,
                        ):
                            require(
                                chat_action(
                                    13,
                                    18,
                                    {
                                        **queue_payload(pending, "undo"),
                                        "sessionID": other,
                                    },
                                )
                                == {"status": "delivered"},
                                "Delivery was mistaken for a cancelled draft",
                            )
                        require(
                            not state_obj._chat_send_blocked,
                            "A known delivery blocked Send",
                        )

                        @contextlib.contextmanager
                        def without_cancellation_receipt(*args, **kwargs):
                            def missing():
                                raise RuntimeError(
                                    "Synthetic lost queue cancellation receipt"
                                )

                            yield missing

                        # A real DELETE can settle without the positive event receipt.
                        with patch.object(
                            pairing.OriginalPairTransport,
                            "_queue_outcome",
                            without_cancellation_receipt,
                        ):
                            require(
                                chat_action(
                                    14,
                                    18,
                                    {
                                        **queue_payload(uncertain, "undo"),
                                        "sessionID": other,
                                    },
                                )
                                == {"status": "unconfirmed"},
                                "Undo restored text without a cancellation receipt",
                            )
                        require(
                            state_obj._chat_send_blocked,
                            "An uncertain queue action left Send open",
                        )
                        require(
                            chat_action(15, 17)["count"] == 0,
                            "Uncertain Undo broke queue reads",
                        )
                        require(
                            chat_action(16, 4, session_id)["sessionID"] == session_id,
                            "Could not return to the original session",
                        )

                        history = seed_studio_history(
                            native_url,
                            password,
                            project,
                            "ses_studio_long_history",
                            "Synthetic long history",
                        )
                        recent = chat_action(17, 4, history)
                        require(
                            recent["sessionID"] == history,
                            "History fixture selection failed",
                        )
                        require(
                            len(recent["messages"]) == 72 and recent["hasEarlier"],
                            "Recent transcript window changed",
                        )
                        older = chat_action(18, 19, recent["earlier"])
                        require(
                            older["sessionID"] == history
                            and not older["hasEarlier"]
                            and [
                                row["id"]
                                for row in older["messages"] + recent["messages"]
                            ]
                            == [f"msg_studio_history_{n:03}" for n in range(1, 97)],
                            "Earlier and live reads omitted or duplicated native messages",
                        )
                        require(
                            chat_action(19, 4, session_id)["sessionID"] == session_id,
                            "Could not leave history fixture",
                        )
                        try:
                            chat_action(20, 19, recent["earlier"])
                        except http.client.RemoteDisconnected:
                            pass
                        else:
                            raise AssertionError(
                                "History cursor crossed the selected session"
                            )

                        # 7b. Live terminal challenge works without workspace-only ceremony
                        terminal_broker = attach.AttachedTerminalBroker(
                            attached, transport, state_obj._reads, grant, session_id
                        )
                        state_obj._terminal_broker = terminal_broker
                        try:
                            tproof = sign(
                                read_key,
                                b"oc-box/studio-manager/terminal-challenge/v1\0",
                            )
                            st, _, tnonce = http_req(
                                mgr_host,
                                mgr_port,
                                "POST",
                                "/oc-box/studio/terminal/challenge",
                                headers={
                                    "Origin": mgr_origin,
                                    "Content-Type": "application/octet-stream",
                                },
                                body=tproof,
                            )
                            require(
                                st == 200
                                and len(b64u_dec(tnonce.decode("ascii"))) == 32,
                                f"terminal challenge failed: HTTP {st}",
                            )
                        finally:
                            terminal_broker.close()

                        print(
                            f"PASS native {version}: live attached Studio enrollment, "
                            "auto-panels (without Backup/Restore), Settings availability, "
                            "paginated Sessions (archive/tree/delete reviews), live Chat read, "
                            "queue read/undo/delete, earlier transcript pages, and terminal challenge."
                        )
                    finally:
                        state_obj.close()
                        allocation.close()
                        attached.close()
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
