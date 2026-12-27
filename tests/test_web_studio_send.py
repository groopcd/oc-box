from dataclasses import replace
from io import BytesIO
import json
import time
import unittest

from oc_box import web_studio_send as studio

ID = "ses_studio_send"
PROJECT = "/worktree/repository/sub"
ORIGIN = "http://127.0.0.1:49876"
TEXT = "Synthetic text\n🙂\tLiteral <tag>"
ROUTE = "/api/session/" + ID


def scope(**changes):
    return replace(
        studio.SendScope(
            "a" * 32, "b" * 32, "c" * 64, ORIGIN, PROJECT, "2.4.1", ID, 2, object()
        ),
        **changes,
    )


class FormReceiptTests(unittest.TestCase):
    def test_native_form_receipt_admits_only_bound_empty_responses(self):
        legacy = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n"
        current = (
            legacy
            + f"Access-Control-Allow-Origin: {ORIGIN}\r\n".encode("ascii")
            + b"Vary: Origin\r\nAccess-Control-Expose-Headers: etag,vary\r\n"
        )
        for label, reply, accepted in (
            ("legacy", legacy + b"\r\n", True),
            ("new headers", current + b"\r\n", True),
            (
                "different origin",
                current.replace(ORIGIN.encode(), b"null") + b"\r\n",
                False,
            ),
            ("unknown exposure", current.replace(b"etag,vary", b"*") + b"\r\n", False),
            ("body", current + b"\r\nx", False),
        ):
            with self.subTest(case=label):
                read = BytesIO(reply).read
                if accepted:
                    self.assertIs(
                        studio._read_reply(read, closing=True, form_origin=ORIGIN), True
                    )
                else:
                    with self.assertRaises(studio.SendError):
                        studio._read_reply(read, closing=True, form_origin=ORIGIN)


class FixtureNative:
    """Native metadata that one idle, unmoved project session reports."""

    def __init__(self):
        self.info = {"version": "2.4.1", "pid": 42, "urls": [ORIGIN]}
        self.location = {
            "directory": PROJECT,
            "project": {
                "id": "verified",
                "directory": "/worktree/repository",
                "canonical": "/worktree/repository",
            },
        }
        self.target = {
            "id": ID,
            "projectID": "verified",
            "location": {"directory": PROJECT},
            "time": {"created": 1, "updated": 2},
            "subpath": "sub",
            "permissions": [
                {"action": "tool.execute", "resource": "*", "effect": "deny"}
            ],
        }
        self.active, self.inbox, self.moves = {}, [], []
        self.requests = []
        self.after_target = lambda response: response

    @staticmethod
    def ack(prompt):
        return {
            "data": {
                "id": "msg_studio_native",
                "sessionID": ID,
                "type": "user",
                "delivery": "queue",
                "time": {"created": 3},
                "payload": {"text": prompt["text"]},
            }
        }

    def get(self, path):
        self.requests.append(path)
        if path == "/api/info":
            return self.info
        if path == "/api/location":
            return self.location
        if path == ROUTE:
            return {"data": self.after_target(self.target)}
        if path.startswith(ROUTE + "/message?"):
            return {"data": self.moves, "cursor": {"next": None, "previous": None}}
        if path == ROUTE + "/inbox":
            return {"data": self.inbox}
        if path == "/api/session/active":
            return {"data": self.active}
        raise AssertionError("Unexpected native route")


def refusals():
    return studio.SendError, studio.web_studio_conversation.ConversationError


class NativeSendCheckTests(unittest.TestCase):
    """The checks a non-attached Send runs around its only native POST."""

    def test_idle_unmoved_session_passes_without_changing_native_policy(self):
        native = FixtureNative()
        self.assertEqual(studio._preflight(native.get, scope()), ROUTE + "/prompt")
        self.assertEqual(native.requests[-1], ROUTE)
        self.assertEqual(native.target["permissions"][0]["effect"], "deny")

    def test_unsafe_native_preconditions_are_refused(self):
        cases = (
            lambda n: n.info.update(version="2.4.2"),
            lambda n: n.info.update(urls=["http://127.0.0.1:49000"]),
            lambda n: n.location.update(directory="/other"),
            lambda n: n.target.update(projectID="unrelated"),
            lambda n: n.target.update(id="ses_wrong"),
            lambda n: n.target.update(location={"directory": PROJECT + "/other"}),
            lambda n: n.target.update(parentID="ses_parent"),
            lambda n: n.target.update(fork={"sessionID": "ses_parent"}),
            lambda n: n.target["time"].update(archived=9),
            lambda n: n.target.update(revert={"messageID": "msg_old"}),
            lambda n: n.moves.append({"type": "location-switched"}),
            lambda n: n.active.update({ID: {"type": "running"}}),
            lambda n: n.inbox.append({"type": "move"}),
        )
        for index, alter in enumerate(cases):
            native = FixtureNative()
            alter(native)
            with self.subTest(index=index), self.assertRaises(refusals()):
                studio._preflight(native.get, scope())

    def test_staged_revert_seen_only_by_the_last_read_is_refused(self):
        native = FixtureNative()

        def target(response):
            if native.requests.count(ROUTE) > 1:
                return {**response, "revert": {"messageID": "msg_before"}}
            return response

        native.after_target = target
        with self.assertRaises(refusals()):
            studio._preflight(native.get, scope())
        self.assertGreater(native.requests.count(ROUTE), 1)

    def test_body_is_one_queued_prompt_and_unsafe_text_or_time_is_refused(self):
        self.assertEqual(
            json.loads(studio._native_body(TEXT)),
            {"text": TEXT, "delivery": "queue", "resume": True},
        )
        for text in (
            " ",
            "é" * 2049,
            '"' * 4096,
            "\ud800",
            "two\x00parts",
            {"text": TEXT},
        ):
            with self.subTest(bad_type=type(text)), self.assertRaises(ValueError):
                studio._native_body(text)
        with self.assertRaises(studio.SendError):
            studio._remaining(time.monotonic() - 1)

    def test_malformed_native_acknowledgment_is_refused(self):
        for bad in ("wrong-session", "wrong-text", "extra-payload"):
            result = FixtureNative.ack({"text": TEXT})
            if bad == "wrong-session":
                result["data"]["sessionID"] = "ses_foreign"
            elif bad == "wrong-text":
                result["data"]["payload"]["text"] = "other"
            else:
                result["data"]["payload"]["paths"] = ["not displayable"]
            with self.subTest(bad=bad), self.assertRaises(studio.SendError):
                studio._acknowledged(result, ID, TEXT)

    def test_native_error_and_ambiguous_framing_replies_are_refused(self):
        def reply(status="200 OK", extra=()):
            payload = json.dumps(FixtureNative.ack({"text": TEXT})).encode()
            lines = [
                f"HTTP/1.1 {status}",
                "Content-Type: application/json",
                f"Content-Length: {len(payload)}",
                "Connection: close",
                *extra,
            ]
            return ("\r\n".join(lines) + "\r\n\r\n").encode() + payload

        value = studio._read_reply(BytesIO(reply()).read, closing=True)
        self.assertEqual(studio._acknowledged(value, ID, TEXT), "msg_studio_native")
        for label, raw in (
            ("native error", reply("409 Conflict")),
            ("duplicate length", reply(extra=["Content-Length: 4"])),
        ):
            with self.subTest(case=label), self.assertRaises(studio.SendError):
                studio._read_reply(BytesIO(raw).read, closing=True)


class NativeReplyTests(unittest.TestCase):
    def test_only_the_stock_empty_page_needs_cursor_normalization(self):
        self.assertEqual(
            studio._turn_message_page({"data": [], "cursor": {}}),
            {"data": [], "cursor": {"next": None, "previous": None}},
        )
        malformed = {"data": [{"id": "msg_existing"}], "cursor": {}}
        self.assertIs(studio._turn_message_page(malformed), malformed)

    def test_chat_ack_returns_only_the_checked_native_identity(self):
        data = {
            "id": "msg_native_assigned",
            "sessionID": ID,
            "type": "user",
            "delivery": "queue",
            "time": {"created": 4},
            "payload": {"text": TEXT},
        }
        self.assertEqual(studio._acknowledged({"data": data}, ID, TEXT), data["id"])
        with self.assertRaises(studio.SendError):
            studio._acknowledged({"data": data}, "ses_foreign", TEXT)

    def test_live_attached_preflight_allows_moved_busy_sessions_but_refuses_archived(
        self,
    ):
        session = {
            "id": ID,
            "projectID": "other_project",
            "subpath": None,
            "location": {"directory": "/tmp/worktree/other"},
            "parentID": "ses_parent",
            "revert": {"messageID": "msg_old"},
            "fork": {"from": "ses_base"},
            "title": "Moved worktree session",
            "time": {"created": 1, "updated": 2},
        }
        info = {"version": "2.5.1", "urls": [ORIGIN], "pid": 42}
        loc = {
            "directory": PROJECT,
            "project": {
                "id": "main_proj",
                "directory": "/worktree/repository",
                "canonical": "/worktree/repository",
            },
        }

        def fake_get(path):
            if path == "/api/info":
                return info
            if path == "/api/location":
                return loc
            if path == ROUTE:
                return {"data": session}
            if path.startswith(ROUTE + "/message"):
                return {
                    "data": [{"id": "msg_moved", "type": "location-switched"}],
                    "cursor": {"next": None, "previous": None},
                }
            if path == "/api/session/active":
                return {"data": {ID: {"type": "running"}}}
            if path == ROUTE + "/inbox":
                return {"data": [{"id": "msg_q1"}]}
            raise AssertionError(path)

        sc = scope(version="2.5.1")
        # Non-live reviewed mode still refuses moved/forked/busy sessions
        with self.assertRaises(
            (studio.SendError, studio.web_studio_conversation.ConversationError)
        ):
            studio._preflight(fake_get, sc, live_attached=False)
        # Live attached mode permits queueing into moved/worktree/busy sessions
        self.assertEqual(
            studio._preflight(fake_get, sc, live_attached=True),
            ROUTE + "/prompt",
        )
        # Archived sessions are still refused even in live attached mode
        session["time"]["archived"] = 3
        with self.assertRaises(studio.SendError):
            studio._preflight(fake_get, sc, live_attached=True)


if __name__ == "__main__":
    unittest.main()
