import base64
from email.message import Message
import json
import sys
import time
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

from oc_box import oc_box as box, web_studio_conversation as studio

ORIGIN = "http://127.0.0.1:49152"
DIRECTORY = "/workspace/repository/project"
ID = "ses_studio"
ROUTE = "/api/session/" + ID
MESSAGES = ROUTE + "/message"
PASSWORD = "synthetic_workspace_" + "p" * 24
TOKEN = base64.b64encode(("opencode:" + PASSWORD).encode()).decode()
PRIVATE = "SYNTHETIC_OMITTED_DATA"


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def user(ident="msg_user", **fields):
    return {
        "id": ident,
        "type": "user",
        "text": "Question",
        "time": {"created": 1},
        **fields,
    }


def assistant(parts, ident="msg_assistant"):
    return {
        "id": ident,
        "type": "assistant",
        "content": parts,
        "time": {"created": 2},
        "agent": "build",
        "model": {"id": "test", "providerID": "synthetic-provider"},
    }


def page(rows=(), next_cursor=None, previous=None):
    return {"data": list(rows), "cursor": {"next": next_cursor, "previous": previous}}


class Fixture:
    def __init__(self):
        self.info = {"version": "2.4.1", "urls": [ORIGIN], "pid": 42}
        self.location = {
            "directory": DIRECTORY,
            "project": {
                "id": "verified_project",
                "directory": "/workspace/repository",
                "canonical": "/workspace/repository",
            },
        }
        self.session = {
            "id": ID,
            "projectID": "verified_project",
            "subpath": "project",
            "location": {"directory": DIRECTORY},
            "title": "Synthetic Studio",
            "time": {"created": 1, "updated": 2},
            "permissions": [PRIVATE],
        }
        self.pages = {None: page([user()])}
        self.items = {}
        self.moved = page()
        self.calls = []
        self.after = {}

    def request(self, target, limit):
        second = target in self.calls
        self.calls.append(target)
        path, query = urlsplit(target).path, parse_qs(urlsplit(target).query)
        if target == "/api/info":
            result = self.info
        elif target == "/api/location":
            result = self.location
        elif target == ROUTE:
            result = {"data": self.session}
        elif path == MESSAGES and query.get("type") == ["location-switched"]:
            result = self.moved
        elif path == MESSAGES:
            cursor = query.get("cursor", [None])[0]
            result = self.pages[cursor]
        else:
            ident = path.removeprefix(MESSAGES + "/")
            if ident in self.items:
                result = self.items[ident]
            else:
                result = {
                    "data": next(
                        row
                        for page in self.pages.values()
                        for row in page["data"]
                        if row["id"] == ident
                    )
                }
        result = self.after.get(target, result) if second else result
        return result if isinstance(result, bytes) else encode(result)

    def read(self, **options):
        return studio._conversation(
            self.request, ORIGIN, DIRECTORY, ID, (PASSWORD, TOKEN), **options
        )


class ConversationTests(unittest.TestCase):
    def test_attached_restricted_transcript_only_projects_bounded_plain_text(self):
        fixture = Fixture()
        message = assistant(
            [{"type": "text", "text": "x" * (studio.MAX_TEXT_BYTES + 50)}]
        )
        message["time"]["completed"] = 3
        fixture.session["revert"] = {"messageID": message["id"]}
        fixture.pages = {
            None: page(
                [
                    {
                        "id": "msg_shell",
                        "type": "shell",
                        "time": {"created": 3},
                        "command": "print private",
                    },
                    message,
                    user(files=[{"name": "fixture.txt", "mime": "text/plain"}]),
                ]
            )
        }
        restricted = fixture.read(live_attached=True, attached_text_only=True)
        self.assertEqual(
            set(restricted), {"sessionID", "title", "hasEarlier", "messages"}
        )
        question, answer = restricted["messages"]
        self.assertEqual(
            question,
            {"id": "msg_user", "role": "user", "text": "Question", "truncated": False},
        )
        self.assertEqual(
            answer,
            {
                "id": "msg_assistant",
                "role": "assistant",
                "text": "x" * studio.MAX_TEXT_BYTES,
                "truncated": True,
            },
        )
        live = fixture.read(live_attached=True)
        self.assertEqual(live["messages"][0]["files"][0]["name"], "fixture.txt")
        self.assertEqual(live["messages"][1]["completed"], 3)
        self.assertEqual(live["messages"][2]["id"], "msg_shell")
        self.assertEqual(live["revert"], fixture.session["revert"])

    def test_live_history_uses_the_native_cursor_and_the_exact_session(self):
        fixture = Fixture()
        fixture.pages = {
            None: page([user("msg_004")], "second"),
            "second": page([user("msg_003")], "third"),
            "third": page([user("msg_002")], "fourth"),
            "fourth": page([user("msg_001")]),
        }
        key = b"h" * 32
        recent = fixture.read(live_attached=True, history_key=key)
        self.assertEqual(
            studio._open_history_cursor(key, ID, recent["earlier"]), ("fourth", None)
        )
        self.assertFalse(any("fourth" in route for route in fixture.calls))
        calls = len(fixture.calls)
        older = fixture.read(
            live_attached=True, history_key=key, earlier=recent["earlier"]
        )
        self.assertEqual([row["id"] for row in older["messages"]], ["msg_001"])
        self.assertFalse(older["hasEarlier"])
        self.assertNotIn("earlier", older)
        self.assertNotIn("/api/session/active", fixture.calls[calls:])
        self.assertEqual(
            [
                route
                for route in fixture.calls[calls:]
                if route.startswith(MESSAGES + "?")
            ],
            [MESSAGES + "?limit=24&cursor=fourth"],
        )

        token = recent["earlier"]
        invalid = ("B" if token.startswith("A") else "A") + token[1:]
        for session, signing_key, continuation in (
            ("ses_other", key, token),
            (ID, b"x" * 32, token),
            (ID, key, invalid),
        ):
            with self.subTest(session=session, token=continuation):
                calls = len(fixture.calls)
                with self.assertRaises(studio.ConversationError):
                    studio._conversation(
                        fixture.request,
                        ORIGIN,
                        DIRECTORY,
                        session,
                        (PASSWORD, TOKEN),
                        live_attached=True,
                        history_key=signing_key,
                        earlier=continuation,
                    )
                self.assertEqual(len(fixture.calls), calls)

    def test_live_history_never_skips_messages_trimmed_from_a_native_page(self):
        key = b"h" * 32

        def row(n):
            return user(f"msg_{n:03}", text="x" * 320)

        for budget, page_cursor in ((950, None), (1660, "second")):
            fixture = Fixture()
            fixture.pages = {
                None: page([row(8), row(7)], "second"),
                "second": page([row(6), row(5)], "third"),
                "third": page([row(4), row(3)], "fourth"),
                "fourth": page([row(2), row(1)]),
            }
            with (
                self.subTest(budget=budget),
                patch.object(studio, "MAX_OUTPUT_BYTES", budget),
            ):
                value = fixture.read(live_attached=True, history_key=key)
                ids = [row["id"] for row in value["messages"]]
                self.assertLess(len(ids), 6)
                self.assertEqual(
                    studio._open_history_cursor(key, ID, value["earlier"]),
                    (page_cursor, ids[0]),
                )
                # New messages at the head must not become part of an older page.
                fixture.pages[None]["data"].insert(0, row(9))
                for _ in range(8):
                    if not value["hasEarlier"]:
                        break
                    value = fixture.read(
                        live_attached=True, history_key=key, earlier=value["earlier"]
                    )
                    older = [row["id"] for row in value["messages"]]
                    self.assertFalse(set(older) & set(ids))
                    ids = older + ids
                self.assertFalse(value["hasEarlier"])
                self.assertEqual(ids, [f"msg_{n:03}" for n in range(1, 9)])

    def test_live_transcript_renders_only_completed_question_results_in_part_order(
        self,
    ):
        tool = {
            "type": "tool",
            "name": "question",
            "state": {
                "status": "completed",
                "input": {
                    "questions": [
                        {"question": "Which <choice>?"},
                        {"question": "Second?"},
                    ]
                },
                "metadata": {"answers": [["<literal>", "Other"], []]},
            },
        }

        def text(value):
            return {"type": "text", "text": value}

        row = studio._project_live_message(
            assistant(
                [
                    text("Before"),
                    {**tool, "state": {**tool["state"], "status": "running"}},
                    {**tool, "name": "unrelated"},
                    tool,
                    text("After"),
                ]
            ),
            set(),
            (PASSWORD,),
        )
        self.assertEqual(
            row["blocks"],
            [
                {"text": "Before"},
                {"question": "Which <choice>?", "answer": "<literal>, Other"},
                {"question": "Second?", "answer": ""},
                {"text": "After"},
            ],
        )
        self.assertEqual(row["text"], "")
        self.assertIsNotNone(
            studio._project_live_message(assistant([tool]), set(), (PASSWORD,))
        )
        separate = studio._project_live_message(
            assistant(
                [
                    {
                        **tool,
                        "state": {
                            **tool["state"],
                            "metadata": {"answers": [[PASSWORD], ["One"]]},
                        },
                    }
                ]
            ),
            set(),
            (PASSWORD,),
        )
        self.assertEqual(separate["blocks"], [{"question": "Second?", "answer": "One"}])

    def assert_refused(self, callback):
        with self.assertRaisesRegex(
            studio.ConversationError,
            "^The Studio conversation could not be verified\\.$",
        ) as raised:
            callback()
        self.assertTrue(raised.exception.__suppress_context__)

    def test_questions_only_write_pending_question_forms_for_the_current_session(self):
        questions_route = ROUTE + "/form"
        question = {
            "id": "frm_review",
            "sessionID": ID,
            "metadata": {"kind": "question"},
            "fields": [
                {
                    "type": "string",
                    "key": "q0",
                    "description": "Choose an answer",
                    "custom": False,
                    "options": [{"value": "a", "label": "Option A"}],
                }
            ],
        }
        answer = {"id": "frm_review", "sessionID": ID, "answer": {"q0": "a"}}
        peer = MagicMock()
        peer.query.side_effect = [{"data": [question]}, True]
        self.assertTrue(
            studio._question_write(
                encode(answer).decode(), peer, ROUTE, ID, (PASSWORD,)
            )
        )
        self.assertEqual(
            peer.query.call_args.args, (questions_route + "/frm_review/reply",)
        )
        self.assertEqual(
            json.loads(peer.query.call_args.kwargs["body"]), {"answer": {"q0": "a"}}
        )

        for rows, request in (
            ([], answer),
            ([{**question, "sessionID": "ses_foreign"}], answer),
            ([{**question, "metadata": {"kind": "credential"}}], answer),
            ([question], {**answer, "sessionID": "ses_foreign"}),
            ([question], {**answer, "answer": {"q0": "not an option"}}),
        ):
            with self.subTest(rows=rows, request=request):
                peer = MagicMock()
                peer.query.return_value = {"data": rows}
                self.assert_refused(
                    lambda: studio._question_write(
                        encode(request).decode(), peer, ROUTE, ID, (PASSWORD,)
                    )
                )
                self.assertTrue(
                    all(
                        call.args == (questions_route,)
                        for call in peer.query.call_args_list
                    )
                )

    def test_exact_session_gets_only_bounded_plain_user_and_assistant_rows(self):
        fixture = Fixture()
        fixture.session.update(
            {"title": "<session>\nTitle\u009b", "parentID": "ses_parent"}
        )
        fixture.pages = {
            None: page(
                [
                    {
                        "id": "msg_idle",
                        "type": "idle",
                        "time": {"created": 5},
                        "outcome": "succeeded",
                    },
                    assistant(
                        [
                            {"type": "reasoning", "text": PRIVATE},
                            {
                                "type": "tool",
                                "id": "call",
                                "name": PRIVATE,
                                "time": {"created": 2},
                                "state": {
                                    "status": "completed",
                                    "input": {"hidden": PRIVATE},
                                    "content": [
                                        {
                                            "type": "file",
                                            "uri": PRIVATE,
                                            "mime": "image/png",
                                        }
                                    ],
                                },
                            },
                            {
                                "type": "text",
                                "text": "<script>literal()</script>\r\nLine\x1b\u202e",
                            },
                            {
                                "type": "text",
                                "text": "Next",
                                "native": {"hidden": PRIVATE},
                            },
                        ]
                    ),
                ],
                "second",
                "back",
            ),
            "second": page(
                [
                    {
                        "id": "msg_shell",
                        "type": "shell",
                        "time": {"created": 1},
                        "command": PRIVATE,
                    },
                    user(files=[{"data": PRIVATE}], metadata={"hidden": PASSWORD}),
                ]
            ),
        }
        self.assertEqual(
            fixture.read(),
            {
                "sessionID": ID,
                "title": "<session> Title",
                "hasEarlier": False,
                "messages": [
                    {
                        "id": "msg_user",
                        "role": "user",
                        "text": "Question",
                        "truncated": False,
                    },
                    {
                        "id": "msg_assistant",
                        "role": "assistant",
                        "truncated": False,
                        "text": "<script>literal()</script>\nLine\n\nNext",
                    },
                ],
            },
        )
        self.assertEqual(
            [url for url in fixture.calls if url.startswith(MESSAGES + "?")],
            [
                MESSAGES + "?limit=1&order=desc&type=location-switched",
                MESSAGES + f"?limit={studio.PAGE_SIZE}&order=desc",
                MESSAGES + f"?limit={studio.PAGE_SIZE}&cursor=second",
                MESSAGES + "?limit=1&order=desc&type=location-switched",
            ],
        )
        self.assertEqual(
            [url for url in fixture.calls if url.startswith(MESSAGES + "/")],
            [
                MESSAGES + "/msg_assistant",
                MESSAGES + "/msg_user",
            ],
        )

    def test_reject_out_of_scope_before_reading_any_transcript_page(self):
        for field, altered in (
            ("info", {"urls": [ORIGIN + "/", "http://127.0.0.1:49153"]}),
            ("info", {"version": "2.4.2"}),
            ("info", {"pid": True}),
            ("location", {"directory": DIRECTORY + "/nested"}),
            ("session", {"location": {"directory": DIRECTORY + "-sibling"}}),
            ("session", {"projectID": "different_project"}),
            ("session", {"subpath": "different_subpath"}),
            ("session", {"id": "ses_different"}),
            ("session", {"parentID": ID}),
            ("session", {"fork": {"sessionID": "ses_elsewhere"}}),
            ("session", {"revert": {"messageID": "msg_example"}}),
        ):
            with self.subTest(field=field, altered=altered):
                fixture = Fixture()
                getattr(fixture, field).update(altered)
                self.assert_refused(fixture.read)
                self.assertFalse(any(url.startswith(MESSAGES) for url in fixture.calls))

    def test_moved_returned_wrong_id_or_changed_snapshot_withholds_result(self):
        cases = {
            "location event outside window": lambda f: setattr(
                f, "moved", page([{"type": "location-switched"}])
            ),
            "location event inside window": lambda f: f.pages.update(
                {
                    None: page(
                        [user(), {"id": "msg_switched", "type": "location-switched"}]
                    )
                }
            ),
            "move during read": lambda f: f.after.update(
                {
                    MESSAGES + "?limit=1&order=desc&type=location-switched": page(
                        [{"type": "location-switched"}]
                    ),
                }
            ),
            "changed service": lambda f: f.after.update(
                {
                    "/api/info": {**f.info, "pid": 84},
                }
            ),
            "changed project root": lambda f: f.after.update(
                {
                    "/api/location": {
                        **f.location,
                        "project": {**f.location["project"], "canonical": "/elsewhere"},
                    },
                }
            ),
            "changed session": lambda f: f.after.update(
                {
                    ROUTE: {"data": {**f.session, "title": "A later title"}},
                }
            ),
            "same id but different message": lambda f: f.items.update(
                {
                    "msg_user": {"data": user(text="Not the listed message")},
                }
            ),
            "different message ID": lambda f: f.items.update(
                {
                    "msg_user": {"data": user("msg_other")},
                }
            ),
        }
        for name, setup in cases.items():
            with self.subTest(name=name):
                fixture = Fixture()
                setup(fixture)
                self.assert_refused(fixture.read)

    def test_unsupported_content_late_in_walk_fails_closed(self):
        tool_with_unknown_output = {
            "type": "tool",
            "id": "call",
            "name": "tool",
            "state": {"status": "completed", "content": [{"type": "sound"}]},
        }
        for label, bad in (
            ("new message kind", user("msg_second", type="future")),
            ("foreign message owner", user("msg_second", sessionID="ses_foreign")),
            ("unknown assistant part", assistant([{"type": "image", "text": PRIVATE}])),
            ("unknown tool output part", assistant([tool_with_unknown_output])),
            (
                "tool payload mislabeled text",
                assistant([{"type": "text", "output": PRIVATE}]),
            ),
            ("malformed message ID", user("msg/a")),
            ("duplicate message ID", user()),
            ("invalid timestamp", user("msg_second", time={"created": True})),
            ("invalid user part list", user("msg_second", files=[PRIVATE])),
            (
                "unknown user attachment shape",
                user("msg_second", files=[{"type": "future"}]),
            ),
            (
                "too many parts",
                assistant([{"type": "text", "text": "x"}] * (studio.MAX_PARTS + 1)),
            ),
            ("bad title/role promotion", user("msg_second", role="system")),
        ):
            with self.subTest(label=label):
                fixture = Fixture()
                fixture.pages = {None: page([user()], "two"), "two": page([bad])}
                self.assert_refused(fixture.read)

    def test_cursor_order_exhaustion_and_partial_window(self):
        fixture = Fixture()
        fixture.pages = {
            None: page([user("msg_003")], "second"),
            "second": page([user("msg_002")], "third"),
            "third": page([user("msg_001")], "fourth"),
        }
        value = fixture.read()
        self.assertTrue(value["hasEarlier"])
        self.assertEqual(
            [row["id"] for row in value["messages"]], ["msg_001", "msg_002", "msg_003"]
        )
        self.assertFalse(any("fourth" in url for url in fixture.calls))
        for label, last in (
            ("invalid cursor", page([user("msg_next")], "x&directory=/foreign")),
            ("repeated cursor", page([user("msg_next")], "second")),
            ("empty continuation", page([], "third")),
            ("wrong page size", page([user()] * (studio.PAGE_SIZE + 1))),
            ("malformed page", {"data": [], "cursor": {}}),
        ):
            with self.subTest(label=label):
                fixture = Fixture()
                fixture.pages = {None: page([user()], "second"), "second": last}
                self.assert_refused(fixture.read)

    def test_unicode_bounds_and_credential_reconstruction_guard(self):
        fixture = Fixture()
        fixture.session["title"] = "a" + "🦉" * studio.MAX_TITLE_BYTES
        fixture.pages[None] = page([user(text="é" + "🦉" * studio.MAX_TEXT_BYTES)])
        value = fixture.read()
        self.assertEqual(
            len(value["title"].encode()), 1 + 4 * ((studio.MAX_TITLE_BYTES - 1) // 4)
        )
        self.assertEqual(
            len(value["messages"][0]["text"].encode()),
            2 + 4 * ((studio.MAX_TEXT_BYTES - 2) // 4),
        )
        self.assertTrue(value["messages"][0]["truncated"])
        for text in (PASSWORD, TOKEN, PASSWORD[:5] + "\x1b" + PASSWORD[5:]):
            fixture = Fixture()
            fixture.pages[None] = page([user(text=text)])
            self.assert_refused(fixture.read)

    def test_strict_json_and_native_byte_limits(self):
        for mutated in (
            b'{"version":"2.4.1","version":"2.4.1"}',
            b'{"bad":1e999}',
            b'{"bad":NaN}',
        ):
            with self.subTest(mutated=mutated):
                fixture = Fixture()
                fixture.info = mutated
                self.assert_refused(fixture.read)
        with patch.object(studio, "MAX_REPLY_BYTES", 64):
            self.assert_refused(Fixture().read)
        with patch.object(studio, "MAX_NATIVE_BYTES", 512):
            self.assert_refused(Fixture().read)

    def test_worker_result_cannot_smuggle_fields_reassign_role_or_rebind_selection(
        self,
    ):
        value = Fixture().read()
        self.assertEqual(
            studio._display_value(encode(value), ID, (PASSWORD, TOKEN)), value
        )
        for edited in (
            {**value, "credentials": PRIVATE},
            {**value, "sessionID": "ses_other"},
            {**value, "title": PASSWORD},
            {**value, "messages": [{**value["messages"][0], "role": "system"}]},
            {**value, "messages": [{**value["messages"][0], "text": "\x00hide"}]},
            {**value, "messages": value["messages"] * 2},
        ):
            with self.subTest(edited=edited):
                self.assert_refused(
                    lambda: studio._display_value(encode(edited), ID, (PASSWORD, TOKEN))
                )

    def test_spawning_requires_exact_workspace_version_origin_id_and_deadline(self):
        data = {
            "id": "a" * 32,
            "opencode_version": "2.4.1",
            "container_project": DIRECTORY,
            "project": "/different-host-project",
        }
        endpoint = {
            "workspace": data["id"],
            "version": "2.4.1",
            "url": ORIGIN,
            "password": PASSWORD,
        }
        cases = (
            ({}, {"workspace": "b" * 32}, ID, None),
            ({"opencode_version": "2.4.1-rc.1"}, {}, ID, None),
            ({}, {"version": "2.4.2"}, ID, None),
            ({}, {"url": "https://127.0.0.1:49152"}, ID, None),
            ({}, {"url": "http://user:pass@127.0.0.1:49152"}, ID, None),
            ({}, {"url": "http://127.0.0.1:49152?x=1"}, ID, None),
            ({}, {"url": "http://localhost:49152"}, ID, None),
            ({}, {"url": 123}, ID, None),
            ({}, {"password": "short"}, ID, None),
            ({"container_project": "/a/../foreign"}, {}, ID, None),
            ({}, {}, "ses_example/../another", None),
            ({}, {}, "ses_" + PASSWORD, None),
            ({}, {}, ID, time.monotonic() - 1),
        )
        with patch.object(box.workspace_service, "client_command") as spawn:
            for record, connection, ident, deadline in cases:
                with self.subTest(record=record, connection=connection, ident=ident):
                    self.assert_refused(
                        lambda: studio.conversation(
                            box,
                            {**data, **record},
                            {**endpoint, **connection},
                            ident,
                            deadline=deadline,
                        )
                    )
            spawn.assert_not_called()

    def test_bridge_requires_bounded_output_clean_eof_and_success(self):
        commands = (
            "import sys; sys.stdout.write('partial'); sys.exit(1)",
            "print('x' * 100)",
            "import sys,time; print('partial', flush=True); time.sleep(10)",
        )
        with patch.object(studio, "MAX_OUTPUT_BYTES", 10):
            for code in commands:
                with self.subTest(code=code):
                    command = box.ContainerCommand(
                        [sys.executable, "-I", "-S", "-c", code],
                        box.maintenance_host_env(),
                    )
                    self.assert_refused(
                        lambda: studio._read_bridge(command, time.monotonic() + 0.3)
                    )

    def test_native_wire_rejects_redirects_encodings_and_ambiguous_length(self):
        baseline = (("Content-Type", "application/json"), ("Content-Length", "2"))
        with patch.object(studio, "HTTPConnection") as connector:
            for label, status, headers, body in (
                ("valid", 200, baseline, b"{}"),
                (
                    "redirect",
                    302,
                    baseline + (("Location", "https://other.invalid"),),
                    b"{}",
                ),
                ("encoding", 200, baseline + (("Content-Encoding", "gzip"),), b"{}"),
                (
                    "transfer",
                    200,
                    baseline + (("Transfer-Encoding", "chunked"),),
                    b"{}",
                ),
                ("dup length", 200, baseline + (("Content-Length", "2"),), b"{}"),
                ("short body", 200, baseline, b"{"),
                ("over budget", 200, (baseline[0], ("Content-Length", "3")), b"{ }"),
            ):
                with self.subTest(label=label):
                    connection = connector.return_value
                    connection.reset_mock()
                    response = MagicMock(status=status, headers=Message())
                    response.read.return_value = body
                    for name, value in headers:
                        response.headers[name] = value
                    connection.getresponse.return_value.__enter__.return_value = (
                        response
                    )
                    read = lambda: studio._request(49152, "Basic " + TOKEN, ROUTE, 2)
                    if label == "valid":
                        self.assertEqual(read(), b"{}")
                    else:
                        self.assert_refused(read)
                    connection.request.assert_called_once_with(
                        "GET",
                        ROUTE,
                        headers={
                            "Authorization": "Basic " + TOKEN,
                            "Accept": "application/json",
                            "Accept-Encoding": "identity",
                            "Connection": "close",
                        },
                    )
                    connection.close.assert_called_once()

    def test_opencode_25x_live_session_media_running_data_empty_tool_and_mutable_counters(
        self,
    ):
        fixture = Fixture()
        fixture.info["version"] = "2.5.1"
        user_msg = {
            "id": "msg_u251",
            "type": "user",
            "time": {"created": 10},
            "text": "Check the screenshot",
            "files": [
                {
                    "uri": "file:///tmp/shot.png",
                    "mime": "image/png",
                    "source": "drop",
                    "bytes": 1024,
                    "width": 800,
                    "height": 600,
                }
            ],
        }
        assistant_msg = {
            "id": "msg_a251",
            "type": "assistant",
            "time": {"created": 20, "completed": 25},
            "rawFinish": "stop",
            "content": [
                {
                    "type": "tool",
                    "id": "call_run",
                    "name": "shell",
                    "state": {
                        "status": "running",
                        "input": {"command": "ls"},
                        "metadata": {},
                        "data": {"lines": 3},
                    },
                },
                {
                    "type": "tool",
                    "id": "call_done",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {"command": "true"},
                        "metadata": {},
                        "content": [],
                    },
                },
                {"type": "text", "text": "Verified cleanly."},
            ],
        }
        idle_msg = {
            "id": "msg_idle251",
            "type": "idle",
            "time": {"created": 30},
            "outcome": "succeeded",
        }
        fixture.pages = {None: page([idle_msg, assistant_msg, user_msg])}
        mutated_session = {
            **fixture.session,
            "time": {"created": 1, "updated": 999, "viewed": 1000},
            "tokens": {"input": 42, "output": 10},
            "cost": 0.01,
        }
        fixture.after[ROUTE] = {"data": mutated_session}

        result = studio._conversation(
            fixture.request, ORIGIN, DIRECTORY, ID, (), expected_version="2.5.1"
        )
        self.assertEqual(
            result["messages"],
            [
                {
                    "id": "msg_u251",
                    "role": "user",
                    "text": "Check the screenshot",
                    "truncated": False,
                },
                {
                    "id": "msg_a251",
                    "role": "assistant",
                    "text": "Verified cleanly.",
                    "truncated": False,
                },
            ],
        )

    def test_live_attached_conversation_allows_moved_fork_revert_and_global(self):
        fixture = Fixture()
        fixture.info["version"] = "2.5.1"
        fixture.location["project"] = {
            "id": "global",
            "directory": "/",
            "canonical": "/",
        }
        fixture.session["projectID"] = "global"
        fixture.session["subpath"] = None
        fixture.session["fork"] = {"from": "ses_parent"}
        fixture.session["revert"] = {"messageID": "msg_old"}
        moved = {
            "id": "msg_moved",
            "type": "location-switched",
            "time": {"created": 5},
            "location": {"directory": "/tmp/other"},
        }
        u = user(ident="msg_u_live", text="Hello live")
        a = assistant([{"type": "text", "text": "Hi live"}], ident="msg_a_live")
        fixture.pages = {None: page([a, u, moved])}
        fixture.moved = page([moved])
        result = studio._conversation(
            fixture.request,
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(
            [m["id"] for m in result["messages"]], ["msg_u_live", "msg_a_live"]
        )

    def test_live_attached_lifts_per_message_clipping_while_reviewed_stays_4k(self):
        long_text = "### Heading\n" + ("Line with `code` and **bold** text.\n" * 350)
        self.assertGreater(len(long_text.encode("utf-8")), 10_000)

        live_fixture = Fixture()
        live_fixture.info["version"] = "2.5.1"
        a_live = assistant([{"type": "text", "text": long_text}], ident="msg_a_big")
        live_fixture.pages = {None: page([a_live])}
        live_res = studio._conversation(
            live_fixture.request,
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(len(live_res["messages"]), 1)
        self.assertFalse(live_res["messages"][0]["truncated"])
        self.assertEqual(live_res["messages"][0]["text"], long_text)

        rev_fixture = Fixture()
        a_rev = assistant([{"type": "text", "text": long_text}], ident="msg_a_rev")
        rev_fixture.pages = {None: page([a_rev])}
        rev_res = studio._conversation(
            rev_fixture.request,
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            live_attached=False,
        )
        self.assertEqual(len(rev_res["messages"]), 1)
        self.assertTrue(rev_res["messages"][0]["truncated"])
        self.assertLessEqual(
            len(rev_res["messages"][0]["text"].encode("utf-8")), studio.MAX_TEXT_BYTES
        )

    def test_live_attached_projects_user_file_attachments_even_when_text_empty(self):
        live_fixture = Fixture()
        live_fixture.info["version"] = "2.5.1"
        u_img = user(
            ident="msg_u_img",
            text="",
            files=[{"name": "shot.png", "mime": "image/png", "data": "AAAA"}],
        )
        live_fixture.pages = {None: page([u_img])}
        res = studio._conversation(
            live_fixture.request,
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(len(res["messages"]), 1)
        self.assertEqual(
            res["messages"][0]["files"],
            [{"name": "shot.png", "mime": "image/png"}],
        )

    def test_live_attached_reports_thinking_tool_and_job_activity_while_reviewed_omits_it(
        self,
    ):
        base = Fixture()
        base.info["version"] = "2.5.1"
        a_tool = assistant(
            [
                {"type": "reasoning", "text": "planning"},
                {
                    "type": "tool",
                    "id": "t1",
                    "name": "shell",
                    "state": {"status": "running", "input": {}},
                },
            ],
            ident="msg_a_tool",
        )
        base.pages = {None: page([a_tool])}

        def req_with_state(active_data, jobs_data):
            def _req(target, limit):
                if target == "/api/session/active":
                    return encode({"data": active_data})
                if target.startswith("/api/experimental/job"):
                    return encode({"data": jobs_data})
                return base.request(target, limit)

            return _req

        # 1. Active running tool -> phase="tool", tools=["shell"]
        res_tool = studio._conversation(
            req_with_state({ID: {"type": "running"}}, []),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(res_tool["activity"]["phase"], "tool")
        self.assertEqual(res_tool["activity"]["tools"], ["shell"])
        self.assertTrue(res_tool["activity"]["running"])

        # 2. Running without tools (reasoning only) -> phase="thinking"
        base.pages = {
            None: page(
                [
                    assistant(
                        [{"type": "reasoning", "text": "thinking"}], ident="msg_a_th"
                    )
                ]
            )
        }
        res_think = studio._conversation(
            req_with_state(
                {ID: {"type": "running"}}, [{"id": "j1", "status": "running"}]
            ),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(res_think["activity"]["phase"], "thinking")
        self.assertEqual(res_think["activity"]["jobs"], 1)

        # 3. Idle session with 2 running background jobs -> phase="jobs"
        res_jobs = studio._conversation(
            req_with_state(
                {},
                [{"id": "j1", "status": "running"}, {"id": "j2", "status": "running"}],
            ),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(res_jobs["activity"]["phase"], "jobs")
        self.assertEqual(res_jobs["activity"]["jobs"], 2)
        self.assertIn("2 background tasks", res_jobs["activity"]["label"])

        # 4. Completely idle -> no "activity" field
        res_idle = studio._conversation(
            req_with_state({}, []),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertNotIn("activity", res_idle)

        # 5. Stale/cancelled subagent row (status="running" in DB, child NOT in /api/session/active)
        #    and foreign-session jobs must NOT trigger phantom "1 background task running…"
        stale_jobs = [
            {
                "id": "job_stale_sub",
                "kind": "subagent",
                "sessionID": ID,
                "childSessionID": "ses_cancelled_child",
                "status": "running",
            },
            {
                "id": "job_other_tab",
                "kind": "shell",
                "sessionID": "ses_other_tab",
                "status": "running",
            },
        ]
        res_stale = studio._conversation(
            req_with_state({}, stale_jobs),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertNotIn("activity", res_stale)

        # 6. Truly active subagent whose childSessionID IS in /api/session/active DOES show up
        res_live_sub = studio._conversation(
            req_with_state({"ses_cancelled_child": {"type": "running"}}, stale_jobs),
            ORIGIN,
            DIRECTORY,
            ID,
            (),
            expected_version="2.5.1",
            live_attached=True,
        )
        self.assertEqual(res_live_sub["activity"]["phase"], "jobs")
        self.assertEqual(res_live_sub["activity"]["jobs"], 1)


if __name__ == "__main__":
    unittest.main()
