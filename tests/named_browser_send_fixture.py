"""Single-turn, no-tool provider and passive Send observations for the TLS smoke."""

from contextlib import contextmanager
import json
import socket
from socketserver import BaseRequestHandler, TCPServer
from threading import Thread, local
from time import monotonic, sleep
from unittest.mock import patch

from oc_box import web_studio_send
from studio_fixture_provider import (
    MODEL,
    REPLY_TEXT,
    SEND_TEXT,
    FixtureRefusal,
    ReplyUnconfirmed,
    answer,
    provider_config,
    refuse,
    require,
)


class Provider(TCPServer):
    """Fixed local provider: one accepted request, no tools or outbound work."""

    request_queue_size = 2

    def __init__(self, ident):
        # Guard here as well as the smoke CLI, before binding any socket.
        from smoke_named_pake_browser import loopback_namespace

        loopback_namespace()
        self.seed_text = "SYNTHETIC_" + ident
        self.requests = self.completed = 0
        self.rejection = None
        super().__init__(("127.0.0.1", 0), ProviderRequest)

    @property
    def authority(self):
        return f"127.0.0.1:{self.server_address[1]}"

    def config(self, base):
        return provider_config(base, self.server_address[1])

    def handle_error(self, *_):
        self.rejection = "Synthetic provider handler failed."

    @contextmanager
    def serving(self):
        thread = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield self
        finally:
            self.shutdown()
            self.server_close()
            thread.join(timeout=3)
            require(not thread.is_alive(), "Synthetic provider did not reap.")
        require(
            self.requests == self.completed == 1 and self.rejection is None,
            "The synthetic provider did not see exactly one completed request.",
        )


class ProviderRequest(BaseRequestHandler):
    def handle(self):
        provider = self.server
        provider.requests += 1
        try:
            require(
                provider.requests == 1, "Synthetic provider received a second request."
            )
            answer(
                self.request, provider.authority, provider.seed_text, monotonic() + 4
            )
            provider.completed += 1
        except ReplyUnconfirmed:
            provider.rejection = "Synthetic provider reply write was not confirmed."
            return  # Do not write a second response after a possible partial reply.
        except FixtureRefusal as error:
            provider.rejection = str(error)  # Only fixed require() messages.
        except Exception:
            provider.rejection = "Synthetic provider I/O or JSON failed."
        if provider.rejection is not None:
            refuse(self.request, monotonic() + 1)


class SendProof:
    """Observe the actual StudioSend call, bytes, acknowledged ID and exit."""

    def __init__(self, provider, ident):
        self.provider, self.ident = provider, ident
        self.actions = self.posts = 0
        self.ack_id = None
        self.queued = False

    @contextmanager
    def observe(self, identity, browser):
        execute = web_studio_send.StudioSend.execute
        sendall = socket.socket.sendall
        acknowledged = web_studio_send._acknowledged
        scoped = local()
        head = f"POST /api/session/{self.ident}/prompt HTTP/1.1".encode("ascii")
        expected = json.dumps(
            {"text": SEND_TEXT, "delivery": "queue", "resume": True},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

        def action(operation, box, *, native_password, text):
            self.actions += 1
            scope = operation._scope
            require(
                self.actions == 1
                and text == SEND_TEXT
                and scope.browser is browser
                and scope.workspace_id == identity.workspace_id
                and scope.session_id == self.ident
                and scope.owner_generation == identity.generation
                and scope.endpoint == identity.endpoint
                and scope.container_id == identity.container_id,
                "The browser built an unexpected Studio Send operation.",
            )
            scoped.operation = operation
            try:
                result = execute(
                    operation, box, native_password=native_password, text=text
                )
                self.queued = (
                    result is web_studio_send.SendResult.QUEUED
                    and operation.cleanup_confirmed
                )
                return result
            finally:
                del scoped.operation

        def actual_wire(peer, data, *args, **kwargs):
            operation = getattr(scoped, "operation", None)
            if (
                operation is not None
                and peer is operation._upstream
                and data.startswith(b"POST ")
            ):
                self.posts += 1
                header, separator, body = data.partition(b"\r\n\r\n")
                require(
                    self.posts == 1
                    and separator
                    and header.split(b"\r\n", 1)[0] == head
                    and body == expected,
                    "Native Send did not write the exact production resume:true body.",
                )
            return sendall(peer, data, *args, **kwargs)

        def inbox_ack(value, ident, text):
            result = acknowledged(value, ident, text)
            if getattr(scoped, "operation", None) is not None:
                require(
                    self.ack_id is None and ident == self.ident and text == SEND_TEXT,
                    "The native Send acknowledgment was not for this action.",
                )
                self.ack_id = value["data"]["id"]
            return result

        with (
            patch.object(web_studio_send.StudioSend, "execute", action),
            patch.object(socket.socket, "sendall", actual_wire),
            patch.object(web_studio_send, "_acknowledged", inbox_ack),
        ):
            yield

    def verify_history(self, native, *, wait=True):
        require(
            self.actions == self.posts == 1 and self.queued and self.ack_id is not None,
            "The exact native queue acknowledgment and relay drain were not observed.",
        )
        route = "/api/session/" + self.ident
        end = monotonic() + (10 if wait else 4)
        while monotonic() < end:
            require(self.provider.rejection is None, self.provider.rejection)
            value = native(
                "GET",
                "/api/experimental/session/" + self.ident + "/export",
                deadline=end,
                max_body=65536,
            )["data"]
            messages = value["messages"]
            if any(
                row["type"] == "idle" and row.get("outcome") == "succeeded"
                for row in messages
            ):
                break
            require(wait, "Reopened native history did not contain the completed turn.")
            sleep(0.05)
        else:
            raise FixtureRefusal(
                "Native fixture did not persist a completed synthetic turn."
            )

        users = [row for row in messages if row["type"] == "user"]
        assistants = [row for row in messages if row["type"] == "assistant"]
        require(
            value["info"]["id"] == self.ident
            and len(users) == 2
            and users[0]["text"] == "SYNTHETIC_" + self.ident
            and users[1]["text"] == SEND_TEXT
            and users[1]["id"] == self.ack_id
            and len(assistants) == 1
            and assistants[0]["model"]["id"] == MODEL
            and assistants[0]["model"]["providerID"] == "fixture"
            and all(part["type"] == "text" for part in assistants[0]["content"])
            and "".join(part["text"] for part in assistants[0]["content"]) == REPLY_TEXT
            and not any(row["type"] == "shell" for row in messages),
            "The native export did not retain the exact acknowledged, tool-free turn.",
        )
        require(
            native("GET", route + "/inbox", deadline=end) == {"data": []}
            and native("GET", "/api/session/active", deadline=end) == {"data": {}}
            and native("GET", "/api/credential", deadline=end) == {"data": []}
            and self.provider.requests == self.provider.completed == 1,
            "The native turn did not finish in scoped, provider-only fixture state.",
        )
