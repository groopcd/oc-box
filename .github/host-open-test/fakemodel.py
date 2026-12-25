"""Synthetic OpenAI-compatible model: every reply links the three test files."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys

REPLY = (
    "Here are the test files:\n\n"
    "[OPENTEXT](proof.md)\n\n"
    "[OPENIMAGE](sample.png)\n\n"
    "[OPENPAGE](article.html)\n\n"
    "done"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, content_type, body):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send(
            "application/json",
            json.dumps({"object": "list", "data": [{"id": "gpt-smoke"}]}).encode(),
        )

    def do_POST(self):
        request = json.loads(
            self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}"
        )
        base = {"id": "chatcmpl-test", "created": 1, "model": "gpt-smoke"}
        if not request.get("stream"):
            body = dict(
                base,
                object="chat.completion",
                choices=[
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": REPLY},
                        "finish_reason": "stop",
                    }
                ],
            )
            return self.send("application/json", json.dumps(body).encode())
        chunks = [
            {
                "index": 0,
                "delta": {"role": "assistant", "content": REPLY},
                "finish_reason": None,
            },
            {"index": 0, "delta": {}, "finish_reason": "stop"},
        ]
        stream = "".join(
            "data: "
            + json.dumps(dict(base, object="chat.completion.chunk", choices=[chunk]))
            + "\n\n"
            for chunk in chunks
        )
        self.send("text/event-stream", (stream + "data: [DONE]\n\n").encode())


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
