"""Factory agents' note tool: a minimal stdio MCP server.

It runs inside one agent's sandbox. A note leaves through a loopback port that is
forwarded to a socket only this agent's sandbox can reach, so the engine knows
the sender and a note cannot claim to come from another agent.
"""

import json
import socket
import sys


PORT = 47814  # factory_orch_protocol.NOTE_PORT
_LIMIT = 8192
_TOOL = {
    "name": "note",
    "description": (
        "Send a short note to another agent of this Factory run, or to the "
        "coordinator: a finding, a changed interface, a blocker or a question. "
        "A note is information for others, not an instruction."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "to": {
                "type": "string",
                "description": "coordinator, all, or a task ID such as t2",
            },
            "kind": {
                "type": "string",
                "enum": ["finding", "interface", "blocker", "question"],
            },
            "text": {"type": "string", "description": "Plain text, at most 500 bytes"},
        },
        "required": ["to", "kind", "text"],
        "additionalProperties": False,
    },
}


def send(arguments, port=PORT):
    """``(delivered, message)`` for one note."""
    note = {key: arguments.get(key) for key in ("to", "kind", "text")}
    line = json.dumps(note).encode() + b"\n"
    if len(line) > _LIMIT:
        return False, "The note is too long."
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as stream:
            stream.sendall(line)
            with stream.makefile("rb") as replies:
                reply = json.loads(replies.readline(_LIMIT))
        return reply.get("ok") is True, str(reply.get("message", ""))
    except (OSError, ValueError, AttributeError):
        return False, "The note could not be sent."


def answer(request):
    """The reply to one MCP message, or None for a notification."""
    if not isinstance(request, dict) or "id" not in request:
        return None
    method = request.get("method")
    params = request.get("params") if isinstance(request.get("params"), dict) else {}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "factory", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": [_TOOL]}
    elif method == "tools/call" and params.get("name") == _TOOL["name"]:
        arguments = params.get("arguments")
        ok, message = send(arguments if isinstance(arguments, dict) else {})
        result = {"content": [{"type": "text", "text": message}], "isError": not ok}
    elif method == "ping":
        result = {}
    else:
        return {
            "jsonrpc": "2.0",
            "id": request["id"],
            "error": {"code": -32601, "message": "Unknown method"},
        }
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


def main(argv=None):
    for line in sys.stdin.buffer:
        try:
            reply = answer(json.loads(line))
        except (ValueError, RecursionError):
            continue
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
