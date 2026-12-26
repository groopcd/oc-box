"""Factory agents' note and request tools: a minimal stdio MCP server.

It runs inside one agent's sandbox. A note or request leaves through a loopback
port that is forwarded to a socket only this agent's sandbox can reach, so the
engine knows the sender and neither can claim to come from another agent. The
arguments after the program name pick the tools; without any it offers notes.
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


_REQUEST = {
    "name": "request",
    "description": (
        "Ask for a package the project does not already declare (one you add to "
        "its dependency files and a test tool too), a system package or a local "
        "service. Ask before you depend on it: the checks do not have a package "
        "you only installed or declared yourself. The answer arrives as a message."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["python", "npm", "system", "service"]},
            "names": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
                "maxItems": 8,
                "description": (
                    "Package names, with an exact version only if needed "
                    "(python name==1.2.3, npm name@1.2.3, system plain names), or "
                    "one host:port for a service"
                ),
            },
            "reason": {
                "type": "string",
                "description": "Why, in one line of at most 160 bytes",
            },
        },
        "required": ["kind", "names", "reason"],
        "additionalProperties": False,
    },
}
_TOOLS = {tool["name"]: tool for tool in (_TOOL, _REQUEST)}


def send(arguments, port=PORT, tool="note"):
    """``(delivered, message)`` for one note or request."""
    keys = tuple(_TOOLS[tool]["inputSchema"]["properties"])
    value = {key: arguments.get(key) for key in keys}
    if tool == "request":
        value = {"request": value}
    line = json.dumps(value).encode() + b"\n"
    if len(line) > _LIMIT:
        return False, f"The {tool} is too long."
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as stream:
            stream.sendall(line)
            with stream.makefile("rb") as replies:
                reply = json.loads(replies.readline(_LIMIT))
        return reply.get("ok") is True, str(reply.get("message", ""))
    except (OSError, ValueError, AttributeError):
        return False, f"The {tool} could not be sent."


def answer(request, offered=("note",)):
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
        result = {"tools": [_TOOLS[name] for name in offered]}
    elif method == "tools/call" and params.get("name") in offered:
        arguments = params.get("arguments")
        ok, message = send(
            arguments if isinstance(arguments, dict) else {}, tool=params["name"]
        )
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
    named = sys.argv[1:] if argv is None else argv
    offered = tuple(name for name in _TOOLS if name in named) or ("note",)
    for line in sys.stdin.buffer:
        try:
            reply = answer(json.loads(line), offered)
        except (ValueError, RecursionError):
            continue
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
