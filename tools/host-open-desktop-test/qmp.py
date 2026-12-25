"""Drive the test VM through QMP: screenshots and real input-device events.

usage: qmp.py SOCK shot FILE
       qmp.py SOCK click X Y [MODIFIER]      (pixels of the latest screenshot size)
       qmp.py SOCK key COMBO [COMBO ...]     (for example ctrl-alt-t, ret)
       qmp.py SOCK type TEXT
       qmp.py SOCK move X Y
"""

import json
import os
import socket
import struct
import sys
import time

SHIFTED = dict(zip('~!@#$%^&*()_+{}|:"<>?', "`1234567890-=[]\\;',./"))
NAMES = {
    " ": "spc",
    "-": "minus",
    "=": "equal",
    "[": "bracket_left",
    "]": "bracket_right",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "dot",
    "/": "slash",
    "`": "grave_accent",
    "\n": "ret",
}


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(path)
        self.stream = self.sock.makefile("rwb")
        self.stream.readline()
        self.run("qmp_capabilities")

    def run(self, name, **arguments):
        self.stream.write(
            (json.dumps({"execute": name, "arguments": arguments}) + "\n").encode()
        )
        self.stream.flush()
        while True:
            reply = json.loads(self.stream.readline())
            if "error" in reply:
                raise SystemExit(f"{name}: {reply['error']}")
            if "return" in reply:
                return reply["return"]

    def events(self, *events):
        self.run("input-send-event", events=list(events))
        time.sleep(0.08)

    def key(self, code, down):
        self.events(
            {
                "type": "key",
                "data": {"down": down, "key": {"type": "qcode", "data": code}},
            }
        )

    def combo(self, codes):
        for code in codes:
            self.key(code, True)
        for code in reversed(codes):
            self.key(code, False)


def screen_size(qmp, scratch):
    qmp.run("screendump", filename=scratch, format="png")
    with open(scratch, "rb") as handle:
        width, height = struct.unpack(">II", handle.read(24)[16:24])
    return width, height


def move(qmp, x, y, size):
    qmp.events(
        {"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / (size[0] - 1))}},
        {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / (size[1] - 1))}},
    )


def button(qmp, down):
    qmp.events({"type": "btn", "data": {"down": down, "button": "left"}})


def main():
    path, action, *rest = sys.argv[1:]
    qmp = Qmp(path)
    scratch = os.path.join(os.path.dirname(os.path.abspath(path)), "size.png")
    if action == "shot":
        width, height = screen_size(qmp, os.path.abspath(rest[0]))
        print(f"{width}x{height}")
    elif action in ("click", "move"):
        x, y = int(rest[0]), int(rest[1])
        size = screen_size(qmp, scratch)
        move(qmp, x, y, size)
        time.sleep(0.3)
        if action == "click":
            modifier = rest[2] if len(rest) > 2 else None
            if modifier:
                qmp.key(modifier, True)
                time.sleep(0.3)
            button(qmp, True)
            button(qmp, False)
            time.sleep(0.3)
            if modifier:
                qmp.key(modifier, False)
    elif action == "key":
        for combo in rest:
            qmp.combo(combo.split("-"))
            time.sleep(0.2)
    elif action == "type":
        for char in " ".join(rest):
            shift = char.isupper() or char in SHIFTED
            base = SHIFTED.get(char, char.lower())
            code = NAMES.get(base, base)
            qmp.combo((["shift"] if shift else []) + [code])
    else:
        raise SystemExit("unknown action")


main()
