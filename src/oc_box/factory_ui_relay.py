"""Container end of the channel to the Factory screens inside OpenCode.

A private Unix socket: one request per connection, one at a time, each copied to
the host on stdout and its reply copied back. It decides nothing and protects
nothing, since any process of the container can reach or replace it; the host
checks every line.

The host runs this file as ``python3 -I -S -B -c``, so it needs only the standard
library. The first line on stdin names the socket; closing stdin ends it.
"""

import os
import re
import select
import socket
import stat
import sys
import time

# Under /run, which the Factory agent sandbox replaces with its own.
DIRECTORY = "/run/oc-box-factory-ui"
REQUEST_LIMIT = 16384
REPLY_LIMIT = 512 * 1024
CLIENT_SECONDS = 2.0


class _Host:
    """Lines from the host; ``None`` once it has closed or sent too much."""

    def __init__(self, descriptor):
        self.descriptor, self.buffer = descriptor, b""

    def line(self, limit=REPLY_LIMIT):
        while b"\n" not in self.buffer:
            if len(self.buffer) > limit:
                return None
            data = os.read(self.descriptor, 65536)
            if not data:
                return None
            self.buffer += data
        line, _, self.buffer = self.buffer.partition(b"\n")
        return line + b"\n"


def _request(client):
    """The client's one line, or None when it is not there in time or too long."""
    data, deadline = b"", time.monotonic() + CLIENT_SECONDS
    while b"\n" not in data:
        left = deadline - time.monotonic()
        if left <= 0 or len(data) >= REQUEST_LIMIT:
            return None
        client.settimeout(left)
        chunk = client.recv(REQUEST_LIMIT)
        if not chunk:
            return None
        data += chunk
    line = data[: data.index(b"\n") + 1]
    return line if len(line) <= REQUEST_LIMIT else None


def _write(descriptor, data):
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view) :]


def serve(directory=DIRECTORY, input_fd=0, output_fd=1):
    host = _Host(input_fd)
    name = (host.line(64) or b"").decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", name):
        return 2
    os.makedirs(directory, 0o700, exist_ok=True)
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        return 2
    os.chmod(directory, 0o700)
    path = os.path.join(directory, name + ".sock")
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        try:
            os.chmod(path, 0o600)
            server.listen(16)
            while True:
                ready = select.select([server, input_fd], [], [])[0]
                if input_fd in ready and not os.read(input_fd, 65536):
                    return 0  # the window has closed; it sends nothing unasked
                if server not in ready:
                    continue
                client, _ = server.accept()
                with client:
                    try:
                        line = _request(client)
                    except OSError:
                        continue
                    if line is None:
                        continue
                    _write(output_fd, line)
                    reply = host.line()
                    if reply is None:
                        return 0
                    try:
                        client.settimeout(CLIENT_SECONDS)
                        client.sendall(reply)
                    except OSError:
                        pass  # it left; nothing is sent again
        finally:
            os.unlink(path)


if __name__ == "__main__":
    try:
        sys.exit(serve())
    except OSError:
        sys.exit(1)
