"""The owning window's end of the channel to the Factory screens inside OpenCode.

It starts ``factory_ui_relay`` in the workspace through ``podman exec -i``, the
way the history worker is started, and gives each of its lines to the
``factory_ui_gateway``. The host listens on nothing and hands the relay no
credential. The channel lives as long as the window.

On in a window that offers ``/factory``, so that it shows the screens of
``factory_tui.tsx``; setting ``OC_BOX_FACTORY_CHANNEL`` to anything but ``1``
turns just the channel off.
"""

import contextlib
import contextvars
import os
import queue
import secrets
import subprocess
import threading
from pathlib import Path

if __package__:
    from . import factory_ui_gateway, workspace_service
else:
    import factory_ui_gateway
    import workspace_service


ENABLE = "OC_BOX_FACTORY_CHANNEL"
_CLOSE_SECONDS = 3


class Channel:
    """One relay process. ``name`` is the socket the window's TUI is given."""

    def __init__(self, command, gateway, name):
        self.name, self.gateway = name, gateway
        self.closed = False
        self.process = subprocess.Popen(
            list(command),
            env=getattr(command, "environment", None),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            **getattr(command, "engine_spawn_options", {}),
        )
        # A writer thread, so that closing never waits on a full pipe. The next
        # request is taken only once the last reply is written, so a relay that
        # reads nothing cannot make the host pile up replies.
        self._room = threading.Semaphore(0)
        self._outgoing = queue.SimpleQueue()
        self._outgoing.put(
            getattr(command, "stdin_prefix", b"") + name.encode() + b"\n"
        )
        self._writer = threading.Thread(target=self._write, daemon=True)
        self._writer.start()
        # Requests are the window's own: the owner is recognised by context
        # variables, which a new thread does not inherit.
        self._reader = threading.Thread(
            target=contextvars.copy_context().run, args=(self._read,), daemon=True
        )
        self._reader.start()

    def _write(self):
        with contextlib.suppress(OSError, ValueError):
            while (data := self._outgoing.get()) is not None:
                self.process.stdin.write(data)
                self.process.stdin.flush()
                self._room.release()
        with contextlib.suppress(OSError, ValueError):
            self.process.stdin.close()
        self.closed = True  # a reader still waiting for room gives up
        self._room.release()

    def _read(self):
        stream = self.process.stdout
        try:
            while line := stream.readline(factory_ui_gateway.REQUEST_LIMIT + 1):
                self._room.acquire()
                if self.closed:
                    break
                self._outgoing.put(self.gateway.answer(line))
        except (factory_ui_gateway.Violation, OSError, ValueError):
            pass
        finally:
            # One bad line ends the channel; it is not started again.
            self._end()
            with contextlib.suppress(OSError):
                stream.close()

    def _end(self):
        self.closed = True
        self.gateway.stopped.set()
        self._outgoing.put(None)
        self._room.release()
        try:
            self.process.wait(_CLOSE_SECONDS)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def close(self):
        self._end()
        self._writer.join(_CLOSE_SECONDS)
        self._reader.join(_CLOSE_SECONDS)


def open_for_owner(box, path, data, owner, *, start, confirm_apply=None):
    """The channel for this window's TUI, or None when it cannot be had."""
    try:
        script = Path(__file__).with_name("factory_ui_relay.py").read_text("utf-8")
        # A workspace with devices is only reached through its bound engine.
        bound = {}
        if data.get("devices"):
            engine = box.runtime_safeguard.client_engine(box, path, data)
            if engine is not None:
                bound["engine_env"] = engine
        command = workspace_service.history_worker_command(
            box, data, owner.connection, script, **bound
        )
        gateway = factory_ui_gateway.Gateway(
            data["id"],
            state_root=box.state_root(),
            ready=owner.factory_menu_ready,
            start=start,
            confirm_apply=confirm_apply,
        )
        return Channel(command, gateway, secrets.token_hex(16))
    except Exception:
        return None  # nothing about an optional channel may stop the launch


def enabled():
    # A value meant to turn it off must not leave it on, however it is spelt.
    return os.environ.get(ENABLE, "1") == "1"
