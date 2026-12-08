"""Kernel-held Podman execs from the exact installed approval foreground."""

from contextlib import contextmanager
import os

from oc_box import studio_approval as protocol

from . import conversion_attach_trace as trace
from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress
from .conversion_lifecycle_witness import HeldExec


class Events:
    """Trace only the owner and direct Podman calls until exact retirement.

    Forked Podman helpers are not selectable evidence. Detach them at the
    kernel fork stop, leaving conmon and runtime execution to stock Podman.
    """

    def __init__(self, traced, prefix, podman_stamp, classify):
        self.traced = traced
        self.prefix = prefix
        self.stamp = podman_stamp
        self.classify = classify
        self.pending = None
        self._released = False

    def _next(self):
        traced = self.traced
        tid, status = traced._next(traced.deadline)
        protocol.require(tid is not None)
        return tid, status

    def _dispatch(self, tid, status):
        traced = self.traced
        protocol.require(tid != traced.owner.pid or os.WIFSTOPPED(status))
        if not os.WIFSTOPPED(status):
            return
        event = traced._event(status)
        if event in (trace._FORK, trace._VFORK, trace._CLONE):
            child, process = traced._birth(tid)
            # Always follow owner threads. Only direct process births can
            # supply an observed command, even on a rootless re-exec.
            keep = not process or traced.births[child] == traced.owner.pid
            traced._resume(child, trace._CONT if keep else trace._DETACH)
            traced._resume(tid, trace._CONT)
            return
        if event == trace._EXEC:
            protocol.require(
                traced.births.get(tid) == traced.owner.pid
                and traced.tasks[tid] == tid
                and trace._event_id(tid) == tid
                and registry._stock_exec_stop(tid, status)
            )
            process = traced.pin(tid)
            proc = process._live()
            actual = egress._argv(proc)
            protocol.require(
                egress._executable_stamp((proc / "exe").stat()) == self.stamp
                and actual[: len(self.prefix)] == self.prefix
            )
            matched = self.classify(actual[len(self.prefix) :])
            protocol.require(type(matched) is bool)
            if matched:
                protocol.require(self.pending is None)
                self.pending = HeldExec(process, status, traced.owner)
                return
            traced._resume(tid, trace._CONT)
            return
        protocol.require(event == 0)
        traced._resume(tid, trace._CONT, traced._ordinary_signal(status))

    def hold(self, *, deadline_ns):
        protocol.require(deadline_ns == self.traced.deadline and not self._released)
        while self.pending is None:
            self._dispatch(*self._next())
        return self.pending

    def verify_exec(self, event):
        return (
            event is self.pending
            and not self._released
            and event.process.pid in self.traced.stopped
            and event.parent is self.traced.owner
            and registry._stock_exec_stop(event.process.pid, event.status)
        )

    def wait(self, event, *, deadline_ns):
        protocol.require(
            deadline_ns == self.traced.deadline and self.verify_exec(event)
        )
        pid = event.process.pid
        self._released = True
        self.traced._resume(pid, trace._CONT)
        while True:
            tid, status = self._next()
            if tid == pid and not os.WIFSTOPPED(status):
                protocol.require(event.process._exited())
                self.pending = None
                self._released = False
                return os.waitstatus_to_exitcode(status)
            self._dispatch(tid, status)


@contextmanager
def arm(owner, control, deadline_ns, *, prefix, podman_stamp, classify):
    with trace.seize_owner(owner, control, deadline_ns) as traced:
        events = Events(traced, tuple(map(os.fsencode, prefix)), podman_stamp, classify)
        traced.release_owner()
        yield events
