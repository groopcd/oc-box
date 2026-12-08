"""Ordered stock exec and kernel exit evidence for the passive conversion.

The dedicated root tracer supplies fresh, held exec events and exact exit
statuses from the original launch. A polling-only store projection cannot
produce these events. Before each admitted command, read-only engine
observation proves the parked original and the replacement state. This
module never sends TERM, runs mount probes or retires a container itself.
"""

from dataclasses import dataclass
import os
import select

from oc_box import entrypoint_migration as migration
from oc_box import web_studio_guest_passive_stop as passive
from oc_box import studio_approval as protocol

from . import conversion_stage_egress as egress
from .conversion_decline import _stock_network
from .conversion_case_supervisor import StagedProof, _generation


@dataclass(frozen=True, slots=True, repr=False)
class HeldExec:
    process: egress.HeldProcess
    status: int
    parent: egress.HeldProcess


@dataclass(frozen=True, slots=True, repr=False)
class PendingLifecycle:
    """The monitor is armed before F; the candidate does not yet exist."""

    owner: egress.HeldProcess
    target: object
    bind: object

    def collect(self, *, deadline_ns):
        protocol.Wire.remaining(deadline_ns)
        self.owner._live()
        # The monitor must hold the first passive start while binding the
        # newly published intent, exact parked source and the candidate ID.
        observed = self.bind(deadline_ns=deadline_ns)
        protocol.require(type(observed) is Lifecycle and observed.target is self.target)
        protocol.require(observed.owner is self.owner)
        return observed.collect(deadline_ns=deadline_ns)


class PassiveInit:
    """Retain only the exact signed catatonit from the positive running row."""

    def __init__(self, files, fd, digest):
        self.files, self.fd = files, fd
        self.approved = passive.bind_catatonit(fd, digest=digest)
        self._held = None

    def current(self, candidate):
        protocol.require(
            passive._init_stamp(os.fstat(self.fd)) == self.approved.identity
        )
        pid = candidate["State"]["Pid"]
        if self._held is None:
            self._held = passive._Init(self.files, pid, approved_init=self.approved)
        protocol.require(self._held._pid == pid)
        self._held.current()
        return True

    def gone(self):
        if self._held is None:
            return False
        return egress.HeldProcess(self._held._pid, self._held._pidfd)._exited()


class Lifecycle:
    """Accept exactly the six delimited production command generations."""

    def __init__(
        self,
        *,
        target,
        source,
        candidate,
        parked,
        inspect,
        prefix,
        init,
        deadline_ns,
        events=None,
        verify_exec=None,
        owner=None,
    ):
        self.target, self.source, self.candidate, self.parked = (
            target,
            source,
            candidate,
            parked,
        )
        self.inspect, self.prefix, self.init = (
            inspect,
            tuple(map(os.fsencode, prefix)),
            init,
        )
        self.deadline = deadline_ns
        self.events, self.verify_exec = events, verify_exec
        self.owner = owner
        self._index = 0
        self._pending = None
        self._started = self._stopped = None
        self._lost = False
        candidate_arg = candidate.encode("ascii")
        self._commands = (
            (b"start", candidate_arg),
            *(
                (
                    b"exec",
                    b"--workdir",
                    b"/",
                    candidate_arg,
                    b"/bin/sh",
                    b"-ec",
                    passive._ACCESS.encode("ascii"),
                    b"oc-box",
                    os.fsencode(directory),
                )
                for directory in (target.mounts[1], target.mounts[3])
            ),
            (b"container", b"kill", b"--signal=TERM", candidate_arg),
            (b"rename", candidate_arg, os.fsencode(target.identity[2])),
            (b"container", b"rm", source.encode("ascii")),
        )

    def _read(self):
        protocol.Wire.remaining(self.deadline)
        source = self.inspect(self.source, deadline_ns=self.deadline)
        candidate = self.inspect(self.candidate, deadline_ns=self.deadline)
        protocol.require(
            candidate["Id"] == self.candidate
            and candidate["HostConfig"]["Init"] is True
            and _stock_network(candidate)
            and candidate["Config"]["Labels"].get("io.oc-box.managed") == "true"
            and migration._image(candidate["Image"]) != self.target.image
        )
        mounts = candidate["Mounts"]
        protocol.require(
            len(mounts) == 2
            and {(item["Source"], item["Destination"], item["RW"]) for item in mounts}
            == {
                (self.target.mounts[0], self.target.mounts[1], True),
                (self.target.mounts[2], self.target.mounts[3], True),
            }
        )
        return source, candidate

    def _parked(self, row):
        protocol.require(
            row["Id"] == self.source
            and row["Name"] == self.parked
            and migration._image(row["Image"]) == self.target.image
            and migration._stopped(row, ("exited", "stopped"))
            and row["State"]["StartedAt"] == self.target.started_at
            and row["State"]["FinishedAt"] == self.target.finished_at
        )

    def begin(self, event, *, verify_exec):
        """One readback before releasing a held, kernel-authenticated exec."""
        protocol.require(
            not self._lost
            and self._pending is None
            and self._index < len(self._commands)
        )
        try:
            protocol.require(type(event) is HeldExec and verify_exec(event) is True)
            if self.owner is not None:
                protocol.require(
                    event.parent.pid == self.owner.pid
                    and os.path.samestat(
                        os.fstat(event.parent.pidfd), os.fstat(self.owner.pidfd)
                    )
                )
            proc = event.process._live()
            egress._field(
                egress._read(proc / "status", 16384).splitlines(),
                b"PPid:",
                event.parent.pid,
            )
            protocol.require(
                egress._argv(proc) == self.prefix + self._commands[self._index]
            )
            source, candidate = self._read()
            self._parked(source)
            state = candidate["State"]
            if self._index == 0:
                protocol.require(
                    migration._stopped(candidate, ("created", "configured"))
                )
            elif self._index in (1, 2, 3):
                protocol.require(
                    migration.running_replacement(candidate)
                    and state["StartedAt"] == self._started
                    and self.init.current(candidate) is True
                )
            else:
                protocol.require(
                    migration._stopped(candidate, ("exited", "stopped"))
                    and state["StartedAt"] == self._started
                    and state["FinishedAt"] == self._stopped
                    and self.init.gone() is True
                )
                if self._index == 5:
                    protocol.require(candidate["Name"] == self.target.identity[2])
            self._pending = event
        except BaseException:
            self._lost = True
            raise

    def ended(self, event, status):
        """Consume one real zero wait; no replay or different process exit."""
        protocol.require(
            not self._lost and self._pending is not None and event is self._pending
        )
        try:
            protocol.require(
                type(status) is int and status == 0 and event.process._exited()
            )
            source, candidate = self._read()
            state = candidate["State"]
            if self._index < 5:
                self._parked(source)
            if self._index == 0:
                protocol.require(migration.running_replacement(candidate))
                self._started = state["StartedAt"]
                protocol.require(
                    _generation(self._started) >= _generation(self.target.finished_at)
                    and self.init.current(candidate) is True
                )
            elif self._index == 3:
                # Podman acknowledges dispatch of TERM before conmon has
                # necessarily published the stopped generation.
                while migration.running_replacement(candidate):
                    protocol.require(state["StartedAt"] == self._started)
                    select.select(
                        [], [], [], min(0.025, protocol.Wire.remaining(self.deadline))
                    )
                    source, candidate = self._read()
                    self._parked(source)
                    state = candidate["State"]
                protocol.require(
                    migration._stopped(candidate, ("exited", "stopped"))
                    and state["StartedAt"] == self._started
                    and state["OOMKilled"] is False
                    and type(state["ExitCode"]) is int
                    and state["ExitCode"] in (0, 143)
                    and self.init.gone() is True
                )
                self._stopped = state["FinishedAt"]
                protocol.require(
                    _generation(self._stopped) > _generation(self._started)
                )
            elif self._index == 4:
                protocol.require(candidate["Name"] == self.target.identity[2])
            elif self._index == 5:
                protocol.require(
                    source is None
                    and candidate["Name"] == self.target.identity[2]
                    and migration._stopped(candidate, ("exited", "stopped"))
                    and state["StartedAt"] == self._started
                    and state["FinishedAt"] == self._stopped
                )
            self._pending = None
            self._index += 1
        except BaseException:
            self._lost = True
            raise

    def proof(self):
        protocol.require(
            self._index == len(self._commands)
            and not self._lost
            and self._pending is None
        )
        return StagedProof(self.source, self.candidate, self._started, self._stopped)

    def collect(self, *, deadline_ns):
        """Consume the deployment's already-armed, bounded kernel event source."""
        protocol.require(
            deadline_ns == self.deadline
            and self.events is not None
            and callable(self.verify_exec)
            and self._index == 0
        )
        for _ in self._commands:
            protocol.Wire.remaining(deadline_ns)
            held = self.events.hold(deadline_ns=deadline_ns)
            self.begin(held, verify_exec=self.verify_exec)
            status = self.events.wait(held, deadline_ns=deadline_ns)
            self.ended(held, status)
        return self.proof()
