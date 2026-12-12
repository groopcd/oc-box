"""One private live identity frame from the exact installed foreground.

The frame carries the carrier's prepared PTY and namespace PIDs, not a new
terminal locator, an attachment result, or a credential. The parent uses it
only to match the original owner's later host review. The same foreground
result socket still ends with its separately validated result and strict EOF.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import re
import select
import struct
from time import monotonic
from weakref import WeakKeyDictionary

from oc_box.web_manager_terminal_selection import TerminalBroker, TerminalSelection

from . import (
    foreground_clicks,
    stock_terminal_window as terminal_window,
    stock_window as ax,
)
from . import workspace_release_coordination as release, xorg_click_broker
from .foreground_controls import _TERMINAL_CASE_PREFIX as CASE_PREFIX
from .provider_bootstrap import DECLINED_TERMINAL, _bound_terminal
from .send_coordination import HeldSendChild, _poll


_FRAME = b"OST1"
_CONTEXT_BYTES = 32
_PIDS = struct.Struct("!II")
_PTY = re.compile(r"pty[A-Za-z0-9_-]{1,200}")
_ERROR = "stock-terminal-prepared-identity-unverified"
_ISSUED = WeakKeyDictionary()


class PreparedIdentityRefused(ValueError):
    """Fixed refusal without process, URL, or frame data."""


def _require(ok):
    if not ok:
        raise PreparedIdentityRefused(_ERROR)


@contextmanager
def _fixed_errors():
    try:
        yield
    except PreparedIdentityRefused:
        raise
    except Exception:
        raise PreparedIdentityRefused(_ERROR) from None


def _context(scope, case_sha256, browser, project, manager_url, native_origin):
    # These are independently supplied by the staged case and pinned original
    # invitation on the parent, and the retained broker on the child. The
    # frame exposes only the joined digest, never the raw fields or the token.
    _require(
        type(scope) is release.ReleaseScope
        and release._sha(case_sha256)
        and type(browser) is str
        and browser in ("brave", "firefox")
        and type(project) is str
        and 0 < len(project) <= 4096
        and project.startswith("/")
        and type(manager_url) is str
        and 0 < len(manager_url) <= 128
        and type(native_origin) is str
        and 0 < len(native_origin) <= 128
    )
    digest = sha256(b"oc-box/studio/prepared-terminal-context/v1\0")
    for item in (
        *scope._wire(),
        case_sha256,
        browser,
        project,
        manager_url,
        native_origin,
    ):
        value = item.encode("utf-8")
        digest.update(struct.pack("!I", len(value)))
        digest.update(value)
    return digest.digest()


def _reading(pty, shell_pid, native_pid):
    _require(
        type(pty) is str
        and _PTY.fullmatch(pty)
        and type(shell_pid) is type(native_pid) is int
        and 1 < shell_pid < 2**31
        and 1 < native_pid < 2**31
        and shell_pid != native_pid
    )
    return _PIDS.pack(shell_pid, native_pid) + pty.encode("ascii")


def _decode(packet, context):
    _require(
        type(packet) is bytes
        and type(context) is bytes
        and len(context) == _CONTEXT_BYTES
        and packet.startswith(_FRAME + context)
    )
    body = packet[len(_FRAME) + len(context) :]
    _require(_PIDS.size + 4 <= len(body) <= _PIDS.size + 203)
    shell, native = _PIDS.unpack_from(body)
    with _fixed_errors():
        pty = body[_PIDS.size :].decode("ascii")
        _require(_reading(pty, shell, native) == body)
    return pty, shell, native


def _sample(service, run, scope, deadline):
    service._owned()
    service._live(run, deadline)
    owner, transport, _, state, profile, _, coordinator, identity = service._binding
    custody, grant = owner.custody, service._grant
    root = service._root
    broker = run._terminal_broker
    binding = _bound_terminal(run, custody, identity, root)
    _require(
        service._role == "primary"
        and service._ready
        and not (service._failed or service._closed or service._finalized)
        and service._scope is scope
        and service._observation._launch is run
        and binding is not None
        and binding is not DECLINED_TERMINAL
        and type(broker) is TerminalBroker
        and state._terminal_broker is broker
        and type(selection := broker._selection) is TerminalSelection
        and selection._transport is transport
        and selection._scope.owner is owner
        and selection._scope.identity is identity
        and selection._scope.coordinator is coordinator
        and selection._scope._pair_current()
        and selection._reads is state._reads
        and selection._grant is grant
        and selection._profile is profile
        and selection._prepared_terminal is binding.created
        and selection._document_current()
        and not owner._terminal_claim.locked()
    )
    # Neither lock spans I/O. A premature browser challenge/review is a
    # refusal, not another way to obtain the identity.
    with selection._lock:
        _require(not selection._spent and selection._pending is None)
    with broker._lock:
        _require(broker._prepared is None and broker._pending_review is None)
    _require(_bound_terminal(run, custody, identity, root) is binding)
    return binding, selection, identity, owner.owner.data["project"]


def _packet(result, service, run, deadline):
    binding, selection, identity, project = before = _sample(
        service, run, result._scope, deadline
    )
    scope = selection._scope
    context = _context(
        result._scope,
        result._case_sha256,
        service._browser,
        project,
        scope.manager_origin + "/studio",
        scope.native_origin,
    )
    body = _reading(
        binding.created.pty_id, binding.created.pty_pid, identity.native_pid
    )
    _require(_sample(service, run, result._scope, deadline) == before)
    return _FRAME + context + body


def publish(result, service, run, *, deadline):
    """Publish only from the installed callback after the reviewed Send slots."""
    from .foreground_controls import _ChildResult
    from .foreground_send_service import ForegroundSendService

    with _fixed_errors():
        _require(
            type(result) is _ChildResult
            and type(service) is ForegroundSendService
            and result._role == "primary"
            and result._terminal_enabled
            and not result._terminal_spent
            and not result._spent
            and service._ready
        )
        result._terminal_spent = True
        result._owned()
        result._current()
        # Deliberately neither close nor half-close: the original OSR1 result
        # still owns strict EOF and exact exit collection after shutdown.
        packet = _packet(result, service, run, min(result._deadline, deadline))
        _require(result._sock.send(packet) == len(packet))
        result._current()


class PreparedIdentity:
    """Opaque at call sites; only the authenticated parent may enroll one."""

    __slots__ = ("__weakref__",)


@dataclass(frozen=True, repr=False)
class _Loan:
    plan: object
    held: HeldSendChild
    actor: foreground_clicks.ForegroundClicks
    broker: xorg_click_broker.ActorActionBroker
    witness: terminal_window._TerminalWindow
    context: bytes
    reading: tuple[str, int, int]
    deadline: float

    def check(self, workspace, project, deadline, *, phase):
        with _fixed_errors():
            _require(
                self.held is self.plan.held
                and self.plan._terminal_received
                and self.broker is self.actor._channel
                and monotonic() < deadline <= self.deadline
                and _parent_context(
                    self.plan,
                    self.witness,
                    self.actor,
                    workspace,
                    project,
                    deadline,
                    phase=phase,
                )
                == self.context
            )


def _parent_context(
    plan, witness, clicks, workspace, project, deadline, *, phase="original"
):
    from .foreground_controls import ParentForegroundControls

    _require(type(plan) is ParentForegroundControls)
    held = plan.held
    _require(
        plan._role == "primary"
        and plan._terminal_enabled
        and plan._terminal_spent
        and plan._spent
        and not plan._result_spent
        and type(held) is HeldSendChild
        and type(clicks) is foreground_clicks.ForegroundClicks
        and type(broker := clicks._channel) is xorg_click_broker.ActorActionBroker
        and not broker._closed
        and not broker._busy
        and broker._case.name == plan._browser
        and clicks._browser._browser == plan._browser
        and type(witness) is terminal_window._TerminalWindow
        and witness._phase == phase
        and witness._browser is clicks._browser
        and witness._tab is clicks._tab
        and clicks._foreground._controls is plan
        and clicks._foreground.process is held._process
        and plan._result_loan.fileno() < 0
        and monotonic() < deadline <= min(plan._expires / 10**9, witness._deadline)
        and release._digest(workspace) == plan._scope.workspace_sha256
        and release._digest(clicks._root) == plan._scope.root_sha256
        and witness._original is not None
        and witness._tab._url == witness._binding._url
        and ax._original_session_url(
            witness._binding._url, clicks._origin, clicks._root
        )
        == witness._original
    )
    plan._owned()
    broker._owned()
    witness._current()
    held._live()
    return _context(
        plan._scope,
        plan._case_sha256,
        plan._browser,
        project,
        witness._binding._url,
        clicks._origin,
    )


def take(plan, witness, clicks, workspace, project, deadline):
    """Authenticate the exact direct child on the already loaned socket."""
    _require(type(deadline) in (int, float))
    expires = min(deadline, plan._expires / 10**9)
    deadline = min(expires, monotonic() + 10)

    def current():
        _require(monotonic() < deadline)
        _require(
            _parent_context(plan, witness, clicks, workspace, project, expires)
            == context
        )

    context = _parent_context(plan, witness, clicks, workspace, project, expires)
    held = plan.held
    with witness._binding._observation(deadline=deadline) as observation:
        witness._check_root(observation)
    packet = release._read(plan._result, held._pid, current, deadline)
    reading = _decode(packet, context)
    # This foreground is still waiting for user actions. Neither an early
    # final result nor another live identity frame can be accepted here.
    _require(not _poll(plan._result, select.POLLIN))
    current()
    receipt = PreparedIdentity()
    _ISSUED[receipt] = _Loan(
        plan, held, clicks, clicks._channel, witness, context, reading, expires
    )
    return receipt


def consume(receipt, witness, clicks, held, workspace, project, deadline):
    """Spend only the exact process-local loan on the same traced broker path."""
    with _fixed_errors():
        loan = _ISSUED.pop(receipt, None) if type(receipt) is PreparedIdentity else None
        _require(
            loan is not None
            and loan.held is held
            and loan.actor is clicks
            and loan.witness is witness
        )
        loan.check(workspace, project, deadline, phase="original")
        return loan
