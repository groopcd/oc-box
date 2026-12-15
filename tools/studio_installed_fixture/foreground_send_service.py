"""Join the installed owner's Send, provider, and release evidence.

The admitted exercise supplies the separately reviewed scope, image, ELF
reviews, pinned provider bytes and effective-config observer. Bind ``service``
directly to the installed after-approval observation. Once that observation
closes, pass the same observation to ``finalize`` in the original child.
Neither entry point dispatches a gesture, refreshes Chat or submits a prompt.
"""

from contextlib import ExitStack
import os
from threading import current_thread, main_thread
from time import monotonic
from types import SimpleNamespace

from oc_box import web_studio_installed as installed
from oc_box.web_manager_document_reads import ReadGrant
from oc_box.web_studio_guest_owner import GuestOwnerIdentity

from . import foreground_controls
from . import provider_role_wire as wire
from . import send_coordination as send
from . import workspace_release_coordination as release
from .native_send_witness import NativeReceipt, PreparedSendWitness
from .provider_bootstrap import ProviderBootstrap, ProviderSources
from .provider_exec_fd import CheckedPreservedFD
from .provider_exec_qualification import PreservedFDQualification, ReviewedArtifacts
from .provider_receipts import ProviderReceipt, ProviderSequence


class ForegroundSendRefused(ValueError):
    """Fixed fixture failure category."""


def _require(ok):
    if not ok:
        raise ForegroundSendRefused("installed-foreground-send-unverified")


class ForegroundSendService:
    """One closed control plan, one foreground, and one qualification lifetime."""

    def __init__(
        self,
        controls,
        *,
        scope,
        root,
        browser,
        sources,
        artifacts,
        image_id,
        observe_profile,
        terminal_result=None,
        observe_deferred=None,
    ):
        _require(
            current_thread() is main_thread()
            and type(controls) is SimpleNamespace
            and vars(controls).keys()
            == {"role", "scope", "deadline", "sends", "release"}
            and type(role := controls.role) is str
            and role in foreground_controls._ROLES
            and type(browser) is str
            and (browser == "brave" or (browser == "firefox" and role == "primary"))
            and type(scope) is release.ReleaseScope
            and type(controls.scope) is release.ReleaseScope
            and controls.scope == scope
            and type(root) is str
            and root == wire.legacy.GUEST_SESSION
            and release._digest(root) == scope.root_sha256
            and type(sources) is ProviderSources
            and type(artifacts) is ReviewedArtifacts
            and release._sha(image_id)
            and callable(observe_profile)
            and (
                terminal_result is None
                or (
                    role == "primary"
                    and type(terminal_result) is foreground_controls._ChildResult
                    and terminal_result._scope is scope
                    and terminal_result._terminal_enabled is True
                )
            )
            and (
                observe_deferred is None
                or (role == "primary" and callable(observe_deferred))
            )
        )
        self._pid, self._parent = os.getpid(), os.getppid()
        self._controls, self._scope, self._root, self._browser = (
            controls,
            controls.scope,
            root,
            browser,
        )
        self._sources, self._artifacts, self._image_id, self._observe_profile = (
            sources,
            artifacts,
            image_id,
            observe_profile,
        )
        self._role, self._control_deadline = role, controls.deadline
        self._terminal_result = terminal_result
        self._observe_deferred = observe_deferred
        self._release = controls.release
        self._roles = foreground_controls._ROLES[role][1]
        _require(type(controls.sends) is dict and tuple(controls.sends) == self._roles)
        self._attempts = tuple(controls.sends.values())
        self._stack = ExitStack()
        self._repeat_pins = ExitStack()
        self._repeat_history = self.repeat_proof = None
        self._binding = self._retained = self._observation = self._grant = None
        self._witness = self._providers = self._stock = self._until = None
        self._qualification = self._checked = self._bootstrap = None
        self._native = []
        self._failed = self._ready = self._finalized = self._closed = False
        self._terminal_published = False
        self._release_deadline = self._control_deadline
        self._check_controls()

    def _owned(self):
        _require(
            current_thread() is main_thread()
            and os.getpid() == self._pid
            and os.getppid() == self._parent
        )

    def _check_controls(self):
        controls, receiver = self._controls, self._release
        primary = self._role == "primary"
        _require(
            vars(controls).keys() == {"role", "scope", "deadline", "sends", "release"}
            and controls.role == self._role
            and controls.scope is self._scope
            and type(controls.deadline) in (float, int)
            and controls.deadline == self._control_deadline
            and monotonic() < controls.deadline <= monotonic() + 600
            and controls.release is receiver
            and type(receiver)
            is (release.PrimaryReleaseChild if primary else release.RepeatReleaseChild)
            and receiver._scope is self._scope
            and receiver._deadline == self._release_deadline
            and receiver._pid == self._pid
            and receiver._parent == self._parent
            and receiver._spent is (not primary and self._witness is not None)
            and (receiver._sock.fileno() < 0) is receiver._spent
            and type(controls.sends) is dict
            and tuple(controls.sends) == self._roles
        )
        live_fds = {receiver._sock.fileno()} if not receiver._spent else set()
        for index, (role, attempt) in enumerate(
            zip(self._roles, self._attempts, strict=True)
        ):
            _require(
                type(attempt) is send.ChildSendAttempt
                and controls.sends[role] is attempt
                and attempt._role == role
                and attempt._pid == self._pid
                and attempt._parent == self._parent
                and attempt._spent is (index < len(self._native))
            )
            fd = attempt._wire.sock.fileno()
            if not attempt._spent:
                _require(fd >= 3 and fd not in live_fds)
                live_fds.add(fd)
                attempt._parent_live(self._control_deadline)
            else:
                _require(fd < 0)
        if not (receiver._spent and self._ready):
            receiver._current()

    def _live(self, run, deadline):
        # This fixed binding check also checks the actual selected Chat/root.
        binding = release._repeat_binding(run, self._root, self._scope)
        owner, _, _, state, _, _, _, identity = binding
        retained = owner.owner._retained_studio
        _require(
            type(identity) is GuestOwnerIdentity
            and owner.owner.data["id"] == identity.workspace_id
            and type(retained) is installed.retained._RetainedStudio
            and retained._release is None
            and retained._original_resident_launch() is run
        )
        observation = getattr(retained, "_installed_observation", None)
        reads = state._reads
        grant = reads._grant
        _require(
            type(observation) is installed._InstalledObservation
            and observation._launch is run
            and observation._service == self.service
            and observation._root == self._root
            and observation._path == owner.owner.path
            and observation._complete is False
            and observation._current()
            and type(grant) is ReadGrant
            and grant.scope.service is identity
            and reads._grant_is_current(grant)
            and monotonic() < deadline <= min(grant.expires_at, observation._deadline)
        )
        if self._binding is None:
            self._binding, self._retained, self._observation, self._grant = (
                binding,
                retained,
                observation,
                grant,
            )
        else:
            _require(
                release._same_binding(self._binding, binding)
                and self._retained is retained
                and self._observation is observation
                and self._grant is grant
            )

    def _prepare_witness(self, run, deadline):
        if self._role == "repeat":
            # Narrow the one-use receive to the installed wait budget. This
            # does not renew or change the independently loaned parent plan.
            self._release_deadline = min(deadline, self._release_deadline)
            self._release._deadline = self._release_deadline
            received = self._release.receive(run, self._root)
            witness = PreparedSendWitness(run, self._root, repeat_release=received)
            _require(witness._repeat_release.child is self._release)
            from .repeat_owner_history import RepeatOwnerHistory

            self._repeat_history = RepeatOwnerHistory(
                self._repeat_pins, witness, deadline=deadline
            )
        else:
            original = wire.profile("primary_original_open_code")
            witness = PreparedSendWitness(
                run,
                self._root,
                chat=(wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT),
                original=(original.transcript[-1][1], original.reply),
            )
        self._witness = witness
        self._providers = ProviderSequence(
            witness,
            browser=self._browser,
            admission_sha256=self._scope.admission_sha256,
        )

    def _phase_ready(self, run):
        witness = self._witness
        if not self._native:
            with run.state._lock:
                _require(
                    run.transport._native_turn is None
                    and run.transport._native_turn_verified is False
                )
            if self._role == "primary":
                self._stock = witness._stock_binding()
                if getattr(run, "_settings", False):
                    with run.state._lock:
                        stock_ready = (
                            self._stock is not None and run.state._session_ready
                        )
                    if not stock_ready:
                        return False
            return True
        # Do not refresh on the browser's behalf. Only Studio's verified
        # transcript read can clear the first Chat turn for the stock lane.
        if self._stock is None:
            self._stock = witness._stock_binding()
            if self._stock is None:
                return False
        else:
            _require(witness._stock_binding(self._stock) is not None)
        return (
            witness._stock_binding(self._stock, quiet=True, before_gesture=True)
            is not None
        )

    def _phase(self, run, deadline):
        index = len(self._native)
        role, attempt = self._roles[index], self._attempts[index]
        protected = bool(getattr(run.owner.custody, "_protected", False))
        if not protected and self._qualification is None:
            qualification = self._qualification = PreservedFDQualification(
                run,
                self._artifacts,
                image_id=self._image_id,
                observe_profile=self._observe_profile,
            )
            self._checked = self._stack.enter_context(
                qualification.open(deadline=deadline)
            )
            _require(
                type(self._checked) is CheckedPreservedFD
                and self._checked.owner is self._binding[-1]
                and self._checked.engine_pin is run.owner._producer._engine
                and qualification.cleanup_confirmed is True
            )
        slot = self._providers.reserve(role)
        opened = self._bootstrap = ProviderBootstrap(
            slot,
            sources=self._sources,
            image_id=self._image_id,
            deadline=deadline,
            observe_profile=self._observe_profile,
            preserved_fd=None if protected else self._checked,
        )
        with opened.open():
            if role == "primary_original_open_code":
                _require(
                    self._witness._stock_binding(
                        self._stock, quiet=True, before_gesture=True
                    )
                    is not None
                )
            native = attempt.observe(self._witness, deadline=deadline)
            _require(
                type(native) is NativeReceipt
                and native.role == role
                and self._witness._receipts[role][0] is native
            )
            provider = opened.finish()
            _require(
                type(provider) is ProviderReceipt
                and provider.role == role
                and release._sha(provider.digest)
                and slot._native is native
            )
        _require(
            opened.cleanup_confirmed is True
            and self._providers._pending is None
            and not self._providers._failed
            and self._providers._receipts[index] is provider
        )
        if role == "primary_original_open_code":
            _require(self._witness._stock_binding(self._stock) is not None)
        self._native.append(native)

    def service(self, run, *, deadline):
        """One phase per installed wait; False means a later wait is required."""
        self._owned()
        _require(
            not (
                self._failed
                or (self._ready and not self._terminal_published)
                or self._closed
            )
        )
        try:
            send._deadline(deadline)
            until = min(deadline, self._control_deadline)
            self._check_controls()
            self._live(run, until)
            if self._terminal_published:
                if run.state.coordinator._workers._pending_terminal is None:
                    return False
                self._terminal_published = False
                _require(self.cleanup_confirmed and monotonic() < until)
                self._observe_deferred(self._witness, run, deadline=until)
                return True
            with run.state._lock:
                if not run.state._chat_reads_current():
                    # The browser has not redeemed the approved-panels reply.
                    _require(self._witness is None)
                    return False
            if self._witness is None:
                self._prepare_witness(run, until)
            if not self._phase_ready(run):
                return False
            self._until = until
            self._phase(run, until)
            self._live(run, until)
            self._check_controls()
            if len(self._native) != len(self._roles):
                return False
            if self._repeat_history is not None:
                self._repeat_history.capture_live(deadline=until)
            self._stack.close()
            self._ready = True
            if self._terminal_result is not None:
                from . import prepared_terminal_identity

                _require(self.cleanup_confirmed and monotonic() < until)
                prepared_terminal_identity.publish(
                    self._terminal_result, self, run, deadline=until
                )
                if self._observe_deferred is not None:
                    self._terminal_published = True
                    return False
            if self._observe_deferred is not None:
                _require(self.cleanup_confirmed and monotonic() < until)
                self._observe_deferred(self._witness, run, deadline=until)
            return True
        except BaseException as error:
            self._failed = True
            try:
                self._stack.close()
            except Exception:
                pass  # The helper's cleanup evidence remains independently required.
            if isinstance(error, Exception):
                raise ForegroundSendRefused(
                    "installed-foreground-send-unverified"
                ) from None
            raise

    @property
    def cleanup_confirmed(self):
        """Keep the original helper objects available on uncertain cleanup."""
        qualification, bootstrap = self._qualification, self._bootstrap
        return (qualification is None or qualification.cleanup_confirmed is True) and (
            bootstrap is None
            or not bootstrap._started
            or bootstrap.cleanup_confirmed is True
        )

    def finalize(self, observation):
        """Finalize only the matched installed Result; publish Brave primary once."""
        self._owned()
        _require(not self._finalized)
        self._finalized = True
        try:
            _require(
                self._ready
                and not (self._failed or self._closed)
                and self.cleanup_confirmed
                and observation is self._observation
                and observation._complete is True
                and observation._service is None
                and observation._current()
            )
            self._check_controls()
            result, witness, series = observation.result, self._witness, self._providers
            run, retained = witness._run, self._retained
            _require(
                type(result) is installed.Result
                and result.launch is observation._launch is run
                and run.outcome is result.browser is installed.browser.Outcome.CLOSED
                and result.step is installed.Step.WORKSPACE_COMPLETE
                and result.exit_code == 0
                and type(result.release) is installed.retained.Release
                and result.release is retained._release
                and result.release.verdict is installed.DrainReview.VERIFIED
                and result.release.detail == "released"
                and retained._resident_launch is run
                and retained.owner is run.owner.owner
                and retained.owner._retained_studio is None
                and type(result.history) is installed.WorkspaceHistoryReceipt
                and result.history is run.owner.custody._workspace_receipt
                and result.history.source is run._history
                and type(result.history.source) is installed.CheckedHistory
                and result.history.source.identity is self._binding[-1]
                and not (witness._failed or series._failed or series._pending)
            )
            evidence = {}
            for native, provider in zip(self._native, series._receipts, strict=True):
                current, cancelled, _ = witness._receipts[native.role]
                _require(
                    native is current
                    and native.role == provider.role
                    and not cancelled.is_set()
                )
                entry = native.report_fields()
                entry.update(provider.report_fields())
                entry["checks"]["provider_receipt_and_exact_reap"] = True
                evidence[native.role] = entry
            if self._role == "primary":
                if self._browser == "brave":
                    self._release.publish(witness, result, providers=series)
                else:
                    _require(witness._primary_complete())
                    witness._require_workspace_release(result)
            else:
                self.repeat_proof = self._repeat_history.finalized(
                    result, retained, deadline=self._control_deadline
                )
            return evidence
        except Exception:
            raise ForegroundSendRefused(
                "installed-foreground-send-unverified"
            ) from None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        _require(current_thread() is main_thread() and os.getpid() == self._pid)
        self._closed = True
        try:
            self._stack.close()
        finally:
            self._repeat_pins.close()
