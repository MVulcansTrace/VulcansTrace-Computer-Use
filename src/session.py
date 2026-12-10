"""Persistent JSONL desktop session for interactive AI operators.

The ordinary CLI commands create a backend, perform one operation, and exit.
``DesktopSession`` keeps that backend alive so process/window identity, backend
caches, recent actions, and the latest target map survive across turns.

The class is composed of mixins: ``session_observe`` (observe/status/wait),
``session_act`` (act/type/recover), ``session_scenarios`` (manifests/scenarios/
checkpoints), and ``session_campaign`` (feature graph/crawl/campaigns). Shared
helpers live in ``session_common``. This module keeps the core: construction,
attach, protocol dispatch (``process``/``serve``), the event stream lifecycle,
the command journal, and window reconciliation.
"""

from __future__ import annotations
import base64
import binascii
import collections
import copy
import hashlib
import importlib.metadata
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Mapping, NoReturn, Optional, TextIO, Tuple
from . import selector_memory
from .events import SemanticEventJournal
from .safety.approvals import ApprovalStore, classify_with_operator_approval, risk_blocked
from .safety.operator_policy import OperatorPolicy
from .scene import _read_from_another_window
from .script.executor import Executor
from .script.schema import ScriptError
from .session_common import (
    _CURRENT_WINDOW_UNAVAILABLE,
    _HISTORY_CAP,
    _PAIRED_FRAME_NOTICE,
    _SCENES_KEPT,
    _current_window_ownership_gap,
    _ownership_target_refusal_next,
    _ownership_unproven,
    _pointer_limitation,
    _published_shortcuts,
    _save_chooser_next,
    _scene_pid,
    ProtocolError,
    _SessionTraceLogger,
    _proposal_public,
)
from .session_observe import SessionObserveMixin
from .session_ledger import TaskLedger
from .session_act import SessionActMixin
from .session_dispatch import (
    CORE_COMMAND_SPECS,
    NONPUBLIC_SESSION_COMMAND_SPECS,
    PUBLIC_SESSION_COMMAND_SPECS,
    advertised_command_names,
    command_names,
    command_spec_map,
    dispatch_registered_command,
)
from .session_perform import SessionPerformMixin
from .session_exact_binding import (
    ExactBindingRefused, SessionExactBindingMixin, pending_close_recipient, pending_close_refusal,
)
from .session_authority import SessionAuthorityMixin, sink_refusal_envelope
from .backends import MirrorWindowRefused
from .platform.authority import ProtectedSelectionResource
from .platform.contracts import AccessibilityInventoryError, AuthorityRefusedError
from .platform.dispatch_scope import (
    UNKNOWN,
    YES,
    current_scope,
    in_dispatch_scope,
    publishes_dispatch_verdict,
)
from .platform.topology_guard import TopologyGuard
from .runjournal import RunJournalWriter

# Clipboard metadata refreshes go through the X11 owner and can block for
# seconds on large selections or a hung owner; cap the rate, cursor stays
# per-call.
_CLIPBOARD_TTL_SECONDS = 2.0
# Cursor reads are their own xdotool exec per call; cap them like clipboard
# reads. The input_state receipt reports the last known cursor position.
_CURSOR_TTL_SECONDS = 1.0
# Force-refresh cadence for the display-topology probe; bounds how long a
# hotplug or scale change can stay undetected between forced probes.
_TOPOLOGY_PROBE_TTL_SECONDS = 2.0


def _read_json_object(path: Path) -> Dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} does not contain a JSON object")
    return value


def _python_distribution_record(
    module_paths: Mapping[str, Path],
    module_sha256: Mapping[str, Optional[str]],
    *,
    distribution_loader: Callable[[str], Any] = importlib.metadata.distribution,
) -> Dict[str, Any]:
    """Verify imported modules against the installed wheel's RECORD."""

    errors: List[str] = []
    try:
        distribution = distribution_loader("vulcanstrace-computer-use")
    except importlib.metadata.PackageNotFoundError:
        return {
            "installed": False,
            "verified": False,
            "package": None,
            "version": None,
            "verification": "python_distribution_record",
            "errors": ["installed Python distribution metadata is absent"],
        }
    files = {str(item): item for item in (distribution.files or ())}
    for name, path in module_paths.items():
        item = files.get(name)
        if item is None:
            errors.append(f"distribution RECORD lacks {name}")
            continue
        located = Path(distribution.locate_file(item)).resolve()
        if located != path.resolve():
            errors.append(f"distribution path mismatch for {name}")
            continue
        record_hash = item.hash
        if record_hash is None or record_hash.mode != "sha256":
            errors.append(f"distribution RECORD lacks SHA-256 for {name}")
            continue
        padding = "=" * (-len(record_hash.value) % 4)
        try:
            expected = base64.b64decode(
                (record_hash.value + padding).encode("ascii"),
                altchars=b"-_",
                validate=True,
            ).hex()
        except (UnicodeEncodeError, ValueError, binascii.Error):
            errors.append(f"distribution RECORD has malformed SHA-256 for {name}")
            continue
        if module_sha256.get(name) != expected:
            errors.append(f"distribution RECORD digest mismatch for {name}")
    return {
        "installed": True,
        "verified": not errors,
        "package": distribution.metadata.get("Name"),
        "version": distribution.version,
        "verification": "python_distribution_record",
        "errors": errors,
    }


class DesktopSession(
    SessionObserveMixin,
    SessionActMixin,
    SessionPerformMixin,
    SessionExactBindingMixin,
    SessionAuthorityMixin,
):
    """Maintain one desktop backend across a stream of JSONL requests."""

    PROTOCOL_VERSION: int = 11
    # Oldest client protocol this server can still serve correctly. Bump to
    # the current PROTOCOL_VERSION whenever a breaking change makes older
    # clients unsafe.
    MIN_CLIENT_PROTOCOL = 1
    VERBOSITY_LEVELS = ("compact", "full")
    CORE_COMMAND_SPECS = CORE_COMMAND_SPECS
    PUBLIC_COMMAND_SPECS = PUBLIC_SESSION_COMMAND_SPECS
    NONPUBLIC_COMMAND_SPECS = NONPUBLIC_SESSION_COMMAND_SPECS
    COMMAND_SPECS = PUBLIC_COMMAND_SPECS + NONPUBLIC_COMMAND_SPECS
    COMMAND_SPEC_BY_NAME = command_spec_map(COMMAND_SPECS)
    CORE_COMMANDS = command_names(CORE_COMMAND_SPECS)
    COMMANDS = command_names(PUBLIC_COMMAND_SPECS)

    def __init__(
        self,
        backend: Any,
        output: str | Path,
        *,
        settle: float = 1.0,
        min_ocr_confidence: float = 0.5,
        annotate: bool = True,
        verbosity: str = "compact",
        selector_memory: Optional[str | Path] = None,
        protected_selection: Optional[ProtectedSelectionResource] = None,
        risk_policy: Optional[OperatorPolicy] = None,
    ) -> None:
        if protected_selection is not None:
            # Trusted initialization: the session's own host,
            # never a request, governs it with the designation of one selection
            # container - first, so an unsupported one leaves no session state
            # behind. The designation restricts and grants nothing. Its
            # consumers are admission (process delegation) and
            # the Windows primitive guard (selection mediation); it
            # claims no containment of application-owned behaviour.
            self._establish_protected_selection(protected_selection)
        from .platform.factory import ensure_backend_services

        self.output = Path(output).expanduser().resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self._platform = ensure_backend_services(backend)
        self.backend = self._platform.backend
        # A DEFAULT only, for callers that reach the backend outside
        # `process`. The binding that decides where an artifact lands is
        # the per-request claim in `process`: a shared client cannot be
        # owned by one session.
        a11y_client = getattr(self._platform, "a11y_client", None)
        if a11y_client is not None and hasattr(a11y_client, "set_focus_journal"):
            a11y_client.set_focus_journal(
                str(self.output / "focus-journal.jsonl"))
        self.settle = max(0.0, float(settle))
        self.min_ocr_confidence = float(min_ocr_confidence)
        self.annotate = annotate
        if verbosity not in self.VERBOSITY_LEVELS:
            raise ValueError(f"unknown verbosity {verbosity!r}; expected one of {', '.join(self.VERBOSITY_LEVELS)}")
        self.verbosity = verbosity
        self.selector_memory = Path(selector_memory).expanduser() if selector_memory else None
        self._selectors: Optional[Dict[str, Any]] = None
        self._selector_app_key: Optional[str] = None
        self._selector_title: Optional[str] = None
        # A failed selector-store write of the current request, carried by
        # its reply as a warning (`_process_journaled`).
        self._selector_save_warning: Optional[str] = None

        self.trace_path = self.output / "session.jsonl"
        self.logger = _SessionTraceLogger(str(self.trace_path))
        self._runjournal = RunJournalWriter(
            self.output / "runjournal.jsonl",
            protocol_version=self.PROTOCOL_VERSION,
        )
        self.executor = Executor(
            {"actions": [], "failure_dir": str(self.output / "failures")},
            self.logger,
        )
        self.executor._backend = self.backend
        from .safety import ActionRiskClassifier, EnvironmentalSensors

        # ``risk_policy`` is the operator's, loaded where the session was
        # started; no request reaches it.
        self._risk_classifier = ActionRiskClassifier(operator_policy=risk_policy)
        # What an operator approves or has approved for this output
        # directory. Nothing is written until an action is refused.
        self._approval_store = ApprovalStore(self.output / "approvals")
        self._environmental_sensors = EnvironmentalSensors()

        # The caller's declared goal and tool-proven progress. Silent until
        # a `goal` command arms it, so sessions that never declare one pay
        # no response bytes.
        self.ledger = TaskLedger()
        self.action_count = 0
        # Wall-clock start of the latest executor action. Filesystem export
        # waits use it as their default freshness boundary so a fast export
        # completed before wait_for is armed still correlates to its trigger.
        self._last_action_started_at: Optional[float] = None
        self.observation_count = 0
        self.latest_observation: Optional[Path] = None
        # Set only after this process successfully writes latest.json. The
        # output directory may be reused across processes, so path existence
        # or a repeated 0000_observe name is not sufficient provenance.
        self._latest_state_marker: Optional[Dict[str, Any]] = None
        self._scene: Optional[Dict[str, Any]] = None
        # The scenes this one replaced, oldest first, each beside the event
        # revision it stood for (see the ``scene`` property).
        self._superseded_scenes: Deque[Tuple[int, Dict[str, Any]]] = collections.deque(
            maxlen=_SCENES_KEPT
        )
        # The scene as it stood before the last action that was dispatched,
        # and when the scene held now was read: what a ``wait_delta`` judges
        # a change from where the application sends no events.
        self._scene_before_last_action: Optional[Dict[str, Any]] = None
        self._scene_read_at = 0.0
        # Retained full-walk baseline for event-addressed subtree resyncs.
        # This must exist even when the first observation has no controls or
        # the host cannot provide a display model.
        self._last_controls: List[Dict[str, Any]] = []
        # Observe-side window inventory TTL cache (idle observes pay
        # ~19ms for a fresh list_windows; mutations invalidate explicitly).
        self._windows_inventory_cache: Optional[List[Dict[str, Any]]] = None
        self._windows_inventory_ts: float = 0.0
        self._windows_inventory_mutation_depth: int = 0
        self._windows_inventory_locked: bool = False
        self._clipboard_state_at = 0.0
        self._cursor_state_at = 0.0
        self._topology_probe_at: Optional[float] = None
        self._previous_targets: Dict[str, Dict[str, Any]] = {}
        # id -> digest of the compact record the agent has already been sent.
        # A scene delta can mark a hundred targets changed while the bounded
        # projection spends every slot on the same static window controls.
        self._emitted_compact_targets: Dict[str, str] = {}
        # The pointer limitations an attach has stated this session
        # (``attach_pointer_notice``); each is a fact of the display or of
        # the binding's kind, so it is said once.
        self._pointer_notices_sent: set = set()
        # pid -> {menu item name, casefolded: keystroke}: the shortcuts each
        # application's menu items published in an observation. A dialog
        # scoped scene no longer lists its editor's menus, and the hints
        # name the application's own keys (``_application_shortcuts``).
        self._shortcuts_by_pid: Dict[int, Dict[str, str]] = {}
        self.known_windows: Dict[str, Dict[str, Any]] = {}
        # window id -> the surface synchronization followed it from (a dialog
        # the attached window owns): the way back once it closes, when the
        # dialog itself can no longer be read. Private: ``known_windows`` rows
        # are published by ``status``.
        self._followed_from: Dict[str, str] = {}
        self._history: List[Dict[str, Any]] = []
        self.cursor_state: Optional[Dict[str, Any]] = None
        self.clipboard_state: Optional[Dict[str, Any]] = None
        self._clipboard_state_at = 0.0
        self.visuals: List[str] = []
        self.event_journal = SemanticEventJournal(path=self.output / "events.jsonl")
        self._event_watcher = None
        self._event_start_attempted = False
        self._last_watcher_error: Optional[str] = None
        self._event_stream_epoch = 0
        self._event_stream_binding: Optional[Dict[str, Any]] = None
        self._event_callbacks_ignored = 0
        self._a11y_client = self._platform.a11y_client
        self._a11y_generation = self._a11y_client.generation if self._a11y_client is not None else 0
        self._scene_revision = 0
        self._navigation_scene_generation = 0
        self._navigation_provider_status: Dict[str, Any] = {}
        # An applied input can change the UI even when the toolkit emits no
        # native accessibility event. Track that uncertainty separately from
        # the event revision so later query resolution cannot trust a silently
        # stale scene.
        self._mutation_scene_dirty = False
        # Stale-topology detection. ``observe`` updates the guard with the
        # current DisplayModel; coordinate-based actions refuse to dispatch
        # against a sensed generation older than the guard's current one.
        # Semantic actions (name+role) bypass the guard because they re-resolve
        # via AT-SPI regardless of the display topology.
        self._topology_guard = TopologyGuard()
        self._last_topology_generation: Optional[int] = None
        # Frame hash of the latest full observation's proposal
        # pass; proposal-driven actions are gated against it (stale_frame).
        self._last_frame_sha256: Optional[str] = None
        self._last_capture_authority: Optional[Dict[str, Any]] = None
        # Retained popup-selection authority for the latest receipt-scoped
        # popup capture. Single slot: arming a new capture or closing the
        # session disposes the previous authority and invalidates its
        # capture_id token. An `attach` disposes it only when the attach
        # replaced the binding or caused (or may have caused) an external
        # desktop side effect - see `_settle_popup_authority_after_attach`.
        self._popup_selection: Optional[Dict[str, Any]] = None
        self._last_ocr_error: Optional[str] = None
        self._coordinate_action_expectation: Optional[Dict[str, Any]] = None
        authority_setter = getattr(self.backend, "set_coordinate_authority_validator", None)
        if callable(authority_setter):
            authority_setter(self._authorize_windows_coordinate_dispatch)
        #: True from the moment :meth:`close` commits to shutting down: no
        #: command runs afterwards (:meth:`process` refuses first).
        self.closed = False
        #: True once every owned resource has been released. Between the
        #: two, a teardown was stopped part-way (an interruption, a failing
        #: step) and the next :meth:`close` finishes it.
        self._close_finished = False

    def launch(
        self,
        *,
        exe: str,
        arguments: Optional[List[str]] = None,
        wait: float = 0.0,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Launch one Windows process tree without attaching or activating it."""
        if not isinstance(exe, str) or not exe.strip():
            raise ValueError("launch requires a non-empty executable path")
        if arguments is None:
            launch_arguments: List[str] = []
        elif isinstance(arguments, list) and all(isinstance(value, str) for value in arguments):
            launch_arguments = list(arguments)
        else:
            raise ValueError("launch arguments must be an array of strings")
        if getattr(self.backend, "_window", None) is not None:
            return {
                "status": "failed",
                "launched": False,
                "error": ("close or detach the current window before starting a new owned launch"),
            }
        resource_gate = self._environmental_sensors.check_execution_gate()
        if not resource_gate.get("allow", False):
            return {
                "status": "resource_policy_blocked",
                "launched": False,
                "error": (f"Resource policy blocked: {resource_gate.get('reason')}"),
                "resource_gate": resource_gate,
            }
        action = {
            "type": "launch",
            "exe": exe,
            "args": launch_arguments,
            "wait": float(wait),
        }
        if approval_token is not None:
            action["approval_token"] = approval_token
        verdict, approval_request = classify_with_operator_approval(
            self._risk_classifier,
            self._approval_store,
            action,
            approval_token=approval_token,
        )
        if not verdict.allowed:
            return risk_blocked({
                "status": "risk_policy_blocked",
                "launched": False,
                "error": f"Risk policy blocked: {verdict.reason}",
                "verdict": verdict.to_dict(),
            }, approval_request)
        launch_owned = getattr(self.backend, "launch_owned", None)
        if not callable(launch_owned):
            return {
                "status": "unsupported",
                "launched": False,
                "error": "this backend has no managed no-activation launch path",
            }
        self._windows_inventory_ts = 0.0
        receipt_raw = launch_owned(
            exe,
            arguments=launch_arguments,
            wait=max(0.0, float(wait)),
        )
        if not isinstance(receipt_raw, dict):
            raise RuntimeError("managed launch returned no provenance receipt")
        receipt: Dict[str, Any] = receipt_raw
        setattr(self.backend, "_agent_pid", None)
        return {
            "status": "launched",
            "launched": True,
            "attached": False,
            "pid": receipt.get("root_pid"),
            "launch": receipt,
            "next": {
                "command": "windows",
                "reason": (
                    "Discover the exact launch-owned HWND, then attach with its "
                    "returned attach object unchanged, beside your own explicit mode."
                ),
            },
        }

    # Direct callers bypass `process()`, which is where the public surface's
    # single publication point lives. These three commands can invoke real
    # primitives, so they publish at their own return boundary too; the
    # scope is join-or-create, so a `process()`-driven call is unchanged.
    @in_dispatch_scope
    @publishes_dispatch_verdict
    def close_launch(
        self,
        *,
        timeout: float = 5.0,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Close only the current VTCU-owned Windows process tree."""
        if not self._retire_event_stream():
            return {
                "status": "failed",
                "error": "native watcher remained active; owned launch not closed",
            }
        close_owned = getattr(self.backend, "close_owned_launch", None)
        if not callable(close_owned):
            return {
                "status": "unsupported",
                "error": "this backend has no managed launch lifecycle",
            }
        self._windows_inventory_ts = 0.0
        receipt = close_owned(
            timeout=max(0.0, float(timeout)),
            force=bool(force),
        )
        if not isinstance(receipt, dict):
            raise RuntimeError("managed launch cleanup returned no receipt")
        return receipt

    def runtime_provenance(self) -> Dict[str, Any]:
        """Describe the exact checkout or installed package serving this session."""
        app_root = Path(__file__).resolve().parents[1]
        install_receipt = app_root.parent / "install-receipt.json"
        module_paths = {
            "src/session.py": Path(__file__).resolve(),
            "src/backends/win/activation.py": (app_root / "src" / "backends" / "win" / "activation.py"),
            "src/sdk/navigation_brief.py": (app_root / "src" / "sdk" / "navigation_brief.py"),
            "src/sdk/navigation_target.py": (app_root / "src" / "sdk" / "navigation_target.py"),
            "src/sdk/deep_find.py": (app_root / "src" / "sdk" / "deep_find.py"),
            "src/sdk/navigation_route.py": (app_root / "src" / "sdk" / "navigation_route.py"),
            "src/mcp_target_refs.py": app_root / "src" / "mcp_target_refs.py",
        }
        module_sha256 = {
            name: (hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
            for name, path in module_paths.items()
        }
        if not install_receipt.is_file():
            if (app_root / "pyproject.toml").is_file():
                return {
                    "installed": False,
                    "verified": False,
                    "app_root": str(app_root),
                    "protocol": self.PROTOCOL_VERSION,
                    "module_sha256": module_sha256,
                    "reason": "session is running from a source checkout",
                }
            installed_python_module_paths = {
                **module_paths,
                "src/__main__.py": app_root / "src" / "__main__.py",
                "src/cli.py": app_root / "src" / "cli.py",
                "src/mcp_agent_results.py": app_root / "src" / "mcp_agent_results.py",
                "src/mcp_server.py": app_root / "src" / "mcp_server.py",
                "src/mcp_surface.py": app_root / "src" / "mcp_surface.py",
            }
            installed_python_module_sha256 = {
                name: (hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
                for name, path in installed_python_module_paths.items()
            }
            return {
                **_python_distribution_record(
                    installed_python_module_paths,
                    installed_python_module_sha256,
                ),
                "app_root": str(app_root),
                "protocol": self.PROTOCOL_VERSION,
                "module_sha256": installed_python_module_sha256,
            }
        errors: List[str] = []
        try:
            receipt: Dict[str, Any] = _read_json_object(install_receipt)
        except Exception as exc:
            receipt = {}
            errors.append(f"install receipt unreadable: {type(exc).__name__}: {exc}")
        if not isinstance(receipt, dict):
            receipt = {}
            errors.append("install receipt is not an object")
        receipt_app_root = Path(str(receipt.get("app_root") or "")).resolve(strict=False)
        if receipt_app_root != app_root:
            errors.append("install receipt app_root does not match imported package")
        if receipt.get("package") != "vulcanstrace-windows-companion":
            errors.append("install receipt package identity mismatch")
        if receipt.get("protocol") != self.PROTOCOL_VERSION:
            errors.append("install receipt protocol does not match serving protocol")
        if not isinstance(receipt.get("manifest_sha256"), str):
            errors.append("install receipt lacks manifest_sha256")
        if any(value is None for value in module_sha256.values()):
            errors.append("required serving module is absent")
        return {
            "installed": True,
            "verified": not errors,
            "app_root": str(app_root),
            "install_receipt": str(install_receipt),
            "install_receipt_sha256": hashlib.sha256(install_receipt.read_bytes()).hexdigest(),
            "package": receipt.get("package"),
            "version": receipt.get("version"),
            "protocol": receipt.get("protocol"),
            "manifest_sha256": receipt.get("manifest_sha256"),
            "module_sha256": module_sha256,
            "errors": errors,
        }

    def applications(
        self,
        limit: int = 400,
        *,
        query: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Enumerate complete Windows activation authority, optionally filtered."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 400:
            raise ValueError("applications limit must be within 1..400")
        if query is not None and (not isinstance(query, str) or not query.strip()):
            raise ValueError("applications query must be a non-empty string")
        backend_apps = getattr(self.backend, "applications", None)
        if not callable(backend_apps):
            return {
                "status": "unsupported",
                "error": "applications command requires Windows backend",
                "applications": [],
                "count": 0,
                "truncated": False,
            }
        res = backend_apps(limit=400 if query is not None else limit)
        result = dict(res) if isinstance(res, dict) else {"status": "ok", "result": res}
        if query is None or result.get("status") == "unsupported":
            return result
        needle = query.strip().casefold()
        applications = result.get("applications")
        rows = applications if isinstance(applications, list) else []
        matches = [
            dict(item)
            for item in rows
            if isinstance(item, dict)
            and any(
                needle in str(item.get(field) or "").casefold()
                for field in (
                    "display_name",
                    "app_user_model_id",
                    "application_id",
                    "executable",
                )
            )
        ]
        associations = result.get("shell_associations")
        result.update(
            {
                "applications": matches[:limit],
                "shell_associations": [],
                "count": min(len(matches), limit),
                "query": query.strip(),
                "filtered": True,
                "match_count": len(matches),
                "total_count": len(rows),
                "response_truncated": len(matches) > limit,
                "shell_associations_omitted": (len(associations) if isinstance(associations, list) else 0),
            }
        )
        return result

    def activate(
        self,
        target: Any,
        *,
        wait: float = 5.0,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Activate an application by AUMID or document by shell_file (Windows only)."""
        resource_gate = self._environmental_sensors.check_execution_gate()
        if not resource_gate.get("allow", False):
            return {
                "status": "resource_policy_blocked",
                "activated": False,
                "error": (f"Resource policy blocked: {resource_gate.get('reason')}"),
                "resource_gate": resource_gate,
            }
        backend_normalize = getattr(self.backend, "normalize_activation_target", None)
        if not callable(backend_normalize):
            return {
                "status": "unsupported",
                "activated": False,
                "error": "this backend has no activation target normalizer",
            }
        try:
            normalized_target = backend_normalize(
                target,
                allowed_roots=(self.output,),
            )
        except (ValueError, RuntimeError) as exc:
            return {
                "status": "failed",
                "activated": False,
                "dispatched": False,
                "error": str(exc),
            }
        action = {
            "type": "activate",
            "target": normalized_target,
            "wait": float(wait),
        }
        if approval_token is not None:
            action["approval_token"] = approval_token
        verdict, approval_request = classify_with_operator_approval(
            self._risk_classifier,
            self._approval_store,
            action,
            approval_token=approval_token,
        )
        if not verdict.allowed:
            return risk_blocked({
                "status": "risk_policy_blocked",
                "activated": False,
                "error": f"Risk policy blocked: {verdict.reason}",
                "verdict": verdict.to_dict(),
            }, approval_request)
        backend_activate = getattr(self.backend, "activate_target", None) or getattr(self.backend, "activate", None)
        if not callable(backend_activate):
            return {
                "status": "unsupported",
                "activated": False,
                "error": "this backend has no activation provider",
            }
        self._windows_inventory_ts = 0.0
        try:
            result = backend_activate(
                normalized_target,
                wait=max(0.0, float(wait)),
                allowed_roots=(self.output,),
            )
            return dict(result) if isinstance(result, dict) else {"status": "ok", "result": result}
        except (ValueError, RuntimeError) as exc:
            return {
                "status": "failed",
                "activated": False,
                "error": str(exc),
            }

    def close_activation(
        self,
        *,
        activation_id: str,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Close activation-created top-level windows according to lifecycle authority."""
        backend_close_activation = getattr(self.backend, "close_activation", None)
        if not callable(backend_close_activation):
            return {
                "status": "unsupported",
                "error": "this backend has no activation lifecycle",
            }
        self._windows_inventory_ts = 0.0
        res = backend_close_activation(
            activation_id=activation_id,
            timeout=max(0.0, float(timeout)),
        )
        return dict(res) if isinstance(res, dict) else {"status": "ok", "result": res}

    @in_dispatch_scope
    @publishes_dispatch_verdict
    def attach(
        self,
        *,
        exe: Optional[str] = None,
        arguments: Optional[List[str]] = None,
        pid: Optional[int] = None,
        window_id: Optional[Any] = None,
        active: bool = False,
        title: Optional[str] = None,
        title_re: Optional[str] = None,
        automation_id: Optional[str] = None,
        atspi_root: Optional[int] = None,
        atspi_path: Optional[List[int]] = None,
        launch_wait: float = 3.0,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Attach, and settle the popup-selection authority by what happened.

        The authority survives an attach only when the binding it was
        captured against was not replaced AND the attach produced no
        external desktop side effect. `_attach_impl` records the facts - its
        dispatch-scope baseline, how far a launch got, whether a bind
        completed - and this wrapper alone applies the rule, on every exit:
        a return, a refusal, a raise and a cancellation. Pre-flight refusals
        record nothing, so they never touch the authority.

        Every retirement is named as `popup_authority_retired {retired,
        reason, message}`: on the result, or on the exception when the
        attach raises, which the typed client, the JSONL transport and the
        MCP boundary publish exactly as they publish `execution_evidence`.
        A retirement that nobody reports is the silent-voiding shape this
        field exists to end.

        The signature is spelled out rather than `**kwargs` so a mistyped
        argument still names `attach` in its `TypeError`.
        """
        refused = pending_close_refusal(self, "attach", {
            "window_id": window_id, "active": active, "exe": exe,
            "atspi_root": atspi_root, "atspi_path": atspi_path,
        })
        if refused is not None:
            return {**refused, "attached": False, "binding_preserved": True}
        self._attach_progress = None
        # One transaction for the whole selection: B's binding, epoch,
        # execution surface and watcher are provisional until the success
        # boundary - after the popup-authority settlement too, so a failure
        # there cannot leave B committed. When the public `attach` command
        # wraps this call (automatic observation, response journaling), those
        # outer levels must succeed as well.
        with self._attachment_transaction() as txn:
            try:
                result = self._attach_impl(
                    exe=exe,
                    arguments=arguments,
                    pid=pid,
                    window_id=window_id,
                    active=active,
                    title=title,
                    title_re=title_re,
                    automation_id=automation_id,
                    atspi_root=atspi_root,
                    atspi_path=atspi_path,
                    launch_wait=launch_wait,
                    approval_token=approval_token,
                )
            except BaseException as exc:
                report = self._settle_popup_authority_after_attach()
                if report is not None:
                    try:
                        object.__setattr__(exc, "popup_authority_retired", report)
                    except Exception:  # pragma: no cover - exotic exception types
                        pass
                raise
            report = self._settle_popup_authority_after_attach()
            # Emitted only when something was actually retired. Never a
            # `false` field: the payload diet has no slack for one.
            if report is not None and isinstance(result, dict):
                result["popup_authority_retired"] = report
            if isinstance(result, dict) and result.get("attached"):
                txn["committed"] = True
        if isinstance(result, dict) and not result.get("attached"):
            # A failed attach reports the binding it left in place: the one
            # the rollback restored, never B's provisional one.
            restored = self.exact_binding_state()
            if restored is not None:
                result["exact_binding"] = restored
            else:
                result.pop("exact_binding", None)
        return result

    def attach_target_route_notice(
        self, *, mode: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Warn at attach when this binding will refuse accessibility targets.

        On displays whose X server cannot attribute windows to processes in
        this pid namespace (WSLg's shared XWayland), a native
        ``attach {window_id}`` binds a window whose every later
        accessibility target is refused as ``window_ownership_ambiguous``.
        The attach itself can already know that, so it says so here - one
        sentence in ``limitations`` and a concrete ``next`` - instead of
        leaving the agent to rediscover it from a refused ``find``. The
        ``next`` is the paired attach built from the frame the tool's own
        observation lists (exactly one listed frame; otherwise the route
        named without values), and it is a suggestion the agent must act
        on explicitly: the tool never binds it. An exact frame binding has
        no gap and gets no notice.
        """
        ownership = _current_window_ownership_gap(self.backend)
        if ownership is None:
            return None
        return {
            "limitations": [
                {
                    "code": "window_ownership_ambiguous",
                    "reason": str(ownership.get("reason") or "ownership_unknown"),
                    # The consequence first, in the model's terms; why after.
                    "message": (
                        "find, type and click on this window's controls are "
                        "refused on this binding - take next first. Why: "
                        f"{_ownership_unproven(ownership)}; "
                        f"{_CURRENT_WINDOW_UNAVAILABLE}."
                    ),
                }
            ],
            "next": _ownership_target_refusal_next(
                self.backend, self.scene, mode=mode
            ),
        }

    def attach_pointer_notice(self) -> Optional[Dict[str, Any]]:
        """The binding's pointer limitation, on the first attach it applies to.

        Without it the agent learns from a refused click that this display
        does not deliver the pointer, or that a frame binding has no pointer
        or key route. The row (``_pointer_limitation``) names the attached
        window's controls the refusal will meet; a later attach meeting the
        same limitation does not repeat it.
        """
        row = _pointer_limitation(
            self.backend, self.scene, lists_shortcuts=bool(self._application_shortcuts())
        )
        if row is None or row["code"] in self._pointer_notices_sent:
            return None
        self._pointer_notices_sent.add(row["code"])
        return row

    @property
    def scene(self) -> Optional[Dict[str, Any]]:
        """The scene the session holds, standing at ``_scene_revision``."""
        return self._scene

    @scene.setter
    def scene(self, scene: Optional[Dict[str, Any]]) -> None:
        """Replace the scene, keeping the one it replaces for later waits.

        A ``wait_delta`` that names an earlier revision is judged against the
        scene that stood then (``_scene_since``). Every writer assigns the
        scene before it advances ``_scene_revision``, so the revision read
        here is still the replaced scene's; one scene is kept per revision,
        the last to stand at it. Clearing the scene, or replacing it with
        another window's, drops what was kept: none of it describes what the
        session now watches.
        """
        previous = self._scene
        self._scene = scene
        if previous is scene:
            return
        self._scene_read_at = time.monotonic()
        kept = self._superseded_scenes
        if (
            previous is None
            or scene is None
            or _read_from_another_window(previous, scene.get("coordinate_window"))
        ):
            kept.clear()
            self._scene_before_last_action = None
            return
        if kept and kept[-1][0] == self._scene_revision:
            kept.pop()
        kept.append((self._scene_revision, previous))

    def _remember_published_shortcuts(self, scene: Any) -> None:
        """Keep the shortcuts an observation's menu items published, per process."""
        published = _published_shortcuts(scene)
        pid = self._observed_pid(scene)
        if published and pid is not None:
            self._shortcuts_by_pid.setdefault(pid, {}).update(published)

    def _application_shortcuts(self) -> Dict[str, str]:
        """The shortcuts the observed application has published, by menu item name."""
        pid = self._observed_pid(self.scene)
        return dict(self._shortcuts_by_pid.get(pid) or {}) if pid is not None else {}

    def _shortcut_owner_name(self) -> str:
        """The accessible name of the application whose shortcuts a hint
        names, when the binding is to that same process; empty otherwise."""
        pid = self._observed_pid(self.scene)
        if pid is None or getattr(self.backend, "_atspi_pid", None) != pid:
            return ""
        return str(getattr(self.backend, "_atspi_app_name", "") or "").strip()

    def _observed_pid(self, scene: Any) -> Optional[int]:
        """The process of the scene's observed window, else the binding's."""
        pid = _scene_pid(scene)
        if pid is None:
            bound = getattr(self.backend, "_atspi_pid", None) or getattr(self.backend, "_pid", None)
            pid = bound if isinstance(bound, int) and not isinstance(bound, bool) else None
        return pid

    def attach_save_route(self) -> Optional[Dict[str, Any]]:
        """``next`` for an attach that bound a save chooser: the one ``type``
        that names the file and presses Save (``_save_chooser_next``)."""
        return _save_chooser_next(self.scene)

    def _attach_impl(
        self,
        *,
        exe: Optional[str] = None,
        arguments: Optional[List[str]] = None,
        pid: Optional[int] = None,
        window_id: Optional[Any] = None,
        active: bool = False,
        title: Optional[str] = None,
        title_re: Optional[str] = None,
        automation_id: Optional[str] = None,
        atspi_root: Optional[int] = None,
        atspi_path: Optional[List[int]] = None,
        launch_wait: float = 3.0,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Launch or attach to a window without replacing the backend."""
        # Direct callers do not pass through process()'s mutation scope. The
        # next observation must enumerate the newly selected/launched window
        # instead of reusing the previous attachment's inventory.
        self._windows_inventory_ts = 0.0
        # Nothing above the progress record below may touch the retained
        # popup-selection authority: a pre-flight refusal changes neither the
        # binding nor the desktop.
        if arguments is not None:
            if not isinstance(arguments, list) or not all(isinstance(value, str) for value in arguments):
                raise ValueError("attach arguments must be an array of strings")
        has_target = bool(
            exe or pid is not None or window_id is not None or active or title or title_re or automation_id
        )
        # ``exe`` launches; ``pid``/``window_id``/``atspi_*`` address a window
        # that already exists. A window inventory row publishes its process
        # metadata beside its ``attach`` object, so an agent assembling its
        # own attach dict sent both and asked to launch the portal binary it
        # had merely observed (FileNotFoundError: 'xdg-desktop-portal-gtk'). Launching and
        # addressing are one authority each, as everywhere else.
        if exe:
            existing = sorted(
                field
                for field, value in (
                    ("pid", pid),
                    ("window_id", window_id),
                    ("atspi_root", atspi_root),
                    ("atspi_path", atspi_path),
                )
                if value is not None
            )
            if existing:
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.exe",
                        "message": (
                            "attach takes one authority: 'exe' launches a new "
                            "process, while "
                            f"{', '.join(repr(field) for field in existing)} "
                            "address a window that already exists. To switch "
                            "windows, pass a windows[].attach object "
                            "unchanged; to launch, send 'exe' alone"
                        ),
                        "conflicting_fields": existing,
                    },
                }
        # ``active`` is itself a selector: both backends resolve it INTO the
        # window-id slot (xdotool getactivewindow / the native foreground
        # window), overwriting an explicit ``window_id`` and skipping the
        # ``pid``/``atspi_*``/``automation_id`` lookup. Combined, it silently
        # bound whichever window happened to be active instead of the one
        # named. One authority, as for ``exe``; ``title``/``title_re`` remain
        # constraints verified against the selected window.
        if active:
            discarded = sorted(
                field
                for field, value in (
                    ("window_id", window_id),
                    ("pid", pid),
                    ("atspi_root", atspi_root),
                    ("atspi_path", atspi_path),
                    ("automation_id", automation_id),
                )
                if value is not None
            )
            if discarded:
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.active",
                        "message": (
                            "attach takes one authority: 'active' selects the "
                            "currently active window, while "
                            f"{', '.join(repr(field) for field in discarded)} "
                            "name a window. To attach a named window, pass its "
                            "windows[].attach object unchanged without 'active', "
                            "beside your own explicit mode"
                        ),
                        "conflicting_fields": discarded,
                    },
                }
        # A paired binding: the agent holds BOTH halves in one attach -
        # `window_id` addresses the native X11 window (key chords, native
        # reads) and `atspi_root`/`atspi_path` address the frame an
        # observation or a windows row published (accessibility
        # targeting). One authority each, named together; a half address
        # is a typo, not a pairing.
        # Pre-flight: refused before any retirement, adoption or focus.
        paired_frame = False
        if window_id is not None and (atspi_root is not None or atspi_path is not None):
            if atspi_root is None or atspi_path is None:
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.atspi_path"
                        if atspi_root is not None
                        else "request.atspi_root",
                        "message": (
                            "a paired attach needs both frame coordinates: "
                            "atspi_root and atspi_path name one frame "
                            "together; window_id alone binds the native "
                            "window only"
                        ),
                    },
                }
            root_ok = isinstance(atspi_root, int) and not isinstance(atspi_root, bool)
            path_ok = isinstance(atspi_path, list) and bool(atspi_path) and all(
                isinstance(index, int) and not isinstance(index, bool) and index >= 0
                for index in atspi_path
            )
            if not root_ok or not path_ok:
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.atspi_root"
                        if not root_ok
                        else "request.atspi_path",
                        "message": (
                            "atspi_root must be an integer and atspi_path a "
                            "non-empty array of integer child indexes"
                        ),
                    },
                }
            if not callable(getattr(self.backend, "pin_atspi_frame", None)):
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "invalid_request",
                    "refusal": {
                        "code": "invalid_request",
                        "path": "request.atspi_root",
                        "message": (
                            "pairing window_id with an AT-SPI frame address "
                            "needs a backend that pins accessibility frames "
                            "beside native windows; this platform's windows "
                            "publish no atspi address"
                        ),
                    },
                }
            paired_frame = True
        if has_target:
            resource_gate = self._environmental_sensors.check_execution_gate()
            if not resource_gate.get("allow", False):
                return {
                    "status": "resource_policy_blocked",
                    "attached": False,
                    "error": (f"Resource policy blocked: {resource_gate.get('reason')}"),
                    "resource_gate": resource_gate,
                }
        if exe:
            launch_action: Dict[str, Any] = {
                "type": "launch",
                "exe": exe,
                "wait": float(launch_wait),
            }
            if arguments is not None:
                launch_action["args"] = list(arguments)
            if approval_token is not None:
                launch_action["approval_token"] = approval_token
            verdict = self._risk_classifier.classify(
                launch_action,
                approval_token=approval_token,
            )
            if not verdict.allowed:
                return {
                    "status": "risk_policy_blocked",
                    "attached": False,
                    "error": f"Risk policy blocked: {verdict.reason}",
                    "verdict": verdict.to_dict(),
                }
        if window_id is not None:
            # Refuse a previously revoked or unverified numeric XID before
            # retiring the semantic stream, adopting the row or taking focus.
            refused = self._numeric_attach_refusal(window_id)
            if refused is not None:
                return refused
        # Snapshot the live binding before anything in this call can move it -
        # including a launch, which overwrites `_pid`/`_agent_pid` below.
        #
        # This used to be gated on `if not exe:`, which made `binding_preserved`
        # structurally False for EVERY launch-attach refusal. The federated
        # router clears `active_platform` before dispatching an attach and
        # restores it only when the child confirms `binding_preserved`
        # (`sdk/federated_client.py`), so a refusal that says
        # `outcome: not_applied` silently retired the caller's attachment - the
        # tool reporting that nothing happened while the session changed under
        # it. Measured model-free, and
        # observed live: call 25 read
        # `active_platform: "windows"`, call 27's launch refusal carried
        # `binding_preserved: false`, call 28 read `active_platform: null`, and
        # call 31's targeted command then raised `ActivePlatformRequired` -
        # which latched the terminal stop and refused the very `attach` the
        # next `find` advertised.
        #
        # A launch that binds no window is exactly the case where the previous
        # binding must survive: nothing replaced it. The snapshot is read only
        # in the failure path below, so the success path is unchanged.
        snapshot_fn = getattr(self.backend, "_snapshot_binding", None)
        if callable(snapshot_fn):
            binding_snapshot = snapshot_fn()
        else:
            binding_snapshot = {
                "_window_id": getattr(self.backend, "_window_id", None),
                "_pid": getattr(self.backend, "_pid", None),
                "_agent_pid": getattr(self.backend, "_agent_pid", None),
                "_native_window_pid": getattr(self.backend, "_native_window_pid", None),
                "_atspi_pid": getattr(self.backend, "_atspi_pid", None),
                "_atspi_app_name": getattr(self.backend, "_atspi_app_name", ""),
                "_atspi_window_title": getattr(self.backend, "_atspi_window_title", ""),
                "_atspi_root": getattr(self.backend, "_atspi_root", None),
                "_atspi_path": getattr(self.backend, "_atspi_path", None),
                "_pid_provenance": dict(getattr(self.backend, "_pid_provenance", {}) or {}),
            }
        cur_w = self._current_window()
        was_attached = bool(
            cur_w.get("window_id")
            or cur_w.get("handle")
            or cur_w.get("title")
            or getattr(self.backend, "_window_id", None)
            or getattr(self.backend, "_atspi_window_title", "")
        )
        if has_target:
            if not self._retire_event_stream():
                raise RuntimeError("The current native event watcher could not retire; refusing to change attachments")
            # Desktop-native enumeration is deliberately available before
            # accessibility startup. A cold client can list windows quickly,
            # then pay the AT-SPI startup cost only for its chosen target.
            self._start_a11y_worker()
        # From here on the attach may change the binding or the desktop, so
        # it records how far it got; `attach` decides the popup-selection
        # authority's fate from these facts. The baseline slices this call's
        # platform primitives out of the request scope: window activation and
        # focus, AT-SPI writes and worker transport loss are all marked there
        # at invocation. A launch is recorded here directly, because this
        # method is its caller.
        scope = current_scope()
        progress: Dict[str, Any] = {
            "baseline": len(scope) if scope is not None else None,
            "launch": None,
            "bound": False,
        }
        self._attach_progress = progress
        requested_pid = pid
        launched_pid = None
        if exe:
            launch_fn = getattr(self.backend, "launch", None)
            if callable(launch_fn):
                # A process may be starting from here. Only the backend's own
                # not-found - raised before anything is spawned on both
                # platforms - proves that nothing launched.
                progress["launch"] = "started"
                try:
                    try:
                        launched_pid = launch_fn(exe, wait=launch_wait, arguments=arguments)
                    except TypeError:
                        # The first invocation raised before returning, so
                        # whether it began anything cannot be ruled out.
                        progress["launch"] = "uncertain"
                        launched_pid = launch_fn(exe, wait=launch_wait)
                except FileNotFoundError:
                    if progress["launch"] == "started":
                        progress["launch"] = "not_found"
                    # An errno string tells the caller nothing it can act on.
                    return {
                        "status": "refused",
                        "attached": False,
                        "outcome": "not_applied",
                        "error": "launch_target_not_found",
                        "refusal": {
                            "code": "launch_target_not_found",
                            "path": "request.exe",
                            "message": (
                                f"no executable {exe!r} on PATH: 'exe' launches "
                                "a program, so it needs a command this host "
                                "can run. To reach a window that already "
                                "exists, pass a windows[].attach object "
                                "unchanged instead"
                            ),
                        },
                    }
                progress["launch"] = "launched"
            if launched_pid is not None:
                pid = int(str(launched_pid))
            # A launch receipt is not an agent-supplied PID.
            setattr(self.backend, "_agent_pid", None)
        if pid is not None:
            setattr(self.backend, "_pid", int(pid))
            if requested_pid is not None:
                setattr(self.backend, "_agent_pid", int(requested_pid))
                provenance = dict(getattr(self.backend, "_pid_provenance", {}) or {})
                provenance["agent_pid"] = "session attach request"
                setattr(self.backend, "_pid_provenance", provenance)
        elif window_id is not None or active:
            # The native selector stands on its own. Do not carry an earlier
            # caller's PID forward as evidence for the newly selected window.
            setattr(self.backend, "_agent_pid", None)
            provenance = dict(getattr(self.backend, "_pid_provenance", {}) or {})
            provenance.pop("agent_pid", None)
            setattr(self.backend, "_pid_provenance", provenance)

        selector = {
            key: value
            for key, value in {
                "title": title,
                "title_re": title_re,
                "automation_id": automation_id,
                "atspi_root": atspi_root,
                "atspi_path": atspi_path,
            }.items()
            if value is not None
        }
        setattr(self.backend, "_ambiguous_title_matches", [])
        try:
            if window_id is not None or active:
                switch_window = getattr(self.backend, "switch_window", None)
                if switch_window is None:
                    raise RuntimeError("This backend cannot attach by native window identity")
                # The explicit title constraints travel with the switch, so a backend that decides them on the
                # window it selected does so before it activates that window (the Windows backend
                # refuses with nothing dispatched). The check below still runs after the switch on every
                # backend: for one that cannot decide them first, and for a window that retitles itself once
                # activated - a refusal that then reports the activation it follows.
                # In a paired attach the title constraints name the FRAME
                # (the accessibility half the agent chose from a published
                # address); the native half is addressed by window_id alone,
                # so the window may carry a different title than the frame.
                constraints = {} if paired_frame else {
                    name: value
                    for name, value in (("expected_title", title), ("expected_title_re", title_re))
                    if value is not None
                }
                switch_window(window_id=window_id, active=active, **constraints)
                if paired_frame:
                    # The agent-chosen frame is resolved against the live
                    # registry now: exactly one listed top level must carry
                    # this address (and title, when given). A raise here
                    # rolls the whole selection back below.
                    self.backend.pin_atspi_frame(
                        atspi_root=atspi_root,
                        atspi_path=list(atspi_path),
                        title=title or "",
                        title_re=title_re or "",
                    )
                elif title is not None or title_re is not None:
                    actual_title = str(self._current_window().get("title") or "")
                    if (
                        (title is not None and actual_title != title)
                        or (title_re is not None and re.search(title_re, actual_title) is None)
                    ):
                        raise RuntimeError(
                            "explicit title constraint does not match the selected native window"
                        )
                progress["bound"] = True
            elif selector or pid is not None or exe:
                self.backend.find_window(**selector)
                progress["bound"] = True
        except Exception as exc:
            ambiguous_matches = list(getattr(self.backend, "_ambiguous_title_matches", []) or [])
            foreign_matches = list(getattr(self.backend, "_foreign_title_matches", []) or [])
            if binding_snapshot is not None:
                restore_fn = getattr(self.backend, "_restore_binding", None)
                if callable(restore_fn):
                    restore_fn(binding_snapshot)
                else:
                    for k, v in binding_snapshot.items():
                        setattr(self.backend, k, v)
            setattr(self.backend, "_ambiguous_title_matches", ambiguous_matches)
            setattr(self.backend, "_foreign_title_matches", foreign_matches)
            if was_attached:
                try:
                    self._ensure_event_stream()
                except Exception:
                    pass
            if isinstance(exc, MirrorWindowRefused) and not exe:
                # M1: the backend refused the selection where it resolved, before it decided, adopted or
                # activated the window; the binding restored above is the one this attach started with.
                named = "window_id" if window_id is not None else "active" if active else next(iter(selector), "pid")
                return self._mirror_window_refusal(
                    exc,
                    path=f"request.{named}",
                    binding_preserved=bool(was_attached and binding_snapshot is not None),
                )

            # A launch that produced no bindable window used to re-raise here as
            # a "scenario setup failure ... must remain loud". For the shape that
            # actually occurs it was the wrong verdict: a WARM launch hands the
            # request to an already-running instance and the launched process
            # exits, so the pid never owns a window. Measured on both platforms,
            # model-free: Notepad's pid 4828 exited while the window
            # belonged to 5944; FeatherPad's pid 1563904 exited 0 while the file
            # opened in the first instance, pid 1563890. Cold launches are
            # unaffected and still bind - FeatherPad's cold pid owned its frame
            # within one second.
            #
            # This is AGENTS.md rule 1 being correct: a pid is not a window
            # identity. Across the whole program `attach` with a launch was sent
            # 9 times by 3 providers on both toolkits and bound a window zero
            # times, and every agent then recovered through `windows` - paying
            # 2-4 calls to discover what the tool could have said. So say it,
            # and bind nothing the caller did not name: reconciling to an
            # unnamed toplevel is what the strict-binding, native-identity and
            # renamed-window repairs exist to prevent.
            if not isinstance(exc, RuntimeError):
                raise
            if exe:
                return {
                    "status": "refused",
                    "attached": False,
                    "outcome": "not_applied",
                    "error": "launch_window_identity_unavailable",
                    "launched_pid": launched_pid,
                    **(
                        {"launch_argv": getattr(self.backend, "_launch_argv", None)}
                        if getattr(self.backend, "_launch_argv", None) is not None
                        else {}
                    ),
                    "refusal": {
                        "code": "launch_window_identity_unavailable",
                        "path": "request.exe",
                        "message": (
                            f"launched {exe!r}"
                            + (f" (pid {launched_pid})" if launched_pid is not None else "")
                            + ", and the launch succeeded, but no window could be "
                            "bound from it: a pid is not a window identity. An "
                            "app that was already running hands the request to "
                            "its existing instance and the launched process "
                            "exits, so the new window belongs to another pid. "
                            "The program may well be on screen now - call "
                            "'windows' and pass the row's attach object "
                            "unchanged; that object is the authority"
                        ),
                        "observed": str(exc),
                    },
                    "next": {
                        "command": "windows",
                        "reason": (
                            "The launch is done; only the native window "
                            "inventory can name what it produced."
                        ),
                    },
                    "binding_preserved": bool(was_attached and binding_snapshot is not None),
                }

            failure = self._attachment_failure(
                exc,
                pid=pid,
                window_id=window_id,
                active=active,
                selector=selector,
            )
            failure["binding_preserved"] = bool(was_attached and binding_snapshot is not None)
            return failure

        def rollback_provisional() -> None:
            # The switch installed B provisionally; the attach did not meet
            # its success contract, so B must not hold the execution surface
            # in the failure this call returns. The enclosing attachment
            # transaction restores the rest (binding, epoch, watcher).
            if binding_snapshot is not None:
                restore_fn = getattr(self.backend, "_restore_binding", None)
                if callable(restore_fn):
                    restore_fn(binding_snapshot)
                else:
                    for k, v in binding_snapshot.items():
                        setattr(self.backend, k, v)

        try:
            window = self._current_window()
        except Exception as exc:
            if not progress["bound"]:
                raise
            rollback_provisional()
            if not isinstance(exc, RuntimeError):
                raise
            failure = self._attachment_failure(
                exc, pid=pid, window_id=window_id, active=active, selector=selector
            )
            failure["binding_preserved"] = bool(was_attached and binding_snapshot is not None)
            return failure
        attached = bool(window.get("window_id") or window.get("handle") or window.get("title"))
        if progress["bound"] and not attached:
            # A target was named and switched to, yet the result is not an
            # attachment: a failed attach, rolled back rather than half-kept.
            rollback_provisional()
            return {
                "status": "unattached",
                "attached": False,
                "outcome": "not_applied",
                "error": "attach_incomplete",
                "window_id": window_id,
                "active": bool(active),
                "selector": selector,
                "binding_preserved": bool(was_attached and binding_snapshot is not None),
                **(
                    {"exact_binding": self.exact_binding_state()}
                    if self.exact_binding_state() is not None
                    else {}
                ),
                "next": {
                    "command": "windows",
                    "reason": (
                        "The switch did not yield a readable window; nothing "
                        "was bound. List windows and attach a row again."
                    ),
                },
            }
        if attached:
            # A failure here (B's watcher half-installed, cancellation)
            # unwinds through the attachment transaction, which retires B's
            # watcher explicitly and restores A's.
            self._ensure_event_stream()
        if progress["bound"]:
            # Provisional binding: a deliberate selection binds the concrete
            # native window it resolved - by window_id, or by title, pid or
            # active once that resolved to one XID - never the predicate.
            # It stays provisional until the public success boundary commits
            # the enclosing transaction; anything short of that restores A.
            self._bind_selected_surface(
                launched_pid=launched_pid if progress.get("launch") == "launched" else None
            )
            if paired_frame:
                # The frame the agent pinned beside the window is half of
                # this binding: every return to the window puts it back.
                self._paired_binding = self._held_binding()
        return {
            "status": "ok" if attached else "unattached",
            "attached": attached,
            "pid": pid,
            "launched_pid": launched_pid,
            **(
                {"launch_argv": getattr(self.backend, "_launch_argv", None)}
                if getattr(self.backend, "_launch_argv", None) is not None
                else {}
            ),
            "window_id": window_id,
            "active": bool(active),
            "selector": selector,
            "window": window,
            "identity": window.get("identity") or {},
            **(
                {
                    "limitations": [
                        {"code": "frame_pair_unproven", "message": _PAIRED_FRAME_NOTICE}
                    ]
                }
                if paired_frame and attached
                else {}
            ),
            **(
                {"exact_binding": self.exact_binding_state()}
                if self.exact_binding_state() is not None
                else {}
            ),
            **(
                {}
                if attached
                else {
                    "next": {
                        "command": "windows",
                        "reason": (
                            "No target was supplied. List desktop windows, then "
                            "pass one row's attach object unchanged, beside your "
                            "own explicit mode. Native "
                            "Wayland rows carry no window_id; their attach "
                            "object is the authority."
                        ),
                    }
                }
            ),
        }

    @staticmethod
    def _mirror_window_refusal(exc: MirrorWindowRefused, *, path: str, binding_preserved: bool) -> Dict[str, Any]:
        """The structured refusal of an attach whose selection resolved to a WSLg RAIL mirror.

        Nothing was sent to the window. ``next`` is discovery on this session's own lane: it serves Windows windows
        only, so it names no Linux window and claims no WSLg route.
        """
        return {
            "status": "refused",
            "attached": False,
            "outcome": "not_applied",
            "error": "mirror_window_refused",
            "kind": "wslg_mirror",
            "window_id": exc.window_id,
            "title": exc.title,
            "window_class": exc.window_class,
            "refusal": {
                "code": "mirror_window_refused",
                "path": path,
                "message": (
                    "the selected window is the WSLg RemoteApp host of a Linux window (Win32 class "
                    f"{exc.window_class}): it exposes no application content on the Windows lane, so it was "
                    "refused before anything was sent to it"
                ),
            },
            "next": {
                "command": "windows",
                "reason": (
                    "This session serves Windows windows only: it cannot operate the Linux window behind a WSLg "
                    "mirror and does not know its Linux window id. List windows and attach a row whose kind is "
                    "application; reach the Linux window itself from a federated session (`session "
                    "--federate-windows`) on its wslg lane."
                ),
            },
            "binding_preserved": binding_preserved,
        }

    def _attachment_failure(
        self,
        exc: RuntimeError,
        *,
        pid: Optional[int],
        window_id: Optional[Any],
        active: bool,
        selector: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Return a machine-actionable external attachment failure."""
        list_windows = getattr(self.backend, "list_desktop_windows", None)
        inventory_unread: Optional[AccessibilityInventoryError] = None
        try:
            windows = list(list_windows() or []) if list_windows else []
        except AccessibilityInventoryError as inventory_exc:
            # The rows that were read are real candidates; the list is not
            # the desktop, and the failure says so below.
            windows = list(inventory_exc.windows)
            inventory_unread = inventory_exc
        except Exception:
            windows = []
        for window in windows:
            window.setdefault(
                "attach",
                {"window_id": window.get("window_id")},
            )

        ambiguous = list(getattr(self.backend, "_ambiguous_title_matches", []) or [])
        ambiguous_ids = {str(item.get("window_id")) for item in ambiguous if item.get("window_id") is not None}
        if ambiguous_ids:
            candidates = [window for window in windows if str(window.get("window_id")) in ambiguous_ids]
        elif ambiguous:
            ambiguous_titles = {str(item.get("title") or "") for item in ambiguous if item.get("title")}
            ambiguous_pids = {item.get("pid") for item in ambiguous if item.get("pid") is not None}
            matched_candidates = [
                window for window in windows
                if (window.get("title") in ambiguous_titles or window.get("pid") in ambiguous_pids)
            ]
            candidates = matched_candidates if matched_candidates else [
                {
                    "title": item.get("title", ""),
                    "pid": item.get("pid"),
                    "source": item.get("source", "atspi"),
                    "native_window_id": None,
                    "attach": {
                        "title": item.get("title", ""),
                        "pid": item.get("pid"),
                        **({"atspi_root": item.get("atspi_root")} if item.get("atspi_root") is not None else {}),
                        **({"atspi_path": item.get("atspi_path")} if item.get("atspi_path") is not None else {}),
                    },
                }
                for item in ambiguous
            ]
        else:
            candidates = windows
        error = "ambiguous_window" if ambiguous else "window_not_found"
        return {
            **(
                {
                    "inventory_complete": False,
                    "inventory": inventory_unread.inventory(),
                }
                if inventory_unread is not None
                else {}
            ),
            "status": "error",
            "error": error,
            "message": str(exc),
            "attached": False,
            "request": {
                "pid": pid,
                "window_id": window_id,
                "active": bool(active),
                "selector": selector,
            },
            "candidates": candidates,
            "windows": windows,
            "next": {
                "command": "attach",
                "choose": "candidates[].attach",
                "reason": (
                    "Choose one native desktop window explicitly. PID values "
                    "are source-qualified diagnostics and must not be "
                    "translated or reused across sandboxes."
                ),
            },
        }

    def _probe_display_model(self, *, force: bool = False) -> Optional[Any]:
        """Return the current :class:`DisplayModel` for the session.

        Refreshes the platform capture broker's snapshot when available so a
        hotplug or scale change cannot remain hidden behind a capture cache;
        falls back to a direct
        :func:`probe_display_model` call. ``None`` is returned when neither
        path is available (e.g. custom backends in tests). The probe never
        raises — a single failure is logged and the previous snapshot is
        retained so existing captures remain usable.

        Idle observations refresh at most once per
        ``_TOPOLOGY_PROBE_TTL_SECONDS`` (an xrandr exec); between probes they
        reuse the broker's cached model. ``force=True`` bypasses that TTL at
        coordinate-authorization boundaries so detection latency never turns
        into permission to dispatch stale pixels.
        """
        try:
            from .platform.display_providers import probe_display_model
        except Exception:
            return None
        broker = getattr(self.backend, "capture_broker", None)
        refresh = getattr(broker, "refresh_display_model", None)
        if callable(refresh):
            now = time.monotonic()
            last = self._topology_probe_at
            if not force and last is not None and now - last < _TOPOLOGY_PROBE_TTL_SECONDS:
                cached = getattr(broker, "display_model", None)
                if cached is not None:
                    return cached
            try:
                refresh()
                self._topology_probe_at = now
                refreshed = getattr(broker, "display_model", None)
                if refreshed is not None:
                    return refreshed
            except Exception:
                pass
        try:
            return probe_display_model()
        except Exception:
            return None

    def _update_topology_guard(self, *, force: bool = False) -> Optional[bool]:
        """Update :attr:`_topology_guard` from the current display model.

        Returns ``True`` when the topology generation changed (cache invalidation
        is required), ``False`` when it was unchanged, and ``None`` when no
        display model could be probed (the guard is left untouched). On a
        change the session's coordinate-based caches are invalidated —
        :attr:`_previous_targets`, :attr:`_last_controls`, and the retained
        ``scene`` field — because stored bbox/screen coordinates were
        captured against the prior topology. ``force=True`` requires a live
        provider refresh instead of the idle-observe TTL snapshot.
        """
        model = self._probe_display_model(force=force)
        if model is None:
            return None
        had_topology = self._last_topology_generation is not None
        changed = self._topology_guard.update(model)
        if changed and had_topology:
            # Every retained coordinate-bearing surface is now stale.
            self._previous_targets = {}
            self._emitted_compact_targets = {}
            self._last_controls = []
            self.scene = None
            self._last_frame_sha256 = None
            self._last_capture_authority = None
            self._mutation_scene_dirty = True
            invalidate = getattr(self.backend, "invalidate_caches", None)
            if callable(invalidate):
                try:
                    invalidate(force=True)
                except TypeError:
                    # Third-party backends may implement the older no-argument
                    # contract. Topology changes still require invalidation.
                    invalidate()
            self._last_topology_generation = self._topology_guard.generation
            return True
        self._last_topology_generation = self._topology_guard.generation
        return False

    def _coordinate_expectation(
        self,
        action: Dict[str, Any],
        *,
        target_id: Optional[str],
    ) -> Dict[str, Any]:
        """Resolve the observation/candidate stamps an action actually consumes."""
        capture = self._last_capture_authority
        proposal = None
        targets_file = action.get("targets_file")
        if targets_file:
            try:
                candidates = json.loads(Path(targets_file).read_text(encoding="utf-8"))
                file_capture = candidates.get("capture")
                if isinstance(file_capture, dict):
                    capture = file_capture
                entry = (candidates.get("targets") or {}).get(str(target_id)) or {}
                candidate_proposal = entry.get("proposal")
                if isinstance(candidate_proposal, dict):
                    proposal = candidate_proposal
            except Exception:
                pass
        if proposal is None and target_id:
            node = ((self.scene or {}).get("nodes") or {}).get(str(target_id)) or {}
            candidate_proposal = node.get("proposal")
            if isinstance(candidate_proposal, dict):
                proposal = candidate_proposal

        explicit_generation = action.get("display_generation")
        explicit_fingerprint = action.get("topology_fingerprint")
        cached_screenshot = bool(action.get("screenshot"))
        strict = bool(
            (isinstance(proposal, dict) and not action.get("visual"))
            or explicit_generation is not None
            or explicit_fingerprint is not None
        )
        expectation: Dict[str, Any] = {
            "source": (
                "cached_screenshot"
                if cached_screenshot
                else "proposal"
                if isinstance(proposal, dict)
                else "observation_target"
                if target_id or any(action.get(key) for key in ("name", "role", "automation_id", "query", "visual"))
                else "bare_coordinates"
            ),
            "strict": strict,
            "qualifiable": bool(
                not cached_screenshot
                and (
                    target_id
                    or any(action.get(key) for key in ("name", "role", "automation_id", "query", "visual"))
                    or strict
                )
            ),
        }
        if isinstance(capture, dict):
            expectation["capture"] = dict(capture)
        if isinstance(proposal, dict):
            expectation["proposal"] = dict(proposal)
            expectation["frame_sha256"] = proposal.get("frame_sha256")
        if explicit_generation is not None:
            expectation["display_generation"] = explicit_generation
        if explicit_fingerprint is not None:
            expectation["topology_fingerprint"] = explicit_fingerprint
        if action.get("frame_sha256") is not None:
            expectation["frame_sha256"] = action.get("frame_sha256")
        return expectation

    def _authorize_windows_coordinate_dispatch(
        self,
        *,
        action: str,
        points: List[Dict[str, int]],
        capture: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Force native topology/HWND truth immediately before raw input."""
        from .platform.contracts import CoordinateAuthorityError
        from .platform.display_contracts import CoordinateReceipt
        from .platform.windows_display_provider import probe_windows_window_context

        expectation = dict(self._coordinate_action_expectation or {})
        if isinstance(capture, dict):
            expectation.update(
                {
                    "source": "fresh_visual_or_ocr_capture",
                    "strict": bool(capture.get("topology_qualified")),
                    "qualifiable": bool(capture.get("topology_qualified")),
                    "capture": dict(capture),
                }
            )
        changed = self._update_topology_guard(force=True)
        model = self._topology_guard.model

        def refuse(
            code: str,
            message: str,
            receipt: Optional[Dict[str, Any]] = None,
        ) -> NoReturn:
            raise CoordinateAuthorityError(
                code,
                message,
                receipt=receipt,
                generation=self._topology_guard.generation,
            )

        if (
            model is None
            or not model.outputs
            or model.provider_status != "resolved"
            or not model.topology_fingerprint
            or model.topology_generation <= 0
        ):
            refuse(
                "coordinate_authority_unresolved",
                "fresh Windows topology is unresolved; re-observe before coordinate input",
            )
        window = getattr(self.backend, "_window", None)
        hwnd = getattr(window, "NativeWindowHandle", None) if window is not None else None
        if not hwnd:
            refuse(
                "coordinate_authority_unresolved",
                "fresh attached HWND is unavailable; re-attach and observe",
            )
        context = probe_windows_window_context(
            int(hwnd),
            model,
            window_generation=int(getattr(self.backend, "window_generation", 0)),
        )
        if not context.resolved:
            refuse(
                "coordinate_authority_unresolved",
                "fresh HWND/output/DPI authority is unresolved",
                context.to_dict(),
            )

        capture = expectation.get("capture")
        capture = capture if isinstance(capture, dict) else {}
        strict = bool(expectation.get("strict"))
        expected_generation = expectation.get("display_generation", capture.get("display_generation"))
        expected_fingerprint = expectation.get("topology_fingerprint", capture.get("topology_fingerprint"))
        if strict:
            if (
                not isinstance(expected_generation, int)
                or isinstance(expected_generation, bool)
                or expected_generation <= 0
                or not isinstance(expected_fingerprint, str)
                or len(expected_fingerprint) != 64
            ):
                refuse(
                    "stale_topology",
                    "coordinate receipt generation/fingerprint is missing or corrupt; re-observe",
                )
            if expected_generation != model.topology_generation or expected_fingerprint != model.topology_fingerprint:
                refuse(
                    "stale_topology",
                    "coordinate receipt topology differs from the fresh native topology; re-observe",
                    {
                        "receipt_generation": expected_generation,
                        "current_generation": model.topology_generation,
                        "receipt_fingerprint": expected_fingerprint,
                        "current_fingerprint": model.topology_fingerprint,
                    },
                )
            expected_window = capture.get("window_context")
            if isinstance(expected_window, dict):
                window_changed = any(
                    (
                        expected_window.get("window_id") != context.window_id,
                        expected_window.get("window_generation") != context.window_generation,
                        expected_window.get("window_rect") != context.window_rect,
                        expected_window.get("output_id") != context.output_id,
                        expected_window.get("window_dpi") != context.window_dpi,
                        expected_window.get("window_awareness") != context.window_awareness,
                    )
                )
                if window_changed:
                    refuse(
                        "stale_window_output",
                        "attached HWND rectangle/output/DPI changed since capture; re-observe",
                        {
                            "receipt": expected_window,
                            "current": context.to_dict(),
                        },
                    )
            if capture.get("global_bounds") not in (None, model.global_bounds):
                refuse(
                    "stale_topology",
                    "capture global bounds differ from the fresh native topology; re-observe",
                )
            expected_awareness = capture.get("dpi_awareness")
            if isinstance(expected_awareness, dict) and (
                expected_awareness.get("observed_after") != model.dpi_awareness.get("observed_after")
            ):
                refuse(
                    "stale_topology",
                    "capture DPI-awareness context differs from fresh authority",
                )
            capture_origin = capture.get("frame_origin")
            if not (
                isinstance(capture_origin, dict)
                and all(
                    isinstance(capture_origin.get(axis), int) and not isinstance(capture_origin.get(axis), bool)
                    for axis in ("x", "y")
                )
            ):
                refuse(
                    "coordinate_authority_unresolved",
                    "coordinate capture origin is unavailable or corrupt; re-observe",
                )
            frame_size = capture.get("frame_size")
            if frame_size == [
                model.global_bounds.get("width"),
                model.global_bounds.get("height"),
            ] and capture_origin != {
                "x": model.global_bounds.get("left"),
                "y": model.global_bounds.get("top"),
            }:
                refuse(
                    "stale_topology",
                    "full-desktop capture origin differs from fresh global bounds",
                )

        outputs = [model.output_at(int(point["x"]), int(point["y"])) for point in points]
        if not points or any(output is None for output in outputs):
            refuse(
                "coordinate_authority_unresolved",
                "coordinate lies outside every active Windows output",
            )
        output_ids = [output.provider_id for output in outputs if output is not None]
        scales = {round(float(output.scale), 6) for output in outputs if output is not None}
        if len(scales) > 1:
            refuse(
                "coordinate_authority_unresolved",
                "one coordinate operation cannot silently cross mixed-DPI outputs",
            )
        expected_outputs = capture.get("output_ids")
        if (
            strict
            and isinstance(expected_outputs, list)
            and not all(output_id in expected_outputs for output_id in output_ids)
        ):
            refuse(
                "stale_window_output",
                "coordinate now resolves to an output absent from its capture receipt",
            )

        output = outputs[-1]
        assert output is not None
        receipt = CoordinateReceipt(
            source_point=dict(points[0]),
            resolved_point=dict(points[-1]),
            display_generation=model.topology_generation,
            output_id=output.provider_id,
            output_ids=output_ids,
            scale=output.scale,
            rotation=output.rotation,
            topology_fingerprint=model.topology_fingerprint,
            topology_status=model.provider_status,
            effective_dpi_x=output.effective_dpi_x,
            effective_dpi_y=output.effective_dpi_y,
            global_bounds=dict(model.global_bounds),
            capture_origin=dict(capture.get("frame_origin") or {}),
            frame_sha256=str(expectation.get("frame_sha256") or ""),
            window_id=context.window_id,
            window_generation=context.window_generation,
            window_rect=dict(context.window_rect),
            window_output_id=context.output_id,
            window_dpi=context.window_dpi,
            window_awareness=context.window_awareness,
            qualified=bool(expectation.get("qualifiable")),
            transform_path=["desktop_global", "fresh_win32_output"],
        )
        if changed:
            receipt.transform_path.append("topology_changed_before_dispatch")
        return receipt.to_dict()

    # ── Popup-selection authority (receipt-scoped popup clicks) ─────────
    def _dispose_popup_selection(self, reason: str) -> Optional[Dict[str, Any]]:
        """Close and drop the retained popup-selection authority, if any.

        Idempotent and total: never raises, and works on partial session
        fakes that never initialized the slot. Returns a record of what was
        retired and why, or ``None`` when there was nothing to retire, so a
        caller that ends up refusing can say what it took instead of leaving
        ``outcome: not_applied`` a false statement about session state.

        A later ``act`` carrying the dead ``capture_id`` is refused
        ``unknown_popup_capture_id`` - typed, ``outcome: not_applied``,
        ``retry_allowed: false`` (``session_act.py``). It is NOT the
        ``unknown`` mutation-certainty class and does not latch a stop; this
        docstring previously said "refused as unknown", which read as the
        terminal class and overstated the cost.
        """
        record = getattr(self, "_popup_selection", None)
        self._popup_selection = None
        if not record:
            return None
        authority = record.get("authority")
        close = getattr(authority, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
        return {"retired": True, "reason": reason}

    #: Why an attach retired the popup-selection authority, one reason per
    #: state transition, so a reason never claims a replacement that did not
    #: happen.
    _ATTACH_POPUP_RETIREMENT: Dict[str, str] = {
        "attachment_replaced": (
            "this attach replaced the window binding the popup capture was "
            "taken against"
        ),
        "attach_launched_process": (
            "this attach launched a process, which changes the desktop even "
            "though no window was bound"
        ),
        "attach_dispatched_desktop_action": (
            "this attach dispatched a desktop action (window activation or "
            "focus) before it failed"
        ),
        "attach_side_effect_unresolved": (
            "this attach stopped after a step that may have changed the "
            "desktop, and that cannot be ruled out"
        ),
    }

    def _settle_popup_authority_after_attach(self) -> Optional[Dict[str, Any]]:
        """Retire the popup-selection authority if this attach must, and say so.

        The authority survives an attach only when the binding it was
        captured against was not replaced AND the attach produced no external
        desktop side effect. Retirement is fail-closed where the attach may
        have changed the desktop but cannot prove it. Returns the report to
        publish, or ``None`` when nothing was retired - including when there
        was no live authority to retire.
        """
        progress = getattr(self, "_attach_progress", None)
        self._attach_progress = None
        if not progress:
            return None
        reason = self._attach_retirement_reason(progress)
        if reason is None:
            return None
        retired = self._dispose_popup_selection(reason)
        if retired is None:
            return None
        return {
            **retired,
            "message": (
                f"{self._ATTACH_POPUP_RETIREMENT[reason]}; re-arm it by "
                "re-capturing the popup before targeting it again"
            ),
        }

    @staticmethod
    def _attach_retirement_reason(progress: Dict[str, Any]) -> Optional[str]:
        """The retirement an attach's recorded progress requires, if any.

        In order: a completed bind replaced the binding; a launch that
        returned started a process; a launch that neither returned nor
        proved not-found may have; otherwise the request scope says whether
        any platform primitive was dispatched since the attach began. A
        known NO there is the only way a failed attach keeps the authority.
        """
        if progress.get("bound"):
            return "attachment_replaced"
        launch = progress.get("launch")
        if launch == "launched":
            return "attach_launched_process"
        if launch in {"started", "uncertain"}:
            return "attach_side_effect_unresolved"
        scope = current_scope()
        baseline = progress.get("baseline")
        if scope is None or baseline is None:
            # Nothing could measure this attach's primitives.
            return "attach_side_effect_unresolved"
        evidence = scope.evidence(since=baseline)
        # A primary invocation whose effect is a KNOWN zero (a launch that
        # never exec'd) changed nothing; any auxiliary YES, or a primary YES
        # with any other effect, did.
        if evidence.auxiliary is YES or (
            evidence.primary is YES and evidence.effect != "not_applied"
        ):
            return "attach_dispatched_desktop_action"
        if evidence.dispatched is UNKNOWN or evidence.unresolved_effects:
            return "attach_side_effect_unresolved"
        return None

    def _install_popup_selection(
        self,
        outcome: Any,
        *,
        parent_window_id: Any,
        popup_node_id: Optional[str] = None,
    ) -> Optional[str]:
        """Arm the native popup-selection authority behind a fresh capture.

        Runs immediately after a successful receipt-scoped popup capture.
        Returns the opaque single-use ``capture_id`` to advertise with the
        observation. Arming failures propagate to the observation's explicit
        limitation, leaving the pixels read-only. Replaces and closes any
        previously retained authority.
        """
        from .backends.linux.popup_selection import (
            arm_popup_selection,
            can_arm_popup_selection,
        )

        self._dispose_popup_selection("popup_capture_replaced")
        receipt = outcome.receipt
        capture = outcome.capture
        frame_sha256 = capture["frame_sha256"]
        frame_size = capture["frame_size"]
        size = [int(frame_size[0]), int(frame_size[1])]
        if not frame_sha256 or any(value <= 0 for value in size):
            raise ValueError("popup capture has no usable image identity or dimensions")
        if not can_arm_popup_selection(self.backend):
            raise RuntimeError("native popup selection is unavailable for this backend")
        # Prepare the record before opening a native watcher, so record
        # validation/allocation cannot strand an unowned display connection.
        capture_id = f"popup_capture_{secrets.token_hex(16)}"
        self._popup_selection = {
            "capture_id": capture_id,
            "authority": None,
            "receipt": copy.deepcopy(receipt),
            "frame_sha256": frame_sha256,
            "frame_size": size,
            "parent_window_id": parent_window_id,
            "binding_generation": receipt["binding_generation"],
            "popup_node_id": popup_node_id,
        }
        try:
            self._popup_selection["authority"] = arm_popup_selection(
                self.backend, receipt, frame_sha256
            )
        except BaseException:
            self._popup_selection = None
            raise
        return capture_id

    def _refuse_stale_coordinate_action(
        self,
        action: Dict[str, Any],
        *,
        receipt_generation: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Refuse an explicitly stamped coordinate against fresh topology."""
        semantic_keys = (
            "name",
            "role",
            "automation_id",
            "target",
            "query",
            "visual",
            "text",
            "ocr_text",
        )
        if any(action.get(key) for key in semantic_keys) or not action.get("coords"):
            return None
        guard = self._topology_guard
        model = guard.model
        if (
            model is not None
            and model.source.startswith("windows")
            and (not model.outputs or model.provider_status != "resolved" or not model.topology_fingerprint)
        ):
            code = "coordinate_authority_unresolved"
            message = "fresh Windows coordinate authority is unresolved; re-observe before issuing coordinate input"
        else:
            explicit = action.get("display_generation")
            fingerprint = action.get("topology_fingerprint")
            if receipt_generation is None and explicit is None and fingerprint is None:
                # Bare coordinates remain backward compatible but are marked
                # unqualified by the immediate backend receipt.
                return None
            generation = receipt_generation if receipt_generation is not None else explicit
            if (
                not isinstance(generation, int)
                or isinstance(generation, bool)
                or generation <= 0
                or (fingerprint is not None and (not isinstance(fingerprint, str) or len(fingerprint) != 64))
            ):
                code = "stale_topology"
                message = "coordinate topology generation/fingerprint is missing or corrupt; re-observe before dispatch"
            else:
                valid, code = guard.check_authority(
                    generation,
                    str(fingerprint or ""),
                )
                if valid:
                    return None
                message = "coordinate topology receipt does not match fresh provider truth; re-observe before dispatch"
        status = guard.status()
        return {
            "action": dict(action),
            "status": "error",
            "outcome": "not_applied",
            "error": code,
            "message": message,
            "topology": {
                "receipt_generation": (
                    receipt_generation if receipt_generation is not None else action.get("display_generation")
                ),
                "receipt_fingerprint": action.get("topology_fingerprint"),
                "current_generation": status.get("generation"),
                "current_fingerprint": status.get("fingerprint"),
                "provider_status": status.get("provider_status"),
                "stale": True,
            },
            "next": {
                "command": "observe",
                "reason": "coordinate authority changed or is unresolved",
            },
            "trace": str(self.trace_path),
        }

    def _refuse_stale_proposal_action(
        self,
        action: Dict[str, Any],
        *,
        target_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """Refuse fixed-frame visual proposals against fresh authority."""
        if not target_id or not str(target_id).startswith("vision:"):
            return None
        target_key = str(target_id)
        proposal = None
        capture = None
        rematch = False
        targets_file = action.get("targets_file")
        if targets_file:
            try:
                data = json.loads(Path(targets_file).read_text(encoding="utf-8"))
                entry = (data.get("targets") or {}).get(target_key) or {}
                proposal = entry.get("proposal")
                suggested = entry.get("suggested_action") or {}
                rematch = bool(suggested.get("visual"))
                if isinstance(data.get("capture"), dict):
                    capture = data["capture"]
            except Exception:
                proposal = None
        if not isinstance(proposal, dict):
            node = ((self.scene or {}).get("nodes") or {}).get(target_key) or {}
            proposal = node.get("proposal")
            rematch = bool(node.get("visual"))
            capture = self._last_capture_authority
        if not isinstance(proposal, dict) or rematch:
            return None

        self._update_topology_guard(force=True)
        guard = self._topology_guard
        model = guard.model
        generation = proposal.get("display_generation")
        fingerprint = capture.get("topology_fingerprint") if isinstance(capture, dict) else ""
        code = ""
        if (
            model is not None
            and model.source.startswith("windows")
            and (not model.outputs or model.provider_status != "resolved" or not model.topology_fingerprint)
        ):
            code = "coordinate_authority_unresolved"
        elif (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation < 0
            or (generation == 0 and guard.generation > 0)
        ):
            code = "stale_topology"
        elif (
            model is not None
            and model.topology_fingerprint
            and (not isinstance(fingerprint, str) or len(fingerprint) != 64)
        ):
            code = "stale_topology"
        elif guard.generation > 0:
            valid, reason = guard.check_authority(
                generation,
                str(fingerprint or ""),
            )
            if not valid:
                code = reason
        if code:
            status = guard.status()
            return {
                "action": dict(action),
                "status": "error",
                "outcome": "not_applied",
                "error": code,
                "message": (
                    "this region proposal's topology authority is stale, "
                    "corrupt, or unresolved. Re-observe and re-issue the action."
                ),
                "topology": {
                    "receipt_generation": generation,
                    "current_generation": status.get("generation"),
                    "receipt_fingerprint": fingerprint,
                    "current_fingerprint": status.get("fingerprint"),
                    "provider_status": status.get("provider_status"),
                    "stale": True,
                },
                "proposal": _proposal_public(proposal),
                "next": {
                    "command": "observe",
                    "reason": "refresh proposal topology authority before retry",
                },
                "trace": str(self.trace_path),
            }
        frame = proposal.get("frame_sha256")
        last_frame = self._last_frame_sha256
        if not isinstance(frame, str) or len(frame) != 64 or not last_frame or frame != last_frame:
            return {
                "action": dict(action),
                "status": "error",
                "outcome": "not_applied",
                "error": "stale_frame",
                "message": (
                    "this region proposal was computed from a different frame "
                    "or an unverifiable frame. Re-observe and re-issue the action."
                ),
                "proposal": _proposal_public(proposal),
                "next": {
                    "command": "observe",
                    "reason": "refresh fixed-frame candidates before retry",
                },
                "trace": str(self.trace_path),
            }
        return None

    def _check_mid_act_topology_change(self, result: Dict[str, Any]) -> None:
        """Mark a dispatched coordinate receipt stale after post-action observe."""
        receipt = result.get("coordinate_receipt")
        if not isinstance(receipt, dict):
            input_receipt = result.get("input")
            if isinstance(input_receipt, dict):
                receipt = input_receipt.get("coordinate_receipt")
        if not isinstance(receipt, dict):
            action = result.get("action") or {}
            if not (self._topology_guard.stale and isinstance(action, dict) and action.get("coords")):
                return
        else:
            status = self._topology_guard.status()
            if receipt.get("display_generation") == status.get("generation") and (
                not status.get("fingerprint") or receipt.get("topology_fingerprint") == status.get("fingerprint")
            ):
                return
        result["topology_stale"] = True
        existing_warning = result.get("warning")
        new_warning = (
            "display topology changed during this action; its coordinate "
            "receipt is no longer current — re-observe before issuing further "
            "coordinate-based actions"
        )
        result["warning"] = f"{existing_warning}; {new_warning}" if existing_warning else new_warning

    def _record_act(self, result: Dict[str, Any]) -> None:
        """Record one compact history entry for an act result."""
        action = result.get("action") or {}
        self._record_event(
            {
                "command": "act",
                "type": action.get("type"),
                "target": action.get("target"),
                "status": result.get("status"),
                "expectations_met": (result.get("expectations") or {}).get("expectations_met"),
                "retries": result.get("retries"),
            }
        )

    def _record_event(self, entry: Dict[str, Any]) -> None:
        """Append a compact history entry, trimming to ``_HISTORY_CAP``."""
        self._history.append({key: value for key, value in entry.items() if value is not None})
        if len(self._history) > _HISTORY_CAP:
            del self._history[:-_HISTORY_CAP]

    def _diagnose_silent_failure(self, request: Any, result: Dict[str, Any]) -> str:
        """Build a diagnostic for a failed command that carried no error detail."""
        parts = [f"command failed with status {result.get('status')!r}"]
        action = result.get("action") or {}
        if isinstance(action, dict) and action.get("type"):
            parts.append(f"action={action['type']!r}")
        if isinstance(request, dict) and request.get("command"):
            parts.append(f"command={request['command']!r}")
        watcher = self._event_watcher
        if watcher is not None and not getattr(watcher, "active", False):
            watcher_err = getattr(watcher, "error", None) or self._last_watcher_error
            detail = f": {watcher_err}" if watcher_err else ""
            parts.append(f"native event watcher dead{detail}")
        return "; ".join(parts)

    def _start_a11y_worker(self) -> None:
        """Start the isolated AT-SPI worker and attach it to the backend.

        The worker runs GI/libatspi in a subprocess so a native segfault
        cannot kill the session. If it is unavailable, semantic accessibility
        operations remain unavailable; the parent never falls back to GI.
        """
        if self._a11y_client is None:
            return
        try:
            self._a11y_client.start()
            self._a11y_client.health(deadline_ms=3_000)
            self._a11y_generation = self._a11y_client.generation
        except Exception as exc:
            self._last_watcher_error = f"AT-SPI worker unavailable: {exc}"

    def _retire_event_stream(self) -> bool:
        """Invalidate one session generation before bounded native teardown."""
        self._event_stream_epoch += 1
        self._event_stream_binding = None
        watcher = self._event_watcher
        self._event_watcher = None
        self._event_start_attempted = False
        self.event_journal.set_source("stopped", type(self.backend).__name__)
        if watcher is None:
            return True

        previous_error = getattr(watcher, "error", None)
        stop_error: Optional[str] = None
        try:
            stop = getattr(watcher, "stop", None)
            if callable(stop):
                stop()
        except Exception as exc:
            stop_error = f"native event watcher teardown failed: {exc}"
        final_error = getattr(watcher, "error", None) or previous_error or stop_error
        if final_error:
            self._last_watcher_error = str(final_error)

        if getattr(self.backend, "_semantic_event_watcher", None) is watcher:
            setattr(self.backend, "_semantic_event_watcher", None)
            if hasattr(self.backend, "_event_watcher_generation"):
                setattr(self.backend, "_event_watcher_generation", None)

        retired = not getattr(watcher, "active", False)
        if not retired:
            detail = stop_error or "native event watcher remained active"
            self._last_watcher_error = detail
            self._event_start_attempted = True
            self.event_journal.set_source("unavailable", type(self.backend).__name__, detail)
        return retired

    def _inject_qualification_watcher_fault(self) -> Dict[str, Any]:
        """Stop one live generation only for an explicitly armed qualifier."""
        if os.environ.get("VTCU_QUALIFICATION_WATCHER_FAULT") != "1":
            return {
                "status": "refused",
                "injected": False,
                "error": "qualification watcher fault is not armed",
            }
        watcher = self._event_watcher
        if watcher is None or not getattr(watcher, "active", False):
            return {
                "status": "refused",
                "injected": False,
                "error": "no live native watcher generation",
            }

        before_health = None
        health = getattr(watcher, "health", None)
        if callable(health):
            before_health = health()
        generation = getattr(watcher, "generation", None)
        stop = getattr(watcher, "stop", None)
        if not callable(stop):
            return {
                "status": "refused",
                "injected": False,
                "error": "native watcher has no bounded stop operation",
            }
        stop()
        after_health = health() if callable(health) else None
        stopped = not getattr(watcher, "active", False)
        return {
            "status": "injected" if stopped else "error",
            "injected": stopped,
            "generation": generation,
            "before": before_health,
            "after": after_health,
        }

    def _ensure_event_stream(self) -> None:
        """Start a backend-native event source once, with safe degradation."""
        watcher = self._event_watcher
        if watcher is not None and getattr(watcher, "active", False):
            return
        if watcher is not None and not self._retire_event_stream():
            return
        if self._event_start_attempted:
            return
        handle = getattr(self.backend, "_window_id", None) or getattr(self.backend, "window_id", None)
        if handle is not None:
            # Same identity get_window_info would echo; skips its probe
            # chain. Attribute-less backends keep the full call.
            window = {"window_id": handle}
        else:
            try:
                window = self.backend.get_window_info() or {}
            except Exception:
                window = {}
        if not (window.get("window_id") or window.get("handle") or window.get("title")):
            self._event_start_attempted = True
            self.event_journal.set_source("unavailable", type(self.backend).__name__)
            return
        self._event_start_attempted = True
        start = getattr(self.backend, "start_event_stream", None)
        if not callable(start):
            self.event_journal.set_source(
                "unavailable",
                type(self.backend).__name__,
                "backend does not expose native events",
            )
            return

        stream_epoch = self._event_stream_epoch + 1
        self._event_stream_epoch = stream_epoch
        binding = {"accepting": False}

        def ingest_current(event: Dict[str, Any]) -> None:
            if self.closed or self._event_stream_epoch != stream_epoch or not binding["accepting"]:
                self._event_callbacks_ignored += 1
                return
            self.event_journal.ingest(event)

        candidate = None
        try:
            candidate = start(ingest_current)
            if candidate is None or not getattr(candidate, "active", False):
                raise RuntimeError(getattr(candidate, "error", None) or "native event watcher did not become active")
            native_health = None
            health = getattr(candidate, "health", None)
            if callable(health):
                native_health = health()
                if not isinstance(native_health, dict):
                    raise RuntimeError("native event watcher health is not an object")
                if native_health.get("state") != "active" or not native_health.get("active", False):
                    raise RuntimeError(native_health.get("last_error") or "native event registration is incomplete")
                if native_health.get("backend") == "uia":
                    current_hwnd = window.get("window_id") or window.get("handle")
                    identity = window.get("identity") or {}
                    current_pid = window.get("pid") or identity.get("window_pid")
                    if (
                        current_hwnd is None
                        or current_pid is None
                        or str(native_health.get("bound_hwnd")) != str(current_hwnd)
                        or str(native_health.get("bound_pid")) != str(current_pid)
                    ):
                        raise RuntimeError("native event watcher is not bound to the current exact Windows attachment")

            generation = (
                native_health.get("generation") if native_health is not None else getattr(candidate, "generation", None)
            )
            self._event_watcher = candidate
            self._event_stream_binding = {
                "epoch": stream_epoch,
                "generation": generation,
                "backend": (native_health.get("backend") if native_health is not None else type(self.backend).__name__),
            }
            binding["accepting"] = True
            self.event_journal.set_source("native", type(self.backend).__name__)
        except Exception as exc:
            binding["accepting"] = False
            if candidate is not None:
                try:
                    stop = getattr(candidate, "stop", None)
                    if callable(stop):
                        stop()
                except Exception:
                    pass
                if getattr(self.backend, "_semantic_event_watcher", None) is candidate:
                    setattr(self.backend, "_semantic_event_watcher", None)
                    if hasattr(self.backend, "_event_watcher_generation"):
                        setattr(self.backend, "_event_watcher_generation", None)
            self._event_watcher = None
            self._event_stream_binding = None
            # Transient native errors remain retryable. A backend may instead
            # select a stable polling profile whose listener registration is
            # known to make authoritative reads unbounded; latch that profile
            # until the next attach.
            self._event_start_attempted = bool(getattr(self.backend, "_event_stream_poll_only_reason", ""))
            self._last_watcher_error = str(exc)
            self.event_journal.set_source("unavailable", type(self.backend).__name__, str(exc))

    @property
    def advertised_commands(self) -> tuple[str, ...]:
        """Return the exact command surface available in the current process."""

        return advertised_command_names(self.COMMAND_SPECS, self)

    def _hello(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Answer the protocol handshake: declare server version, check floor.

        Clients that declare nothing are served (``compat: "undeclared"``);
        a declared ``client_protocol`` below ``MIN_CLIENT_PROTOCOL`` raises
        ``ProtocolError``; one newer than the server is served with a warning.
        """
        client_protocol = request.get("client_protocol")
        compat = "undeclared"
        warning = None
        if client_protocol is not None:
            if isinstance(client_protocol, bool) or not isinstance(client_protocol, int) or client_protocol < 0:
                raise ScriptError("client_protocol must be a non-negative integer")
            if client_protocol < self.MIN_CLIENT_PROTOCOL:
                raise ProtocolError(
                    f"client protocol {client_protocol} is below the minimum "
                    f"{self.MIN_CLIENT_PROTOCOL} supported by server protocol "
                    f"{self.PROTOCOL_VERSION}"
                )
            if client_protocol > self.PROTOCOL_VERSION:
                compat = "newer-than-server"
                warning = (
                    f"client protocol {client_protocol} is newer than server "
                    f"protocol {self.PROTOCOL_VERSION}; newer commands will "
                    f"fail as unknown"
                )
            else:
                compat = "ok"
        self._record_event(
            {
                "command": "hello",
                "status": "ok",
                "client_protocol": client_protocol,
                "compat": compat,
            }
        )
        commands = list(self.advertised_commands)
        qualification_commands = [command for command in commands if command.startswith("_qualification_")]
        result: Dict[str, Any] = {
            "status": "ok",
            "protocol": self.PROTOCOL_VERSION,
            "min_client_protocol": self.MIN_CLIENT_PROTOCOL,
            "commands": commands,
            "client_protocol": client_protocol,
            "compat": compat,
            "runtime_provenance": self.runtime_provenance(),
            "qualification_commands": qualification_commands,
        }
        if warning is not None:
            result["warning"] = warning
        return result

    def latest_state(self) -> Dict[str, Any]:
        """Read this process's last full-observation summary file cheaply.

        Returns the parsed JSON of ``<self.output>/latest.json``, which is
        written by :meth:`observe` only after a full capture (the
        incremental path at :meth:`_observe_since` does not touch it). A file
        left by an earlier process is deliberately ignored: persisted output
        is not proof that this session has an in-memory scene.

        The success wrapper includes ``snapshot_current`` plus scene/event
        revisions so callers can distinguish cheap historical orientation
        from a synchronized live scene.
        """
        target = self.output / "latest.json"
        marker = self._latest_state_marker
        if marker is None:
            result: Dict[str, Any] = {
                "status": "not_found",
                "path": str(target),
                "reason": "no full observation has run in this session",
            }
            if target.exists():
                result["ignored_prior_session_file"] = True
            return result
        if not target.exists():
            return {"status": "not_found", "path": str(target)}
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "status": "parse_error",
                "path": str(target),
                "error": f"{type(exc).__name__}: {exc}",
            }
        if not isinstance(data, dict):
            return {
                "status": "parse_error",
                "path": str(target),
                "error": (f"latest.json root is {type(data).__name__}, expected object"),
            }
        revision_raw = data.get("revision")
        revision = revision_raw if isinstance(revision_raw, int) else None
        output_raw = data.get("output")
        expected_observation = Path(str(marker["output"])).expanduser().resolve()
        expected_revision = marker.get("revision")
        if (
            not isinstance(output_raw, str)
            or Path(output_raw).expanduser().resolve() != expected_observation
            or revision != expected_revision
        ):
            return {
                "status": "stale_state",
                "path": str(target),
                "error": ("latest.json does not identify this session's latest observation"),
                "expected_output": str(expected_observation),
                "expected_revision": expected_revision,
                "data": data,
                "revision": revision,
            }
        health = self.event_journal.health()
        current_revision = int(health.get("revision", self._scene_revision))
        scene_stale = bool(
            health.get("resync_required") or self._scene_revision < current_revision or self._mutation_scene_dirty
        )
        return {
            "status": "ok",
            "path": str(target),
            "data": data,
            "revision": revision,
            "scene_revision": self._scene_revision,
            "current_revision": current_revision,
            "scene_stale": scene_stale,
            "snapshot_current": bool(revision is not None and revision == self._scene_revision and not scene_stale),
        }

    def _begin_window_inventory_mutation(self) -> None:
        """Make every inventory read fresh for one mutation scope.

        Scopes are reference-counted because protocol commands such as
        ``perform`` call public action methods internally. A nested action
        must not unlock the outer multi-step command when it returns.
        """
        self._windows_inventory_ts = 0.0
        self._windows_inventory_mutation_depth += 1
        self._windows_inventory_locked = True

    def _end_window_inventory_mutation(self) -> None:
        depth = max(0, self._windows_inventory_mutation_depth - 1)
        self._windows_inventory_mutation_depth = depth
        self._windows_inventory_locked = depth > 0

    def process(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(request, dict):
            raise ScriptError("request must be a JSON object")
        if self.closed:
            # Before the journal, the authority layer and every backend
            # read: a session that has begun closing holds resources in
            # whatever state its teardown reached, and none of them is
            # used again.
            return self._closed_session_response(request.get("command"))
        # Every command this session issues is owned by THIS session's
        # output for its whole duration, so a worker shared with another
        # session still files each record under the caller that produced
        # it. One entry point covers every command; a field on the client
        # could not, because the client cannot tell its callers apart.
        from .platform.a11y_client import focus_journal_owner

        with focus_journal_owner(str(self.output / "focus-journal.jsonl")):
            return self._process_owned(request)

    def _process_owned(self, request: Dict[str, Any]) -> Dict[str, Any]:
        command = request.get("command")
        spec = self.COMMAND_SPEC_BY_NAME.get(command) if isinstance(command, str) else None
        if spec is not None and spec.guards_window_inventory(request):
            # The registry preserves the exact historical guard independently
            # from semantic mutation classification. Mutations may change the
            # window set, and guarded multi-step flows require fresh inventory.
            self._begin_window_inventory_mutation()
            try:
                return self._process_inner(request, command)
            finally:
                self._end_window_inventory_mutation()
        return self._process_inner(request, command)

    def _process_inner(self, request: Dict[str, Any], command: Any) -> Dict[str, Any]:
        if not (
            command == "attach"
            or (command == "act" and self._is_target_selection(request.get("action")))
        ):
            return self._process_journaled(request, command)
        # A persistent target selection stays provisional through the WHOLE
        # public call: the command itself, its automatic observation, the
        # response's finalization and the durable journal record. Only when
        # all of that returned is the new binding committed; a failure at any
        # point - a journal write included - restores the previous binding,
        # epoch, execution surface and watcher before it propagates.
        with self._attachment_transaction() as txn:
            response = self._process_journaled(request, command)
            txn["committed"] = True
        return response

    def _process_journaled(self, request: Dict[str, Any], command: Any) -> Dict[str, Any]:
        _t0 = time.monotonic()
        self._selector_save_warning = None
        rj_id = self._runjournal.record_request(command, request)
        _t1 = time.monotonic()
        revision_before = self._scene_revision
        _rj_started = time.monotonic()
        # Journaled as the caller sent it; admitted and dispatched as the
        # request that does what it asks, where a click on an option of an
        # open dropdown would leave its list showing, or a select_option sent
        # to the option would be dispatched on it as on a combo box.
        carried_out_as: Optional[Dict[str, Any]] = None
        rewritten = self._option_choice_as_select_option(command, request)
        if rewritten is not None:
            request, carried_out_as = rewritten
        # One MCP request is one scope, and it is created HERE rather than
        # inside the command: a command's own scope dies as its `with` unwinds,
        # so an exception raised after a real dispatch reached the journal with
        # no scope left to ask, and the durable record said NO over a desktop
        # that had been touched. The command joins this scope; the journal
        # still has it when it authors the error entry.
        from .platform.dispatch_scope import (
            attach_execution_evidence,
            publish_execution,
            request_scope,
        )
        with request_scope() as _dispatch_scope:
            try:
                # Layer 1 of the exact-authority contract: an effectful
                # command is admitted before anything else runs. A denial
                # is the response (nothing ran, not even the binding probe);
                # a grant is installed as the ambient authority every
                # effect sink validates against.
                with self._operation_authority(command, request) as operation:
                    if operation is not None and operation.refusal is not None:
                        response = operation.refusal
                        if command == "attach" and isinstance(response, dict):
                            # Refused at admission: no selection ran, so the
                            # binding held before this request is untouched.
                            # Stated, so a federated router restores the lane
                            # it cleared for the switch (it restores only on
                            # this receipt) instead of losing the attachment.
                            response = {**response, "binding_preserved": True}
                    else:
                        response = self._exact_binding_refusal(command, request)
                    if response is None:
                        try:
                            response = self._dispatch_command(command, request)
                        except ExactBindingRefused as refused:
                            # Raised inside an operation. Before any dispatch it
                            # is the safe not-applied refusal; after one, the
                            # request's own evidence says input already left,
                            # and the refusal must not rewrite that as nothing.
                            if _dispatch_scope.evidence().dispatched is False:
                                response = self._exact_binding_envelope(refused)
                            else:
                                response = self._exact_binding_post_dispatch_envelope(
                                    refused.refusal
                                )
                        except AuthorityRefusedError as refused:
                            # Layer 2 refused inside the operation: an effect
                            # sink found the grant does not cover what it was
                            # about to produce. Same discipline as above.
                            response = sink_refusal_envelope(
                                refused, dispatched=_dispatch_scope.evidence().dispatched,
                                owner=self.session_owner,
                            )
                # The receipt is attached AFTER the operation context closed:
                # the grant is retired (locally and at the worker) by then,
                # so the published receipt carries `remote_retirement`.
                if operation is not None:
                    response = operation.attach(response)
                if carried_out_as is not None and isinstance(response, dict):
                    response["carried_out_as"] = carried_out_as
            except BaseException as exc:
                # `BaseException`, not `Exception`: a cancellation raised
                # after a real write is exactly the case where the durable
                # record matters most, and letting it unwind uncaught left
                # the journal with no entry and the caller with no
                # snapshot - a request that touched the desktop and said
                # nothing anywhere. The exception is re-raised unchanged.
                # The snapshot rides the exception out of the request scope.
                # The journal below can still read the live scope, but the
                # typed client error, the MCP error projection and every
                # replay consumer are downstream of this unwind and would
                # otherwise see nothing - which reads as a known NO over a
                # desktop this request may really have touched.
                attach_execution_evidence(exc, _dispatch_scope.evidence())
                self._runjournal.record_error(
                    rj_id,
                    command,
                    f"{type(exc).__name__}: {exc}",
                    revision_before=revision_before,
                    revision_after=self._scene_revision,
                    elapsed=time.monotonic() - _rj_started,
                    exception=exc,
                    request=request,
                )
                raise
        _t2 = time.monotonic()
        # One publication point for the WHOLE public surface. `act`, `type`,
        # `fill_form`, `recover` and `scroll_into_view` also publish their own
        # slice at their own return boundary, but they are five of the
        # commands that can reach a primitive: `perform`, `attach` when it
        # really activates, the launch/close lifecycle, activation and the
        # opt-in compositor mutation tools all dispatch too, and each one
        # decorated separately is a list that drifts. The join is monotone,
        # so a command that already published its own evidence keeps it.
        if isinstance(response, dict):
            publish_execution(response, _dispatch_scope.evidence())
        self._runjournal.record_response(
            rj_id,
            command,
            response,
            revision_before=revision_before,
            revision_after=self._scene_revision,
            elapsed=time.monotonic() - _rj_started,
        )
        _t3 = time.monotonic()
        if command == "observe" and isinstance(response, dict):
            # Interior receipts: attribute
            # the ~12-14ms inside dispatch that the bundle (20.5ms) and
            # post_timing (~4ms) do not cover.
            response["session_timing"] = {
                "journal_request_ms": round((_t1 - _t0) * 1000.0, 3),
                "dispatch_ms": round((_t2 - _t1) * 1000.0, 3),
                "journal_response_ms": round((_t3 - _t2) * 1000.0, 3),
            }
        # One choke point for every transport: fold the completed command
        # into the ledger, then publish it. Recording happens after the
        # command's own receipt exists, so the ledger never predicts an
        # outcome - it only reports what the receipt already proved.
        self.ledger.record(
            command,
            request,
            response,
            revision_before=revision_before,
            revision_after=self._scene_revision,
        )
        if isinstance(response, dict):
            ledger = self.ledger.snapshot()
            if ledger is not None:
                response["ledger"] = ledger
        # Every command that learns selectors (`act`, `type`, `fill_form`,
        # `perform`, `recall`) reaches the store through the session, so one
        # place reports a failed write, beside the result it did not change.
        selector_warning, self._selector_save_warning = self._selector_save_warning, None
        if selector_warning and isinstance(response, dict):
            existing_warning = response.get("warning")
            response["warning"] = (
                f"{existing_warning}; {selector_warning}" if existing_warning else selector_warning
            )
        return response

    def _dispatch_command(self, command: str, request: Dict[str, Any]) -> Dict[str, Any]:
        """Select and invoke the command's typed registry adapter."""

        return dispatch_registered_command(
            self,
            self.COMMAND_SPEC_BY_NAME,
            command,
            request,
            self.COMMANDS,
        )

    def _handle_history(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch a history query against the session's indexed artifacts.

        This is a read-only public session command.  It rebuilds a disposable
        index from the append-only source journals for every request so query
        results never depend on stale derived state.
        """
        from .history.index import HistoryIndex
        from .history import api as history_api
        from .history.fingerprints import session_fingerprint
        from .history.locator import SemanticLocator

        query = request.get("query", "")
        rj_path = self.output / "runjournal.jsonl"
        if query == "request_status":
            from .runjournal import reconcile_runjournal_request

            request_id = request.get("request_id")
            if not isinstance(request_id, str) or not request_id:
                return {
                    "status": "error",
                    "error": "request_status requires a non-empty request_id",
                }
            return {
                "status": "ok",
                "request": reconcile_runjournal_request(rj_path, request_id),
            }
        idx = HistoryIndex(
            ":memory:",
            event_dir=self.output if (self.output / "events.jsonl").exists() else None,
            runjournal_path=rj_path if rj_path.exists() else None,
        )
        idx.build_from_sources()

        try:
            integrity = history_api.history_integrity(idx)

            def _locator() -> SemanticLocator:
                loc = request.get("locator", {})
                if not isinstance(loc, dict):
                    raise ValueError("locator must be an object")
                ancestry = loc.get("ancestry") or ()
                if not isinstance(ancestry, (list, tuple)):
                    raise ValueError("locator.ancestry must be an array")
                return SemanticLocator(
                    name=str(loc.get("name", "")),
                    role=str(loc.get("role", "")),
                    ancestry=tuple(str(item) for item in ancestry),
                    source=str(loc.get("source", "")),
                )

            def _revision_range() -> Optional[tuple[int, int]]:
                raw = request.get("revision_range")
                if raw is None:
                    return None
                if not isinstance(raw, (list, tuple)) or len(raw) != 2:
                    raise ValueError("revision_range must be [start, end]")
                return int(raw[0]), int(raw[1])

            if query == "events_since":
                result = history_api.events_since(
                    idx,
                    since_revision=request.get("since_revision", 0),
                    limit=request.get("limit", 500),
                )
                return {"status": "ok", **result.to_dict()}
            elif query == "events_for":
                events = history_api.events_for(
                    idx,
                    _locator(),
                    revision_range=_revision_range(),
                )
                return {
                    "status": "ok",
                    "events": events,
                    "count": len(events),
                    "integrity": integrity,
                }
            elif query == "actions_for":
                actions = history_api.actions_for(
                    idx,
                    _locator(),
                    revision_range=_revision_range(),
                )
                return {
                    "status": "ok",
                    "actions": actions,
                    "count": len(actions),
                    "integrity": integrity,
                }
            elif query == "action_slice":
                slice_ = history_api.action_slice(idx, request.get("action_id", ""))
                return {"status": "ok", **slice_.to_dict(), "integrity": integrity}
            elif query == "changes_between":
                report = history_api.changes_between(
                    idx,
                    request.get("revision_a", 0),
                    request.get("revision_b", 0),
                )
                return {"status": "ok", **report.to_dict(), "integrity": integrity}
            elif query == "explain_state":
                locator = _locator() if "locator" in request else None
                revision = request.get("revision")
                if locator is None and revision is None:
                    raise ValueError("explain_state requires locator or revision")
                slice_ = history_api.explain_state(
                    idx,
                    locator=locator,
                    revision=int(revision) if revision is not None else None,
                )
                return {"status": "ok", **slice_.to_dict(), "integrity": integrity}
            elif query == "fingerprint":
                fp = session_fingerprint(idx, run_id=request.get("run_id"))
                return {"status": "ok", **fp.to_dict(), "integrity": integrity}
            else:
                return {"status": "error", "error": f"unknown history query: {query}"}
        except (TypeError, ValueError) as exc:
            return {"status": "error", "error": str(exc)}
        finally:
            idx.close()

    def serve(
        self,
        input_stream: TextIO,
        output_stream: TextIO,
        *,
        initial_observation: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Serve newline-delimited JSON requests until ``close`` or EOF."""
        from .sdk.client import InProcessClient, serve_jsonl

        serve_jsonl(
            InProcessClient(self),
            input_stream,
            output_stream,
            initial_status=self.status(),
            initial_observation=initial_observation,
        )

    @property
    def close_state(self) -> str:
        """``open``; ``closing`` - :meth:`close` began and has not released
        everything (it was stopped; call it again); ``closed``."""
        if not self.closed:
            return "open"
        return "closed" if self._close_finished else "closing"

    def _closed_session_response(self, command: Any) -> Dict[str, Any]:
        """What a closed session answers: nothing ran and nothing was read."""
        if command == "close":
            # Asking a closed session to close is not an error.
            return {"closing": True, "status": {"closed": True, "close_state": self.close_state}}
        unfinished = self.close_state != "closed"
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": "session_closed",
            "refusal": {
                "code": "session_closed",
                "message": (
                    "this session has been closed, so the command did not run: "
                    "nothing was read, dispatched or recorded"
                    + (
                        ". Its teardown was stopped before it finished; closing "
                        "the session again releases what it still holds"
                        if unfinished
                        else ""
                    )
                    + ". Start a new session to continue"
                ),
                "retryable": False,
                "close_state": self.close_state,
            },
        }

    def close(self) -> None:
        """Close owned session resources. Safe to call repeatedly.

        ``closed`` is set as soon as shutdown is committed, and from then
        on :meth:`process` refuses. Everything after it releases one owned
        resource per step, each step safe to repeat; a close that was
        stopped part-way - by an interruption or by a step that raised -
        leaves ``close_state`` at ``closing``, and calling ``close`` again
        runs the remaining steps instead of returning early with the rest
        still held.
        """
        if self._close_finished:
            return
        if not self.closed:
            cleanup_active = getattr(self.backend, "cleanup_active_activation", None)
            if callable(cleanup_active):
                try:
                    cleanup = cleanup_active(timeout=5.0)
                    if isinstance(cleanup, dict):
                        self._record_event(
                            {
                                "command": "close_activation",
                                "status": cleanup.get("status"),
                                "shutdown": True,
                                "receipt": cleanup,
                            }
                        )
                except Exception as exc:
                    self._record_event(
                        {
                            "command": "close_activation",
                            "status": "cleanup_failed",
                            "shutdown": True,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
            # A closing session must not leave an armed native popup watcher.
            self._dispose_popup_selection("session_closed")
            self.closed = True
        # Before the platform (and its worker) stops: an operation still in
        # flight on another thread loses its helper domain here, not later.
        self._dispose_helper_domains()
        self._retire_event_stream()
        self._platform.close()
        self._a11y_client = None
        self.event_journal.close()
        self._runjournal.finish()
        self.logger.close()
        self._close_finished = True

    def _resolve_verbosity(self, override: Optional[str]) -> str:
        """Return the effective response verbosity for one request."""
        if override is None:
            return self.verbosity
        if override not in self.VERBOSITY_LEVELS:
            raise ScriptError(f"unknown verbosity {override!r}; expected one of {', '.join(self.VERBOSITY_LEVELS)}")
        return override


    def _current_window(self) -> Dict[str, Any]:
        try:
            window = self.backend.get_window_info() or {}
        except Exception as exc:
            return {"error": str(exc)}
        # Semantic authority and deep-find compare window generation; a
        # provider that omits it must not diverge from the backend's counter.
        if window.get("generation") is None:
            window["generation"] = int(getattr(self.backend, "window_generation", 0))
        self._remember_window(window)
        return window

    def _refresh_input_state(self) -> Dict[str, Any]:
        """Retain safe cursor and clipboard metadata from capable backends.

        The clipboard read goes through the owning app over X11 and can be
        slow (large selections, hung owner), so it is refreshed at most once
        per ``_CLIPBOARD_TTL_SECONDS``; the cursor read is its own exec and
        is likewise capped at ``_CURSOR_TTL_SECONDS``.
        """
        now = time.monotonic()
        cursor_getter = getattr(self.backend, "get_cursor_state", None)
        if callable(cursor_getter):
            if self.cursor_state is None or now - self._cursor_state_at >= _CURSOR_TTL_SECONDS:
                try:
                    cursor = cursor_getter()
                    if isinstance(cursor, dict):
                        self.cursor_state = cursor
                        self._cursor_state_at = now
                except Exception:
                    pass
        clipboard_getter = getattr(self.backend, "get_clipboard_state", None)
        if callable(clipboard_getter):
            now = time.monotonic()
            if self.clipboard_state is None or now - self._clipboard_state_at >= _CLIPBOARD_TTL_SECONDS:
                try:
                    clipboard = clipboard_getter(include_text=False)
                    if isinstance(clipboard, dict):
                        self.clipboard_state = clipboard
                        self._clipboard_state_at = now
                except Exception:
                    pass
        return {
            "cursor": self.cursor_state,
            "clipboard": self.clipboard_state,
        }

    def _sync_active_window(self, windows: Optional[List[Dict[str, Any]]] = None) -> bool:
        """Follow an associated surface; leave a vanished one only along its links.

        ``windows`` optionally supplies the caller's already-fetched
        inventory (observe shares one snapshot per command); when omitted,
        the inventory is listed fresh.  Returns True when the active window
        was switched, so callers can judge whether a pre-switch inventory
        is still receipt-fresh.

        A live surface follows a focused surface associated with it
        (:meth:`_is_associated_surface`: an owner link) and nothing else. An
        unowned modal or dialog of the same process is not associated: focus,
        modality and the shared process do not transfer the attachment.
        Observation reports it - ``modal_stack``,
        ``dialogs`` - and an explicit ``attach`` binds it. A surface whose
        window is gone is left only along a link it carried: its owner (a
        closed dialog returns to the window it belonged to), a focused window
        it owns, the surface synchronization followed it from, or - under an
        exact binding - A itself. A focused survivor or "the first normal
        window" has no link to the attachment, so the surface stays on the
        vanished window instead of retargeting the next operation:
        with or without an exact binding, losing the attached window never
        becomes a switch to another one. Only an explicit attach binds it.
        A paired binding comes back to its window paired: selecting the
        window again clears the frame pinned beside it, which is put back
        before anything reads the surface (``_keep_paired_frame``).
        """
        if pending_close_recipient(self) is not None or (
            getattr(self.backend, "_pending_native_closes", None) and getattr(self, "_attach_txn", None) is not None
        ):
            # list_windows/modal_stack still report associated dialogs. Do not
            # adopt one, even transiently: switch_window adopts before focusing.
            return False
        list_windows = getattr(self.backend, "list_windows", None)
        switch_window = getattr(self.backend, "switch_window", None)
        if not list_windows or not switch_window:
            return False
        if windows is None:
            try:
                windows = list_windows()
            except Exception:
                return False
        if not windows:
            return False
        # The backend's own execution-surface identity is the value
        # ``get_window_info()`` echoes back; reading it skips a per-window
        # probe chain, and it outlives the window it names (a destroyed
        # window's info read fails - on Windows its UIA element raises - while
        # the identity the backend adopted stays). Backends exposing none
        # still get the full info call.
        current_id = self._execution_surface_id() or None
        atspi_title = getattr(self.backend, "_atspi_window_title", "")
        if current_id is None and atspi_title:
            return False
        if current_id is None:
            try:
                current = self.backend.get_window_info() or {}
            except Exception:
                current = {}
            current_id = current.get("window_id") or current.get("handle")
        live_by_id = {
            str(window.get("window_id") or window.get("handle")): window
            for window in windows
            if window.get("window_id") is not None or window.get("handle") is not None
        }
        focused = next((window for window in windows if window.get("focused")), None)
        current_live = current_id is not None and str(current_id) in live_by_id
        if focused is not None and not self._is_associated_surface(
            focused, str(current_id), live_by_id,
        ):
            # A focused sibling top-level of the same process is not "a
            # focused dialog": following it silently rebound an exact
            # attachment to another window on the next observe. Nor is a
            # modal or dialog that names no owner, nor whatever takes focus
            # after the surface's own window is gone.
            focused = None
        candidate = focused
        binding = self.exact_binding_state()
        self._navigation_observation = None
        if (
            binding is not None
            and current_live
            and not self._inventory_lineage(live_by_id[str(current_id)], live_by_id)
        ):
            # The surface was left on a window without A's authority (a
            # temporary visit that was refused before it acquired any):
            # resynchronize to the still-live bound window rather than keep
            # refusing from there. Whatever holds focus is navigation only.
            bound_row = live_by_id.get(str(binding["native_id"]))
            if bound_row is not None:
                candidate = bound_row
        followed_from = getattr(self, "_followed_from", None)
        if followed_from is None:
            followed_from = self._followed_from = {}
        if candidate is None and not current_live:
            # The surface's window is gone (or was never read): only a link
            # the vanished surface carried leads anywhere. No survivor, focus
            # holder or "first normal window" inherits it.
            historical = self.known_windows.get(str(current_id), {})
            for link in (
                historical.get("transient_for") or historical.get("owner_window"),
                followed_from.get(str(current_id)),
            ):
                if link is not None and str(link) in live_by_id:
                    candidate = live_by_id[str(link)]
                    break
            if candidate is None and binding is not None:
                # Under an exact binding the way back is A itself.
                candidate = live_by_id.get(str(binding["native_id"]))
        candidate_id = (candidate or {}).get("window_id") or (candidate or {}).get("handle")
        if (
            binding is not None
            and candidate is not None
            and candidate_id is not None
            and not self._inventory_lineage(candidate, live_by_id)
        ):
            # Navigation may observe B (a survivor, a window reached along a
            # stale link); it may not make B the execution surface under A's
            # authority. Only an explicit attach does that.
            self._navigation_observation = {
                "window_id": candidate_id,
                "title": candidate.get("title"),
                "authorized": False,
            }
            return False
        switched = False
        if candidate_id is not None and str(candidate_id) != str(current_id):
            if pending_close_recipient(self, candidate_id) is not None:
                return False
            if current_live and candidate is focused:
                # Followed from a live surface: the way back once it closes.
                followed_from[str(candidate_id)] = str(current_id)
            try:
                switch_window(window_id=candidate_id)
                switched = True
            except Exception:
                pass
        # This switch back to the bound window, or an act's visit that named
        # it, selected the window again and cleared a paired binding's frame.
        self._keep_paired_frame()
        return switched

    def _is_associated_surface(
        self,
        window: Dict[str, Any],
        current_id: str,
        live_by_id: Dict[str, Dict[str, Any]],
    ) -> bool:
        """True when ``window`` has an owner link to the bound window.

        Associated means an owner link (``transient_for``/``owner_window``)
        in either direction, so focus may return from a dialog to its owner.
        Nothing else associates: a normal top-level without one is a
        sibling, and a modal or dialog that names no owner is not the bound
        window's either - focus, modality and the shared process are not a
        link.
        """
        def owner_of(row: Dict[str, Any]) -> Optional[str]:
            owner = row.get("transient_for") or row.get("owner_window")
            return str(owner) if owner is not None else None

        window_id = str(window.get("window_id") or window.get("handle"))
        if owner_of(window) == current_id:
            return True
        current = live_by_id.get(current_id) or self.known_windows.get(current_id, {})
        return owner_of(current) == window_id

    def _remember_window(self, window: Dict[str, Any]) -> None:
        if not window or window.get("error"):
            return
        if not (window.get("window_id") or window.get("handle") or window.get("title")):
            return
        key = str(window.get("window_id") or window.get("handle") or window.get("title") or "unknown")
        now = time.time()
        previous = self.known_windows.get(key, {})
        self.known_windows[key] = {
            **previous,
            **window,
            "key": key,
            "first_seen": previous.get("first_seen", now),
            "last_seen": now,
            "present": True,
        }

    def _reconcile_windows(self, windows: List[Dict[str, Any]]) -> None:
        """Merge a live inventory and mark historical windows no longer present.

        ``known_windows`` remains useful as session history, while modal/brief
        projections only consider entries whose latest full inventory says
        they are still on screen.
        """
        live_keys = {
            str(window.get("window_id") or window.get("handle") or window.get("title") or "unknown")
            for window in windows
            if window and not window.get("error")
        }
        for key, known in self.known_windows.items():
            known["present"] = key in live_keys
        for window in windows:
            self._remember_window(window)

    @staticmethod
    def _write_response(stream: TextIO, response: Dict[str, Any]) -> None:
        stream.write(json.dumps(response, ensure_ascii=False, default=str) + "\n")
        stream.flush()
