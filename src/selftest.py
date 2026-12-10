"""One-command release-readiness self-test.

``.venv/bin/python -m src doctor --self-test --json`` drives this module.
It answers the question a fresh installation actually has: "what works HERE,
right now, and if something does not — what exact repair does it need?"

Design contract:

- **Profile-truthful, not everything-green.** Every check is a receipt with a
  verdict from {``pass``, ``pass_refused``, ``fail``, ``not_run``}. A route
  the detected profile cannot have (portal ScreenCast on WSLg) is
  ``pass_refused`` — the probe's honesty passing — never a red mark and never
  a silent skip. ``not_run`` always carries a reason.
- **The live slice goes through the real session protocol** — ``DesktopSession``
  with the Linux backend, the same dispatch path MCP/stdio/replay use.
- **Cold attachment uses the typed public contract** — ``windows`` followed by
  the exact returned ``attach`` selector, never PID translation or guessing.
- **Serial execution only.** Running inside pytest-xdist workers is refused
  with a receipt (exit code 2).

Exit codes: 0 = all checks pass or pass_refused; 1 = at least one ``fail``;
2 = environment refusal (e.g. parallelism guard, or an interpreter that is
not running on Linux - :func:`check_platform_guard`).
"""

from __future__ import annotations

from collections import OrderedDict
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_APP = Path(__file__).resolve().parent / "fixture_app" / "fixture_app.py"
FIXTURE_WINDOW_TITLE = "VulcansTrace Fixture"

SELF_TEST_VERSION = 1

VERDICT_PASS = "pass"
VERDICT_PASS_REFUSED = "pass_refused"
VERDICT_FAIL = "fail"
VERDICT_NOT_RUN = "not_run"

# Verdicts that satisfy "this host is ready" (portal routes
# pass_refused on WSLg; not_run never counts as green).
_OK_VERDICTS = frozenset({VERDICT_PASS, VERDICT_PASS_REFUSED})

EXPECTED_FIXTURE_CONTROLS = {
    ("Feature toggle", "toggle button"),
    ("Fixture input", "edit"),
    ("Reflect text", "button"),
}
STATUS_PREFIX = "status:"
SELF_TEST_PORTAL_DEADLINE_S = 30.0


def _receipt(
    check: str,
    verdict: str,
    detail: str = "",
    *,
    reason: str = "",
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One self-test check result. Every verdict is visible, never silent."""
    return {
        "check": check,
        "verdict": verdict,
        "detail": detail,
        "reason": reason,
        "evidence": evidence or {},
    }

# ── Phase timing receipt ─────────────────────────────────────────────────

# Ordered phase names. These are the contract names the self-test report
# emits; every name must match the actual work it encloses. The phase
# boundary itself is the only timing observation — no sleeps, probes, or
# deadline/control-flow changes are introduced.
PHASE_FIXTURE_READY = "fixture_ready"
PHASE_SESSION_PLATFORM_STARTUP = "session_platform_startup"
PHASE_WINDOW_DISCOVERY = "window_discovery"
PHASE_ATTACH = "attach"
PHASE_SEMANTIC_READINESS = "semantic_readiness"
PHASE_INITIAL_OBSERVE_CAPTURE = "initial_observe_capture"
PHASE_REVERSIBLE_ACTIONS_INPUT = "reversible_actions_input"
PHASE_TEARDOWN = "teardown"
PHASE_LIVE_SLICE_TOTAL = "live_slice_total"

# Canonical order in which phase timings appear in the receipt.
_LIVE_SLICE_PHASES = (
    PHASE_FIXTURE_READY,
    PHASE_SESSION_PLATFORM_STARTUP,
    PHASE_WINDOW_DISCOVERY,
    PHASE_ATTACH,
    PHASE_SEMANTIC_READINESS,
    PHASE_INITIAL_OBSERVE_CAPTURE,
    PHASE_REVERSIBLE_ACTIONS_INPUT,
    PHASE_TEARDOWN,
    PHASE_LIVE_SLICE_TOTAL,
)


class _PhaseTimer:
    """Additive monotonic phase timer.

    Each ``mark(name)`` records the elapsed milliseconds since the previous
    boundary (or, for ``name == PHASE_LIVE_SLICE_TOTAL``, since the timer
    was constructed). Values are non-negative floats rounded to three
    decimal places. The instrument never sleeps, probes, or alters
    deadlines — it only reads ``time.monotonic()`` at the points the
    caller chose to mark.

    The ``clock`` parameter exists for deterministic tests; production
    code never passes it.
    """

    def __init__(self, *, clock: Optional[Any] = None) -> None:
        self._clock = clock if clock is not None else time.monotonic
        self._start = self._clock()
        self._last = self._start
        self._durations: Dict[str, float] = {}

    def mark(self, name: str) -> float:
        now = self._clock()
        if name == PHASE_LIVE_SLICE_TOTAL:
            elapsed_ms = max(0.0, (now - self._start) * 1000.0)
        else:
            elapsed_ms = max(0.0, (now - self._last) * 1000.0)
        self._durations[name] = round(elapsed_ms, 3)
        self._last = now
        return self._durations[name]

    def begin(self) -> float:
        """Return a clock boundary for work that must be measured afterward."""
        return self._clock()

    def finish(self, name: str, started: float) -> float:
        """Record one exact phase span from ``started`` to the current clock."""
        now = self._clock()
        elapsed_ms = max(0.0, (now - started) * 1000.0)
        self._durations[name] = round(elapsed_ms, 3)
        self._last = now
        return self._durations[name]

    def durations_ms(self) -> "OrderedDict[str, float]":
        out: "OrderedDict[str, float]" = OrderedDict()
        for name in _LIVE_SLICE_PHASES:
            if name in self._durations:
                out[name] = self._durations[name]
        for name, value in self._durations.items():
            if name not in out:
                out[name] = value
        return out


def _attach_live_slice_timings(
    checks: List[Dict[str, Any]], phase_timer: _PhaseTimer
) -> None:
    """Attach finalized timings to the most recent live-slice receipt."""
    for check in reversed(checks):
        if check.get("check") != "live_slice":
            continue
        evidence = check.setdefault("evidence", {})
        evidence["phase_timings_ms"] = dict(phase_timer.durations_ms())
        return



# ── runtime parallelism guard ───────────────────────────────────

def check_parallelism_guard(
    env: Optional[Dict[str, str]] = None,
    *,
    qualified_workers: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Refuse to run under pytest-xdist workers (any count).

    Returns a refusal receipt when xdist worker context is detected, else
    None. Parallel self-tests were rejected: the
    repository default is serial; any future parallel runner must use a
    fixed, bounded worker count, prove non-nesting, and pass repeated
    resource/teardown qualification before becoming opt-in. Until such a
    chapter closes, the ``--qualified-workers`` option is not_qualified.
    """
    if qualified_workers is not None:
        return {
            "refused": True,
            "reason": "qualified_workers_not_qualified",
            "detail": (
                f"--qualified-workers {qualified_workers} was requested, but "
                "bounded desktop-test parallelism has not completed its "
                "non-nesting and resource-teardown qualification"
            ),
            "safe_rerun": (
                "Run the self-test serially without --qualified-workers: "
                ".venv/bin/python -m src doctor --self-test --json"
            ),
            "qualified_workers": "not_qualified",
        }

    env = dict(os.environ if env is None else env)
    worker = env.get("PYTEST_XDIST_WORKER", "")
    count = env.get("PYTEST_XDIST_WORKER_COUNT", "")
    if not worker and not count:
        return None
    return {
        "refused": True,
        "reason": "nested_or_unbounded_pytest_parallelism",
        "detail": (
            "self-test refuses to run inside pytest-xdist workers "
            "(PYTEST_XDIST_WORKER"
            + (f"={worker}" if worker else "")
            + (f", PYTEST_XDIST_WORKER_COUNT={count}" if count else "")
            + "). Live desktop checks drive a real display session and a "
            "spawned fixture app; parallel workers race for the same screen "
            "and can exhaust host resources."
        ),
        "safe_rerun": (
            "Run serially: pytest -n 0 — or outside pytest: "
            ".venv/bin/python -m src doctor --self-test --json"
        ),
        "qualified_workers": "not_qualified",
    }


def check_platform_guard(platform: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Refuse the self-test on an interpreter that is not running on Linux.

    Every stage is a Linux desktop probe (Wayland/X11 axes, AT-SPI, the GTK4
    fixture app); on Windows CPython the profile stage could not even start
    (``os.uname`` is absent), and running the rest would only report
    Linux repairs for a host they cannot apply to. No stage probes anything
    and the fixture app is not started: the refusal names the interpreter's
    own ``sys.platform`` and claims nothing else about the host. Returns
    ``None`` on Linux.
    """
    platform = sys.platform if platform is None else platform
    if platform.startswith("linux"):
        return None
    return {
        "refused": True,
        "reason": "self_test_requires_linux",
        "platform": platform,
        "detail": (
            "doctor --self-test drives its bundled GTK4 fixture over AT-SPI in a Linux desktop session; "
            f"this interpreter runs on {platform!r}, where that route does not exist, so no stage was run "
            "and the fixture app was not started"
        ),
        "safe_rerun": (
            "Run the self-test from a Linux (WSL) installation: "
            ".venv/bin/python -m src doctor --self-test --json"
        ),
    }


# ── Nested-cell detection ─────────────────────────────────────────────────


def detect_nested_cell(env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Detect nested-cell context without ever starting one.

    ``inside``: this process already runs with a cell environment (its
    WAYLAND_DISPLAY is a cell display). ``available``: a cell runtime dir
    with a live session bus exists for ``--profile nested``. Detection is
    read-only; bring-up stays an explicit user action.
    """
    env = dict(os.environ if env is None else env)
    wayland_display = env.get("WAYLAND_DISPLAY", "")
    inside = wayland_display.startswith("wayland-nested")
    candidates: List[Dict[str, str]] = []
    seen: set[Path] = set()
    for base in (Path("/tmp"), Path(env.get("XDG_RUNTIME_DIR", "/tmp"))):
        if not base.is_dir():
            continue
        for runtime_dir in base.glob("vtcu_gnome_cell_*"):
            try:
                resolved = runtime_dir.resolve()
                bus_mode = (runtime_dir / "bus").stat().st_mode
            except OSError:
                continue
            if resolved in seen or not stat.S_ISSOCK(bus_mode):
                continue
            seen.add(resolved)
            wayland_name = _cell_wayland_display(runtime_dir)
            if wayland_name:
                candidates.append({
                    "runtime_dir": str(runtime_dir),
                    "wayland_display": wayland_name,
                })
    return {
        "inside": inside,
        "wayland_display": wayland_display if inside else "",
        "available_cells": candidates,
    }


def _cell_wayland_display(runtime_dir: Path) -> str:
    """Best-effort Wayland display name for a cell runtime dir."""
    for candidate in sorted(runtime_dir.glob("wayland-nested-*")):
        if candidate.is_socket():
            return candidate.name
    return ""


def _nested_environment(
    requested: str,
    env: Optional[Dict[str, str]] = None,
) -> tuple[Dict[str, str], Optional[Dict[str, Any]]]:
    """Resolve ``--profile`` into explicit environment overrides.

    ``nested`` connects only to an already-running development cell.  It never
    starts a compositor implicitly.  ``host`` refuses when invoked from inside
    a cell because the parent session environment cannot be reconstructed
    safely from there.
    """
    current = dict(os.environ if env is None else env)
    nested = detect_nested_cell(current)
    if requested == "auto":
        return {}, None
    if requested == "host":
        if nested["inside"]:
            return {}, {
                "reason": "host_profile_unavailable_inside_nested_cell",
                "detail": (
                    "--profile host cannot escape the current nested-cell "
                    "session; run the command from the host terminal"
                ),
            }
        return {}, None
    if requested != "nested":
        return {}, {
            "reason": "unknown_profile",
            "detail": f"unsupported profile request: {requested!r}",
        }
    if nested["inside"]:
        return {}, None
    candidates = list(nested.get("available_cells") or [])
    if not candidates:
        return {}, {
            "reason": "nested_cell_not_running",
            "detail": (
                "--profile nested requires an already-running nested GNOME "
                "cell; start one with `python -m src nested-wayland-cell`"
            ),
        }
    selected = candidates[0]
    runtime_dir = str(selected["runtime_dir"])
    return {
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
        "WAYLAND_DISPLAY": str(selected["wayland_display"]),
        "XDG_SESSION_TYPE": "wayland",
        "XDG_CURRENT_DESKTOP": "GNOME",
        "GDK_BACKEND": "wayland",
    }, None


@contextmanager
def _temporary_environment(overrides: Dict[str, str]) -> Iterator[None]:
    """Apply a small environment overlay and restore the caller exactly."""
    previous = {key: os.environ.get(key) for key in overrides}
    os.environ.update(overrides)
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


# ── Stage 1: profile ──────────────────────────────────────────────────────


def _stage_profile(report: Dict[str, Any]) -> None:
    from .platform.factory import detect_display_server

    display_server = detect_display_server()
    report["display_server"] = display_server
    report["dependencies"] = {
        "gi": _check_import("gi"),
        "gtk4": _check_gtk4(),
        "mss": _check_import("mss"),
        "opencv": _check_import("cv2"),
        "numpy": _check_import("numpy"),
    }
    report["system_tools"] = {
        name: shutil.which(name) is not None
        for name in ("xdotool", "xwd", "xwininfo", "convert", "gdbus")
    }
    # Worker/bus/registry evidence is collected from the one DesktopSession
    # that drives the fixture.  Starting a disposable worker here would make
    # the probe itself perturb AT-SPI registration before the live slice.
    report["atspi_worker_alive"] = False
    report["registered_apps"] = 0
    report["accessibility_bus"] = ""
    report["atspi_diagnostics"] = ["deferred to live DesktopSession"]

    nested = detect_nested_cell()
    report["nested_cell"] = {
        "inside": nested["inside"],
        "wayland_display": nested["wayland_display"],
        "available_cell_count": len(nested.get("available_cells") or []),
    }
    receipts = (report.get("wayland_profile") or {}).get("receipts", {})
    compositor = receipts.get("compositor", {})
    is_wsl = bool(
        os.environ.get("WSL_INTEROP")
        or os.environ.get("WSL_DISTRO_NAME")
        or os.environ.get("WSLG_RUNTIME_DIR")
        or "microsoft" in os.uname().release.casefold()
    )
    if nested["inside"]:
        report["profile"] = "nested_cell"
    elif display_server == "x11" and is_wsl:
        report["profile"] = "wslg_x11_xwayland"
    elif display_server == "x11":
        report["profile"] = "linux_x11"
    elif (
        display_server == "wayland"
        and compositor.get("state") == "unknown"
        and is_wsl
    ):
        # The probe's own negative-fixture signature: WSLg weston serves
        # WAYLAND_DISPLAY but leaves XDG_CURRENT_DESKTOP unset, so no
        # compositor identity exists. Apps run under
        # XWayland here; this is the E1 host profile, NOT stock native
        # Wayland, and must never be labeled E3.
        report["profile"] = "wslg_x11_xwayland"
    elif (
        display_server == "wayland"
        and os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        and compositor.get("state") == "present"
    ):
        report["profile"] = "native_wayland"
    elif display_server == "wayland":
        report["profile"] = "unknown_wayland"
    else:
        report["profile"] = f"unknown({display_server})"


def _check_import(name: str) -> bool:
    try:
        __import__(name)
        return True
    except Exception:
        return False


def _check_gtk4() -> bool:
    """Prove that the GTK4 typelib required by the bundled fixture loads."""
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk  # noqa: F401

        return True
    except Exception:
        return False


def _probe_ocr() -> tuple[bool, str]:
    """Probe whether this lane can search text with OCR.

    Importability probe only: constructing RapidOCR loads the
    detection/recognition ONNX models (~0.3 s plus model I/O), which the
    self-test must not pay to answer a yes/no. The wheel's dependency set
    deliberately excludes RapidOCR (pyproject.toml), so an installed venv
    reports unavailable until ``rapidocr-onnxruntime`` is installed into it
    (the installed Linux lane runs without OCR).
    """
    try:
        import rapidocr_onnxruntime  # noqa: F401
    except Exception as exc:
        return False, str(exc)
    return True, ""


def _stage_wayland_axes(report: Dict[str, Any]) -> None:
    """Wayland capability profile receipts (12 axes), each self-describing."""
    from .platform.wayland_probe import probe_wayland_profile

    profile = probe_wayland_profile()
    report["wayland_profile"] = {
        "schema_version": profile.schema_version,
        "probed_at": profile.probed_at,
        "receipts": {
            axis: {
                "state": r.state,
                "value": r.value,
                "version": r.version,
                "method": r.method,
                "detail": _redact_local_paths(r.detail),
            }
            for axis, r in profile.receipts.items()
        },
    }


def _redact_local_paths(value: str) -> str:
    """Remove host-specific runtime/home paths from shareable receipts."""
    return re.sub(
        r"(?<![A-Za-z0-9_.-])/(?:home|tmp|run/user)/[^\s,;')\"]+",
        "[local-path]",
        str(value),
    )


# ── Stage 2: route checks ─────────────────────────────────────────────────


def _stage_routes(
    report: Dict[str, Any],
    checks: List[Dict[str, Any]],
    *,
    deep: bool = False,
) -> None:
    """Record only routes proven before the fixture starts.

    Screenshot and input checks are deliberately deferred to the live slice:
    package presence and portal introspection are capabilities, not successful
    frame or mutation receipts.
    """
    profile = report.get("profile", "")
    is_x11 = profile in {"wslg_x11_xwayland", "linux_x11"}
    receipts = (report.get("wayland_profile") or {}).get("receipts", {})

    if is_x11:
        checks.append(_receipt(
            "route:portal", VERDICT_PASS_REFUSED,
            "X11/XWayland profile does not activate portal services",
            reason="by design: portal services belong to the native Wayland profile",
        ))
    elif not deep:
        portal = receipts.get("portal", {})
        checks.append(_receipt(
            "route:portal", VERDICT_PASS_REFUSED,
            "portal interfaces were probed, but the consented request/response flow was not exercised",
            reason="rerun with --deep to exercise ScreenCast consent",
            evidence={
                "interface_state": portal.get("state", "unknown"),
                "method": portal.get("method", ""),
            },
        ))

    pipewire = receipts.get("pipewire", {})
    if pipewire.get("state") == "present":
        checks.append(_receipt(
            "route:pipewire", VERDICT_PASS,
            f"PipeWire socket reachable ({pipewire.get('method', '')})",
            evidence={"state": "present"},
        ))
    elif is_x11:
        checks.append(_receipt(
            "route:pipewire", VERDICT_PASS_REFUSED,
            "PipeWire not required by the X11 profile",
            reason=pipewire.get("detail", ""),
        ))
    else:
        checks.append(_receipt(
            "route:pipewire", VERDICT_FAIL,
            f"PipeWire {pipewire.get('state', 'unknown')}: "
            f"{pipewire.get('detail', '')}",
            reason="install and start PipeWire plus WirePlumber for this session",
        ))

    # Informational, never gating: the verdict is pass whether or not
    # RapidOCR is importable, so OCR availability can never decide the
    # report verdict or exit code. The boolean lands on the report itself
    # so consumers can see whether this lane can search text at all.
    ocr_available, ocr_error = _probe_ocr()
    report["ocr_available"] = ocr_available
    checks.append(_receipt(
        "ocr", VERDICT_PASS,
        (
            "RapidOCR importable; OCR text search is enabled on this lane"
            if ocr_available
            else "RapidOCR is not importable; observe and find run "
            "tree-only on this lane"
        ),
        reason="available" if ocr_available else f"unavailable: {ocr_error}",
    ))


# ── Stage 3: live vertical slice ──────────────────────────────────────────


def _stage_live_slice(
    report: Dict[str, Any],
    checks: List[Dict[str, Any]],
    output_dir: Path,
    *,
    deep: bool = False,
    timeout_s: float = 300.0,
) -> None:
    """Run the public typed protocol against the bundled fixture app."""
    if not FIXTURE_APP.exists():
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            f"bundled fixture app missing: {FIXTURE_APP}",
        ))
        return
    if not report.get("dependencies", {}).get("gtk4"):
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            "GTK4 typelib unavailable for the fixture app",
            reason="sudo apt install python3-gi gir1.2-gtk-4.0",
        ))
        return

    from .backends.linux import LinuxBackend
    from .sdk import InProcessClient, Request
    from .session import DesktopSession

    profile = str(report.get("profile") or "")
    is_native = profile in {"nested_cell", "native_wayland", "unknown_wayland"}
    fixture_env = dict(os.environ)
    fixture_env.pop("GTK_A11Y", None)
    fixture_env.pop("NO_AT_BRIDGE", None)
    if profile in {"wslg_x11_xwayland", "linux_x11"}:
        fixture_env["GDK_BACKEND"] = "x11"
    elif is_native:
        fixture_env["GDK_BACKEND"] = "wayland"

    proc = subprocess.Popen(
        [sys.executable, str(FIXTURE_APP), "--timeout", str(int(timeout_s))],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=fixture_env,
        text=True,
    )
    session: Optional[DesktopSession] = None
    client: Optional[InProcessClient] = None
    phase_timer = _PhaseTimer()
    attach_selector: Dict[str, Any] = {}
    try:
        if not _wait_fixture_ready(proc, timeout_s=15.0):
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                "fixture process did not publish its ready receipt within 15s",
            ))
            return
        phase_timer.mark(PHASE_FIXTURE_READY)
        backend = LinuxBackend()
        session = DesktopSession(
            backend,
            output_dir / "live_slice",
            annotate=False,
            verbosity="compact",
        )
        client = InProcessClient(session)
        if not _record_session_atspi_route(report, checks, session):
            checks.append(_receipt(
                "live_slice", VERDICT_NOT_RUN,
                "AT-SPI route unavailable; live slice cannot run",
                reason="route:atspi failed",
            ))
            return
        if is_native:
            backend.capture_broker.allow_portal_consent = deep
            if deep:
                backend.capture_broker.portal_request_timeout = (
                    SELF_TEST_PORTAL_DEADLINE_S
                )

        phase_timer.mark(PHASE_SESSION_PLATFORM_STARTUP)
        candidate, discovery_error = _fixture_candidate_with_retry(
            client, Request, deadline_s=20.0
        )
        if candidate is None:
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                discovery_error or (
                    "could not discover exactly one fixture window within 20s"
                ),
            ))
            return

        attach_selector = dict(candidate.get("attach") or {})
        attach_selector = {
            key: value
            for key, value in attach_selector.items()
            if value is not None
        }
        if not attach_selector:
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                "windows returned the fixture without an exact attach selector",
            ))
            return
        phase_timer.mark(PHASE_WINDOW_DISCOVERY)
        attach_result = _typed_request(
            client,
            Request,
            "attach",
            {
                **attach_selector,
                "observe": False,
                "verbosity": "compact",
            },
        )
        if not attach_result.get("attached"):
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                f"exact returned attach selector failed: {attach_result}",
            ))
            return
        phase_timer.mark(PHASE_ATTACH)

        semantics_ready, semantic_probe = _wait_fixture_semantics(
            session, timeout_s=15.0
        )
        if not semantics_ready:
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                "fixture window attached, but its expected AT-SPI controls did not become ready within 15s",
                evidence=semantic_probe,
            ))
            return
        phase_timer.mark(PHASE_SEMANTIC_READINESS)

        observation = _typed_request(
            client,
            Request,
            "observe",
            {
                "label": "selftest-initial",
                "verbosity": "compact",
                "skip_ocr": True,
            },
        )
        capture = backend.consume_capture_result()
        # Exactly one explicit observe owns the deep consent attempt.  Later
        # semantic actions may refresh a stale scene internally; those refreshes
        # must not reopen the consent dialog or multiply the portal deadline.
        # The self-test proves each outcome with its own bounded semantic
        # readback below, so it does not pay the session's generic 1 s
        # post-dispatch sleep before beginning that stronger proof.
        if is_native:
            backend.capture_broker.allow_portal_consent = False
        screenshot_error = str(
            (observation.get("errors") or {}).get("screenshot") or ""
        )
        _append_capture_checks(
            checks,
            profile=profile,
            deep=deep,
            capture=capture,
            error=screenshot_error,
        )

        missing = _missing_fixture_controls(session)
        if missing:
            checks.append(_receipt(
                "live_slice", VERDICT_FAIL,
                f"fixture controls missing from the AT-SPI tree: {missing}",
            ))
            return
        phase_timer.mark(PHASE_INITIAL_OBSERVE_CAPTURE)

        binding: Dict[str, Any] = {"route": "returned_attach_selector"}
        try:
            proof = _prove_reversible_effects(client, Request, session)
        except _TypedRequestRefused as exc:
            if "native_attribution_unavailable" not in exc.limitation_reasons():
                raise
            frame = _frame_route_after_attribution_refusal(
                checks,
                client,
                Request,
                session,
                fixture_pid=proc.pid,
                attach_selector=attach_selector,
            )
            if frame is None:
                return
            binding = frame
            proof = _prove_reversible_effects(client, Request, session)
        problems = proof["problems"]
        input_ok = proof["input_ok"]
        phase_timer.mark(PHASE_REVERSIBLE_ACTIONS_INPUT)
        checks.append(_receipt(
            "route:input",
            VERDICT_PASS if input_ok else VERDICT_FAIL,
            (
                "semantic toggle and transactional type receipts landed on the fixture with independent postconditions"
                if input_ok
                else "input receipts or fixture postconditions were incomplete"
            ),
            reason=(
                "inspect the input receipt and AT-SPI EditableText/action routes"
                if not input_ok
                else ""
            ),
            evidence=proof["input_evidence"],
        ))
        route_summary = (
            "windows → exact returned attach selector → observe → "
            "toggle on/off → transactional type: all proven"
            if binding.get("route") != "atspi_frame"
            else (
                "windows → exact returned attach selector → observe (X11 "
                "window binding refused by design: native_attribution_unavailable) "
                "→ the fixture's published AT-SPI frame selector → toggle on/off "
                "→ transactional type: all proven on that frame, no native "
                "window claimed"
            )
        )
        checks.append(_receipt(
            "live_slice",
            VERDICT_PASS if input_ok else VERDICT_FAIL,
            "; ".join(problems) or route_summary,
            evidence={
                "phase_timings_ms": dict(phase_timer.durations_ms()),
                "attach_selector": attach_selector,
                "binding": binding,
                "reversible_action": "toggle",
                "protocol": "typed_in_process",
            },
        ))
    except Exception as exc:  # noqa: BLE001 - surface any live failure
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL, f"live slice raised: {exc}"
        ))
    finally:
        teardown_started = phase_timer.begin()
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        leaked = _leaked_fixture_processes()
        if leaked:
            checks.append(_receipt(
                "live_slice_teardown", VERDICT_FAIL,
                f"fixture processes leaked: {leaked}",
            ))
        else:
            checks.append(_receipt(
                "live_slice_teardown", VERDICT_PASS,
                "fixture and session torn down; zero leaked processes",
            ))
        phase_timer.finish(PHASE_TEARDOWN, teardown_started)
        phase_timer.mark(PHASE_LIVE_SLICE_TOTAL)
        _attach_live_slice_timings(checks, phase_timer)


def _wait_fixture_ready(proc: subprocess.Popen, timeout_s: float) -> bool:
    """Wait for the fixture's flushed ready line without blocking forever."""
    stream = proc.stdout
    if stream is None:
        return False
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and proc.poll() is None:
        readable, _, _ = select.select(
            [stream], [], [], min(0.25, max(0.0, deadline - time.monotonic()))
        )
        if readable and stream.readline().strip() == "fixture:ready":
            return True
    return False


def _record_session_atspi_route(
    report: Dict[str, Any],
    checks: List[Dict[str, Any]],
    session: Any,
) -> bool:
    """Record AT-SPI evidence from the session that will drive the fixture."""
    capabilities = session._platform.capabilities
    diagnostics = [str(item) for item in capabilities.diagnostics or []]
    app_probe_failed = any(
        item.startswith("AT-SPI application probe failed")
        for item in diagnostics
    )
    worker_alive = bool(capabilities.atspi_worker_alive)
    accessibility_bus = str(capabilities.accessibility_bus or "")
    registered_apps = int(capabilities.registered_apps)
    ok = worker_alive and bool(accessibility_bus) and not app_probe_failed
    report["atspi_worker_alive"] = worker_alive
    report["accessibility_bus"] = "present" if accessibility_bus else "absent"
    report["registered_apps"] = registered_apps
    report["atspi_diagnostics"] = diagnostics
    checks.append(_receipt(
        "route:atspi",
        VERDICT_PASS if ok else VERDICT_FAIL,
        (
            "AT-SPI worker, accessibility bus, and application registry probe succeeded"
            if ok
            else "AT-SPI route did not complete all worker/bus/registry probes"
        ),
        reason=(
            ""
            if ok
            else "; ".join(diagnostics) or (
                "check the session accessibility bus and python3-pyatspi"
            )
        ),
        evidence={
            "worker_alive": worker_alive,
            "accessibility_bus": "present" if accessibility_bus else "absent",
            "registered_apps": registered_apps,
            "application_probe_ok": not app_probe_failed,
        },
    ))
    return ok


class _TypedRequestRefused(RuntimeError):
    """A typed request answered with an error; ``details`` is its payload."""

    def __init__(self, message: str, details: Any) -> None:
        super().__init__(message)
        self.details = details if isinstance(details, dict) else {}

    def limitation_reasons(self) -> List[str]:
        return [
            str(item.get("reason") or "")
            for item in self.details.get("limitations") or []
            if isinstance(item, dict)
        ]


def _typed_request(client, request_type, command: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Dispatch through the typed client and surface a useful domain error."""
    from .platform.authority import requires_mode

    # The self-test is the caller: every effectful command it issues carries
    # its explicit mode (best_effort runs the legacy cascade); reads carry none.
    request_args = dict(args)
    if requires_mode(command, request_args):
        request_args.setdefault("mode", "best_effort")
    response = client.process(request_type(command=command, args=request_args))
    if not response.ok:
        error = response.error
        detail = getattr(error, "details", None)
        message = getattr(error, "message", None) or "typed request failed"
        raise _TypedRequestRefused(f"{command}: {message}; details={detail}", detail)
    return dict(response.result or {})


def _prove_reversible_effects(client, request_type, session) -> Dict[str, Any]:
    """Toggle on → prove → toggle off → prove → transactional type → prove.

    Each effect is proven by the fixture's own status label, read fresh; a
    typed refusal propagates as :class:`_TypedRequestRefused`.
    """
    query = {"name": "Feature toggle", "role": "toggle button"}
    on = _typed_request(
        client,
        request_type,
        "act",
        {
            "action": {"type": "toggle", "query": query, "checked": True},
            "observe": False,
            "settle": 0.0,
            "verbosity": "compact",
        },
    )
    proved_on = on.get("status") != "error" and _wait_status(
        session, "toggle=on", timeout_s=8.0
    )
    off = _typed_request(
        client,
        request_type,
        "act",
        {
            "action": {"type": "toggle", "query": query, "checked": False},
            "observe": False,
            "settle": 0.0,
            "verbosity": "compact",
        },
    )
    proved_off = off.get("status") != "error" and _wait_status(
        session, "toggle=off", timeout_s=8.0
    )
    typed = _typed_request(
        client,
        request_type,
        "type",
        {
            "query": {"name": "Fixture input", "role": "edit"},
            "text": "vtcu-selftest",
            "real_focus": False,
            "observe": False,
            "settle": 0.0,
            "verify": "auto",
            "verbosity": "compact",
        },
    )
    enter = dict(typed.get("enter") or {})
    input_receipt = dict(enter.get("input") or {})
    typed_method = str(enter.get("method") or "")
    typed_ok = (
        typed.get("status") == "ok"
        and enter.get("verified") is True
        and bool(typed_method)
        and _wait_entry_text(session, "vtcu-selftest", timeout_s=8.0)
    )

    problems = []
    if not proved_on:
        problems.append("toggle-on postcondition not observed")
    if not proved_off:
        problems.append("toggle-off postcondition not observed")
    if not typed_ok:
        problems.append(
            f"semantic text transaction failed (method={typed_method})"
        )
    input_evidence = {
        "toggle_on": _action_input_evidence(on),
        "toggle_off": _action_input_evidence(off),
        "type": {
            **input_receipt,
            "method": typed_method,
            "verified": enter.get("verified"),
            "verification": enter.get("verification"),
            "focus_method": enter.get("focus_method"),
            "focus_verified": enter.get("focus_verified"),
        },
        "type_method": typed_method,
        "postconditions": {
            "toggle_on": proved_on,
            "toggle_off": proved_off,
            "typed_text": typed_ok,
        },
    }
    input_ok = not problems and all(
        bool(input_evidence[key])
        for key in ("toggle_on", "toggle_off", "type")
    )
    return {
        "problems": problems,
        "input_evidence": input_evidence,
        "input_ok": input_ok,
    }


def _published_frame_selector(
    nodes: List[Dict[str, Any]], title: str
) -> Optional[Dict[str, Any]]:
    """The attach selector an observation publishes for the titled frame.

    The frame is the scene's role ``window`` node carrying the AT-SPI
    position the observation lists (``atspi_root_index``/``atspi_index_path``);
    ``None`` unless exactly one such node has the title.
    """
    frames = [
        node
        for node in nodes
        if str(node.get("role") or "") == "window"
        and str(node.get("name") or "").strip() == title
        and isinstance(node.get("atspi_root_index"), int)
        and isinstance(node.get("atspi_index_path"), list)
    ]
    if len(frames) != 1:
        return None
    return {
        "title": title,
        "atspi_root": frames[0]["atspi_root_index"],
        "atspi_path": list(frames[0]["atspi_index_path"]),
    }


def _frame_route_after_attribution_refusal(
    checks: List[Dict[str, Any]],
    client,
    request_type,
    session,
    *,
    fixture_pid: int,
    attach_selector: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Receipt the by-design X11 refusal, then bind the fixture's frame.

    On a display whose X server attributes clients in another pid namespace
    (WSLg's shared XWayland) the product refuses every exact X11 window
    binding before dispatch (``native_attribution_unavailable``). That is the
    profile, not a broken route, so it is receipted ``pass_refused`` - as
    portal ScreenCast is on WSLg - once the fixture's state reads back
    unchanged. The slice then takes the route the refusal names: the frame
    the observation published, bound by its AT-SPI identity with no native
    window claimed, accepted only when the accessibility bus attributes it
    to the fixture process this self-test launched. ``None`` (after a
    failing ``live_slice`` receipt) when any step does not hold.
    """
    unchanged = _wait_status(session, "toggle=off entry=empty", timeout_s=2.0)
    refusal = (
        "semantic effects through an exact X11 window binding are refused "
        "before dispatch on this display: its X server does not attribute "
        "windows to processes in this pid namespace (WSLg's shared XWayland), "
        "so no X11 window can be tied to the fixture's accessibility application"
    )
    if not unchanged:
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            f"{refusal}; the fixture's unchanged state could not be read back",
            evidence={
                "limitation": "native_attribution_unavailable",
                "attach_selector": attach_selector,
            },
        ))
        return None
    checks.append(_receipt(
        "route:x11_window_binding", VERDICT_PASS_REFUSED,
        f"{refusal}; the fixture's state is unchanged",
        reason=(
            "by design; X11 window bindings need an X "
            "server whose X-Resource client pids are comparable with this "
            "process (a private X display)"
        ),
        evidence={
            "limitation": "native_attribution_unavailable",
            "fixture_state_unchanged": True,
            "attach_selector": attach_selector,
        },
    ))
    selector = _published_frame_selector(_scene_nodes(session), FIXTURE_WINDOW_TITLE)
    if selector is None:
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            "the X11 window binding was refused by design and the observation "
            "published no single frame selector for the fixture",
        ))
        return None
    attached = _typed_request(
        client,
        request_type,
        "attach",
        {**selector, "observe": False, "verbosity": "compact"},
    )
    pid_fn = getattr(session.backend, "accessibility_process_pid", None)
    bound_pid = pid_fn() if callable(pid_fn) else None
    if not attached.get("attached") or bound_pid != fixture_pid:
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            "the fixture's published frame did not bind to the fixture process "
            f"(attached={bool(attached.get('attached'))}, accessibility pid="
            f"{bound_pid}, fixture pid={fixture_pid})",
            evidence={"frame_selector": selector},
        ))
        return None
    ready, probe = _wait_fixture_semantics(session, timeout_s=15.0)
    if not ready:
        checks.append(_receipt(
            "live_slice", VERDICT_FAIL,
            "the fixture's frame attached, but its expected AT-SPI controls did "
            "not become ready within 15s",
            evidence=probe,
        ))
        return None
    # A new binding retires the scene observed through the refused one.
    observation = _typed_request(
        client,
        request_type,
        "observe",
        {"label": "selftest-frame-route", "verbosity": "compact", "skip_ocr": True},
    )
    return {
        "route": "atspi_frame",
        "frame_selector": selector,
        "accessibility_pid": bound_pid,
        "native_window_claimed": False,
        "refused_route": "x11_window_binding",
        "frame_capture": (
            "refused"
            if (observation.get("errors") or {}).get("screenshot")
            or observation.get("capture_refusal")
            else "captured"
        ),
    }


def _fixture_candidate_with_retry(
    client,
    request_type,
    *,
    deadline_s: float = 20.0,
) -> tuple[Optional[Dict[str, Any]], str]:
    """Use the documented cold path and require one exact title match."""
    deadline = time.monotonic() + deadline_s
    last_error = ""
    while time.monotonic() < deadline:
        try:
            result = _typed_request(
                client,
                request_type,
                "windows",
                {"desktop": True},
            )
            matches = [
                item
                for item in result.get("windows") or []
                if str(item.get("title") or "") == FIXTURE_WINDOW_TITLE
            ]
            if len(matches) == 1:
                return dict(matches[0]), ""
            if len(matches) > 1:
                return None, (
                    f"fixture title is ambiguous: {len(matches)} exact candidates"
                )
            last_error = "fixture window not yet present in desktop inventory"
        except Exception as exc:  # noqa: BLE001 - retry transient discovery
            last_error = str(exc)
            time.sleep(1.0)
            continue
        time.sleep(1.0)
    return None, last_error


def _action_input_evidence(result: Dict[str, Any]) -> Dict[str, Any]:
    detail = (result.get("trace_entry") or {}).get("detail") or {}
    receipt = dict(detail.get("input") or {})
    for key in ("method", "verified", "checked", "before"):
        if key in detail:
            receipt[key] = detail[key]
    return receipt


def _append_capture_checks(
    checks: List[Dict[str, Any]],
    *,
    profile: str,
    deep: bool,
    capture: Any,
    error: str,
) -> None:
    """Turn an actual CaptureResult into screenshot/portal route receipts."""
    is_native = profile in {"nested_cell", "native_wayland", "unknown_wayland"}
    evidence = capture.to_dict() if capture is not None else {}
    provider = str(evidence.get("provider") or "")
    degraded_reason = str(evidence.get("degraded_reason") or "")

    if is_native and not deep:
        checks.append(_receipt(
            "route:screenshot",
            VERDICT_PASS_REFUSED,
            "native Wayland ScreenCast consent was intentionally not requested",
            reason="rerun with --deep to exercise and verify portal capture",
            evidence={"capture_error": error},
        ))
        return

    capture_ok = bool(capture is not None and not error)
    if is_native:
        capture_ok = capture_ok and provider == "portal_pipewire"
    x11_route_fail = False
    x11_route_note = ""
    if (
        capture_ok
        and profile in {"wslg_x11_xwayland", "linux_x11"}
        and provider not in {"xshm_ctypes", "mss"}
    ):
        # X11 profiles expect the direct ctypes route whenever MIT-SHM is
        # genuinely present: WSLg's mss transport returns black frames, so a
        # healthy broker degrades mss -> xshm_ctypes, not mss -> xwd.  A
        # "mss" provider means the frame was non-black and no fast path was
        # needed; the probe is not consulted in that case.
        try:
            from .vision.xshm_capture import is_xshm_available

            xshm_available = bool(is_xshm_available())
            probe_error = ""
        except Exception as exc:  # probe failure must not break the receipt
            xshm_available = None
            probe_error = str(exc)
        if xshm_available is True:
            capture_ok = False
            x11_route_fail = True
        elif xshm_available is False:
            x11_route_note = (
                "MIT-SHM unavailable; xwd is the profile-expected capture route"
            )
        else:
            x11_route_note = f"xshm availability probe failed: {probe_error}"

    if x11_route_fail:
        if "xshm_ctypes:" in degraded_reason:
            detail = (
                f"live fixture frame captured by {provider} after the available "
                f"xshm_ctypes route failed ({degraded_reason})"
            )
        else:
            detail = (
                f"live fixture frame captured by {provider} but xshm_ctypes is "
                "available on this MIT-SHM host and was not selected"
            )
        reason = "repair the xshm_ctypes provider route"
    elif capture_ok:
        detail = f"live fixture frame captured by {provider}"
        if x11_route_note:
            detail = f"{detail} ({x11_route_note})"
        reason = ""
    else:
        detail = f"live fixture capture failed: {error or 'no CaptureResult'}"
        reason = "verify the real capture provider; installed binaries and portal interfaces are not frame receipts"
    checks.append(_receipt(
        "route:screenshot",
        VERDICT_PASS if capture_ok else VERDICT_FAIL,
        detail,
        reason=reason,
        evidence=evidence,
    ))
    if is_native:
        checks.append(_receipt(
            "route:portal",
            VERDICT_PASS if capture_ok else VERDICT_FAIL,
            (
                "portal ScreenCast request, consent, PipeWire stream, and frame ingestion completed"
                if capture_ok
                else "deep portal ScreenCast flow did not produce a frame receipt"
            ),
            reason=error or "no portal_pipewire CaptureResult",
            evidence=evidence,
        ))


def _scene_nodes(session) -> List[Dict[str, Any]]:
    return list((session.scene or {}).get("nodes", {}).values())


def _wait_fixture_semantics(
    session, timeout_s: float
) -> tuple[bool, Dict[str, Any]]:
    """Wait for the fixture's second-phase AT-SPI tree before observing."""
    deadline = time.monotonic() + timeout_s
    last_probe: Dict[str, Any] = {"control_count": 0, "roles": []}
    while time.monotonic() < deadline:
        try:
            session.backend.invalidate_caches(force=True)
            controls = list(session.backend.snapshot_scene_tree())
            pairs = {
                (
                    str(item.get("name") or "").strip(),
                    str(item.get("role") or "").strip(),
                )
                for item in controls
            }
            last_probe = {
                "control_count": len(controls),
                "roles": sorted({role for _, role in pairs if role}),
            }
            if EXPECTED_FIXTURE_CONTROLS.issubset(pairs):
                return True, last_probe
        except Exception as exc:  # noqa: BLE001 - transient startup reads retry
            last_probe = {
                "control_count": 0,
                "roles": [],
                "error": f"{type(exc).__name__}: {exc}",
            }
        time.sleep(0.3)
    return False, last_probe


def _missing_fixture_controls(session) -> List[str]:
    pairs = {
        ((n.get("name") or "").strip(), (n.get("role") or "").strip())
        for n in _scene_nodes(session)
    }
    return sorted(
        f"{name} (role {role})"
        for name, role in EXPECTED_FIXTURE_CONTROLS
        if (name, role) not in pairs
    )


def _wait_status(session, needle: str, timeout_s: float = 8.0) -> bool:
    """Fresh-semantic poll: force-invalidate the walk cache and scan the
    backend snapshot's text for ``needle``.

    The postcondition is verified by fresh semantic reads. This deliberately
    does NOT use session.observe(): inside the nested cell every full
    observe re-attempts the portal ScreenCast consent dialog and blocks
    ~1–2 minutes before failing closed (headless: nobody can approve),
    which would exhaust the fixture's leak guard. A forced-fresh backend
    snapshot is the same AT-SPI truth without the capture route.
    """
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            session.backend.invalidate_caches(force=True)
            for control in session.backend.snapshot_scene_tree():
                name = str(control.get("name") or "")
                if name.startswith(STATUS_PREFIX) and needle in name:
                    return True
        except Exception:  # noqa: BLE001 - transient walk failures retry
            pass
        time.sleep(0.3)
    return False


def _wait_entry_text(session, expected: str, timeout_s: float = 8.0) -> bool:
    """Prove the EditableText write landed: the fixture's live status label
    mirrors the entry content (``entry=<text>``), so a fresh read of that
    label is an app-side postcondition, independent of the same AT-SPI
    read path that performed the write."""
    return _wait_status(session, f"entry={expected}", timeout_s=timeout_s)


def _leaked_fixture_processes() -> List[str]:
    try:
        result = subprocess.run(
            ["pgrep", "-af", r"src/fixture_app/fixture_app\.py"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    me = str(os.getpid())
    return [
        line for line in result.stdout.splitlines()
        if line.strip() and not line.startswith(me + " ")
    ]


# ── Repair hints (the essential fresh-install set here) ──


def repair_hints(report: Dict[str, Any], checks: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Map failed/absent receipts to exact repair actions. No WSLg-only paths."""
    hints: List[Dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(problem: str, repair: str, reference: str) -> None:
        key = (problem, repair)
        if key not in seen:
            seen.add(key)
            hints.append({
                "problem": problem,
                "repair": repair,
                "reference": reference,
            })

    deps = report.get("dependencies", {})
    tools = report.get("system_tools", {})

    if not deps.get("gi"):
        add(
            "GI/AT-SPI Python bindings unavailable",
            "sudo apt install python3-gi python3-pyatspi",
            "ops/bootstrap.sh (pin manifest: ops/pin-manifest.yaml)",
        )
    if not deps.get("gtk4"):
        add(
            "GTK4 typelib unavailable",
            "sudo apt install python3-gi gir1.2-gtk-4.0",
            "ops/bootstrap.sh (pin manifest: ops/pin-manifest.yaml)",
        )
    if not deps.get("mss"):
        add(
            "mss screenshot library missing",
            ".venv/bin/pip install -r requirements.txt",
            "requirements.txt",
        )
    if report.get("display_server") == "x11":
        missing_x11 = [t for t in ("xdotool", "xwd", "xwininfo") if not tools.get(t)]
        if missing_x11:
            add(
                f"X11 tools missing: {', '.join(missing_x11)}",
                "sudo apt install xdotool x11-apps",
                "ops/bootstrap.sh",
            )
    receipts = (report.get("wayland_profile") or {}).get("receipts", {})
    if report.get("profile") in {
        "native_wayland", "nested_cell", "unknown_wayland"
    }:
        compositor = str(
            (receipts.get("compositor") or {}).get("value") or ""
        ).casefold()
        if compositor == "kde":
            portal_backend = "xdg-desktop-portal-kde"
        elif compositor in {"sway", "wlroots"}:
            portal_backend = "xdg-desktop-portal-wlr"
        else:
            portal_backend = "xdg-desktop-portal-gnome"
        for axis, package, note in (
            ("portal", f"xdg-desktop-portal {portal_backend}",
             "portal request/response route"),
            ("screencast", portal_backend,
             "consented screen capture"),
            ("remote_desktop", portal_backend,
             "consented input route"),
            ("pipewire", "pipewire wireplumber", "capture stream ingestion"),
        ):
            if receipts.get(axis, {}).get("state") != "present":
                add(
                    f"{axis} unavailable ({note})",
                    f"sudo apt install {package}",
                    "python -m src capabilities",
                )
    for check in checks:
        if check.get("verdict") in {VERDICT_FAIL, VERDICT_NOT_RUN}:
            repair = str(
                check.get("reason")
                or check.get("detail")
                or "inspect this failed self-test receipt"
            )
            add(check["check"], repair, "python -m src doctor --self-test --json")
    return hints


# ── Top-level run ─────────────────────────────────────────────────────────


def run_self_test(
    output_dir: str | Path | None = None,
    *,
    profile: str = "auto",
    include_screenshots: bool = False,
    deep: bool = False,
    qualified_workers: Optional[int] = None,
) -> Dict[str, Any]:
    """Run all stages and write one fresh, redacted evidence bundle."""
    report: Dict[str, Any] = {
        "schema": "vtcu.self_test.report",
        "version": SELF_TEST_VERSION,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "include_screenshots": include_screenshots,
        "profile_requested": profile,
        "deep": bool(deep),
    }
    checks: List[Dict[str, Any]] = []

    prepared, output_refusal = _prepare_output_dir(output_dir)
    if output_refusal is not None:
        report["verdict"] = "environment_refused"
        report["output_refusal"] = output_refusal
        report["checks"] = [_receipt(
            "guard:output",
            VERDICT_FAIL,
            output_refusal["detail"],
            reason=output_refusal["safe_rerun"],
        )]
        report["exit_code"] = 2
        return report
    assert prepared is not None
    output_path = prepared

    # Stage 0 — environment sanity. A non-Linux interpreter is refused before
    # any stage probes anything.
    platform_refusal = check_platform_guard()
    if platform_refusal is not None:
        report["verdict"] = "environment_refused"
        report["platform_refusal"] = platform_refusal
        report["checks"] = [_receipt(
            "guard:platform", VERDICT_FAIL,
            platform_refusal["detail"], reason=platform_refusal["safe_rerun"],
        )]
        report["exit_code"] = 2
        _write_report(output_path, report)
        return report

    refusal = check_parallelism_guard(qualified_workers=qualified_workers)
    if refusal is not None:
        report["verdict"] = "environment_refused"
        report["parallelism_refusal"] = refusal
        report["checks"] = [_receipt(
            "guard:parallelism", VERDICT_FAIL,
            refusal["detail"], reason=refusal["safe_rerun"],
        )]
        report["exit_code"] = 2
        _write_report(output_path, report)
        return report

    environment, profile_refusal = _nested_environment(profile)
    if profile_refusal is not None:
        report["verdict"] = "environment_refused"
        report["profile_refusal"] = profile_refusal
        report["checks"] = [_receipt(
            "guard:profile",
            VERDICT_FAIL,
            profile_refusal["detail"],
            reason="choose a reachable profile or start the nested cell explicitly",
        )]
        report["exit_code"] = 2
        _write_report(output_path, report)
        return report

    with tempfile.TemporaryDirectory(prefix="vtcu-selftest-raw-") as raw:
        raw_output = Path(raw)
        with _temporary_environment(environment):
            # Axes first: profile classification consumes the compositor
            # receipt (including WSLg's unknown-compositor signature).
            _stage_wayland_axes(report)
            _stage_profile(report)
            _stage_routes(report, checks, deep=deep)
            _stage_live_slice(
                report,
                checks,
                raw_output,
                deep=deep,
            )

        _finalize_report(report, checks)
        _write_report(output_path, report, raw_output_dir=raw_output)
    return report


def _prepare_output_dir(
    requested: str | Path | None,
) -> tuple[Optional[Path], Optional[Dict[str, str]]]:
    """Create a unique default destination or validate an empty explicit one."""
    if requested is None:
        base = (REPO_ROOT / "state" / "doctor").resolve()
        base.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("run-%Y%m%dT%H%M%S")
        return Path(tempfile.mkdtemp(prefix=f"{stamp}-{os.getpid()}-", dir=base)), None

    path = Path(requested).expanduser().resolve()
    if path.exists() and (not path.is_dir() or any(path.iterdir())):
        return None, {
            "reason": "output_directory_not_empty",
            "detail": (
                f"refusing non-empty self-test output directory: {path}; "
                "existing evidence and user files were left untouched"
            ),
            "safe_rerun": (
                "omit --output for a unique run directory, or provide a new/empty directory"
            ),
        }
    path.mkdir(parents=True, exist_ok=True)
    return path, None


def _finalize_report(
    report: Dict[str, Any], checks: List[Dict[str, Any]]
) -> None:
    invalid = [
        item for item in checks
        if item.get("verdict") not in {
            VERDICT_PASS,
            VERDICT_PASS_REFUSED,
            VERDICT_FAIL,
            VERDICT_NOT_RUN,
        }
    ]
    unsuccessful = [
        item for item in checks if item.get("verdict") not in _OK_VERDICTS
    ]
    report["checks"] = checks
    report["failed"] = [item["check"] for item in unsuccessful]
    report["not_run"] = [
        {
            "check": item["check"],
            "reason": item.get("reason") or item.get("detail", ""),
        }
        for item in checks
        if item.get("verdict") == VERDICT_NOT_RUN
    ]
    report["invalid_verdicts"] = [item.get("check") for item in invalid]
    report["hints"] = repair_hints(report, checks)
    report["verdict"] = "fail" if unsuccessful else "pass"
    report["exit_code"] = 1 if unsuccessful else 0
    report["evidence_class"] = _evidence_class(report)
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _evidence_class(report: Dict[str, Any]) -> str:
    """E1/E2/E3/E4 label derived from the detected profile."""
    profile = report.get("profile", "")
    if profile == "nested_cell":
        return "E2_development_cell"
    if profile == "native_wayland":
        return "E3_stock_native_wayland"
    if profile == "wslg_x11_xwayland":
        return "E1_host"
    if profile == "linux_x11":
        return "E1_host"
    return "unclassified"


def _write_report(
    output_dir: Path,
    report: Dict[str, Any],
    *,
    raw_output_dir: Optional[Path] = None,
) -> None:
    """Assemble the redacted evidence bundle.

    Contents: report.json (verdicts + hints), profile.json (profile +
    receipts + evidence class), journal.jsonl (the live-slice session
    journal with scene text hash-only — corpus-v2 discipline), a pin
    snapshot from ops/check_pinned_baseline.py (best effort, hint-grade),
    and manifest.json (sha256 integrity for every bundled file, the same
    discipline as L2 history archives). Screenshots are excluded unless
    ``include_screenshots`` was requested.
    """
    import hashlib
    import json

    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "report.json"
    report["report_path"] = str(path)
    persisted_report = dict(report)
    # The returned object tells the local caller exactly where the report was
    # written.  The shareable report itself uses a bundle-relative reference,
    # avoiding a home-directory/user-name disclosure.
    persisted_report["report_path"] = "report.json"
    path.write_text(
        json.dumps(persisted_report, indent=2, default=str), encoding="utf-8"
    )

    profile_doc = {
        "schema": "vtcu.self_test.profile",
        "version": SELF_TEST_VERSION,
        "profile": report.get("profile"),
        "display_server": report.get("display_server"),
        "evidence_class": report.get("evidence_class"),
        "nested_cell": report.get("nested_cell"),
        "wayland_profile": report.get("wayland_profile"),
        "probed_at": report.get("finished_at"),
    }
    (output_dir / "profile.json").write_text(
        json.dumps(profile_doc, indent=2, default=str), encoding="utf-8"
    )

    # Redacted journal slice from the live session (if one ran).
    journal_src = (
        raw_output_dir / "live_slice" / "session.jsonl"
        if raw_output_dir is not None
        else None
    )
    if journal_src is not None and journal_src.exists():
        try:
            _project_redacted_journal(journal_src, output_dir / "journal.jsonl")
        except Exception as exc:  # noqa: BLE001 - journal is optional evidence
            (output_dir / "journal.jsonl").write_text(
                json.dumps({"journal_redaction_error": str(exc)}) + "\n",
                encoding="utf-8",
            )

    # Pin snapshot (best effort; a probe failure is a hint, not a gate).
    pin_snapshot: Dict[str, Any] = {"status": "not_run"}
    try:
        result = subprocess.run(
 [sys.executable, str(REPO_ROOT / "ops" / "check_pinned_baseline.py"),
             "--no-write"],
            capture_output=True, text=True, timeout=45,
        )
        if result.returncode == 0 and result.stdout.strip():
            pin_report = json.loads(result.stdout)
            if "host" in pin_report:
                pin_report["host"] = "[redacted:host]"
            pin_snapshot = {
                "status": "ok",
                "report": pin_report,
            }
        else:
            pin_snapshot = {
                "status": "drift_or_failure",
                "exit_code": result.returncode,
                "stdout_tail": result.stdout[-2000:],
                "stderr_tail": result.stderr[-2000:],
            }
    except Exception as exc:  # noqa: BLE001 - environment-dependent
        pin_snapshot = {"status": "error", "error": str(exc)}
    (output_dir / "pin_snapshot.json").write_text(
        json.dumps(pin_snapshot, indent=2, default=str), encoding="utf-8"
    )

    # Optional screenshots (excluded by default).
    if report.get("include_screenshots") and raw_output_dir is not None:
        for shot in sorted(raw_output_dir.rglob("*.png")):
            relative = shot.relative_to(raw_output_dir)
            destination = output_dir / "screenshots" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(shot, destination)

    # Integrity manifest over everything except itself.
    manifest: Dict[str, Any] = {
        "schema": "vtcu.self_test.bundle_manifest",
        "version": SELF_TEST_VERSION,
        "files": {},
    }
    for artifact in sorted(output_dir.rglob("*")):
        if artifact == output_dir / "manifest.json" or artifact.is_dir():
            continue
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        relative = artifact.relative_to(output_dir).as_posix()
        manifest["files"][relative] = {
            "sha256": digest,
            "bytes": artifact.stat().st_size,
        }
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str), encoding="utf-8"
    )


def _project_redacted_journal(source: Path, destination: Path) -> None:
    """Project a session journal with scene text hash-only (corpus-v2
    discipline): structure and geometry survive, no raw scene text does."""
    import json

    from .bench.corpus import _redact_scene
    from .runjournal_redaction import redact_request

    projected = []
    for line in source.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if isinstance(record, dict):
            record = _redact_scene(redact_request(record))
        projected.append(json.dumps(record, sort_keys=True, default=str))
    destination.write_text(
        "\n".join(projected) + ("\n" if projected else ""),
        encoding="utf-8",
    )
