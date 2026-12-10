"""Unit tests for the L4.F self-test core (guard + hints + verdicts).

Pure logic only — no display session, no spawned fixture. The live contract
is covered by tests/ops/test_fixture_app.py and the doctor self-test itself.
"""

from __future__ import annotations

from src.selftest import (
    PHASE_ATTACH,
    PHASE_FIXTURE_READY,
    PHASE_INITIAL_OBSERVE_CAPTURE,
    PHASE_LIVE_SLICE_TOTAL,
    PHASE_REVERSIBLE_ACTIONS_INPUT,
    PHASE_SEMANTIC_READINESS,
    PHASE_SESSION_PLATFORM_STARTUP,
    PHASE_TEARDOWN,
    PHASE_WINDOW_DISCOVERY,
    VERDICT_FAIL,
    VERDICT_NOT_RUN,
    VERDICT_PASS,
    VERDICT_PASS_REFUSED,
    _LIVE_SLICE_PHASES,
    _PhaseTimer,
    _attach_live_slice_timings,
    _append_capture_checks,
    _evidence_class,
    _finalize_report,
    _project_redacted_journal,
    _record_session_atspi_route,
    _stage_routes,
    _write_report,
    check_parallelism_guard,
    detect_nested_cell,
    repair_hints,
    run_self_test,
)


# ── runtime parallelism guard ────────────────────────────────────


def test_guard_clean_environment_allows_run():
    assert check_parallelism_guard({}) is None
    assert check_parallelism_guard({"DISPLAY": ":0"}) is None


def test_guard_refuses_xdist_worker_context():
    refusal = check_parallelism_guard(
        {"PYTEST_XDIST_WORKER": "gw3", "PYTEST_XDIST_WORKER_COUNT": "6"}
    )
    assert refusal is not None
    assert refusal["refused"] is True
    assert refusal["reason"] == "nested_or_unbounded_pytest_parallelism"
    # The receipt must name the safe rerun, not just refuse.
    assert "pytest -n 0" in refusal["safe_rerun"]
    assert "doctor --self-test" in refusal["safe_rerun"]
    # Fixed workers are not qualified until a bounded-parallel chapter closes.
    assert refusal["qualified_workers"] == "not_qualified"


def test_guard_refuses_worker_count_alone():
    """Worker count without a worker name still means an xdist run."""
    refusal = check_parallelism_guard({"PYTEST_XDIST_WORKER_COUNT": "12"})
    assert refusal is not None
    assert "PYTEST_XDIST_WORKER_COUNT=12" in refusal["detail"]


def test_guard_receipt_names_detected_worker():
    refusal = check_parallelism_guard({"PYTEST_XDIST_WORKER": "gw1"})
    assert refusal is not None
    assert "gw1" in refusal["detail"]


def test_guard_refuses_unqualified_worker_option():
    refusal = check_parallelism_guard({}, qualified_workers=2)
    assert refusal is not None
    assert refusal["reason"] == "qualified_workers_not_qualified"
    assert "without --qualified-workers" in refusal["safe_rerun"]


# ── an interpreter not running on Linux is refused before any stage ─


def test_self_test_on_windows_cpython_is_refused_before_any_stage(tmp_path, monkeypatch):
    """Windows CPython has no ``os.uname`` and no WSL variable crosses interop
    into a Windows process; the profile stage died there with AttributeError
    (``doctor --self-test`` through the installed companion).
    Every stage is a Linux desktop probe, so such an interpreter is an
    environment refusal - exit 2, one ``guard:platform`` receipt naming its
    own ``sys.platform`` - written as the bundle, with no stage run: no
    profile, no Wayland axes, no dependency probe, no fixture."""
    import json
    import os
    import sys
    import types

    from src import selftest

    # Windows, as the self-test module sees it: its own ``sys`` says win32 and its own ``os`` has no ``uname``.
    # The host's modules are untouched, so a Linux library the stages call (shutil.which, ctypes.util) cannot
    # fail first and hide the line under test (on the predecessor: the profile stage's ``os.uname()``).
    windows_sys = types.ModuleType("sys")
    windows_sys.__dict__.update(vars(sys))
    windows_sys.platform = "win32"
    monkeypatch.setattr(selftest, "sys", windows_sys)
    windows_os = types.ModuleType("os")
    windows_os.__dict__.update({key: value for key, value in vars(os).items() if key != "uname"})
    monkeypatch.setattr(selftest, "os", windows_os)
    for name in ("WSL_INTEROP", "WSL_DISTRO_NAME", "WSLG_RUNTIME_DIR"):
        monkeypatch.delenv(name, raising=False)
    started = []
    monkeypatch.setattr(selftest, "_stage_live_slice", lambda *args, **kwargs: started.append("live_slice"))
    out = tmp_path / "doctor"

    report = run_self_test(output_dir=out)

    assert (report["verdict"], report["exit_code"]) == ("environment_refused", 2)
    assert [(c["check"], c["verdict"]) for c in report["checks"]] == [("guard:platform", VERDICT_FAIL)]
    refusal = report["platform_refusal"]
    assert (refusal["reason"], refusal["platform"]) == ("self_test_requires_linux", "win32")
    assert not {"profile", "display_server", "wayland_profile", "dependencies", "nested_cell"} & set(report)
    assert started == []
    written = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert (written["verdict"], written["exit_code"]) == ("environment_refused", 2)


def test_platform_guard_admits_linux_only():
    """Linux (WSL included) runs the self-test exactly as before; anything
    else is refused by its own platform name and nothing more."""
    from src import selftest

    assert selftest.check_platform_guard("linux") is None
    for platform in ("win32", "darwin", "cygwin"):
        refusal = selftest.check_platform_guard(platform)
        assert refusal is not None and refusal["refused"] is True
        assert refusal["platform"] == platform and repr(platform) in refusal["detail"]


# ── Nested-cell detection (read-only; never starts a cell) ────────────────


def test_nested_cell_detection_inside_cell():
    info = detect_nested_cell(
        {"WAYLAND_DISPLAY": "wayland-nested-0", "XDG_RUNTIME_DIR": "/tmp"}
    )
    assert info["inside"] is True
    assert info["wayland_display"] == "wayland-nested-0"


def test_nested_cell_detection_host_session():
    info = detect_nested_cell(
        {"WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": "/tmp"}
    )
    assert info["inside"] is False
    assert info["wayland_display"] == ""


# ── repair hints ─────────────────────────────────────────────────


def _report(**overrides):
    base = {
        "dependencies": {"gi": True, "gtk4": True, "mss": True},
        "system_tools": {"xdotool": True, "xwd": True, "xwininfo": True},
        "display_server": "x11",
        "wayland_profile": {"receipts": {}},
    }
    base.update(overrides)
    return base


def test_hints_clean_install_has_none():
    assert repair_hints(_report(), []) == []


def test_hint_missing_gi_names_exact_packages():
    report = _report(dependencies={"gi": False, "mss": True})
    hints = repair_hints(report, [])
    assert any("python3-gi" in h["repair"] for h in hints)
    assert any("bootstrap.sh" in h["reference"] for h in hints)


def test_hint_missing_mss_points_at_requirements():
    report = _report(dependencies={"gi": True, "mss": False})
    hints = repair_hints(report, [])
    assert any("requirements.txt" in h["repair"] for h in hints)


def test_hint_missing_x11_tools():
    report = _report(
        system_tools={"xdotool": False, "xwd": True, "xwininfo": False}
    )
    hints = repair_hints(report, [])
    merged = " ".join(h["repair"] for h in hints)
    assert "xdotool" in merged and "x11-apps" in merged


def test_hints_wayland_absent_axes_name_portal_packages():
    report = _report(
        display_server="wayland",
        profile="native_wayland",
        wayland_profile={
            "receipts": {
                "portal": {"state": "absent"},
                "screencast": {"state": "absent"},
                "pipewire": {"state": "present"},
            }
        },
    )
    hints = repair_hints(report, [])
    repairs = " ".join(h["repair"] for h in hints)
    assert "xdg-desktop-portal-gnome" in repairs
    assert "pipewire" not in repairs  # present axis gets no hint


def test_hints_surface_failed_check_reasons():
    checks = [
        {
            "check": "route:screenshot",
            "verdict": VERDICT_FAIL,
            "detail": "mss capture failed",
            "reason": "pip install mss",
        }
    ]
    hints = repair_hints(_report(), checks)
    assert any(
        h["problem"] == "route:screenshot" and "pip install mss" in h["repair"]
        for h in hints
    )


def test_hints_ignored_for_pass_refused():
    """A profile-expected refusal is honesty, not a repair target."""
    checks = [
        {
            "check": "route:portal",
            "verdict": VERDICT_PASS_REFUSED,
            "detail": "X11 profile does not activate portal services",
            "reason": "by design",
        }
    ]
    assert repair_hints(_report(), checks) == []


# ── Evidence-class truthfulness ───────────────────────────────────────────


def test_evidence_class_matches_profile():
    assert _evidence_class({"profile": "wslg_x11_xwayland"}) == "E1_host"
    assert (
        _evidence_class({"profile": "nested_cell"}) == "E2_development_cell"
    )
    assert (
        _evidence_class({"profile": "native_wayland"})
        == "E3_stock_native_wayland"
    )
    assert _evidence_class({"profile": "unknown(weird)"}) == "unclassified"
    assert _evidence_class({"profile": "linux_x11"}) == "E1_host"


def test_evidence_class_wslg_never_labels_e3():
    """The WSLg weston signature (compositor unknown) must classify E1.

    A WSLg host publishing WAYLAND_DISPLAY without a compositor identity is
    the negative-fixture signature; labeling it E3 would
    fabricate stock-native-Wayland evidence.
    """
    report = {
        "display_server": "wayland",
        "wayland_profile": {"receipts": {"compositor": {"state": "unknown"}}},
    }
    # Mirror _stage_profile's classification rule.
    compositor_unknown = (
        report["wayland_profile"]["receipts"]["compositor"]["state"] == "unknown"
    )
    profile = (
        "wslg_x11_xwayland"
        if compositor_unknown
        else "native_wayland"
    )
    assert _evidence_class({"profile": profile}) == "E1_host"


# ── evidence-bundle redaction ────────────────────────────────────


def test_journal_projection_strips_scene_text(tmp_path):
    """Corpus-v2 discipline: no raw scene text survives the bundle journal.

    Structure, geometry, and non-scene fields (like the action type) must
    survive so the evidence remains readable.
    """
    import json

    raw_entries = [
        {
            "action": "toggle",
            "sel": {"name": "Feature toggle", "role": "toggle button",
                    "bbox": {"left": 12, "top": 40, "width": 120, "height": 34}},
            "scene": {
                "nodes": {
                    "n1": {"name": "status: toggle=on entry=vtcu-secret",
                           "role": "text"},
                }
            },
            "approval_token": "super-secret-token",
        },
        {"action": "observe", "text": "typed password hunter2"},
    ]
    source = tmp_path / "session.jsonl"
    source.write_text(
        "\n".join(json.dumps(e) for e in raw_entries) + "\n", encoding="utf-8"
    )
    destination = tmp_path / "journal.jsonl"
    _project_redacted_journal(source, destination)

    projected_text = destination.read_text(encoding="utf-8")
    for leaked in (
        "Feature toggle",
        "toggle=on",
        "vtcu-secret",
        "hunter2",
        "super-secret-token",
    ):
        assert leaked not in projected_text, f"scene text leaked: {leaked}"

    # Structure and geometry survive; the action verb is not scene text.
    first = json.loads(projected_text.splitlines()[0])
    assert first["action"] == "toggle"
    assert first["sel"]["bbox"]["width"] == 120
    assert "redacted:scene_text" in first["sel"]["name"]


def test_bundle_projects_raw_runtime_without_retaining_it(tmp_path):
    import json

    raw = tmp_path / "raw"
    live = raw / "live_slice"
    live.mkdir(parents=True)
    secret = "previous-sensitive-screen"
    (live / "session.jsonl").write_text(
        json.dumps({"command": "type", "text": secret}) + "\n",
        encoding="utf-8",
    )
    (live / f"{secret}.png").write_bytes(b"private pixels")
    final = tmp_path / "final"
    report = {
        "profile": "wslg_x11_xwayland",
        "include_screenshots": False,
    }

    _write_report(final, report, raw_output_dir=raw)

    assert report["report_path"] == str(final / "report.json")
    assert json.loads((final / "report.json").read_text())["report_path"] == (
        "report.json"
    )
    assert not (final / "live_slice").exists()
    assert not list(final.rglob("*.png"))
    assert secret not in (final / "journal.jsonl").read_text()
    manifest = json.loads((final / "manifest.json").read_text())
    assert set(manifest["files"]) == {
        "journal.jsonl",
        "pin_snapshot.json",
        "profile.json",
        "report.json",
    }
    pin = json.loads((final / "pin_snapshot.json").read_text())
    if pin["status"] == "ok":
        assert pin["report"]["host"] == "[redacted:host]"


def test_explicit_nonempty_output_is_refused_without_touching_files(tmp_path):
    stale = tmp_path / "previous-sensitive-screen.png"
    stale.write_bytes(b"keep me")

    result = run_self_test(output_dir=tmp_path)

    assert result["exit_code"] == 2
    assert result["output_refusal"]["reason"] == "output_directory_not_empty"
    assert stale.read_bytes() == b"keep me"
    assert set(path.name for path in tmp_path.iterdir()) == {stale.name}


def test_not_run_is_a_failing_final_verdict():
    report = {}
    checks = [_receipt_for_test("live_slice", VERDICT_NOT_RUN)]

    _finalize_report(report, checks)

    assert report["verdict"] == "fail"
    assert report["exit_code"] == 1
    assert report["failed"] == ["live_slice"]


def _receipt_for_test(check, verdict):
    return {
        "check": check,
        "verdict": verdict,
        "detail": "test receipt",
        "reason": "test repair",
        "evidence": {},
    }


def test_static_route_probes_never_claim_screenshot_or_input_success():
    report = _report(
        profile="wslg_x11_xwayland",
        atspi_worker_alive=True,
        accessibility_bus="unix:path=/run/user/1000/at-spi/bus",
        registered_apps=0,
        atspi_diagnostics=[],
        wayland_profile={
            "receipts": {"pipewire": {"state": "unknown", "detail": "none"}}
        },
    )
    checks = []

    _stage_routes(report, checks)

    by_name = {item["check"]: item for item in checks}
    assert by_name["route:portal"]["verdict"] == VERDICT_PASS_REFUSED
    assert "route:atspi" not in by_name
    assert "route:screenshot" not in by_name
    assert "route:input" not in by_name


def test_atspi_route_requires_successful_registry_probe():
    from types import SimpleNamespace

    capabilities = SimpleNamespace(
        atspi_worker_alive=True,
        accessibility_bus="unix:path=/run/user/1000/at-spi/bus",
        registered_apps=1,
        diagnostics=["AT-SPI application probe failed: worker died"],
    )
    session = SimpleNamespace(
        _platform=SimpleNamespace(capabilities=capabilities)
    )
    report = {}
    checks = []

    ok = _record_session_atspi_route(report, checks, session)

    assert ok is False
    assert report["accessibility_bus"] == "present"
    assert checks[0]["check"] == "route:atspi"
    assert checks[0]["verdict"] == VERDICT_FAIL


def test_doctor_parser_exposes_deep_and_worker_contract():
    from src.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(
        ["doctor", "--self-test", "--deep", "--qualified-workers", "2"]
    )

    assert args.deep is True
    assert args.qualified_workers == 2
    assert args.output is None


# ── WSLg: the X11 window binding is refused by design; the frame route ────


def _frame_route_session(*, bus_pid, status="status: toggle=off entry=empty", frames=1):
    from types import SimpleNamespace

    from src.selftest import FIXTURE_WINDOW_TITLE

    controls = [
        {"name": "Feature toggle", "role": "toggle button"},
        {"name": "Fixture input", "role": "edit"},
        {"name": "Reflect text", "role": "button"},
        {"name": status, "role": "label"},
    ]
    backend = SimpleNamespace(
        invalidate_caches=lambda force=False: None,
        snapshot_scene_tree=lambda: list(controls),
        accessibility_process_pid=lambda: bus_pid,
    )
    nodes = {
        f"frame{i}": {
            "role": "window",
            "name": FIXTURE_WINDOW_TITLE,
            "atspi_root_index": i,
            "atspi_index_path": [0],
        }
        for i in range(frames)
    }
    nodes["toggle"] = {"role": "toggle button", "name": FIXTURE_WINDOW_TITLE,
                       "atspi_root_index": 0, "atspi_index_path": [0, 0]}
    return SimpleNamespace(backend=backend, scene={"nodes": nodes})


class _AttachClient:
    def __init__(self):
        self.requests = []

    def process(self, request):
        from types import SimpleNamespace

        self.requests.append(request)
        return SimpleNamespace(ok=True, result={"attached": True}, error=None)


def _attach_request(command, args):
    from types import SimpleNamespace

    return SimpleNamespace(command=command, args=args)


def _run_frame_route(session, client, fixture_pid=4242):
    from src.selftest import _frame_route_after_attribution_refusal

    checks = []
    binding = _frame_route_after_attribution_refusal(
        checks, client, _attach_request, session,
        fixture_pid=fixture_pid, attach_selector={"window_id": 77},
    )
    return binding, {item["check"]: item for item in checks}


def test_frame_route_binds_the_published_frame_of_the_launched_fixture():
    client = _AttachClient()

    binding, by_name = _run_frame_route(_frame_route_session(bus_pid=4242), client)

    assert by_name["route:x11_window_binding"]["verdict"] == VERDICT_PASS_REFUSED
    assert "live_slice" not in by_name
    assert binding["route"] == "atspi_frame"
    assert binding["native_window_claimed"] is False
    attach, observe = client.requests
    assert attach.command == "attach"
    assert attach.args["atspi_root"] == 0
    assert attach.args["atspi_path"] == [0]
    assert attach.args["mode"] == "best_effort"
    # The scene observed through the refused binding is never acted on.
    assert observe.command == "observe"


def test_frame_route_refuses_a_frame_another_process_owns():
    binding, by_name = _run_frame_route(_frame_route_session(bus_pid=999), _AttachClient())

    assert binding is None
    assert by_name["live_slice"]["verdict"] == VERDICT_FAIL
    assert "fixture pid=4242" in by_name["live_slice"]["detail"]


def test_frame_route_never_receipts_a_refusal_the_fixture_did_not_survive(monkeypatch):
    import src.selftest as selftest

    monkeypatch.setattr(selftest, "_wait_status", lambda *a, **k: False)
    client = _AttachClient()

    binding, by_name = _run_frame_route(_frame_route_session(bus_pid=4242), client)

    assert binding is None
    assert "route:x11_window_binding" not in by_name
    assert by_name["live_slice"]["verdict"] == VERDICT_FAIL
    assert client.requests == []


def test_frame_route_refuses_when_two_frames_carry_the_fixture_title():
    client = _AttachClient()

    binding, by_name = _run_frame_route(_frame_route_session(bus_pid=4242, frames=2), client)

    assert binding is None
    assert by_name["live_slice"]["verdict"] == VERDICT_FAIL
    assert client.requests == []


# ── X11-profile screenshot route expects the xshm fast path ───────────


def _capture_receipt(provider, *, degraded_reason=None):
    import numpy as np

    from src.platform.contracts import CaptureResult

    return CaptureResult(
        provider=provider,
        frame=np.full((8, 8, 3), 127, dtype=np.uint8),
        window_generation=1,
        captured_at=1.0,
        frame_size=[8, 8],
        coordinate_space="window_pixels",
        frame_origin={"x": 0, "y": 0},
        degraded_reason=degraded_reason,
    )


def _screenshot_check(checks):
    return next(item for item in checks if item["check"] == "route:screenshot")


def test_wslg_screenshot_route_passes_with_xshm_provider():
    checks = []
    _append_capture_checks(
        checks,
        profile="wslg_x11_xwayland",
        deep=False,
        capture=_capture_receipt("xshm_ctypes"),
        error="",
    )

    check = _screenshot_check(checks)
    assert check["verdict"] == VERDICT_PASS
    assert "xshm_ctypes" in check["detail"]


def test_wslg_screenshot_route_fails_when_xshm_available_but_not_selected(
    monkeypatch,
):
    """The born-broken-regression detector: MIT-SHM present, provider xwd."""
    import src.vision.xshm_capture as xshm

    monkeypatch.setattr(xshm, "is_xshm_available", lambda: True)
    checks = []
    _append_capture_checks(
        checks,
        profile="wslg_x11_xwayland",
        deep=False,
        capture=_capture_receipt("xwd"),
        error="",
    )

    check = _screenshot_check(checks)
    assert check["verdict"] == VERDICT_FAIL
    assert "not selected" in check["detail"]
    assert "xshm_ctypes provider route" in check["reason"]


def test_wslg_screenshot_route_reports_xshm_failure_before_xwd(monkeypatch):
    import src.vision.xshm_capture as xshm

    monkeypatch.setattr(xshm, "is_xshm_available", lambda: True)
    checks = []
    _append_capture_checks(
        checks,
        profile="wslg_x11_xwayland",
        deep=False,
        capture=_capture_receipt(
            "xwd",
            degraded_reason="xshm_ctypes: near-black frame",
        ),
        error="",
    )

    check = _screenshot_check(checks)
    assert check["verdict"] == VERDICT_FAIL
    assert "xshm_ctypes route failed" in check["detail"]
    assert "near-black frame" in check["detail"]


def test_wslg_screenshot_route_passes_with_xwd_when_mit_shm_absent(monkeypatch):
    import src.vision.xshm_capture as xshm

    monkeypatch.setattr(xshm, "is_xshm_available", lambda: False)
    checks = []
    _append_capture_checks(
        checks,
        profile="wslg_x11_xwayland",
        deep=False,
        capture=_capture_receipt("xwd"),
        error="",
    )

    check = _screenshot_check(checks)
    assert check["verdict"] == VERDICT_PASS
    assert "profile-expected" in check["detail"]


def test_wslg_screenshot_route_ignores_probe_when_mss_served(monkeypatch):
    """A non-black mss frame is a healthy route; the probe is not consulted."""
    import src.vision.xshm_capture as xshm

    def _boom():
        raise AssertionError("probe must not run for an mss provider receipt")

    monkeypatch.setattr(xshm, "is_xshm_available", _boom)
    checks = []
    _append_capture_checks(
        checks,
        profile="wslg_x11_xwayland",
        deep=False,
        capture=_capture_receipt("mss"),
        error="",
    )

    assert _screenshot_check(checks)["verdict"] == VERDICT_PASS


def test_native_wayland_portal_route_branch_untouched():
    checks = []
    _append_capture_checks(
        checks,
        profile="native_wayland",
        deep=True,
        capture=_capture_receipt("portal_pipewire"),
        error="",
    )

    by_name = {item["check"]: item for item in checks}
    assert by_name["route:screenshot"]["verdict"] == VERDICT_PASS
    assert by_name["route:portal"]["verdict"] == VERDICT_PASS

    refused = []
    _append_capture_checks(
        refused,
        profile="native_wayland",
        deep=False,
        capture=None,
        error="",
    )
    assert refused[0]["verdict"] == VERDICT_PASS_REFUSED


# ── OCR availability is an informational lane receipt ───────────────


def _ocr_lane_report():
    return _report(
        profile="wslg_x11_xwayland",
        wayland_profile={
            "receipts": {"pipewire": {"state": "unknown", "detail": "none"}}
        },
    )


def _ocr_check(checks):
    return next(item for item in checks if item["check"] == "ocr")


def _refuse_rapidocr_import(monkeypatch):
    """Force ``import rapidocr_onnxruntime`` to fail, as on an installed
    venv whose dependency set excludes RapidOCR (pyproject.toml)."""
    import builtins

    real_import = builtins.__import__

    def refusing_import(name, *args, **kwargs):
        if name == "rapidocr_onnxruntime":
            raise ImportError(f"No module named '{name}'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refusing_import)


def test_ocr_check_passes_with_unavailable_reason_when_import_fails(monkeypatch):
    """The installed wheel ships without RapidOCR; the doctor must say so
    informationally (verdict pass, unavailable reason), never red."""
    _refuse_rapidocr_import(monkeypatch)
    report = _ocr_lane_report()
    checks = []

    _stage_routes(report, checks)

    ocr = _ocr_check(checks)
    assert ocr["verdict"] == VERDICT_PASS
    assert ocr["reason"] == "unavailable: No module named 'rapidocr_onnxruntime'"
    assert report["ocr_available"] is False


def test_ocr_check_passes_with_available_reason_when_importable(monkeypatch):
    """When RapidOCR imports, the receipt says so without loading models."""
    import sys
    import types

    monkeypatch.setitem(
        sys.modules,
        "rapidocr_onnxruntime",
        types.ModuleType("rapidocr_onnxruntime"),
    )
    report = _ocr_lane_report()
    checks = []

    _stage_routes(report, checks)

    ocr = _ocr_check(checks)
    assert ocr["verdict"] == VERDICT_PASS
    assert ocr["reason"] == "available"
    assert report["ocr_available"] is True


def test_ocr_unavailability_never_changes_verdict_or_exit_code(monkeypatch):
    """The OCR row is informational: even with the import refusing, the
    self-test aggregate stays verdict pass / exit 0."""
    _refuse_rapidocr_import(monkeypatch)
    report = _ocr_lane_report()
    checks = []
    _stage_routes(report, checks)

    _finalize_report(report, checks)

    ocr = _ocr_check(checks)
    assert ocr["verdict"] == VERDICT_PASS
    assert report["verdict"] == "pass"
    assert report["exit_code"] == 0
    assert "ocr" not in report["failed"]
    assert report["not_run"] == []


# ── Phase timing receipt ─────────────────────────────────────────────────


class _FakeClock:
    """Patched monotonic clock for deterministic phase-timer tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> float:
        self.value += seconds
        return self.value


def _drive_all_phases(clock: _FakeClock, per_phase_seconds: float) -> _PhaseTimer:
    """Build a timer and mark every canonical phase in order."""
    timer = _PhaseTimer(clock=clock)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_FIXTURE_READY)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_SESSION_PLATFORM_STARTUP)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_WINDOW_DISCOVERY)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_ATTACH)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_SEMANTIC_READINESS)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_INITIAL_OBSERVE_CAPTURE)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_REVERSIBLE_ACTIONS_INPUT)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_TEARDOWN)
    clock.advance(per_phase_seconds)
    timer.mark(PHASE_LIVE_SLICE_TOTAL)
    return timer


def test_phase_timer_uses_patched_monotonic_clock():
    """Production timer reads time.monotonic; tests may inject a clock."""
    clock = _FakeClock(start=42.0)
    timer = _PhaseTimer(clock=clock)
    clock.advance(0.250)
    duration_ms = timer.mark(PHASE_FIXTURE_READY)
    assert duration_ms == 250.0


def test_phase_names_match_canonical_work():
    """Every named phase encloses exactly the work its name promises."""
    clock = _FakeClock()
    timer = _drive_all_phases(clock, per_phase_seconds=0.123)
    names = set(timer.durations_ms().keys())
    expected = set(_LIVE_SLICE_PHASES)
    assert names == expected, (
        f"phase names diverged: missing={expected - names}, extra={names - expected}"
    )


def test_phase_durations_are_nonnegative_milliseconds():
    """Every phase duration must be a non-negative float, in milliseconds."""
    clock = _FakeClock()
    timer = _drive_all_phases(clock, per_phase_seconds=0.05)
    durations = timer.durations_ms()
    for name, value in durations.items():
        assert isinstance(value, float), f"{name}: {value!r}"
        assert value >= 0.0, f"{name} duration must be non-negative, got {value}"


def test_phase_durations_equal_patched_clock_deltas():
    """Each phase's reported ms equals the patched clock advance (in ms)."""
    clock = _FakeClock()
    deltas = {
        PHASE_FIXTURE_READY: 0.20,
        PHASE_SESSION_PLATFORM_STARTUP: 0.35,
        PHASE_WINDOW_DISCOVERY: 0.10,
        PHASE_ATTACH: 0.15,
        PHASE_SEMANTIC_READINESS: 0.40,
        PHASE_INITIAL_OBSERVE_CAPTURE: 0.30,
        PHASE_REVERSIBLE_ACTIONS_INPUT: 0.50,
        PHASE_TEARDOWN: 0.05,
    }
    timer = _PhaseTimer(clock=clock)
    for name, delta in deltas.items():
        clock.advance(delta)
        reported = timer.mark(name)
        assert reported == round(delta * 1000.0, 3), (name, reported, delta)
    clock.advance(0.123)
    total_reported = timer.mark(PHASE_LIVE_SLICE_TOTAL)
    expected_total_ms = round((sum(deltas.values()) + 0.123) * 1000.0, 3)
    assert total_reported == expected_total_ms


def test_live_slice_total_equals_full_clock_span_from_slice_start():
    """``live_slice_total`` always measures from slice start, not the last mark."""
    clock = _FakeClock(start=500.0)
    timer = _PhaseTimer(clock=clock)
    clock.advance(0.1)
    timer.mark(PHASE_FIXTURE_READY)
    clock.advance(0.2)
    timer.mark(PHASE_ATTACH)
    clock.advance(0.3)
    timer.mark(PHASE_LIVE_SLICE_TOTAL)
    durations = timer.durations_ms()
    assert durations[PHASE_FIXTURE_READY] == 100.0
    assert durations[PHASE_ATTACH] == 200.0
    assert durations[PHASE_LIVE_SLICE_TOTAL] == 600.0, (
        "live_slice_total must equal clock span from slice start (not from last mark)"
    )


def test_phase_durations_preserve_canonical_order_in_receipt():
    """Receipt ordering must match the canonical work order, not insertion order."""
    clock = _FakeClock()
    timer = _drive_all_phases(clock, per_phase_seconds=0.01)
    assert list(timer.durations_ms().keys()) == list(_LIVE_SLICE_PHASES)


def test_unmarked_phases_are_absent_from_receipt():
    """A skipped phase does not appear with a 0.0 placeholder; only marked phases do."""
    clock = _FakeClock()
    timer = _PhaseTimer(clock=clock)
    clock.advance(0.5)
    timer.mark(PHASE_FIXTURE_READY)
    clock.advance(0.25)
    timer.mark(PHASE_LIVE_SLICE_TOTAL)
    names = list(timer.durations_ms().keys())
    assert names == [PHASE_FIXTURE_READY, PHASE_LIVE_SLICE_TOTAL]
    assert timer.durations_ms()[PHASE_FIXTURE_READY] == 500.0


def test_phase_timer_swallows_clock_anomaly_to_zero():
    """A non-monotonic clock (shouldn't happen, but if it does) clamps to 0."""
    clock = _FakeClock(start=10.0)
    timer = _PhaseTimer(clock=clock)
    clock.value -= 0.5  # simulate anomaly: clock went backwards
    duration = timer.mark(PHASE_FIXTURE_READY)
    assert duration == 0.0


def test_teardown_finish_measures_only_the_exact_cleanup_span():
    clock = _FakeClock()
    timer = _PhaseTimer(clock=clock)
    clock.advance(1.0)
    timer.mark(PHASE_REVERSIBLE_ACTIONS_INPUT)
    teardown_started = timer.begin()
    clock.advance(0.275)
    assert timer.finish(PHASE_TEARDOWN, teardown_started) == 275.0
    timer.mark(PHASE_LIVE_SLICE_TOTAL)
    assert timer.durations_ms()[PHASE_LIVE_SLICE_TOTAL] == 1275.0


def test_finalized_timings_are_attached_after_teardown():
    clock = _FakeClock()
    timer = _PhaseTimer(clock=clock)
    clock.advance(0.1)
    timer.mark(PHASE_FIXTURE_READY)
    teardown_started = timer.begin()
    clock.advance(0.2)
    timer.finish(PHASE_TEARDOWN, teardown_started)
    timer.mark(PHASE_LIVE_SLICE_TOTAL)
    checks = [
        {"check": "route:input", "evidence": {}},
        {"check": "live_slice", "evidence": {"existing": True}},
    ]

    _attach_live_slice_timings(checks, timer)

    evidence = checks[1]["evidence"]
    assert evidence["existing"] is True
    assert evidence["phase_timings_ms"][PHASE_TEARDOWN] == 200.0
    assert evidence["phase_timings_ms"][PHASE_LIVE_SLICE_TOTAL] == 300.0
