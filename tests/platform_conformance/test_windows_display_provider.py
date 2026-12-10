"""Linux-safe contracts for native Windows topology and DPI truth."""
from __future__ import annotations

import ctypes
from copy import deepcopy
from dataclasses import replace
from typing import Any

import pytest

from src.platform import display_providers
from src.platform.capability_registry import Topology, classify_topology
from src.platform.windows_display_provider import (
    DpiAwarenessReceipt,
    NativeDisplayPath,
    NativeMonitor,
    SNAPSHOT_SCHEMA,
    WindowsTopologyError,
    _CtypesWindowsDisplayApi,
    _LUID,
    _MODE_INFO,
    _MONITORINFOEXW,
    _PATH_INFO,
    _PATH_SOURCE_INFO,
    _PATH_TARGET_INFO,
    _SOURCE_DEVICE_NAME,
    _SOURCE_MODE,
    _TARGET_DEVICE_NAME,
    _VIDEO_SIGNAL_INFO,
    _UINT32,
    ensure_windows_dpi_awareness,
    probe_windows_topology,
    publish_windows_topology_probe,
    validate_windows_topology_snapshot,
    probe_windows_window_context,
)


RESOLVED_DPI = DpiAwarenessReceipt(
    status="resolved",
    observed_before="per_monitor_v2",
    observed_after="per_monitor_v2",
    set_result="already_correct",
)


class FakeDpiApi:
    def __init__(
        self,
        before: str,
        after: str,
        *,
        changed: bool = True,
        error: int = 0,
        failure: Exception | None = None,
    ) -> None:
        self.before = before
        self.after = after
        self.changed = changed
        self.error = error
        self.failure = failure
        self.calls = 0

    def context_name(self) -> str:
        return self.before if self.calls == 0 else self.after

    def set_per_monitor_v2(self) -> tuple[bool, int]:
        self.calls += 1
        if self.failure is not None:
            raise self.failure
        return self.changed, self.error


class FakeDisplayApi:
    def __init__(
        self,
        paths: list[NativeDisplayPath],
        monitors: list[NativeMonitor],
        *,
        failure: Exception | None = None,
    ) -> None:
        self.paths = paths
        self.monitors = monitors
        self.failure = failure

    def query_active_paths(self) -> list[NativeDisplayPath]:
        if self.failure is not None:
            raise self.failure
        return list(self.paths)

    def enum_monitors(self) -> list[NativeMonitor]:
        return list(self.monitors)


class FakeWindowApi:
    def __init__(self, metrics: dict[str, Any]) -> None:
        self.metrics = metrics
        self.calls: list[int] = []

    def window_metrics(self, hwnd: int) -> dict[str, Any]:
        self.calls.append(hwnd)
        return deepcopy(self.metrics)

def _identity(seed: str) -> str:
    return (seed.encode("utf-8").hex() * 64)[:64]


def _path(
    name: str = r"\\.\DISPLAY1",
    *,
    identity: str | None = None,
    source_id: int = 0,
    target_id: int = 0,
    x: int = 0,
    y: int = 0,
    width: int = 2560,
    height: int = 1440,
    rotation: int = 0,
) -> NativeDisplayPath:
    return NativeDisplayPath(
        adapter_low=1,
        adapter_high=0,
        source_id=source_id,
        target_id=target_id,
        gdi_device_name=name,
        friendly_name=f"Monitor {target_id + 1}",
        target_identity=identity or _identity(name),
        x=x,
        y=y,
        width=width,
        height=height,
        rotation=rotation,
        refresh_hz=60.0,
        output_technology=5,
    )


def _monitor(
    name: str = r"\\.\DISPLAY1",
    *,
    handle: int = 1,
    x: int = 0,
    y: int = 0,
    width: int = 2560,
    height: int = 1440,
    primary: bool = True,
    dpi: int = 96,
) -> NativeMonitor:
    return NativeMonitor(
        handle=handle,
        gdi_device_name=name,
        left=x,
        top=y,
        right=x + width,
        bottom=y + height,
        work_left=x,
        work_top=y,
        work_right=x + width,
        work_bottom=y + height - 40,
        primary=primary,
        dpi_x=dpi,
        dpi_y=dpi,
    )


def _mss(monitors: list[NativeMonitor]) -> list[dict[str, int]]:
    left = min(item.left for item in monitors)
    top = min(item.top for item in monitors)
    right = max(item.right for item in monitors)
    bottom = max(item.bottom for item in monitors)
    return [
        {"left": left, "top": top, "width": right - left, "height": bottom - top},
        *(item.bounds for item in reversed(monitors)),
    ]


def _resolved_probe(
    paths: list[NativeDisplayPath] | None = None,
    monitors: list[NativeMonitor] | None = None,
):
    actual_paths = paths or [_path()]
    actual_monitors = monitors or [_monitor()]
    return probe_windows_topology(
        api=FakeDisplayApi(actual_paths, actual_monitors),
        mss_monitors=_mss(actual_monitors),
        dpi_receipt=RESOLVED_DPI,
    )


def _published_receipt(probe, generation: int = 1) -> dict[str, Any]:
    model = replace(
        probe.model,
        outputs=tuple(replace(item, generation=generation) for item in probe.model.outputs),
        topology_generation=generation,
    )
    receipt = publish_windows_topology_probe(probe, model)
    receipt["host"] = {"platform": "Windows"}
    receipt["companion"] = {
        "valid": True,
        "package": "vulcanstrace-windows-companion",
        "protocol": 10,
        "service_installed": False,
        "receipt_sha256": "a" * 64,
        "manifest_sha256": "b" * 64,
    }
    return receipt


def test_ctypes_layouts_match_windows_sdk_contracts() -> None:
    assert ctypes.sizeof(_LUID) == 8
    assert ctypes.sizeof(_SOURCE_MODE) == 20
    assert ctypes.sizeof(_VIDEO_SIGNAL_INFO) == 48
    assert ctypes.sizeof(_MODE_INFO) == 64
    assert ctypes.sizeof(_PATH_SOURCE_INFO) == 20
    assert ctypes.sizeof(_PATH_TARGET_INFO) == 48
    assert ctypes.sizeof(_PATH_INFO) == 72
    assert ctypes.sizeof(_SOURCE_DEVICE_NAME) == 84
    assert ctypes.sizeof(_TARGET_DEVICE_NAME) == 420
    assert ctypes.sizeof(_MONITORINFOEXW) == 104


@pytest.mark.parametrize(
    ("before", "after", "changed", "error", "status", "set_result"),
    [
        ("per_monitor_v2", "per_monitor_v2", True, 0, "resolved", "already_correct"),
        ("unaware", "per_monitor_v2", True, 0, "resolved", "set"),
        ("system", "system", False, 5, "incompatible", "failed"),
    ],
)
def test_dpi_bootstrap_is_exact_and_fail_closed(
    before: str,
    after: str,
    changed: bool,
    error: int,
    status: str,
    set_result: str,
) -> None:
    api = FakeDpiApi(before, after, changed=changed, error=error)
    receipt = ensure_windows_dpi_awareness(api)
    assert receipt.status == status
    assert receipt.set_result == set_result
    assert receipt.observed_after == after
    assert receipt.error_code == error
    assert receipt.resolved is (status == "resolved")
    assert api.calls == (0 if before == "per_monitor_v2" else 1)


def test_dpi_bootstrap_surfaces_native_failure() -> None:
    receipt = ensure_windows_dpi_awareness(
        FakeDpiApi("unaware", "unaware", failure=OSError("denied"))
    )
    assert receipt.status == "error"
    assert receipt.resolved is False
    assert "denied" in receipt.detail


def test_single_display_snapshot_resolves_and_validates_after_generation_stamp() -> None:
    probe = _resolved_probe()
    assert probe.receipt["schema"] == SNAPSHOT_SCHEMA
    assert probe.receipt["status"] == "resolved"
    assert probe.model.source == "win32_displayconfig"
    assert len(probe.model.outputs) == 1
    assert classify_topology(probe.model) is Topology.SINGLE_DPI_SINGLE_DISPLAY

    receipt = _published_receipt(probe, 7)
    assert receipt["topology_generation"] == 7
    assert receipt["outputs"][0]["generation"] == 7
    assert validate_windows_topology_snapshot(receipt) == {
        "passed": True,
        "schema": SNAPSHOT_SCHEMA,
        "errors": [],
    }
    serialized = str(receipt).casefold()
    assert "monitordevicepath" not in serialized
    assert "adapterdevicepath" not in serialized

def test_window_context_binds_fresh_hwnd_to_exact_output_and_dpi() -> None:
    paths = [
        _path(identity="1" * 64, target_id=0, x=-1920, width=1920, height=1080),
        _path(
            name=r"\\.\DISPLAY2",
            identity="2" * 64,
            source_id=1,
            target_id=1,
            x=0,
            width=2560,
            height=1440,
        ),
    ]
    monitors = [
        _monitor(handle=1, x=-1920, width=1920, height=1080, primary=False),
        _monitor(
            name=r"\\.\DISPLAY2",
            handle=2,
            x=0,
            width=2560,
            height=1440,
            primary=True,
            dpi=144,
        ),
    ]
    probe = _resolved_probe(paths, monitors)
    model = replace(
        probe.model,
        outputs=tuple(replace(output, generation=4) for output in probe.model.outputs),
        topology_generation=4,
    )
    api = FakeWindowApi(
        {
            "window_rect": {"left": 100, "top": 50, "width": 900, "height": 700},
            "monitor_bounds": {"left": 0, "top": 0, "width": 2560, "height": 1440},
            "window_dpi": 144,
            "window_awareness": "per_monitor_v2",
        }
    )

    context = probe_windows_window_context(
        4242,
        model,
        window_generation=7,
        api=api,
    )

    assert context.resolved
    assert context.window_id == "4242"
    assert context.window_generation == 7
    assert context.output_id == "win32:" + ("2" * 16)
    assert context.output_dpi_x == 144
    assert context.window_dpi == 144
    assert context.window_awareness == "per_monitor_v2"
    assert context.topology_fingerprint == model.topology_fingerprint
    assert api.calls == [4242]


def test_window_context_refuses_ambiguous_or_unmapped_output() -> None:
    probe = _resolved_probe()
    model = replace(probe.model, topology_generation=1)
    context = probe_windows_window_context(
        12,
        model,
        window_generation=1,
        api=FakeWindowApi(
            {
                "window_rect": {"left": 0, "top": 0, "width": 100, "height": 100},
                "monitor_bounds": {"left": 100, "top": 100, "width": 800, "height": 600},
                "window_dpi": 96,
                "window_awareness": "system",
            }
        ),
    )

    assert not context.resolved
    assert context.output_id == ""
    assert any("exactly one active output" in error for error in context.errors)


def test_extended_negative_origin_and_mixed_dpi_are_projected() -> None:
    paths = [
        _path(source_id=1, target_id=1),
        _path(
            r"\\.\DISPLAY2",
            source_id=2,
            target_id=2,
            x=-1920,
            width=1920,
            height=1080,
        ),
    ]
    monitors = [
        _monitor(),
        _monitor(
            r"\\.\DISPLAY2",
            handle=2,
            x=-1920,
            width=1920,
            height=1080,
            primary=False,
            dpi=144,
        ),
    ]
    probe = _resolved_probe(paths, monitors)
    assert probe.receipt["status"] == "resolved"
    assert probe.receipt["layout"] == "extended"
    assert probe.model.global_bounds == {
        "left": -1920,
        "top": 0,
        "width": 4480,
        "height": 1440,
    }
    assert classify_topology(probe.model) is Topology.MIXED_DPI
    assert {item.scale for item in probe.model.outputs} == {1.0, 1.5}


def test_fingerprint_is_deterministic_across_native_enumeration_order() -> None:
    paths = [
        _path(source_id=1, target_id=1),
        _path(
            r"\\.\DISPLAY2",
            source_id=2,
            target_id=2,
            x=-1920,
            width=1920,
            height=1080,
        ),
    ]
    monitors = [
        _monitor(),
        _monitor(
            r"\\.\DISPLAY2",
            handle=2,
            x=-1920,
            width=1920,
            height=1080,
            primary=False,
        ),
    ]
    first = _resolved_probe(paths, monitors)
    second = _resolved_probe(list(reversed(paths)), list(reversed(monitors)))
    assert first.receipt["topology_fingerprint"] == second.receipt["topology_fingerprint"]
    assert first.receipt["outputs"] == second.receipt["outputs"]


def test_ambiguous_mapping_fails_closed_without_display_outputs() -> None:
    probe = probe_windows_topology(
        api=FakeDisplayApi([_path()], [_monitor(r"\\.\DISPLAY9")]),
        mss_monitors=_mss([_monitor(r"\\.\DISPLAY9")]),
        dpi_receipt=RESOLVED_DPI,
    )
    assert probe.receipt["status"] == "degraded"
    assert probe.receipt["passed"] is False
    assert probe.model.outputs == ()
    assert any("no HMONITOR mapping" in item for item in probe.receipt["errors"])


def test_clone_layout_is_detected_and_never_coordinate_authoritative() -> None:
    first = _path(source_id=0, target_id=1)
    second = _path(
        r"\\.\DISPLAY2",
        source_id=0,
        target_id=2,
        identity=_identity("clone-2"),
    )
    probe = probe_windows_topology(
        api=FakeDisplayApi([first, second], [_monitor()]),
        mss_monitors=_mss([_monitor()]),
        dpi_receipt=RESOLVED_DPI,
    )
    assert probe.receipt["layout"] == "clone"
    assert probe.receipt["status"] == "degraded"
    assert probe.model.outputs == ()
    assert any("clone/mirror" in item for item in probe.receipt["errors"])


def test_mss_mismatch_fails_closed() -> None:
    probe = probe_windows_topology(
        api=FakeDisplayApi([_path()], [_monitor()]),
        mss_monitors=[
            {"left": 0, "top": 0, "width": 1920, "height": 1080},
            {"left": 0, "top": 0, "width": 1920, "height": 1080},
        ],
        dpi_receipt=RESOLVED_DPI,
    )
    assert probe.receipt["mss"]["parity"] is False
    assert probe.receipt["status"] == "degraded"
    assert probe.model.outputs == ()


def test_vertical_layout_uses_native_primary_not_enumeration_order() -> None:
    paths = [
        _path(
            source_id=1,
            target_id=1,
            y=1440,
            width=1920,
            height=1080,
        ),
        _path(
            r"\\.\DISPLAY2",
            source_id=2,
            target_id=2,
        ),
    ]
    monitors = [
        _monitor(
            y=1440,
            width=1920,
            height=1080,
            primary=False,
        ),
        _monitor(
            r"\\.\DISPLAY2",
            handle=2,
        ),
    ]

    probe = _resolved_probe(paths, monitors)

    assert probe.receipt["status"] == "resolved"
    assert probe.receipt["outputs"][0]["gdi_device_name"] == r"\\.\DISPLAY2"
    assert probe.model.global_bounds == {
        "left": 0,
        "top": 0,
        "width": 2560,
        "height": 2520,
    }
    assert classify_topology(probe.model) is Topology.MULTI_DISPLAY


def test_snapshot_validator_recomputes_fingerprint() -> None:
    receipt = _published_receipt(_resolved_probe())
    mutated = deepcopy(receipt)
    mutated["outputs"][0]["physical_bounds"]["width"] += 1
    result = validate_windows_topology_snapshot(mutated)
    assert result["passed"] is False
    assert "topology fingerprint does not match persisted output facts" in result["errors"]


def test_snapshot_validator_requires_installed_package_provenance() -> None:
    receipt = _published_receipt(_resolved_probe())
    receipt["companion"] = None

    result = validate_windows_topology_snapshot(receipt)

    assert result["passed"] is False
    assert "snapshot is not bound to an installed companion receipt" in result["errors"]


def test_platform_dispatch_publishes_stamped_windows_generation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = _resolved_probe()
    published: list[tuple[object, object]] = []
    import src.platform.windows_display_provider as windows_provider

    monkeypatch.setattr(display_providers, "_is_windows", lambda: True)
    monkeypatch.setattr(windows_provider, "probe_windows_topology", lambda: probe)
    monkeypatch.setattr(
        windows_provider,
        "publish_windows_topology_probe",
        lambda actual_probe, model: published.append((actual_probe, model)) or {},
    )
    monkeypatch.setattr(display_providers, "_last_topology_signature", None)
    monkeypatch.setattr(display_providers, "_topology_generation", 0)

    model = display_providers.probe_display_model()

    assert model.topology_generation == 1
    assert model.outputs[0].generation == 1
    assert published == [(probe, model)]


def test_low_level_query_retries_insufficient_buffer_boundedly() -> None:
    api = _CtypesWindowsDisplayApi.__new__(_CtypesWindowsDisplayApi)
    calls = {"sizes": 0, "query": 0}

    def get_sizes(_flags, path_count, mode_count):
        calls["sizes"] += 1
        ctypes.cast(path_count, ctypes.POINTER(_UINT32))[0] = 1
        ctypes.cast(mode_count, ctypes.POINTER(_UINT32))[0] = 1
        return 0

    def query(*_args):
        calls["query"] += 1
        return 122

    api.get_sizes = get_sizes
    api.query = query

    with pytest.raises(WindowsTopologyError, match="bounded retry exhausted"):
        api.query_active_paths(max_attempts=3)

    assert calls == {"sizes": 3, "query": 3}


def test_low_level_query_surfaces_non_retryable_api_error() -> None:
    api = _CtypesWindowsDisplayApi.__new__(_CtypesWindowsDisplayApi)
    api.get_sizes = lambda *_args: 5

    with pytest.raises(WindowsTopologyError) as caught:
        api.query_active_paths()

    assert caught.value.stage == "GetDisplayConfigBufferSizes"
    assert caught.value.code == 5


def test_low_level_decoder_rejects_invalid_source_mode_index() -> None:
    api = _CtypesWindowsDisplayApi.__new__(_CtypesWindowsDisplayApi)
    path = _PATH_INFO()
    path.flags = 1
    path.targetInfo.targetAvailable = 1
    path.sourceInfo.modeInfoIdx = 0xFFFFFFFF

    with pytest.raises(WindowsTopologyError, match="invalid source mode index"):
        api._decode_paths([path], [])


def test_empty_or_failed_native_inventory_fails_closed() -> None:
    empty = probe_windows_topology(
        api=FakeDisplayApi([], []),
        mss_monitors=[],
        dpi_receipt=RESOLVED_DPI,
    )
    failed = probe_windows_topology(
        api=FakeDisplayApi([], [], failure=WindowsTopologyError("QueryDisplayConfig", 5)),
        mss_monitors=[],
        dpi_receipt=RESOLVED_DPI,
    )

    assert empty.model.outputs == ()
    assert empty.receipt["status"] == "degraded"
    assert failed.model.outputs == ()
    assert failed.receipt["status"] == "unavailable"
    assert any("Windows error 5" in item for item in failed.receipt["errors"])


def test_rotated_output_is_retained_as_native_truth() -> None:
    path = _path(width=1440, height=2560, rotation=90)
    monitor = _monitor(width=1440, height=2560)

    probe = _resolved_probe([path], [monitor])

    assert probe.receipt["status"] == "resolved"
    assert probe.model.outputs[0].rotation == 90
    assert classify_topology(probe.model) is Topology.ROTATED


def test_non_windows_dpi_bootstrap_is_explicit_noop() -> None:
    receipt = ensure_windows_dpi_awareness()
    assert receipt.status == "not_applicable"
    assert receipt.resolved is False
