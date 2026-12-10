"""Adversarial Windows coordinate-authority contracts."""
from __future__ import annotations

import sys
import types
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from src.backends.win.input import InputMixin
from src.platform.contracts import CoordinateAuthorityError
from src.platform.display_contracts import DisplayMode, DisplayModel, DisplayOutput
from src.platform.topology_guard import TopologyGuard
from src.platform.windows_display_provider import WindowsWindowContext
from src.vision.contracts import ProposalSource, RegionProposal
from src.session import DesktopSession
from tests.authority_helpers import best_effort_operation


FINGERPRINT = "a" * 64


def _output(
    provider_id: str,
    *,
    x: int,
    width: int = 1920,
    height: int = 1080,
    dpi: int = 96,
    primary: bool = False,
) -> DisplayOutput:
    return DisplayOutput(
        provider_id=provider_id,
        name=provider_id,
        logical_x=round(x / (dpi / 96.0)),
        logical_y=0,
        logical_width=round(width / (dpi / 96.0)),
        logical_height=round(height / (dpi / 96.0)),
        physical_x=x,
        physical_y=0,
        physical_width=width,
        physical_height=height,
        scale=dpi / 96.0,
        primary=primary,
        mode=DisplayMode(width=width, height=height, refresh_hz=60.0),
        source="win32_displayconfig",
        generation=4,
        effective_dpi_x=dpi,
        effective_dpi_y=dpi,
        work_area={"left": x, "top": 0, "width": width, "height": height - 40},
    )


def _model(*outputs: DisplayOutput) -> DisplayModel:
    left = min(output.physical_x for output in outputs)
    right = max(output.physical_x + output.physical_width for output in outputs)
    height = max(output.physical_height for output in outputs)
    return DisplayModel(
        outputs=tuple(outputs),
        global_bounds={"left": left, "top": 0, "width": right - left, "height": height},
        topology_generation=4,
        source="win32_displayconfig",
        topology_fingerprint=FINGERPRINT,
        provider_status="resolved",
        layout="single" if len(outputs) == 1 else "extended",
        dpi_awareness={"resolved": True, "observed_after": "per_monitor_v2"},
    )


def _window_context(
    model: DisplayModel,
    output: DisplayOutput,
    *,
    rect: dict[str, int] | None = None,
    generation: int = 3,
) -> WindowsWindowContext:
    return WindowsWindowContext(
        status="resolved",
        window_id="99",
        window_generation=generation,
        window_rect=rect or {"left": output.physical_x + 100, "top": 100, "width": 800, "height": 600},
        output_id=output.provider_id,
        output_bounds=output.physical_bounds,
        output_dpi_x=output.effective_dpi_x,
        output_dpi_y=output.effective_dpi_y,
        window_dpi=output.effective_dpi_x,
        window_awareness="per_monitor_v2",
        tool_awareness="per_monitor_v2",
        topology_fingerprint=model.topology_fingerprint,
        topology_generation=model.topology_generation,
        global_bounds=dict(model.global_bounds),
    )


def _capture(model: DisplayModel, context: WindowsWindowContext) -> dict[str, Any]:
    return {
        "display_generation": model.topology_generation,
        "topology_fingerprint": model.topology_fingerprint,
        "topology_status": model.provider_status,
        "global_bounds": dict(model.global_bounds),
        "frame_origin": {"x": model.global_bounds["left"], "y": model.global_bounds["top"]},
        "output_ids": [output.provider_id for output in model.outputs],
        "window_context": context.to_dict(),
        "topology_qualified": True,
    }


def _session(model: DisplayModel, expectation: dict[str, Any]) -> DesktopSession:
    session = object.__new__(DesktopSession)
    session.backend = SimpleNamespace(
        _window=SimpleNamespace(NativeWindowHandle=99),
        window_generation=3,
    )
    session._topology_guard = TopologyGuard()
    session._topology_guard.update(model)
    session._topology_guard.clear_stale()
    session._coordinate_action_expectation = expectation
    session._update_topology_guard = lambda *, force=False: False
    return session


def test_fresh_receipt_binds_negative_origin_output_dpi_and_window(monkeypatch) -> None:
    left = _output("left", x=-1920, primary=False)
    right = _output("right", x=0, dpi=144, primary=True)
    model = _model(left, right)
    context = _window_context(model, right)
    session = _session(
        model,
        {
            "strict": True,
            "qualifiable": True,
            "capture": _capture(model, context),
            "frame_sha256": "b" * 64,
        },
    )
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: context,
    )

    receipt = session._authorize_windows_coordinate_dispatch(
        action="click_at",
        points=[{"x": 200, "y": 200}],
    )

    assert receipt["qualified"] is True
    assert receipt["topology_fingerprint"] == FINGERPRINT
    assert receipt["display_generation"] == 4
    assert receipt["output_id"] == "right"
    assert receipt["effective_dpi_x"] == 144
    assert receipt["window_output_id"] == "right"
    assert receipt["window_rect"] == context.window_rect
    assert receipt["global_bounds"]["left"] == -1920


@pytest.mark.parametrize(
    ("generation", "fingerprint"),
    [(3, FINGERPRINT), (5, FINGERPRINT), (4, "f" * 64), ("4", FINGERPRINT)],
)
def test_stale_future_or_corrupt_topology_refuses(
    monkeypatch,
    generation: Any,
    fingerprint: str,
) -> None:
    output = _output("primary", x=0, primary=True)
    model = _model(output)
    context = _window_context(model, output)
    capture = _capture(model, context)
    capture["display_generation"] = generation
    capture["topology_fingerprint"] = fingerprint
    session = _session(
        model,
        {"strict": True, "qualifiable": True, "capture": capture},
    )
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: context,
    )

    with pytest.raises(CoordinateAuthorityError) as caught:
        session._authorize_windows_coordinate_dispatch(
            action="click_at",
            points=[{"x": 100, "y": 100}],
        )

    assert caught.value.code == "stale_topology"
    assert caught.value.outcome == "not_applied"


def test_window_move_to_other_output_refuses_without_topology_change(monkeypatch) -> None:
    left = _output("left", x=-1920)
    right = _output("right", x=0, primary=True)
    model = _model(left, right)
    observed = _window_context(model, right)
    moved = _window_context(
        model,
        left,
        rect={"left": -1800, "top": 100, "width": 800, "height": 600},
    )
    session = _session(
        model,
        {"strict": True, "qualifiable": True, "capture": _capture(model, observed)},
    )
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: moved,
    )

    with pytest.raises(CoordinateAuthorityError) as caught:
        session._authorize_windows_coordinate_dispatch(
            action="click_at",
            points=[{"x": -1500, "y": 200}],
        )

    assert caught.value.code == "stale_window_output"
    assert caught.value.outcome == "not_applied"


def test_mixed_dpi_cross_output_drag_refuses(monkeypatch) -> None:
    left = _output("left", x=-1920, dpi=96)
    right = _output("right", x=0, dpi=144, primary=True)
    model = _model(left, right)
    context = _window_context(model, right)
    session = _session(model, {"strict": False, "qualifiable": True})
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: context,
    )

    with pytest.raises(CoordinateAuthorityError) as caught:
        session._authorize_windows_coordinate_dispatch(
            action="drag",
            points=[{"x": -100, "y": 100}, {"x": 100, "y": 100}],
        )

    assert caught.value.code == "coordinate_authority_unresolved"



def test_fresh_visual_frame_with_stale_topology_refuses(monkeypatch) -> None:
    output = _output("primary", x=0, primary=True)
    model = _model(output)
    context = _window_context(model, output)
    session = _session(model, {"strict": False, "qualifiable": False})
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: context,
    )
    capture = _capture(model, context)
    capture["display_generation"] = 3

    with pytest.raises(CoordinateAuthorityError) as caught:
        session._authorize_windows_coordinate_dispatch(
            action="click_at",
            points=[{"x": 100, "y": 100}],
            capture=capture,
        )

    assert caught.value.code == "stale_topology"
    assert caught.value.outcome == "not_applied"
def test_provider_degradation_refuses_before_window_lookup(monkeypatch) -> None:
    output = _output("primary", x=0, primary=True)
    model = replace(
        _model(output),
        outputs=(),
        topology_fingerprint="",
        provider_status="degraded",
        source="windows_unresolved",
    )
    session = _session(model, {"strict": False, "qualifiable": False})
    calls = 0

    def should_not_run(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        raise AssertionError("window lookup must not run")

    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        should_not_run,
    )

    with pytest.raises(CoordinateAuthorityError) as caught:
        session._authorize_windows_coordinate_dispatch(
            action="click_at",
            points=[{"x": 10, "y": 10}],
        )

    assert caught.value.code == "coordinate_authority_unresolved"
    assert calls == 0


def test_bare_coordinate_is_fresh_but_explicitly_unqualified(monkeypatch) -> None:
    output = _output("primary", x=0, primary=True)
    model = _model(output)
    context = _window_context(model, output)
    session = _session(
        model,
        {"strict": False, "qualifiable": False, "source": "bare_coordinates"},
    )
    monkeypatch.setattr(
        "src.platform.windows_display_provider.probe_windows_window_context",
        lambda *_args, **_kwargs: context,
    )

    receipt = session._authorize_windows_coordinate_dispatch(
        action="click_at",
        points=[{"x": 10, "y": 10}],
    )

    assert receipt["qualified"] is False
    assert receipt["topology_fingerprint"] == FINGERPRINT

def test_fresh_visual_match_translates_negative_virtual_origin(monkeypatch) -> None:
    import numpy as np
    import src.vision as vision

    capture = {
        "display_generation": 4,
        "topology_fingerprint": FINGERPRINT,
        "topology_status": "resolved",
        "global_bounds": {"left": -1920, "top": -100, "width": 3840, "height": 1180},
        "frame_origin": {"x": -1920, "y": -100},
        "output_ids": ["left", "right"],
        "topology_qualified": True,
    }
    capture_result = SimpleNamespace(
        frame=np.full((100, 100, 3), 100, dtype=np.uint8),
        to_dict=lambda: dict(capture),
    )
    seen: dict[str, Any] = {}

    class Provider:
        def propose(self, frame, *, display_generation):
            seen["shape"] = frame.shape
            seen["generation"] = display_generation
            return [
                RegionProposal(
                    region={"left": 20, "top": 10, "width": 10, "height": 10},
                    source=ProposalSource.TEMPLATE.value,
                    provider_id="test",
                    frame_sha256="d" * 64,
                    display_generation=0,
                    confidence=0.9,
                )
            ]

    def provider_factory(_path, **kwargs):
        seen["region"] = kwargs["region"]
        return Provider()

    monkeypatch.setattr(vision, "_capture_screen_result", lambda: capture_result)
    monkeypatch.setattr(vision, "_legacy_template_provider", provider_factory)

    match = vision.find_visual(
        "template.png",
        region={"left": -1910, "top": -90, "width": 30, "height": 20},
    )

    assert match is not None
    assert seen["region"]["left"] == 10
    assert seen["region"]["top"] == 10
    assert match["left"] == -1900
    assert match["top"] == -90
    assert match["center_x"] == -1895
    assert match["capture"] == capture


class _InputHost(InputMixin):
    def __init__(self) -> None:
        self.window_generation = 1
        self._last_input_result = None
        self.allow = False

    def _authorize_coordinate_dispatch(
        self,
        action: str,
        points: list[dict[str, int]],
    ) -> dict[str, Any]:
        if not self.allow:
            raise CoordinateAuthorityError(
                "stale_topology",
                "expected refusal",
                receipt={"qualified": False},
                generation=2,
            )
        return {
            "display_generation": 2,
            "topology_fingerprint": FINGERPRINT,
            "qualified": True,
        }


def test_refusal_then_fresh_retry_dispatches_exactly_once(monkeypatch) -> None:
    calls: list[tuple[int, int]] = []
    pyautogui = types.ModuleType("pyautogui")
    setattr(
        pyautogui,
        "click",
        lambda *, x, y, **_kwargs: calls.append((x, y)),
    )
    setattr(pyautogui, "moveTo", lambda **_kwargs: None)
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui)
    host = _InputHost()

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(CoordinateAuthorityError):
            host.click_at(10, 20)
    assert calls == []
    assert host._last_input_result is not None
    assert host._last_input_result.outcome == "not_applied"

    host.allow = True
    with best_effort_operation("act", action_type="click"):
        assert host.click_at(10, 20) == "pyautogui"
    assert host._last_input_result is not None
    assert host._last_input_result.coordinate_receipt["qualified"] is True
