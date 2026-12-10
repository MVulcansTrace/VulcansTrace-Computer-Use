"""Attached visual/OCR input admission (owner Option E).

Backend-independent coverage: the effective-route classifier, the executor's
pixel-route refusals, the session act refusal receipt, and the observer's
published target suggestions. No display, backend process or capture runs.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from src.backends.visual_policy import (
    ATTACHED_VISUAL_INPUT_CODE,
    AttachedVisualInputRefused,
)
from src.platform.contracts import ROW_NOT_SELECTED, RouteUnavailableError
from src.observability import build_target_candidates, render_agent_brief
from src.scene import build_scene_targets
from src.script.executor import Executor
from src.script.schema import (
    pixel_route_for_action,
    retained_target_pixel_route,
)
from src.session_act import (
    _node_pixel_route,
    _require_unbound_visual_for_node,
)
from tests.test_session import FakeBackend, _session


class _InputBackend:
    """Attached or unbound pointer backend with call counters."""

    def __init__(self, *, attached: bool) -> None:
        if attached:
            self._window_id = 4242
        self.click_at_calls = []
        self.click_calls = []
        self.hover_at_calls = []

    def click_at(self, x, y, *, move_delay=0.0, button="left", clicks=1):
        self.click_at_calls.append((x, y, button, clicks))
        return "click_at"

    def click(self, **selector):
        self.click_calls.append(selector)
        return "semantic_click"

    def hover_at(self, x, y, *, move_delay=0.0):
        self.hover_at_calls.append((x, y))
        return "hover_at"


def _vision_proposal_scene() -> Dict[str, Any]:
    bbox = {"left": 10, "top": 20, "width": 40, "height": 30,
            "right": 50, "bottom": 50}
    return {
        "nodes": {
            "vision:proposal": {
                "id": "vision:proposal",
                "sources": ["vision"],
                "actionable": True,
                "name": "contours region",
                "bbox": bbox,
                "screen_bbox": bbox,
                "confidence": 0.62,
                "proposal": {
                    "source": "contours",
                    "provider_id": "contours_cv2",
                    "confidence": 0.62,
                    "display_generation": 1,
                },
            }
        }
    }


def _semantic_scene() -> Dict[str, Any]:
    bbox = {"left": 10, "top": 20, "width": 40, "height": 30,
            "right": 50, "bottom": 50}
    return {
        "nodes": {
            "tree:save": {
                "id": "tree:save",
                "sources": ["tree"],
                "actionable": True,
                "name": "Save",
                "role": "push button",
                "automation_id": "SaveButton",
                "bbox": bbox,
                "screen_bbox": bbox,
            }
        }
    }


# ── effective-route classifier ───────────────────────────────────────


def test_read_only_visual_actions_are_never_pixel_input():
    for action in (
        {"type": "assert_visual", "visual": "tpl.png"},
        {"type": "visual_probe", "visuals": ["tpl.png"]},
        {"type": "screenshot"},
        {"type": "assert_text", "text": "Save"},
    ):
        assert pixel_route_for_action(action) is None


def test_explicit_coords_and_semantic_route_win_over_visual():
    assert pixel_route_for_action(
        {"type": "click", "coords": [10, 20], "visual": "tpl.png"}
    ) is None
    assert pixel_route_for_action(
        {"type": "click", "region": {"left": 0, "top": 0, "width": 5, "height": 5}}
    ) is None
    assert pixel_route_for_action(
        {"type": "click", "name": "Save", "role": "push button",
         "visual": "tpl.png"}
    ) is None
    assert pixel_route_for_action(
        {"type": "drag", "coords": [10, 20], "visual": "tpl.png"}
    ) is None


def test_pixel_routes_are_named_only_for_their_effective_shape():
    assert pixel_route_for_action(
        {"type": "click", "visual": "tpl.png"}
    ) == "template"
    assert pixel_route_for_action(
        {"type": "click", "ocr_text": "Save"}
    ) == "ocr_text"
    assert pixel_route_for_action(
        {"type": "click", "name": "Save", "ocr_text": "Save"}
    ) is None
    assert pixel_route_for_action(
        {"type": "click_text", "text": "Save"}
    ) == "ocr_text"
    assert pixel_route_for_action(
        {"type": "click_text", "text": "Save", "screenshot": "x.png"}
    ) == "cached_screenshot_ocr"
    assert pixel_route_for_action(
        {"type": "hover", "visual": "tpl.png"}
    ) == "hover"
    assert pixel_route_for_action(
        {"type": "drag", "visual": "tpl.png"}
    ) == "visual_drag"


def test_retained_target_classifier_keeps_tree_and_flags_pixel_kinds():
    assert retained_target_pixel_route(
        {"kind": "tree", "selector": {"name": "Save"}}
    ) is None
    assert retained_target_pixel_route(
        {"kind": "vision_proposal",
         "selector": {"coords": [10, 20]},
         "suggested_action": {"type": "click", "coords": [10, 20]}}
    ) == "scene_vision_proposal"
    assert retained_target_pixel_route(
        {"kind": "ocr_text",
         "suggested_action": {"type": "click_text", "text": "Save"}}
    ) == "scene_ocr_target"


# ── executor refusals precede every effect ───────────────────────────


def test_executor_refuses_attached_visual_before_match_or_motion(monkeypatch):
    import src.vision as vision

    def _must_not_match(*_args, **_kwargs):
        raise AssertionError("visual matching ran before admission")

    monkeypatch.setattr(vision, "find_visual", _must_not_match)
    backend = _InputBackend(attached=True)
    executor = Executor({}, logger=None)

    with pytest.raises(AttachedVisualInputRefused) as refused:
        executor._act_click({"type": "click", "visual": "tpl.png"}, backend)

    assert refused.value.code == ATTACHED_VISUAL_INPUT_CODE
    assert refused.value.outcome == "not_applied"
    assert backend.click_at_calls == []


def test_executor_keeps_unbound_visual_best_effort(monkeypatch):
    import src.vision as vision

    monkeypatch.setattr(
        vision,
        "find_visual",
        lambda *_args, **_kwargs: {"center_x": 12, "center_y": 14,
                                   "confidence": 0.9},
    )
    backend = _InputBackend(attached=False)
    executor = Executor({}, logger=None)

    detail = executor._act_click({"type": "click", "visual": "tpl.png"}, backend)

    assert detail["source"] == "visual"
    assert backend.click_at_calls == [(12, 14, "left", 1)]


def test_executor_semantic_and_coords_routes_stay_supported(monkeypatch):
    import src.vision as vision

    def _must_not_match(*_args, **_kwargs):
        raise AssertionError("visual matching ran for a non-visual route")

    monkeypatch.setattr(vision, "find_visual", _must_not_match)
    backend = _InputBackend(attached=True)
    executor = Executor({}, logger=None)

    semantic = executor._act_click(
        {"type": "click", "name": "Save", "role": "push button",
         "visual": "tpl.png"},
        backend,
    )
    assert semantic["method"] == "semantic_click"
    assert backend.click_calls and backend.click_at_calls == []

    coords = executor._act_click(
        {"type": "click", "coords": [10, 20], "visual": "tpl.png",
         "relative": False},
        backend,
    )
    assert coords["source"] == "coords"
    assert backend.click_at_calls == [(10, 20, "left", 1)]


def test_executor_refuses_cached_ocr_before_reading_the_frame():
    backend = _InputBackend(attached=True)
    executor = Executor({}, logger=None)

    with pytest.raises(AttachedVisualInputRefused):
        executor._act_click_text(
            {"text": "Save", "screenshot": "/does/not/exist.png"}, backend
        )
    assert backend.click_at_calls == []


def test_executor_refuses_retained_pixel_target_before_raw_coords():
    backend = _InputBackend(attached=True)
    executor = Executor({}, logger=None)
    targets = {
        "vision:proposal": {
            "kind": "vision_proposal",
            "selector": {"coords": [10, 20]},
            "suggested_action": {"type": "click", "coords": [10, 20]},
        }
    }

    with pytest.raises(AttachedVisualInputRefused):
        executor._act_click(
            {"type": "click", "target": "vision:proposal", "targets": targets},
            backend,
        )
    assert backend.click_at_calls == []

    with pytest.raises(AttachedVisualInputRefused):
        executor._act_click_target(
            {"type": "click_target", "target": "vision:proposal",
             "targets": targets},
            backend,
        )
    assert backend.click_at_calls == []


def test_executor_refuses_visual_row_fallback_before_ocr():
    backend = _InputBackend(attached=True)
    executor = Executor({}, logger=None)

    with pytest.raises(RouteUnavailableError) as raised:
        executor._select_row_visually(
            {"type": "select_row", "row_text": "row"},
            backend,
            {"name": "Findings"},
            RuntimeError("native row lookup missed"),
        )
    assert backend.click_at_calls == []
    # The refusal says why the native route selected no row.
    assert raised.value.code == ROW_NOT_SELECTED
    assert "native row lookup missed" in str(raised.value)


# ── compound operations ──────────────────────────────────────────────


@pytest.mark.parametrize("initial_miss", [False, True], ids=["first-attempt", "after-ordinary-recovery"])
def test_perform_on_error_stops_on_the_first_visual_refusal(initial_miss):
    from src.session_perform import SessionPerformMixin

    attempts = []
    recoveries = []

    class _Plan(SessionPerformMixin):
        def _act_once(self, action, **kwargs):
            attempts.append(action)
            if initial_miss and len(attempts) == 1:
                return {"status": "error", "outcome": "not_applied", "error": "control absent"}
            return {
                "status": "refused",
                "dispatched": False,
                "outcome": "not_applied",
                "retry_allowed": False,
                "error": ATTACHED_VISUAL_INPUT_CODE,
                "refusal": {
                    "code": ATTACHED_VISUAL_INPUT_CODE,
                    "route": "template",
                },
            }

        def act(self, action, **kwargs):
            recoveries.append(action)
            return {"status": "ok", "outcome": "applied"}

    plan = _Plan()
    recovery = {"type": "click", "name": "Apply"}
    receipt = plan._perform_step_with_on_error(
        {"action": {"type": "click", "name": "Missing", "visual": "tpl.png"},
         "on_error": {"action": recovery, "re_observe": False}},
        "one",
        verbosity=None,
    )
    assert recoveries == ([recovery] if initial_miss else [])
    assert len(attempts) == 1 + int(initial_miss)
    assert receipt["dispatched"] is False
    assert receipt["retry_allowed"] is False
    assert receipt["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE


# ── session admission receipt ────────────────────────────────────────


def test_session_refuses_attached_ocr_click_before_dispatch(tmp_path):
    session = _session(tmp_path, FakeBackend())
    try:
        result = session.act(
            {"type": "click_text", "text": "Save"}, settle=0, observe=False
        )
    finally:
        session.close()

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE
    assert result["refusal"]["route"] == "ocr_text"


def test_session_refuses_attached_visual_before_match(tmp_path, monkeypatch):
    import src.vision as vision

    def _must_not_match(*_args, **_kwargs):
        raise AssertionError("visual matching ran before session admission")

    monkeypatch.setattr(vision, "find_visual", _must_not_match)
    session = _session(tmp_path, FakeBackend())
    try:
        result = session.act(
            {"type": "click", "visual": "tpl.png"}, settle=0, observe=False
        )
    finally:
        session.close()

    assert result["status"] == "refused"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE
    assert result["refusal"]["route"] == "template"


def test_session_keeps_unbound_ocr_click_supported(tmp_path):
    backend = FakeBackend()
    backend.window_id = None
    calls = []

    def _ocr_click(**kwargs):
        calls.append(kwargs)
        return {"method": "ocr:0.95", "center_x": 20, "center_y": 30}

    backend.ocr_click = _ocr_click
    session = _session(tmp_path, backend)
    try:
        result = session.act(
            {"type": "click_text", "text": "Save"}, settle=0, observe=False
        )
    finally:
        session.close()

    assert result["status"] == "ok"
    assert calls and calls[0]["text"] == "Save"


def test_session_node_route_keeps_semantic_tree_and_flags_pixel_nodes():
    assert _node_pixel_route({"sources": ["tree", "ocr"], "text": "Save"}) is None
    assert _node_pixel_route(
        {"sources": ["vision"], "proposal": {"source": "contours"}}
    ) == "scene_vision_proposal"
    assert _node_pixel_route(
        {"sources": ["ocr"], "text": "Save"}
    ) == "scene_ocr_target"


def test_session_node_refusal_is_typed_and_pre_effect():
    backend = _InputBackend(attached=True)
    refusal = _require_unbound_visual_for_node(
        backend, {"sources": ["ocr"], "text": "Save"}
    )
    assert refusal is not None
    assert refusal["status"] == "refused"
    assert refusal["retry_allowed"] is False
    assert refusal["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE

    unbound = _InputBackend(attached=False)
    assert _require_unbound_visual_for_node(
        unbound, {"sources": ["ocr"], "text": "Save"}
    ) is None


# ── observer suggestions ─────────────────────────────────────────────


def test_scene_targets_keep_pixel_target_visible_without_dispatch():
    attached = build_scene_targets(
        _vision_proposal_scene(), attached_visual=True
    )["vision:proposal"]
    assert attached["kind"] == "vision_proposal"
    assert attached["bbox"]["width"] == 40
    assert attached["selector"] == {}
    assert attached["suggested_action"] == {}
    assert attached["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE
    assert attached["refusal"]["route"] == "scene_vision_proposal"

    unbound = build_scene_targets(_vision_proposal_scene())["vision:proposal"]
    assert unbound["selector"]["coords"] == [30, 35]
    assert unbound["suggested_action"]["coords"] == [30, 35]
    assert "refusal" not in unbound


def test_semantic_scene_target_is_unchanged_when_attached():
    target = build_scene_targets(_semantic_scene(), attached_visual=True)["tree:save"]
    assert target["selector"]["automation_id"] == "SaveButton"
    assert target["suggested_action"]["type"] == "click"
    assert "refusal" not in target


def test_legacy_candidates_keep_ocr_visible_without_click_text():
    ocr_line = {"text": "Save", "confidence": 0.9,
                "left": 10, "top": 20, "right": 50, "bottom": 40,
                "width": 40, "height": 20}
    attached = build_target_candidates([], [ocr_line], attached_visual=True)
    row = next(iter(attached.values()))
    assert row["label"] == "Save"
    assert row["suggested_action"] == {}
    assert row["refusal"]["code"] == ATTACHED_VISUAL_INPUT_CODE

    unbound = build_target_candidates([], [ocr_line])
    assert next(iter(unbound.values()))["suggested_action"]["type"] == "click_text"


def test_agent_brief_does_not_prescribe_raw_point_for_attached_target():
    targets = build_scene_targets(
        _vision_proposal_scene(), attached_visual=True
    )
    brief = render_agent_brief(
        {"window": {"title": "Doc"}, "control_count": 0, "ocr_count": 0},
        targets,
        attached_visual=True,
    )
    assert "pixel dispatch unavailable" in brief
    assert ATTACHED_VISUAL_INPUT_CODE in brief
    assert '"coords"' not in brief
