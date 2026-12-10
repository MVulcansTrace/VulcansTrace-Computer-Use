"""Exact native identity survives display normalization and scene fusion."""
from __future__ import annotations

import copy
import json
from typing import Any
from unittest.mock import patch

from src.scene import build_scene_graph
from src.sdk.navigation_target import provider_scene_identity
from tests.test_session import FakeBackend, _session


class ExactNameBackend(FakeBackend):
    def __init__(self, controls: list[dict[str, Any]]):
        super().__init__()
        self.controls = copy.deepcopy(controls)
        self.invoked = []

    def snapshot_tree(self) -> dict[str, Any]:
        self.snapshots += 1
        return {"controls": copy.deepcopy(self.controls)}

    def _resolve(self, selector):
        matches = [control for control in self.controls if all(
            not selector.get(key) or selector[key] == control.get(key)
            for key in ("name", "role", "automation_id")
        )]
        if len(matches) != 1:
            raise RuntimeError("exact provider target not found")
        return matches[0]

    def focus(self, **selector):
        self._resolve(selector)
        return super().focus(**selector)

    def set_text(self, text="", **selector):
        control = self._resolve(selector)
        control["name"] = text
        return super().set_text(text, **selector)

    def click(self, **selector):
        control = self._resolve(selector)
        self.invoked.append(control["name"])
        return super().click(**selector)


def _control(name, role="button"):
    return {
        "name": name, "role": role,
        "actions": ["click", "enter_text"] if role == "textbox" else ["click"],
        "bbox": {"left": 10, "top": 10, "width": 200, "height": 100},
    }


def test_fresh_handle_can_replace_and_clear_editor_named_by_its_contents(tmp_path):
    backend = ExactNameBackend([_control("", "textbox")])
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            for text in ("  document\r\nStatus: draft\r\n", "\tapproved\r\n \t", ""):
                found = session.process({"command": "find", "query": {"role": "textbox"}, "fresh": True})
                assert found["status"] == "visible", found
                result = session.process({
                    "command": "type", "handle": found["matches"][0]["handle"],
                    "text": text, "replace": True, "real_focus": False,
                    "mode": "best_effort",
                })
                assert result["status"] == "ok", result
                assert backend.text_value == text
    finally:
        session.close()


def test_normalized_query_and_returned_target_reach_exact_native_button(tmp_path):
    backend = ExactNameBackend([_control("  Column\t\tAction  ")])
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.act({"type": "click", "query": {"name": "Column Action", "role": "button"}})
            assert result["status"] == "ok", result
            assert session.latest_observation is not None
            candidates = json.loads((session.latest_observation / "candidates.json").read_text())
            target = next(key for key, value in candidates["targets"].items() if value["role"] == "button")
            result = session.act({"type": "click_target", "target": target})
            assert result["status"] == "ok", result
            assert backend.invoked == ["  Column\t\tAction  "] * 2
    finally:
        session.close()


def test_ocr_label_on_nameless_control_never_becomes_native_name(tmp_path):
    backend = ExactNameBackend([_control("")])
    session = _session(tmp_path, backend)
    ocr = [{"text": "Execute", "left": 15, "top": 20, "width": 80, "height": 20, "confidence": 0.99}]
    try:
        with patch("src.vision.ocr.list_text", return_value=ocr):
            session.observe()
            result = session.act({"type": "click", "query": {"name": "Execute", "role": "button"}})
            assert result["status"] == "ok", result
            assert session.latest_observation is not None
            candidates = json.loads((session.latest_observation / "candidates.json").read_text())
            target = next(key for key, value in candidates["targets"].items() if value["role"] == "button")
            result = session.act({"type": "click_target", "target": target})
            assert result["status"] == "ok", result
            assert backend.invoked == ["", ""]
    finally:
        session.close()


def test_provider_revision_changes_when_only_native_boundary_whitespace_changes():
    before = build_scene_graph([_control("document", "textbox")], [])
    after = build_scene_graph([_control("document\r\n", "textbox")], [])
    assert provider_scene_identity(before) != provider_scene_identity(after)


def test_unnamed_text_derived_label_targets_native_empty_editor_and_refuses_stale(tmp_path):
    class RealUnnamedEditorBackend(ExactNameBackend):
        def __init__(self, controls):
            super().__init__(controls)
            self.actions = []

        def click(self, **selector):
            control = self._resolve(selector)
            self.actions.append(("click", control))
            return "atspi_action"

        def focus(self, **selector):
            control = self._resolve(selector)
            self.focused_control = True
            self.actions.append(("focus", control))
            return "atspi_focus"

        def set_text(self, text="", **selector):
            control = self._resolve(selector)
            control["text"] = text
            control["value"] = text
            self.text_value = text
            self.actions.append(("set_text", control, text))
            return "atspi_editable_text"

        def _resolve(self, selector):
            matches = [control for control in self.controls if all(
                (selector.get(key) is None or selector[key] == control.get(key))
                for key in ("name", "role", "automation_id")
            )]
            if len(matches) != 1:
                raise RuntimeError(f"exact provider target not found for {selector}")
            return matches[0]

    initial_text = "OPERATIONS NOTE\n\nOverview\nThis is a disposable desktop automation exercise."
    ctrl = {
        "name": "",
        "provider_name": "",
        "automation_id": "",
        "text": initial_text,
        "role": "edit",
        "actions": ["click", "enter_text"],
        "bbox": {"left": 10, "top": 10, "width": 200, "height": 100},
        "__atspi_root_index": 0,
        "__atspi_index_path": [0, 2, 1],
    }
    backend = RealUnnamedEditorBackend([ctrl])
    backend.text_value = initial_text
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()

            # 1. Fresh find -> click via fresh handle
            found = session.process({
                "command": "find",
                "query": {"name": "OPERATIONS NOTE", "role": "edit"},
                "fresh": True,
            })
            assert found["status"] == "visible", found
            click_handle = found["matches"][0]["handle"]
            click_res = session.act({"type": "click", "handle": click_handle})
            assert click_res["status"] == "ok", click_res
            assert backend.actions[-1][0] == "click"

            # 2. Fresh find -> focus via fresh handle
            found = session.process({
                "command": "find",
                "query": {"name": "OPERATIONS NOTE", "role": "edit"},
                "fresh": True,
            })
            assert found["status"] == "visible", found
            focus_handle = found["matches"][0]["handle"]
            focus_res = session.act({"type": "focus", "handle": focus_handle})
            assert focus_res["status"] == "ok", focus_res
            assert backend.actions[-1][0] == "focus"
            assert backend.focused_control is True

            # 3. Fresh find -> type with verify=True
            found = session.process({
                "command": "find",
                "query": {"name": "OPERATIONS NOTE", "role": "edit"},
                "fresh": True,
            })
            assert found["status"] == "visible", found
            type_handle = found["matches"][0]["handle"]
            new_text = "OPERATIONS NOTE\n\nUpdated schedule."
            type_res = session.process({
                "command": "type",
                "handle": type_handle,
                "text": new_text,
                "replace": True,
                "real_focus": False,
                "verify": True,
                "mode": "best_effort",
            })
            assert type_res["status"] == "ok", type_res
            assert backend.text_value == new_text
            assert backend.controls[0]["text"] == new_text
            assert backend.actions[-1][0] == "set_text"

            # 4. Stale handle invariant: old handle from before mutation must not mutate target
            stale_res = session.act({"type": "click", "handle": click_handle})
            assert stale_res.get("status") == "refused", stale_res
            assert backend.text_value == new_text
    finally:
        session.close()
