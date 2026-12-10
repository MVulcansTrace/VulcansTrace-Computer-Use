"""Form transactions disambiguate real inputs and stop before unsafe continuation."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from src.scene import build_scene_graph, resolve_query
from src.script.schema import ScriptError
from src.session_act import SessionActMixin


class _FormSession:
    """Small application model using the production semantic resolver."""

    def __init__(self, platform="x11", *, duplicate_input=False):
        self._platform = SimpleNamespace(capabilities=SimpleNamespace(platform=platform))
        self.trace_path = "/tmp/form-transaction.jsonl"
        self.values = {"first": "old first", "second": "old second", "enabled": False}
        self.submissions = []
        self.verified = True
        self.blocked = False
        self.submit_verified = True
        edit, label, container = (
            ("EditControl", "TextControl", "ComboBoxControl")
            if platform == "win32"
            else ("edit", "text", "combo box")
        )
        controls: list[dict[str, Any]] = [{"name": "Form", "role": "window", "depth": 0}]
        for index, (key, name) in enumerate((("first", "Find what:"), ("second", "Replace with:"))):
            for suffix, role, depth in (("label", label, 1), ("container", container, 1), ("input", edit, 2)):
                controls.append({
                    "automation_id": key if suffix == "input" else f"{key}-{suffix}",
                    "name": name, "role": role, "depth": depth,
                    "bbox": [10, 20 + 50 * index, 200, 60 + 50 * index],
                    "enabled": True,
                })
        if duplicate_input:
            controls.append({
                "automation_id": "duplicate", "name": "Find what:", "role": edit,
                "depth": 1, "bbox": [250, 20, 450, 60], "enabled": True,
            })
            self.values["duplicate"] = "untouched duplicate"
        controls.extend([
            {"automation_id": "enabled", "name": "Match case", "role": "checkbox", "depth": 1},
            {"automation_id": "submit", "name": "Replace All", "role": "button", "depth": 1},
        ])
        self.scene = build_scene_graph(controls, [])
        self._previous_targets: dict[str, dict[str, Any]] = {}

    def type(self, *, query, text, **kwargs):
        if self.blocked:
            return {"status": "risk_policy_blocked", "error": "approval required"}
        resolution = resolve_query(self.scene, query)
        if resolution["status"] != "resolved":
            return {"status": "error", "resolution": resolution}
        node = self.scene["nodes"][resolution["node_id"]]
        self.values[node["automation_id"]] = text
        return {"status": "ok", "enter": {"verified": self.verified}}

    def _act_once(self, action, **kwargs):
        if action["type"] == "toggle":
            resolution = resolve_query(self.scene, action["query"])
            assert resolution["status"] == "resolved"
            node = self.scene["nodes"][resolution["node_id"]]
            self.values[node["automation_id"]] = action["checked"]
            return {"status": "ok", "trace_entry": {"detail": {"verified": True}}}
        self.submissions.append(dict(self.values))
        return {"status": "ok", "expectations": {"expectations_met": self.submit_verified}}

    def observe(self, **kwargs):
        return {"status": "ok"}

    def _record_event(self, event):
        pass

    def _resolve_verbosity(self, verbosity):
        return verbosity or "compact"

    fill_form = SessionActMixin.fill_form
    _observe_after_dispatch = SessionActMixin._observe_after_dispatch
    _later_stage = SessionActMixin._later_stage
    _raised_stage_result = SessionActMixin._raised_stage_result
    _submit_button_bound_to_node = SessionActMixin._submit_button_bound_to_node
    _submit_stage_receipt = SessionActMixin._submit_stage_receipt


@pytest.mark.parametrize("platform", ["x11", "win32"])
def test_form_fills_inputs_not_same_named_labels_or_containers(platform):
    session = _FormSession(platform)
    result = session.fill_form(
        fields={"Find what:": "draft", "Replace with:": 42, "Match case": True},
        submit={"button": {"name": "Replace All", "role": "button"}},
    )

    assert result["status"] == "ok"
    assert result["fields_filled"] == 3
    expected = {"first": "draft", "second": "42", "enabled": True}
    assert session.values == expected
    assert session.submissions == [expected]


def test_duplicate_real_inputs_remain_ambiguous_without_later_edits_or_submit():
    session = _FormSession("win32", duplicate_input=True)
    before = dict(session.values)
    result = session.fill_form(
        fields={"Find what:": "draft", "Replace with:": "approved"},
        submit={"button": {"name": "Replace All"}},
    )

    assert result["status"] == "error"
    assert result["field_results"][0]["error"]["status"] == "ambiguous"
    assert result["fields_filled"] == 0
    assert session.values == before
    assert session.submissions == []


def test_unverified_applied_field_stops_later_edits_and_submit():
    session = _FormSession()
    session.verified = False
    result = session.fill_form(
        fields={"Find what:": "draft", "Replace with:": "approved"},
        submit={"button": {"name": "Replace All"}},
    )

    assert result["status"] == "error"
    assert result["fields_filled"] == 0
    assert session.values == {"first": "draft", "second": "old second", "enabled": False}
    assert session.submissions == []


def test_policy_refusal_is_preserved_without_field_changes():
    session = _FormSession()
    before = dict(session.values)
    session.blocked = True
    result = session.fill_form(fields={"Find what:": "draft", "Replace with:": "approved"})

    assert result["status"] == "risk_policy_blocked"
    assert result["fields_filled"] == 0
    assert session.values == before


def test_failed_submit_postcondition_is_not_completion():
    session = _FormSession()
    session.submit_verified = False
    result = session.fill_form(
        fields={"Find what:": "draft"},
        submit={"button": {"name": "Replace All"}},
        expect={"text_added": "Replaced"},
    )

    assert result["status"] == "error"
    assert session.submissions == [{"first": "draft", "second": "old second", "enabled": False}]


def test_empty_form_is_rejected_before_mutation():
    session = _FormSession()
    before = dict(session.values)
    with pytest.raises(ScriptError, match="non-empty"):
        session.fill_form(fields={})
    assert session.values == before
    assert session.submissions == []


@pytest.mark.parametrize("shape", [True, "true", 1, [{"key": "Return"}]])
def test_a_submit_that_is_not_an_object_is_refused_before_any_write(shape):
    """A submit the call cannot honour must be named, never dropped.

    The guard keyed on ``isinstance(submit, dict)``, so a truthy
    non-dict skipped the submit path *and* the shape check: no key was
    pressed, no error raised, and the receipt said ``submit: null`` for
    a submit the caller asked for. A Windows drive sent ``submit: true``
    twice and read ``verified: true`` both times.
    """
    session = _FormSession()
    before = dict(session.values)

    with pytest.raises(ScriptError, match="submit must be an object"):
        session.fill_form(fields={"first": "draft"}, submit=shape)

    # Refused before dispatch: nothing was written and nothing submitted.
    assert session.values == before
    assert session.submissions == []


def test_a_well_formed_submit_still_reaches_the_form():
    """The validator must not refuse the shapes the contract documents."""
    session = _FormSession()

    result = session.fill_form(
        fields={"first": "draft"},
        submit={"button": {"name": "Save", "role": "button"}},
    )

    assert result["submit"] is not None
    assert session.submissions
