"""Agent replies leave out what every reply repeats.

Every request a model sends carries the whole conversation, so a reply is
billed again in every later request. Measured over the five selection runs
on VulcansTrace Linux Edition of 2026-12-09, replies carried, beside what a
next call depends on: the whole revalidation receipt of every action through
a handle, kept because the action's own scene change marked it
``invalidated_by: scene_revision_drift`` though the handle is re-proven at
its next use (1.4% of the tokens billed); each search's per-window record
with a scene hash, read counters and the OCR install hint (1.9%); the
router's note, in every input receipt, that it pressed no modifier it did not
own; and a refused popup capture's worker error text. These are gone from
the agent surface; what was searched and how, a realization, a limitation,
any other input detail and a refusal's code stay. The tool catalog itself is
pinned by ``tests/test_tool_description_budget.py``.
"""

from __future__ import annotations

from typing import Any

from src.mcp_agent_results import _project_agent_mutation_result, _project_agent_result

OCR_REASON = "RapidOCR is required for OCR-based clicks: pip install rapidocr-onnxruntime"
ROUTINE = "modifier_preparation_withheld|modifier_release_withheld:no_owned_modifiers"


def _window(**changes: Any) -> dict[str, Any]:
    return {
        "platform": "wslg",
        "identity": "2097167",
        "generation": 1,
        "current": True,
        "provider_revision": "provider-scene:sha256:" + "0" * 64,
        "provider_reads": 0,
        "freshness": "retained_current",
        "complete": True,
        "status": "searched",
        "match_count": 1,
        "realization": None,
        "coverage": {"tree": True, "ocr": False, "ocr_reason": OCR_REASON},
        "limitations": [],
        "resolution": "resolved",
        **changes,
    }


def _found(window: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "vtcu.deep_find/1",
        "status": "resolved",
        "scope": "current_window",
        "query": {"name": "Run", "role": "button"},
        "searched_windows": [window],
        "matches": [{"handle": None, "node_id": "tree:run", "state": "visible", "ancestor_path": [], "rank": 1}],
        "next": None,
    }


def test_a_search_record_keeps_what_was_searched_and_drops_what_every_search_repeats() -> None:
    repeats: dict[str, Any] = {}

    first = _project_agent_result("find", _found(_window()), repeats=repeats)
    second = _project_agent_result("find", _found(_window()), repeats=repeats)

    assert first["searched_windows"] == [{
        "platform": "wslg",
        "identity": "2097167",
        "current": True,
        "complete": True,
        "status": "searched",
        "match_count": 1,
        "coverage": {"tree": True, "ocr": False, "ocr_reason": OCR_REASON},
        "resolution": "resolved",
    }]
    assert second["searched_windows"][0]["coverage"] == {"tree": True, "ocr": False}


def test_a_search_record_keeps_its_realization_and_its_limitations() -> None:
    realization = {"dispatch": {"outcome": "unknown"}}
    limitations = [{"code": "popup_content_unreadable"}]

    projected = _project_agent_result("find", _found(_window(realization=realization, limitations=limitations)))

    (record,) = projected["searched_windows"]
    assert record["realization"] == realization
    assert record["limitations"] == limitations


def test_an_input_receipt_drops_the_routine_modifier_note_and_keeps_any_other_detail() -> None:
    receipt = {"driver": "xdotool", "method": "xdotool", "outcome": "applied", "dispatched": True}

    routine = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "input": {**receipt, "detail": ROUTINE}})
    other = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "input": {**receipt, "detail": f"focus_lost|{ROUTINE}"}})

    assert "detail" not in routine["input"]
    assert other["input"]["detail"] == "focus_lost"


def test_a_refused_popup_capture_keeps_its_codes_and_drops_the_worker_text() -> None:
    capture = {
        "status": "refused",
        "receipt": {},
        "capture": {},
        "limitations": [{
            "code": "popup_capture_refused",
            "reason": "association_refused",
            "message": "popup association refused: a11y worker error during 'backend_call': ...",
            "node_id": "tree:popuproot:2",
        }],
    }

    projected = _project_agent_mutation_result(
        {"status": "ok", "outcome": "applied", "observation": {"status": "ok", "popup_capture": capture}})

    assert projected["observation"]["popup_capture"] == {
        "status": "refused",
        "limitations": [{"code": "popup_capture_refused", "reason": "association_refused",
                         "node_id": "tree:popuproot:2"}],
    }
