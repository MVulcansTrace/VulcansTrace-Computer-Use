"""The FeatherPad save-copy task is scored on FeatherPad's own keys.

FeatherPad closes a document with Ctrl+Shift+Q or File > Close; its Ctrl+W
does nothing, so a lane that pressed Ctrl+W, as GNOME Text Editor's runs
do, has closed nothing and cannot have reopened the copy. And its `find`
by role `edit` lists hidden search fields beside the document, so the
document's read is not always the first match.
"""

from __future__ import annotations

from pathlib import Path

from ops.fresh_pair_tasks import (FEATHERPAD, FEATHERPAD_SAVE_COPY_ROUTE, GNOME_TEXT_EDITOR,
                                  SAVE_COPY_ROUTE, _read_the_copy_after, expected_copy_bytes,
                                  featherpad_save_copy_task_text, save_copy_task_text)
from ops.route_coverage import evaluate_route_coverage

_COPY_TITLE = "/lane/files/revised-note.txt"


def _act(action, outcome="applied"):
    return {"name": "act", "request": {"action": action}, "response": {"outcome": outcome}}


def _press(key):
    return _act({"type": "press_key", "key": key})


def _type(text, submit):
    return {"name": "type", "request": {"handle": "target:1", "text": text, "replace": True,
                                        "submit": {"button": {"name": submit, "role": "button"}}},
            "response": {"outcome": "applied"}}


def _lane(close):
    """Save the copy, close the document with ``close``, reopen the copy."""
    return [
        _press("Ctrl+Shift+S"),
        _type("revised-note.txt", "Save"),
        close,
        _press("Ctrl+O"),
        _type("revised-note.txt", "Open"),
    ]


def test_ctrl_w_closes_nothing_in_featherpad_and_its_own_close_does():
    pressed_ctrl_w = evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, _lane(_press("ctrl+w")))
    assert pressed_ctrl_w["missing"] == ["close_the_buffer", "reopen_the_copy"]

    for close in (_press("Ctrl+Shift+Q"),
                  _act({"type": "click_target", "query": {"name": "Close", "role": "menu item"}}),
                  _act({"type": "click_target", "name": "Close", "role": "menu item"})):
        assert evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, _lane(close))["complete"] is True
    # GNOME Text Editor's scoring is unchanged: Ctrl+Shift+Q closes nothing there.
    gnome = evaluate_route_coverage(SAVE_COPY_ROUTE, _lane(_press("Ctrl+Shift+Q")))
    assert gnome["missing"] == ["close_the_buffer", "reopen_the_copy"]


def test_the_featherpad_prompt_adds_only_that_closing_its_last_tab_keeps_the_window():
    """4 of 25 DeepSeek FeatherPad runs avoided or guarded against closing
    its only tab, reasoning that the window would close with it. FeatherPad's
    prompt now says it stays open, right after the reopen sentence; GNOME
    Text Editor's prompt, which its earlier sets were scored on, is unchanged."""
    lane, limit = Path("/lane"), "Your budget is 500,000 tokens in total"
    gnome = save_copy_task_text(lane, limit)
    reopen = "Reopen the saved copy through the editor and report its full contents as observed."

    assert "last tab" not in gnome
    assert featherpad_save_copy_task_text(lane, limit) == gnome.replace(
        "GNOME Text Editor", "FeatherPad").replace(
        reopen, f"{reopen} Closing the last tab keeps FeatherPad's window open.")


def test_a_click_on_another_close_or_a_refused_close_is_not_a_close():
    for close in (_act({"type": "click_target", "query": {"name": "Close", "role": "button"}}),
                  _act({"type": "press_key", "key": "ctrl+shift+q"}, outcome="not_applied")):
        assert "close_the_buffer" in evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, _lane(close))["missing"]


def test_the_copy_s_path_submitted_with_return_in_the_open_dialog_reopens_it():
    """Two runs typed the copy's path into FeatherPad's Open dialog with
    `submit: {"key": "Return"}`; the dialog closed and the editor showed the
    copy, but the scorer knew only "enter" as a confirming key. The path
    typed alone, never submitted, still opens nothing."""
    def typed(**submit):
        return {"name": "type", "request": {"target": "tree:file-name:2", "replace": True,
                                            "text": "/lane/files/revised-note.txt", **submit},
                "response": {"outcome": "applied"}}

    route = [*_lane(_press("Ctrl+Shift+Q"))[:4]]
    submitted = evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, [*route, typed(submit={"key": "Return"})])
    assert submitted["complete"] is True
    assert "reopen_the_copy" in evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, [*route, typed()])["missing"]


def _windows(*rows):
    return {"name": "windows", "request": {}, "response": {"windows": list(rows)}}


def test_the_editor_window_retitled_featherpad_is_a_close_and_another_window_is_not():
    """FeatherPad titles its window "FeatherPad" while it shows no document:
    on the window that showed the note, that title is a close however it
    was made; a new window with that title closes nothing."""
    note = {"window_id": 7, "pid": 41, "title": "/lane/files/source-note.txt"}
    same = _lane(_windows({"window_id": 7, "pid": 41, "title": "FeatherPad"}))
    other = _lane(_windows({"window_id": 8, "pid": 41, "title": "FeatherPad"}))
    assert evaluate_route_coverage(FEATHERPAD_SAVE_COPY_ROUTE, [_windows(note), *same])["complete"] is True
    assert "close_the_buffer" in evaluate_route_coverage(
        FEATHERPAD_SAVE_COPY_ROUTE, [_windows(note), *other])["missing"]


def test_a_featherpad_read_of_the_copy_counts_from_any_match():
    """The document's read follows the hidden search field's in FeatherPad;
    GNOME Text Editor's read is still its first match."""
    calls = [
        {"name": "attach", "request": {}, "response": {"status": "ok", "window": {"title": _COPY_TITLE}}},
        {"name": "find", "request": {"query": {"role": "edit"}, "read_text": True},
         "response": {"status": "ambiguous", "matches": [
             {"observed": {"name": "Search..."}, "text": ""},
             {"observed": {"name": "OPERATIONS NOTE"}, "text": expected_copy_bytes().decode()},
         ]}},
    ]
    assert _read_the_copy_after(calls, -1, FEATHERPAD) is True
    assert _read_the_copy_after(calls, -1, GNOME_TEXT_EDITOR) is False
