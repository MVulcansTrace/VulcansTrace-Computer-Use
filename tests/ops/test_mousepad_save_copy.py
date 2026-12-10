"""The Mousepad save-copy task is scored on Mousepad's own close.

Mousepad 0.7.0 closes a document with Ctrl+W (Close Tab), Ctrl+Shift+W
(Close Window) or Ctrl+Q (Quit), or the matching menu item; closing the
LAST tab quits the editor outright - window and process - so there is no
empty-window title to score, and the reopen route the control walks is a
relaunch (`attach {exe: mousepad, arguments: [<copy>]}`). An Open is
Ctrl+O or the "Open..." menu item.
"""

from __future__ import annotations

from pathlib import Path

from ops.fresh_pair_tasks import (GNOME_TEXT_EDITOR, MOUSEPAD, MOUSEPAD_SAVE_COPY_ROUTE,
                                  SAVE_COPY_ROUTE, TASKS, expected_copy_bytes,
                                  mousepad_save_copy_task_text, save_copy_task_text)
from ops.route_coverage import evaluate_route_coverage

_COPY = "/lane/files/revised-note.txt"


def _act(action, outcome="applied"):
    return {"name": "act", "request": {"action": action}, "response": {"outcome": outcome}}


def _press(key):
    return _act({"type": "press_key", "key": key})


def _type(text, submit):
    return {"name": "type", "request": {"handle": "target:1", "text": text, "replace": True,
                                        "submit": {"button": {"name": submit, "role": "button"}}},
            "response": {"outcome": "applied"}}


def _attach(**request):
    return {"name": "attach", "request": request, "response": {"status": "ok"}}


def _lane(close, reopen):
    """Save the copy, close the document with ``close``, reopen with ``reopen``."""
    return [
        _press("Ctrl+Shift+S"),
        _type("revised-note.txt", "Save"),
        close,
        reopen,
    ]


def test_ctrl_w_and_the_close_menu_items_close_and_a_click_on_close_button_does_not():
    """Ctrl+W is Mousepad's Close Tab, and closing the last tab quits, so
    Ctrl+Shift+W and Ctrl+Q close too; a click on a button named Close is
    no Mousepad close. GNOME Text Editor's scoring is unchanged."""
    for close in (_press("ctrl+w"), _press("Ctrl+Shift+W"), _press("ctrl+q"),
                  _act({"type": "click_target", "name": "Close Tab", "role": "menu item"}),
                  _act({"type": "click", "query": {"name": "Quit", "role": "menu item"}})):
        assert evaluate_route_coverage(
            MOUSEPAD_SAVE_COPY_ROUTE,
            _lane(close, _attach(exe="mousepad", arguments=[_COPY])),
        )["complete"] is True
    other = _act({"type": "click_target", "query": {"name": "Close", "role": "button"}})
    missing = evaluate_route_coverage(
        MOUSEPAD_SAVE_COPY_ROUTE, _lane(other, _attach(exe="mousepad", arguments=[_COPY]))
    )["missing"]
    assert missing == ["close_the_buffer", "reopen_the_copy"]
    # GNOME's route still scores this lane as it did: Ctrl+Q closes nothing there.
    gnome = evaluate_route_coverage(
        SAVE_COPY_ROUTE, _lane(_press("ctrl+q"), _attach(exe="mousepad", arguments=[_COPY]))
    )["missing"]
    assert gnome == ["close_the_buffer", "reopen_the_copy"]
    assert MOUSEPAD.closed_title is None and MOUSEPAD.document_first is True
    assert GNOME_TEXT_EDITOR.closed_title is None


def test_a_relaunch_attach_with_the_copy_path_is_a_close_and_a_reopen():
    """The control's reopen route on Mousepad: after Ctrl+W, `attach {exe:
    mousepad, arguments: [<copy>]}` reopened the copy - whether the reply
    says ok or carries the launched pid (a refused attach whose process
    still launched the editor showed the copy)."""
    for response in ({"status": "ok"}, {"launched_pid": 4242}):
        relaunch = {"name": "attach",
                    "request": {"exe": "mousepad", "arguments": [_COPY]},
                    "response": response}
        assert evaluate_route_coverage(
            MOUSEPAD_SAVE_COPY_ROUTE, _lane(_press("Ctrl+W"), relaunch)
        )["complete"] is True


def test_ctrl_o_and_the_open_without_a_close_is_not_a_reopen():
    """Ctrl+O then the chooser type that names and opens the copy is the
    original document's Open when nothing was closed first: Mousepad's
    last tab quit left no window to retitle, so no `windows` witness can
    stand in for a close either."""
    opens = [
        _press("Ctrl+Shift+S"),
        _type("revised-note.txt", "Save"),
        _press("Ctrl+O"),
        _type("revised-note.txt", "Open"),
    ]
    missing = evaluate_route_coverage(MOUSEPAD_SAVE_COPY_ROUTE, [*opens])["missing"]
    assert missing == ["close_the_buffer", "reopen_the_copy"]


def test_the_mousepad_prompt_differs_from_gnome_s_only_in_the_editor_name():
    """Mousepad's prompt is GNOME Text Editor's with the editor swapped and
    nothing else - no last-tab note, because Mousepad's last tab quits and
    the reopen route (a relaunch) needs no such qualification."""
    lane, limit = Path("/lane"), "Your budget is 500,000 tokens in total"
    gnome = save_copy_task_text(lane, limit)
    mousepad = mousepad_save_copy_task_text(lane, limit)
    assert mousepad == gnome.replace("GNOME Text Editor", "Mousepad")
    assert "last tab" not in mousepad
    assert gnome == save_copy_task_text(lane, limit)


def test_the_registered_task_uses_the_mousepad_lane_end_to_end():
    """The registry entry names Mousepad's prompt, launcher, control lane,
    scorer and route - and its prompt is the one the Mousepad task text
    returns, so wiring cannot drift from behaviour."""
    definition = TASKS["mousepad-save-copy"]
    lane, limit = Path("/lane"), "Maximum 400 tool calls"
    assert definition.task_text(lane, limit) == mousepad_save_copy_task_text(lane, limit)
    assert definition.launch_subject.__name__ == "launch_mousepad_editor"
    assert definition.drive_scripted_lane.__name__ == "drive_mousepad_save_copy_lane"
    assert definition.score_lane.__name__ == "score_mousepad_save_copy_lane"
    assert definition.required_steps == MOUSEPAD_SAVE_COPY_ROUTE
    assert not definition.subject_environment
    # The registered route behaves as MOUSEPAD's: Ctrl+W closes, a relaunch
    # reopens, and the steps are the save-copy ones.
    covered = evaluate_route_coverage(
        definition.required_steps,
        _lane(_press("ctrl+w"), _attach(exe="mousepad", arguments=[_COPY])),
    )
    assert covered["complete"] is True and len(covered["steps"]) == 3
