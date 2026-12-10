"""Tests for transactional input and semantic desktop actions."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.script.schema import ScriptError, validate_script
from src.cli import build_parser
from src.platform.contracts import (
    ActionRefusedError,
    CoordinateAuthorityError,
    InputError,
    InputResult,
    WorkerError,
)


class SemanticBackend:
    def __init__(self) -> None:
        self.state = {
            "focused": False,
            "value": "",
            "checked": False,
            "expanded": False,
            "bbox": {"left": 10, "top": 10, "width": 80, "height": 24},
        }
        self.calls = []
        self.windows = [
            {"window_id": 1, "title": "VulcansTrace", "focused": True},
            {"window_id": 2, "title": "Log Diff", "focused": False},
        ]
        self._last_input_result = None
        self._last_capture_result = None

    def consume_input_result(self):
        res = self._last_input_result
        self._last_input_result = None
        return res

    def consume_capture_result(self):
        res = self._last_capture_result
        self._last_capture_result = None
        return res

    def focus(self, **selector):
        self.calls.append(("focus", selector))
        self.state["focused"] = True
        return "semantic_focus"

    def set_text(self, text="", **selector):
        self.calls.append(("set_text", text, selector))
        self.state["value"] = text
        return "semantic_value"

    def type_text(self, text=""):
        self.calls.append(("type_text", text))
        self.state["value"] += text
        return "semantic_type"

    def get_control_state(self, **selector):
        return dict(self.state)

    def toggle(self, checked=None, **selector):
        before = self.state["checked"]
        self.state["checked"] = (not before) if checked is None else checked
        return {"method": "semantic_toggle", "before": before}

    def set_expanded(self, expanded=False, **selector):
        before = self.state["expanded"]
        self.state["expanded"] = expanded
        return {"method": "semantic_expand", "before": before}

    def select_option(self, value="", **selector):
        self.state["value"] = value
        return "semantic_select"

    def select_combo(self, value="", **selector):
        self.calls.append(("select_combo", value, selector))
        return self.select_option(value=value, **selector)

    def select_row(self, where=None, row_text="", row_index=None, **selector):
        self.calls.append(("select_row", where, row_text, row_index, selector))
        return {
            "method": "semantic_row",
            "row_index": 3,
            "row_text": "FW-001 High",
            "selected": True,
        }

    def list_windows(self):
        return [dict(window) for window in self.windows]

    def switch_window(self, window_id=None, title="", title_re="", index=0):
        for window in self.windows:
            match = window_id is not None and str(window["window_id"]) == str(window_id)
            match = match or bool(title and window["title"] == title)
            if match:
                for item in self.windows:
                    item["focused"] = item is window
                return "semantic_window"
        raise RuntimeError("window not found")

    def get_window_info(self):
        return next(dict(window) for window in self.windows if window["focused"])

    def press_key(self, key=""):
        self.calls.append(("press_key", key))
        return "semantic_key"

    def close_window(self):
        self.calls.append(("close_window",))

    def scroll_into_view(self, **selector):
        self.calls.append(("scroll_into_view", selector))
        return "semantic_scroll_into_view"

    def screenshot_region(self, bbox=None):
        return np.zeros((50, 100, 3), dtype=np.uint8)

    def click_at(self, x, y, *, move_delay=0.0, button="left", clicks=1):
        self.calls.append(("click_at", x, y, button, clicks))
        return "semantic_click_at"

    def control_coords(self, **selector):
        self.calls.append(("control_coords", selector))
        bbox = self.state["bbox"]
        return {
            "x": bbox["left"] + bbox["width"] // 2,
            "y": bbox["top"] + bbox["height"] // 2,
        }

    def activate(self, **selector):
        self.calls.append(("activate", selector))
        return "semantic_activate"

    def set_value(self, value=None, **selector):
        self.calls.append(("set_value", value, selector))
        self.state["value"] = str(value)
        return "semantic_set_value"

    def select_cell(self, column=None, column_index=None, where=None,
                    row_text="", row_index=None, **selector):
        self.calls.append(("select_cell", {
            "column": column, "column_index": column_index,
            "where": where, "row_text": row_text, "row_index": row_index,
            "selector": selector,
        }))
        return {
            "method": "semantic_select_cell",
            "row_index": 0,
            "column_index": column_index if column_index is not None else 1,
            "selected": True,
        }

    def invoke_menu_item(self, path):
        self.calls.append(("invoke_menu_item", list(path)))
        return {"method": "semantic_menu", "path": list(path)}

    def drag(self, x1, y1, x2, y2, *, move_delay=0.0):
        self.calls.append(("drag", x1, y1, x2, y2, move_delay))
        return "semantic_drag"

    def resize_window(self, width, height):
        self.calls.append(("resize_window", width, height))
        return "semantic_resize"


def _executor(tmp_path: Path, backend: SemanticBackend, script=None) -> Executor:
    logger = TraceLogger(output=str(tmp_path / "trace.jsonl"))
    executor = Executor(script or {"actions": []}, logger)
    executor._backend = backend
    return executor


def test_enter_text_focuses_replaces_and_verifies_target_value(tmp_path):
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:query": {
                    "selector": {"automation_id": "AgentQueryInput", "role": "edit"}
                }
            },
            "actions": [],
        },
    )

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "target": "tree:query",
            "text_value": "Run firewall audit",
        },
        backend,
    )

    assert detail["verified"] is True
    assert detail["verification"] == "control_value"
    assert detail["readback"] == "Run firewall audit"
    assert detail["scroll_method"] == "semantic_scroll_into_view"
    assert backend.calls[:3] == [
        ("scroll_into_view", {"automation_id": "AgentQueryInput", "role": "edit"}),
        ("focus", {"automation_id": "AgentQueryInput", "role": "edit"}),
        ("set_text", "Run firewall audit", {"automation_id": "AgentQueryInput", "role": "edit"}),
    ]


def test_enter_text_auto_verifies_empty_replacement(tmp_path):
    backend = SemanticBackend()
    backend.state["value"] = "FIREWALL"
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Input",
            "text_value": "",
            "replace": True,
            "verify": "auto",
            "timeout": 0.1,
        },
        backend,
    )

    assert detail["verified"] is True
    assert detail["verification"] == "control_value"
    assert detail["readback"] == ""
    assert "verification_retry" not in detail



@pytest.mark.parametrize("native_matches", [True, False])
def test_native_text_verification_keeps_the_written_peer_after_rename(tmp_path, monkeypatch, native_matches):
    from types import SimpleNamespace
    from src.backends.linux import _helpers
    from src.backends.linux.atspi import AtspiMixin

    class RenamingBackend(SemanticBackend, AtspiMixin):
        set_text = AtspiMixin.set_text

        def __init__(self):
            super().__init__()
            self.target = SimpleNamespace(name="Search in document", text="")
            self.decoy = SimpleNamespace(name="Another field", text="untouched")
            self.writes = []

        def _find_single(self, *, name, **kwargs):
            return next(peer for peer in (self.target, self.decoy) if peer.name == name)

        def _get_control_info(self, peer):
            return {"name": peer.name, "text": peer.text, "states": ["enabled"], "focused": True}

        def get_control_state(self, **selector):
            return self._get_control_info(self._find_single(**selector))

    backend = RenamingBackend()

    def write_native(peer, text):
        backend.writes.append(peer)
        peer.text = text if native_matches else "provider wrote different text"
        peer.name = "Clear Entry"
        backend.decoy.name = "Search in document"
        backend.decoy.text = "not the requested text" if native_matches else text
        return True

    monkeypatch.setattr(_helpers, "_editable_set_text", write_native)
    executor = _executor(tmp_path, backend)
    action = {"type": "enter_text", "name": "Search in document", "role": "edit", "text_value": "WO-731"}
    if native_matches:
        result = executor._act_enter_text(action, backend)
        assert result["verified"] is True
        assert result["readback"] == "WO-731"
        assert backend.decoy.text == "not the requested text"
    else:
        with pytest.raises(RuntimeError) as refused:
            executor._act_enter_text(action, backend)
        assert getattr(refused.value, "outcome", None) == "unknown"
        assert backend.target.text == "provider wrote different text"
        assert backend.decoy.text == "WO-731"
    assert backend.writes == [backend.target]


def test_native_text_readback_error_never_falls_through_to_another_writer(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from src.backends.linux import _helpers
    from src.backends.linux.atspi import AtspiMixin

    backend = SemanticBackend()
    peer = SimpleNamespace(text="", get_text=lambda: pytest.fail("legacy write fallback after native input"))
    backend._find_single = lambda **kwargs: peer
    backend._text_write_receipt = AtspiMixin._text_write_receipt.__get__(backend)
    backend.set_text = AtspiMixin.set_text.__get__(backend)
    backend._get_control_info = lambda acc: (_ for _ in ()).throw(OSError("native peer disappeared"))
    writes = []

    def write_native(acc, text):
        writes.append(acc)
        acc.text = text
        return True

    monkeypatch.setattr(_helpers, "_editable_set_text", write_native)
    executor = _executor(tmp_path, backend)
    with pytest.raises(InputError) as lost:
        executor._act_enter_text({"type": "enter_text", "name": "Search", "text_value": "WO-731"}, backend)
    assert lost.value.outcome == "unknown"
    assert peer.text == "WO-731"
    assert writes == [peer]

def test_enter_text_allows_receipted_atspi_focus_with_delayed_state(tmp_path):
    """EditableText is exact and readback-verified even if focus lags."""
    backend = SemanticBackend()

    def delayed_atspi_focus(**selector):
        backend.calls.append(("focus", selector))
        backend.state["focused"] = False
        return "atspi_focus"

    backend.focus = delayed_atspi_focus
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Input",
            "value": "Firewall",
            "timeout": 0.1,
        },
        backend,
    )

    assert detail["method"] == "semantic_value"
    assert detail["verified"] is True
    assert detail["focus_method"] == "atspi_focus"
    assert detail["focus_verified"] is False
    assert detail["verification"] == "control_value"
    assert detail["readback"] == "Firewall"


def test_enter_text_accepts_blueprint_value_alias_and_activates_window(tmp_path):
    backend = SemanticBackend()
    backend.windows[0]["focused"] = False
    backend.windows[1]["focused"] = True
    backend.get_window_info = lambda: {
        "window_id": 1, "title": "VulcansTrace", "focused": False
    }
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "AgentQueryInput",
            "value": "Run firewall audit",
        },
        backend,
    )

    assert detail["window_method"] == "semantic_window"
    assert detail["readback"] == "Run firewall audit"


def test_semantic_vocabulary_aliases_validate():
    actions = validate_script(
        {
            "actions": [
                {"type": "dismiss"},
                {"type": "scroll_into_view", "automation_id": "DeepRow"},
            ]
        }
    )

    assert [action["type"] for action in actions] == [
        "dismiss", "scroll_into_view"
    ]


def test_enter_text_can_append_without_replacing(tmp_path):
    backend = SemanticBackend()
    backend.state["value"] = "Hello "
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Input",
            "text_value": "world",
            "replace": False,
        },
        backend,
    )

    assert detail["verified"] is True
    assert backend.state["value"] == "Hello world"


class _CaretBackend(SemanticBackend):
    """A field whose keystrokes land at its caret. A whole-value write
    leaves the caret at the start, as GTK 4.22 does."""

    def __init__(self, value: str, *, caret_key_moves: bool = True) -> None:
        super().__init__()
        self.state["value"] = value
        self.caret = 0
        self.caret_key_moves = caret_key_moves

    def press_key(self, key=""):
        if key == "ctrl+End" and self.caret_key_moves:
            self.caret = len(self.state["value"])
        return super().press_key(key=key)

    def type_text(self, text=""):
        self.calls.append(("type_text", text))
        value = self.state["value"]
        self.state["value"] = value[:self.caret] + text + value[self.caret:]
        self.caret += len(text)
        return "semantic_type"


_APPEND = {"type": "enter_text", "automation_id": "Input", "text_value": "world", "replace": False}


def test_an_append_lands_at_the_end_wherever_the_caret_was(tmp_path):
    backend = _CaretBackend("Hello ")

    detail = _executor(tmp_path, backend)._act_enter_text(dict(_APPEND), backend)

    assert backend.state["value"] == "Hello world"
    assert detail["verified"] is True and detail["readback"] == "Hello world"


def test_an_append_that_landed_elsewhere_is_not_reported_verified(tmp_path):
    """The text is in the value, but not at its end: on the GTK4 fixture
    this read back ``-morewith-key`` and was reported verified."""
    backend = _CaretBackend("Hello ", caret_key_moves=False)

    with pytest.raises(RuntimeError) as failed:
        _executor(tmp_path, backend)._act_enter_text(dict(_APPEND), backend)

    assert backend.state["value"] == "worldHello "
    assert getattr(failed.value, "outcome", None) == "unknown"
    assert "'Hello world'" in str(failed.value) and "'worldHello '" in str(failed.value)


DOCUMENT = (
    "OPERATIONS NOTE\n\nOverview\nThe maintenance window starts at 09:00 UTC.\n"
    "\nContacts\nContact the operations desk after verification.\n"
)


def test_a_spliced_replacement_preserves_every_other_byte(tmp_path):
    """A fresh agent asked to change one line retyped the whole note and
    lost the task on a single trailing newline (cost-program-pair-round
    lane a). Naming only the replaced text cannot reintroduce that class
    of error: the caller never restates what it keeps."""
    backend = SemanticBackend()
    backend.state["value"] = DOCUMENT
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Input",
            "text_value": "The maintenance window starts at 11:30 UTC.",
            "replace": {"match": "The maintenance window starts at 09:00 UTC."},
        },
        backend,
    )

    assert detail["verified"] is True
    assert backend.state["value"] == DOCUMENT.replace("09:00", "11:30")
    assert backend.state["value"].endswith("after verification.\n")
    assert detail["replaced"]["occurrences"] == 1
    assert detail["replaced"]["preserved_length"] == len(DOCUMENT) - len(
        "The maintenance window starts at 09:00 UTC."
    )


@pytest.mark.parametrize(
    "match, reason",
    [
        ("The maintenance window starts at 10:00 UTC.", "does not occur"),
        ("Contact", "occurs 2 times"),
        ("", "non-empty string"),
    ],
)
def test_an_unsafe_splice_refuses_before_writing(tmp_path, match, reason):
    """Absent, ambiguous and malformed matches must all fail closed: a
    miscount that edited the wrong occurrence would corrupt the document
    while reporting success."""
    backend = SemanticBackend()
    backend.state["value"] = DOCUMENT
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Input",
                "text_value": "replacement",
                "replace": {"match": match},
            },
            backend,
        )

    assert reason in str(error.value)
    assert error.value.outcome == "not_applied"
    assert backend.state["value"] == DOCUMENT
    assert not [call for call in backend.calls if call[0] == "set_text"]

@pytest.mark.parametrize(
    "spec",
    [
        '{"match": "The maintenance window starts at 09:00 UTC."}',
        "true",
        "false",
        1,
    ],
)
def test_an_undocumented_replace_shape_refuses_instead_of_overwriting(tmp_path, spec):
    """The match form sent as a JSON
    string was coerced to bool and the whole document was overwritten with
    the one replacement line. Only true, false and the object form exist;
    anything else refuses before any write and names the object form."""
    backend = SemanticBackend()
    backend.state["value"] = DOCUMENT
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Input",
                "text_value": "The maintenance window starts at 11:30 UTC.",
                "replace": spec,
            },
            backend,
        )

    assert "send it as an object" in str(error.value)
    assert error.value.outcome == "not_applied"
    assert backend.state["value"] == DOCUMENT
    assert not [call for call in backend.calls if call[0] == "set_text"]



def test_a_splice_refuses_when_the_provider_publishes_no_text(tmp_path):
    """Splicing against an unreadable control would guess at the bytes it
    claims to preserve, so it names the whole-value route instead."""
    backend = SemanticBackend()
    backend.state["value"] = ""
    backend.state.pop("text", None)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Input",
                "text_value": "replacement",
                "replace": {"match": "anything"},
            },
            backend,
        )

    assert "replace: true" in str(error.value)
    assert error.value.outcome == "not_applied"
    assert not [call for call in backend.calls if call[0] == "set_text"]


class StaleValueBackend(SemanticBackend):
    """Simulates a control whose Value iface is stale while Text holds
    the real content (and vice versa)."""

    def __init__(self, *, text_matches: bool) -> None:
        super().__init__()
        self.text_matches = text_matches

    def set_text(self, text="", **selector):
        self.calls.append(("set_text", text, selector))
        self.state["value"] = "stale-value-iface"
        self.state["text"] = text if self.text_matches else "wrong content"
        return "semantic_value"


def test_enter_text_verification_accepts_text_when_value_is_stale(tmp_path):
    backend = StaleValueBackend(text_matches=True)
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Input",
            "text_value": "Run firewall audit",
        },
        backend,
    )

    assert detail["verified"] is True
    assert detail["verification"] == "control_value"
    assert detail["readback"] == "Run firewall audit"


def test_enter_text_verification_fails_when_neither_field_matches(tmp_path):
    backend = StaleValueBackend(text_matches=False)
    executor = _executor(tmp_path, backend)

    with pytest.raises(RuntimeError, match="verification failed") as exc_info:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Input",
                "text_value": "Run firewall audit",
                "timeout": 0.2,
            },
            backend,
        )
    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_focus_toggle_expand_and_collapse_verify_requested_states(tmp_path):
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    focus = executor._act_focus({"type": "focus", "automation_id": "Control"}, backend)
    toggle = executor._act_toggle(
        {"type": "toggle", "automation_id": "Check", "checked": True}, backend
    )
    expand = executor._act_expand({"type": "expand", "automation_id": "Expander"}, backend)
    collapse = executor._act_collapse(
        {"type": "collapse", "automation_id": "Expander"}, backend
    )

    assert focus["verified"] is True
    assert focus["state"]["focused"] is True
    assert focus["state"]["checked"] is False
    assert toggle["checked"] is True and toggle["verified"] is True
    assert expand["expanded"] is True and expand["verified"] is True
    assert collapse["expanded"] is False and collapse["verified"] is True


def test_toggle_naming_its_state_whose_state_cannot_be_read_after_is_unknown_never_applied(tmp_path):
    """The control exposes no state at all - no positive state and no
    sign that it is a two-state control - so ``toggle checked=true`` cannot be
    verified: the toggle was dispatched and its result is unknown. The
    predecessor returned the applied toggle with ``verified: false`` and
    ``checked: null`` - a success claim the evidence never supported."""
    backend = SemanticBackend()
    backend.get_control_state = lambda **selector: {
        "checked": None,
        "selected": None,
        "pressed": None,
        "expanded": None,
    }
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="could not be read after the toggle") as exc_info:
        executor._act_toggle({"type": "toggle", "name": "Agent Tools", "checked": True}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


# ── toggle: a state transition is verified against the state read before it ──
#
# ``act toggle`` without ``checked`` asks for the control's state to move. Executor._act_toggle stopped at the
# first state it could read and reported ``verified: true`` without comparing it with the state before the call,
# so a control that took the toggle and kept its state was the applied, verified toggle. These cases drive the
# executor over a scripted backend - no platform - so they hold for the AT-SPI and the UIA backend alike.

_AS_READ = object()


class ScriptedToggleBackend(SemanticBackend):
    """A backend whose control reads ``before`` until ``toggle`` was called and
    ``after`` from then on (``True``/``False``, or ``None`` for no positive
    state - the AT-SPI reading of an unchecked box). ``toggle`` reports
    ``reported`` as its ``before`` (the reading itself unless a case says),
    or returns ``result`` whole; ``input_applied`` leaves the receipt of a
    dispatched pointer click behind, as a coordinate fallback does.
    ``evidence`` is merged into every reading - the ``role`` and ``states``
    the AT-SPI backend reports beside the positive states."""

    def __init__(self, *, before, after, reported=_AS_READ, result=None, input_applied=False,
                 evidence=None) -> None:
        super().__init__()
        self.before, self.after = before, after
        self.reported = before if reported is _AS_READ else reported
        self.result = result
        self.input_applied = input_applied
        self.evidence = dict(evidence or {})
        self.toggled = 0

    def get_control_state(self, **selector):
        return {
            "checked": self.after if self.toggled else self.before,
            "selected": None,
            "pressed": None,
            "expanded": None,
            **self.evidence,
        }

    def toggle(self, checked=None, **selector):
        self.toggled += 1
        if self.input_applied:
            self._last_input_result = InputResult(
                driver="pyautogui",
                action="click_at",
                outcome="applied",
                resolved_screen={"x": 20, "y": 30},
            )
        if self.result is not None:
            return self.result
        return {"method": "semantic_toggle", "before": self.reported}


_FLIP = {"type": "toggle", "automation_id": "Check"}


@pytest.mark.parametrize("state", [False, True])
def test_toggle_without_checked_on_a_control_that_keeps_its_state_is_unknown_not_verified(tmp_path, state):
    """The defect at the executor: the backend dispatched its toggle once,
    reported the state before it, and the control still reads that state. The
    act is a typed ``unknown`` saying the requested state change did not
    happen - not the ``verified: true`` detail the predecessor returned."""
    backend = ScriptedToggleBackend(before=state, after=state)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="toggle verification failed") as exc_info:
        executor._act_toggle(dict(_FLIP), backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"
    assert f"still reads {state}, as it read before the toggle" in str(exc_info.value)
    assert "the requested state change did not happen" in str(exc_info.value)
    assert backend.toggled == 1


@pytest.mark.parametrize(("before", "after"), [(False, True), (True, False)])
def test_toggle_without_checked_is_verified_by_the_move_from_the_state_read_before(tmp_path, before, after):
    backend = ScriptedToggleBackend(before=before, after=after)
    executor = _executor(tmp_path, backend)

    detail = executor._act_toggle(dict(_FLIP), backend)

    assert (detail["before"], detail["checked"], detail["verified"]) == (before, after, True)
    assert backend.toggled == 1


# ── toggle: the AT-SPI off state, unverifiable toggles and unreadable states ──
#
# The AT-SPI backend reports only positive states - an unchecked box has no CHECKED, an unpressed GTK 4.22 toggle
# button no PRESSED (and no CHECKABLE either), a
# collapsed GTK4 expander no EXPANDED - so the executor read every uncheck as "no state" and published it
# ``applied`` / ``verified: false``, and read "no positive state before, a positive one after" as a move even
# when the state before could not be read at all. The reading beside the states (``role``, ``states``) shows
# whether the control is a two-state control; where it is, the absence of the positive state reads off and the
# toggle is verified; where it is not, the toggle's result cannot be established and it is ``unknown``.

_TOGGLE_BUTTON = {"role": "toggle button", "states": ["enabled", "sensitive", "visible"]}
_CHECK_BOX = {"role": "checkbox", "states": ["enabled", "sensitive", "visible", "checkable"]}


@pytest.mark.parametrize(
    ("action", "before", "after", "evidence", "reported_before"),
    [
        (_FLIP, True, None, _TOGGLE_BUTTON, True),     # a pressed toggle button released: PRESSED disappears
        (_FLIP, None, True, _TOGGLE_BUTTON, False),    # an unpressed toggle button pressed: off read from the role
        (_FLIP, True, None, _CHECK_BOX, True),         # a checked box unchecked: CHECKABLE without CHECKED
        ({**_FLIP, "checked": False}, True, None, _TOGGLE_BUTTON, True),
    ],
    ids=["flip_pressed_to_released", "flip_released_to_pressed", "flip_checked_to_unchecked", "uncheck"],
)
def test_toggle_reads_the_off_state_atspi_expresses_by_absence_and_verifies_it(
        tmp_path, action, before, after, evidence, reported_before):
    """A two-state AT-SPI control (by role, or declaring CHECKABLE) without
    its positive state reads off, so its uncheck is verified - never the
    ``applied`` / ``verified: false`` result the earlier executor kept for it - and
    its check is verified against the off state read before it."""
    backend = ScriptedToggleBackend(before=before, after=after, evidence=evidence, reported=None)
    executor = _executor(tmp_path, backend)

    detail = executor._act_toggle(dict(action), backend)

    assert (detail["before"], detail["checked"], detail["verified"]) == (reported_before, bool(after), True)
    assert backend.toggled == 1


@pytest.mark.parametrize(
    ("before", "after", "message"),
    [
        (True, None, "could not be read after the toggle"),       # its state vanished, with nothing to read it by
        (None, True, "could not be read before the toggle"),      # L-2: a positive state now, nothing to compare
        (None, None, "could not be read before the toggle"),      # a control that exposes no state at all
        (None, False, "could not be read before the toggle"),
    ],
    ids=["checked_to_unexposed", "unexposed_to_checked", "no_state_at_all", "unexposed_to_false"],
)
def test_toggle_whose_state_carries_no_evidence_is_unknown_never_applied(tmp_path, before, after, message):
    """With no sign that the control is a two-state control,
    an absent positive state is no reading at all: a toggle that names no
    state cannot be shown to have moved, and it is ``unknown`` - typed, after
    one dispatch - never the applied toggle (``verified: false`` for an
    uncheck, ``verified: true`` for "nothing before, positive after") the earlier
    executor published."""
    backend = ScriptedToggleBackend(before=before, after=after)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match=message) as exc_info:
        executor._act_toggle(dict(_FLIP), backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"
    assert backend.toggled == 1


def test_toggle_naming_an_off_state_the_atspi_reading_already_shows_sends_nothing(tmp_path):
    """``toggle checked=false`` on a GTK toggle button that is already off: the
    AT-SPI backend sees no positive state, cannot tell off from unexposed, and
    would dispatch the toggle - which can only turn the button ON. The
    executor's reading shows it off (its role is a two-state role, PRESSED is
    absent), so nothing is sent and the act is the satisfied no-op. The earlier
    executor let the backend toggle it, broke out on the stale "off" reading
    taken right after the dispatch and published ``applied`` for a toggle
    that switched the button on."""
    backend = ScriptedToggleBackend(before=None, after=True, evidence=_TOGGLE_BUTTON, reported=None)
    executor = _executor(tmp_path, backend)

    detail = executor._act_toggle({**_FLIP, "checked": False}, backend)

    assert (detail["method"], detail["checked"], detail["verified"]) == ("noop:already_set", False, True)
    assert backend.toggled == 0


def test_toggle_naming_a_state_it_already_read_but_dispatched_anyway_is_unknown(tmp_path):
    """A backend dispatched a toggle although the control already read the
    named state (here a backend that never takes its own no-op): the toggle
    can only have moved the control away from that state, so a reading of the
    named state taken right after the dispatch verifies nothing - the act is
    ``unknown``, where the earlier executor published ``applied``."""
    backend = ScriptedToggleBackend(before=False, after=False, reported=None)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="already read False before the toggle") as exc_info:
        executor._act_toggle({**_FLIP, "checked": False}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"
    assert backend.toggled == 1


def test_toggle_naming_its_state_is_verified_by_that_state_even_when_unreadable_before(tmp_path):
    """Preserved (L-2 keeps valid explicit targets): ``toggle checked=true`` is
    verified by the control reading checked afterwards, whatever could be read
    before it."""
    backend = ScriptedToggleBackend(before=None, after=True, reported=None)
    executor = _executor(tmp_path, backend)

    detail = executor._act_toggle({**_FLIP, "checked": True}, backend)

    assert (detail["checked"], detail["verified"]) == (True, True)
    assert backend.toggled == 1


@pytest.mark.parametrize("moved", [True, False])
def test_toggle_without_checked_uses_its_own_reading_when_the_backend_reports_none(tmp_path, moved):
    """A backend that reports no state before its toggle (a bare method string,
    or ``before: None`` from a coordinate click): the executor's own reading
    before the call is what the move is verified against."""
    backend = ScriptedToggleBackend(before=False, after=moved, result="coordinate")
    executor = _executor(tmp_path, backend)

    if not moved:
        with pytest.raises(InputError, match="still reads False, as it read before the toggle") as exc_info:
            executor._act_toggle(dict(_FLIP), backend)
        assert getattr(exc_info.value, "outcome", None) == "unknown"
        return
    detail = executor._act_toggle(dict(_FLIP), backend)
    assert (detail["method"], detail["before"], detail["checked"], detail["verified"]) == (
        "coordinate", False, True, True)


def test_toggle_confirmed_by_its_backend_is_not_compared_a_second_time(tmp_path):
    """A backend that read its own control's state back and saw it move says
    so (``confirmed``). The executor does not contradict it with its coarser
    reading: a tri-state box going from indeterminate to off reads unchecked
    before and after."""
    backend = ScriptedToggleBackend(
        before=False, after=False,
        result={"method": "toggle_pattern", "before": False, "confirmed": True},
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_toggle(dict(_FLIP), backend)

    assert (detail["before"], detail["checked"], detail["verified"]) == (False, False, True)


def test_toggle_checked_verification_failure_is_a_typed_unknown(tmp_path):
    """A toggle that names its state keeps its message; its failure is typed
    ``unknown`` so no receipt of a dispatched input can turn it into applied."""
    backend = ScriptedToggleBackend(before=False, after=False)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="expected True, got False") as exc_info:
        executor._act_toggle({"type": "toggle", "automation_id": "Check", "checked": True}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


@pytest.mark.parametrize("checked", [None, True], ids=["no_state_named", "checked_true"])
def test_toggle_whose_click_was_applied_and_whose_state_did_not_move_is_published_unknown(tmp_path, checked):
    """The coordinate-click route: the backend's click was dispatched and its
    receipt says ``applied``, and the control keeps its state. The action's
    published outcome is ``unknown`` - the predecessor published ``applied``
    (as a verified toggle when no state was named, as an error whose outcome
    was the click's when one was)."""
    backend = ScriptedToggleBackend(before=False, after=False, input_applied=True)
    executor = _executor(
        tmp_path, backend, script={"actions": [], "failure_dir": str(tmp_path / "failures")}
    )
    action = dict(_FLIP) if checked is None else {**_FLIP, "checked": checked}

    ok = executor._run_one(action, 0)

    entry = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert ok is False and backend.toggled == 1
    assert (entry["status"], entry["outcome"]) == ("error", "unknown")
    assert entry["input"]["outcome"] == "applied"
    assert "toggle verification failed" in entry["error"]


def test_select_option_and_datagrid_row_return_semantic_evidence(tmp_path):
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    option = executor._act_select_option(
        {"type": "select_option", "automation_id": "Severity", "value": "High"},
        backend,
    )
    row = executor._act_select_row(
        {
            "type": "select_row",
            "automation_id": "FindingsDataGrid",
            "where": {"ID": "FW-001", "Severity": "High"},
        },
        backend,
    )

    assert option["verified"] is True
    assert row["verified"] is True
    assert row["row_index"] == 3
    assert row["row_text"] == "FW-001 High"


def test_select_combo_resolves_exact_target_instead_of_passing_raw_id(tmp_path):
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:severity": {
                    "selector": {
                        "name": "Agent chat severity filter",
                        "role": "combo box",
                        "bbox": {
                            "left": 1215,
                            "top": 589,
                            "width": 150,
                            "height": 33,
                        },
                    }
                }
            },
            "actions": [],
        },
    )

    detail = executor._act_select_combo(
        {
            "type": "select_combo",
            "target": "tree:severity",
            "value": "Critical only",
        },
        backend,
    )

    assert detail["selector"] == {
        "name": "Agent chat severity filter",
        "role": "combo box",
        "bbox": {"left": 1215, "top": 589, "width": 150, "height": 33},
    }
    assert backend.calls[-1] == (
        "select_combo",
        "Critical only",
        detail["selector"],
    )


def test_a_scroll_at_a_retained_target_scrolls_at_its_control_not_its_raw_id(tmp_path):
    """A DeepSeek work-order run scrolled with `query: {"role": "pane"}`: the
    session's exact target id reached the backend raw, which handed it to a
    `click_target` no backend has, and nothing scrolled ("'LinuxBackend'
    object has no attribute 'click_target'"). The id resolves to its
    control's selector, as every semantic action's does; a scroll with no
    target still turns the wheel where the pointer is."""
    backend = SemanticBackend()
    scrolls = []
    backend.scroll = lambda **selector: scrolls.append(selector) or "xdotool"
    executor = _executor(
        tmp_path,
        backend,
        {"targets": {"tree:orders": {"selector": {"name": "Orders", "role": "pane"}}}, "actions": []},
    )

    detail = executor._act_scroll(
        {"type": "scroll", "target": "tree:orders", "direction": "down", "amount": 3}, backend)
    executor._act_scroll({"type": "scroll", "direction": "up", "amount": 1}, backend)

    assert scrolls == [
        {"direction": "down", "amount": 3, "name": "Orders", "role": "pane"},
        {"direction": "up", "amount": 1},
    ]
    assert detail["method"] == "xdotool"


def test_select_option_uses_ocr_when_backend_has_no_readable_value(tmp_path, monkeypatch):
    backend = SemanticBackend()
    backend.select_option = lambda value="", **selector: "semantic_select"
    captured = []
    backend.screenshot_region = lambda bbox=None: captured.append(bbox) or np.zeros(
        (24, 80, 3), dtype=np.uint8
    )
    monkeypatch.setattr(
        "src.vision.ocr.find_text",
        lambda text, screenshot=None, confidence=0.45: {"text": text, "confidence": 0.9},
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_option(
        {"type": "select_option", "automation_id": "Severity", "value": "High"},
        backend,
    )

    assert detail["verified"] is True
    assert detail["verification"] == "ocr"
    assert detail["verification_bbox"] == backend.state["bbox"]
    assert captured == [backend.state["bbox"]]



def test_enter_text_surfaces_scroll_exception_type(tmp_path):
    backend = SemanticBackend()

    def broken_scroll(**selector):
        raise RuntimeError("pyatspi component broken")

    backend.scroll_into_view = broken_scroll
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "AgentQueryInput",
            "value": "Run firewall audit",
        },
        backend,
    )

    assert detail["verified"] is True
    assert detail["scroll_method"] is None
    assert detail["scroll_error"].startswith("RuntimeError: pyatspi component broken")



def test_enter_text_native_refusal_skips_keyboard_replay(tmp_path):
    """A native ``not_applied`` refusal bubbles up unchanged; no
    follow-up focus or set_text is issued.
    """
    from src.platform.contracts import InputError

    backend = SemanticBackend()

    def refusing_native(**_kwargs):
        raise InputError("native preflight refused", outcome="not_applied")

    backend.enter_text = refusing_native
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as exc_info:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Editor",
                "value": "would have been sent",
            },
            backend,
        )
    assert exc_info.value.outcome == "not_applied"
    # Generic path never fired.
    assert not [c for c in backend.calls if c[0] in {"focus", "set_text", "type_text"}]


def test_enter_text_native_unknown_outcome_does_not_replay(tmp_path):
    """A native partial-dispatch outcome is preserved as ``unknown`` and
    never triggers a second mutation through the generic path.
    """
    from src.platform.contracts import InputError

    backend = SemanticBackend()

    def uncertain_native(**_kwargs):
        raise InputError("worker lost after dispatch", outcome="unknown")

    backend.enter_text = uncertain_native
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as exc_info:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Editor",
                "value": "uncertain",
            },
            backend,
        )
    assert exc_info.value.outcome == "unknown"
    assert not [c for c in backend.calls if c[0] in {"focus", "set_text", "type_text"}]


def test_enter_text_native_verify_false_is_never_marked_verified(tmp_path):
    """``verify=False`` keeps the dispatch unverified even when the
    native backend reports a value.
    """
    backend = SemanticBackend()

    def native_enter_text(text="", *, replace=True, verify="auto",
                          timeout=3.0, **selector):
        return {
            "method": "native_enter_text",
            "verified": True,
            "verification": "native_readback",
            "readback": text,
        }

    backend.enter_text = native_enter_text
    executor = _executor(tmp_path, backend)

    detail = executor._act_enter_text(
        {
            "type": "enter_text",
            "automation_id": "Editor",
            "value": "unverified",
            "verify": False,
        },
        backend,
    )
    assert detail["verified"] is False
    assert detail["verification"] == "disabled"
    # The native backend was still called, but the caller asked for
    # verification to be disabled.
    assert detail["method"] == "native_enter_text"

def test_enter_text_native_mismatch_raises_unknown_without_replay(tmp_path):
    """A native readback that does not match the requested text is the
    standard ``unknown`` outcome: a mutation may have been sent to the
    wrong control, so the executor must stop, the session must not
    submit or fall back, and the caller must not replay.
    """
    from src.platform.contracts import InputError

    backend = SemanticBackend()

    def mismatched_native(text="", **kwargs):
        return {
            "method": "native_enter_text",
            "verified": False,
            "verification": "native_readback",
            "readback": "some-OTHER-text",
        }

    backend.enter_text = mismatched_native
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as exc_info:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Editor",
                "value": "requested",
            },
            backend,
        )
    assert exc_info.value.outcome == "unknown"
    # The native backend was called exactly once; no replay here.
    assert not [c for c in backend.calls if c[0] in {"focus", "set_text", "type_text"}]


def test_enter_text_semantic_verification_failure_does_not_replay(
    tmp_path, monkeypatch,
):
    """The historical path used to retry the mutation through the
    keyboard/clipboard after a verification failure. The no-replay rule
    forbids that re-issue: a mutation already dispatched cannot be
    safely sent a second time, so the uncertain first attempt bubbles
    up.
    """
    backend = SemanticBackend()
    backend.state["bbox"] = None
    backend.set_text = lambda text="", **selector: "silent_noop"
    backend.type_text = (
        lambda text="": backend.calls.append(("type_text", text)) or "silent_type"
    )
    monkeypatch.setattr("src.vision.ocr.find_text", lambda *args, **kwargs: None)
    executor = _executor(tmp_path, backend)
    with pytest.raises(RuntimeError, match="verification failed") as exc_info:
        executor._act_enter_text(
            {
                "type": "enter_text",
                "automation_id": "Input",
                "value": "Firewall",
                "timeout": 0.1,
            },
            backend,
        )
    assert getattr(exc_info.value, "outcome", None) == "unknown"
    # No keyboard/clipboard replay: the destructive select-all/delete
    # and follow-up type_text were never issued.
    assert ("press_key", "ctrl+a") not in backend.calls
    assert ("press_key", "Delete") not in backend.calls
    assert ("type_text", "Firewall") not in backend.calls



def test_resolve_target_still_refuses_arbitrary_unknown_target_ids(tmp_path):
    """A target id with no scene stamp is still refused, even when the
    action carries other selector fields.
    """
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    action = {
        "type": "enter_text",
        "role": "edit",
        "bbox": {"left": 1, "top": 2, "width": 30, "height": 20},
        "atspi_root_index": 0,
        "atspi_index_path": [3, 1, 4],
    }
    with pytest.raises(ValueError, match="not found"):
        executor._resolve_target("tree:not-in-candidates", action)


def test_select_row_fuses_tree_geometry_with_ocr_contents(tmp_path, monkeypatch):
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((300, 400, 3), dtype=np.uint8)
    backend.snapshot_scene_tree = lambda: [
        {
            "name": "Findings Table",
            "role": "data grid",
            "bbox": [100, 100, 500, 400],
            "depth": 0,
        },
        {
            "name": "DataGridRow",
            "role": "table cell",
            "bbox": [110, 200, 310, 240],
            "depth": 1,
        },
    ]
    clicked = []
    backend.click_at = lambda x, y: clicked.append((x, y)) or "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [{
            "text": "Severity",
            "left": 20, "top": 48, "right": 80, "bottom": 68,
            "width": 60, "height": 20,
            "center_x": 50, "center_y": 58, "confidence": 0.9,
        }, {
            "text": "Critical",
            "left": 20,
            "top": 108,
            "right": 80,
            "bottom": 128,
            "width": 60,
            "height": 20,
            "center_x": 50,
            "center_y": 118,
            "confidence": 0.9,
        }],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_row(
        {
            "type": "select_row",
            "name": "Findings Table",
            "role": "data grid",
            "where": {"Severity": "Critical"},
        },
        backend,
    )

    assert detail["method"] == "scene_ocr_row:semantic_click"
    assert detail["row_text"] == "Critical"
    assert detail["matched_values"] == ["critical"]
    assert detail["row_identity_verified"] is True
    # Re-identifying the clicked row is not proof of selection: without a
    # positive selected-state readback the action stays unverified.
    assert detail["verified"] is False
    assert detail["verification"] == "unavailable"
    assert clicked == [(210, 220)]


def test_select_row_visual_verification_stays_unavailable_when_row_disappears(
    tmp_path, monkeypatch
):
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "Demo",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros(
        (300, 400, 3), dtype=np.uint8
    )
    captures = 0

    def snapshot():
        nonlocal captures
        captures += 1
        nodes = [{
            "name": "Findings Table",
            "role": "data grid",
            "bbox": [100, 100, 500, 400],
            "depth": 0,
        }]
        if captures == 1:
            nodes.append({
                "name": "DataGridRow",
                "role": "table cell",
                "bbox": [110, 200, 310, 240],
                "depth": 1,
            })
        return nodes

    backend.snapshot_scene_tree = snapshot
    backend.click_at = lambda x, y: "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [
            {
                "text": "Severity", "left": 20, "top": 48,
                "right": 80, "bottom": 68, "width": 60, "height": 20,
                "center_x": 50, "center_y": 58, "confidence": 0.9,
            },
            {
                "text": "Critical", "left": 20, "top": 108,
                "right": 80, "bottom": 128, "width": 60, "height": 20,
                "center_x": 50, "center_y": 118, "confidence": 0.9,
            },
        ],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_row(
        {
            "type": "select_row",
            "name": "Findings Table",
            "role": "data grid",
            "where": {"Severity": "Critical"},
        },
        backend,
    )

    assert detail["row_identity_verified"] is False
    assert detail["verified"] is False
    assert detail["verification"] == "unavailable"
    assert "no row nodes" in detail["verification_error"]


def test_select_row_identity_evidence_alone_never_verifies_selection(tmp_path):
    """Finding the same native row again does not prove it became selected."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    backend.select_row = lambda **kwargs: {
        "method": "atspi_action:activate",
        "row_index": 1,
        "row_text": "FW-001 | High",
        "selected": None,
        "row_identity_verified": True,
    }

    result = executor._act_select_row(
        {"type": "select_row", "automation_id": "FindingsDataGrid",
         "where": {"Severity": "High"}},
        backend,
    )

    assert result["verified"] is False
    assert result["verification"] == "unavailable"



@pytest.mark.parametrize("action_type", ["select_row", "select_cell"])
def test_missing_row_and_unavailable_image_preserve_non_dispatch(tmp_path, monkeypatch, action_type):
    backend = SemanticBackend()

    def missing_row(**_kwargs):
        raise InputError("No matching native row", outcome="not_applied")

    def no_image(*_args, **_kwargs):
        raise RuntimeError("No exact-window capture")

    monkeypatch.setattr(backend, action_type, missing_row)
    monkeypatch.setattr(backend, "screenshot_region", no_image)
    executor = _executor(tmp_path, backend)
    with pytest.raises(RuntimeError) as failure:
        getattr(executor, f"_act_{action_type}")(
            {"type": action_type, "name": "Files", "row_text": "missing"}, backend,
        )
    assert getattr(failure.value, "outcome", None) == "not_applied"
    assert backend.calls == []

def test_select_row_no_grid_visible_reports_possible_scene_causes(tmp_path, monkeypatch):
    """No grid node is not proof of empty data: report the possible scene causes."""
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("No control found matching automation_id 'FindingsDataGrid'")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((300, 400, 3), dtype=np.uint8)
    # No grid-role node — only unrelated panels and text.
    backend.snapshot_scene_tree = lambda: [
        {"name": "Sidebar", "role": "panel", "bbox": [0, 0, 100, 300], "depth": 0},
        {"name": "No findings at this intensity", "role": "text",
         "bbox": [110, 150, 400, 180], "depth": 0},
    ]
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])
    executor = _executor(tmp_path, backend)

    with pytest.raises(RuntimeError) as exc_info:
        executor._act_select_row(
            {
                "type": "select_row",
                "grid": "FindingsDataGrid",
                "where": {"Severity": "Critical"},
            },
            backend,
        )
    msg = str(exc_info.value)
    assert "no data grid is visible" in msg
    assert "empty, collapsed, offscreen, not yet rendered" in msg
    assert "confirm that the grid and its rows are present" in msg


def test_select_row_grid_without_row_nodes_reports_virtualization(tmp_path, monkeypatch):
    """A present grid without row nodes may be empty or inaccessible/virtualized."""
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((300, 400, 3), dtype=np.uint8)
    # A grid node exists, but it has NO row-like children.
    backend.snapshot_scene_tree = lambda: [
        {"name": "Findings Table", "role": "data grid",
         "bbox": [100, 100, 500, 400], "depth": 0},
    ]
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])
    executor = _executor(tmp_path, backend)

    with pytest.raises(RuntimeError) as exc_info:
        executor._act_select_row(
            {
                "type": "select_row",
                "grid": "FindingsDataGrid",
                "where": {"Severity": "Critical"},
            },
            backend,
        )
    msg = str(exc_info.value)
    assert "exposes no row nodes" in msg
    assert "empty, virtualized, offscreen, or unavailable" in msg


def test_window_inventory_switch_wait_and_dismiss(tmp_path):
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    inventory = executor._act_list_windows({"type": "list_windows"}, backend)
    switched = executor._act_switch_window(
        {"type": "switch_window", "title": "Log Diff"}, backend
    )
    waited = executor._act_wait_window(
        {"type": "wait_window", "title_re": "Log.*", "timeout": 0.1}, backend
    )
    dismissed = executor._act_dismiss_dialog(
        {"type": "dismiss_dialog", "key": "Escape"}, backend
    )
    dismissed_alias = executor._act_dismiss(
        {"type": "dismiss", "key": "Escape"}, backend
    )
    scrolled = executor._act_scroll_into_view(
        {"type": "scroll_into_view", "automation_id": "DeepRow"}, backend
    )

    assert inventory["count"] == 2
    assert switched["window"]["title"] == "Log Diff"
    assert waited["matches"][0]["window_id"] == 2
    assert dismissed["method"] == "semantic_key"
    assert dismissed_alias["method"] == "semantic_key"
    assert scrolled == {
        "selector": {"automation_id": "DeepRow"},
        "method": "semantic_scroll_into_view",
    }
    assert ("press_key", "Escape") in backend.calls


def test_run_one_invalidates_backend_caches_after_every_action(tmp_path):
    """A mutating action may add/remove controls; the executor must drop
    backend structure caches after each action — success or failure — so
    the next action's search sees the current tree."""

    class CacheBackend(SemanticBackend):
        def __init__(self) -> None:
            super().__init__()
            self.invalidations = 0

        def invalidate_caches(self):
            self.invalidations += 1

    backend = CacheBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    assert executor._run_one({"type": "focus", "automation_id": "Input"}, 0) is True
    assert backend.invalidations == 1

    assert executor._run_one({"type": "no_such_action"}, 1) is False
    assert backend.invalidations == 2


def test_semantic_schema_rejects_incomplete_actions():
    with pytest.raises(ScriptError, match="enter_text.*requires"):
        validate_script({"actions": [{"type": "enter_text", "automation_id": "Input"}]})
    with pytest.raises(ScriptError, match="switch_window.*requires"):
        validate_script({"actions": [{"type": "switch_window"}]})


def test_all_new_semantic_actions_validate_together():
    actions = validate_script({
        "actions": [
            {"type": "focus", "automation_id": "Input"},
            {"type": "enter_text", "automation_id": "Input", "text_value": "hello"},
            {"type": "toggle", "automation_id": "Check", "checked": True},
            {"type": "expand", "automation_id": "Expander"},
            {"type": "collapse", "automation_id": "Expander"},
            {"type": "select_option", "automation_id": "Combo", "value": "High"},
            {"type": "select_row", "automation_id": "Grid", "where": {"ID": "FW-001"}},
            {"type": "list_windows"},
            {"type": "switch_window", "title": "Log Diff"},
            {"type": "wait_window", "title_re": "Log.*"},
            {"type": "dismiss_dialog"},
        ]
    })
    assert len(actions) == 11


def test_act_cli_accepts_semantic_action_arguments():
    args = build_parser().parse_args([
        "act",
        "--mode",
        "best_effort",
        "--type",
        "select_row",
        "--pid",
        "42",
        "--target",
        "tree:findings",
        "--where",
        '{"ID":"FW-001"}',
        "--row-index",
        "0",
    ])

    assert args.type == "select_row"
    assert args.where == '{"ID":"FW-001"}'
    assert args.row_index == 0


def test_select_row_visual_click_uses_calibrated_window_origin(tmp_path, monkeypatch):
    """The visual row click must use the scene's calibrated origin.

    Scene bboxes are computed relative to the AT-SPI client-frame origin
    (window-role node) when calibration engages. Adding the decorated WM
    geometry back instead misclicks by the decoration offset (titlebar).
    """
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        # Decorated geometry: titlebar pushes the WM origin 30px below the
        # AT-SPI client frame at (200, 150).
        "geometry": {"x": 200, "y": 180, "width": 1280, "height": 770},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((800, 1280, 3), dtype=np.uint8)
    backend.snapshot_scene_tree = lambda: [
        {"name": "Main", "role": "window", "bbox": [200, 150, 1480, 950], "depth": 0},
        {"name": "Findings Table", "role": "data grid", "bbox": [210, 250, 610, 450], "depth": 1},
        {"name": "DataGridRow", "role": "table cell", "bbox": [210, 300, 610, 330], "depth": 2},
    ]
    clicked = []
    backend.click_at = lambda x, y: clicked.append((x, y)) or "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [{
            "text": "Severity",
            "left": 20, "top": 112, "right": 80, "bottom": 128,
            "width": 60, "height": 16,
            "center_x": 50, "center_y": 120, "confidence": 0.9,
        }, {
            "text": "Critical",
            "left": 20, "top": 157, "right": 80, "bottom": 173,
            "width": 60, "height": 16,
            "center_x": 50, "center_y": 165,
            "confidence": 0.9,
        }],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_row(
        {
            "type": "select_row",
            "name": "Findings Table",
            "role": "data grid",
            "where": {"Severity": "Critical"},
        },
        backend,
    )

    # Row center in true screen coords is (410, 315); the decorated origin
    # would have produced y=345.
    assert clicked == [(410, 315)]
    assert detail["method"] == "scene_ocr_row:semantic_click"


def test_select_row_visual_rejects_multiple_matches(tmp_path, monkeypatch):
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 200, "y": 150, "width": 1280, "height": 800},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((800, 1280, 3), dtype=np.uint8)
    backend.snapshot_scene_tree = lambda: [
        {"name": "Main", "role": "window", "bbox": [200, 150, 1480, 950], "depth": 0},
        {"name": "Findings Table", "role": "data grid", "bbox": [210, 250, 610, 450], "depth": 1},
        {"name": "DataGridRow", "role": "table cell", "bbox": [210, 300, 610, 330], "depth": 2},
        {"name": "DataGridRow", "role": "table cell", "bbox": [210, 340, 610, 370], "depth": 2},
    ]
    backend.click_at = lambda x, y: "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [
            {
                "text": "Severity",
                "left": 20, "top": 112, "right": 90, "bottom": 128,
                "width": 70, "height": 16,
                "center_x": 55, "center_y": 120,
                "confidence": 0.9,
            },
            {
                "text": "Critical failure in auth",
                "left": 20, "top": 157, "right": 200, "bottom": 173,
                "width": 180, "height": 16,
                "center_x": 100, "center_y": 165,
                "confidence": 0.9,
            },
            {
                "text": "Severity Critical | FW-004",
                "left": 20, "top": 197, "right": 200, "bottom": 213,
                "width": 180, "height": 16,
                "center_x": 100, "center_y": 205,
                "confidence": 0.9,
            },
        ],
    )
    executor = _executor(tmp_path, backend)

    with pytest.raises(RuntimeError, match="ambiguous"):
        executor._act_select_row(
            {
                "type": "select_row",
                "name": "Findings Table",
                "role": "data grid",
                "where": {"Severity": "Critical"},
            },
            backend,
        )


def test_select_row_grid_alias_uses_unique_scene_grid(tmp_path, monkeypatch):
    """Avalonia over AT-SPI surfaces neither AutomationId nor the axaml
    name for the DataGrid — only role "data grid" with an unrelated
    accessible name ("Findings Table"). With exactly one grid in the scene
    the visual fallback anchors on it, so the blueprint shape works
    verbatim: {"type": "select_row", "grid": "FindingsDataGrid", ...}."""
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((300, 400, 3), dtype=np.uint8)
    backend.snapshot_scene_tree = lambda: [
        {
            "name": "Findings Table",
            "role": "data grid",
            "bbox": [100, 100, 500, 400],
            "depth": 0,
        },
        {
            "name": "DataGridRow",
            "role": "table cell",
            "bbox": [110, 200, 310, 240],
            "depth": 1,
        },
    ]
    clicked = []
    backend.click_at = lambda x, y: clicked.append((x, y)) or "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [{
            "text": "ID",
            "left": 20, "top": 48, "right": 60, "bottom": 68,
            "width": 40, "height": 20,
            "center_x": 40, "center_y": 58, "confidence": 0.9,
        }, {
            "text": "ENG-PORTSCAN-001",
            "left": 20,
            "top": 108,
            "right": 80,
            "bottom": 128,
            "width": 60,
            "height": 20,
            "center_x": 50,
            "center_y": 118,
            "confidence": 0.9,
        }],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_row(
        {
            "type": "select_row",
            "grid": "FindingsDataGrid",
            "where": {"ID": "ENG-PORTSCAN-001"},
        },
        backend,
    )

    assert detail["method"] == "scene_ocr_row:semantic_click"
    assert detail["row_text"] == "ENG-PORTSCAN-001"
    assert detail["matched_values"] == ["eng-portscan-001"]
    assert clicked == [(210, 220)]


def test_select_cell_visual_preserves_unnamed_leading_header(tmp_path, monkeypatch):
    """Absolute cell indexes include icon-only columns omitted by OCR."""
    backend = SemanticBackend()
    backend.select_cell = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros(
        (300, 400, 3), dtype=np.uint8
    )
    backend.snapshot_scene_tree = lambda: [
        {
            "name": "Findings Table",
            "role": "data grid",
            "bbox": [100, 100, 500, 400],
            "depth": 0,
        },
        {
            "name": "DataGridColumnHeader",
            "role": "header item",
            "bbox": [100, 100, 150, 140],
            "depth": 1,
        },
        {
            "name": "Rule ID",
            "role": "header item",
            "bbox": [150, 100, 300, 140],
            "depth": 1,
        },
        {
            "name": "DataGridRow",
            "role": "table cell",
            "bbox": [100, 150, 500, 190],
            "depth": 1,
        },
    ]
    clicked = []
    backend.click_at = lambda x, y: clicked.append((x, y)) or "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [
            {
                "text": "Rule ID",
                "left": 60,
                "top": 10,
                "right": 160,
                "bottom": 30,
                "width": 100,
                "height": 20,
                "center_x": 110,
                "center_y": 20,
                "confidence": 0.9,
            },
            {
                "text": "ENG-POLICY-001",
                "left": 60,
                "top": 60,
                "right": 190,
                "bottom": 80,
                "width": 130,
                "height": 20,
                "center_x": 125,
                "center_y": 70,
                "confidence": 0.9,
            },
        ],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_cell(
        {
            "type": "select_cell",
            "grid": "FindingsDataGrid",
            "where": {"Rule ID": "ENG-POLICY-001"},
            "column_index": 0,
        },
        backend,
    )

    assert detail["method"] == "scene_ocr_cell:semantic_click"
    assert detail["column_index"] == 0
    assert detail["column_header"] == "DataGridColumnHeader"
    assert detail["row_identity_verified"] is True
    assert detail["cell_identity_verified"] is True
    assert detail["verified"] is True
    assert detail["verification"] == "cell_identity"
    assert clicked == [(125, 170)]


def test_select_cell_visual_merges_ocr_name_with_unnamed_semantic_neighbor(
    tmp_path, monkeypatch
):
    """Named targeting remains absolute when only the icon neighbor has an
    accessible header and row constraints are indexed from OCR headers."""
    backend = SemanticBackend()
    backend.select_cell = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros(
        (300, 400, 3), dtype=np.uint8
    )
    backend.snapshot_scene_tree = lambda: [
        {
            "name": "Findings Table",
            "role": "data grid",
            "bbox": [100, 100, 500, 400],
            "depth": 0,
        },
        {
            "name": "DataGridColumnHeader",
            "role": "header item",
            "bbox": [100, 100, 150, 140],
            "depth": 1,
        },
        {
            "name": "DataGridRow",
            "role": "table cell",
            "bbox": [100, 150, 500, 190],
            "depth": 1,
        },
    ]
    clicked = []
    backend.click_at = lambda x, y: clicked.append((x, y)) or "semantic_click"
    monkeypatch.setattr(
        "src.vision.ocr.list_text",
        lambda frame, min_confidence=0.45: [
            {
                "text": "Rule ID",
                "left": 60,
                "top": 10,
                "right": 160,
                "bottom": 30,
                "width": 100,
                "height": 20,
                "center_x": 110,
                "center_y": 20,
                "confidence": 0.9,
            },
            {
                "text": "ENG-POLICY-001",
                "left": 60,
                "top": 60,
                "right": 190,
                "bottom": 80,
                "width": 130,
                "height": 20,
                "center_x": 125,
                "center_y": 70,
                "confidence": 0.9,
            },
        ],
    )
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_cell(
        {
            "type": "select_cell",
            "grid": "FindingsDataGrid",
            "where": {"Rule ID": "ENG-POLICY-001"},
            "column": "Rule ID",
        },
        backend,
    )

    assert detail["column_index"] == 1
    assert detail["column_header"] == "Rule ID"
    assert clicked == [(210, 170)]


def test_select_row_grid_alias_rejects_ambiguous_scene_grids(tmp_path, monkeypatch):
    """The unique-grid fallback must NOT fire when more than one grid-like
    node is visible — an ambiguous anchor would click the wrong grid."""
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("AT-SPI row text unavailable")
    )
    backend.get_window_info = lambda: {
        "title": "VulcansTrace",
        "geometry": {"x": 100, "y": 100, "width": 400, "height": 300},
    }
    backend.screenshot_region = lambda bbox=None: np.zeros((300, 400, 3), dtype=np.uint8)
    backend.snapshot_scene_tree = lambda: [
        {"name": "Findings Table", "role": "data grid", "bbox": [100, 100, 300, 400], "depth": 0},
        {"name": "Other Table", "role": "data grid", "bbox": [300, 100, 500, 400], "depth": 0},
    ]
    monkeypatch.setattr("src.vision.ocr.list_text", lambda frame, min_confidence=0.45: [])
    executor = _executor(tmp_path, backend)

    with pytest.raises(RuntimeError, match="could not identify the grid"):
        executor._act_select_row(
            {
                "type": "select_row",
                "grid": "FindingsDataGrid",
                "where": {"ID": "ENG-PORTSCAN-001"},
            },
            backend,
        )


def test_enter_text_multiline_verification_uses_last_visible_line(tmp_path, monkeypatch):
    """Multi-line fields scroll to the end; OCR verification must search
    for the last line, not the first (which has scrolled out of view)."""
    backend = SemanticBackend()
    backend.screenshot_region = lambda bbox=None: np.zeros((100, 100, 3), dtype=np.uint8)
    captured = {}

    def fake_find_text(needle, screenshot=None, confidence=0.45):
        captured["needle"] = needle
        return {"confidence": 0.9}

    monkeypatch.setattr("src.vision.ocr.find_text", fake_find_text)
    executor = _executor(tmp_path, backend)

    result = executor._verify_entered_text(
        backend,
        {"bbox": backend.state["bbox"]},
        "first line scrolled away\nfinal visible line",
        replace=True,
        verify=True,
        verify_text=None,
        timeout=0.2,
    )

    assert result["verified"] is True
    assert captured["needle"] == "final visible line"


def test_enter_text_multiline_verification_falls_back_to_wrapped_tail(tmp_path, monkeypatch):
    """When the last line wraps inside the field, only its trailing
    fragment is visible; verification must try that fragment."""
    backend = SemanticBackend()
    backend.screenshot_region = lambda bbox=None: np.zeros((100, 100, 3), dtype=np.uint8)
    tried = []

    def fake_find_text(needle, screenshot=None, confidence=0.45):
        tried.append(needle)
        # Only the short 3-word fragment is "visible" (line wrapped mid-way).
        if needle == "SPT=40200 DPT=22 FIN":
            return {"confidence": 0.9}
        return None

    monkeypatch.setattr("src.vision.ocr.find_text", fake_find_text)
    executor = _executor(tmp_path, backend)

    result = executor._verify_entered_text(
        backend,
        {"bbox": backend.state["bbox"]},
        "Jan 19 11:03:00 fw01 app[1234]: health check passed\n"
        "Jan 19 11:03:10 fw01 kernel: IPTABLES-DROP IN=eth0 OUT= "
        "MAC=00:aa:bb SRC=192.168.50.11 PROTO=TCP SPT=40200 DPT=22 FIN",
        replace=True,
        verify=True,
        verify_text=None,
        timeout=0.2,
    )

    assert result["verified"] is True
    assert result["verify_text"] == "SPT=40200 DPT=22 FIN"
    assert len(tried) == 3  # full last line, trailing 40 chars, last 3 words


def test_double_click_with_coords_calls_click_at_with_two_clicks(tmp_path):
    """double_click resolves coords and issues clicks=2 on button left."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_double_click(
        {"type": "double_click", "coords": [40, 50]}, backend
    )

    assert result["button"] == "left"
    assert result["clicks"] == 2
    assert result["source"] == "coords"
    assert ("click_at", 40, 50, "left", 2) in backend.calls


def test_right_click_with_coords_uses_right_button(tmp_path):
    """right_click resolves coords and issues button='right'."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_right_click(
        {"type": "right_click", "coords": [40, 50]}, backend
    )

    assert result["button"] == "right"
    assert result["clicks"] == 1
    assert ("click_at", 40, 50, "right", 1) in backend.calls


def test_open_context_menu_delegates_to_right_click(tmp_path):
    """open_context_menu is semantically a right-click with an intent label."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_open_context_menu(
        {"type": "open_context_menu", "coords": [40, 50]}, backend
    )

    assert result["button"] == "right"
    assert result["action"] == "open_context_menu"
    assert ("click_at", 40, 50, "right", 1) in backend.calls


def test_double_click_with_semantic_selector_resolves_control_bbox(tmp_path):
    """double_click on automation_id resolves control_coords then click_at."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_double_click(
        {"type": "double_click", "automation_id": "FindingsGrid"}, backend
    )

    assert result["source"] == "control_bbox"
    assert result["button"] == "left"
    assert result["clicks"] == 2
    # control_coords returned bbox center (10+40, 10+12) = (50, 22)
    assert ("click_at", 50, 22, "left", 2) in backend.calls
    assert ("control_coords", {"automation_id": "FindingsGrid"}) in backend.calls


def test_button_aware_click_without_any_target_refuses_before_dispatch(tmp_path):
    """double_click with neither coords nor a control selector is refused as
    typed not_applied before any backend input."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_double_click({"type": "double_click"}, backend)
    assert error.value.outcome == "not_applied"
    assert backend.calls == []


def test_click_forwards_button_and_click_count_on_coords_path(tmp_path):
    """a plain click with button/click_count forwards them via click_at."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_click(
        {"type": "click", "coords": [40, 50], "button": "right", "click_count": 2},
        backend,
    )

    assert ("click_at", 40, 50, "right", 2) in backend.calls
    assert result["method"] == "semantic_click_at"


def test_click_warns_when_button_set_on_semantic_selector(tmp_path):
    """button/click_count on a semantic-only click is ignored with a warning."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.click = lambda **sel: "semantic_invoke"

    result = executor._act_click(
        {"type": "click", "automation_id": "Btn", "button": "right"},
        backend,
    )

    assert result["method"] == "semantic_invoke"
    assert "warning" in result
    assert "button" in result["warning"]


def test_click_plain_left_single_stays_unannotated(tmp_path):
    """a plain left single click carries no warning (regression guard)."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_click(
        {"type": "click", "coords": [40, 50]}, backend
    )

    assert "warning" not in result
    assert result["method"] == "semantic_click_at"


def test_click_with_retained_target_resolves_exact_native_selector(tmp_path):
    """The observed Save target activates only its exact native peer."""
    saved = {(0, (0, 0, 2, 0)): False, (0, (0, 0, 2, 1)): False}

    def click(**selector):
        binding = (
            selector.get("atspi_root_index"),
            tuple(selector.get("atspi_index_path") or ()),
        )
        if binding not in saved:
            raise InputError("Save has two peers; exact binding required", outcome="not_applied")
        saved[binding] = True
        return "atspi_action"

    backend = SemanticBackend()
    backend.click = click
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:540:2": {
                    "id": "tree:540:2",
                    "label": "Save",
                    "selector": {
                        "automation_id": "540",
                        "role": "button",
                        "atspi_root_index": 0,
                        "atspi_index_path": [0, 0, 2, 1],
                    },
                }
            },
            "actions": [],
        },
    )

    executor._act_click(
        {"type": "click", "target": "tree:540:2"}, backend
    )

    assert saved == {(0, (0, 0, 2, 0)): False, (0, (0, 0, 2, 1)): True}


def test_click_with_absent_target_refuses_before_backend_input(tmp_path):
    """A target id missing from the retained map cannot reach the backend."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_click(
            {"type": "click", "target": "tree:gone:9"}, backend
        )
    assert error.value.outcome == "not_applied"
    assert backend.calls == []


def test_click_with_find_handle_in_target_names_the_handle_slot(tmp_path):
    """A find handle pasted into 'target' is refused with the slot it belongs
    in. Telling the agent to re-find would mint another handle that fails the
    same way, which is the loop this message exists to prevent."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_click(
            {"type": "click", "target": f"target:{'a' * 32}:2"}, backend
        )
    assert error.value.outcome == "not_applied"
    assert "handle" in str(error.value)
    assert "re-find" not in str(error.value)
    assert backend.calls == []


def test_set_text_with_retained_target_resolves_the_native_selector(tmp_path):
    """`set_text` read the raw selector, so a
    retained id reached the backend as an unexpected `target` kwarg and the
    call failed as a TypeError instead of writing text."""
    written: dict[str, object] = {}

    def set_text(**kwargs):
        if "target" in kwargs:
            raise TypeError(
                "_find_controls() got an unexpected keyword argument 'target'"
            )
        written.update(kwargs)
        return "atspi_editable_text"

    backend = SemanticBackend()
    backend.set_text = set_text
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:name-field:2": {
                    "id": "tree:name-field:2",
                    "label": "Name",
                    "selector": {
                        "automation_id": "2",
                        "role": "edit",
                        "atspi_root_index": 0,
                        "atspi_index_path": [0, 3],
                    },
                }
            },
            "actions": [],
        },
    )

    executor._act_set_text(
        {
            "type": "set_text",
            "target": "tree:name-field:2",
            "text_value": "revised-note.txt",
        },
        backend,
    )

    assert written["text"] == "revised-note.txt"
    assert written["automation_id"] == "2"
    assert written["atspi_index_path"] == [0, 3]


def test_set_text_with_absent_target_refuses_before_backend_input(tmp_path):
    """An unresolvable id is typed not_applied before any write."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_set_text(
            {"type": "set_text", "target": "tree:gone:9", "text_value": "x"},
            backend,
        )
    assert error.value.outcome == "not_applied"
    assert backend.calls == []


def _chooser_executor(tmp_path, backend, *, live_name):
    """Executor holding one index-addressed row, plus the live name behind it.

    A GTK chooser shares one accessible id across its controls, so the
    retained selector's only discriminator is the index path — and a new
    file in the folder renumbers every row under it.
    """
    backend.state["name"] = live_name
    backend.activated = []

    def activate(**selector):
        backend.activated.append(selector)
        return "atspi_action:activate"

    backend.activate = activate
    return _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:24:102": {
                    "id": "tree:24:102",
                    "label": "source-note.txt",
                    "role": "table cell",
                    "selector": {
                        "automation_id": "24",
                        "role": "table cell",
                        "atspi_root_index": 0,
                        "atspi_index_path": [0, 1, 0, 0, 8],
                    },
                }
            },
            "actions": [],
        },
    )


def test_activate_on_a_drifted_target_refuses_before_the_default_action(tmp_path):
    """The reported failure: one new file shifted every chooser row, so the id
    read as ``source-note.txt`` addressed ``aaa-other-files`` and activation
    navigated into the wrong folder reporting ``applied``, with nothing in the
    receipt naming what it hit."""
    backend = SemanticBackend()
    executor = _chooser_executor(tmp_path, backend, live_name="aaa-other-files")

    with pytest.raises(InputError) as error:
        executor._act_activate({"type": "activate", "target": "tree:24:102"}, backend)

    assert error.value.outcome == "not_applied"
    message = str(error.value)
    assert "source-note.txt" in message and "aaa-other-files" in message
    assert backend.activated == []


def test_activate_names_the_control_it_activated(tmp_path):
    """A caller that holds a label gets the readback proving which node ran."""
    backend = SemanticBackend()
    executor = _chooser_executor(tmp_path, backend, live_name="source-note.txt")

    result = executor._act_activate(
        {"type": "activate", "target": "tree:24:102"}, backend
    )

    assert result["verified"] is True
    assert result["verification"] == "name_readback"
    assert result["target_name"] == "source-note.txt"
    assert len(backend.activated) == 1


def test_activate_reports_an_unreadable_name_as_unverified(tmp_path):
    """A node the toolkit will not name is never promoted to verified."""
    backend = SemanticBackend()
    executor = _chooser_executor(tmp_path, backend, live_name="")

    result = executor._act_activate(
        {"type": "activate", "target": "tree:24:102"}, backend
    )

    assert result["verified"] is False
    assert result["verification"] == "unavailable"
    assert len(backend.activated) == 1


def test_activate_on_a_name_constrained_selector_needs_no_second_read(tmp_path):
    """The backend's own lookup already binds the name, so the guard does not
    pay for another tree walk."""
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:save": {
                    "id": "tree:save",
                    "label": "Save",
                    "selector": {"name": "Save", "role": "button"},
                }
            },
            "actions": [],
        },
    )
    backend.activate = lambda **selector: "atspi_action:activate"

    def forbidden(**selector):
        raise AssertionError("a name-constrained selector must not be re-read")

    backend.get_control_state = forbidden

    result = executor._act_activate({"type": "activate", "target": "tree:save"}, backend)

    assert result["verified"] is True
    assert result["verification"] == "selector_constrained"


@pytest.mark.parametrize("method,action_type", [
    ("_act_focus", "focus"),
    ("_act_click_target", "click_target"),
    ("_act_toggle", "toggle"),
])
def test_semantic_action_target_refusal_avoids_script_vocabulary(
    tmp_path, method, action_type,
):
    """Every semantic entry point shares the pointer path's typed refusal.

    The bare resolver error named script.targets_file and the other
    script-authoring slots, which an MCP agent cannot reach; a fresh agent
    read that as a dead end rather than a next step. The first version of
    this test checked only focus, and click_target — the documented way to
    click a semantic target — kept leaking the old message on a live desktop.
    """
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        getattr(executor, method)(
            {"type": action_type, "target": "tree:edit"}, backend
        )
    message = str(error.value)
    assert error.value.outcome == "not_applied"
    assert "script.targets" not in message
    assert "targets_file" not in message
    assert "re-observe" in message
    assert backend.calls == []


def test_click_without_any_addressing_refuses_before_dispatch(tmp_path):
    """A click with no locator at all is typed not_applied before dispatch,
    never an untyped backend control-not-found unknown."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_click({"type": "click"}, backend)
    assert error.value.outcome == "not_applied"
    assert backend.calls == []


def test_unaddressed_text_entry_names_the_call_that_does_text_entry(tmp_path):
    """A caller who reached `act`/`enter_text` chose the wrong tool.

    The refusal was correct and generic - "pass `target`, or `name`/`role`"
    - which names the field this call is missing and so sends the caller one
    step deeper into a route the project documents against: `type` is the
    transactional entry point, focusing through AT-SPI EditableText,
    verifying the readback, and pressing `submit` in the same call, which is
    why type-then-click is never two calls. A live lane spent calls here.

    The advice must resolve: `type` is on the agent surface and takes both
    fields named below.
    """
    from src.mcp_server import TOOL_DEFS
    from src.mcp_surface import AGENT_TOOL_NAMES

    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    # A ValueError, not InputError: selector resolution keeps that type so
    # `select_row` and siblings can catch it for richer scene diagnostics,
    # while carrying the `not_applied` outcome the terminality work added.
    with pytest.raises(ValueError) as error:
        executor._act_enter_text({"type": "enter_text", "text": "hello"}, backend)
    message = str(error.value)
    assert error.value.outcome == "not_applied"
    assert "`type` call" in message
    assert "submit" in message
    # Both addressing slots must be named. A live proof of the first version
    # of this hint - which advertised only `query` - reached `applied` only
    # through `handle`, because the `find` match for the editor exposed
    # neither a name nor a role: the single route it named was the one that
    # scene could not fill.
    assert "`query`" in message and "`handle`" in message
    assert backend.calls == []

    assert "type" in AGENT_TOOL_NAMES
    schema = next(d for d in TOOL_DEFS if d["name"] == "type")["inputSchema"]
    assert {"query", "handle", "submit"} <= set(schema["properties"])


def test_a_non_text_action_is_not_pointed_at_the_text_call(tmp_path):
    """The hint is routing advice, not decoration: a click has no business
    being sent to `type`."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError) as error:
        executor._act_click({"type": "click"}, backend)
    assert "`type` call" not in str(error.value)


def test_click_with_conflicting_target_addressing_refuses_before_input(tmp_path):
    """A retained target plus a second locator authority (or a contradicting
    identity field) is refused before dispatch instead of re-addressing."""
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:540:2": {
                    "id": "tree:540:2",
                    "label": "Save",
                    "selector": {"name": "Save", "role": "button"},
                }
            },
            "actions": [],
        },
    )

    with pytest.raises(InputError) as coords_conflict:
        executor._act_click(
            {"type": "click", "target": "tree:540:2", "coords": [7, 9]}, backend
        )
    assert coords_conflict.value.outcome == "not_applied"

    with pytest.raises(InputError) as identity_conflict:
        executor._act_click(
            {"type": "click", "target": "tree:540:2", "name": "Cancel"}, backend
        )
    assert identity_conflict.value.outcome == "not_applied"

    assert backend.calls == []


def test_click_target_resolution_keeps_mid_dispatch_failure_unknown(tmp_path):
    """Resolving a retained target must not manufacture not_applied
    certainty for a failure that happens after dispatch began."""
    backend = SemanticBackend()
    backend.click = lambda **sel: (_ for _ in ()).throw(
        RuntimeError("a11y worker died during click")
    )
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:540:2": {
                    "id": "tree:540:2",
                    "selector": {"automation_id": "540", "role": "button"},
                }
            },
            "actions": [],
            "failure_dir": str(tmp_path / "failures"),
        },
    )

    ok = executor._run_one({"type": "click", "target": "tree:540:2"}, 0)
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "unknown"


def test_double_click_with_target_keeps_two_click_bbox_semantics(tmp_path):
    """A targeted double_click resolves the control then clicks twice at its
    live bbox center — never a single native activation."""
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        {
            "targets": {
                "tree:grid:1": {
                    "id": "tree:grid:1",
                    "selector": {"automation_id": "FindingsGrid"},
                }
            },
            "actions": [],
        },
    )

    result = executor._act_double_click(
        {"type": "double_click", "target": "tree:grid:1"}, backend
    )

    assert result["source"] == "control_bbox"
    assert ("control_coords", {"automation_id": "FindingsGrid"}) in backend.calls
    assert ("click_at", 50, 22, "left", 2) in backend.calls


def test_control_bbox_click_is_screen_absolute_no_window_offset(tmp_path):
    """control_coords returns screen-absolute coords: the executor must not
    add the backend's window origin a second time (regression: double/right
    click on a semantic selector landed offset by the window position)."""
    backend = SemanticBackend()
    backend._window_geometry = lambda: {
        "x": 100, "y": 100, "width": 800, "height": 600,
    }
    executor = _executor(tmp_path, backend)

    result = executor._act_double_click(
        {"type": "double_click", "automation_id": "FindingsGrid"}, backend
    )

    assert result["source"] == "control_bbox"
    # bbox center (50, 22) is already screen-absolute; adding the window
    # origin again would misclick at (150, 122).
    assert ("click_at", 50, 22, "left", 2) in backend.calls
    assert result["center_x"] == 50
    assert result["center_y"] == 22


def test_select_row_honors_grid_alias(tmp_path):
    """select_row maps the blueprint `grid` field to automation_id."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    captured = {}

    def fake_select_row(**kwargs):
        captured.update(kwargs)
        return {"method": "semantic_select_row", "selected": True}

    backend.select_row = fake_select_row

    result = executor._act_select_row(
        {"type": "select_row", "grid": "FindingsDataGrid", "where": {"ID": "FW-001"}},
        backend,
    )

    assert captured["automation_id"] == "FindingsDataGrid"
    assert captured["where"] == {"ID": "FW-001"}
    assert result["verified"] is True


def test_select_cell_honors_grid_alias_and_column(tmp_path):
    """select_cell maps `grid` to automation_id and forwards column/where."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_select_cell(
        {
            "type": "select_cell",
            "grid": "FindingsDataGrid",
            "where": {"ID": "FW-001"},
            "column": "Severity",
        },
        backend,
    )

    kind, payload = backend.calls[-1]
    assert kind == "select_cell"
    assert payload["selector"]["automation_id"] == "FindingsDataGrid"
    assert payload["column"] == "Severity"
    assert payload["where"] == {"ID": "FW-001"}
    assert result["column_index"] == 1
    assert result["verified"] is True


def test_activate_with_window_fields_switches_window(tmp_path):
    """activate with title/title_re/window_id brings the window to front."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_activate(
        {"type": "activate", "title": "Log Diff"}, backend
    )

    assert result["activated"] == "window"
    assert result["method"] == "semantic_window"
    assert backend.get_window_info()["title"] == "Log Diff"


def test_activate_with_control_selector_invokes_default_action(tmp_path):
    """activate with a control selector invokes its default action."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_activate(
        {"type": "activate", "automation_id": "FindingsDataGrid"}, backend
    )

    assert result["activated"] == "control"
    assert result["method"] == "semantic_activate"
    assert ("activate", {"automation_id": "FindingsDataGrid"}) in backend.calls


def test_set_value_verifies_readback(tmp_path):
    """set_value sets and verifies via control state read-back."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_set_value(
        {"type": "set_value", "automation_id": "IntensitySlider", "value": 3},
        backend,
    )

    assert ("set_value", 3, {"automation_id": "IntensitySlider"}) in backend.calls
    assert result["verified"] is True
    assert result["actual"] == "3"


def test_set_value_raises_on_readback_mismatch(tmp_path):
    """set_value fails verification when the control reports another value -
    a typed ``unknown``: the write was dispatched, so the failure
    is neither a clean miss nor ``applied`` on the dispatched write's receipt."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.set_value = lambda value=None, **sel: "semantic_set_value"

    with pytest.raises(InputError, match="set_value verification failed") as exc_info:
        executor._act_set_value(
            {"type": "set_value", "automation_id": "S", "value": 3}, backend
        )
    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_set_value_prefers_backend_readback(tmp_path):
    """A dict-returning backend's read_back wins over a fresh state lookup."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.set_value = lambda value=None, **sel: {
        "method": "atspi_editable_text",
        "read_back": str(value),
    }

    def _forbidden_state(**sel):
        raise AssertionError("state lookup must not run when read_back is present")

    backend.get_control_state = _forbidden_state

    result = executor._act_set_value(
        {"type": "set_value", "automation_id": "SearchTextBox", "value": "FW-001"},
        backend,
    )

    assert result["verified"] is True
    assert result["actual"] == "FW-001"
    assert result["method"] == "atspi_editable_text"
    assert "note" not in result


def test_set_value_readback_unavailable_adds_note(tmp_path):
    """Unreadable controls report verified:false with an explicit note."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.set_value = lambda value=None, **sel: {
        "method": "atspi_editable_text",
        "read_back": None,
    }
    backend.get_control_state = lambda **sel: None

    result = executor._act_set_value(
        {"type": "set_value", "automation_id": "SearchTextBox", "value": "x"},
        backend,
    )

    assert result["verified"] is False
    assert result["actual"] is None
    assert result["note"] == "read-back unavailable"


def test_set_value_numeric_readback_normalizes(tmp_path):
    """A numeric control reporting "3.0" verifies against value 3."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.set_value = lambda value=None, **sel: {
        "method": "atspi_value",
        "read_back": "3.0",
    }

    result = executor._act_set_value(
        {"type": "set_value", "automation_id": "IntensitySlider", "value": 3},
        backend,
    )

    assert result["verified"] is True


def test_set_value_readback_mismatch_raises(tmp_path):
    """A read_back that disagrees with the written value fails loudly, typed
    ``unknown``."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    backend.set_value = lambda value=None, **sel: {
        "method": "atspi_editable_text",
        "read_back": "stale",
    }

    with pytest.raises(InputError, match="set_value verification failed") as exc_info:
        executor._act_set_value(
            {"type": "set_value", "automation_id": "S", "value": "new"}, backend
        )
    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_invoke_menu_item_forwards_path(tmp_path):
    """invoke_menu_item forwards the label path to the backend."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_invoke_menu_item(
        {"type": "invoke_menu_item", "path": ["File", "Export"]}, backend
    )

    assert ("invoke_menu_item", ["File", "Export"]) in backend.calls
    assert result["path"] == ["File", "Export"]

    result = executor._act_invoke_menu_item(
        {"type": "invoke_menu_item", "value": "Export"}, backend
    )
    assert ("invoke_menu_item", ["Export"]) in backend.calls


def test_drag_from_coords_to_coords(tmp_path):
    """drag resolves coords source and `to` destination."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_drag(
        {"type": "drag", "coords": [100, 100], "to": [300, 100]}, backend
    )

    assert result["source"] == "coords"
    assert ("drag", 100, 100, 300, 100, 0.0) in backend.calls


def test_drag_from_control_with_offset(tmp_path):
    """drag on a semantic selector starts at the screen-absolute bbox center
    and applies the offset (no window-origin double offset)."""
    backend = SemanticBackend()
    backend._window_geometry = lambda: {
        "x": 100, "y": 100, "width": 800, "height": 600,
    }
    executor = _executor(tmp_path, backend)

    result = executor._act_drag(
        {
            "type": "drag",
            "automation_id": "SplitterGrip",
            "offset": {"x": 120, "y": 0},
        },
        backend,
    )

    assert result["source"] == "control_bbox"
    # bbox center (50, 22) screen-absolute + offset (120, 0) -> (170, 22)
    assert ("drag", 50, 22, 170, 22, 0.0) in backend.calls


def test_resize_calls_backend_resize_window(tmp_path):
    """resize resizes the managed window."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    result = executor._act_resize(
        {"type": "resize", "width": 1280, "height": 800}, backend
    )

    assert ("resize_window", 1280, 800) in backend.calls
    assert result["method"] == "semantic_resize"


def test_scroll_coords_are_offset_by_window_origin(tmp_path):
    """scroll with window-relative coords (the default) must add the window
    origin before reaching the backend (regression: wheel events landed at
    raw screen coords, outside the window)."""
    backend = SemanticBackend()
    backend._window_geometry = lambda: {
        "x": 424, "y": 256, "width": 1280, "height": 800,
    }
    executor = _executor(tmp_path, backend)
    captured = {}

    def fake_scroll(**kwargs):
        captured.update(kwargs)
        return "xdotool"

    backend.scroll = fake_scroll

    executor._act_scroll(
        {"type": "scroll", "direction": "down", "coords": [150, 400]}, backend
    )
    assert captured["coords"] == [574, 656]

    executor._act_scroll(
        {"type": "scroll", "direction": "down", "coords": [150, 400],
         "relative": False},
        backend,
    )
    assert captured["coords"] == [150, 400]


def test_select_row_grid_alias_falls_back_to_name(tmp_path):
    """grid → automation_id, but toolkits that hide AutomationId (Avalonia
    over AT-SPI) must be retried by accessible name."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    calls = []

    def fake_select_row(**kwargs):
        calls.append(kwargs)
        if kwargs.get("automation_id"):
            raise RuntimeError("No control found matching {'automation_id': 'FindingsDataGrid'}")
        return {"method": "semantic_select_row", "selected": True}

    backend.select_row = fake_select_row

    result = executor._act_select_row(
        {"type": "select_row", "grid": "FindingsDataGrid",
         "where": {"Severity": "High"}},
        backend,
    )

    assert result["method"] == "semantic_select_row"
    assert calls[0]["automation_id"] == "FindingsDataGrid"
    assert calls[1].get("automation_id") is None
    assert calls[1]["name"] == "FindingsDataGrid"
    assert result["selector"] == {"name": "FindingsDataGrid"}


def test_select_row_grid_alias_falls_back_after_safe_worker_rejection(tmp_path):
    """A live worker can prove target lookup failed before input dispatch."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    calls = []

    def fake_select_row(**kwargs):
        calls.append(kwargs)
        if kwargs.get("automation_id"):
            raise WorkerError(
                "No control found matching {'automation_id': 'RulesDataGrid'}",
                outcome="not_applied",
            )
        return {"method": "semantic_select_row", "selected": True}

    backend.select_row = fake_select_row

    result = executor._act_select_row(
        {
            "type": "select_row",
            "grid": "RulesDataGrid",
            "where": {"ID": "FW-001"},
        },
        backend,
    )

    assert result["method"] == "semantic_select_row"
    assert calls[1]["name"] == "RulesDataGrid"


def test_select_row_does_not_replay_unknown_worker_mutation(tmp_path):
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    calls = []

    def fake_select_row(**kwargs):
        calls.append(kwargs)
        raise WorkerError("worker lost after dispatch", outcome="unknown")

    backend.select_row = fake_select_row

    with pytest.raises(WorkerError, match="worker lost"):
        executor._act_select_row(
            {
                "type": "select_row",
                "grid": "RulesDataGrid",
                "where": {"ID": "FW-001"},
            },
            backend,
        )

    assert len(calls) == 1


# ── focus, expand/collapse, select_row, select_option: typed verdicts at the executor ──
#
# The executor's checks for these actions raised an untyped RuntimeError when a dispatched action did not read back
# as requested, so the input receipt of a dispatched click turned the failure into an error whose outcome was
# ``applied``, and they published
# ``applied`` / ``verified: false`` when the state could not be read at all. Expand and collapse share the contract
# of a toggle that names its state: verified only by the requested state read back, with the AT-SPI collapsed state
# read from EXPANDABLE without EXPANDED (a collapsed GTK 4.22 expander exposes no COLLAPSED).
# select_row may retry its grid by name and visually only while
# nothing of the failed attempt applied or may have applied.


class ScriptedExpanderBackend(SemanticBackend):
    """A GTK4 expander as the AT-SPI backend reports it: role ``button``,
    EXPANDABLE always, EXPANDED while open, never COLLAPSED. ``set_expanded``
    decides its no-op as the AT-SPI backend does (on EXPANDED/COLLAPSED only),
    and a dispatched ``activate`` toggles the expander ``lag`` reads later;
    ``unreadable_after`` fails every read after the dispatch."""

    def __init__(self, *, expanded: bool, lag: int = 2, unreadable_after: bool = False) -> None:
        super().__init__()
        self.open, self.lag, self.unreadable_after = expanded, lag, unreadable_after
        self.pending = None
        self.dispatched = 0

    def get_control_state(self, **selector):
        if self.pending is not None:
            self.pending -= 1
            if self.pending < 0:
                self.open, self.pending = not self.open, None
        if self.dispatched and self.unreadable_after:
            return None
        states = ["enabled", "sensitive", "visible", "expandable"] + (["expanded"] if self.open else [])
        return {"role": "button", "states": states, "expanded": True if self.open else None, "checked": None,
                "selected": None, "pressed": None, "focused": False}

    def set_expanded(self, expanded=False, **selector):
        before = True if self.open else None
        if before is not None and bool(before) == expanded:
            return {"method": "noop:already_set", "before": before}
        self.dispatched += 1
        self.pending = self.lag
        return {"method": "atspi_action:activate", "before": before}


@pytest.mark.parametrize("expanded", [True, False], ids=["expand", "collapse"])
def test_expansion_reads_the_collapsed_state_atspi_expresses_by_absence(tmp_path, expanded):
    """A GTK4 expander expands, or collapses, a few reads after its action
    answered: the executor polls through the propagation and verifies the
    requested state - collapsed read from EXPANDABLE without EXPANDED. (The
    predecessor read once, at once: an expand published ``applied`` /
    ``verified: false``, a collapse an error naming the state it was leaving.)"""
    backend = ScriptedExpanderBackend(expanded=not expanded)
    executor = _executor(tmp_path, backend)
    act = executor._act_expand if expanded else executor._act_collapse

    detail = act({"type": "expand" if expanded else "collapse", "automation_id": "Advanced"}, backend)

    assert (detail["expanded"], detail["verified"], backend.dispatched) == (expanded, True, 1)


def test_collapse_of_an_expander_the_atspi_reading_already_shows_collapsed_sends_nothing(tmp_path):
    """``collapse`` on a GTK4 expander that is already collapsed: the AT-SPI
    backend reads no EXPANDED and no COLLAPSED, cannot tell, and would
    dispatch ``activate`` - which expands it. The executor's reading shows it
    collapsed (EXPANDABLE without EXPANDED), so nothing is sent and the act is
    the satisfied no-op. (The predecessor let the backend expand it and
    published ``applied``.)"""
    backend = ScriptedExpanderBackend(expanded=False)
    executor = _executor(tmp_path, backend)

    detail = executor._act_collapse({"type": "collapse", "automation_id": "Advanced"}, backend)

    assert (detail["method"], detail["expanded"], detail["verified"], backend.dispatched) == (
        "noop:already_set", False, True, 0)


def test_expansion_dispatched_although_it_already_read_the_requested_state_is_unknown(tmp_path):
    """A backend dispatched an expansion although the control already read
    the requested state (a backend that never takes its own no-op): it can
    only have moved the control away, so the act is ``unknown``."""
    backend = SemanticBackend()
    backend.state["expanded"] = True
    backend.set_expanded = lambda expanded=False, **sel: {"method": "semantic_expand", "before": None}
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="already read expanded=True before the call") as exc_info:
        executor._act_expand({"type": "expand", "automation_id": "Advanced"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_expansion_whose_state_cannot_be_read_after_is_unknown_never_applied(tmp_path):
    """Expand/collapse: dispatched, and the control's state can
    no longer be read - ``unknown``, not the applied, unverified expansion the
    predecessor published."""
    backend = ScriptedExpanderBackend(expanded=False, unreadable_after=True)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="could not be read after the call") as exc_info:
        executor._act_expand({"type": "expand", "automation_id": "Advanced"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_expansion_that_reads_the_opposite_state_is_a_typed_unknown(tmp_path):
    """Dispatched and still collapsed after the propagation window: a typed
    ``unknown`` - the predecessor's untyped error let a dispatched click's
    receipt publish it as ``applied``."""
    backend = ScriptedExpanderBackend(expanded=False, lag=10_000)
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="expected True, got False") as exc_info:
        executor._act_expand({"type": "expand", "automation_id": "Advanced"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


@pytest.mark.parametrize("focused", [None, False], ids=["focus_unreadable", "not_focused"])
def test_focus_that_does_not_read_focused_is_a_typed_unknown(tmp_path, focused):
    """A focus whose control's keyboard focus cannot be read, or reads false,
    after the backend returned is a typed ``unknown`` (the predecessor:
    ``applied`` / ``verified: false``, or an untyped error)."""
    backend = SemanticBackend()
    backend.get_control_state = lambda **selector: {"focused": focused, "checked": None}
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="focus verification failed") as exc_info:
        executor._act_focus({"type": "focus", "automation_id": "Input"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_select_row_whose_row_reads_not_selected_is_a_typed_unknown(tmp_path):
    backend = SemanticBackend()
    backend.select_row = lambda **kwargs: {"method": "semantic_row", "row_index": 0, "selected": False}
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="row selection verification failed") as exc_info:
        executor._act_select_row({"type": "select_row", "automation_id": "Grid", "row_text": "FW-001"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_select_row_never_falls_back_after_an_effect_that_may_have_applied(tmp_path):
    """The backend's Select was admitted and entered (its row pre-classified
    may-have-applied) and then an untyped error reached the executor. A second
    channel - the visual row click - could repeat or redirect that selection,
    so the act is ``unknown`` and the fallback never runs.
    The predecessor went on to the visual fallback."""
    from src.backends.win import _helpers as win_helpers
    from src.platform.dispatch_scope import YES
    from tests.authority_helpers import best_effort_operation

    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    fallbacks = []

    def entered_then_failed(**kwargs):
        win_helpers._dispatch_leg(YES, "uia.SelectionItemPattern.Select", detail="select_row")
        raise RuntimeError("COMError after the Select was entered")

    backend.select_row = entered_then_failed
    executor._select_row_visually = lambda *args, **kwargs: fallbacks.append(args) or {"selected": True}
    action = {"type": "select_row", "automation_id": "Grid", "row_text": "FW-001"}

    with best_effort_operation("act", request={"action": dict(action)}):
        with pytest.raises(InputError, match="was dispatched and the operation's completion is unknown") as exc_info:
            executor._act_select_row(dict(action), backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"
    assert fallbacks == []


def test_select_option_confirmed_by_its_backend_needs_no_screen_reading(tmp_path, monkeypatch):
    """The Windows combo reads its selection back itself (``confirmed``); a
    combo whose own value cannot be read (a non-editable WPF combo exposes no
    ValuePattern) is then verified without OCR. (The predecessor fell through
    to OCR and failed the act when the screen did not show the value.)"""
    from src.vision import ocr

    reads = []
    monkeypatch.setattr(ocr, "find_text", lambda *args, **kwargs: reads.append(args) or None)
    backend = SemanticBackend()
    backend.select_option = lambda value="", **sel: {"method": "selection_item_pattern", "selected": value,
                                                     "confirmed": True}
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_option({"type": "select_option", "automation_id": "Theme", "value": "Dark"},
                                         backend)

    assert (detail["verified"], detail["verification"], reads) == (True, "selection_read_back", [])


def test_select_option_that_reads_another_value_is_a_typed_unknown(tmp_path):
    backend = SemanticBackend()
    backend.select_option = lambda value="", **sel: "semantic_select"
    backend.state["value"] = "Light"
    executor = _executor(tmp_path, backend)

    with pytest.raises(InputError, match="select_option verification failed") as exc_info:
        executor._act_select_option({"type": "select_option", "automation_id": "Theme", "value": "Dark"}, backend)

    assert getattr(exc_info.value, "outcome", None) == "unknown"


def test_select_combo_keeps_what_its_backend_read_back(tmp_path):
    """A backend that reports what it read back (``{"method", "selected",
    "confirmed"}``) is published flat, not nested inside ``method``."""
    backend = SemanticBackend()
    backend.select_combo = lambda value="", **sel: {"method": "selection_item_pattern", "selected": value,
                                                    "confirmed": True}
    executor = _executor(tmp_path, backend)

    detail = executor._act_select_combo({"type": "select_combo", "automation_id": "Theme", "value": "Dark"},
                                        backend)

    assert (detail["method"], detail["selected"], detail["confirmed"]) == ("selection_item_pattern", "Dark", True)


def test_select_cell_grid_alias_falls_back_to_name(tmp_path):
    """select_cell retries the grid alias by accessible name."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)
    calls = []

    def fake_select_cell(**kwargs):
        calls.append(kwargs)
        if kwargs.get("automation_id"):
            raise RuntimeError("No control found matching {'automation_id': 'FindingsDataGrid'}")
        return {"method": "semantic_select_cell", "selected": True}

    backend.select_cell = fake_select_cell

    result = executor._act_select_cell(
        {"type": "select_cell", "grid": "FindingsDataGrid",
         "where": {"Severity": "High"}, "column": "Severity"},
        backend,
    )

    assert result["method"] == "semantic_select_cell"
    assert calls[1]["name"] == "FindingsDataGrid"


def test_select_row_explicit_automation_id_does_not_fall_back(tmp_path):
    """An explicit automation_id (not via the grid alias) must NOT silently
    switch to name matching — it goes to the visual fallback instead."""
    backend = SemanticBackend()
    executor = _executor(tmp_path, backend)

    def fake_select_row(**kwargs):
        raise RuntimeError("No control found matching {'automation_id': 'FindingsDataGrid'}")

    backend.select_row = fake_select_row
    visual_calls = []
    executor._select_row_visually = lambda action, backend, sel, err: (
        visual_calls.append(sel) or {"method": "scene_ocr_row:x", "selected": None}
    )

    result = executor._act_select_row(
        {"type": "select_row", "automation_id": "FindingsDataGrid",
         "where": {"Severity": "High"}},
        backend,
    )

    assert visual_calls == [{"automation_id": "FindingsDataGrid"}]
    assert result["method"] == "scene_ocr_row:x"


def test_run_one_partial_dispatch_then_exception_preserves_applied_evidence(tmp_path):
    """When input dispatch succeeds with outcome='applied', a subsequent
    failure (even an InputError explicitly claiming outcome='not_applied')
    must NEVER erase the applied input evidence or advertise not_applied.
    """
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    def failing_menu_item(path):
        # Simulate partial dispatch: coordinate click Rename succeeded
        backend._last_input_result = InputResult(
            driver="pyautogui",
            action="click_at",
            outcome="applied",
            resolved_screen={"x": 100, "y": 200},
        )
        # Then an exception claiming contradictory not_applied is raised
        raise InputError("menu item Rename failed after click", outcome="not_applied")

    backend.invoke_menu_item = failing_menu_item

    ok = executor._run_one(
        {"type": "invoke_menu_item", "path": ["File", "Rename"]}, 0
    )
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last is not None
    assert last["status"] == "error"
    assert last["outcome"] == "applied"
    assert last["input"]["outcome"] == "applied"
    assert last["input"]["driver"] == "pyautogui"

    # Untyped error after partial dispatch also preserves applied outcome
    def untyped_failing_menu(path):
        backend._last_input_result = InputResult(
            driver="pyautogui",
            action="click_at",
            outcome="applied",
        )
        raise RuntimeError("COM error during menu interaction")

    backend.invoke_menu_item = untyped_failing_menu
    ok2 = executor._run_one(
        {"type": "invoke_menu_item", "path": ["File", "Rename"]}, 1
    )
    assert ok2 is False
    last2 = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last2["status"] == "error"
    assert last2["outcome"] == "applied"
    assert last2["input"]["outcome"] == "applied"


def test_run_one_unknown_input_outcome_cannot_downgrade_to_not_applied(tmp_path):
    """Evidence of unknown input must never be downgraded to not_applied."""
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    def uncertain_click(**kwargs):
        backend._last_input_result = InputResult(
            driver="atspi_action",
            action="click",
            outcome="unknown",
        )
        raise InputError("atspi worker hung after dispatch", outcome="not_applied")

    backend.click = uncertain_click
    ok = executor._run_one({"type": "click", "automation_id": "Save"}, 0)
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last is not None
    assert last["status"] == "error"
    assert last["outcome"] == "unknown"
    assert last["input"]["outcome"] == "unknown"


def test_run_one_typed_pre_dispatch_refusals_remain_distinguishable(tmp_path):
    """Typed pre-dispatch refusals without input remain not_applied."""
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    # ActionRefusedError
    def refused_click(**kwargs):
        raise ActionRefusedError("Control is disabled before dispatch")

    backend.click = refused_click
    ok = executor._run_one({"type": "click", "automation_id": "DisabledBtn"}, 0)
    assert ok is False
    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "not_applied"
    assert last.get("input") is None

    # CoordinateAuthorityError
    def stale_coords(**kwargs):
        raise CoordinateAuthorityError("stale_topology", "topology guard refused")

    backend.click = stale_coords
    ok = executor._run_one({"type": "click", "automation_id": "StaleBtn"}, 1)
    assert ok is False
    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "not_applied"
    assert last.get("input") is None

    # Genuine pre-dispatch error (no handler)
    ok = executor._run_one({"type": "nonexistent_action_type"}, 2)
    assert ok is False
    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "not_applied"
    assert last.get("input") is None


def test_run_one_isolates_stale_receipts_from_prior_actions(tmp_path):
    """A lingering receipt on backend from a prior action must be drained
    at action start so it cannot pollute pre-dispatch classification.
    """
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    # Stale receipt left behind before this action starts
    backend._last_input_result = InputResult(
        driver="pyautogui",
        action="click_at",
        outcome="applied",
    )

    # Action fails pre-dispatch (unknown action type)
    ok = executor._run_one({"type": "nonexistent_action"}, 0)
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "not_applied"
    assert last.get("input") is None


def test_run_one_untyped_error_after_mutating_handler_starts_is_conservative(tmp_path):
    """An untyped error after a potentially mutating handler starts must be
    conservative (outcome='unknown'), not falsely advertised as not_applied.
    """
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    def failing_click(**kwargs):
        raise RuntimeError("unexpected COM exception during click")

    backend.click = failing_click
    ok = executor._run_one({"type": "click", "automation_id": "Button"}, 0)
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "unknown"


def test_run_one_untyped_error_in_read_only_action_is_not_applied(tmp_path):
    """Read-only actions (assertions) cannot mutate state, so an untyped
    failure remains not_applied.
    """
    backend = SemanticBackend()
    executor = _executor(
        tmp_path,
        backend,
        script={"actions": [], "failure_dir": str(tmp_path / "failures")},
    )

    ok = executor._run_one(
        {"type": "assert_text", "text": "TargetText", "timeout": 0.01, "poll_interval": 0.01}, 0
    )
    assert ok is False

    last = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert last["status"] == "error"
    assert last["outcome"] == "not_applied"


def test_select_row_with_only_a_row_selector_validates():
    """The shape a native-Wayland click refusal advises must pass validation."""
    from src.script.schema import validate_script

    validated = validate_script({"actions": [
        {"type": "select_row", "query": {"name": "Open Your Personal Folder", "role": "list item"}},
    ]})
    assert validated[0]["type"] == "select_row"


def test_select_row_with_no_row_and_no_selector_is_refused():
    from src.script.schema import ScriptError, validate_script

    with pytest.raises(ScriptError, match="selector that names the row"):
        validate_script({"actions": [{"type": "select_row"}]})
