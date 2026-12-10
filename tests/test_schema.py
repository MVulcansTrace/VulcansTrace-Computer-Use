"""Tests for script schema validation."""

import json

import pytest

from src.script.schema import validate_script, ScriptError, extract_selector


def test_click_with_coords_validates():
    """A click action using explicit coordinates should validate."""
    script = {
        "actions": [
            {"type": "click", "coords": [100, 200]},
            {"type": "click", "coords": {"x": 100, "y": 200}},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 2


def test_click_with_region_only_validates():
    """A click action using a region without visual template should validate."""
    script = {
        "actions": [
            {
                "type": "click",
                "region": {"left": 10, "top": 20, "width": 100, "height": 40},
            }
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 1
    sel = extract_selector(actions[0])
    assert "region" in sel


def test_click_text_requires_text():
    """click_text must have 'text' or 'ocr_text'."""
    script = {
        "actions": [
            {"type": "click_text"},
        ]
    }
    with pytest.raises(ScriptError):
        validate_script(script)


def test_click_text_with_text_validates():
    """click_text with text should validate."""
    script = {
        "actions": [
            {"type": "click_text", "text": "Security Agent"},
            {"type": "click_text", "ocr_text": "Security Agent", "ocr_confidence": 0.7},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 2


def test_hover_with_coords_validates():
    """hover using explicit coordinates should validate."""
    script = {
        "actions": [
            {"type": "hover", "coords": [100, 200]},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 1


def test_hover_text_requires_text():
    """hover_text must have 'text' or 'ocr_text'."""
    script = {
        "actions": [
            {"type": "hover_text"},
        ]
    }
    with pytest.raises(ScriptError):
        validate_script(script)


def test_hover_text_with_offset_validates():
    """hover_text with text and offset should validate."""
    script = {
        "actions": [
            {
                "type": "hover_text",
                "text": "Firewall",
                "region": {"left": 800, "top": 720, "width": 900, "height": 80},
                "offset": {"x": 0, "y": -15},
            }
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 1


def test_agent_level_actions_validate():
    """Agent-friendly target and assertion actions should validate."""
    script = {
        "actions": [
            {"type": "click_target", "target": "ocr:firewall"},
            {"type": "assert_text", "text": "FW-001", "timeout": 2},
            {"type": "assert_not_text", "text": "Default", "timeout": 2},
            {"type": "assert_visual", "visual": "templates/result.png"},
            {"type": "assert_screenshot_changed", "threshold": 0.05},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 5


def test_assert_not_text_requires_text():
    script = {"actions": [{"type": "click_target"}]}
    with pytest.raises(ScriptError):
        validate_script(script)


def test_click_target_requires_string_target():
    script = {"actions": [{"type": "click_target", "target": 123}]}
    with pytest.raises(ScriptError, match="string 'target'"):
        validate_script(script)


def test_click_target_with_query_fields_beside_type_shows_them_inside_query():
    """A model wrote name and role beside the type, twice in two runs; the
    bare requirement cost it a call each time."""
    script = {"actions": [{"type": "click_target", "name": "Open", "role": "button"}]}
    with pytest.raises(ScriptError) as raised:
        validate_script(script)
    assert '{"type": "click_target", "query": {"name": "Open", "role": "button"}}' in str(raised.value)


def test_launch_requires_exe_in_action_or_root():
    with pytest.raises(ScriptError, match="launch.*requires 'exe'"):
        validate_script({"actions": [{"type": "launch"}]})

    assert validate_script({
        "exe": "/bin/true",
        "actions": [{"type": "launch"}],
    })
    assert validate_script({
        "actions": [{"type": "launch", "exe": "/bin/true"}],
    })


def test_launch_accepts_and_validates_args():
    assert validate_script({
        "actions": [{"type": "launch", "exe": "/bin/true", "args": ["--foo", "bar"]}],
    })
    with pytest.raises(ScriptError, match="args must be a list of strings"):
        validate_script({
            "actions": [{"type": "launch", "exe": "/bin/true", "args": "--bad"}],
        })


def test_combo_and_tab_require_values():
    with pytest.raises(ScriptError, match="select_combo.*requires 'value'"):
        validate_script({"actions": [{"type": "select_combo", "automation_id": "combo"}]})
    with pytest.raises(ScriptError, match="click_tab.*requires 'value'"):
        validate_script({"actions": [{"type": "click_tab", "automation_id": "tabs"}]})


def test_scroll_requires_direction():
    """scroll must have a direction."""
    with pytest.raises(ScriptError, match="scroll.*requires 'direction'"):
        validate_script({"actions": [{"type": "scroll", "amount": 5}]})


def test_scroll_direction_must_be_valid():
    """scroll direction must be one of the four supported values."""
    with pytest.raises(ScriptError, match="scroll.*direction"):
        validate_script({"actions": [{"type": "scroll", "direction": "sideways"}]})


def test_scroll_validates_all_directions():
    """All valid scroll directions should validate."""
    script = {
        "actions": [
            {"type": "scroll", "direction": "up"},
            {"type": "scroll", "direction": "down", "amount": 5},
            {"type": "scroll", "direction": "left", "amount": 2},
            {"type": "scroll", "direction": "right", "amount": 1},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 4


def test_all_supported_actions_have_executor_handlers():
    """Schema must not advertise actions the executor cannot run."""
    from src.script.executor import Executor
    from src.script.schema import ACTION_TYPES

    missing = [
        action_type
        for action_type in sorted(ACTION_TYPES)
        if not hasattr(Executor, f"_act_{action_type}")
    ]
    assert missing == []


def test_click_variant_types_are_valid():
    """double_click / right_click / open_context_menu are known action types."""
    for action_type in ("double_click", "right_click", "open_context_menu"):
        actions = validate_script({
            "actions": [{"type": action_type, "coords": [10, 20]}]
        })
        assert actions[0]["type"] == action_type


def test_click_accepts_button_and_click_count_fields():
    """click may carry button/click_count meta fields without validation error."""
    actions = validate_script({
        "actions": [
            {"type": "click", "coords": [10, 20], "button": "right", "click_count": 2}
        ]
    })
    assert actions[0]["button"] == "right"
    assert actions[0]["click_count"] == 2


def test_semantic_primitive_types_are_valid():
    """The semantic control primitives validate with well-formed payloads."""
    script = {
        "actions": [
            {"type": "activate", "title_re": "VulcansTrace"},
            {"type": "activate", "automation_id": "FindingsDataGrid"},
            {"type": "set_value", "automation_id": "IntensitySlider", "value": 3},
            {
                "type": "select_cell",
                "grid": "FindingsDataGrid",
                "where": {"ID": "FW-001"},
                "column": "Severity",
            },
            {
                "type": "select_cell",
                "automation_id": "FindingsDataGrid",
                "row_index": 0,
                "column_index": 2,
            },
            {"type": "invoke_menu_item", "path": ["File", "Export"]},
            {"type": "invoke_menu_item", "value": "Export"},
            {"type": "drag", "coords": [640, 360], "to": [900, 360]},
            {
                "type": "drag",
                "automation_id": "SplitterGrip",
                "offset": {"x": 120, "y": 0},
            },
            {"type": "resize", "width": 1280, "height": 800},
        ]
    }
    actions = validate_script(script)
    assert len(actions) == 10
    # grid/where/column are not selectors; grid maps at executor level
    sel = extract_selector(actions[3])
    assert "grid" not in sel and "where" not in sel


def test_select_row_accepts_grid_alias():
    """The blueprint shape {"type": "select_row", "grid": ...} validates."""
    script = {
        "actions": [
            {
                "type": "select_row",
                "grid": "FindingsDataGrid",
                "where": {"ID": "FW-001"},
            }
        ]
    }
    assert len(validate_script(script)) == 1


def test_select_cell_requires_row_matcher():
    with pytest.raises(ScriptError, match="select_cell.*requires 'where'"):
        validate_script({"actions": [{"type": "select_cell", "column": "Severity"}]})


def test_select_cell_requires_column():
    with pytest.raises(ScriptError, match="select_cell.*requires 'column'"):
        validate_script({"actions": [{"type": "select_cell", "row_index": 0}]})


def test_set_value_requires_value():
    with pytest.raises(ScriptError, match="set_value.*requires 'value'"):
        validate_script(
            {"actions": [{"type": "set_value", "automation_id": "Slider"}]}
        )


@pytest.mark.parametrize(("action", "unread", "shown_path"), [
    # The call a DeepSeek run sent on f2b25d76: told only "requires 'path' or
    # 'value'", it left the menu for another route.
    (
        {"type": "invoke_menu_item", "query": {"name": "Save As...", "role": "menu item"}},
        "'query'",
        ["Save As..."],
    ),
    # Mousepad pads its menu items' names; the label is shown as it reads.
    (
        {"type": "invoke_menu_item", "name": "Save As...      ", "role": "menu item"},
        "'name' or 'role'",
        ["Save As..."],
    ),
    ({"type": "invoke_menu_item"}, None, ["File", "Save As..."]),
])
def test_an_invoke_menu_item_without_a_path_shows_the_call_it_meant(action, unread, shown_path):
    with pytest.raises(ScriptError) as error:
        validate_script({"actions": [action]})
    message = str(error.value)
    assert "requires 'path'" in message and "'value'" in message
    if unread is None:
        assert "does not read" not in message
    else:
        assert f"it does not read {unread}." in message
    shown = json.loads(message[message.index('{"type"'):])
    assert shown == {"type": "invoke_menu_item", "path": shown_path}
    # The call shown is one the schema takes.
    validate_script({"actions": [shown]})


def test_invoke_menu_item_path_must_be_non_empty_strings():
    for bad in ([], ["File", 42], [""]):
        with pytest.raises(ScriptError, match="non-empty list of strings"):
            validate_script(
                {"actions": [{"type": "invoke_menu_item", "path": bad}]}
            )


def test_drag_requires_destination():
    with pytest.raises(ScriptError, match="drag.*requires 'to' or 'offset'"):
        validate_script({"actions": [{"type": "drag", "coords": [1, 2]}]})


def test_drag_requires_source():
    with pytest.raises(ScriptError, match="drag.*requires a source"):
        validate_script({"actions": [{"type": "drag", "to": [3, 4]}]})


def test_resize_requires_positive_integer_dimensions():
    for bad in ({"width": 0, "height": 100}, {"height": 100},
                {"width": 100}, {"width": "100", "height": 100}):
        with pytest.raises(ScriptError, match="resize.*requires a positive"):
            validate_script({"actions": [{"type": "resize", **bad}]})


# ── Selector-tier classification ────

from src.script.schema import classify_action_tier


def test_tier_explicit_coords_alone_are_tier4():
    result = classify_action_tier({"type": "click", "coords": [100, 200]})
    assert result == {"tier": "tier4", "tier3_source": None}


def test_tier_explicit_coords_are_truth_even_with_semantic_description():
    # Executor click resolution dispatches explicit coords first; descriptive
    # semantic fields must not upgrade that coordinate action to tier2.
    result = classify_action_tier(
        {"type": "click", "name": "Save", "role": "button", "coords": [1, 2]}
    )
    assert result["tier"] == "tier4"


def test_tier_bare_region_is_tier4():
    result = classify_action_tier(
        {"type": "click", "region": {"left": 1, "top": 2, "width": 10, "height": 8}}
    )
    assert result["tier"] == "tier4"


def test_tier_automation_id_is_tier1():
    assert classify_action_tier({"type": "click", "automation_id": "SaveButton"})["tier"] == "tier1"
    queryed = classify_action_tier(
        {"type": "click", "query": {"automation_id": "SaveButton"}}
    )
    assert queryed["tier"] == "tier1"


def test_tier_name_role_is_tier2():
    assert classify_action_tier({"type": "click", "name": "Save"})["tier"] == "tier2"
    assert (
        classify_action_tier({"type": "click", "query": {"name": "Save", "role": "button"}})["tier"]
        == "tier2"
    )


def test_tier_target_id_prefixes():
    assert classify_action_tier({"type": "click", "target": "tree:save"})["tier"] == "tier2"
    ocr = classify_action_tier({"type": "click", "target": "ocr:save"})
    assert ocr == {"tier": "tier3", "tier3_source": "ocr"}
    vision = classify_action_tier({"type": "click", "target": "vision:contours-region:3"})
    assert vision["tier"] == "tier3"
    assert vision["tier3_source"] is None  # no node context, no invented source
    assert classify_action_tier({"type": "click", "target": "x11:1234"})["tier"] == "other"


def test_tier_vision_target_enriched_by_node_source():
    node = {"id": "vision:contours-region:3", "source": "contours", "provider_id": "contours_cv2"}
    result = classify_action_tier(
        {"type": "click", "target": "vision:contours-region:3"}, node=node
    )
    assert result == {"tier": "tier3", "tier3_source": "contours"}


def test_tier_explicit_visual_selectors():
    assert classify_action_tier({"type": "click_text", "ocr_text": "Save"})["tier"] == "tier3"
    tpl = classify_action_tier({"type": "click", "visual": "icon.png"})
    assert tpl == {"tier": "tier3", "tier3_source": "template"}


def test_tier_dispatch_method_is_post_hoc_truth():
    # A semantic-looking action that actually dispatched by coordinates is
    # tier4; an OCR-resolved dispatch is tier3/ocr.
    assert (
        classify_action_tier({"type": "click"}, {"method": "coords_click"})["tier"] == "tier4"
    )
    ocr = classify_action_tier({"type": "click"}, {"method": "ocr:0.91"})
    assert ocr == {"tier": "tier3", "tier3_source": "ocr"}


def test_tier_no_selector_is_other():
    assert classify_action_tier({"type": "launch", "exe": "/bin/true"})["tier"] == "other"
    assert classify_action_tier({"type": "press_key", "key": "Return"})["tier"] == "other"


def test_misplaced_action_type_names_the_key_holding_it():
    """The refusal points at the key already holding a valid action type.

    A fresh agent sent {"query": {..., "type": "click"}} and was told only
    that the action was missing a string 'type'; it retried the same shape
    with 'click_target' and lost both calls.
    """
    with pytest.raises(ScriptError) as error:
        validate_script(
            {"actions": [{"query": {"name": "New Tab", "role": "button",
                                    "type": "click"}}]}
        )

    message = str(error.value)
    assert "'click' is inside 'query'" in message
    assert "Move 'type' onto the action itself" in message


def test_single_action_refusal_omits_the_script_index():
    """One action has no index; a real multi-action script keeps its index."""
    with pytest.raises(ScriptError) as single:
        validate_script({"actions": [{"name": "New Tab", "role": "button"}]})
    assert str(single.value) == "Action is missing a string 'type'"

    with pytest.raises(ScriptError) as many:
        validate_script({"actions": [{"type": "click"}, {"name": "New Tab"}]})
    assert "at index 1" in str(many.value)


def test_unsupported_type_names_the_capability_the_caller_meant():
    """A guessed 'hotkey' ended a budgeted run: the refusal listed forty
    names alphabetically and no parameters, so the caller guessed again."""
    with pytest.raises(ScriptError) as error:
        validate_script({"actions": [{"type": "hotkey", "key": "ctrl+s"}]})

    message = str(error.value)
    assert "Use 'press_key'" in message
    assert "'press_key' requires 'key'" in message


def test_unsupported_type_with_no_near_match_stays_a_plain_list():
    """Inventing a suggestion for an unrecognisable name would send the
    caller somewhere arbitrary."""
    with pytest.raises(ScriptError) as error:
        validate_script({"actions": [{"type": "frobnicate"}]})

    message = str(error.value)
    assert "Use '" not in message
    assert "Supported: activate," in message


def test_every_advertised_required_field_is_actually_enforced():
    """The suggestion text quotes a table, not the checks that follow it.
    A field advertised as required but unchecked would be advice the
    validator disagrees with."""
    from src.script.schema import _ACTION_REQUIRED_FIELDS

    for action_type, groups in _ACTION_REQUIRED_FIELDS.items():
        with pytest.raises(ScriptError) as error:
            validate_script({"actions": [{"type": action_type, "name": "X"}]})
        message = str(error.value)
        assert action_type in message, action_type
        # The first group is what the refusal names; every alternative in
        # it must appear, or the advice points at a field nothing reads.
        for field in groups[0]:
            assert field in message, f"{action_type}: {field} unenforced"


@pytest.mark.parametrize(("action", "message"), [
    ({"type": "press_key", "key": "Down", "repeat": 0}, "'repeat' must be an integer from 1 to 20"),
    ({"type": "press_key", "key": "Down", "repeat": 21}, "'repeat' must be an integer from 1 to 20"),
    ({"type": "press_key", "key": "Down", "repeat": True}, "'repeat' must be an integer from 1 to 20"),
    ({"type": "press_key", "key": "Down", "repeat": "3"}, "'repeat' must be an integer from 1 to 20"),
    ({"type": "click", "name": "OK", "repeat": 2}, "'repeat' is only valid on 'press_key' actions, not 'click'"),
])
def test_repeat_is_a_bounded_count_of_presses_only_press_key_takes(action, message):
    """press_key presses a key several times in one call with repeat; a count
    outside 1 to 20, or on another action, is refused before anything runs."""
    with pytest.raises(ScriptError) as error:
        validate_script({"actions": [action]})
    assert message in str(error.value)
    assert validate_script({"actions": [{"type": "press_key", "key": "Down", "repeat": 20}]})
