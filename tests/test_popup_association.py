"""Regression tests for exact popup-surface association receipts.

Every case exercises :mod:`src.backends.linux.popup_association` with
stubbed native reads; no display, AT-SPI, or worker process needed. The
stubs replay the raw evidence shapes captured from live GNOME Text
Editor probes.
"""

from __future__ import annotations

import pytest

from src.backends.linux import popup_association as pa
from tests.authority_helpers import best_effort_operation

PARENT = 0x400005
POPUP = 0x400017
OTHER = 0x40001D
LEADER = 0x400003
TITLE = "note.txt (/tmp) - Text Editor"

# Raw live probe shape, including 1x1 child rows that the generic tree
# parser filters out.
RAW_TREE = """
xwininfo: Window id: 0x438 (the root window) (has no name)

  Root window id: 0x438 (the root window) (has no name)
  Parent window id: 0x0 (none)
     5 children:
     0x20cf19 (has no name): ()  764x584+741+661  +741+661
        1 child:
        0x400005 "note.txt (/tmp) - Text Editor": ("gnome-text-editor" "gnome-text-editor")  700x520+32+32  +773+693
           1 child:
           0x400006 (has no name): ()  1x1+-1+-1  +772+692
     0x400017 "gnome-text-editor": ("gnome-text-editor" "gnome-text-editor")  269x568+1202+712  +1202+712
        1 child:
        0x40001a (has no name): ()  1x1+-1+-1  +1201+711
     0x40000d (has no name): ()  1x1+-1+-1  +-1+-1
     0x400003 "gnome-text-editor": ("gnome-text-editor" "gnome-text-editor")  1x1+0+0  +0+0
        1 child:
        0x400004 (has no name): ()  1x1+-1+-1  +0+0
     0x200027 "Weston WM": ()  10x10+0+0  +0+0
"""


def _xprop(
    *,
    window_type: str | None = "menu",
    pid: int | None = 1109283,
    transient_for: int | None = None,
    leader: int | None = LEADER,
    name: str | None = None,
    gtk_object_path: str | None = "/org/gnome/TextEditor/window/1",
):
    default_names = {PARENT: TITLE}

    def facts(window_id: int):
        window_name = name if name is not None else default_names.get(window_id, "gnome-text-editor")
        facts = {
            "transient_for": transient_for if window_id == POPUP else None,
            "window_type": window_type,
            "pid": pid,
            "client_leader": leader,
            "name": window_name,
            "gtk_object_path": gtk_object_path if window_id == PARENT else None,
        }
        lines = (
            f'_NET_WM_PID(CARDINAL) = {pid}',
            f'WM_CLIENT_LEADER(WINDOW): window id # 0x{leader:x}',
            f'_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_{(window_type or "normal").upper()}',
            f'_NET_WM_NAME(UTF8_STRING) = "{window_name}"',
        )
        if transient_for is not None:
            lines = lines + (f"WM_TRANSIENT_FOR(WINDOW): window id # 0x{transient_for:x}",)
        else:
            lines = lines + ("WM_TRANSIENT_FOR:  not set.",)
        if window_id == PARENT and gtk_object_path is not None:
            lines = lines + (f'_GTK_WINDOW_OBJECT_PATH(UTF8_STRING) = "{gtk_object_path}"',)
        return facts, lines

    return facts


def _wininfo_state(*, mapped=True, popups=(POPUP,), geometry=(1202, 712, 269, 568)):
    def read(window_id: int):
        override_redirect = window_id in popups
        return (
            {
                "override_redirect": override_redirect,
                "mapped": mapped,
                "geometry": geometry,
            },
            (
                "  Map State: IsViewable" if mapped else "  Map State: IsUnMapped",
                f"  Override Redirect State: {'yes' if override_redirect else 'no'}",
            ),
        )

    return read


def _inventory():
    return [LEADER, PARENT, POPUP]


def _menus(pid):
    return [
        (
            TITLE,
            (0, 0, 4, 7, 1),
            (
                "application=gnome-text-editor",
                "frame=note.txt (/tmp) - Text Editor",
                "button=Main Menu",
                "menu=Main Menu",
            ),
            (0, 0, 269, 568),
        )
    ]


@pytest.fixture()
def success_env(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    monkeypatch.setattr(pa, "_pid_window_ids", lambda pid: [LEADER, PARENT, POPUP])
    monkeypatch.setattr(pa, "_atspi_showing_menus", _menus)


def test_strict_inventory_parses_every_declared_window(monkeypatch):
    monkeypatch.setattr(pa, "_checked_x11", lambda binary, *args: RAW_TREE)
    ids = pa._strict_window_inventory()
    # Includes the 1x1 input windows the generic helper filters out.
    for window_id in (PARENT, POPUP, LEADER, 0x400006, 0x40001A, 0x400004, 0x40000D):
        assert window_id in ids


def test_strict_inventory_refuses_truncated_tree(monkeypatch):
    truncated = RAW_TREE.replace(
        '     0x200027 "Weston WM": ()  10x10+0+0  +0+0\n', ""
    )  # root declares 5 children, only 4 present
    monkeypatch.setattr(pa, "_checked_x11", lambda binary, *args: truncated)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa._strict_window_inventory()
    assert "candidate enumeration incomplete" in err.value.errors[0]


def test_strict_inventory_refuses_misplaced_tree_row(monkeypatch):
    misindented = RAW_TREE.replace(
        "        0x40001a (has no name): ()  1x1+-1+-1  +1201+711\n",
        "     0x40001a (has no name): ()  1x1+-1+-1  +1201+711\n",
    )
    monkeypatch.setattr(pa, "_checked_x11", lambda binary, *args: misindented)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa._strict_window_inventory()
    assert "candidate enumeration incomplete" in err.value.errors[0]


def test_success_receipt_carries_exact_provenance(success_env):
    receipt = pa.associate_popup("0x400005", binding_generation=7)
    assert receipt.parent_native_id == "0x400005"
    assert receipt.popup_native_id == "0x400017"
    assert receipt.relationship == "gtk4_popover_of_frame"
    assert receipt.state == "mapped"
    assert receipt.errors == ()
    assert receipt.popup_geometry == (1202, 712, 269, 568)
    assert receipt.parent_pid == 1109283
    assert receipt.provider_object_path == "/org/gnome/TextEditor/window/1"
    assert receipt.provider_window_index == 1
    assert receipt.binding_generation == 7
    assert receipt.atspi_menu_path == (0, 0, 4, 7, 1)
    assert receipt.atspi_menu_labels[-1] == "menu=Main Menu"
    joined = "\n".join(receipt.provenance)
    assert "no WM_TRANSIENT_FOR" in joined
    assert "not load-bearing" in joined  # leader recorded as non-proof
    assert "child indexes" in joined
    assert "XID reuse caveat" in joined
    assert receipt.to_dict()["binding_generation"] == 7


def test_transient_for_is_preferred_relationship(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop(transient_for=PARENT))
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    monkeypatch.setattr(pa, "_pid_window_ids", lambda pid: [LEADER, PARENT, POPUP])
    monkeypatch.setattr(pa, "_atspi_showing_menus", _menus)
    receipt = pa.associate_popup(PARENT)
    assert receipt.relationship == "WM_TRANSIENT_FOR"


def test_transient_for_elsewhere_refuses(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop(transient_for=0xDEAD))
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "WM_TRANSIENT_FOR points at" in err.value.errors[0]


def test_unmapped_popup_refuses(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", lambda: [])
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "candidate enumeration incomplete" in err.value.errors[0]


def test_popup_unmapped_parent_mapped_refuses(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())

    def read(window_id: int):
        if window_id == POPUP:
            return (
                {"override_redirect": True, "mapped": False, "geometry": (1202, 712, 269, 568)},
                ("  Map State: IsUnMapped", "  Override Redirect State: yes"),
            )
        return _wininfo_state()(window_id)

    monkeypatch.setattr(pa, "_xwininfo_state", read)
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "unmapped" in err.value.errors[0]


def test_two_same_process_popups_refuse_as_ambiguous(monkeypatch):
    """Live-proven case: two menus open at once are X-indistinguishable."""

    def two_candidates(pid):
        return [
            (POPUP, {}, {"mapped": True, "override_redirect": True, "geometry": (1202, 712, 269, 568)}),
            (0x40002E, {}, {"mapped": True, "override_redirect": True, "geometry": (896, 612, 269, 568)}),
        ], ["candidate lines"]

    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_mapped_popup_candidates", two_candidates)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "ambiguous" in err.value.errors[0]
    assert "0x400017" in err.value.errors[0] and "0x40002e" in err.value.errors[0]


def test_two_open_menus_in_app_refuse_even_with_one_popup(monkeypatch):
    """Global uniqueness: other-frame menus are never ignored."""

    def two_menus(pid):
        return [
            (TITLE, (0, 1), ("frame=x", "menu=Main Menu"), (0, 0, 269, 568)),
            ("other.txt", (1, 2), ("frame=other.txt", "menu=Main Menu"), (0, 0, 269, 568)),
        ]

    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    monkeypatch.setattr(pa, "_atspi_showing_menus", two_menus)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "expected exactly one open menu across" in err.value.errors[0]


def test_duplicate_parent_title_refuses_frame_mapping(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(
        pa,
        "_strict_window_inventory",
        lambda: [LEADER, PARENT, OTHER, POPUP],
    )
    monkeypatch.setattr(pa, "_pid_window_ids", lambda pid: [LEADER, PARENT, OTHER, POPUP])
    monkeypatch.setattr(pa, "_atspi_showing_menus", _menus)

    original = pa._xprop_facts

    def facts_with_other(window_id):
        facts, lines = original(window_id)
        if window_id == OTHER:
            return {**facts, "name": TITLE}, lines
        return facts, lines

    monkeypatch.setattr(pa, "_xprop_facts", facts_with_other)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "not unique" in err.value.errors[0]


def test_revalidate_refuses_after_menu_unmaps(success_env, monkeypatch):
    receipt = pa.associate_popup(PARENT)

    def read(window_id: int):
        if window_id == POPUP:
            return (
                {"override_redirect": True, "mapped": False, "geometry": receipt.popup_geometry},
                ("  Map State: IsUnMapped", "  Override Redirect State: yes"),
            )
        return _wininfo_state()(window_id)

    monkeypatch.setattr(pa, "_xwininfo_state", read)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.revalidate_receipt(receipt)
    assert "unmapped" in err.value.errors[0]


def test_revalidate_refuses_after_geometry_move(success_env, monkeypatch):
    receipt = pa.associate_popup(PARENT)
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state(geometry=(1300, 700, 269, 568)))
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.revalidate_receipt(receipt)
    assert "geometry moved" in err.value.errors[0]


def test_revalidate_refuses_recycled_popup_surface(success_env, monkeypatch):
    receipt = pa.associate_popup(PARENT)

    def swapped(pid):
        return [
            (
                OTHER,
                {
                    "transient_for": None,
                    "window_type": "menu",
                    "pid": 1109283,
                    "client_leader": LEADER,
                    "name": "gnome-text-editor",
                    "gtk_object_path": None,
                },
                {"mapped": True, "override_redirect": True, "geometry": (1202, 712, 269, 568)},
            )
        ], ["candidate lines"]

    monkeypatch.setattr(pa, "_mapped_popup_candidates", swapped)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.revalidate_receipt(receipt)
    assert "recycled surface" in err.value.errors[0]


def test_revalidate_refuses_binding_generation_drift(success_env):
    receipt = pa.associate_popup(PARENT, binding_generation=3)
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.revalidate_receipt(receipt, binding_generation=4)
    assert "binding generation" in err.value.errors[0]
    fresh = pa.revalidate_receipt(receipt, binding_generation=3)
    assert fresh.state == "mapped"


def test_revalidate_success_returns_fresh_receipt(success_env):
    receipt = pa.associate_popup(PARENT)
    fresh = pa.revalidate_receipt(receipt)
    assert fresh.state == "mapped"
    assert fresh.popup_geometry == receipt.popup_geometry
    assert fresh.popup_native_id == receipt.popup_native_id
    assert any(line.startswith("revalidated") for line in fresh.provenance)


def test_size_mismatch_refuses_as_stale(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    monkeypatch.setattr(
        pa,
        "_atspi_showing_menus",
        lambda pid: [("note.txt (/tmp) - Text Editor", (0, 1), ("frame=x", "menu=Main Menu"), (0, 0, 100, 100))],
    )
    monkeypatch.setattr(pa, "_pid_window_ids", lambda pid: [LEADER, PARENT, POPUP])
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "do not match popup" in err.value.errors[0]


def test_no_open_menu_refuses(monkeypatch):
    monkeypatch.setattr(pa, "_xprop_facts", _xprop())
    monkeypatch.setattr(pa, "_xwininfo_state", _wininfo_state())
    monkeypatch.setattr(pa, "_strict_window_inventory", _inventory)
    monkeypatch.setattr(pa, "_atspi_showing_menus", lambda pid: [])
    monkeypatch.setattr(pa, "_pid_window_ids", lambda pid: [LEADER, PARENT, POPUP])
    with pytest.raises(pa.PopupAssociationError) as err:
        pa.associate_popup(PARENT)
    assert "found 0" in err.value.errors[0]


def test_normalize_window_id_forms():
    assert pa._normalize_window_id("0x400005") == PARENT
    assert pa._normalize_window_id(4194309) == PARENT
    assert pa._normalize_window_id(" 4194309 ") == PARENT
    with pytest.raises(ValueError):
        pa._normalize_window_id("main-window")


@pytest.fixture
def selection_env(success_env, monkeypatch):
    from dataclasses import replace
    from types import SimpleNamespace
    from unittest.mock import Mock

    import numpy as np
    from src.vision.contracts import hash_frame

    def node(role, bounds, children=()):
        value = Mock()
        value.get_role_name.return_value = role
        value.get_name.return_value = ""
        value.get_state_set.return_value.contains.return_value = True
        value.get_component.return_value.get_extents.return_value = SimpleNamespace(
            x=bounds[0], y=bounds[1], width=bounds[2], height=bounds[3],
        )
        value.get_n_actions.return_value = 1
        value.get_action_name.return_value = "click"
        value.get_child_count.return_value = len(children)
        value.get_child_at_index.side_effect = children.__getitem__
        value.do_action.return_value = True
        for child in children:
            child.get_parent.return_value = value
        return value

    above = node("menu item", (445, 215, 209, 32))
    selected = node("menu item", (445, 247, 209, 32))
    panel = node("panel", (445, 215, 209, 64), [above, selected])
    menu = node("menu", (422, 13, 269, 568), [panel])
    receipt = replace(pa.associate_popup(PARENT, binding_generation=1), atspi_menu_path=())
    monkeypatch.setattr(pa, "_associate_popup", lambda *args, **kwargs: receipt)
    monkeypatch.setattr(pa, "_app_node_for_pid", lambda pid: menu)
    monkeypatch.setattr(pa._helpers, "Atspi", SimpleNamespace(
        CoordType=SimpleNamespace(WINDOW=1),
        StateType=SimpleNamespace(SHOWING=1, ENABLED=2, SENSITIVE=3),
    ))
    monkeypatch.setattr(pa._helpers, "_HAS_ATSPI", True)
    frame = np.zeros((568, 269, 3), dtype=np.uint8)
    monkeypatch.setattr("src.vision.xshm_capture.capture_window_x11_fast", lambda wid: frame)
    events = []
    watch = Mock()
    watch.drain_lifetime_events.side_effect = lambda: events.pop(0) if events else []
    slot = {"token": "watch-current", "watch": watch, "receipt": receipt.to_dict(),
            "frame_sha256": hash_frame(frame), "popup_wid": POPUP}
    monkeypatch.setattr(pa, "_POPUP_SELECTION_WATCH", slot)
    return SimpleNamespace(above=above, selected=selected, menu=menu, panel=panel,
                           receipt=receipt, slot=slot, watch=watch, events=events)

@pytest.mark.parametrize("enabled_flag", [2, 3])
def test_visual_point_selects_blank_item_in_popup_local_space(selection_env, enabled_flag):
    state = selection_env
    state.selected.get_state_set.return_value.contains.side_effect = lambda flag: flag in {1, enabled_flag}
    with best_effort_operation("act", action_type="click"):
        result = pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")
    assert result["clicked"] is True
    assert result["item"]["name"] == ""
    state.selected.do_action.assert_called_once_with(0)
    state.above.do_action.assert_not_called()
    assert pa._POPUP_SELECTION_WATCH is None

@pytest.mark.parametrize("boundary", ["overlap", "unreadable", "disabled", "incomplete"])
def test_ambiguous_or_incomplete_item_geometry_never_invokes(selection_env, monkeypatch, boundary):
    state = selection_env
    if boundary == "overlap":
        bounds = state.above.get_component.return_value.get_extents.return_value
        bounds.y, bounds.height = 230, 70  # Contains point, but not identical to the selected rect.
    elif boundary == "unreadable":
        state.above.get_component.side_effect = RuntimeError("provider unavailable")
    elif boundary == "disabled":
        state.selected.get_state_set.return_value.contains.side_effect = lambda flag: flag not in {2, 3}
    else:
        monkeypatch.setattr(pa, "_MAX_HIT_NODES", 2)
    with pytest.raises(pa.PopupSelectionRefused):
        pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")
    state.selected.do_action.assert_not_called()
    state.above.do_action.assert_not_called()


@pytest.mark.parametrize("during_mapping", [False, True])
def test_same_drawable_remap_invalidates_identical_pixels(selection_env, during_mapping):
    state = selection_env
    state.events.extend([[], ["unmap", "map"]] if during_mapping else [["unmap", "map"]])
    with pytest.raises(pa.PopupSelectionRefused):
        pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")
    state.selected.do_action.assert_not_called()
    state.watch.close.assert_called()


def test_old_worker_token_cannot_consume_or_close_replacement(selection_env):
    state = selection_env
    with pytest.raises(pa.PopupSelectionRefused):
        pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-old")
    assert pa.close_popup_watch("watch-old") == {"released": False}
    state.watch.close.assert_not_called()
    with best_effort_operation("act", action_type="click"):
        assert pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")["clicked"]

def test_native_invocation_response_loss_remains_unknown(selection_env):
    from src.platform.contracts import InputError

    state = selection_env
    state.selected.do_action.side_effect = RuntimeError("reply lost after activation")
    with best_effort_operation("act", action_type="click"):
        with pytest.raises(InputError) as raised:
            pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")
        assert raised.value.outcome == "unknown"
        with pytest.raises(pa.PopupSelectionRefused):
            pa.dispatch_popup_selection(PARENT, x=65, y=256, token="watch-current")
    state.selected.do_action.assert_called_once()
