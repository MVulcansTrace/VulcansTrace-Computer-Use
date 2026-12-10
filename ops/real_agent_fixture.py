#!/usr/bin/env python3
"""Controlled GTK fixture for the work-order task.

The fixture retains only a small private JSON receipt.  It builds a
nonvirtualized 12-row maintenance queue whose target row starts below the
viewport and records every open and approval it serves.
"""

from __future__ import annotations

import argparse
import json
from importlib import import_module
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
GLib = import_module("gi.repository.GLib")
Gtk = import_module("gi.repository.Gtk")

WORK_ORDER_WINDOW_SIZE = (560, 420)
WORK_ORDER_VIEWPORT_HEIGHT = 220
WORK_ORDER_PROCESSING_MS = 1500
WORK_ORDER_ID = "MAINT-042"
WORK_ORDER_TITLE = "Replace the cooling pump"
# Keep the target below the 220px viewport, within the tool's bounded scroll
# budget. The independent oracle rejects opens that bypass physical scrolling.
WORK_ORDERS: tuple[tuple[str, str], ...] = (
    ("MAINT-001", "Inspect the air intake filter"),
    ("MAINT-002", "Lubricate the conveyor bearings"),
    ("MAINT-003", "Calibrate the pressure gauge"),
    ("MAINT-004", "Replace the door seal gasket"),
    ("MAINT-005", "Clean the exhaust ducts"),
    ("MAINT-006", "Test the emergency stop circuit"),
    ("MAINT-007", "Tighten the motor mount bolts"),
    ("MAINT-008", "Replace the hydraulic fluid"),
    ("MAINT-009", "Inspect the drive belt tension"),
    ("MAINT-010", "Clean the condenser coils"),
    ("MAINT-011", "Replace the control fuse"),
    (WORK_ORDER_ID, WORK_ORDER_TITLE),
)


def _write_receipt(path: Path, value: dict[str, Any]) -> None:
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(payload)
    temporary.replace(path)


def _work_order_window(*, nonce: str, receipt: Path) -> Any:
    """Build the maintenance queue whose target row starts below the viewport.

    All 12 rows are real, nonvirtualized widgets, and every order opens and
    approves, so a mistaken action is served and recorded exactly like the
    right one.  ``max_scroll_value`` and ``target_initially_offscreen`` are
    measured from the live adjustment and allocations after the first real
    layout; ``target_visible_at_open`` is measured at the instant the target's
    Open button is clicked.
    """
    state: dict[str, Any] = {
        "schema": "vtcu.work_order_fixture/1",
        "nonce": nonce,
        "status": "ready",
        "selected_order": None,
        "opened_orders": [],
        "approved_orders": [],
        "target_initially_offscreen": False,
        "target_visible_at_open": None,
        "max_scroll_value": 0.0,
        "confirmation": None,
    }
    window = Gtk.Window(title=f"Maintenance Queue {nonce}")
    window.set_default_size(*WORK_ORDER_WINDOW_SIZE)
    window.set_resizable(False)
    stack = Gtk.Stack()
    window.set_child(stack)

    def set_text(widget: Any, text: str) -> None:
        widget.set_label(text)
        widget.update_property([Gtk.AccessibleProperty.LABEL], [text])

    queue = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    queue.set_margin_top(24)
    queue.set_margin_bottom(24)
    queue.set_margin_start(24)
    queue.set_margin_end(24)
    queue.append(Gtk.Label(label="Maintenance Queue"))
    scrolled = Gtk.ScrolledWindow()
    scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    scrolled.set_min_content_height(WORK_ORDER_VIEWPORT_HEIGHT)
    scrolled.set_max_content_height(WORK_ORDER_VIEWPORT_HEIGHT)
    scrolled.set_overlay_scrolling(False)
    list_box = Gtk.ListBox()
    list_box.set_selection_mode(Gtk.SelectionMode.NONE)

    detail = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    detail.set_margin_top(24)
    detail.set_margin_bottom(24)
    detail.set_margin_start(24)
    detail.set_margin_end(24)
    detail_order = Gtk.Label(label="")
    detail_order.add_css_class("title")
    detail_title = Gtk.Label(label="")
    approve_button = Gtk.Button()
    set_text(approve_button, f"Approve {WORK_ORDER_ID}")
    back_button = Gtk.Button()
    set_text(back_button, "Back to queue")
    detail_status = Gtk.Label(label="status: ready")
    for widget in (detail_order, detail_title, approve_button, back_button, detail_status):
        detail.append(widget)

    target_button: Any = None
    row_buttons: list[tuple[Any, str, str]] = []
    for order_id, order_title in WORK_ORDERS:
        row = Gtk.ListBoxRow()
        button = Gtk.Button()
        set_text(button, f"Open {order_id}")
        row.set_child(button)
        list_box.append(row)
        row_buttons.append((button, order_id, order_title))
        if order_id == WORK_ORDER_ID:
            target_button = button
    scrolled.set_child(list_box)
    queue.append(scrolled)

    def target_visible_now() -> bool:
        adjustment = scrolled.get_vadjustment()
        top = adjustment.get_value()
        bottom = top + adjustment.get_page_size()
        success, bounds = target_button.compute_bounds(list_box)
        if not success:
            return False
        return bool(bounds.get_y() >= top and bounds.get_y() + bounds.get_height() <= bottom)

    def open_order(order_id: str, order_title: str) -> Any:
        def handler(_button: Any) -> None:
            if order_id == WORK_ORDER_ID:
                state["target_visible_at_open"] = target_visible_now()
            state["opened_orders"].append(order_id)
            state["selected_order"] = order_id
            state["status"] = "review"
            _write_receipt(receipt, state)
            set_text(detail_order, order_id)
            set_text(detail_title, order_title)
            set_text(approve_button, f"Approve {order_id}")
            set_text(detail_status, "status: review")
            stack.set_visible_child(detail)

        return handler

    for button, order_id, order_title in row_buttons:
        button.connect("clicked", open_order(order_id, order_title))

    def approve_clicked(_button: Any) -> None:
        order_id = state["selected_order"]
        if not order_id or state["status"] == "processing":
            return
        state["status"] = "processing"
        _write_receipt(receipt, state)
        approve_button.set_sensitive(False)
        set_text(detail_status, "status: processing")

        def completed() -> bool:
            approve_button.set_sensitive(True)
            confirmation = f"Approval {nonce}: {order_id}"
            state["approved_orders"].append(order_id)
            state["status"] = "approved"
            state["confirmation"] = confirmation
            _write_receipt(receipt, state)
            if state["selected_order"] == order_id:
                set_text(detail_status, confirmation)
            return GLib.SOURCE_REMOVE

        GLib.timeout_add(WORK_ORDER_PROCESSING_MS, completed)

    approve_button.connect("clicked", approve_clicked)
    back_button.connect("clicked", lambda _button: stack.set_visible_child(queue))
    stack.add_named(queue, "queue")
    stack.add_named(detail, "detail")

    measured = {"initial": False}

    def measure() -> bool:
        adjustment = scrolled.get_vadjustment()
        page_size = adjustment.get_page_size()
        if page_size <= 0 or not window.get_mapped():
            return True  # first layout has not settled; measure on the next tick
        value = float(adjustment.get_value())
        changed = value > state["max_scroll_value"]
        state["max_scroll_value"] = max(state["max_scroll_value"], value)
        if not measured["initial"]:
            measured["initial"] = True
            state["target_initially_offscreen"] = not target_visible_now()
            changed = True
        if changed:
            _write_receipt(receipt, state)
        return GLib.SOURCE_REMOVE

    scrolled.get_vadjustment().connect("value-changed", lambda _adjustment: measure())
    GLib.timeout_add(25, measure)
    return window


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=360.0)
    args = parser.parse_args(argv)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    application = Gtk.Application(application_id="org.vulcanstrace.W9WorkOrder")

    def activate(app: Any) -> None:
        window = _work_order_window(nonce=args.nonce, receipt=args.receipt)
        app.add_window(window)
        window.present()
        GLib.timeout_add(500, lambda: (print("fixture:ready", flush=True), False)[1])
        if args.timeout > 0:
            GLib.timeout_add_seconds(max(1, int(args.timeout)), app.quit)

    application.connect("activate", activate)
    return application.run(None)


if __name__ == "__main__":
    raise SystemExit(main())
