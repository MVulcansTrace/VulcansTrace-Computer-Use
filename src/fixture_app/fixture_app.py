#!/usr/bin/env python3
"""VulcansTrace fixture application.

A minimal GTK4 window used by ``doctor --self-test`` as the live vertical-slice
target. It exists because a fresh installation has no VulcansTrace Linux
Edition (separate repository, dotnet SDK) and the self-test must never depend
on it.

Contract (enforced by tests/ops/test_fixture_app.py):

- Window title ``VulcansTrace Fixture``.
- Exactly one control per accessible name, explicit names on every control:
  * ``Feature toggle``  — Gtk.ToggleButton (AT-SPI role: toggle button). The
    reversible semantic-action target: toggle → observable state + status
    text. (Gtk.CheckButton exposes no AT-SPI action on GTK4 — see
    build_window.)
  * ``Fixture input``   — Gtk.Entry (AT-SPI role: edit). The ``type``
    transaction target with readback.
  * ``Reflect text``    — Gtk.Button (AT-SPI role: button). Click target whose
    postcondition is observable in the status label.
  * ``Deep fixture target`` — Gtk.ListBoxRow below a bounded
    Gtk.ScrolledWindow viewport. The provider-gap observation target.
  * ``Fixture advanced controls`` — collapsed Gtk.Expander. The
    navigation-safe expansion target.
  * ``status: ...``       — Gtk.Label (AT-SPI role: text). Exposes its live
    text as the accessible name (no explicit name — see build_window), so
    postconditions of the reversible action are text-observable.

Runs unchanged on X11/XWayland and native Wayland (pure GTK4, no X11 calls),
and inside the nested GNOME cell via ``nested-wayland-cell --exec``.

Self-terminates after ``--timeout`` seconds (default 300) so a leaked fixture
cannot outlive its spawner. Exits cleanly on window close and SIGTERM.
"""

from __future__ import annotations

import argparse
import sys

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

WINDOW_TITLE = "VulcansTrace Fixture"
DEFAULT_TIMEOUT_S = 300.0


def _named(widget: Gtk.Widget, name: str) -> Gtk.Widget:
    """Set the AT-SPI accessible name explicitly (GTK4 property route)."""
    widget.update_property(
        [Gtk.AccessibleProperty.LABEL],
        [name],
    )
    return widget


def build_window() -> Gtk.Window:
    window = Gtk.Window()
    window.set_title(WINDOW_TITLE)
    window.set_default_size(420, 360)

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    box.set_margin_top(16)
    box.set_margin_bottom(16)
    box.set_margin_start(16)
    box.set_margin_end(16)
    window.set_child(box)
    # Gtk.ToggleButton, NOT Gtk.CheckButton: on this GTK4 (4.22) the AT-SPI
    # bridge exposes no Action for CheckButton (probed: actions=[]),
    # while ToggleButton exposes 'click' — the backend's semantic toggle falls
    # through its preferred-action chain ("toggle", "check", "click", "press")
    # to a real dispatch. Role normalizes to the known 'toggle button'.
    toggle = Gtk.ToggleButton(label="Feature toggle")
    _named(toggle, "Feature toggle")
    box.append(toggle)

    entry = Gtk.Entry()
    entry.set_placeholder_text("type here")
    _named(entry, "Fixture input")
    box.append(entry)

    button = Gtk.Button(label="Reflect text")
    _named(button, "Reflect text")
    box.append(button)

    deep_scroll = Gtk.ScrolledWindow()
    deep_scroll.set_policy(
        Gtk.PolicyType.NEVER,
        Gtk.PolicyType.AUTOMATIC,
    )
    deep_scroll.set_min_content_height(84)
    deep_scroll.set_max_content_height(84)
    _named(deep_scroll, "Fixture deep controls")
    deep_rows = Gtk.ListBox()
    deep_rows.set_selection_mode(Gtk.SelectionMode.NONE)
    for index in range(12):
        label = (
            "Deep fixture target"
            if index == 11
            else f"Fixture deep row {index + 1}"
        )
        row = Gtk.ListBoxRow()
        _named(row, label)
        row.set_child(Gtk.Label(label=label))
        deep_rows.append(row)
    deep_scroll.set_child(deep_rows)
    box.append(deep_scroll)

    advanced = Gtk.Expander(label="Fixture advanced controls")
    _named(advanced, "Fixture advanced controls")
    advanced.set_child(Gtk.Label(label="Advanced fixture content"))
    box.append(advanced)

    # The status label deliberately has NO explicit accessible name: a
    # Gtk.Label exposes its text as the accessible name, which makes the
    # postconditions of the reversible action text-observable ("status:
    # toggle=on ..."). An explicit name would freeze the name and hide the
    # state changes from AT-SPI consumers.
    status = Gtk.Label(label="status: toggle=off entry=empty")
    box.append(status)

    def _refresh_status() -> None:
        text = entry.get_text().strip()
        state = "on" if toggle.get_active() else "off"
        entry_state = f"entry={text}" if text else "entry=empty"
        status.set_label(f"status: toggle={state} {entry_state}")

    toggle.connect("toggled", lambda *_: _refresh_status())
    entry.connect("changed", lambda *_: _refresh_status())
    button.connect(
        "clicked",
        lambda *_: status.set_label(
            f"status: reflected={entry.get_text().strip() or 'empty'}"
        ),
    )
    return window


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VulcansTrace fixture app")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help="self-terminate after this many seconds (leak guard)",
    )
    args = parser.parse_args(argv)

    app = Gtk.Application(
        application_id="org.vulcanstrace.Fixture",
        flags=0,
    )

    def _activate(application: Gtk.Application) -> None:
        window = build_window()
        application.add_window(window)
        window.present()
        # Publish readiness only after activation has built and presented the
        # complete widget tree.  Printing before app.run() let the self-test
        # start its AT-SPI worker against a root-only tree, which the worker
        # could then retain for the lifetime of the attachment.
        GLib.timeout_add(
            500,
            lambda: (print("fixture:ready", flush=True), False)[1],
        )
        if args.timeout > 0:
            GLib.timeout_add_seconds(int(args.timeout), application.quit)

    app.connect("activate", _activate)
    return app.run(None)


if __name__ == "__main__":
    sys.exit(main())
