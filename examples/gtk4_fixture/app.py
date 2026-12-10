"""Tiny GTK4 fixture app for deterministic AT-SPI qualification.

Exposes a stable, minimal widget set so the tool can be qualified against
deterministic GTK4 controls (unlike nautilus, whose peers are duplicated,
virtualized, and report zeroed extents):

    Fixture Entry    — Gtk.Entry, labelled via mnemonic (labelled-by)
    Fixture Toggle   — Gtk.ToggleButton
    Fixture Check    — Gtk.CheckButton
    Fixture Combo    — Gtk.DropDown (Alpha/Bravo/Charlie)
    Fixture Button   — Gtk.Button, increments the status label
    Status: idle     — Gtk.Label, deterministic readback target

Run under Xvfb with the GTK env vars:

    DISPLAY=:99 GDK_BACKEND=x11 GSK_RENDERER=cairo python3 app.py
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk


class FixtureWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application) -> None:
        super().__init__(application=app, title="VT GTK4 Fixture")
        self.set_default_size(420, 320)

        self._clicks = 0

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(16)
        box.set_margin_bottom(16)
        box.set_margin_start(16)
        box.set_margin_end(16)
        self.set_child(box)

        entry_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        entry_label = Gtk.Label(label="Fixture _Entry", use_underline=True)
        self.entry = Gtk.Entry(hexpand=True)
        entry_label.set_mnemonic_widget(self.entry)
        entry_row.append(entry_label)
        entry_row.append(self.entry)
        box.append(entry_row)

        self.toggle = Gtk.ToggleButton(label="Fixture Toggle")
        self.toggle.connect("toggled", self._on_toggled)
        box.append(self.toggle)

        self.check = Gtk.CheckButton(label="Fixture Check")
        box.append(self.check)

        self.combo = Gtk.DropDown.new_from_strings(["Alpha", "Bravo", "Charlie"])
        self.combo.set_tooltip_text("Fixture Combo")
        box.append(self.combo)

        button = Gtk.Button(label="Fixture Button")
        button.connect("clicked", self._on_clicked)
        box.append(button)

        self.status = Gtk.Label(label="Status: idle", xalign=0)
        box.append(self.status)

    def _on_clicked(self, _button: Gtk.Button) -> None:
        self._clicks += 1
        self.status.set_label(f"Status: clicked {self._clicks}")

    def _on_toggled(self, toggle: Gtk.ToggleButton) -> None:
        active = toggle.get_active()
        # Deterministic readback channel: GTK4's AT-SPI bridge never reports
        # CHECKED for GtkToggleButton, so surface the state as text instead.
        self.status.set_label(f"Toggle: {'on' if active else 'off'}")
        print(
            f"[fixture] toggled active={active} "
            f"can_focus={toggle.get_can_focus()} "
            f"sensitive={toggle.get_sensitive()}",
            flush=True,
        )


class FixtureApp(Gtk.Application):
    def __init__(self) -> None:
        super().__init__(application_id="dev.vulcanstrace.Gtk4Fixture")

    def do_activate(self) -> None:
        win = FixtureWindow(self)
        win.present()


if __name__ == "__main__":
    FixtureApp().run(None)
