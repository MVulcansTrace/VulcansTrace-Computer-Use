"""AT-SPI state probes for gtk_xvfb_cell.sh (run with system python3).

Reads deterministic state out of the running GTK4 fixture app so the
qualification cell can assert outcomes without screenshots:

    entry-text     -> text content of the Fixture Entry
    toggle-states  -> "True False" (toggle checked, check checked)
    combo-name     -> current Gtk.DropDown accessible name
    status-label   -> the "Status: ..." label text
"""

from __future__ import annotations

import sys

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi


def _fixture_app():
    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app and "python" in (app.get_name() or ""):
            return app
    return None


def _walk(node, fn, depth=0):
    if depth > 25:
        return
    try:
        fn(node)
    except Exception:
        pass
    for k in range(node.get_child_count()):
        child = node.get_child_at_index(k)
        if child:
            walk_child = child
            _walk(walk_child, fn, depth + 1)


def _collect(predicate):
    app = _fixture_app()
    found = []
    if app is None:
        return found

    def visit(node):
        if predicate(node):
            found.append(node)

    for i in range(app.get_child_count()):
        win = app.get_child_at_index(i)
        if win:
            _walk(win, visit)
    return found


def main() -> None:
    mode = sys.argv[1]

    if mode == "entry-text":
        nodes = _collect(
            lambda n: n.get_role_name() == "text"
            and (n.get_name() or "") == "Fixture Entry"
        )
        if nodes:
            print(Atspi.Text.get_text(nodes[0], 0, Atspi.Text.get_character_count(nodes[0])))

    elif mode == "toggle-states":
        out = {}
        for role, key in (("toggle button", "toggle"), ("check box", "check")):
            nodes = _collect(
                lambda n, r=role: n.get_role_name() == r
                and (n.get_name() or "").startswith("Fixture")
            )
            if nodes:
                out[key] = nodes[0].get_state_set().contains(Atspi.StateType.CHECKED)
        print(out.get("toggle"), out.get("check"))

    elif mode == "combo-name":
        nodes = _collect(lambda n: n.get_role_name() == "combo box")
        if nodes:
            print(nodes[0].get_name())

    elif mode == "status-label":
        nodes = _collect(
            lambda n: (n.get_name() or "").startswith(("Status:", "Toggle:"))
        )
        if nodes:
            print(nodes[0].get_name())

    else:
        sys.exit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
