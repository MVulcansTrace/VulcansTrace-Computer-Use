"""Normalized role names + platform-specific role maps.

Both Windows (UIAutomation) and Linux (AT-SPI) have their own control
type enums. We normalize them to a single vocabulary so scripts are
portable.

Normalized role names (lowercase, space-separated):
    button, edit, text, combo box, list, list item,
    tab, tab item, tree, tree item, menu, menu item,
    checkbox, radio button, toggle button, slider,
    progress bar, status bar, toolbar, title bar,
    window, dialog, pane, panel, group, image,
    hyperlink, scroll bar, separator, tooltip,
    data grid, data item, header, header item,
    custom, unknown

Usage:
    from ..backends.roles import normalize_win_role, normalize_atspi_role

    role = normalize_win_role(control_type)   # int → "button"
    role = normalize_atspi_role(role_name)    # "push button" → "button"
"""

from __future__ import annotations

# ── Normalized role set ──────────────────────────────────────────────

NORMALIZED_ROLES = frozenset({
    "button", "edit", "text", "combo box", "list", "list item",
    "tab", "tab item", "tree", "tree item", "menu", "menu item",
    "menubar", "popup menu", "checkbox", "radio button", "toggle button",
    "slider", "spin button", "progress bar", "status bar", "toolbar",
    "title bar", "window", "dialog", "pane", "panel", "group",
    "image", "hyperlink", "scroll bar", "separator", "tooltip",
    "data grid", "data item", "header", "header item",
    "table", "table cell", "table row", "calendar",
    "canvas", "password edit", "icon", "unknown",
    # Emitted by the maps below and therefore part of the vocabulary:
    # omitting them made `normalize_role_name` re-map its own output.
    "custom", "document", "split button", "thumb",
})


# ── Windows UIAutomation control type IDs → normalized ──────────────
# https://docs.microsoft.com/en-us/dotnet/api/system.windows.automation.controltype

WIN_ROLE_MAP = {
    # UIA ControlType property IDs (from uiautomation.py)
    50000: "button",
    50001: "calendar",
    50002: "checkbox",
    50003: "combo box",
    50004: "edit",
    50005: "hyperlink",
    50006: "image",
    50007: "list",
    50008: "list item",
    50009: "menu",
    50010: "menubar",
    50011: "menu item",
    50012: "progress bar",
    50013: "radio button",
    50014: "scroll bar",
    50015: "slider",
    50016: "spinner",
    50017: "status bar",
    50018: "tab",
    50019: "tab item",
    50020: "text",
    50021: "toolbar",
    50022: "tooltip",
    50023: "tree",
    50024: "tree item",
    50025: "custom",
    50026: "group",
    50027: "thumb",
    50028: "data grid",
    50029: "data item",
    50030: "document",
    50031: "split button",
    50032: "window",
    50033: "pane",
    50034: "header",
    50035: "header item",
    50036: "table",
    50037: "title bar",
    50038: "separator",
    50039: "semantic zoom",
    50040: "app bar",
}

# Name-based fallback (uiautomation.py exposes .ControlTypeName too)
WIN_NAME_MAP = {
    "buttoncontrol": "button",
    "calendarcontrol": "calendar",
    "checkboxcontrol": "checkbox",
    "comboboxcontrol": "combo box",
    "editcontrol": "edit",
    "hyperlinkcontrol": "hyperlink",
    "imagecontrol": "image",
    "listcontrol": "list",
    "listitemcontrol": "list item",
    "menucontrol": "menu",
    "menubarcontrol": "menubar",
    "menuitemcontrol": "menu item",
    "progressbarcontrol": "progress bar",
    "radiobuttoncontrol": "radio button",
    "scrollbarcontrol": "scroll bar",
    "slidercontrol": "slider",
    "spinnercontrol": "spin button",
    "statusbarcontrol": "status bar",
    "tabcontrol": "tab",
    "tabitemcontrol": "tab item",
    "textcontrol": "text",
    "toolbarcontrol": "toolbar",
    "tooltipcontrol": "tooltip",
    "treecontrol": "tree",
    "treeitemcontrol": "tree item",
    "customcontrol": "custom",
    "groupcontrol": "group",
    "thumbcontrol": "thumb",
    "datagridcontrol": "data grid",
    "dataitemcontrol": "data item",
    "documentcontrol": "document",
    "splitbuttoncontrol": "split button",
    "windowcontrol": "window",
    "panecontrol": "pane",
    "headercontrol": "header",
    "headeritemcontrol": "header item",
    "tablecontrol": "table",
    "titlebarcontrol": "title bar",
    "separatorcontrol": "separator",
}


# ── AT-SPI role names → normalized ──────────────────────────────────
# https://gitlab.gnome.org/GNOME/at-spi2-core/-/blob/main/atspi/atspi-constants.h

ATSPI_ROLE_MAP = {
    "invalid": "unknown",
    "accelerator label": "text",
    "alert": "dialog",
    "animation": "image",
    "arrow": "unknown",
    "calendar": "calendar",
    "canvas": "canvas",
    "check box": "checkbox",
    "check menu item": "menu item",
    "color chooser": "dialog",
    "column header": "header item",
    "combo box": "combo box",
    "date editor": "edit",
    "desktop icon": "icon",
    "desktop frame": "window",
    "dial": "slider",
    "dialog": "dialog",
    "directory pane": "pane",
    "drawing area": "canvas",
    "entry": "edit",
    "file chooser": "dialog",
    "filler": "unknown",
    "focus traversable": "unknown",
    "font chooser": "dialog",
    "frame": "window",
    "glass pane": "pane",
    "html container": "pane",
    "icon": "icon",
    "image": "image",
    "internal frame": "window",
    "label": "text",
    "layered pane": "pane",
    "list": "list",
    "list item": "list item",
    "menu": "menu",
    "menu bar": "menubar",
    "menu item": "menu item",
    "option pane": "pane",
    "page tab": "tab item",
    "page tab list": "tab",
    "panel": "panel",
    "password text": "password edit",
    "popup menu": "popup menu",
    "progress bar": "progress bar",
    "push button": "button",
    # GTK's bridge reports bare "button" (seen on the in-process GTK file
    # chooser); it is not in atspi-constants.h but maps to itself.
    "button": "button",
    "radio button": "radio button",
    "radio menu item": "menu item",
    "root pane": "pane",
    "row header": "header item",
    "scroll bar": "scroll bar",
    "scroll pane": "pane",
    "separator": "separator",
    "slider": "slider",
    "spin button": "spin button",
    "split pane": "pane",
    "status bar": "status bar",
    "table": "table",
    "table cell": "table cell",
    "table column header": "header item",
    "table row header": "header item",
    "tear off menu item": "menu item",
    "terminal": "edit",
    "text": "edit",
    "toggle button": "toggle button",
    "tool bar": "toolbar",
    "tool tip": "tooltip",
    "tree": "tree",
    "tree table": "data grid",
    "unknown": "unknown",
    "viewport": "pane",
    "window": "window",
    "extended": "unknown",
    "font face": "text",
    "heading": "text",
    "page": "pane",
    "section": "group",
    "redundant object": "unknown",
    "form": "group",
    "link": "hyperlink",
    "input method window": "window",
    "table row": "table row",
    "tree item": "tree item",
    "document spreadsheet": "document",
    "document frame": "document",
    "document web": "document",
    "data grid": "data grid",
    "data item": "data item",
    "caption": "text",
    "non-native document": "document",
    "footnote": "text",
    "content deletion": "unknown",
    "content insertion": "unknown",
    "block quote": "group",
    "description list": "list",
    "description term": "list item",
    "description value": "text",
    "group": "group",
    # GTK4's bridge reports "grouping" for plain container widgets
    # (seen on nautilus GTK4: 27 of 148 tree nodes).
    "grouping": "group",
    "header": "header",
    "header item": "header item",
}


# ── Normalization functions ──────────────────────────────────────────

def normalize_win_role(control_type_id: int, fallback_name: str = "") -> str:
    """Map a Windows UIAutomation control type to a normalized role."""
    role = WIN_ROLE_MAP.get(control_type_id, "")
    if role:
        return role
    if fallback_name:
        return WIN_NAME_MAP.get(fallback_name.lower().replace(" ", ""), "unknown")
    return "unknown"


def normalize_atspi_role(role_name: str) -> str:
    """Map an AT-SPI role name to a normalized role."""
    if not role_name:
        return "unknown"
    return ATSPI_ROLE_MAP.get(role_name.lower().strip(), "unknown")


def normalize_role_name(name: str) -> str:
    """Normalize any role name string (used for display)."""
    if not name:
        return "unknown"
    n = name.lower().strip()
    if n in NORMALIZED_ROLES:
        return n
    # Try AT-SPI map
    mapped = ATSPI_ROLE_MAP.get(n)
    if mapped:
        return mapped
    # Try Windows name map
    mapped = WIN_NAME_MAP.get(n.replace(" ", ""))
    if mapped:
        return mapped
    return n


# ── Actionable roles ─────────────────────────────────────────────────

ACTIONABLE_ROLES = frozenset({
    "button", "checkbox", "radio button", "toggle button",
    "combo box", "tab item", "menu item", "hyperlink",
    "list item", "tree item", "data item", "table cell",
    "split button",
})

INPUT_ROLES = frozenset({
    "edit", "text", "password edit",
})

# What `select_row` can actually reach. ROW_SELECTABLE_ROLES is the set the
# AT-SPI row walk recognises as a row; ROW_ADDRESSABLE_ROLES adds the cell
# roles `_row_container` climbs from, because a GTK column view names its
# cells and not its rows. Route advice must be derived from these rather
# than from a second hand-written literal.
ROW_SELECTABLE_ROLES = frozenset({
    "table row", "list item", "data item",
})

ROW_ADDRESSABLE_ROLES = ROW_SELECTABLE_ROLES | frozenset({
    "table cell", "row",
})


def is_actionable(role: str) -> bool:
    return role in ACTIONABLE_ROLES


def is_input(role: str) -> bool:
    return role in INPUT_ROLES
