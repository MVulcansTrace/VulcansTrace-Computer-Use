"""Exact popup-surface association receipts for the Linux backend.

Establishes, from native evidence only, which override-redirect GTK menu
window belongs to which managed parent window — and refuses when the
evidence cannot. PID and WM_CLIENT_LEADER equality are recorded as
provenance but never load-bearing: same-process windows share both.

Live-verified relationship for GNOME Text Editor (GTK4/X11 via XWayland):

* The open menu is a separate override-redirect root child,
  ``_NET_WM_WINDOW_TYPE_MENU``, mapped while open and unmapped after
  dismissal. It carries NO ``WM_TRANSIENT_FOR`` and none of the
  ``_GTK_*`` identity properties that normal windows expose
  (``_GTK_WINDOW_OBJECT_PATH``, ``_GTK_APPLICATION_ID``, ...).
* The exact attribution comes from AT-SPI: while the menu is open, the
  application node (matched by exact ``_NET_WM_PID``) exposes exactly
  one SHOWING ``menu`` accessible, strictly inside exactly one ``frame``
  whose title equals the parent window's ``_NET_WM_NAME``. GTK4 keeps
  popover widgets inside their window's frame — two same-process windows
  with simultaneously open menus yield two showing menus and two
  X-indistinguishable popup surfaces (verified live: 0x400017 and
  0x40002e), which is exactly where PID/leader evidence is blind. Any
  count other than one refuses.
* The frame is keyed to the parent X window by exact title equality
  plus uniqueness of that title among all X windows of the PID. The
  parent's ``_GTK_WINDOW_OBJECT_PATH`` (e.g. ``/org/gnome/TextEditor/
  window/1``) and its trailing window index are recorded as provider
  identity. Popup width/height must equal the menu accessible's
  component extents; GTK4 X11 reports menu extents surface-relative
  (origin 0,0), so the origin is recorded in provenance and only
  compared when nonzero.

The menu's stable native identity path is the chain of child indexes
from the AT-SPI application node down to the menu (role/name labels are
provenance, not identity).

Isolation and boundedness: this module enforces that AT-SPI is used only
inside the supervised a11y worker (``VTCU_ATSPI_WORKER=1``); session
threads must call it through the existing bounded worker API — the
Linux backend method ``associate_popup_receipt`` via
``A11yClient.backend_call``. Enumeration is strictly fail-closed: every
window in the root-tree inventory is probed, every reachable AT-SPI node
is inspected; an unreadable node is a refusal, never a silent skip.
There is no settling or retry — evidence is evaluated exactly as found.

``revalidate_receipt`` re-runs the full association and refuses unless
the fresh receipt re-establishes the same parent identity, the same
popup surface, and the same binding generation. X window ids can be
reused by the X server; a receipt therefore never claims that an XID is
unique history — identity rests on the re-derivable association above,
and ``revalidate_receipt`` is the only accepted freshness proof.
"""

from __future__ import annotations

import itertools
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import _helpers
from ...platform.contracts import InputError

# Menu-family window types an owned popup may carry.
_POPUP_WINDOW_TYPES = {"menu", "popup_menu", "dropdown_menu", "combo"}

_PROVIDER_PATH_RE = re.compile(r"^(?P<path>/.*?)(?:/(?P<index>\d+))?$")
# Identity fields a fresh receipt must repeat to count as the same popup
# surface: the popup/window identity plus its binding context. Shared by
# capture, arm, and dispatch revalidation.
POPUP_IDENTITY_FIELDS = (
    "parent_native_id",
    "parent_title",
    "binding_generation",
    "relationship",
    "state",
    "errors",
    "popup_native_id",
    "parent_pid",
    "provider_object_path",
    "atspi_menu_path",
    "popup_geometry",
)


def receipts_agree(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    """True when the popup surface identity is unchanged between receipts."""
    return all(first.get(key) == second.get(key) for key in POPUP_IDENTITY_FIELDS)




class PopupAssociationError(RuntimeError):
    """Raised when popup association cannot be proven; never guessed."""

    def __init__(self, errors: Sequence[str]):
        self.errors = tuple(errors)
        super().__init__("; ".join(self.errors))


class PopupSelectionRefused(RuntimeError):
    """Hit-test selection refused before any input was dispatched.

    Carries ``outcome="not_applied"`` so the worker supervisor and the
    session classifier both treat it as safe-to-refuse (no replay).
    """

    outcome = "not_applied"


@dataclass(frozen=True)
class PopupAssociationReceipt:
    """Strict receipt binding one popup surface to one parent window.

    ``errors`` is always empty on a returned receipt — refusals raise
    :class:`PopupAssociationError` instead of producing a receipt.
    """

    parent_native_id: str
    popup_native_id: str
    relationship: str
    provenance: Tuple[str, ...]
    state: str
    parent_pid: int
    parent_title: str
    provider_object_path: Optional[str]
    provider_window_index: Optional[int]
    binding_generation: Optional[int]
    atspi_menu_path: Tuple[int, ...]
    atspi_menu_labels: Tuple[str, ...]
    popup_geometry: Tuple[int, int, int, int]
    errors: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "parent_native_id": self.parent_native_id,
            "popup_native_id": self.popup_native_id,
            "relationship": self.relationship,
            "provenance": list(self.provenance),
            "state": self.state,
            "parent_pid": self.parent_pid,
            "parent_title": self.parent_title,
            "provider_object_path": self.provider_object_path,
            "provider_window_index": self.provider_window_index,
            "binding_generation": self.binding_generation,
            "atspi_menu_path": list(self.atspi_menu_path),
            "atspi_menu_labels": list(self.atspi_menu_labels),
            "popup_geometry": list(self.popup_geometry),
            "errors": list(self.errors),
        }


def _normalize_window_id(window_id: Any) -> int:
    text = str(window_id).strip()
    if text.lower().startswith("0x"):
        return int(text, 16)
    if text.isdigit():
        return int(text)
    raise ValueError(f"not an X window id: {window_id!r}")


def _hex_window_id(window_id: int) -> str:
    return f"0x{window_id:x}"


# ── raw native reads (seams tests may stub) ──────────────────────────


def _checked_x11(binary: str, *args: str) -> str:
    """Run an X11 probe and require success; return stdout on rc == 0 only.

    The generic ``_helpers`` wrappers return stdout regardless of exit
    status; a BadWindow (window died mid-probe) must become a refusal,
    not an all-None facts dict that silently drops a candidate.
    """
    result = _helpers._run_timed_subprocess(
        binary,
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:
        raise PopupAssociationError(
            [
                "X11 probe failed: {cmd} rc={rc}: {err}".format(
                    cmd=f"{binary} {' '.join(args)}",
                    rc=result.returncode,
                    err=(result.stderr or "").strip(),
                )
            ]
        )
    return result.stdout


def _xprop_facts(window_id: int) -> Tuple[Dict[str, Any], Tuple[str, ...]]:
    """Read modality/type/ownership/identity properties of one window."""
    facts: Dict[str, Any] = {
        "transient_for": None,
        "window_type": None,
        "pid": None,
        "client_leader": None,
        "name": None,
        "gtk_object_path": None,
    }
    output = _checked_x11(
        "xprop",
        "-id",
        _hex_window_id(window_id),
        "WM_TRANSIENT_FOR",
        "_NET_WM_WINDOW_TYPE",
        "_NET_WM_PID",
        "WM_CLIENT_LEADER",
        "_NET_WM_NAME",
        "_GTK_WINDOW_OBJECT_PATH",
    )
    lines = tuple(output.splitlines())
    for line in lines:
        if line.startswith("WM_TRANSIENT_FOR"):
            match = re.search(r"window id # (0x[0-9a-fA-F]+)", line)
            if match:
                facts["transient_for"] = int(match.group(1), 16)
        elif line.startswith("_NET_WM_WINDOW_TYPE") and "=" in line:
            first = line.split("=", 1)[1].split(",", 1)[0].strip()
            if first.startswith("_NET_WM_WINDOW_TYPE_"):
                facts["window_type"] = first[len("_NET_WM_WINDOW_TYPE_"):].lower()
        elif line.startswith("_NET_WM_PID") and "=" in line:
            digits = re.search(r"=\s*(\d+)", line)
            if digits:
                facts["pid"] = int(digits.group(1))
        elif line.startswith("WM_CLIENT_LEADER"):
            match = re.search(r"window id # (0x[0-9a-fA-F]+)", line)
            if match:
                facts["client_leader"] = int(match.group(1), 16)
        elif line.startswith("_NET_WM_NAME") and "=" in line:
            facts["name"] = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("_GTK_WINDOW_OBJECT_PATH") and "=" in line:
            facts["gtk_object_path"] = line.split("=", 1)[1].strip().strip('"')
    return facts, lines


def _xwininfo_state(window_id: int) -> Tuple[Dict[str, Any], Tuple[str, ...]]:
    """Read override-redirect/map/geometry state of one window."""
    state: Dict[str, Any] = {
        "override_redirect": False,
        "mapped": False,
        "geometry": None,
    }
    output = _checked_x11("xwininfo", "-id", _hex_window_id(window_id))
    lines = tuple(output.splitlines())
    geo: Dict[str, int] = {}
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Override Redirect State:"):
            state["override_redirect"] = stripped.endswith("yes")
        elif stripped.startswith("Map State:"):
            state["mapped"] = stripped.endswith("IsViewable")
        elif stripped.startswith("Absolute upper-left X:"):
            geo["x"] = int(stripped.rsplit(":", 1)[1])
        elif stripped.startswith("Absolute upper-left Y:"):
            geo["y"] = int(stripped.rsplit(":", 1)[1])
        elif stripped.startswith("Width:"):
            geo["width"] = int(stripped.rsplit(":", 1)[1])
        elif stripped.startswith("Height:"):
            geo["height"] = int(stripped.rsplit(":", 1)[1])
    if len(geo) == 4:
        state["geometry"] = (geo["x"], geo["y"], geo["width"], geo["height"])
    return state, lines

_TREE_WINDOW_RE = re.compile(r"^(?P<indent>\s+)(?P<id>0x[0-9a-fA-F]+)\b")
_TREE_CHILDREN_RE = re.compile(r"^(?P<indent>\s+)(?P<count>\d+) child(?:ren)?:\s*$")
_TREE_INDENT_STEP = 3  # xwininfo -tree indents child levels by 3 spaces


def _strict_window_inventory() -> List[int]:
    """Every window id declared by ``xwininfo -root -tree``, verified.

    The generic ``_xwininfo_window_tree`` helper silently drops
    unparseable or zero-filtered rows, so it cannot be the authority
    here. This parser consumes the raw checked output and requires the
    tree to be structurally complete: each ``N children:`` declaration
    must be followed by exactly N direct-child subtrees, and nothing
    may remain afterwards. Any deviation refuses — the inventory is
    only trustworthy when the whole declared tree is accounted for,
    independent of geometry or title.
    """
    output = _checked_x11("xwininfo", "-root", "-tree")

    tokens: List[Tuple[str, int, int]] = []  # (kind, indent, value)
    for line in output.splitlines():
        match = _TREE_WINDOW_RE.match(line)
        if match:
            tokens.append(
                ("win", len(match.group("indent")), int(match.group("id"), 16))
            )
            continue
        match = _TREE_CHILDREN_RE.match(line)
        if match:
            tokens.append(
                ("count", len(match.group("indent")), int(match.group("count")))
            )

    if not tokens or tokens[0][0] != "count":
        raise PopupAssociationError(
            ["candidate enumeration incomplete: root child declaration missing; refusing"]
        )

    seen: List[int] = []

    def parse_children(pos: int, count: int, indent: int) -> int:
        for _ in range(count):
            if pos >= len(tokens):
                raise PopupAssociationError(
                    ["candidate enumeration incomplete: tree truncated; refusing"]
                )
            kind, tok_indent, value = tokens[pos]
            if kind != "win" or tok_indent != indent:
                raise PopupAssociationError(
                    ["candidate enumeration incomplete: tree structure mismatch; refusing"]
                )
            if value in seen:
                raise PopupAssociationError(
                    [f"candidate enumeration incomplete: duplicate window 0x{value:x}; refusing"]
                )
            seen.append(value)
            pos += 1
            if (
                pos < len(tokens)
                and tokens[pos][0] == "count"
                and tokens[pos][1] == indent + _TREE_INDENT_STEP
            ):
                child_count = tokens[pos][2]
                pos = parse_children(pos + 1, child_count, indent + _TREE_INDENT_STEP)
        return pos

    root_children = tokens[0][2]
    end = parse_children(1, root_children, tokens[0][1])
    if end != len(tokens):
        raise PopupAssociationError(
            ["candidate enumeration incomplete: unaccounted tree rows; refusing"]
        )
    return seen


def _pid_window_ids(pid: int) -> List[int]:
    """X window ids xdotool attributes to one PID; strict on failure."""
    output = _checked_x11("xdotool", "search", "--pid", str(pid))
    ids = []
    for token in output.split():
        try:
            ids.append(int(token, 16) if token.lower().startswith("0x") else int(token))
        except ValueError:
            raise PopupAssociationError(
                [f"xdotool returned unparsable window id {token!r}; refusing"]
            ) from None
    return ids


# ── AT-SPI frame/menu attribution (seam tests may stub) ──────────────


def _atspi_showing_menus(
    pid: int,
) -> List[Tuple[str, Tuple[int, ...], Tuple[str, ...], Tuple[int, int, int, int]]]:
    """Every SHOWING menu accessible of the one application for ``pid``.

    Returns ``(frame_title, index_path, labels, extents)`` per SHOWING
    menu. ``index_path`` is the stable chain of child indexes from the
    application node down to the menu; ``labels`` are role=name strings
    for provenance only. Enumeration is strict: an unreadable
    application, frame, state, or child raises instead of being skipped,
    so the returned list is complete and uniqueness claims are sound.
    ``extents`` is the component's (x, y, w, h); GTK4 X11 reports menu
    extents surface-relative (origin 0,0).
    """
    _helpers._load_atspi_in_worker()
    Atspi = _helpers.Atspi
    desktop = Atspi.get_desktop(0)

    apps = []
    for index in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(index)
        if app.get_process_id() == pid:
            apps.append(app)
    if len(apps) != 1:
        raise PopupAssociationError(
            [f"AT-SPI: expected exactly one application for pid {pid}, found {len(apps)}"]
        )
    app = apps[0]

    def walk(
        node: Any,
        index_path: Tuple[int, ...],
        labels: Tuple[str, ...],
        frame_title: str,
        out: List,
    ) -> None:
        role = node.get_role_name()
        name = (node.get_name() or "").strip()
        entry = f"{role}={name}"
        if role == "frame":
            frame_title = name
        showing = node.get_state_set().contains(Atspi.StateType.SHOWING)
        if role == "menu" and showing and frame_title:
            component = node.get_component()
            raw = component.get_extents(Atspi.CoordType.SCREEN)
            extents = (raw.x, raw.y, raw.width, raw.height)
            out.append((frame_title, index_path, labels + (entry,), extents))
        for child_index in range(node.get_child_count()):
            walk(
                node.get_child_at_index(child_index),
                index_path + (child_index,),
                labels + (entry,),
                frame_title,
                out,
            )

    menus: List[Tuple[str, Tuple[int, ...], Tuple[str, ...], Tuple[int, int, int, int]]] = []
    for frame_index in range(app.get_child_count()):
        walk(
            app.get_child_at_index(frame_index),
            (frame_index,),
            (f"{app.get_role_name()}={app.get_name() or ''}",),
            "",
            menus,
        )
    return menus


# ── association ──────────────────────────────────────────────────────


def _mapped_popup_candidates(
    parent_pid: int,
) -> Tuple[List[Tuple[int, Dict[str, Any], Dict[str, Any]]], List[str]]:
    """Mapped override-redirect menu-family windows of one PID.

    Strict: every window in the root-tree inventory is probed and every
    probe must succeed, so the candidate list is complete and
    exclusivity claims are sound. Failures raise
    :class:`PopupAssociationError`.
    """
    provenance: List[str] = []
    candidates: List[Tuple[int, Dict[str, Any], Dict[str, Any]]] = []
    inventory = _strict_window_inventory()
    if not inventory:
        raise PopupAssociationError(
            ["candidate enumeration incomplete: root tree declared no windows; refusing"]
        )
    for window_id in sorted(inventory):
        facts, fact_lines = _xprop_facts(window_id)
        if facts["pid"] != parent_pid or facts["window_type"] not in _POPUP_WINDOW_TYPES:
            continue
        provenance.extend(f"candidate {_hex_window_id(window_id)} {line}" for line in fact_lines)
        state, state_lines = _xwininfo_state(window_id)
        provenance.extend(f"candidate {_hex_window_id(window_id)} {line}" for line in state_lines)
        if not state["mapped"] or not state["override_redirect"]:
            continue
        candidates.append((window_id, facts, state))
    return candidates, provenance


def _unique_frame_window_id(
    parent_window_id: int,
    parent_title: str,
    parent_pid: int,
    excluded: Sequence[int],
) -> Optional[str]:
    """Refusal text when the parent title is not unique among the PID's X
    windows, else None. The frame↔X-id key is the title, so a duplicate
    title makes the frame mapping ambiguous and must refuse."""
    seen_other = set()
    for window_id in _pid_window_ids(parent_pid):
        if window_id == parent_window_id or window_id in excluded or window_id in seen_other:
            continue
        facts, _ = _xprop_facts(window_id)
        if facts["name"] == parent_title:
            seen_other.add(window_id)
    if seen_other:
        return (
            "parent title {title!r} is not unique among pid {pid} X windows "
            "({others}); AT-SPI frame cannot be keyed to one X window"
        ).format(title=parent_title, pid=parent_pid, others=", ".join(_hex_window_id(w) for w in sorted(seen_other)))
    return None


def associate_popup(
    parent_window_id: Any,
    *,
    binding_generation: Optional[int] = None,
) -> PopupAssociationReceipt:
    """Prove which popup surface belongs to ``parent_window_id``.

    Returns a :class:`PopupAssociationReceipt` whose provenance carries
    the raw native evidence, or raises :class:`PopupAssociationError`
    with explicit refusal reasons. Call after the popup (menu) is open;
    never invents a parent association from PID, client leader, timing,
    or geometry alone. There is no retry or settling: the X11 and
    AT-SPI state is evaluated exactly as found. ``binding_generation``
    (the session's backend binding generation) is recorded in the
    receipt and must be re-supplied unchanged to
    :func:`revalidate_receipt`.
    """
    try:
        return _associate_popup(parent_window_id, binding_generation)
    except PopupAssociationError:
        raise
    except Exception as exc:
        raise PopupAssociationError([f"association failed, refusing: {exc}"]) from exc


def _associate_popup(
    parent_window_id: Any,
    binding_generation: Optional[int],
) -> PopupAssociationReceipt:
    provenance: List[str] = []
    parent_id = _normalize_window_id(parent_window_id)
    parent_hex = _hex_window_id(parent_id)
    provenance.append(f"parent={parent_hex}")
    provenance.append(f"binding generation = {binding_generation!r}")

    parent_facts, parent_lines = _xprop_facts(parent_id)
    provenance.extend(f"parent {line}" for line in parent_lines)
    parent_pid = parent_facts["pid"]
    parent_title = parent_facts["name"] or ""
    if parent_pid is None or not parent_title:
        raise PopupAssociationError(
            [f"parent {parent_hex} lacks _NET_WM_PID/_NET_WM_NAME; refusing"]
        )
    provider_object_path = parent_facts["gtk_object_path"]
    provider_window_index: Optional[int] = None
    if provider_object_path:
        provenance.append(f"parent provider id _GTK_WINDOW_OBJECT_PATH={provider_object_path}")
        match = _PROVIDER_PATH_RE.match(provider_object_path)
        if match and match.group("index") is not None:
            provider_window_index = int(match.group("index"))
            provenance.append(f"parent provider window index = {provider_window_index}")

    parent_state, parent_state_lines = _xwininfo_state(parent_id)
    provenance.extend(f"parent {line}" for line in parent_state_lines)
    if not parent_state["mapped"] or parent_state["override_redirect"]:
        raise PopupAssociationError(
            [f"parent {parent_hex} not a mapped managed window; refusing"]
        )

    candidates, candidate_lines = _mapped_popup_candidates(parent_pid)
    provenance.extend(candidate_lines)
    if len(candidates) > 1:
        raise PopupAssociationError(
            [
                "ambiguous: {n} mapped override-redirect popup windows of pid {pid} "
                "({ids}) are X-indistinguishable; refusing attribution".format(
                    n=len(candidates),
                    pid=parent_pid,
                    ids=", ".join(_hex_window_id(c[0]) for c in candidates),
                )
            ]
        )
    if not candidates:
        raise PopupAssociationError(
            [
                f"unmapped: no mapped override-redirect menu-family popup of pid "
                f"{parent_pid} exists; refusing"
            ]
        )

    popup_id, popup_facts, popup_state = candidates[0]
    popup_hex = _hex_window_id(popup_id)

    # Preferred stronger relationship when the toolkit does set it.
    if popup_facts["transient_for"] is not None:
        if popup_facts["transient_for"] != parent_id:
            raise PopupAssociationError(
                [
                    f"refusing: popup {popup_hex} WM_TRANSIENT_FOR points at "
                    f"{_hex_window_id(popup_facts['transient_for'])}, not parent {parent_hex}"
                ]
            )
        relationship = "WM_TRANSIENT_FOR"
        provenance.append(f"relationship proven by WM_TRANSIENT_FOR={parent_hex}")
    else:
        relationship = "gtk4_popover_of_frame"
        provenance.append(
            f"popup {popup_hex} carries no WM_TRANSIENT_FOR (expected for GTK4 popovers)"
        )
    if popup_facts["gtk_object_path"]:
        provenance.append(f"popup provider id _GTK_WINDOW_OBJECT_PATH={popup_facts['gtk_object_path']}")
    else:
        provenance.append(
            f"popup {popup_hex} carries no _GTK_* identity properties (GTK4 temp surface)"
        )
    if (
        popup_facts["client_leader"] is not None
        and parent_facts["client_leader"] is not None
        and popup_facts["client_leader"] != parent_facts["client_leader"]
    ):
        raise PopupAssociationError(
            [
                f"refusing: popup {popup_hex} client leader "
                f"{_hex_window_id(popup_facts['client_leader'])} differs from parent leader "
                f"{_hex_window_id(parent_facts['client_leader'])}"
            ]
        )
    if popup_facts["client_leader"] is not None:
        provenance.append(
            f"same-process check: popup and parent share WM_CLIENT_LEADER "
            f"{_hex_window_id(popup_facts['client_leader'])} (not load-bearing)"
        )
    if popup_facts["pid"] != parent_pid:  # defensive; candidates are PID-filtered
        raise PopupAssociationError([f"refusing: popup {popup_hex} pid differs from parent"])

    # AT-SPI attribution: exactly one open menu in the whole application,
    # inside exactly one frame, titled exactly like the parent.
    menus = _atspi_showing_menus(parent_pid)
    if len(menus) != 1:
        raise PopupAssociationError(
            [
                "refusing: expected exactly one open menu across the pid {pid} "
                "application, found {n}{detail}".format(
                    pid=parent_pid,
                    n=len(menus),
                    detail=(
                        ": " + "; ".join(f"{m[0]}: {m[2][-1]}" for m in menus) if menus else ""
                    ),
                )
            ]
        )
    frame_title, menu_index_path, menu_labels, extents = menus[0]
    if frame_title != parent_title:
        raise PopupAssociationError(
            [
                "refusing: open menu's frame {frame!r} does not match parent title "
                "{title!r}".format(frame=frame_title, title=parent_title)
            ]
        )
    provenance.append(
        "AT-SPI identity path (child indexes) = {path}; labels: {labels} (frame={frame!r})".format(
            path=list(menu_index_path), labels=" > ".join(menu_labels), frame=frame_title
        )
    )

    collision_error = _unique_frame_window_id(
        parent_id, parent_title, parent_pid, excluded=(popup_id,)
    )
    if collision_error:
        raise PopupAssociationError([collision_error])
    provenance.append(
        f"frame key: title {parent_title!r} unique among pid {parent_pid} X windows"
    )

    popup_geometry = popup_state["geometry"]
    if popup_geometry is None:
        raise PopupAssociationError([f"refusing: popup {popup_hex} geometry unreadable"])
    if extents[2] != popup_geometry[2] or extents[3] != popup_geometry[3]:
        raise PopupAssociationError(
            [
                "stale/refusing: menu accessible extents {e} do not match popup "
                "{popup} geometry {g}".format(e=extents, popup=popup_hex, g=popup_geometry)
            ]
        )
    if extents[0] == 0 and extents[1] == 0:
        provenance.append(
            "extent corroboration: menu accessible size "
            f"{extents[2]}x{extents[3]} equals popup size (AT-SPI origin surface-relative 0,0)"
        )
    else:
        if extents[:2] != popup_geometry[:2]:
            raise PopupAssociationError(
                [
                    f"stale/refusing: menu accessible origin {extents[:2]} does not match "
                    f"popup {popup_hex} origin {popup_geometry[:2]}"
                ]
            )
        provenance.append(
            f"extent corroboration: menu accessible {extents} equals popup geometry"
        )
    provenance.append(f"popup state: mapped, geometry {popup_geometry}")
    provenance.append(
        "XID reuse caveat: native ids are server-recyclable; identity rests on the "
        "re-derivable association in this receipt, re-established by revalidate_receipt"
    )

    return PopupAssociationReceipt(
        parent_native_id=parent_hex,
        popup_native_id=popup_hex,
        relationship=relationship,
        provenance=tuple(provenance),
        state="mapped",
        parent_pid=parent_pid,
        parent_title=parent_title,
        provider_object_path=provider_object_path,
        provider_window_index=provider_window_index,
        binding_generation=binding_generation,
        atspi_menu_path=menu_index_path,
        atspi_menu_labels=menu_labels,
        popup_geometry=popup_geometry,
        errors=(),
    )


def revalidate_receipt(
    receipt: PopupAssociationReceipt,
    *,
    binding_generation: Optional[int] = None,
) -> PopupAssociationReceipt:
    """Re-run the full association and require the same parent and popup.

    The fresh receipt must re-establish parent identity (PID, title,
    provider path), popup PID, single-popup uniqueness, AT-SPI identity
    path, and the same popup surface id, under the same binding
    generation. Any observable drift refuses. One honest limit: the X
    server may recycle a window id with fully identical observable
    identity — that case cannot be distinguished and is not claimed to
    be. A receipt's identity is the re-derivable association itself
    (re-derived fresh on every revalidate), never XID uniqueness.
    """
    if (
        binding_generation is not None
        and receipt.binding_generation is not None
        and binding_generation != receipt.binding_generation
    ):
        raise PopupAssociationError(
            [
                f"stale: binding generation now {binding_generation}, receipt was issued "
                f"for {receipt.binding_generation}; refusing"
            ]
        )
    fresh = associate_popup(
        receipt.parent_native_id, binding_generation=receipt.binding_generation
    )
    problems: List[str] = []
    if fresh.popup_native_id != receipt.popup_native_id:
        problems.append(
            "stale: association now resolves to popup {new}, receipt named {old}; "
            "refusing possible recycled surface".format(
                new=fresh.popup_native_id, old=receipt.popup_native_id
            )
        )
    if fresh.parent_pid != receipt.parent_pid:
        problems.append(
            f"stale: parent pid now {fresh.parent_pid}, receipt recorded {receipt.parent_pid}"
        )
    if fresh.parent_title != receipt.parent_title:
        problems.append(
            f"stale: parent title now {fresh.parent_title!r}, receipt recorded "
            f"{receipt.parent_title!r}"
        )
    if fresh.provider_object_path != receipt.provider_object_path:
        problems.append(
            "stale: parent provider path now {new!r}, receipt recorded {old!r}".format(
                new=fresh.provider_object_path, old=receipt.provider_object_path
            )
        )
    if fresh.atspi_menu_path != receipt.atspi_menu_path:
        problems.append(
            f"stale: AT-SPI identity path now {list(fresh.atspi_menu_path)}, receipt "
            f"recorded {list(receipt.atspi_menu_path)}"
        )
    if fresh.popup_geometry != receipt.popup_geometry:
        problems.append(
            f"stale: popup geometry moved {fresh.popup_geometry} != {receipt.popup_geometry}"
        )
    if problems:
        raise PopupAssociationError(problems)
    provenance = list(fresh.provenance)
    provenance.append(
        f"revalidated: re-association re-established parent {receipt.parent_native_id} "
        f"and popup {receipt.popup_native_id} with unchanged identity and geometry"
    )
    return PopupAssociationReceipt(
        parent_native_id=fresh.parent_native_id,
        popup_native_id=fresh.popup_native_id,
        relationship=fresh.relationship,
        provenance=tuple(provenance),
        state="mapped",
        parent_pid=fresh.parent_pid,
        parent_title=fresh.parent_title,
        provider_object_path=fresh.provider_object_path,
        provider_window_index=fresh.provider_window_index,
        binding_generation=fresh.binding_generation,
        atspi_menu_path=fresh.atspi_menu_path,
        atspi_menu_labels=fresh.atspi_menu_labels,
        popup_geometry=fresh.popup_geometry,
        errors=(),
    )


# ── native lifetime watch support (read-only X11 via ctypes) ──────────

import ctypes
from ctypes import (
    CFUNCTYPE,
    POINTER,
    Structure,
    byref,
    c_bool,
    c_char_p,
    c_int,
    c_uint,
    c_ulong,
    c_ubyte,
    c_void_p,
)

_STRUCTURE_NOTIFY_MASK = 1 << 17

# Core event types that mean "this surface's native lifetime changed".
_EVENT_DESTROY = 17
_EVENT_UNMAP = 18
_EVENT_MAP = 19
_EVENT_REPARENT = 21
_EVENT_CONFIGURE = 22
_EVENT_CIRCULATE = 26
_LIFETIME_EVENTS = frozenset(
    {
        _EVENT_DESTROY,
        _EVENT_UNMAP,
        _EVENT_MAP,
        _EVENT_REPARENT,
        _EVENT_CONFIGURE,
        _EVENT_CIRCULATE,
    }
)
_EVENT_NAMES = {
    _EVENT_DESTROY: "destroy",
    _EVENT_UNMAP: "unmap",
    _EVENT_MAP: "map",
    _EVENT_REPARENT: "reparent",
    _EVENT_CONFIGURE: "configure",
    _EVENT_CIRCULATE: "circulate",
}


class _XErrorEvent(Structure):
    """Fields the error handler needs (prefix-accurate for LP64)."""

    _fields_ = [
        ("type", c_int),
        ("display", c_void_p),
        ("resourceid", c_ulong),
        ("serial", c_ulong),
        ("error_code", c_ubyte),
        ("request_code", c_ubyte),
        ("minor_code", c_ubyte),
    ]


class _XAnyEvent(Structure):
    """Prefix shared by every core X event."""

    _fields_ = [
        ("type", c_int),
        ("serial", c_ulong),
        ("send_event", c_int),
        ("display", c_void_p),
        ("window", c_ulong),
    ]


class _XWindowAttributes(Structure):
    _fields_ = [
        ("x", c_int),
        ("y", c_int),
        ("width", c_int),
        ("height", c_int),
        ("border_width", c_int),
        ("depth", c_int),
        ("visual", c_void_p),
        ("root", c_ulong),
        ("class_", c_int),
        ("bit_gravity", c_int),
        ("win_gravity", c_int),
        ("backing_store", c_int),
        ("backing_planes", c_ulong),
        ("backing_pixel", c_ulong),
        ("save_under", c_int),
        ("colormap", c_ulong),
        ("map_installed", c_int),
        ("map_state", c_int),
        ("all_event_masks", c_ulong),
        ("your_event_mask", c_ulong),
        ("do_not_propagate_mask", c_ulong),
        ("override_redirect", c_int),
        ("screen", c_void_p),
    ]


class _XEventBuffer(c_ubyte * 192):
    """``sizeof(XEvent)`` on LP64; every event struct prefixes it."""


_XErrorHandler = CFUNCTYPE(c_int, c_void_p, POINTER(_XErrorEvent))



# ── popup selection: native watch + WINDOW-coordinate item mapping ────

_MAX_HIT_NODES = 512


class _PopupWatch:
    """Worker-owned read-only X lifetime watch for one armed popup surface.

    A private display connection selects StructureNotifyMask on the popup
    XID; nothing is ever injected through it. Events queue in the socket
    buffer until :meth:`drain` is called, so an unmap/remap that happens
    between RPCs is observed at dispatch time even though the worker is
    single-threaded.
    """

    def __init__(self) -> None:
        self.x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
        self.x11.XInitThreads.argtypes = []
        self.x11.XInitThreads.restype = c_int
        self.x11.XInitThreads()
        self.x11.XSetErrorHandler.argtypes = [_XErrorHandler]
        self.x11.XSetErrorHandler.restype = _XErrorHandler
        self.x11.XOpenDisplay.argtypes = [c_char_p]
        self.x11.XOpenDisplay.restype = c_void_p
        self.x11.XCloseDisplay.argtypes = [c_void_p]
        self.x11.XCloseDisplay.restype = c_int
        self.x11.XDefaultRootWindow.argtypes = [c_void_p]
        self.x11.XDefaultRootWindow.restype = c_ulong
        self.x11.XGetWindowAttributes.argtypes = [c_void_p, c_ulong, POINTER(_XWindowAttributes)]
        self.x11.XGetWindowAttributes.restype = c_int
        self.x11.XSelectInput.argtypes = [c_void_p, c_ulong, c_ulong]
        self.x11.XSelectInput.restype = c_int
        self.x11.XSync.argtypes = [c_void_p, c_int]
        self.x11.XSync.restype = c_int
        self.x11.XNextEvent.argtypes = [c_void_p, c_void_p]
        self.x11.XNextEvent.restype = c_int
        self.x11.XPending.argtypes = [c_void_p]
        self.x11.XPending.restype = c_int
        self.dpy = self.x11.XOpenDisplay(None)
        if not self.dpy:
            raise PopupSelectionRefused(
                "XOpenDisplay failed in the a11y worker; popup selection "
                "requires an X11 display"
            )

    def attributes(self, wid: int):
        attrs = _XWindowAttributes()
        errors = []
        self.trap(errors)
        try:
            found = self.x11.XGetWindowAttributes(self.dpy, wid, byref(attrs))
        finally:
            self.untrap()
        return attrs if found and not errors else None

    def arm(self, wid: int) -> None:
        errors = []
        self.trap(errors)
        try:
            accepted = self.x11.XSelectInput(self.dpy, wid, _STRUCTURE_NOTIFY_MASK)
        finally:
            self.untrap()
        if not accepted or errors:
            raise PopupSelectionRefused(
                f"cannot watch popup {wid:#x}: native event subscription failed: {errors}"
            )

    def trap(self, sink: List[Dict[str, int]]) -> None:
        def record(display, event):
            if display == self.dpy:
                sink.append({
                    "code": int(event.contents.error_code),
                    "resourceid": int(event.contents.resourceid),
                })
                return 0
            if self._previous_handler:
                return self._previous_handler(display, event)
            return 0

        self._handler = _XErrorHandler(record)
        self._previous_handler = self.x11.XSetErrorHandler(self._handler)

    def untrap(self) -> None:
        self.x11.XSync(self.dpy, False)
        self.x11.XSetErrorHandler(self._previous_handler)
        self._handler = None

    def drain_lifetime_events(self) -> List[str]:
        """Names of lifetime events queued since arm (or the last drain)."""
        self.x11.XSync(self.dpy, False)
        names: List[str] = []
        while self.x11.XPending(self.dpy) > 0:
            buffer = _XEventBuffer()
            if self.x11.XNextEvent(self.dpy, buffer) != 0:
                break
            event = _XAnyEvent.from_buffer(buffer)
            if event.type in _LIFETIME_EVENTS:
                names.append(_EVENT_NAMES[event.type])
        return names

    def release(self, wid: int) -> None:
        """Best-effort selection teardown; the window may already be gone."""
        try:
            errors: List[Dict[str, int]] = []
            self.trap(errors)
            try:
                self.x11.XSelectInput(self.dpy, wid, 0)
                self.x11.XSync(self.dpy, False)
            finally:
                self.untrap()
        except Exception:  # pragma: no cover — ctypes calls do not raise
            pass

    def close(self) -> None:
        if getattr(self, "dpy", None):
            self.x11.XCloseDisplay(self.dpy)
            self.dpy = None


def _extents_in(node, coord_type) -> Optional[Tuple[int, int, int, int]]:
    """Component extents in ``coord_type``, or None when unreadable."""
    try:
        component = node.get_component()
    except Exception:  # noqa: BLE001 — provider failure = no extent
        return None
    if component is None:
        return None
    try:
        raw = component.get_extents(coord_type)
    except Exception:  # noqa: BLE001 — provider failure = no extent
        return None
    if raw is None:
        return None
    return (int(raw.x), int(raw.y), int(raw.width), int(raw.height))


def _contains(extents: Tuple[int, int, int, int], x: int, y: int) -> bool:
    ex, ey, ew, eh = extents
    return ex <= x < ex + ew and ey <= y < ey + eh




def _app_node_for_pid(pid: int):
    """The one AT-SPI application for ``pid`` (association's own route)."""
    _helpers._load_atspi_in_worker()
    Atspi = _helpers.Atspi
    desktop = Atspi.get_desktop(0)
    apps = []
    for index in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(index)
        if app is not None and app.get_process_id() == pid:
            apps.append(app)
    if len(apps) != 1:
        raise PopupSelectionRefused(
            f"AT-SPI: expected exactly one application for pid {pid}, "
            f"found {len(apps)}"
        )
    return apps[0]


def _node_at_index_path(app, path: Tuple[int, ...]):
    """Descend the application tree by the receipt's child-index path."""
    node = app
    for depth, index in enumerate(path):
        try:
            node = node.get_child_at_index(index)
        except Exception as exc:  # noqa: BLE001 — provider failure = refusal
            raise PopupSelectionRefused(
                f"AT-SPI: provider failed descending menu path at depth "
                f"{depth}: {exc}"
            ) from exc
        if node is None:
            raise PopupSelectionRefused(
                "AT-SPI: menu identity path no longer resolves; popup "
                "menu structure changed since the receipt"
            )
    return node


def _resolve_popup_item(receipt: PopupAssociationReceipt, x: int, y: int):
    """Resolve exactly one visible native menu item in shared WINDOW space."""
    if any(isinstance(value, bool) or not isinstance(value, int) for value in (x, y)):
        raise PopupSelectionRefused("popup-local coordinates must be integers")
    _, _, width, height = receipt.popup_geometry
    if not (0 <= x < width and 0 <= y < height):
        raise PopupSelectionRefused("popup-local point lies outside the captured image")
    app = _app_node_for_pid(receipt.parent_pid)
    menu = _node_at_index_path(app, receipt.atspi_menu_path)
    Atspi = _helpers.Atspi
    menu_bounds = _extents_in(menu, Atspi.CoordType.WINDOW)
    if menu_bounds is None or menu_bounds[2:] != (width, height):
        raise PopupSelectionRefused("menu WINDOW bounds do not match the captured popup")
    window_x, window_y = menu_bounds[0] + x, menu_bounds[1] + y
    candidates = []
    stack = [(menu, ())]
    seen = 0
    while stack:
        if seen >= _MAX_HIT_NODES:
            raise PopupSelectionRefused("menu traversal limit reached; selection is incomplete")
        node, path = stack.pop()
        seen += 1
        if node is None:
            raise PopupSelectionRefused("native popup subtree contains an unreadable child")
        role = node.get_role_name()
        if role == "menu item":
            state = node.get_state_set()
            if state.contains(Atspi.StateType.SHOWING):
                bounds = _extents_in(node, Atspi.CoordType.WINDOW)
                if bounds is None or bounds[2] <= 0 or bounds[3] <= 0:
                    raise PopupSelectionRefused("visible menu-item bounds are unavailable")
                if _contains(bounds, window_x, window_y):
                    candidates.append((node, path, bounds))
        child_count = node.get_child_count()
        if child_count < 0 or seen + len(stack) + child_count > _MAX_HIT_NODES:
            raise PopupSelectionRefused("menu traversal limit reached; selection is incomplete")
        for index in range(child_count):
            child = node.get_child_at_index(index)
            if child is None or child.get_parent() != node:
                raise PopupSelectionRefused("native popup child ancestry is inconsistent")
            stack.append((child, path + (index,)))
    if len(candidates) != 1:
        raise PopupSelectionRefused(
            f"visual point requires exactly one native menu item; found {len(candidates)}"
        )
    node, path, bounds = candidates[0]
    state = node.get_state_set()
    if not state.contains(Atspi.StateType.SHOWING) or not _helpers._is_accessible_enabled(node):
        raise PopupSelectionRefused("selected menu item is hidden or disabled")
    actions = [node.get_action_name(i) for i in range(node.get_n_actions())]
    if actions.count("click") != 1:
        raise PopupSelectionRefused("selected menu item has no unique native click action")
    if _node_at_index_path(menu, path) != node:
        raise PopupSelectionRefused("selected native menu-item identity changed")
    result = {
        "method": "atspi_window_coord_hit_test",
        "popup_native_id": receipt.popup_native_id,
        "parent_native_id": receipt.parent_native_id,
        "binding_generation": receipt.binding_generation,
        "popup_geometry": list(receipt.popup_geometry),
        "point_popup_local": [x, y],
        "point_window": [window_x, window_y],
        "menu_window_origin": list(menu_bounds[:2]),
        "item": {
            "path_from_menu": list(path),
            "role": "menu item",
            "name": node.get_name() or "",
            "extents_window": list(bounds),
            "action": "click",
        },
        "clicked": False,
    }
    return node, actions.index("click"), result


def hit_test_popup_item(
    parent_window_id: Any, *, x: int, y: int, binding_generation: Optional[int] = None,
) -> Dict[str, Any]:
    """Read-only visual-point mapping; only an armed dispatch may invoke it."""
    receipt = _associate_popup(parent_window_id, binding_generation)
    return _resolve_popup_item(receipt, x, y)[2]


# ── worker-owned one-slot selection watch (arm / dispatch / close) ────

_WATCH_TOKEN_COUNTER = itertools.count(1)
# One slot per worker process: a newer arm replaces an older watch. Worker
# restart clears the module state, so a stale Main-side proxy refuses.
_POPUP_SELECTION_WATCH: Optional[Dict[str, Any]] = None


def _release_watch_slot() -> bool:
    """Release the one-slot watch if present; True when a slot existed."""
    global _POPUP_SELECTION_WATCH
    slot = _POPUP_SELECTION_WATCH
    _POPUP_SELECTION_WATCH = None
    if slot is None:
        return False
    try:
        slot["watch"].release(slot["popup_wid"])
    finally:
        slot["watch"].close()
    return True


def arm_popup_watch(
    parent_window_id: Any,
    receipt: Dict[str, Any],
    frame_sha256: str,
) -> Dict[str, Any]:
    """Arm the worker-owned one-slot selection watch (arm RPC engine).

    Bracketed per the slice contract: the read-only X lifetime watcher is
    armed FIRST, then the full association is re-derived and compared
    against ``receipt`` (identity drift refuses), then a fresh XShm read
    must hash to ``frame_sha256``, then the watcher is drained — any
    lifetime event during the bracket refuses, so a same-XID remap while
    verifying cannot pass a snapshot equality check. The watch stays
    armed in the worker until the dispatch or close RPC releases it.
    """
    global _POPUP_SELECTION_WATCH
    if not isinstance(receipt, dict):
        raise PopupSelectionRefused("popup capture receipt must be a dict")
    popup_native_id = receipt.get("popup_native_id")
    if not popup_native_id or receipt.get("state") != "mapped":
        raise PopupSelectionRefused(
            "capture receipt lacks a mapped popup surface; refusing to arm"
        )
    if not frame_sha256:
        raise PopupSelectionRefused("arming requires the capture's frame_sha256")
    wid = int(str(popup_native_id), 16)

    # One slot: a replaced watch is released before the new one is armed.
    _release_watch_slot()

    from ...vision.contracts import hash_frame
    from ...vision.xshm_capture import capture_window_x11_fast

    watch = _PopupWatch()
    try:
        watch.arm(wid)
        try:
            fresh = _associate_popup(
                parent_window_id,
                receipt.get("binding_generation"),
            )
        except PopupAssociationError as exc:
            raise PopupSelectionRefused(
                f"association refused while arming: {exc}"
            ) from exc
        if not receipts_agree(receipt, fresh.to_dict()):
            raise PopupSelectionRefused(
                "popup identity drifted since the image: fresh association "
                f"disagrees with the capture receipt (popup now "
                f"{fresh.popup_native_id})"
            )
        frame = capture_window_x11_fast(wid)
        height, width = int(frame.shape[0]), int(frame.shape[1])
        if (width, height) != (fresh.popup_geometry[2], fresh.popup_geometry[3]):
            raise PopupSelectionRefused(
                f"fresh popup frame is {width}x{height}, receipt recorded "
                f"{fresh.popup_geometry[2]}x{fresh.popup_geometry[3]}"
            )
        if hash_frame(frame) != frame_sha256:
            raise PopupSelectionRefused(
                "popup pixels changed since the captured image "
                f"(expected sha256 {frame_sha256}); refusing to arm from "
                "stale pixels"
            )
        attrs = watch.attributes(wid)
        if attrs is None or attrs.map_state != 2:  # IsViewable
            raise PopupSelectionRefused(
                f"popup {wid:#x} is not viewable after arming; refusing"
            )
        events = watch.drain_lifetime_events()
        if events:
            raise PopupSelectionRefused(
                "popup lifetime changed while arming (native events: "
                f"{', '.join(events)}); refusing — the image is stale"
            )
        token = f"popup-watch-{os.getpid()}-{next(_WATCH_TOKEN_COUNTER)}"
        _POPUP_SELECTION_WATCH = {
            "watch": watch,
            "token": token,
            "popup_wid": wid,
            "receipt": dict(receipt),
            "frame_sha256": str(frame_sha256),
            "armed_at": time.time(),
        }
        return {
            "token": token,
            "popup_native_id": fresh.popup_native_id,
            "parent_native_id": fresh.parent_native_id,
            "popup_geometry": list(fresh.popup_geometry),
            "worker_pid": os.getpid(),
        }
    except Exception:
        try:
            watch.release(wid)
        finally:
            watch.close()
        raise


def dispatch_popup_selection(
    parent_window_id: Any,
    *,
    x: int,
    y: int,
    token: str,
) -> Dict[str, Any]:
    """Consume the armed watch and click the verified item (dispatch RPC).

    Immediately before the exact accessible's action the worker checks,
    in one place: the lifetime watch (same-XID unmap/remap since arm
    refuses), the full association (identity equality), the frame hash
    (pixel equality), and the unique WINDOW-bounds mapping — then
    dispatches the click-family action. Single-use: the slot is consumed
    even when a check refuses.
    """
    global _POPUP_SELECTION_WATCH
    slot = _POPUP_SELECTION_WATCH
    if slot is None or slot["token"] != token:
        raise PopupSelectionRefused("popup watch token is unknown, stale, or replaced")
    _POPUP_SELECTION_WATCH = None
    action_started = False
    try:
        watch: _PopupWatch = slot["watch"]
        receipt = slot["receipt"]
        events = watch.drain_lifetime_events()
        if events:
            raise PopupSelectionRefused(
                "popup lifetime changed since the image was captured "
                f"(native events: {', '.join(events)}); refusing to click a "
                "closed, remapped, or replaced surface"
            )
        fresh = _associate_popup(
            parent_window_id, receipt.get("binding_generation")
        )
        if not receipts_agree(receipt, fresh.to_dict()):
            raise PopupSelectionRefused(
                "popup identity drifted since the image: fresh association "
                f"disagrees with the capture receipt (popup now "
                f"{fresh.popup_native_id})"
            )
        from ...vision.contracts import hash_frame
        from ...vision.xshm_capture import capture_window_x11_fast

        frame = capture_window_x11_fast(fresh.popup_native_id)
        height, width = int(frame.shape[0]), int(frame.shape[1])
        if (width, height) != (fresh.popup_geometry[2], fresh.popup_geometry[3]):
            raise PopupSelectionRefused(
                f"fresh popup frame is {width}x{height}, receipt recorded "
                f"{fresh.popup_geometry[2]}x{fresh.popup_geometry[3]}"
            )
        if hash_frame(frame) != slot["frame_sha256"]:
            raise PopupSelectionRefused(
                "popup pixels changed since the captured image; refusing to "
                "click from stale pixels"
            )
        node, action_index, result = _resolve_popup_item(fresh, x, y)
        # Mapping is a provider read, not permission to invoke after a view
        # change. Re-check image and native lifetime after that descent.
        if hash_frame(capture_window_x11_fast(fresh.popup_native_id)) != slot["frame_sha256"]:
            raise PopupSelectionRefused("popup pixels changed during native target resolution")
        if watch.drain_lifetime_events():
            raise PopupSelectionRefused("popup lifetime changed during native target resolution")
        action_started = True
        if not _helpers._do_action(node, action_index):
            raise InputError("native menu invocation returned no confirmation", outcome="unknown")
        result["clicked"] = True
        result["watch_token"] = slot["token"]
        return result
    except Exception as exc:
        if action_started:
            raise InputError(f"native menu invocation outcome uncertain: {exc}", outcome="unknown") from exc
        if isinstance(exc, PopupSelectionRefused):
            raise
        raise PopupSelectionRefused(f"popup selection refused before invocation: {exc}") from exc
    finally:
        slot["watch"].close()


def close_popup_watch(token: str) -> Dict[str, Any]:
    """Release only the named watch; a stale proxy cannot close its successor."""
    slot = _POPUP_SELECTION_WATCH
    released = _release_watch_slot() if slot is not None and slot["token"] == token else False
    return {"released": released}
