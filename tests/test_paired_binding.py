"""The paired binding: ``window_id`` and an AT-SPI frame address in ONE attach.

On this host's display (WSLg's shared XWayland) neither half-binding alone
drives a task: a native binding answers key chords but refuses
accessibility targeting (``window_ownership_ambiguous`` /
``native_attribution_unavailable``), and a frame binding answers
accessibility targeting but has no keyboard route. The paired attach holds
both halves in one binding, chosen by the agent from the addresses the
tool published: chords and native reads go to the native window,
targets to that listed frame exactly as a frame binding scopes them.

The honesty contract is under test here too: the pairing is the one the
agent sends and is never proven - the attach reply says it is not proven
to be the native window - and the tool offers it only where its own read
names exactly one frame: a refusal when the observation lists one, a
``windows`` row when one frame alone carries the window's pid and title
(``tests/test_discovery_inventory_truth.py``).
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest

from src.backends.linux import LinuxBackend
from src.session import DesktopSession
from tests.test_session import FakeBackend

_ALPHA_XID = 6291461


def _native(modal: bool = False, transient_for: Optional[int] = None,
            window_type: str = "normal") -> Dict[str, Any]:
    """One native window of the process as ``LinuxBackend._window_xprops`` reads it."""
    return {"modal": modal, "transient_for": transient_for,
            "window_type": window_type, "pid": 77}


def _top_level(title: str, root: int, path: List[int],
               address: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """One registered frame of the synthetic accessibility application."""
    row: Dict[str, Any] = {"title": title, "role": "window", "modal": False,
                           "atspi_root": root, "atspi_path": path}
    if address is not None:
        row["a11y_address"] = address
    return row


_ALPHA = "alpha.txt - Text Editor"
_BETA = "beta.txt - Text Editor"
_ALPHA_PIN = {"atspi_root": 3, "atspi_path": [0]}


class _PairedBackend(FakeBackend):
    """Native window alpha; the application also registers frame beta.

    Ownership is decided by the real ``LinuxBackend.current_window_ownership``
    over a synthetic registry, and frame pinning is the real
    ``LinuxBackend.pin_atspi_frame``, so the paired tests exercise the
    shipped determinations rather than stubbed answers. The walk mirror:
    ``snapshot_tree`` scopes to the pinned frame (alpha's controls only)
    once ``_atspi_root``/``_atspi_path`` are set, and walks the whole
    application (alpha's and beta's controls) on an unpinned native
    binding - the scoping a frame binding has always had. ``walk_beta``
    removes beta from the walk without removing it from the registry, the
    shape the one-listed-frame refusal suggestion needs.
    """

    def __init__(self, frames: List[Dict[str, Any]], *,
                 registry: Optional[List[Dict[str, Any]]] = None,
                 walk_beta: bool = True) -> None:
        super().__init__()
        self.with_input = True
        self._window_id = _ALPHA_XID
        self._pid = 77
        self._native_window_pid = 77
        self._atspi_pid = 77
        self._atspi_root = None
        self._atspi_path = None
        self._atspi_frame_address = None
        self._atspi_window_title = ""
        self._identity_warnings = []
        self._pid_provenance = {"window_pid": "X11 _NET_WM_PID via xdotool"}
        self.frames = frames
        self.registry = registry if registry is not None else [
            {"pid": 77, "name": "Text Editor", "top_levels": list(frames)},
        ]
        self.walk_beta = walk_beta
        self.switch_calls: List[Dict[str, Any]] = []
        self.pin_calls: List[Dict[str, Any]] = []
        self.key_calls: List[str] = []
        self.set_text_calls: List[Dict[str, Any]] = []

    # -- real Linux determinations over the synthetic registry ------------

    def _available_atspi_apps(self):
        return [dict(app, top_levels=list(app.get("top_levels") or []))
                for app in self.registry]

    def current_window_ownership(self):
        return LinuxBackend.current_window_ownership(self)

    def pin_atspi_frame(self, **kwargs):
        result = LinuxBackend.pin_atspi_frame(self, **kwargs)
        self.pin_calls.append(dict(kwargs))
        return result

    def _unassociated_dialogs(self, pid):
        return []

    def _process_window_facts(self, pid):
        return {_ALPHA_XID: _native()}

    def _window_map_state(self, wid):
        return "IsViewable"

    def native_window_liveness(self, window_id):
        return "live"

    def watch_native_anchor(self, window_id):
        return True

    # -- the walk mirror ---------------------------------------------------

    def snapshot_tree(self):
        controls: List[Dict[str, Any]] = [
            {"automation_id": "AgentQueryInput", "name": "Ask the Security Agent",
             "role": "textbox",
             "bbox": {"left": 10, "top": 40, "width": 200, "height": 24}},
            # The pinned frame itself, carrying the address the tool publishes.
            {"name": _ALPHA, "role": "window", "raw_role": "window",
             "__atspi_root_index": _ALPHA_PIN["atspi_root"],
             "__atspi_index_path": list(_ALPHA_PIN["atspi_path"]),
             "bbox": {"left": 0, "top": 0, "width": 600, "height": 400}},
        ]
        # Unpinned native binding: the application-wide walk reaches beta.
        if self._atspi_root is None or self._atspi_path is None:
            if self.walk_beta:
                controls += [
                    {"automation_id": "BetaNotes", "name": "Beta Notes",
                     "role": "textbox",
                     "bbox": {"left": 10, "top": 130, "width": 200, "height": 24}},
                    {"name": _BETA, "role": "window", "raw_role": "window",
                     "__atspi_root_index": 3,
                     "__atspi_index_path": [1],
                     "bbox": {"left": 0, "top": 0, "width": 600, "height": 400}},
                ]
        return {"controls": controls}

    # -- native/adoption primitives ----------------------------------------

    def switch_window(self, window_id=None, active=False, **selector):
        self.switch_calls.append(
            {"window_id": window_id, "active": active, **selector})
        if str(window_id) != str(_ALPHA_XID):
            raise RuntimeError(
                f"Window not found (window_id={window_id!r})")
        # Mirror the real adoption: a native switch clears the frame half.
        self._window_id = _ALPHA_XID
        self._atspi_root = None
        self._atspi_path = None
        self._atspi_frame_address = None
        self._atspi_window_title = ""
        return "fake_switch"

    def press_key(self, key: str = ""):
        self.key_calls.append(key)
        return "fake_key"

    def set_text(self, text="", **selector):
        self.set_text_calls.append(selector)
        self.text_value = text
        return "fake_set_text"

    def get_window_info(self):
        info: Dict[str, Any] = {
            "window_id": self._window_id,
            "title": _ALPHA,
            "focused": True,
        }
        if getattr(self, "_atspi_root", None) is not None and getattr(
            self, "_atspi_path", None
        ) is not None:
            info["atspi_root"] = self._atspi_root
            info["atspi_path"] = list(self._atspi_path)
        return info

    def list_windows(self):
        return [self.get_window_info()]


_TWO_FRAMES = [_top_level(_ALPHA, 3, [0]), _top_level(_BETA, 3, [1])]


def _session(tmp_path, backend) -> DesktopSession:
    return DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)


def _observed(tmp_path, backend) -> DesktopSession:
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    return session


def _attach(session: DesktopSession, **fields: Any) -> Dict[str, Any]:
    request = {"command": "attach", "mode": "best_effort", **fields}
    with patch("src.vision.ocr.list_text", return_value=[]):
        return session.process(request)


# -- the paired attach holds both halves -------------------------------------


def test_paired_attach_pins_the_frame_beside_the_native_window(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     title=_ALPHA, **_ALPHA_PIN)
    assert result["status"] == "ok" and result["attached"] is True
    # Both halves in one binding: native window id, pinned frame address.
    assert backend._window_id == _ALPHA_XID
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    assert backend._atspi_window_title == _ALPHA
    assert result["window"]["atspi_root"] == 3
    # The pin ran AFTER the native adoption (which clears any frame half),
    # so the switch carried the window alone and the pin the frame.
    assert backend.switch_calls == [
        {"window_id": str(_ALPHA_XID), "active": False}]
    assert backend.pin_calls == [
        {"atspi_root": 3, "atspi_path": [0],
         "title": _ALPHA, "title_re": ""}]
    # The native half is the exact anchor, as a native attach binds it.
    binding = session.exact_binding_state()
    assert binding is not None and binding["native_id"] == _ALPHA_XID
    session.close()


def test_paired_attach_reply_says_the_pairing_is_unproven(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     title=_ALPHA, **_ALPHA_PIN)
    limitations = result.get("limitations") or []
    assert [row["code"] for row in limitations] == ["frame_pair_unproven"]
    message = limitations[0]["message"]
    assert "you chose" in message
    assert "not proven to be this native window" in message
    session.close()


def test_native_only_attach_publishes_no_pairing_limitation(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID))
    assert result["attached"] is True
    assert not any(
        row.get("code") == "frame_pair_unproven"
        for row in result.get("limitations") or []
    )
    session.close()


def test_paired_binding_types_on_the_frame_and_keeps_beta_unreachable(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    # Ownership is exact on the paired binding: the pinned frame scopes the
    # walk, so targets resolve and mutations dispatch - with the native
    # anchor held.
    assert backend.current_window_ownership() == {
        "exact": True, "basis": "atspi_frame"}
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="hello", settle=0)
    assert typed["status"] == "ok"
    assert backend.text_value == "hello"
    assert backend.set_text_calls and backend.set_text_calls[-1].get(
        "name") == "Ask the Security Agent"
    # Beta is another frame's control: the frame-scoped scene does not
    # hold it, so nothing resolves and nothing dispatches to it.
    with patch("src.vision.ocr.list_text", return_value=[]):
        beta = session.type(query={"name": "Beta Notes"}, text="x", settle=0)
    assert beta["status"] != "ok"
    assert all(
        selector.get("name") != "Beta Notes"
        for selector in backend.set_text_calls
    )
    session.close()


def test_paired_binding_lets_the_chord_through_the_session(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        pressed = session.act(
            {"type": "press_key", "key": "ctrl+shift+s"}, settle=0)
    assert pressed["status"] == "ok"
    assert backend.key_calls == ["ctrl+shift+s"]
    session.close()


def test_paired_binding_survives_a_reobserve_with_the_anchor_held(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="after")
    # The reobserve's synchronization must not unpair the binding: both
    # halves and the exact anchor are still held, and mutations proceed.
    assert backend._window_id == _ALPHA_XID
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    assert session.exact_binding_state()["native_id"] == _ALPHA_XID
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="still", settle=0)
    assert typed["status"] == "ok"
    session.close()


class _PairedAlertBackend(_PairedBackend):
    """The paired editor with its unsaved-changes alert drawn inside the
    window, as GTK4 draws it, dismissed by Escape at the host. Binding
    snapshots are the real Linux ones."""

    _snapshot_binding = LinuxBackend._snapshot_binding
    _restore_binding = LinuxBackend._restore_binding

    def __init__(self, frames: List[Dict[str, Any]]) -> None:
        super().__init__(frames)
        self.alert_open = False

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        if self.alert_open:
            tree["controls"].append(
                {"name": "Save Changes?", "role": "dialog",
                 "bbox": {"left": 20, "top": 20, "width": 200, "height": 100}})
        return tree

    def press_key(self, key: str = ""):
        method = super().press_key(key)
        if key == "Escape":
            self.alert_open = False
        return method


def test_recover_dismissing_an_in_window_alert_keeps_the_pairing(tmp_path):
    """Five DeepSeek runs dismissed "Save Changes?" with recover on a paired
    binding, and the next find in every one was refused
    window_ownership_ambiguous: recover's activation of the host before its
    Escape had adopted the window again, dropping the pinned frame."""
    backend = _PairedAlertBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    backend.alert_open = True
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="alert")
        result = session.recover()
    assert result["recovered"] is True and backend.key_calls == ["Escape"]
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="after", settle=0)
    assert typed["status"] == "ok"
    session.close()


_DIALOG_XID = 6291470


class _PairedDialogWindowBackend(_PairedAlertBackend):
    """The paired editor whose confirmation is a window of its own,
    transient for the editor, as GTK3 and Qt draw it: recover visits it,
    presses Escape there and returns to the editor."""

    def __init__(self, frames: List[Dict[str, Any]]) -> None:
        super().__init__(frames)
        self.dialog_open = False

    def list_windows(self):
        rows: List[Dict[str, Any]] = [
            {"window_id": _ALPHA_XID, "title": _ALPHA, "modal": False,
             "transient_for": None, "focused": not self.dialog_open}]
        if self.dialog_open:
            rows.append({"window_id": _DIALOG_XID, "title": "Confirm", "role": "dialog",
                         "modal": True, "transient_for": _ALPHA_XID, "focused": True})
        return rows

    def native_transient_lineage(self, window_id, anchor):
        # A closed dialog has no WM_TRANSIENT_FOR left to read.
        return self.dialog_open and int(window_id) == _DIALOG_XID and int(anchor) == _ALPHA_XID

    def switch_window(self, window_id=None, active=False, **selector):
        if str(window_id) == str(_DIALOG_XID) and self.dialog_open:
            self.switch_calls.append({"window_id": window_id, "active": active, **selector})
            # Adopting the dialog replaces the binding, frame half included.
            self._window_id = _DIALOG_XID
            self._atspi_root = None
            self._atspi_path = None
            self._atspi_frame_address = None
            self._atspi_window_title = ""
            return "fake_switch"
        return super().switch_window(window_id=window_id, active=active, **selector)

    def press_key(self, key: str = ""):
        method = super().press_key(key)
        if key == "Escape" and self._window_id == _DIALOG_XID:
            self.dialog_open = False
        return method


def test_recover_returning_from_a_dialog_window_keeps_the_pairing(tmp_path):
    backend = _PairedDialogWindowBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="before")
        backend.dialog_open = True
        result = session.recover()
    assert [entry["window_id"] for entry in result["dialogs"] if entry["dismissed"]] == [_DIALOG_XID]
    assert {"window_id": _DIALOG_XID, "active": False} in backend.switch_calls
    assert backend._window_id == _ALPHA_XID
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    session.close()


def test_observe_returning_from_a_closed_dialog_window_keeps_the_pairing(tmp_path):
    """Observe follows a dialog window the editor owns and, once it closes,
    goes back to the editor along that owner link: the way back adopted the
    editor again without its frame."""
    backend = _PairedDialogWindowBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        backend.dialog_open = True
        session._windows_inventory_ts = 0.0  # the world changed; no 1 s reuse
        session.observe(label="dialog")
        assert backend._window_id == _DIALOG_XID
        backend.dialog_open = False
        session._windows_inventory_ts = 0.0
        closed = session.observe(label="closed")
    assert backend._window_id == _ALPHA_XID
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    # Read on the pinned frame, not across the whole application.
    assert "Beta Notes" not in json.dumps(closed, default=str)
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="after", settle=0)
    assert typed["status"] == "ok"
    session.close()


_SAVE_AS = "Save as..."


class _PairedSaveDialogWindowBackend(_PairedDialogWindowBackend):
    """The paired editor whose Save As opens a save dialog that is a window
    of its own and of the same process, not modal, as Qt draws it: the
    application registers the dialog's frame beside the editor's."""

    def press_key(self, key: str = ""):
        method = super().press_key(key)
        if key == "ctrl+shift+s":
            self.dialog_open = True
            self.registry[0]["top_levels"].append(_top_level(_SAVE_AS, 3, [2]))
        return method

    def list_windows(self):
        rows = super().list_windows()
        for row in rows:
            if row["window_id"] == _DIALOG_XID:
                row.update(title=_SAVE_AS, modal=False)
        return rows

    def get_window_info(self):
        info = super().get_window_info()
        if self._window_id == _DIALOG_XID:
            info["title"] = _SAVE_AS
        return info

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        if self.dialog_open and self._atspi_root is None:
            tree["controls"].append(
                {"name": _SAVE_AS, "role": "dialog", "raw_role": "dialog",
                 "__atspi_root_index": 3, "__atspi_index_path": [2],
                 "bbox": {"left": 40, "top": 40, "width": 400, "height": 300}})
        return tree


def test_an_action_whose_observation_follows_a_dialog_window_offers_its_paired_attach(tmp_path):
    """FeatherPad's Save As reply listed its Save dialog, a window of its
    own, with the one-call save and offered no attach: the observation had
    followed the dialog's window and held it without its frame, and in all 5
    DeepSeek runs the next call was a type into its name field, refused or
    unmatched. The reply now offers the dialog's paired attach, which binds;
    a reply that stays on the bound window offers none."""
    backend = _PairedSaveDialogWindowBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        quiet = session.process({"command": "act", "mode": "best_effort",
                                 "action": {"type": "press_key", "key": "ctrl+s"}})
        session._windows_inventory_ts = 0.0  # the world changes; no 1 s reuse
        opened = session.process({"command": "act", "mode": "best_effort",
                                  "action": {"type": "press_key", "key": "ctrl+shift+s"}})
    assert quiet.get("next") is None
    assert backend._window_id == _DIALOG_XID
    offer = opened["next"]
    assert offer["command"] == "attach"
    assert offer["attach"] == {"window_id": _DIALOG_XID, "atspi_root": 3, "atspi_path": [2],
                               "title": _SAVE_AS, "mode": "best_effort"}
    assert f"the observation followed {_SAVE_AS!r}" in offer["reason"]
    paired = _attach(session, **offer["attach"])
    assert paired["status"] == "ok"
    assert backend._window_id == _DIALOG_XID and backend._atspi_path == [2]
    session.close()


_GTK3_SAVE_AS = "Save As"


class _PairedModalSaveChooserBackend(_PairedDialogWindowBackend):
    """The paired editor whose Save As opens Mousepad's: a GTK 3 file
    chooser that is a modal window of its own and of the same process,
    registered as a focused modal frame beside the editor's. A walk pinned
    to the dialog's frame holds the chooser alone."""

    def press_key(self, key: str = ""):
        method = super().press_key(key)
        if key == "ctrl+shift+s":
            self.dialog_open = True
            self.registry[0]["top_levels"].append(
                {**_top_level(_GTK3_SAVE_AS, 3, [2]), "role": "dialog",
                 "modal": True, "focused": True})
        return method

    def list_windows(self):
        rows = super().list_windows()
        for row in rows:
            if row["window_id"] == _DIALOG_XID:
                row.update(title=_GTK3_SAVE_AS)
        return rows

    def get_window_info(self):
        info = super().get_window_info()
        if self._window_id == _DIALOG_XID:
            info["title"] = _GTK3_SAVE_AS
        return info

    @staticmethod
    def _chooser() -> Dict[str, Any]:
        def control(name: str, role: str, path: List[int], **more: Any) -> Dict[str, Any]:
            return {"name": name, "role": role, "states": ["visible", "showing", "enabled"],
                    "bbox": {"left": 40 + 40 * path[-1], "top": 40 + 10 * len(path),
                             "width": 30, "height": 10},
                    "__atspi_root_index": 3, "__atspi_index_path": path, "__atspi_pid": 77,
                    **more}
        # GTK 3 nests a chooser widget, role file chooser like its dialog,
        # around the name field; Cancel and Save sit beside it.
        return control(_GTK3_SAVE_AS, "dialog", [2], raw_role="file chooser", children=[
            control("File Chooser Widget", "dialog", [2, 0], raw_role="file chooser", children=[
                control("Name", "edit", [2, 0, 0],
                        states=["visible", "showing", "enabled", "editable"])]),
            control("Cancel", "button", [2, 1], actions=["click"]),
            control("Save", "button", [2, 2], actions=["click"])])

    def snapshot_tree(self):
        if self._atspi_path == [2]:
            return {"controls": [self._chooser()]}
        tree = super().snapshot_tree()
        if self.dialog_open and self._atspi_root is None:
            tree["controls"].append(self._chooser())
        return tree


def test_a_modal_save_chooser_the_observation_followed_routes_through_its_paired_attach(tmp_path):
    """Mousepad's Save As is a GTK 3 chooser, modal, a window of its own.
    The reply listed it with "type it into name_field" and the field's id,
    and offered its frame alone as a dialog "outside this binding", though
    the observation had followed its window: 3 of 5 DeepSeek runs typed
    into that id first and were refused with a code and a path only. The
    reply now offers the paired attach, its chooser says to attach first
    and lists no id, a type sent anyway is told why and where to go, and
    the attach proposes the one-call save into the field's own id there."""
    backend = _PairedModalSaveChooserBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session._windows_inventory_ts = 0.0  # the world changes; no 1 s reuse
        opened = session.process({"command": "act", "mode": "best_effort",
                                  "action": {"type": "press_key", "key": "ctrl+shift+s"}})
    assert backend._window_id == _DIALOG_XID and backend._atspi_root is None
    observation = opened["observation"]
    assert observation["active_modal"]["title"] == _GTK3_SAVE_AS
    paired = {"window_id": _DIALOG_XID, "atspi_root": 3, "atspi_path": [2],
              "title": _GTK3_SAVE_AS}
    offer = opened["next"]
    assert offer["command"] == "attach" and offer["attach"] == {**paired, "mode": "best_effort"}
    assert f"the observation followed {_GTK3_SAVE_AS!r}" in offer["reason"]
    [chooser] = [entry for entry in observation["dialogs"] if entry.get("how")]
    assert "name_field" not in chooser
    assert chooser["how"].startswith("Attach this dialog before working it")

    field = next(node_id for node_id, node in session.scene["nodes"].items()
                 if node.get("name") == "Name" and node.get("role") == "edit")
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.process({"command": "type", "mode": "best_effort", "target": field,
                                 "text": "revised-note.txt",
                                 "submit": {"button": {"name": "Save", "role": "button"}}})
    assert typed["status"] == "refused" and backend.set_text_calls == []
    assert "Take the attach next names" in typed["refusal"]["message"]
    assert typed["next"]["attach"] == paired

    attached = _attach(session, **offer["attach"])
    assert attached["status"] == "ok" and backend._atspi_path == [2]
    proposal = attached["next"]
    assert proposal["command"] == "type"
    assert proposal["arguments"]["submit"] == {"button": {"name": "Save", "role": "button"}}
    [listed] = [entry for entry in attached["observation"]["dialogs"] if entry.get("how")]
    assert listed["name_field"] == proposal["arguments"]["target"]
    assert listed["how"].startswith("Save under a new name in one call")
    session.close()


def test_a_find_in_a_paired_chooser_reads_its_controls_not_an_unproven_blocker(tmp_path):
    """GTK 3 nests a chooser widget, role file chooser like its dialog, in
    Mousepad's Save dialog, and the scene lists it as a dialog of its own.
    Bound by window and frame, the dialog's binding could not prove that
    widget its own, so every find in the dialog answered
    blocker_inconclusive, a find for its name field too. The frame the
    binding pins proves it: the field reads visible, a control it lacks
    absent."""
    backend = _PairedModalSaveChooserBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session._windows_inventory_ts = 0.0  # the world changes; no 1 s reuse
        opened = session.process({"command": "act", "mode": "best_effort",
                                  "action": {"type": "press_key", "key": "ctrl+shift+s"}})
    assert _attach(session, **opened["next"]["attach"])["status"] == "ok"
    with patch("src.vision.ocr.list_text", return_value=[]):
        field = session.process({"command": "find", "scope": "current_window",
                                 "query": {"name": "Name", "role": "edit"}})
        missing = session.process({"command": "find", "scope": "current_window",
                                   "query": {"name": "Encoding"}})
    assert (field["status"], field.get("partial")) == ("visible", None)
    assert (missing["status"], missing.get("partial")) == ("absent", None)
    session.close()


class _PairedLaunchBackend(_PairedBackend):
    """The two-frame editor started by ``attach {exe}``: the launch leaves
    its window bound natively, without a frame, as a launch binds one.
    ``title`` is the window's own title as the X server lists it."""

    def __init__(self, frames: List[Dict[str, Any]], *, title: str = _ALPHA) -> None:
        super().__init__(frames)
        self.title = title
        self.launch_calls: List[Dict[str, Any]] = []

    def launch(self, exe: str, wait: float = 3.0, arguments: Any = None) -> int:
        self.launch_calls.append({"exe": exe, "arguments": arguments})
        self._launch_argv = [exe, *(arguments or [])]
        return 77

    def get_window_info(self):
        return {**super().get_window_info(), "title": self.title}


@pytest.mark.parametrize("pair", [True, None], ids=["pair", "no-pair"])
def test_a_launch_asked_to_pair_binds_the_attach_its_reply_would_offer(tmp_path, pair):
    """Mousepad quits when its last tab closes, and all 5 DeepSeek runs that
    launched it again spent their next call on the paired attach the
    launch's reply offered. With pair: true the launch binds that same
    attach itself, its pairing still published as unproven; without it the
    launch binds the window alone and offers the pairing, as before."""
    backend = _PairedLaunchBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    request: Dict[str, Any] = {"exe": "editor", "arguments": ["notes.txt"], "launch_wait": 0}
    if pair is not None:
        request["pair"] = pair
    result = _attach(session, **request)
    assert result["status"] == "ok" and result["attached"] is True
    assert backend.launch_calls == [{"exe": "editor", "arguments": ["notes.txt"]}]
    assert backend._window_id == _ALPHA_XID
    if pair:
        assert result["pairing"] == {"paired": True}
        assert result["launched_pid"] == 77
        assert backend._atspi_root == 3 and backend._atspi_path == [0]
        codes = [row["code"] for row in result.get("limitations") or []]
        assert "frame_pair_unproven" in codes and "window_ownership_ambiguous" not in codes
        with patch("src.vision.ocr.list_text", return_value=[]):
            typed = session.type(query={"name": "Ask the Security Agent"}, text="hello", settle=0)
        assert typed["status"] == "ok"
    else:
        assert "pairing" not in result and backend._atspi_root is None
        assert result["next"]["attach"] == {"window_id": _ALPHA_XID, "atspi_root": 3,
                                            "atspi_path": [0], "title": _ALPHA,
                                            "mode": "best_effort"}
    session.close()


def test_pair_goes_only_with_a_launch_and_says_why_none_was_made(tmp_path):
    """pair pairs what a launch opened, read from the launch's own
    observation: beside a window_id, with observe false or as anything but
    a boolean it is refused before anything runs. Where that observation
    names no one frame for the window - here neither frame carries its
    title - the launch binds the window alone and says why."""
    backend = _PairedLaunchBackend(_TWO_FRAMES, title="Untitled - Text Editor")
    session = _session(tmp_path, backend)
    for request in ({"window_id": str(_ALPHA_XID), "pair": True},
                    {"exe": "editor", "pair": True, "observe": False},
                    {"exe": "editor", "pair": "yes"}):
        refused = _attach(session, **request)
        assert refused["status"] == "refused" and refused["outcome"] == "not_applied"
        assert refused["refusal"]["path"] == "request.pair"
    assert backend.launch_calls == [] and backend.switch_calls == []
    result = _attach(session, exe="editor", pair=True, launch_wait=0)
    assert result["attached"] is True and backend._atspi_root is None
    assert result["pairing"]["paired"] is False
    assert "lists no one frame" in result["pairing"]["reason"]
    assert result["next"]["command"] == "attach" and "attach" not in result["next"]
    session.close()


@pytest.mark.parametrize("observe", [False, True])
def test_a_dismissal_visit_to_a_dialog_window_keeps_the_pairing(tmp_path, observe):
    """act dismiss_dialog naming the dialog window visits it, presses Escape
    there and ends on the editor again: through the bound surface's restore
    without an observation, through the observation's synchronization with
    one. Either way back adopted the editor without its frame."""
    backend = _PairedDialogWindowBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    backend.dialog_open = True
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act({"type": "dismiss_dialog", "window_id": _DIALOG_XID},
                             settle=0, observe=observe)
    assert result["status"] == "ok" and backend.dialog_open is False
    assert backend._window_id == _ALPHA_XID
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    if observe:
        # The act's own observation was read on the pinned frame too.
        assert "Beta Notes" not in json.dumps(result, default=str)
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="after", settle=0)
    assert typed["status"] == "ok"
    session.close()


@pytest.mark.parametrize("observe", [False, True])
def test_a_dismissal_visit_to_the_bound_window_keeps_the_pairing(tmp_path, observe):
    """An in-window alert dismissed by naming its host window: the visit
    selects the editor's own window again, and that adoption cleared the
    frame."""
    backend = _PairedAlertBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    backend.alert_open = True
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act({"type": "dismiss_dialog", "window_id": _ALPHA_XID},
                             settle=0, observe=observe)
    assert result["status"] == "ok" and backend.key_calls == ["Escape"]
    assert backend._atspi_root == 3 and backend._atspi_path == [0]
    if observe:
        assert "Beta Notes" not in json.dumps(result, default=str)
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="after", settle=0)
    assert typed["status"] == "ok"
    session.close()


# -- each half-binding keeps its old refusal ---------------------------------


def test_plain_native_binding_still_refuses_targets(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _observed(tmp_path, backend)
    assert backend._atspi_root is None and backend._atspi_path is None
    with patch("src.vision.ocr.list_text", return_value=[]):
        typed = session.type(query={"name": "Ask the Security Agent"},
                             text="x", settle=0)
    assert typed["status"] == "refused"
    assert typed["error"] == "unsupported_scope"
    assert typed["limitations"][0]["code"] == "window_ownership_ambiguous"
    assert backend.set_text_calls == []
    session.close()


# -- pairing is validated before anything happens ----------------------------


def test_half_a_frame_address_is_refused_before_any_binding(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     atspi_root=_ALPHA_PIN["atspi_root"])
    assert result["status"] == "refused"
    assert result["error"] == "invalid_request"
    assert result["refusal"]["path"] == "request.atspi_path"
    assert backend.switch_calls == [] and backend.pin_calls == []
    session.close()


def test_malformed_frame_address_is_refused_before_any_binding(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     atspi_root=_ALPHA_PIN["atspi_root"], atspi_path=["0"])
    assert result["status"] == "refused"
    assert result["error"] == "invalid_request"
    assert backend.switch_calls == [] and backend.pin_calls == []
    session.close()


def test_backend_without_frame_pinning_refuses_the_pairing(tmp_path):
    class _NoPinBackend(_PairedBackend):
        pin_atspi_frame = None  # type: ignore[assignment]

    backend = _NoPinBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     title=_ALPHA, **_ALPHA_PIN)
    assert result["status"] == "refused"
    assert result["error"] == "invalid_request"
    assert "pins accessibility frames" in result["refusal"]["message"]
    session.close()


def test_a_frame_address_nothing_lists_rolls_the_attach_back(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES, registry=[
        {"pid": 77, "name": "Text Editor", "top_levels": [
            _top_level(_ALPHA, 5, [7])]},  # alpha sits elsewhere now
    ])
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID),
                     title=_ALPHA, **_ALPHA_PIN)
    assert result["status"] == "error"
    assert result["error"] == "window_not_found"
    # Nothing was adopted: the binding this attach started with remains.
    assert backend.pin_calls == []
    assert backend._atspi_root is None and backend._atspi_path is None
    session.close()


# -- the refusal suggests the pairing only on exactly one listed frame -------


def _click_beta(session: DesktopSession) -> Dict[str, Any]:
    with patch("src.vision.ocr.list_text", return_value=[]):
        return session.act(
            {"type": "click", "query": {"name": "Beta Notes", "role": "textbox"}},
            settle=0,
        )


# -- the attach itself says when targets will be refused ---------------------


def test_native_attach_warns_that_targets_will_be_refused(tmp_path):
    """The detour run 8 paid: attach {window_id} on a display that cannot
    attribute windows, then learn it from a refused find. The attach reply
    says so itself - one sentence, plus the concrete paired attach built
    from the frame the tool's own observation lists. It is a suggestion
    the agent must send as its own attach call; the tool binds nothing."""
    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID))
    assert result["status"] == "ok" and result["attached"] is True
    (limitation,) = [
        row for row in result.get("limitations") or []
        if row.get("code") == "window_ownership_ambiguous"
    ]
    # One sentence: the why and the fact that targets will refuse. The
    # route explanation lives in `next`, not in repeated prose.
    assert "cannot be proven" in limitation["message"]
    assert "current-window accessibility targeting is unavailable" in limitation["message"]
    assert limitation["message"].count(".") <= 2
    # The consequence first, in the terms of the calls it refuses.
    assert limitation["message"].startswith(
        "find, type and click on this window's controls are refused on this binding - take next first."
    )
    nxt = result.get("next")
    assert nxt is not None and nxt["command"] == "attach"
    attach = nxt["attach"]
    assert attach["window_id"] == _ALPHA_XID
    assert attach["atspi_root"] == 3 and attach["atspi_path"] == [0]
    assert attach["title"] == _ALPHA
    # The caller's own explicit mode, echoed - never a mode the tool chose.
    assert attach["mode"] == "best_effort"
    assert "suggestion, not proof" in nxt["reason"]
    # Never bound automatically: the binding is still native-only.
    assert backend._atspi_root is None and backend._atspi_path is None
    session.close()


def test_native_attach_names_the_route_unfilled_when_no_listed_frame_is_the_windows(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    # Retitled since: neither listed frame carries the window's title.
    backend.get_window_info = lambda: {"window_id": backend._window_id,
                                       "title": "untitled - Text Editor", "focused": True}
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID))
    assert result["status"] == "ok" and result["attached"] is True
    nxt = result.get("next")
    assert nxt is not None and nxt["command"] == "attach"
    # Two listed frames and no way to tell which: the route is named, nothing is filled in.
    assert set(nxt) == {"command", "reason"}
    assert "atspi_root_index" in nxt["reason"]
    session.close()


def test_the_windows_title_picks_its_frame_among_several_listed(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)  # the walk lists alpha and beta
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID))
    attach = result["next"]["attach"]
    assert attach["window_id"] == _ALPHA_XID
    assert attach["atspi_root"] == 3 and attach["atspi_path"] == [0]
    assert attach["title"] == _ALPHA
    session.close()


def test_paired_attach_gets_no_target_refusal_notice(tmp_path):
    """An exact frame binding has no ownership gap: no notice, and the
    frame_pair_unproven limitation stays the paired reply's own."""
    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    assert result["status"] == "ok" and result["attached"] is True
    codes = {row.get("code") for row in result.get("limitations") or []}
    assert "window_ownership_ambiguous" not in codes
    assert "frame_pair_unproven" in codes
    assert result.get("next") is None
    session.close()


class _PointerGapBackend(_PairedBackend):
    """The same window on a display that does not deliver injected pointer
    input, with a header-bar button that advertises no AT-SPI action."""

    def _coordinate_pointer_gap(self):
        return "shared_xwayland"

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        # The states GNOME Text Editor's header-bar Open button reports.
        tree["controls"].append({"name": "Open", "role": "button", "actions": [],
                                 "states": ["sensitive", "showing", "visible"],
                                 "bbox": {"left": 300, "top": 0, "width": 80, "height": 34}})
        return tree


def test_an_attach_names_once_the_controls_a_click_cannot_reach(tmp_path):
    """Clicks on the Open button were refused in 7 of 30 runs before the
    model pressed Ctrl+O; the first attach says so, naming the button."""
    backend = _PointerGapBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    first = _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    (row,) = [r for r in first.get("limitations") or [] if r.get("code") == "pointer_input_not_delivered"]
    assert row["message"].startswith("click and click_target on Open (button) are refused on this display")
    assert "Ctrl+O opens a file" in row["message"]
    again = _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    assert again["status"] == "ok"
    assert "pointer_input_not_delivered" not in {r.get("code") for r in again.get("limitations") or []}
    session.close()


class _PublishedShortcutsBackend(_PointerGapBackend):
    """FeatherPad's toolbar: Save and Undo buttons advertise no AT-SPI
    action, and the File and Edit menus publish each item's accelerator."""

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        tree["controls"] = [c for c in tree["controls"] if c.get("name") != "Open"] + [
            {"name": "Save", "role": "button", "actions": [],
             "states": ["sensitive", "showing", "visible"],
             "bbox": {"left": 300, "top": 0, "width": 30, "height": 30}},
            {"name": "Undo", "role": "button", "actions": [],
             "states": ["sensitive", "showing", "visible"],
             "bbox": {"left": 340, "top": 0, "width": 30, "height": 30}},
            {"name": "Save", "role": "menu item", "actions": ["Press"], "shortcut": "Ctrl+S",
             "states": ["sensitive"], "bbox": {"left": 0, "top": 60, "width": 200, "height": 22}},
            {"name": "Close", "role": "menu item", "actions": ["Press"], "shortcut": "Ctrl+Shift+Q",
             "states": ["sensitive"], "bbox": {"left": 0, "top": 82, "width": 200, "height": 22}},
        ]
        return tree


def test_an_attach_names_the_shortcuts_the_application_publishes(tmp_path):
    """FeatherPad closes a document with Ctrl+Shift+Q, and GNOME's keys are
    not its keys: an application that publishes its shortcuts gets them
    named, a control whose menu item publishes one gets it beside its name,
    and GNOME's keys are not offered in their place."""
    backend = _PublishedShortcutsBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    first = _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    (row,) = [r for r in first.get("limitations") or [] if r.get("code") == "pointer_input_not_delivered"]
    assert row["message"].startswith(
        "click and click_target on Save (button, Ctrl+S), Undo (button) are refused on this display")
    assert "a find for a menu item shows its shortcut" in row["message"]
    assert "GNOME" not in row["message"]
    session.close()


def test_a_dialog_s_controls_are_not_named_with_its_editor_s_keys():
    """The editor's Save menu item publishes Ctrl+S, and that key does not
    press a Save dialog's own Save button: a control is named with a key
    only from a menu item in the same scene, while the row still says the
    application lists its shortcuts."""
    from types import SimpleNamespace

    from src.session_common import _pointer_limitation

    backend = SimpleNamespace(_window_id=9001, _coordinate_pointer_gap=lambda: "shared_xwayland")
    dialog = {"nodes": {"tree:save": {"kind": "control", "name": "Save", "role": "button", "actions": []}}}
    row = _pointer_limitation(backend, dialog, lists_shortcuts=True)
    assert row["message"].startswith("click and click_target on Save (button) are refused")
    assert "a find for a menu item shows its shortcut" in row["message"] and "GNOME" not in row["message"]


def test_a_frame_only_binding_is_told_once_it_has_no_pointer_or_key_route(tmp_path):
    """Told that keys are refused here and that type writes a text field,
    4 of 30 runs typed the copy's path into the Open dialog's Name field,
    which opened nothing; the notice names the route that works instead."""
    backend = _PairedBackend(_TWO_FRAMES)
    backend._window_id = None
    backend._atspi_window_title = "Pick Files"
    session = _session(tmp_path, backend)
    row = session.attach_pointer_notice()
    assert row is not None and row["code"] == "no_pointer_route"
    assert "press_key" in row["message"] and "click the file's row" in row["message"]
    assert "typed into an Open dialog's fields opens nothing" in row["message"]
    assert session.attach_pointer_notice() is None
    session.close()


def test_a_display_that_delivers_the_pointer_gets_no_pointer_notice(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, window_id=str(_ALPHA_XID), title=_ALPHA, **_ALPHA_PIN)
    assert result["status"] == "ok"
    assert not {"pointer_input_not_delivered", "no_pointer_route"} & {
        r.get("code") for r in result.get("limitations") or []}
    session.close()


def test_refusal_on_native_binding_suggests_the_one_listed_pairing(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    session = _observed(tmp_path, backend)
    nodes = [
        node for node in (session.scene or {}).get("nodes", {}).values()
        if isinstance(node, dict) and node.get("role") == "window"
    ]
    assert len(nodes) == 1  # the premise: exactly one listed frame
    result = _click_beta(session)
    assert result["status"] == "refused"
    assert result["error"] == "unsupported_scope"
    nxt = result.get("next")
    assert nxt is not None and nxt["command"] == "attach"
    attach = nxt["attach"]
    assert attach["window_id"] == _ALPHA_XID
    assert attach["atspi_root"] == 3 and attach["atspi_path"] == [0]
    assert attach["title"] == _ALPHA
    assert "suggestion, not proof" in nxt["reason"]
    assert "not proven to be this native window" in nxt["reason"]
    session.close()


def test_refusal_names_no_pairing_when_no_listed_frame_is_the_windows(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    backend.get_window_info = lambda: {"window_id": backend._window_id,
                                       "title": "untitled - Text Editor", "focused": True}
    session = _observed(tmp_path, backend)
    # Two listed frames (alpha and beta) and neither carries the window's
    # title: a choice between them would be a guess, so `next` names no
    # concrete pairing - it names the route and leaves every value for the
    # agent to fill.
    nodes = [
        node for node in (session.scene or {}).get("nodes", {}).values()
        if isinstance(node, dict) and node.get("role") == "window"
    ]
    assert len(nodes) >= 2
    result = _click_beta(session)
    assert result["status"] == "refused"
    route = result.get("next")
    assert route is not None and route["command"] == "attach"
    assert set(route) == {"command", "reason"}  # route named, nothing filled in
    session.close()


def test_refusal_names_no_pairing_without_a_listed_frame_address(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    session = _observed(tmp_path, backend)
    # One frame, but the walk carries no address for it: nothing to name.
    for node in (session.scene or {}).get("nodes", {}).values():
        if isinstance(node, dict):
            node.pop("atspi_root_index", None)
            node.pop("atspi_index_path", None)
    result = _click_beta(session)
    assert result["status"] == "refused"
    route = result.get("next")
    assert route is not None and route["command"] == "attach"
    assert set(route) == {"command", "reason"}  # route named, nothing filled in
    session.close()


def test_suggestion_needs_a_native_binding():
    from src.session_common import _listed_frame_pair_suggestion

    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    scene = {"nodes": {"tree:window:1": {
        "role": "window", "name": _ALPHA,
        "atspi_root_index": 3, "atspi_index_path": [0]}}}
    backend._window_id = None  # a frame binding: nothing native to pair
    assert _listed_frame_pair_suggestion(backend, scene) is None
    backend._window_id = _ALPHA_XID
    assert _listed_frame_pair_suggestion(backend, scene) == {
        "window_id": _ALPHA_XID, "atspi_root": 3,
        "atspi_path": [0], "title": _ALPHA}


def test_a_dialog_window_is_offered_its_own_frame_not_the_main_one():
    """FeatherPad's Save and Open dialogs are windows of their own. With the
    binding on the dialog's window, the refusal named the editor's main
    frame, the one role-window frame listed, so the suggested pairing aimed
    every target at the editor while keys went to the dialog."""
    from src.session_common import _listed_frame_pair_suggestion

    backend = _PairedBackend(_TWO_FRAMES, walk_beta=False)
    backend._window_id = 12582993  # the dialog's own window
    scene = {
        "coordinate_window": {"window_id": 12582993, "title": "Save as..."},
        "nodes": {
            "tree:editor": {"role": "window", "name": "*notes.txt - FeatherPad",
                            "atspi_root_index": 0, "atspi_index_path": [0],
                            "window_id": 12582919},
            "tree:save-as": {"role": "dialog", "name": "Save as...",
                             "atspi_root_index": 0, "atspi_index_path": [1],
                             "window_id": 12582993},
        },
    }
    assert _listed_frame_pair_suggestion(backend, scene) == {
        "window_id": 12582993, "atspi_root": 0, "atspi_path": [1], "title": "Save as..."}
    # The dialog's frame unlisted: the editor's frame is not offered in its place.
    del scene["nodes"]["tree:save-as"]
    assert _listed_frame_pair_suggestion(backend, scene) is None


# -- exclusivity refusals are unchanged ---------------------------------------


def test_exe_still_refuses_alongside_window_id_and_frame_address(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, exe="/usr/bin/true", window_id=str(_ALPHA_XID),
                     **_ALPHA_PIN)
    assert result["status"] == "refused"
    assert result["error"] == "invalid_request"
    assert result["refusal"]["path"] == "request.exe"
    assert sorted(result["refusal"]["conflicting_fields"]) == [
        "atspi_path", "atspi_root", "window_id"]
    session.close()


def test_active_still_refuses_alongside_window_id(tmp_path):
    backend = _PairedBackend(_TWO_FRAMES)
    session = _session(tmp_path, backend)
    result = _attach(session, active=True, window_id=str(_ALPHA_XID))
    assert result["status"] == "refused"
    assert result["error"] == "invalid_request"
    assert result["refusal"]["path"] == "request.active"
    assert result["refusal"]["conflicting_fields"] == ["window_id"]
    session.close()


# -- the real pin_atspi_frame refuses what it must ----------------------------


def test_pin_refuses_when_two_frames_carry_the_address():
    backend = _PairedBackend(_TWO_FRAMES, registry=[
        {"pid": 77, "name": "Text Editor", "top_levels": [
            _top_level(_ALPHA, 3, [0]), _top_level(_BETA, 3, [0])]},
    ])
    with pytest.raises(RuntimeError) as refused:
        backend.pin_atspi_frame(atspi_root=3, atspi_path=[0])
    assert "not exactly one" in str(refused.value)
    assert backend._window_id == _ALPHA_XID  # the native half is untouched


def test_pin_keeps_the_native_half_and_records_the_honest_warning():
    backend = _PairedBackend(_TWO_FRAMES)
    backend._window_id = _ALPHA_XID
    backend._native_window_pid = 77
    pinned = backend.pin_atspi_frame(atspi_root=3, atspi_path=[0], title=_ALPHA)
    assert pinned == {"title": _ALPHA, "atspi_root": 3,
                      "atspi_path": [0], "pid": 77}
    assert backend._window_id == _ALPHA_XID
    assert backend._native_window_pid == 77
    assert backend._atspi_pid == 77
    assert any("not proven to be the native window" in warning
               for warning in backend._identity_warnings)


def test_pin_refuses_a_title_that_does_not_match_the_frame():
    backend = _PairedBackend(_TWO_FRAMES)
    with pytest.raises(RuntimeError) as refused:
        backend.pin_atspi_frame(
            atspi_root=3, atspi_path=[0], title="something else")
    assert "not exactly one" in str(refused.value)


# -- the paired binding walks the pinned frame's live address ----------------


def test_paired_frame_resolution_validates_the_pinned_address():
    """The frame walk re-proves the pinned D-Bus address on every read."""
    import types

    from src.backends.linux import _helpers as real_helpers

    pinned_address = {"bus_name": ":1.42", "object_path": "/org/a11y/alpha"}
    backend = _PairedBackend(_TWO_FRAMES, registry=[
        {"pid": 77, "name": "Text Editor", "top_levels": [
            _top_level(_ALPHA, 0, [0], address=pinned_address)]},
    ])
    backend._window_id = _ALPHA_XID
    backend._atspi = True
    backend.pin_atspi_frame(atspi_root=0, atspi_path=[0], title=_ALPHA)
    assert backend._atspi_frame_address == pinned_address
    # The fake lacks the mixin's registry seeding; bind the real ones.
    backend._get_roots = types.MethodType(LinuxBackend._get_roots, backend)
    backend._resolve_bound_frame = types.MethodType(
        LinuxBackend._resolve_bound_frame, backend)

    class _Acc:
        def __init__(self, name: str) -> None:
            self._name = name

        def get_name(self):
            return self._name

    class _App(_Acc):
        def get_child_at_index(self, index):
            return _Acc(_ALPHA if index == 0 else None)

        def get_child_count(self):
            return 1

        def get_process_id(self):
            return 77

    class _Desktop:
        def get_child_at_index(self, index):
            return _App("Text Editor")

        def get_child_count(self):
            return 1

    original = real_helpers.Atspi
    real_helpers.Atspi = SimpleNamespace(get_desktop=lambda index: _Desktop())
    try:
        with patch("src.backends.linux._helpers._accessible_address",
                   lambda acc: {"bus_name": "other", "object_path": "/other"}):
            with pytest.raises(RuntimeError) as stale:
                backend._resolve_bound_frame()
    finally:
        real_helpers.Atspi = original
    assert "no longer names" in str(stale.value)
