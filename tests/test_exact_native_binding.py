"""The exact *binding context*: an exactly bound X11 window A keeps its
authority to itself.

A is bound explicitly by ``window_id``. B is a same-process, same-title
sibling. When A closes, B may be observed as navigation context; it never
becomes A - not for reads, captures, retained handles, coordinate, keyboard,
semantic or recovery input - until an explicit attach binds it.

The world below models which XIDs exist and their ``WM_TRANSIENT_FOR``
separately from the accessibility registry, whose snapshot of a dead window
falls through to the only frame left - the exact shape a parent-side gate
must stop.

The native dispatch proofs that used to live here are gone because no
global X11 route is qualified for exact execution, so an exact
request is refused at admission, before any binding probe or effect. What
remains is the binding context itself: stale, inconclusive and
unauthorized-surface refusals, attachment transactions, and the
marking/receipt semantics of a refusal that follows a dispatch.
"""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.backends.linux import _helpers
from src.platform.contracts import AuthorityRefusedError
from tests.test_session import FakeBackend, _session

A, B, D, M = "4194305", "4194306", "4194310", "4194320"


class _World(FakeBackend):
    """One process with same-titled frames A and B; A bound by the test."""

    def __init__(self) -> None:
        super().__init__()
        self.window_id = None
        self.windows = {
            A: {"title": "Same - Text Editor", "transient_for": None, "mapped": True},
            B: {"title": "Same - Text Editor", "transient_for": None, "mapped": True},
        }
        self.focused = A
        self.liveness_override = None
        self.liveness_probes = []
        self.switch_calls = []
        self.dispatches = []
        self.captured = []
        self.snapshot_sources = []

    # -- X server ---------------------------------------------------------
    def native_window_liveness(self, xid):
        self.liveness_probes.append(str(xid))
        if self.liveness_override is not None:
            return self.liveness_override
        return "live" if str(xid) in self.windows else "absent"

    def native_transient_lineage(self, window_id, owner_id, max_hops=6):
        current = str(window_id)
        for _ in range(max_hops):
            owner = (self.windows.get(current) or {}).get("transient_for")
            if owner is None:
                return False
            if str(owner) == str(owner_id):
                return True
            current = str(owner)
        return False

    def destroy(self, xid, focus=None):
        del self.windows[xid]
        if focus is not None:
            self.focused = focus

    def list_windows(self):
        return [
            {
                "window_id": wid,
                "title": row["title"],
                "focused": wid == self.focused,
                "window_type": row.get("window_type", "normal"),
                "modal": row.get("modal", False),
                "transient_for": row["transient_for"],
            }
            for wid, row in self.windows.items()
            if row["mapped"]
        ]

    def switch_window(self, window_id=None, **selector):
        self.switch_calls.append(str(window_id))
        if str(window_id) not in self.windows:
            raise RuntimeError(f"Window not found (window_id={window_id!r})")
        self.window_id = str(window_id)
        return "fake_window"

    def get_window_info(self):
        row = self.windows.get(str(self.window_id))
        if row is None:
            raise RuntimeError("BadWindow")
        return {"window_id": self.window_id, "title": row["title"],
                "focused": self.window_id == self.focused}

    # -- accessibility registry: a dead window's lookup finds the survivor --
    def snapshot_tree(self):
        source = self.window_id if self.window_id in self.windows else next(iter(self.windows))
        self.snapshot_sources.append(source)
        return {"controls": [{
            "automation_id": "save", "name": "Save", "role": "button",
            "bbox": {"left": 10, "top": 10, "width": 80, "height": 24},
        }]}

    def screenshot_region(self, bbox=None):
        self.captured.append(self.window_id)
        return super().screenshot_region(bbox)

    # -- every input primitive is recorded against the surface it reached --
    def click(self, **selector):
        self.dispatches.append(("click", self.window_id))
        return "fake_click"

    def click_at(self, x, y, *, move_delay=0.0):
        self.dispatches.append(("click_at", self.window_id))
        return "fake_click_at"

    def press_key(self, key=""):
        self.dispatches.append(("key", self.window_id, key))
        return "fake_key"

    def set_text(self, text="", **selector):
        self.dispatches.append(("set_text", self.window_id))
        return "fake_set_text"

    def type_text(self, text=""):
        self.dispatches.append(("type_text", self.window_id))
        return "fake_type_text"

    def close_window(self):
        self.dispatches.append(("close_window", self.window_id))


def _body(response):
    return response.get("result", response) if isinstance(response, dict) else response


def _bound(tmp_path, world=None):
    world = world or _World()
    session = _session(tmp_path, world)
    attached = _body(session.process(
        {"command": "attach", "window_id": A, "mode": "best_effort"}))
    assert attached["status"] == "ok"
    assert attached["exact_binding"] == {
        "native_id": int(A), "attachment_epoch": 1, "status": "live"}
    return session, world

def _observe(session):
    session._windows_inventory_ts = 0.0  # the world changed; no 1 s reuse
    with patch("src.vision.ocr.list_text", return_value=[]):
        return _body(session.process({"command": "observe"}))


def _assert_stale(result, world):
    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["error"] == "exact_binding_stale"
    assert result["refusal"]["exact_binding"]["native_id"] == int(A)
    assert result["refusal"]["exact_binding"]["status"] == "stale"


def _no_reach(world, before_captures=0, before_snapshots=0):
    assert world.dispatches == []
    assert world.captured[before_captures:] == []
    assert world.snapshot_sources[before_snapshots:] == []


# 1, 2, 4: A closes; B survives focused or not; observe never projects B as A
@pytest.mark.parametrize("focus", [B, None], ids=["b-focused", "b-unfocused"])
def test_a_closed_b_survives_observe_refuses_and_names_b_only_as_navigation(tmp_path, focus):
    session, world = _bound(tmp_path)
    assert _observe(session)["status"] != "refused"
    captures, snapshots = len(world.captured), len(world.snapshot_sources)
    world.destroy(A, focus=focus)

    result = _observe(session)

    _assert_stale(result, world)
    assert result["next"]["command"] == "windows"  # discovery of a different ID still works
    _no_reach(world, captures, snapshots)
    nav = result["refusal"].get("navigation_observation")
    if focus == B:
        assert nav == {"window_id": B, "title": "Same - Text Editor", "authorized": False}
    status = _body(session.process({"command": "status"}))
    assert status["exact_binding"]["native_id"] == int(A)
    assert status["exact_binding"]["status"] == "stale"
    # no synchronization granted B the binding or the execution surface
    assert B not in world.switch_calls
    session.close()


# 3: a current-window semantic read before any observe cannot pass through B
def test_find_before_observe_cannot_read_the_only_remaining_frame(tmp_path):
    session, world = _bound(tmp_path)
    captures, snapshots = len(world.captured), len(world.snapshot_sources)
    world.destroy(A, focus=B)
    result = _body(session.process({"command": "find", "query": {"name": "Save"}}))
    _assert_stale(result, world)
    _no_reach(world, captures, snapshots)
    # Negative control: ungated, this backend's registry answers from B.
    world.snapshot_tree()
    assert world.snapshot_sources[-1] == B
    session.close()


# 7: retained scene nodes, retained reads and handles are dead with A
def test_retained_node_and_reads_under_stale_a_dispatch_nothing(tmp_path):
    session, world = _bound(tmp_path)
    observation = _observe(session)
    node_id = next(iter(session.scene["nodes"]))
    assert observation["status"] != "refused"
    world.destroy(A, focus=B)
    for request in (
        {"command": "act", "action": {"type": "click", "target": node_id}, "mode": "best_effort"},
        {"command": "act", "action": {"type": "click", "query": {"name": "Save"}}, "mode": "best_effort"},
        {"command": "type", "target": node_id, "text": "marker", "mode": "best_effort"},
        {"command": "get_node", "node_id": node_id},
        {"command": "latest_state"},
        {"command": "scroll_into_view", "target": node_id, "mode": "best_effort"},
    ):
        _assert_stale(_body(session.process(request)), world)
    assert world.dispatches == []
    session.close()


# 8, 9: coordinate and selector-free keyboard input under stale A
@pytest.mark.parametrize(
    "action",
    [{"type": "click", "coords": [15, 15]}, {"type": "press_key", "key": "ctrl+s"}],
    ids=["coordinate", "keyboard"],
)
def test_coordinate_and_keyboard_input_under_stale_a_dispatch_nothing(tmp_path, action):
    session, world = _bound(tmp_path)
    world.destroy(A, focus=B)
    _assert_stale(_body(session.process({"command": "act", "action": action, "mode": "best_effort"})), world)
    assert world.dispatches == []
    session.close()


# 10: recovery input under stale A reaches nothing; a scoped recover(window_id)
# acts on the named window only and never becomes the binding
def test_recover_under_stale_a_dispatches_nothing_and_scoped_recover_does_not_bind(tmp_path):
    session, world = _bound(tmp_path)
    world.windows[M] = {"title": "Unsaved changes", "transient_for": None,
                        "mapped": True, "modal": True, "window_type": "dialog"}
    world.destroy(A, focus=M)
    _assert_stale(_body(session.process({"command": "recover", "mode": "best_effort"})), world)
    assert world.dispatches == []

    scoped = _body(session.process({"command": "recover", "window_id": M, "mode": "best_effort"}))
    assert world.dispatches == [("key", M, "Escape")]
    assert scoped["observation"]["error"] == "exact_binding_stale"
    assert session.exact_binding_state()["native_id"] == int(A)
    _assert_stale(_body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"})), world)
    assert len(world.dispatches) == 1
    session.close()


def test_recover_with_live_a_does_not_let_an_unowned_modal_inherit_authority(tmp_path):
    session, world = _bound(tmp_path)
    world.windows[M] = {"title": "Other", "transient_for": None,
                        "mapped": True, "modal": True, "window_type": "dialog"}
    world.focused = M
    result = _body(session.process({"command": "recover", "mode": "best_effort"}))
    entry = next(row for row in result["dialogs"] if row["window_id"] == M)
    assert entry["dismissed"] is False and "not owned" in entry["error"]
    assert not [d for d in world.dispatches if d[1] == M]
    session.close()


# 11: an owned dialog is visited with A's authority; returning binds nothing
def test_owned_dialog_visit_keeps_live_a_as_the_anchor(tmp_path):
    session, world = _bound(tmp_path)
    world.windows[D] = {"title": "Save As", "transient_for": A, "mapped": True}
    world.focused = D
    observed = _observe(session)
    assert observed["status"] != "refused"
    assert world.window_id == D
    acted = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "Tab"}, "mode": "best_effort"}))
    assert acted["status"] == "ok"
    assert world.dispatches == [("key", D, "Tab")]
    world.destroy(D, focus=A)
    assert _observe(session)["status"] != "refused"
    assert world.window_id == A
    assert session.exact_binding_state() == {
        "native_id": int(A), "attachment_epoch": 1, "status": "live"}
    session.close()


# 12: A disappears mid-visit: stale, and the dialog is not promoted
def test_a_closing_during_owned_dialog_visit_leaves_a_stale_and_dialog_unpromoted(tmp_path):
    session, world = _bound(tmp_path)
    world.windows[D] = {"title": "Save As", "transient_for": A, "mapped": True}
    world.focused = D
    _observe(session)
    assert world.window_id == D
    world.destroy(A)
    _assert_stale(_body(session.process({"command": "act", "action": {"type": "press_key", "key": "Return"}, "mode": "best_effort"})), world)
    _assert_stale(_observe(session), world)
    assert world.dispatches == []
    assert session.exact_binding_state()["native_id"] == int(A)
    session.close()


# unowned modal / sibling focus while A is live: observed, never followed
@pytest.mark.parametrize(
    "extra",
    [
        {"title": "Same - Text Editor", "transient_for": None, "mapped": True},
        {"title": "Alert", "transient_for": None, "mapped": True, "modal": True,
         "window_type": "dialog"},
    ],
    ids=["sibling", "unowned-modal"],
)
def test_live_a_keeps_the_surface_when_an_unowned_window_takes_focus(tmp_path, extra):
    session, world = _bound(tmp_path)
    world.windows[M] = extra
    world.focused = M
    assert _observe(session)["status"] != "refused"
    assert world.window_id == A and M not in world.switch_calls
    assert session._navigation_observation in (None, {"window_id": M, "title": extra["title"], "authorized": False})
    session.close()


def test_a_session_without_an_exact_binding_does_not_follow_an_unowned_modal(tmp_path):
    """Focus and modality do not associate a modal
    with the attachment, with or without an exact binding."""
    world = _World()
    world.window_id = A
    world.windows[M] = {"title": "Alert", "transient_for": None, "mapped": True,
                        "modal": True, "window_type": "dialog"}
    world.focused = M
    session = _session(tmp_path, world)
    session._sync_active_window()
    assert world.window_id == A and M not in world.switch_calls
    session.close()


# 13: explicit reattach to B is a new binding with a new epoch
def test_explicit_reattach_to_b_establishes_fresh_authority(tmp_path):
    session, world = _bound(tmp_path)
    world.destroy(A, focus=B)
    _assert_stale(_observe(session), world)
    attached = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))
    assert attached["exact_binding"] == {
        "native_id": int(B), "attachment_epoch": 2, "status": "live"}
    assert _observe(session)["status"] != "refused"
    acted = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert acted["status"] == "ok" and world.dispatches == [("key", B, "a")]
    session.close()


# 14: a failed reattach preserves the stale A binding untouched
def test_failed_reattach_preserves_the_stale_binding(tmp_path):
    session, world = _bound(tmp_path)
    world.destroy(A, focus=B)
    _observe(session)
    before = session.exact_binding_state()
    failed = _body(session.process({"command": "attach", "window_id": "4194399", "mode": "best_effort"}))
    assert failed.get("attached") is False
    assert session.exact_binding_state() == before == {
        "native_id": int(A), "attachment_epoch": 1, "status": "stale"}
    _assert_stale(_observe(session), world)
    session.close()


# 15 (session): inconclusive refuses without staling or transferring
def test_inconclusive_liveness_refuses_then_recovers_without_transfer(tmp_path):
    session, world = _bound(tmp_path)
    world.liveness_override = "inconclusive"
    result = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert result["error"] == "exact_binding_inconclusive"
    assert world.dispatches == [] and world.liveness_probes[-1] == A
    world.liveness_override = None
    ok = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert ok["status"] == "ok" and world.dispatches == [("key", A, "a")]
    session.close()


# 16 (session): a live unmapped/minimized A is absent from the inventory, not stale
def test_live_minimized_a_missing_from_inventory_is_not_stale(tmp_path):
    session, world = _bound(tmp_path)
    world.windows[A]["mapped"] = False
    world.focused = B
    status = _body(session.process({"command": "status"}))
    assert status["exact_binding"]["status"] == "live"
    assert session.exact_binding_state()["status"] == "live"
    # Whether input may reach an unmapped A is a recipient question, not a
    # liveness one: liveness stays live here.
    session.close()


# 15, 16 (primitive): tri-state against the X server's own target-specific answer
_NO_SUCH = (
    "X Error: 9: Bad Drawable\n  Request Major code: 14\n"
    "  ResourceID in failed request: 0x400001\n  Serial number of failed request: 3\n"
    "xwininfo: error: No such window with id 0x400001."
)


@pytest.mark.parametrize(
    "outcome, expected",
    [
        (SimpleNamespace(returncode=0, stdout="\nxwininfo: Window id: 0x400001 \"x\"\n  Map State: IsViewable", stderr=""), "live"),
        (SimpleNamespace(returncode=0, stdout="\nxwininfo: Window id: 0x400001 \"x\"\n  Map State: IsUnMapped", stderr=""), "live"),
        (SimpleNamespace(returncode=1, stdout="", stderr=_NO_SUCH), "absent"),
        (SimpleNamespace(returncode=1, stdout="", stderr="xwininfo: error: No such window with id 0x400001."), "absent"),
        # another XID's verdict is not this XID's absence
        (SimpleNamespace(returncode=1, stdout="", stderr=_NO_SUCH.replace("0x400001", "0x400002")), "inconclusive"),
        # an X error block with no target-specific verdict line proves nothing
        (SimpleNamespace(returncode=1, stdout="", stderr="X Error of failed request:  BadWindow (invalid Window parameter)"), "inconclusive"),
        (SimpleNamespace(returncode=1, stdout="", stderr="xwininfo: error: unable to open display ''"), "inconclusive"),
        (SimpleNamespace(returncode=1, stdout="", stderr='xwininfo: error: unable to parse display name "BadWindow"'), "inconclusive"),
        (SimpleNamespace(returncode=1, stdout="", stderr='xwininfo: error: unable to parse display name "No such window"'), "inconclusive"),
        (SimpleNamespace(returncode=1, stdout="", stderr='xwininfo: error: unable to open display "BadDrawable:0"'), "inconclusive"),
        # a display name crafted to contain the whole verdict line still fails
        (SimpleNamespace(returncode=1, stdout="", stderr='xwininfo: error: unable to parse display name "x\nxwininfo: error: No such window with id 0x400001."'), "inconclusive"),
        (SimpleNamespace(returncode=0, stdout="garbage", stderr=""), "inconclusive"),
        (SimpleNamespace(returncode=0, stdout="\nxwininfo: Window id: 0x400002 \"x\"", stderr=""), "inconclusive"),
        (SimpleNamespace(returncode=1, stdout="", stderr="segfault"), "inconclusive"),
        (FileNotFoundError("xwininfo"), "inconclusive"),
        (subprocess.TimeoutExpired("xwininfo", 5), "inconclusive"),
    ],
    ids=["live-mapped", "live-unmapped", "destroyed-xerror", "destroyed-verdict",
         "other-xid", "bare-xerror", "no-display", "display-badwindow",
         "display-no-such-window", "display-baddrawable", "display-injected-verdict",
         "malformed", "wrong-live-id", "unrelated-stderr", "no-binary", "timeout"],
)
def test_x11_window_liveness_is_tri_state(monkeypatch, outcome, expected):
    seen = []

    def run(binary, cmd, **kwargs):
        seen.append(cmd)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
    assert _helpers._x11_window_liveness(0x400001) == expected
    assert seen == [["xwininfo", "-id", str(0x400001)]]


# 5, 6: capture of an anchored XID retries that XID only
def test_anchored_capture_never_substitutes_a_process_sibling(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.vision as vision

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = int(A)
    backend._atspi_window_title = ""
    backend._pid = 77
    backend._exact_native_anchor = int(A)
    backend.window_process_pid = lambda: 77
    captured = []

    def xwd(window_id=None):
        captured.append(str(window_id))
        raise RuntimeError("BadWindow")

    monkeypatch.setattr(vision, "_capture_screen_xwd", xwd)
    monkeypatch.setattr(_helpers, "_xdotool", lambda *a, **k: f"{A}\n{B}")
    monkeypatch.setattr("time.sleep", lambda _s: None)
    with pytest.raises(RuntimeError):
        backend._capture_window_xwd()
    with pytest.raises(RuntimeError):
        backend._capture_any_pid_window_xwd()
    assert captured == [A, A]
    assert backend._window_id == int(A)

    # Unanchored, an attached window is captured by its own id just the same:
    # a process sibling never stands in for it.
    backend._exact_native_anchor = None
    captured.clear()
    with pytest.raises(RuntimeError):
        backend._capture_window_xwd()
    assert captured == [A, A]
    assert backend._window_id == int(A)

    # Only with no window attached yet does the process-window search run.
    backend._window_id = None
    monkeypatch.setattr(
        vision, "_capture_screen_xwd",
        lambda window_id=None: (_ for _ in ()).throw(RuntimeError("bad"))
        if str(window_id) in (A, "None") else "frame-B",
    )
    assert backend._capture_window_xwd() == "frame-B"
    assert backend._window_id == int(B)

# Blocker 2 (session): the ownership gap refuses semantic reads, handles and
# query mutations; observe refuses an unmapped exact surface outright.
class _MappedWorld(_World):
    def _window_override_state(self, window_id):
        row = self.windows.get(str(window_id)) or {}
        return {"override_redirect": False, "viewable": bool(row.get("mapped"))}

    def current_window_ownership(self):
        if not self.windows[A]["mapped"]:
            return {"exact": False, "reason": "exact_native_correspondence_unproven"}
        return {"exact": True, "basis": "single_independent_frame"}


def test_unmapped_a_projects_no_exact_semantic_authority(tmp_path):
    session, world = _bound(tmp_path, _MappedWorld())
    assert _observe(session)["status"] != "refused"
    node_id = next(iter(session.scene["nodes"]))
    captures, snapshots = len(world.captured), len(world.snapshot_sources)
    world.windows[A]["mapped"] = False
    world.focused = B

    observed = _observe(session)
    assert observed["error"] == "exact_binding_surface_unmapped"
    found = _body(session.process({"command": "find", "query": {"name": "Save"}, "scope": "current_window"}))
    assert found.get("status") in ("refused", "error") or not found.get("matches")
    for request in (
        {"command": "act", "action": {"type": "click", "target": node_id}, "mode": "best_effort"},
        {"command": "act", "action": {"type": "click", "query": {"name": "Save"}}, "mode": "best_effort"},
        {"command": "act", "action": {"type": "click", "name": "Save", "role": "button"}, "mode": "best_effort"},
    ):
        result = _body(session.process(request))
        assert result["status"] == "refused" and result["outcome"] == "not_applied"
    assert world.dispatches == []
    assert world.captured[captures:] == [] and world.snapshot_sources[snapshots:] == []
    assert session.exact_binding_state()["status"] == "live"
    session.close()


# Blocker 3: a failed explicit attach commits nothing
class _FaultWorld(_World):
    fail_info_for = None

    # The real backend's transactional pair (windows.py _snapshot_binding /
    # _restore_binding), over this fake's execution-target attribute.
    def _snapshot_binding(self):
        return {"window_id": self.window_id}

    def _restore_binding(self, snapshot):
        for key, value in snapshot.items():
            setattr(self, key, value)

    def get_window_info(self):
        if self.fail_info_for is not None and str(self.window_id) == self.fail_info_for:
            raise RuntimeError("injected metadata failure")
        return super().get_window_info()


@pytest.mark.parametrize("stale", [False, True], ids=["live-a", "stale-a"])
def test_attach_failing_after_provisional_switch_rolls_back(tmp_path, stale):
    session, world = _bound(tmp_path, _FaultWorld())
    if stale:
        world.destroy(A, focus=B)
        _observe(session)
    before = session.exact_binding_state()
    world.fail_info_for = B

    failed = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))

    assert B in world.switch_calls  # the provisional switch did happen
    assert failed["attached"] is False and failed["outcome"] == "not_applied"
    assert session.exact_binding_state() == before
    assert session._attachment_epoch == 1
    assert session.backend._exact_native_anchor == int(A)
    assert world.window_id == A  # execution target rolled back
    world.fail_info_for = None
    after = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    if stale:
        _assert_stale(after, world)
        assert world.dispatches == []
    else:
        assert world.dispatches == [("key", A, "a")]
    session.close()


def test_successful_explicit_attach_commits_exactly_once(tmp_path):
    session, world = _bound(tmp_path, _FaultWorld())
    attached = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))
    assert attached["exact_binding"] == {"native_id": int(B), "attachment_epoch": 2, "status": "live"}
    assert session._attachment_epoch == 2
    session.close()


# --------------------------------------------------------------------------
# Re-review Blocker 5: the PUBLIC attach transaction spans the automatic
# observation and the event-stream lifecycle, not only `_attach_impl`.
# --------------------------------------------------------------------------


class _TxnWorld(_FaultWorld):
    """Adds an event watcher per surface and injectable liveness faults."""

    liveness_for = None  # {xid: verdict}

    def __init__(self):
        super().__init__()
        self.watchers = []

    def native_window_liveness(self, xid):
        if self.liveness_for and str(xid) in self.liveness_for:
            self.liveness_probes.append(str(xid))
            return self.liveness_for[str(xid)]
        return super().native_window_liveness(xid)

    def start_event_stream(self, callback, **_kwargs):
        watcher = SimpleNamespace(active=True, window_id=self.window_id, error=None)
        watcher.stop = lambda: setattr(watcher, "active", False)
        self.watchers.append(watcher)
        return watcher



def _assert_a_intact(session, world, epoch=1):
    assert session.exact_binding_state() == {
        "native_id": int(A), "attachment_epoch": epoch, "status": "live"}
    assert session._attachment_epoch == epoch
    assert session.backend._exact_native_anchor == int(A)
    assert world.window_id == A
    active = [w for w in world.watchers if w.active]
    assert [w.window_id for w in active] == [A]  # B's watcher retired
    assert session._event_watcher is active[0]


@pytest.mark.parametrize(("condition", "surface", "code"), [
    ("destroyed", "default", "exact_binding_stale"),
    ("destroyed", "observe:false", "exact_binding_stale"),
    ("revoked", "direct", "exact_binding_stale"),
    ("lost", "compact", "exact_binding_inconclusive"),
])
def test_numeric_attach_uses_attempted_ids_history_before_switching(tmp_path, monkeypatch, condition, surface, code):
    from src.backends.linux import x11_native
    from src.backends.linux.windows import WindowMixin
    from src.mcp_server import McpSessionServer
    from tests.backends.linux.test_pending_close_watch import _Conn, _Server

    class WatchedWorld(_TxnWorld):
        watch_native_anchor = WindowMixin.watch_native_anchor
        _native_attach_history = WindowMixin._native_attach_history

    x = _Server()
    monkeypatch.setattr(x11_native, "NativeX", lambda: _Conn(x))
    world = WatchedWorld()
    session, _ = _bound(tmp_path, world)
    try:
        for _ in range(2):  # a fresh different ID and its continuously watched lifetime
            assert session.process({"command": "attach", "mode": "best_effort", "window_id": B})["attached"]
        binding, stream = session.exact_binding_state(), session._event_watcher
        switches = list(world.switch_calls)
        if condition == "lost":
            world._anchor_watch.close()
        else:
            x.emit(x11_native._DESTROY_NOTIFY, int(A), send_event=condition == "revoked")
        args = {"mode": "best_effort", "window_id": int(A)}
        if surface == "direct":
            reply = session.attach(window_id=int(A))
        elif surface == "compact":
            server = McpSessionServer(session, tool_surface="agent")
            wire = server._call_tool(1, {"name": "attach", "arguments": args})
            reply = json.loads(next(b["text"] for b in wire["result"]["content"] if b["type"] == "text"))
            assert not reply["postcondition"]["requires_observe"]
            assert not reply["postcondition"]["requires_exact_next_replay"]
        else:
            if surface == "observe:false":
                args["observe"] = False
            reply = session.process({"command": "attach", **args})
        assert reply["attached"] is False and reply["binding_preserved"] is True
        assert reply["outcome"] == "not_applied" and reply["refusal"]["code"] == code
        assert reply["next"]["command"] is None and reply["retry_allowed"] is False
        for text in (reply["refusal"]["message"], reply["next"]["reason"]):
            assert A in text and ("Start a new VT-CU session" in text) == (condition == "destroyed")
        assert reply["exact_binding"] == binding == session.exact_binding_state()
        assert world.switch_calls == switches and world.window_id == B
        assert session._event_watcher is stream and stream.active
    finally:
        session.close()


def test_public_attach_refused_by_its_own_observation_restores_a(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    world.liveness_for = {B: "inconclusive"}

    failed = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))

    assert B in world.switch_calls
    assert failed["attached"] is False and failed["status"] == "refused"
    assert failed["error"] == "attach_observation_refused"
    assert failed["next"]["command"] == "windows"  # inconclusive is not a recorded destruction
    assert failed["exact_binding"]["native_id"] == int(A)
    _assert_a_intact(session, world)
    world.liveness_for = None
    _body(session.process({"command": "act", "action": {"type": "press_key", "key": "k"}, "mode": "best_effort"}))
    assert world.dispatches == [("key", A, "k")]  # never B
    session.close()


def test_a_refused_launch_attach_names_the_process_it_left_running(tmp_path):
    """A model relaunched the editor with attach {exe, arguments}; its
    observation was refused and the reply said launched_pid null while the
    process it started kept running past the end of the run."""
    session, world = _bound(tmp_path, _TxnWorld())
    world.liveness_for = {B: "inconclusive"}
    selected = session.attach

    def launching_attach(**kwargs):
        return {**selected(**kwargs), "launched_pid": 4242}
    session.attach = launching_attach

    failed = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))

    assert failed["error"] == "attach_observation_refused" and failed["attached"] is False
    assert failed["launched_pid"] == 4242
    assert failed["outcome"] == "unknown"
    assert "(pid 4242) is still running and is not attached" in failed["refusal"]["message"]
    _assert_a_intact(session, world)
    session.close()


@pytest.mark.parametrize("target", [A, B], ids=["same-as-restored", "different-from-restored"])
def test_stale_attach_guides_a_new_session_for_the_selected_id_without_replay(tmp_path, target):
    from src.mcp_server import McpSessionServer

    session, world = _bound(tmp_path, _TxnWorld())
    server = McpSessionServer(session, tool_surface="agent")
    try:
        # Like a reused XID: the row can be listed and selected, while the
        # destruction watch reports the lifetime being probed as absent.
        world.liveness_for = {target: "absent"}
        rows = _body(session.process({"command": "windows"}))["windows"]
        selector = next(row["attach"] for row in rows if row["window_id"] == target)
        wire = server._call_tool(1, {"name": "attach", "arguments": {**selector, "mode": "best_effort"}})
        assert wire["result"]["isError"] is True
        reply = json.loads(next(b["text"] for b in wire["result"]["content"] if b["type"] == "text"))
        assert reply["error"] == "attach_observation_refused"
        assert reply["refusal"]["code"] == "exact_binding_stale"
        assert reply["attached"] is False and reply["exact_binding"]["native_id"] == int(A)
        assert reply["next"]["command"] is None
        for advice in (reply["refusal"]["message"], reply["next"]["reason"]):
            assert target in advice and "new VT-CU session" in advice
        assert reply["postcondition"]["requires_exact_next_replay"] is False
        assert reply["postcondition"]["requires_observe"] is False
    finally:
        server._dispose()
        session.close()


@pytest.mark.parametrize("selection", ["launch", "window_id"])
def test_a_launch_binds_its_own_window_under_a_destroyed_windows_number(tmp_path, monkeypatch, selection):
    """Mousepad quits when its last tab closes. Started again with attach
    {exe, arguments}, its new window held the number of the window this
    session had watched destroyed, and the attach was refused as stale,
    advising a new session a model cannot open mid-task. The launch now
    binds the window its own process owns; a bare window_id still does not."""
    from src.backends.linux import x11_native
    from src.backends.linux.windows import WindowMixin
    from tests.backends.linux.test_pending_close_watch import _Conn, _Server

    class RelaunchWorld(_TxnWorld):
        watch_native_anchor = WindowMixin.watch_native_anchor
        rewatch_native_anchor = WindowMixin.rewatch_native_anchor
        _native_attach_history = WindowMixin._native_attach_history

        def native_window_liveness(self, xid):
            # The real backend's rule: a watched number is the watch's verdict.
            if int(xid) in (getattr(self, "_anchor_watch_requested", None) or ()):
                status = self._anchor_watch.status(int(xid))
                if status != "continuous":
                    return "absent" if status == "destroyed" else "inconclusive"
            return "live" if str(xid) in self.windows else "absent"

        def launch(self, exe, wait=3.0, arguments=None):
            self._pid = 5151
            # The relaunched editor's window: the server reuses A's number.
            self.windows[A] = {"title": "revised-note.txt - Mousepad",
                               "transient_for": None, "mapped": True, "pid": 5151}
            return self._pid

        def find_window(self, **selector):
            self.window_id = next(wid for wid, row in self.windows.items()
                                  if row.get("pid") == self._pid)

        def _window_pid(self, wid):
            return (self.windows.get(str(wid)) or {}).get("pid")

        def _pid_owns_window(self, window_pid, target_pid=None):
            return window_pid == target_pid

    x = _Server()
    monkeypatch.setattr(x11_native, "NativeX", lambda: _Conn(x))
    session, world = _bound(tmp_path, RelaunchWorld())
    try:
        world.destroy(A)
        x.emit(x11_native._DESTROY_NOTIFY, int(A))
        _assert_stale(_observe(session), world)
        if selection == "launch":
            reply = _body(session.process({"command": "attach", "exe": "mousepad",
                                           "arguments": ["/tmp/revised-note.txt"],
                                           "mode": "best_effort"}))
        else:
            world.launch("mousepad")
            reply = _body(session.process({"command": "attach", "window_id": A,
                                           "mode": "best_effort"}))
        if selection == "window_id":
            assert reply["attached"] is False
            assert reply["refusal"]["code"] == "exact_binding_stale"
            return
        assert reply["status"] == "ok" and reply["attached"] is True
        assert reply["exact_binding"] == {"native_id": int(A), "attachment_epoch": 2, "status": "live"}
        _body(session.process({"command": "act", "action": {"type": "press_key", "key": "k"},
                               "mode": "best_effort"}))
        assert world.dispatches == [("key", A, "k")]
        # The relaunched window's own end is watched like any binding's.
        world.destroy(A)
        x.emit(x11_native._DESTROY_NOTIFY, int(A))
        _assert_stale(_observe(session), world)
    finally:
        session.close()


@pytest.mark.parametrize(
    "exc",
    [RuntimeError("observation failed"), KeyboardInterrupt(), __import__("asyncio").CancelledError()],
    ids=["error", "keyboard-interrupt", "cancelled"],
)
def test_public_attach_unwinding_after_watcher_install_restores_a(tmp_path, exc, monkeypatch):
    session, world = _bound(tmp_path, _TxnWorld())
    observe = session.observe

    def failing_observe(*args, **kwargs):
        if world.window_id == B:  # the automatic observation of the new window
            raise exc
        return observe(*args, **kwargs)

    monkeypatch.setattr(session, "observe", failing_observe)
    with pytest.raises(type(exc)):
        session.process({"command": "attach", "window_id": B, "mode": "best_effort"})
    # B's watcher had been installed before the observation failed.
    assert any(w.window_id == B for w in world.watchers)
    _assert_a_intact(session, world)
    session.close()


def test_public_attach_metadata_failure_restores_watcher_too(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    world.fail_info_for = B
    failed = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))
    assert failed["attached"] is False
    _assert_a_intact(session, world)
    session.close()


def test_public_attach_success_commits_b_once_with_its_watcher(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    attached = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))
    assert attached["status"] == "ok" and attached["observation"]["status"] != "refused"
    assert session.exact_binding_state() == {"native_id": int(B), "attachment_epoch": 2, "status": "live"}
    assert [w.window_id for w in world.watchers if w.active] == [B]
    session.close()


# Deliberate selection: act switch_window / window-form activate bind the
# resolved XID, transactionally; an attach by title binds the XID it resolved.
@pytest.mark.parametrize(
    "action",
    [{"type": "switch_window", "window_id": B}, {"type": "activate", "window_id": B}],
    ids=["switch_window", "activate-window"],
)
def test_act_window_selection_is_a_new_binding(tmp_path, action):
    session, world = _bound(tmp_path, _TxnWorld())
    result = _body(session.process({"command": "act", "action": action, "mode": "best_effort"}))
    assert result["status"] == "ok"
    assert result["selection"]["committed"] is True
    assert session.exact_binding_state() == {"native_id": int(B), "attachment_epoch": 2, "status": "live"}
    _body(session.process({"command": "act", "action": {"type": "press_key", "key": "x"}, "mode": "best_effort"}))
    assert world.dispatches[-1] == ("key", B, "x")
    session.close()


def test_act_window_selection_refused_by_observation_rolls_back(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    world.liveness_for = {B: "inconclusive"}
    result = _body(session.process({"command": "act", "action": {"type": "switch_window", "window_id": B}, "mode": "best_effort"}))
    assert result["selection"]["committed"] is False
    assert result["observation"]["status"] == "refused"
    assert session.exact_binding_state()["native_id"] == int(A)
    assert session._attachment_epoch == 1 and world.window_id == A
    session.close()


def test_attach_by_title_binds_the_resolved_xid_not_the_predicate(tmp_path):
    class _TitleWorld(_TxnWorld):
        def find_window(self, title=None, **_selector):
            match = [w for w, r in self.windows.items() if r["title"] == title]
            if len(match) != 1:
                raise RuntimeError("ambiguous or absent")
            self.window_id = match[0]

    session, world = _bound(tmp_path, _TitleWorld())
    world.windows[D] = {"title": "Other Editor", "transient_for": None, "mapped": True}
    attached = _body(session.process({"command": "attach", "title": "Other Editor", "mode": "best_effort"}))
    assert attached["exact_binding"] == {"native_id": int(D), "attachment_epoch": 2, "status": "live"}
    # Later identity is D itself, never "whatever is titled Other Editor".
    world.destroy(D, focus=B)
    world.windows[M] = {"title": "Other Editor", "transient_for": None, "mapped": True}
    refused = _observe(session)
    assert refused["error"] == "exact_binding_stale"
    assert refused["refusal"]["exact_binding"]["native_id"] == int(D)
    assert M not in world.switch_calls
    session.close()


# --------------------------------------------------------------------------
# Re-review Blocker 6: a refusal after dispatch never rewrites the dispatch.
# --------------------------------------------------------------------------


class _MarkingWorld(_TxnWorld):
    """Primitives mark the dispatch scope, as the real backend's do."""

    stale_after_key = False

    def press_key(self, key=""):
        from src.platform.dispatch_scope import mark

        mark()
        result = super().press_key(key)
        if self.stale_after_key:
            self.liveness_override = "inconclusive"
        return result


def test_pre_dispatch_refusal_is_not_applied_and_dispatches_nothing(tmp_path):
    session, world = _bound(tmp_path, _MarkingWorld())
    world.liveness_override = "inconclusive"
    result = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert result["status"] == "refused" and result["outcome"] == "not_applied"
    # A wholly empty NO carries no execution record (the contract reads absence as NO).
    assert not result.get("dispatched") and "execution" not in result
    assert world.dispatches == []
    session.close()


def test_applied_action_then_observation_refusal_keeps_the_applied_result(tmp_path):
    session, world = _bound(tmp_path, _MarkingWorld())
    world.stale_after_key = True
    result = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert world.dispatches == [("key", A, "a")]
    assert result["status"] == "ok" and result["outcome"] == "applied"
    assert result["execution"]["primary"]["dispatched"] is True
    assert result["observation"]["status"] == "refused"
    assert result["observation"]["error"] == "exact_binding_inconclusive"
    assert "Nothing was dispatched" not in json.dumps({k: v for k, v in result.items() if k != "observation"})
    session.close()


class _ClosingDialogWorld(_MarkingWorld):
    """A is a Save dialog, a window of its own; Return presses its Save,
    which closes the window."""

    def __init__(self) -> None:
        super().__init__()
        self.windows[A]["title"] = "Save as..."

    def press_key(self, key=""):
        result = super().press_key(key)
        if key == "Return":
            self.destroy(A, focus=B)
        return result


def test_an_action_that_closes_its_bound_window_lists_that_window_closed(tmp_path):
    """FeatherPad runs bound to the Save dialog pressed Save with
    `expect: {window_closed: "Save as..."}`: the dialog closed and the file
    was saved, but the observation after it was refused, the window being
    gone, the effects listed nothing closed, and the reply said error. A
    bound window that a fresh read proves gone is the window that closed; one
    whose read is inconclusive is claimed by nothing."""
    from src.mcp_agent_results import _project_agent_result

    request = {"command": "act", "mode": "best_effort",
               "action": {"type": "press_key", "key": "Return"},
               "expect": {"window_closed": "Save as...", "popup_closed": "Save as..."}}
    session, world = _bound(tmp_path, _ClosingDialogWorld())
    result = _body(session.process(dict(request)))
    assert result["observation"]["error"] == "exact_binding_stale"
    assert [entry["title"] for entry in result["effects"]["windows_closed"]] == ["Save as..."]
    assert result["expectations"]["expectations_met"] is True
    assert _project_agent_result("act", result, repeats={})["status"] == "ok"
    session.close()

    session, world = _bound(tmp_path / "inconclusive", _MarkingWorld())
    world.stale_after_key = True
    unproven = _body(session.process(dict(request)))
    assert unproven["observation"]["error"] == "exact_binding_inconclusive"
    assert not unproven["effects"]["windows_closed"]
    assert unproven["expectations"]["expectations_met"] is False
    session.close()


def test_refusal_after_auxiliary_dispatch_is_unknown_not_not_applied(tmp_path, monkeypatch):
    from src.platform.dispatch_scope import AUXILIARY, mark

    session, world = _bound(tmp_path, _MarkingWorld())

    def act_then_refused(*_a, **_k):
        mark(ownership=AUXILIARY)  # e.g. a modifier release reached A
        raise session._exact_binding_error("exact_binding_inconclusive")

    monkeypatch.setattr(session, "act", act_then_refused)
    result = _body(session.process({"command": "act", "action": {"type": "press_key", "key": "a"}, "mode": "best_effort"}))
    assert result["outcome"] == "unknown" and result["retry_allowed"] is False
    assert result["execution"]["auxiliary"]["dispatched"] is True
    assert result["execution"]["retry_safe"] is False
    # After a dispatch the refusal describes the remainder: never the
    # pre-dispatch `refusal` label the agent projection rejects.
    assert "refusal" not in result and result["later_refusal"]["after_dispatch"] is True
    assert "Nothing was dispatched" not in result["later_refusal"]["message"]
    from src.mcp_agent_results import _project_agent_result

    postcondition = _project_agent_result("act", result)["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
        "unknown", False, True)
    session.close()


# Scoped recovery: an interrupted visit leaves no temporary execution surface.
def test_scoped_recover_interrupted_restores_the_bound_surface(tmp_path):
    class _InterruptWorld(_World):
        def press_key(self, key=""):
            if self.window_id == M:
                raise KeyboardInterrupt()
            return super().press_key(key)

    session, world = _bound(tmp_path, _InterruptWorld())
    world.windows[M] = {"title": "Unsaved", "transient_for": None, "mapped": True,
                        "modal": True, "window_type": "dialog"}
    with pytest.raises(KeyboardInterrupt):
        session.process({"command": "recover", "window_id": M, "mode": "best_effort"})
    assert world.window_id == A
    assert getattr(session.backend, "_scoped_input_recipient", None) is None
    assert session.exact_binding_state()["native_id"] == int(A)
    session.close()

def test_refused_attach_after_native_activation_is_not_a_clean_not_applied(tmp_path):
    class _ActivatingWorld(_TxnWorld):
        def switch_window(self, window_id=None, **selector):
            from src.platform.dispatch_scope import mark

            mark()  # the real switch activates the window natively
            return super().switch_window(window_id=window_id, **selector)

    session, world = _bound(tmp_path, _ActivatingWorld())
    world.liveness_for = {B: "inconclusive"}
    failed = _body(session.process({"command": "attach", "window_id": B, "mode": "best_effort"}))
    assert failed["attached"] is False and failed["error"] == "attach_observation_refused"
    assert failed["execution"]["primary"]["dispatched"] is True
    assert failed["outcome"] == "unknown"  # never not_applied beside a real dispatch
    assert "activation was sent" in failed["refusal"]["message"]
    _assert_a_intact(session, world)
    session.close()


# ==========================================================================
# Third review. Every case below delivers through the model's own routing
# (input regions, frame-internal stacking, active grabs, pointer warps) and
# is checked against where the MODEL put the events.
# ==========================================================================
def test_markerless_b_gets_no_semantic_mutation_under_a(tmp_path):
    """Session boundary: an inexact ownership answer refuses the query
    mutation before any dispatch."""
    class _Unproven(_World):
        def current_window_ownership(self):
            return {"exact": False, "reason": "exact_native_correspondence_unproven",
                    "other_windows": [int(B)]}

    session, world = _bound(tmp_path, _Unproven())
    _observe(session)
    result = _body(session.process({"command": "act", "action": {
        "type": "click", "name": "Save", "role": "button"}, "mode": "best_effort"}))
    assert result["status"] == "refused" and result["outcome"] == "not_applied"
    assert world.dispatches == []
    session.close()


# 4. The public selection transaction reaches response finalization.
def _fail_journal(monkeypatch, session, exc=RuntimeError("journal disk full")):
    real = session._runjournal.record_response

    def failing(rj_id, command, response, **kwargs):
        if command in ("attach", "act"):
            raise exc
        return real(rj_id, command, response, **kwargs)

    monkeypatch.setattr(session._runjournal, "record_response", failing)


@pytest.mark.parametrize(
    "exc", [RuntimeError("journal disk full"), KeyboardInterrupt()], ids=["error", "interrupt"])
def test_attach_journal_failure_after_selecting_b_restores_a(tmp_path, monkeypatch, exc):
    session, world = _bound(tmp_path, _TxnWorld())
    _fail_journal(monkeypatch, session, exc)
    with pytest.raises(type(exc)):
        session.process({"command": "attach", "window_id": B, "mode": "best_effort"})
    assert B in world.switch_calls and any(w.window_id == B for w in world.watchers)
    _assert_a_intact(session, world)
    monkeypatch.undo()
    _body(session.process({"command": "act", "action": {"type": "press_key", "key": "k"}, "mode": "best_effort"}))
    assert world.dispatches == [("key", A, "k")]
    session.close()


def test_switch_window_journal_failure_restores_a(tmp_path, monkeypatch):
    session, world = _bound(tmp_path, _TxnWorld())
    _fail_journal(monkeypatch, session)
    with pytest.raises(RuntimeError):
        session.process({"command": "act", "action": {"type": "switch_window", "window_id": B}, "mode": "best_effort"})
    _assert_a_intact(session, world)
    session.close()


def test_attach_ledger_finalization_failure_restores_a(tmp_path, monkeypatch):
    session, world = _bound(tmp_path, _TxnWorld())
    def failing_record(*_a, **_k):
        raise RuntimeError("ledger")

    monkeypatch.setattr(session, "ledger", SimpleNamespace(record=failing_record, snapshot=lambda: None))
    with pytest.raises(RuntimeError):
        session.process({"command": "attach", "window_id": B, "mode": "best_effort"})
    _assert_a_intact(session, world)
    session.close()


def test_direct_attach_popup_settlement_failure_restores_a(tmp_path, monkeypatch):
    session, world = _bound(tmp_path, _TxnWorld())
    real = session._settle_popup_authority_after_attach
    calls = []

    def failing():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("popup settlement failed")
        return real()

    monkeypatch.setattr(session, "_settle_popup_authority_after_attach", failing)
    with pytest.raises(RuntimeError):
        session.attach(window_id=B)
    _assert_a_intact(session, world)
    session.close()


def test_direct_attach_success_commits_once(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    result = session.attach(window_id=B)
    assert result["exact_binding"] == {"native_id": int(B), "attachment_epoch": 2, "status": "live"}
    assert session._attachment_epoch == 2
    session.close()


# 5. Direct public persistent selection binds at the method boundary.
@pytest.mark.parametrize(
    "action",
    [{"type": "switch_window", "window_id": B}, {"type": "activate", "window_id": B}],
    ids=["switch_window", "activate-window"],
)
def test_direct_act_selection_binds_the_resolved_xid_once(tmp_path, action):
    session, world = _bound(tmp_path, _TxnWorld())
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act(action)
    assert result["status"] == "ok"
    assert session.exact_binding_state() == {"native_id": int(B), "attachment_epoch": 2, "status": "live"}
    _body(session.process({"command": "act", "action": {"type": "press_key", "key": "x"}, "mode": "best_effort"}))
    assert world.dispatches[-1] == ("key", B, "x")
    session.close()


def test_direct_act_selection_refused_by_its_observation_rolls_back(tmp_path):
    session, world = _bound(tmp_path, _TxnWorld())
    world.liveness_for = {B: "inconclusive"}
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act({"type": "switch_window", "window_id": B})
    assert result["observation"]["status"] == "refused"
    _assert_a_intact(session, world)
    session.close()


def test_direct_act_selection_interrupted_rolls_back(tmp_path, monkeypatch):
    session, world = _bound(tmp_path, _TxnWorld())
    monkeypatch.setattr(session, "observe", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        session.act({"type": "switch_window", "window_id": B})
    _assert_a_intact(session, world)
    session.close()

def test_ambiguous_attach_refuses_and_keeps_a_bound(tmp_path):
    class _AmbiguousWorld(_TxnWorld):
        def find_window(self, **_selector):
            self._ambiguous_title_matches = [{"window_id": A, "pid": 77}, {"window_id": B, "pid": 77}]
            raise RuntimeError("Could not find window; ambiguous title matches")

    session, world = _bound(tmp_path, _AmbiguousWorld())
    failed = _body(session.process({"command": "attach", "pid": 77, "mode": "best_effort"}))
    assert failed["attached"] is False and failed["error"] == "ambiguous_window"
    _assert_a_intact(session, world)
    session.close()


# 6. Direct scoped recovery owns its cleanup.
def test_direct_scoped_recover_interrupted_restores_the_bound_surface(tmp_path):
    class _InterruptWorld(_World):
        def press_key(self, key=""):
            if self.window_id == M:
                raise KeyboardInterrupt()
            return super().press_key(key)

    session, world = _bound(tmp_path, _InterruptWorld())
    world.windows[M] = {"title": "Unsaved", "transient_for": None, "mapped": True,
                        "modal": True, "window_type": "dialog"}
    with pytest.raises(KeyboardInterrupt):
        session.recover(window_id=M)  # no dispatcher wrapper
    assert world.window_id == A
    assert getattr(session.backend, "_scoped_input_recipient", None) is None
    assert session.exact_binding_state()["native_id"] == int(A)
    session.close()


# 7. A refused temporary visit does not strand the execution surface.
class _GatedWorld(_TxnWorld):
    """Its input primitives refuse, as a Layer-2 effect sink does under the
    exact-authority contract, on a surface the operation's grant does not
    cover."""

    def press_key(self, key=""):
        if self.window_id != A and not self.native_transient_lineage(self.window_id, A):
            raise AuthorityRefusedError(
                "authority_target_mismatch", "surface without A's authority")
        return super().press_key(key)


def test_refused_dismiss_visit_returns_to_live_a(tmp_path):
    session, world = _bound(tmp_path, _GatedWorld())
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = _body(session.process({"command": "act", "action": {
            "type": "dismiss_dialog", "window_id": B}, "observe": False,
            "mode": "best_effort"}))
    assert result["status"] != "ok" and world.dispatches == []
    assert world.window_id == A  # not left on B
    observed = _observe(session)
    assert observed.get("status") != "refused"
    session.close()


def test_observe_resynchronizes_a_stranded_surface_to_live_a(tmp_path):
    session, world = _bound(tmp_path, _GatedWorld())
    world.window_id = B  # left there by some refused visit
    observed = _observe(session)
    assert observed.get("status") != "refused"
    assert world.window_id == A
    assert session.exact_binding_state()["native_id"] == int(A)
    session.close()


# 8. Composite operations keep completed stages when a later observation
# refuses: the write stays applied, the submit stays explicitly unattempted.
class _FormWorld(_MarkingWorld):
    def __init__(self):
        super().__init__()
        self.with_input = True
        self.focused_control = True

    def snapshot_tree(self):
        self.snapshot_sources.append(self.window_id)
        tree = FakeBackend.snapshot_tree(self)
        for control in tree["controls"]:
            if control.get("role") == "textbox":
                control["role"] = "edit"  # fill_form's Linux input role
        return tree

    def set_text(self, text="", **selector):
        from src.platform.dispatch_scope import mark

        mark()
        self.dispatches.append(("set_text", self.window_id))
        self.text_value = text
        self.liveness_override = "inconclusive"  # the next observation refuses
        return "fake_set_text"


def _assert_write_kept_submit_unattempted(result, world):
    assert world.dispatches == [("set_text", A)]
    assert world.click_calls == []  # the submit never ran
    assert result["status"] == "error" and result["error"] == "pre_submit_observation_refused"
    assert result["observation"]["status"] == "refused"
    assert result["observation"]["stage"] == "pre_submit_observation"
    assert result["submit"]["attempted"] is False
    assert result["submit"]["result"]["status"] == "not_attempted"
    assert result["execution"]["primary"]["dispatched"] is True
    assert result["execution"]["retry_safe"] is False
    assert result.get("outcome") not in ("not_applied", "unknown")


def test_type_write_then_refused_pre_submit_observation_keeps_the_write(tmp_path):
    session, world = _bound(tmp_path, _FormWorld())
    _observe(session)
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = _body(session.process({
            "command": "type", "query": {"name": "Ask the Security Agent"}, "text": "hello",
            "submit": {"button": {"name": "Agent Tools", "role": "button"}}, "settle": 0,
            "mode": "best_effort"}))
    assert result["enter"]["status"] == "ok"
    _assert_write_kept_submit_unattempted(result, world)
    session.close()


def test_fill_form_write_then_refused_pre_submit_observation_keeps_the_fields(tmp_path):
    session, world = _bound(tmp_path, _FormWorld())
    _observe(session)
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = _body(session.process({
            "command": "fill_form", "fields": {"Ask the Security Agent": "hello"},
            "submit": {"button": {"name": "Agent Tools", "role": "button"}},
            "mode": "best_effort"}))
    assert result["field_results"][0]["verified"] is True
    assert result["fields_filled"] == 1
    _assert_write_kept_submit_unattempted(result, world)
    session.close()

