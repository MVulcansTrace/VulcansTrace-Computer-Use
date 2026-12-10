"""Visual authority must fail closed without erasing acknowledged/unknown input."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import io
import json
import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from tests.authority_helpers import best_effort_operation

from src.backends.linux import mutter_visual as visual


ROOT = (":1.2", "/window")
BUTTON = (":1.2", "/cancel")
TARGET = {"compositor_instance": "03a18913-a3c2-4831-a630-c3697800747d", "window_id": "7"}
PIXELS = b"unchanged native pixels"


class NativeAction:
    def __init__(self):
        self.calls = 0
        self.lose_reply = False

    def call_sync(self, *args):
        self.calls += 1
        if self.lose_reply:
            raise TimeoutError("reply lost after native dispatch")
        return SimpleNamespace(unpack=lambda: (True,))


class ReadySession(visual.MutterVisualSession):
    """Replace native reads/transport, leaving admission and dispatch intact."""

    def __init__(self):
        super().__init__(bus_address="unix:path=/unused-test-bus")
        self.transport = NativeAction()
        self._a11y: Any = SimpleNamespace(_connection=self.transport, close=lambda: None)
        self.bus_id = "original-accessibility-bus"
        self.release_error = False
        self.keyboard_calls = []
        self.keyboard_outcome = "applied"
        self.keyboard_reply_lost = False
        self.post_error = False
        self.reparent_after_png = False
        window = {
            "target": TARGET, "client_type": "wayland", "pid": 123,
            "a11y_address": {"bus_name": ROOT[0], "object_path": ROOT[1]},
            "frame": {"x": 50, "y": 30, "width": 100, "height": 80},
            "buffer": {"x": 36, "y": 18, "width": 128, "height": 106},
        }
        self.receipt = {
            "target": TARGET, "binding_id": "retained-binding", "window": window,
            "frame": {"width": 128, "height": 106},
        }
        self.inventory = {"compositor_instance": TARGET["compositor_instance"], "windows": [window]}
        self.nodes: dict[tuple[str, str], dict[str, Any]] = {
            ROOT: {"parent": (ROOT[0], "/application"), "name": "Window", "rect": (0, 0, 100, 80),
                   "actions": (), "state": 0, "child_count": 1},
            BUTTON: {"parent": ROOT, "name": "Cancel", "rect": (0, 0, 10, 10),
                     "actions": (("click", "", ""),), "state": (1 << 24) | (1 << 25), "child_count": 0},
        }
        self._lease = {
            "kind": "image",
            "receipt": self.receipt, "owner": ":1.1", "pin": self._pin(),
            "token": "selection", "a11y_bus_id": self.bus_id,
            "nodes": deepcopy(self.nodes), "digest": hashlib.sha256(PIXELS).digest(),
        }

    def _connect(self):
        pass

    def _pin(self):
        return (":1.1", ":1.1", 99)

    def list_windows(self):
        return self.inventory

    def _json(self, owner, method, arguments=(), *, cleanup=False):
        if method in {"Focus", "Key"}:
            self.keyboard_calls.append((method, arguments))
            if self.keyboard_reply_lost:
                raise TimeoutError("native keyboard reply lost after dispatch")
            if method == "Focus":
                return {"status": "ok", "outcome": "applied", "dispatched": True,
                        "focus_verified": True, "keyboard_token": "keyboard", "keys": ["Ctrl+L", "Return"]}
            return {"status": "ok", "outcome": self.keyboard_outcome,
                    "code": "keyboard_dispatch_stopped", "dispatched": True}
        if method in {"Bind", "Validate"}:
            return self.receipt
        if method == "Release":
            if self.release_error:
                raise OSError("release failed")
            return {}
        if method == "ListWindows":
            if self.post_error and self.transport.calls:
                raise OSError("post-input inventory unavailable")
            return self.inventory
        raise AssertionError(method)

    def _connect_a11y(self, receipt):
        return self.bus_id

    def _tree(self, receipt):
        return deepcopy(self.nodes)

    def _node(self, address):
        return deepcopy(self.nodes[address])

    def _rpc(self, owner, path, interface, method, signature="()", values=()):
        if method == "GetAccessibleAtPoint":
            return (BUTTON,)
        raise AssertionError(method)

    def _png(self, owner, binding_id):
        if self.reparent_after_png:
            self.nodes[BUTTON]["parent"] = (ROOT[0], "/other_window")
        return PIXELS, self.receipt


@pytest.fixture
def session(monkeypatch):
    # Keep the native-boundary tests independent of installed PyGObject/libatspi.
    gi: Any = ModuleType("gi")
    repository: Any = ModuleType("gi.repository")
    repository.Gio = SimpleNamespace(
        DBusCallFlags=SimpleNamespace(NONE=0), dbus_is_unique_name=lambda name: name.startswith(":"),
    )
    repository.GLib = SimpleNamespace(Variant=lambda signature, values: values, VariantType=lambda signature: signature)
    gi.repository = repository
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repository)
    current = ReadySession()
    yield current
    current.close()


def test_buffer_offsets_select_the_native_control(session):
    # Image (19,17) is native WINDOW (5,5), not a global or buffer coordinate.
    with best_effort_operation("compositor_click"):
        result, _, _ = session.click("selection", 19, 17)
    assert result["outcome"] == "applied"
    assert result["control"]["object_path"] == BUTTON[1]
    assert session.transport.calls == 1


def test_unproven_buffer_scaling_refuses_before_native_action(session):
    session.receipt["frame"]["width"] *= 2
    with pytest.raises(visual.VisualSelectionError) as refusal:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert refusal.value.code == "geometry_unproven"
    assert refusal.value.outcome == "not_applied"
    assert session.transport.calls == 0


def test_duplicate_published_roots_refuse_before_action(session):
    sibling = deepcopy(session.receipt["window"])
    sibling["target"] = {**TARGET, "window_id": "8"}
    session.inventory["windows"].append(sibling)
    with pytest.raises(visual.VisualSelectionError) as refusal:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert refusal.value.code == "a11y_binding_ambiguous"
    assert refusal.value.outcome == "not_applied"
    assert session.transport.calls == 0


def test_accessibility_bus_replacement_invalidates_old_authority(session):
    session.bus_id = "replacement-with-the-same-shaped-object-addresses"
    with pytest.raises(visual.VisualSelectionError) as refusal:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert refusal.value.code == "selection_stale"
    assert session.transport.calls == 0


def test_reparenting_after_pixel_check_refuses_and_consumes_authority(session):
    session.reparent_after_png = True
    with pytest.raises(visual.VisualSelectionError) as refusal:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert refusal.value.code == "selection_stale"
    with pytest.raises(visual.VisualSelectionError) as replay:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert replay.value.code == "selection_consumed"
    assert session.transport.calls == 0


def test_lost_action_reply_stays_terminal_despite_failed_release(session):
    session.transport.lose_reply = True
    session.release_error = True
    with pytest.raises(visual.VisualSelectionError) as lost:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert lost.value.code == "dispatch_unknown"
    assert lost.value.outcome == "unknown"
    with pytest.raises(visual.VisualSelectionError) as retry:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert retry.value.outcome == "unknown"
    with pytest.raises(visual.VisualSelectionError) as rearm:
        session.observe(TARGET)
    assert rearm.value.outcome == "unknown"
    assert session.transport.calls == 1


def test_acknowledged_input_survives_post_observation_and_release_errors(session):
    session.post_error = True
    session.release_error = True
    with best_effort_operation("compositor_click"):
        result, _, _ = session.click("selection", 19, 17)
    assert result["outcome"] == "applied"
    assert result["dispatched"] is True
    assert "post_observation_error" in result
    assert "cleanup_error" in result
    assert session.transport.calls == 1


def test_cli_artifact_failure_cannot_report_acknowledged_input_as_unapplied(session, monkeypatch, capsys):
    from src import cli
    import src.backends.linux.compositor_artifacts as compositor_artifacts

    monkeypatch.setattr(visual, "MutterVisualSession", lambda: session)
    monkeypatch.setattr(sys, "stdin", io.StringIO(
        json.dumps({"command": "click", "mode": "best_effort", "capture_id": "selection", "x": 19, "y": 17})
        + '\n{"command":"close"}\n'
    ))

    def disk_full(*args, **kwargs):
        raise OSError("disk full")

    # The writer lives in the shared chooser adapter; the CLI imports it at
    # call time, so patching the canonical module covers every caller.
    monkeypatch.setattr(compositor_artifacts, "write_compositor_capture", disk_full)
    assert cli.main(["compositor-session"]) == 0
    replies = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    action = next(row for row in replies if row.get("capture_id") == "selection")
    assert action["outcome"] == "applied"
    assert action["dispatched"] is True
    assert "post_capture_error" in action
    assert session.transport.calls == 1


def prepare_actions(session):
    session.nodes[ROOT]["actions"] = (("win.close", "Close", ""), ("win.open", "Open", ""))
    session.nodes[ROOT]["state"] = visual._SHOWING | visual._SENSITIVE
    return session.actions(TARGET)["action_token"]


def test_native_action_names_never_fuzz_match_and_refusals_consume_tokens(session):
    token = prepare_actions(session)
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_invoke"):
            session.invoke(token, "open")
    assert refused.value.code == "action_not_advertised"
    assert refused.value.outcome == "not_applied"
    with pytest.raises(visual.VisualSelectionError) as replay:
        with best_effort_operation("compositor_invoke"):
            session.invoke(token, "win.open")
    assert replay.value.code == "selection_consumed"
    assert session.transport.calls == 0


def test_reordered_catalog_cannot_dispatch_the_old_action_index(session):
    token = prepare_actions(session)
    session.nodes[ROOT]["actions"] = tuple(reversed(session.nodes[ROOT]["actions"]))
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_invoke"):
            session.invoke(token, "win.open")
    assert refused.value.code == "selection_stale"
    assert session.transport.calls == 0


def test_duplicate_root_actions_refuse_discovery(session):
    prepare_actions(session)
    session.nodes[ROOT]["actions"] = (("win.open", "", ""), ("win.open", "", ""))
    with pytest.raises(visual.VisualSelectionError) as refused:
        session.actions(TARGET)
    assert refused.value.code == "native_actions_ambiguous"
    assert session.transport.calls == 0


def test_image_authority_and_action_authority_are_not_interchangeable(session):
    with pytest.raises(visual.VisualSelectionError) as image:
        with best_effort_operation("compositor_invoke"):
            session.invoke("selection", "win.open")
    assert image.value.code == "selection_token_mismatch"
    token = prepare_actions(session)
    with pytest.raises(visual.VisualSelectionError) as catalog:
        with best_effort_operation("compositor_click"):
            session.click(token, 19, 17)
    assert catalog.value.code == "selection_token_mismatch"
    assert session.transport.calls == 0


def test_named_action_lost_reply_blocks_every_native_input_route(session):
    token = prepare_actions(session)
    session.transport.lose_reply = True
    session.release_error = True
    with pytest.raises(visual.VisualSelectionError) as lost:
        with best_effort_operation("compositor_invoke"):
            session.invoke(token, "win.open")
    assert lost.value.outcome == "unknown"
    for operation in (
        lambda: session.invoke(token, "win.close"),
        lambda: session.click("selection", 19, 17),
        lambda: session.actions(TARGET),
        lambda: session.observe(TARGET),
        lambda: session.focus(TARGET),
        lambda: session.key("keyboard", "Return"),
    ):
        with pytest.raises(visual.VisualSelectionError) as replay:
            operation()
        assert replay.value.outcome == "unknown"
    assert session.transport.calls == 1


def test_named_action_acknowledgement_survives_post_read_and_release_failure(session):
    token = prepare_actions(session)
    session.post_error = True
    session.release_error = True
    with best_effort_operation("compositor_invoke"):
        result = session.invoke(token, "win.open")
    assert result["outcome"] == "applied"
    assert result["postcondition"]["verified"] is False
    assert result["postcondition"]["retry_allowed"] is False
    assert session.transport.calls == 1


def test_named_action_receipt_orients_only_where_a_route_was_proven(session):
    session.nodes[ROOT]["actions"] = (("page.begin-replace", "Replace", ""), ("win.open", "Open", ""))
    session.nodes[ROOT]["state"] = visual._SHOWING | visual._SENSITIVE
    with best_effort_operation("compositor_invoke"):
        replace = session.invoke(session.actions(TARGET)["action_token"], "page.begin-replace")
    assert replace["outcome"] == "applied"
    assert replace["orientation"] == visual.ACTION_ORIENTATION["page.begin-replace"]
    assert "compositor focus before typing" in replace["orientation"]
    assert "document edit" not in replace["orientation"]
    with best_effort_operation("compositor_invoke"):
        plain = session.invoke(session.actions(TARGET)["action_token"], "win.open")
    assert plain["outcome"] == "applied"
    assert "orientation" not in plain

def test_keyboard_authority_does_not_borrow_a_missing_accessibility_root(session):
    session.receipt["window"]["a11y_address"] = None
    with best_effort_operation("compositor_focus"):
        result, png, _ = session.focus(TARGET)
    assert png == PIXELS
    assert result["postcondition"]["verified"] is False
    token = result["keyboard_token"]
    with best_effort_operation("compositor_key"):
        applied, _, _ = session.key(token, "Ctrl+L")
    assert applied["outcome"] == "applied"
    assert session.transport.calls == 0
    with pytest.raises(visual.VisualSelectionError) as replay:
        with best_effort_operation("compositor_key"):
            session.key(token, "Ctrl+L")
    assert replay.value.code == "selection_consumed"
    assert [method for method, _ in session.keyboard_calls] == ["Focus", "Key"]


def test_repainted_window_keeps_keyboard_authority_but_a_new_buffer_does_not(session, monkeypatch):
    """The GTK picker repaints a row highlight after every
    accepted key, so a byte-exact pixel digest refused ~60% of advertised
    focus->key pairs (19/29 model-free). A key targets the window holding
    focus, not an image: appearance may change, exact window identity may not."""
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    monkeypatch.setattr(session, "_png", lambda *args: (b"new window pixels", session.receipt))
    with best_effort_operation("compositor_key"):
        applied, _, _ = session.key(focus["keyboard_token"], "Ctrl+L")
    assert applied["outcome"] == "applied"
    assert [method for method, _ in session.keyboard_calls] == ["Focus", "Key"]

    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    moved = deepcopy(session.receipt)
    moved["window"]["buffer"] = "replaced"
    session.receipt = moved
    with pytest.raises(visual.VisualSelectionError) as stale:
        with best_effort_operation("compositor_key"):
            session.key(focus["keyboard_token"], "Ctrl+L")
    assert stale.value.code == "selection_stale"
    assert [method for method, _ in session.keyboard_calls] == ["Focus", "Key", "Focus"]

def test_keyboard_tokens_cannot_authorize_image_clicks(session):
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    with pytest.raises(visual.VisualSelectionError) as wrong_route:
        with best_effort_operation("compositor_click"):
            session.click(focus["keyboard_token"], 19, 17)
    assert wrong_route.value.code == "selection_token_mismatch"
    with pytest.raises(visual.VisualSelectionError) as consumed:
        with best_effort_operation("compositor_key"):
            session.key(focus["keyboard_token"], "Ctrl+L")
    assert consumed.value.code == "selection_consumed"
    assert session.transport.calls == 0


def test_focus_image_failure_preserves_applied_focus_without_authority(session, monkeypatch):
    def unavailable(*args):
        raise OSError("capture failed after confirmed native focus")

    monkeypatch.setattr(session, "_png", unavailable)
    with best_effort_operation("compositor_focus"):
        focus, png, _ = session.focus(TARGET)
    assert focus["outcome"] == "applied"
    assert focus["dispatched"] is True
    assert png is None and "keyboard_token" not in focus
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_key"):
            session.key("keyboard", "Ctrl+L")
    assert refused.value.code == "selection_consumed"
    assert [method for method, _ in session.keyboard_calls] == ["Focus"]

def test_capture_names_the_keyboard_token_it_supersedes_and_the_key_refusal_says_so(session, monkeypatch):
    """A Ctrl+F token was minted, then a
    prepare_click capture took the single lease slot, and the key was refused
    with only 'focus and capture before a key'. The capture must name the
    token it voided and the refusal must say what voided it."""
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    token = focus["keyboard_token"]
    # The fixture seeds an image lease; focus over it says so.
    assert focus["superseded"] == {"kind": "image", "token": "selection", "by": "compositor_focus"}

    receipt = deepcopy(session.receipt)
    receipt["compositor"] = {"broker_owner": ":1.1", "shell_owner": ":1.1", "pid": 99}
    monkeypatch.setattr(session, "_capture_window", lambda *a, **k: (PIXELS, receipt))
    _, _, selection = session.observe(TARGET)
    assert selection["superseded"] == {"kind": "keyboard", "token": token, "by": "compositor_capture"}

    # Key straight after the capture: the live lease is the image's.
    with pytest.raises(visual.VisualSelectionError) as mismatch:
        with best_effort_operation("compositor_key"):
            session.key(token, "Ctrl+L")
    assert mismatch.value.code == "selection_token_mismatch"
    assert "superseded by compositor_capture" in str(mismatch.value)
    assert "now holds a newer image lease from compositor_capture" in str(mismatch.value)
    assert mismatch.value.authority == {"kind": "keyboard", "token": token, "by": "compositor_capture"}
    # That attempt consumed the image lease (every attempt spends the slot).
    with pytest.raises(visual.VisualSelectionError) as image:
        with best_effort_operation("compositor_click"):
            session.click(selection["capture_id"], 19, 17)
    assert image.value.code == "selection_consumed"
    assert "consumed by a mismatched compositor_key attempt" in str(image.value)
    assert session.transport.calls == 0

def test_read_only_capture_retires_the_catalog_token_and_says_so(session, monkeypatch):
    """A catalog token was minted, a plain compositor_capture (no prepare_click)
    reported nothing superseded, and the invoke died at the broker as an
    unknown binding with retry_allowed. The broker keeps one binding per
    caller, so the capture *did* void the catalog: the capture names it and
    the invoke refusal says what voided it."""
    token = prepare_actions(session)
    receipt = deepcopy(session.receipt)
    receipt["compositor"] = {"broker_owner": ":1.1", "shell_owner": ":1.1", "pid": 99}
    monkeypatch.setattr(visual.MutterWindowCapture, "capture", lambda self, *a, **k: (PIXELS, deepcopy(receipt)))
    _, published = session.capture(TARGET)
    assert published["superseded"] == {"kind": "actions", "token": token, "by": "compositor_capture"}

    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_invoke"):
            session.invoke(token, "win.open")
    assert refused.value.code == "selection_consumed"
    assert "superseded by compositor_capture" in str(refused.value)
    assert refused.value.authority == {"kind": "actions", "token": token, "by": "compositor_capture"}
    assert session.transport.calls == 0
    # A capture with nothing live to retire names nothing.
    _, quiet = session.capture(TARGET)
    assert "superseded" not in quiet



def test_key_after_the_click_that_spent_the_superseding_capture_names_the_capture(session, monkeypatch):
    """The exact order: focus, capture, click (spends the image), key."""
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    token = focus["keyboard_token"]
    receipt = deepcopy(session.receipt)
    receipt["compositor"] = {"broker_owner": ":1.1", "shell_owner": ":1.1", "pid": 99}
    monkeypatch.setattr(session, "_capture_window", lambda *a, **k: (PIXELS, receipt))
    _, _, selection = session.observe(TARGET)
    with best_effort_operation("compositor_click"):
        session.click(selection["capture_id"], 19, 17)
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_key"):
            session.key(token, "Ctrl+L")
    assert refused.value.code == "selection_consumed"
    # The keyboard token's fate, not the image's: it died at the capture.
    assert "keyboard token" in str(refused.value)
    assert "superseded by compositor_capture" in str(refused.value)
    assert refused.value.authority == {"kind": "keyboard", "token": token, "by": "compositor_capture"}

def test_spent_keyboard_token_refusal_names_its_single_use(session):
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    token = focus["keyboard_token"]
    with best_effort_operation("compositor_key"):
        session.key(token, "Ctrl+L")
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_key"):
            session.key(token, "Ctrl+L")
    assert refused.value.code == "selection_consumed"
    assert "already spent by its single use" in str(refused.value)
    assert refused.value.authority["by"] == "compositor_key"

    with best_effort_operation("compositor_focus"):
        refocus, _, _ = session.focus(TARGET)
    # Nothing live was superseded: the spent token is not re-reported.
    assert "superseded" not in refocus

def test_refused_focus_names_the_keyboard_lease_it_retired(session, monkeypatch):
    """A focus refused
    for a mapped transient still retires the live keyboard lease at the
    broker (one binding per caller), and the refusal must say so instead
    of leaving the agent to learn it from the next key."""
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    token = focus["keyboard_token"]
    original = session._json

    def refusing(owner, method, arguments=(), **kwargs):
        if method == "Focus":
            return {"status": "refused", "outcome": "not_applied", "code": "popup_grab_active",
                    "message": "A mapped transient can receive this window's keyboard input"}
        return original(owner, method, arguments, **kwargs)

    monkeypatch.setattr(session, "_json", refusing)
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_focus"):
            session.focus(TARGET)
    assert refused.value.code == "popup_grab_active"
    assert refused.value.outcome == "not_applied"
    assert refused.value.authority == {"kind": "keyboard", "token": token, "by": "compositor_focus"}

    # The next key's refusal agrees with what the focus refusal said.
    with pytest.raises(visual.VisualSelectionError) as key_refused:
        with best_effort_operation("compositor_key"):
            session.key(token, "Ctrl+L")
    assert key_refused.value.authority == {"kind": "keyboard", "token": token, "by": "compositor_focus"}

def test_refocus_names_the_image_token_it_supersedes(session):
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    assert focus["superseded"] == {"kind": "image", "token": "selection", "by": "compositor_focus"}
    with pytest.raises(visual.VisualSelectionError) as refused:
        with best_effort_operation("compositor_click"):
            session.click("selection", 19, 17)
    assert refused.value.code == "selection_token_mismatch"


@pytest.mark.parametrize("loss", ["lost_reply", "partial_dispatch"])
def test_uncertain_keyboard_input_blocks_all_native_routes(session, loss):
    with best_effort_operation("compositor_focus"):
        focus, _, _ = session.focus(TARGET)
    session.keyboard_reply_lost = loss == "lost_reply"
    session.keyboard_outcome = "unknown"
    with pytest.raises(visual.VisualSelectionError) as lost:
        with best_effort_operation("compositor_key"):
            session.key(focus["keyboard_token"], "Ctrl+L")
    assert lost.value.outcome == "unknown"
    for operation in (
        lambda: session.focus(TARGET),
        lambda: session.key(focus["keyboard_token"], "Return"),
        lambda: session.actions(TARGET),
        lambda: session.invoke("action", "win.open"),
        lambda: session.observe(TARGET),
        lambda: session.click("selection", 19, 17),
    ):
        with pytest.raises(visual.VisualSelectionError) as blocked:
            operation()
        assert blocked.value.outcome == "unknown"
    assert [method for method, _ in session.keyboard_calls] == ["Focus", "Key"]
    assert session.transport.calls == 0
