"""Live negative controls for the exact-authority cutover on a
private X server: the counterexamples, re-run.

The earlier rounds proved that no global X11 pointer or keyboard route can
establish its recipient without effects (a passive grab B installs on A's
window takes the press; an XTEST-impervious client executes during our
server grab; the pointer mapping decides the logical button; a modifier
release goes to whoever holds focus). Under the exact-authority contract
those cases are not proven safe again - they are proven **unreachable as
exact execution**: an ``exact`` request refuses at admission
(``route_unqualified``) before any X connection is opened, any xdotool
process is spawned, any grab, warp, key, clipboard or modifier effect is
produced, and before the binding is even probed.

Independent X clients: A is the window the session attaches, B an unrelated
client that installs grabs and changes routing state, and a third
connection supplies foreign input. The oracle is what each client's own
connection receives, plus counters on every native primitive VT-CU could
reach, never the session's claim.

The ``best_effort`` counterparts run once each to show what the global
routes actually do (B's grab takes the click that named A's point) and that
their receipts claim no recipient - which is the reason ``exact`` refuses.

Skipped when ``Xvfb`` or python-xlib are unavailable. With
``VTCU_NATIVE_AUTHORITY_EVIDENCE=<dir>`` every case is also written as
JSON evidence.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

Xlib = pytest.importorskip("Xlib")
from Xlib import X, Xatom, display  # noqa: E402
from Xlib.ext import xtest  # noqa: E402

if not shutil.which("Xvfb"):
    pytest.skip("Xvfb is required", allow_module_level=True)

# Its best-effort cases run real xdotool against this module's own private
# X server, now inside each operation's helper domain (vtcu.helper_domain/1).
pytestmark = pytest.mark.real_helper_domain

_DISPLAY = ":197"
_EVENT = {2: "KeyPress", 3: "KeyRelease", 4: "ButtonPress", 5: "ButtonRelease",
          6: "MotionNotify", 7: "EnterNotify", 8: "LeaveNotify", 9: "FocusIn",
          10: "FocusOut"}
_MASK = (X.ButtonPressMask | X.ButtonReleaseMask | X.KeyPressMask | X.KeyReleaseMask
         | X.EnterWindowMask | X.LeaveWindowMask | X.FocusChangeMask | X.PointerMotionMask)
_A_POINT = (150, 150)
_B_POINT = (600, 150)


class _Counters:
    """Every native primitive VT-CU could reach, counted at the boundary."""

    def __init__(self) -> None:
        self.xdotool: list = []
        self.x_connections = 0
        self.popen: list = []

    def snapshot(self) -> dict:
        return {"xdotool": list(self.xdotool), "x_connections": self.x_connections, "popen": list(self.popen)}

    def clear(self) -> None:
        self.xdotool.clear()
        self.popen.clear()
        self.x_connections = 0


class _Cell:
    def __init__(self, tmp: Path) -> None:
        self.server = subprocess.Popen(
            ["Xvfb", _DISPLAY, "-screen", "0", "1024x768x24", "-nolisten", "tcp"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self._previous_display = os.environ.get("DISPLAY")
        os.environ["DISPLAY"] = _DISPLAY
        for _ in range(200):
            try:
                self.da = display.Display(_DISPLAY)
                break
            except Exception:
                time.sleep(0.05)
        else:
            raise RuntimeError("Xvfb did not come up")
        self.db = display.Display(_DISPLAY)
        self.di = display.Display(_DISPLAY)
        self.a = self._window(self.da, "A", 100)
        self.b = self._window(self.db, "B", 550)
        self.root_b = self.db.screen().root
        self.a_in_b = self.db.create_resource_object("window", self.a.id)
        self.names = {self.a.id: "A", self.b.id: "B", self.da.screen().root.id: "root"}
        self.counters = _Counters()
        self._install_counters()
        from src.backends.linux import LinuxBackend
        from src.session import DesktopSession
        self.session = DesktopSession(LinuxBackend(), tmp / "session", annotate=False, settle=0)
        # Bring the AT-SPI worker to a steady state before the first admitted
        # operation: on a fresh private display its first registry lookup can
        # exceed the read deadline under load, and a read-path restart INSIDE
        # an operation ends that operation's authority (lifetime:
        # a replaced provider invalidates the grant, parent-side effects
        # included). That refusal is the contract, not a cell property.
        client = getattr(self.session.backend, "_a11y_client", None)
        if client is not None:
            for _ in range(3):
                try:
                    client.list_apps(deadline_ms=30_000)
                    break
                except Exception:
                    time.sleep(0.5)
        self.attach = self.process({"command": "attach", "window_id": self.a.id, "observe": False, "mode": "best_effort"})
        assert self.attach.get("attached") is True, json.dumps(self.attach, default=str)[:3000]
        self.evidence: list = []

    def _install_counters(self) -> None:
        from src.backends.linux import _helpers, x11_native

        counters = self.counters
        original_run = _helpers._run_contained_helper
        original_connect = x11_native.connect
        original_popen = subprocess.Popen

        def run(binary, cmd, **kwargs):
            # Every contained xdotool run is a mutating verb; reads
            # (search, getactivewindow, geometry) are observation, run
            # uncontained, and never count.
            if binary == "xdotool":
                counters.xdotool.append(tuple(cmd[1:]))
            return original_run(binary, cmd, **kwargs)

        @contextlib.contextmanager
        def connect():
            counters.x_connections += 1
            with original_connect() as x:
                yield x

        class Popen(original_popen):  # type: ignore[misc]
            def __init__(self, cmd, *args, **kwargs):
                if cmd and cmd[0] == "xclip":
                    counters.popen.append(list(cmd))
                super().__init__(cmd, *args, **kwargs)

        _helpers._run_contained_helper = run
        x11_native.connect = connect
        subprocess.Popen = Popen
        self._restore = (original_run, original_connect, original_popen)

    def _window(self, d, label, x):
        w = d.screen().root.create_window(
            x, 100, 300, 250, 0, d.screen().root_depth, X.InputOutput,
            X.CopyFromParent, event_mask=_MASK,
        )
        w.set_wm_name(f"Native authority {label}")
        w.change_property(d.intern_atom("_NET_WM_PID"), Xatom.CARDINAL, 32, [os.getpid()])
        w.change_property(d.intern_atom("WM_STATE"), d.intern_atom("WM_STATE"), 32, [1, 0])
        w.map()
        d.sync()
        return w

    def reset(self) -> None:
        """A focused, pointer inside A, no grabs, B beside A, queues drained."""
        self.root_b.ungrab_button(X.AnyButton, X.AnyModifier)
        self.a_in_b.ungrab_button(X.AnyButton, X.AnyModifier)
        self.db.ungrab_pointer(X.CurrentTime)
        self.db.ungrab_keyboard(X.CurrentTime)
        try:
            xtest.grab_control(self.db, False)
        except Exception:
            pass
        self.b.configure(x=550, y=100)
        self.db.sync()
        for button in (1, 2, 3):
            xtest.fake_input(self.di, X.ButtonRelease, button)
        self.di.sync()
        self.a.set_input_focus(X.RevertToParent, X.CurrentTime)
        self.da.screen().root.warp_pointer(*_A_POINT)
        self.da.sync()
        self.drain()
        self.counters.clear()

    def drain(self):
        time.sleep(0.15)
        rows = []
        for label, d in (("A", self.da), ("B", self.db)):
            d.sync()
            while d.pending_events():
                e = d.next_event()
                window = getattr(getattr(e, "window", None), "id", None)
                rows.append({
                    "client": label,
                    "window": self.names.get(window, window),
                    "event": _EVENT.get(e.type, e.type),
                    "detail": getattr(e, "detail", None),
                })
        return rows

    def process(self, request):
        try:
            return self.session.process(request)
        except BaseException as exc:  # the public surface answers, never raises
            return {"exception": type(exc).__name__, "message": str(exc)}

    def act(self, action, mode):
        return self.process({"command": "act", "action": action, "settle": 0, "mode": mode, "observe": False})

    def facts(self):
        from src.backends.linux import x11_native
        with self._restore[1]() as x:
            return {"focus": self.names.get(x.input_focus(), x.input_focus()),
                    "pointer": list(x.pointer()),
                    "held_buttons": x.held_buttons(),
                    "pointer_mapping": x.pointer_mapping(),
                    "A_viewable": x.attributes(self.a.id).viewable}

    def foreign_click(self, point):
        self.di.screen().root.warp_pointer(*point)
        xtest.fake_input(self.di, X.ButtonPress, 1)
        xtest.fake_input(self.di, X.ButtonRelease, 1)
        self.di.sync()

    def record(self, case: str, **fields) -> dict:
        row = {"case": case, **fields}
        self.evidence.append(row)
        return row

    def close(self) -> None:
        from src.backends.linux import _helpers, x11_native
        try:
            self.session.close()
        except Exception:
            pass
        _helpers._run_contained_helper, x11_native.connect, subprocess.Popen = self._restore
        # This cell's own three client connections. Left open they outlive
        # the module as garbage holding sockets, and whichever later test
        # next collects garbage sees three descriptors close that it never
        # opened (a descriptor-custody sweep reported one as
        # "closed or replaced" with no custody entry).
        for connection in (self.da, self.db, self.di):
            try:
                connection.close()
            except Exception:
                pass
        self.server.terminate()
        self.server.wait(timeout=5)
        if self._previous_display is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = self._previous_display


@pytest.fixture(scope="module")
def cell(tmp_path_factory):
    c = _Cell(tmp_path_factory.mktemp("native-authority"))
    yield c
    out = os.environ.get("VTCU_NATIVE_AUTHORITY_EVIDENCE")
    if out:
        path = Path(out)
        path.mkdir(parents=True, exist_ok=True)
        (path / "exact-authority-negative-controls.json").write_text(json.dumps({
            "display": _DISPLAY, "A": c.a.id, "B": c.b.id, "attach": c.attach,
            "cases": c.evidence,
        }, indent=2, default=str))
    c.close()


def _requested(rows):
    return [(r["client"], r["window"], r["event"], r["detail"])
            for r in rows if r["event"] in ("ButtonPress", "ButtonRelease", "KeyPress", "KeyRelease")]


def _motion(rows):
    return [(r["client"], r["window"]) for r in rows if r["event"] == "MotionNotify"]


def _assert_refused_before_machinery(cell, response, rows, before):
    assert response.get("status") == "refused", response
    assert response.get("error") == "route_unqualified", response
    assert response.get("outcome") == "not_applied"
    receipt = response["authorization"]
    assert receipt["decision"] == "denied" and receipt["grant_id"] is None
    assert receipt["effects"] == [] and receipt["applied_prefix"] == []
    assert receipt["retry_safe"] is True
    assert cell.counters.snapshot() == {"xdotool": [], "x_connections": 0, "popen": []}
    assert _requested(rows) == []
    assert _motion(rows) == []
    assert cell.facts() == before


_POINTER_ACTIONS = [
    ("click", {"type": "click", "coords": list(_A_POINT), "relative": False}),
    ("double_click", {"type": "double_click", "coords": list(_A_POINT), "relative": False}),
    ("right_click", {"type": "right_click", "coords": list(_A_POINT), "relative": False}),
    ("hover", {"type": "hover", "coords": list(_A_POINT), "relative": False}),
    ("scroll", {"type": "scroll", "direction": "down", "amount": 2, "coords": list(_A_POINT)}),
    ("drag", {"type": "drag", "from": list(_A_POINT), "to": [250, 200]}),
]
_KEYBOARD_ACTIONS = [
    ("press_key", {"type": "press_key", "key": "ctrl+a"}),
    ("type_text", {"type": "type_text", "text": "exact"}),
    ("paste", {"type": "type_text", "text": "x" * 300}),
]


@pytest.mark.parametrize("name, action", _POINTER_ACTIONS + _KEYBOARD_ACTIONS)
def test_exact_input_refuses_before_entering_native_machinery(cell, name, action):
    cell.reset()
    before = cell.facts()
    response = cell.act(action, "exact")
    rows = cell.drain()
    _assert_refused_before_machinery(cell, response, rows, before)
    cell.record("exact_refuses_pre_effect", action=name, response=response["refusal"], events=rows,
                counters=cell.counters.snapshot())


def test_propagation_case_b_grab_on_a_window(cell):
    """AUTH-1 propagation: B holds a passive grab for button 1 on A's own
    window. Exact: refused before any effect, B's grab untouched and still
    effective. Best-effort: the click that named A's point goes to B - and
    the receipt says it claimed no recipient, which is why exact refuses."""
    cell.reset()
    cell.a_in_b.grab_button(1, X.AnyModifier, True, X.ButtonPressMask | X.ButtonReleaseMask,
                            X.GrabModeAsync, X.GrabModeAsync, X.NONE, X.NONE)
    cell.db.sync()
    before = cell.facts()
    exact = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, "exact")
    rows = cell.drain()
    _assert_refused_before_machinery(cell, exact, rows, before)
    # B's grab is still there: a foreign press at A's point reaches B.
    cell.foreign_click(_A_POINT)
    foreign = cell.drain()
    assert ("B", "A", "ButtonPress", 1) in _requested(foreign)
    cell.counters.clear()
    best = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, "best_effort")
    rows_best = cell.drain()
    receipt = best.get("authorization", {})
    assert best.get("status") == "ok", best
    assert receipt["requested_mode"] == "best_effort"
    assert receipt["exact_recipient_claimed"] is False
    assert receipt["target"]["authoritative"] is None
    assert receipt["route_id"] == "backend.best_effort_cascade"
    assert [e["kind"] for e in receipt["effects"] if e["role"] == "primary"] == ["pointer.button"]
    assert ("B", "A", "ButtonPress", 1) in _requested(rows_best)
    assert ("A", "A", "ButtonPress", 1) not in _requested(rows_best)
    cell.record("propagation_b_grab_on_a", exact=exact["refusal"], best_effort_receipt=receipt,
                best_effort_events=_requested(rows_best))


def test_xtest_impervious_competition(cell):
    """An XTestGrabControl(impervious) client is not frozen
    by a server grab. There is no server grab any more: exact refuses before
    any connection is opened, with B's impervious active grab in place."""
    cell.reset()
    xtest.grab_control(cell.db, True)
    cell.db.sync()
    status = cell.b.grab_pointer(True, X.ButtonPressMask | X.ButtonReleaseMask, X.GrabModeAsync,
                                 X.GrabModeAsync, X.NONE, X.NONE, X.CurrentTime)
    cell.db.sync()
    assert status == X.GrabSuccess
    before = cell.facts()
    for name, action in _POINTER_ACTIONS[:3]:
        response = cell.act(action, "exact")
        rows = cell.drain()
        _assert_refused_before_machinery(cell, response, rows, before)
        cell.record("xtest_impervious_competition", action=name, response=response["refusal"], events=rows)
    cell.db.ungrab_pointer(X.CurrentTime)
    xtest.grab_control(cell.db, False)
    cell.db.sync()


def test_probe_mapping_case(cell):
    """The pointer mapping used to decide the logical button the probe
    checked. Exact never reads it now: no connection, mapping untouched."""
    cell.reset()
    original = cell.di.get_pointer_mapping()
    remapped = list(original)
    remapped[0], remapped[2] = remapped[2], remapped[0]
    cell.di.set_pointer_mapping(remapped)
    cell.di.sync()
    try:
        before = cell.facts()
        assert before["pointer_mapping"][:3] == remapped[:3]
        response = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, "exact")
        rows = cell.drain()
        _assert_refused_before_machinery(cell, response, rows, before)
        cell.record("probe_mapping", mapping=remapped, response=response["refusal"], events=rows)
    finally:
        cell.di.set_pointer_mapping(list(original))
        cell.di.sync()


def test_stale_lineage_case_binding_context_still_gates_best_effort(cell, monkeypatch):
    """The exact binding is context: exact refuses at admission before the
    binding is probed; best-effort under a stale A refuses at the binding
    gate, before any effect. Neither transfers A's authority to B."""
    cell.reset()
    from src.backends.linux import LinuxBackend

    probes: list = []
    original = LinuxBackend.native_window_liveness

    def liveness(self, xid):
        probes.append(xid)
        return "absent"

    monkeypatch.setattr(LinuxBackend, "native_window_liveness", liveness)
    before = cell.facts()
    exact = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, "exact")
    rows = cell.drain()
    _assert_refused_before_machinery(cell, exact, rows, before)
    assert probes == []
    best = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, "best_effort")
    rows_best = cell.drain()
    assert best.get("status") == "refused" and best.get("error") == "exact_binding_stale", best
    assert cell.counters.snapshot() == {"xdotool": [], "x_connections": 0, "popen": []}
    assert _requested(rows_best) == []
    monkeypatch.setattr(LinuxBackend, "native_window_liveness", original)
    # The binding stays stale for good; a fresh explicit attach rebinds A.
    reattach = cell.process({"command": "attach", "window_id": cell.a.id, "observe": False, "mode": "best_effort"})
    assert reattach.get("attached") is True, reattach
    cell.record("stale_lineage", exact=exact["refusal"], best_effort=best["refusal"])


def test_keyboard_and_clipboard_effects_never_start_under_exact(cell):
    """Modifier preparation, chords, typing and the paste clipboard write
    are all pre-effect refusals; A holds focus and receives nothing."""
    cell.reset()
    before = cell.facts()
    assert before["focus"] == "A"
    for name, action in _KEYBOARD_ACTIONS:
        response = cell.act(action, "exact")
        rows = cell.drain()
        _assert_refused_before_machinery(cell, response, rows, before)
        assert cell.counters.popen == []
        cell.record("keyboard_pre_effect", action=name, response=response["refusal"])
    # A recover under exact would send Escape / close: refused the same way.
    response = cell.process({"command": "recover", "mode": "exact"})
    rows = cell.drain()
    _assert_refused_before_machinery(cell, response, rows, before)


def test_omitted_mode_is_not_best_effort(cell):
    cell.reset()
    before = cell.facts()
    response = cell.act({"type": "click", "coords": list(_A_POINT), "relative": False}, None)
    response_missing = cell.process({"command": "act", "action": {"type": "click", "coords": list(_A_POINT), "relative": False}, "settle": 0})
    rows = cell.drain()
    for answer in (response, response_missing):
        assert answer.get("status") == "refused"
        assert answer.get("error") == "mode_required", answer
    assert cell.counters.snapshot() == {"xdotool": [], "x_connections": 0, "popen": []}
    assert _requested(rows) == [] and _motion(rows) == []
    assert cell.facts() == before
    cell.record("omitted_mode", response=response_missing["refusal"])


def test_no_effect_capable_x11_primitive_remains():
    from src.backends.linux import LinuxBackend, x11_native

    for name in ("checked_pointer_dispatch", "pointer_route_refusal"):
        assert not hasattr(x11_native, name)
    for name in ("grab_server", "ungrab_server", "fake_motion", "fake_button",
                 "active_pointer_grab", "passive_button_conflict"):
        assert not hasattr(x11_native.NativeX, name)
    for name in ("exact_pointer_dispatch", "refuse_exact_keyboard", "native_input_preflight"):
        assert not hasattr(LinuxBackend, name)
