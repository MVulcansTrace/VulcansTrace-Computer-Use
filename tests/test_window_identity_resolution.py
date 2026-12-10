"""Window identity, correspondence and resolution coverage restored after
the Exact Authority cutover.

The pre-cutover ``tests/test_exact_native_binding.py`` mixed three kinds of
tests. The ones that pinned the retired checked-X11 transaction, XTEST
delivery, ``native_authority``/``explicit_unbound`` records or
binding-implied input policy stay removed: exact refuses those
routes instead of proving them safe. The tests below restore the OTHER kind -
the window-correspondence, resolution and ownership algorithms that still
exist in ``src/backends/linux/windows.py`` and decide WHICH native window a
session may act on. Every production function exercised here was verified to
still exist before its test was written (grep):
``current_window_ownership`` (:434), ``_exact_native_correspondence_gap``
(:505), ``_toolkit_toplevel`` (:592), ``_build_window_ref`` (:746),
``resolve_window`` (:801), ``find_window`` (:966), ``_adopt_atspi_window``
(:1085), ``_window_override_state`` (:1314), ``native_transient_lineage``
(:1345).

The fixture is the same modelling idea the old file used: a pure-Python fake
X server (window rows, stacking, map state, ``_NET_WM_PID``/``WM_TRANSIENT_FOR``/
``WM_STATE`` properties) plus the real ``x11_native`` probe interface. The
XTEST/server-grab/transaction machinery of the old fake is deliberately NOT
recreated - these properties are read-only facts about identity, not input
routing.

Mapping table: every removed test name classified as a useful
coverage loss (``removed-tests-classification.json``, ``useful_losses``) and
where its property lives now. "contract:" marks assertions adapted from an
old refusal code to the current one; the PROPERTY is what is pinned.

===========================================================================  ==============================================  =========================================
removed test (category 3, useful loss)                                        property                                        covered by
===========================================================================  ==============================================  =========================================
test_accessibility_ambiguity_without_window_ids_is_not_a_keyerror             AT-SPI ambiguity without native XIDs refuses    TestWindowResolution::test_accessibility_
                                                                              with RuntimeError("ambiguous..."), never        ambiguity_without_window_ids_is_not_a_keyerror
                                                                              a KeyError, and no XID-less frame adoption
test_ambiguous_title_refuses_cleanly_without_an_xidless_adoption              two same-titled native windows refuse           TestWindowResolution::test_ambiguous_title_
                                                                              find_window; never adopts an XID-less frame     refuses_cleanly_without_an_xidless_adoption
test_exclusive_native_frame_is_exact_and_ignores_leader_and_owned_dialogs     a frame that describes A (title + size), with   TestWindowCorrespondence::test_exclusive_
                                                                              an owned dialog and an InputOnly leader that    native_frame_is_exact_and_ignores_leader_
                                                                              do not, is exact (corresponding_native_frame)   and_owned_dialogs
test_frame_of_another_process_is_not_a                                        AT-SPI pid != window _NET_WM_PID keeps          TestWindowCorrespondence::test_frame_of_
                                                                              correspondence unproven                         another_process_is_not_a
test_markerless_b_keeps_correspondence_unproven                               sibling without WM_STATE/window-type markers    TestWindowCorrespondence::test_markerless_b_
                                                                              (mapped, hidden or override-redirect) that      keeps_correspondence_unproven
                                                                              matches the frame blocks exact attribution
test_natively_unmapped_b_with_exposed_frame_is_not_a                          unmapped sibling B keeps its AT-SPI frame       TestWindowCorrespondence::test_natively_
                                                                              exposed; map state and accessibility are        unmapped_b_with_exposed_frame_is_not_a
                                                                              separate inventories
test_pid_never_resolves_to_a_hidden_helper                                    pid resolves only through the single viewable   TestWindowResolution::test_pid_never_
                                                                              window; hidden/InputOnly helpers are never      resolves_to_a_hidden_helper
                                                                              chosen; no viewable window means recorded
                                                                              ambiguity, never a guess
test_pid_with_two_viewable_windows_is_ambiguous                               two viewable windows of one pid resolve to      TestWindowResolution::test_pid_with_two_
                                                                              [] with both ids recorded as ambiguous          viewable_windows_is_ambiguous
test_single_frame_is_not_attributed_to_an_unmapped_a                          the exactly bound window unmapped keeps         TestWindowCorrespondence::test_single_frame_
                                                                              ownership inexact even alone in the process     is_not_attributed_to_an_unmapped_a
test_single_frame_is_not_attributed_while_a_mapped_sibling_exists             one frame + mapped sibling B that matches it    TestWindowCorrespondence::test_single_frame_
                                                                              too: no attribution                             is_not_attributed_while_a_mapped_sibling_exists
test_unbound_single_frame_ownership_unchanged                                 without an exact anchor one independent frame   TestWindowCorrespondence::test_unbound_single_
                                                                              is still exact (single_independent_frame)       frame_ownership_unchanged
test_unmarked_hidden_inputoutput_helper_is_a_conflict_too                     hidden InputOutput window without markers of    TestWindowCorrespondence::test_unmarked_hidden_
                                                                              the frame's size is still a conflict            inputoutput_helper_is_a_conflict_too
test_real_worker_subprocess_do_action_refuses_missing_authority               real worker subprocess: input-capable request   tests/test_exact_authority_contract.py::
                                                                              without a grant refuses typed over the wire     TestWorkerBoundary::test_real_worker_backend_
                                                                                                                              call_without_a_grant_refuses_before_dispatch
test_real_worker_subprocess_refuses_missing_authority                         real worker subprocess: omitted/null/malformed  tests/test_exact_authority_contract.py::
                                                                              records refuse before execution, zero dispatch  TestWorkerBoundary::test_real_worker_backend_
                                                                                                                              call_without_a_grant_refuses_before_dispatch
===========================================================================  ==============================================  =========================================

The nine "partially replaced" removals keep their existing replacements;
the parts of them that were still uncovered are restored where
they belong. Each line names one removed test, the still-uncovered part, and
where that part now lives:

* test_client_never_defaults_a_missing_record — wire transport and
  worker-side refusal of a truly omitted record (old coverage was
  in-process only) → TestWorkerBoundary::test_real_worker_backend_call_
  without_a_grant_refuses_before_dispatch
* test_client_sends_the_authority_record_bound_scoped_or_unbound — authority
  never persists into a subsequent worker request after an authorized one
  (bound/scoped/unbound modes no longer exist; the two-mode property is what
  is pinned) → TestWorkerBoundary::test_worker_authority_does_not_persist_
  into_the_next_request
* test_do_action_without_authority_refuses_before_lookup — refusal before
  the expensive lookup (the worker classifies the record at the boundary)
  → existing TestAuthorityCorruption::test_missing
* test_exact_keyboard_routes_refuse_before_any_event — legacy keyboard verbs
  under exact refuse before any event → existing TestGlobalExactRefusal
  replacements (route refusal is admission/sink-level now)
* test_missing_or_malformed_authority_refuses_before_worker_input — the
  worker stayed fail-closed for SUBSEQUENT calls after a malformed one
  → TestWorkerBoundary::test_worker_authority_does_not_persist_into_the_
  next_request
* test_read_only_worker_call_stays_compatible_but_cannot_input — a read-only
  worker request's context cannot perform native input
  → TestWorkerBoundary::test_read_only_worker_scope_cannot_input
* test_unbound_backend_keeps_global_focus_input — global focus input
  continues without an anchor under best_effort → existing TestGlobalExact
  Refusal::test_best_effort_click_runs_the_legacy_cascade_and_records_every_
  effect
* test_unbound_backend_keeps_xdotool_pointer_input — the legacy xdotool
  cascade still dispatches under best_effort and records every effect
  → existing TestGlobalExactRefusal::test_best_effort_click_runs_the_legacy_
  cascade_and_records_every_effect
* test_worker_drag_enforces_the_forwarded_anchor — coordinate-based anchor
  verification across worker IPC (sink generation/binding checks)
  → existing TestAuthorityCorruption::test_stale_provider_generation_and_
  displaced_binding_refuse_at_the_sink
"""

from __future__ import annotations

import contextlib
import re
import subprocess
from typing import Any, Dict, List

import pytest

from src.backends.linux import LinuxBackend, _helpers, x11_native

A, B, D, M = "4194305", "4194306", "4194310", "4194320"
# A window of another X client (a different resource base), e.g. a second
# process forging the application's pid or rewriting its properties.
F = "6291457"
# A reparenting window manager's frame window (the manager's own client).
W = "8388609"

_GEO = {"x": 100, "y": 100, "width": 400, "height": 300}
_ROOT = 0x1
_MASK = 0x1FFFFF
_FRAME_TITLE = "Same - Text Editor"
_FRAME = {"role": "window", "title": _FRAME_TITLE, "modal": False,
          "extents": {"width": 400, "height": 300}}


class _XServer:
    """X server truth for identity questions, independent of VT-CU's choice.

    ``windows`` maps XID -> row (``mapped``, ``pid``, ``transient_for``,
    ``geo``, ``marked``, ``input_only``, ``override_redirect``,
    ``client_leader``, ``title``, ``gtk_extents``, ``net_extents``,
    ``frame_parent`` - the window manager frame that holds it); a ``None``
    title or extents value is an unreadable property. ``stack`` is the
    root's children bottom -> top. ``client_pids`` is what X-Resource
    reports (resource base -> pid; ``None``: no extension) and
    ``pids_comparable`` whether those pids are in the reader's namespace -
    by default a private server where they are, attributing A's client
    (A, B, D, M) to the application, pid 77. ``scheduled_changes`` are
    applied one per correspondence read: each mutates the server and
    returns the notifications a watching reader receives. Only the reads
    the identity and correspondence code makes are modelled. No input
    delivery is modelled: the retired XTEST/transaction machinery has no
    production counterpart to test.
    """

    def __init__(self) -> None:
        self.windows: Dict[str, Dict[str, Any]] = {
            A: {"mapped": True, "pid": 77, "transient_for": None, "geo": dict(_GEO), "activatable": True,
                "title": _FRAME_TITLE},
            B: {"mapped": True, "pid": 77, "transient_for": None, "geo": dict(_GEO), "activatable": True,
                "title": _FRAME_TITLE},
        }
        self.stack: List[str] = [A, B]
        self.focused = B
        self.popen: List[Any] = []
        self.client_pids: Any = {int(A) & ~_MASK: 77}
        self.pids_comparable = True
        self.scheduled_changes: List[Any] = []
        self.reads = 0

    # -- xdotool -----------------------------------------------------------
    def xdotool(self, *args: str, check: bool = False) -> str:
        verb, rest = args[0], [a for a in args[1:] if not a.startswith("--")]
        if verb in ("getactivewindow", "getwindowfocus"):
            return self.focused or ""
        if verb == "getwindowname":
            row = self.windows.get(rest[0])
            if row is None:
                raise RuntimeError("BadWindow")
            return row.get("title") or "t"
        if verb == "getwindowpid":
            row = self.windows.get(rest[0])
            if row is None:
                raise RuntimeError("BadWindow")
            return str(row.get("pid") or "")
        if verb == "search":
            flags = [a for a in args[1:] if a.startswith("--")]
            value = rest[-1] if rest else ""
            only_visible = "--onlyvisible" in flags
            if "--pid" in flags:
                matched = [
                    w for w, r in self.windows.items()
                    if str(r.get("pid")) == str(value) and (r["mapped"] or not only_visible)
                ]
            else:
                try:
                    pattern = re.compile(value)
                except re.error:
                    pattern = None
                matched = [
                    w for w, r in self.windows.items()
                    if (bool(pattern.search(r.get("title") or "")) if pattern else False)
                    and (r["mapped"] or not only_visible)
                ]
            return "\n".join(matched)
        if verb in ("windowactivate", "windowfocus"):
            row = self.windows.get(rest[0])
            if row and row["mapped"] and row["activatable"]:
                self.focused = rest[0]
                return ""
            raise RuntimeError(f"activate failed for {rest[0]}")
        if verb == "getmouselocation":
            return "x:0 y:0 screen:0 window:1"
        raise AssertionError(f"unmodelled xdotool {args}")

    def run(self, binary: str, cmd: List[str], **kwargs: Any) -> SimpleNamespace:
        raise AssertionError(f"unexpected subprocess: {binary} {cmd}")

    # -- xwininfo / xprop ---------------------------------------------------
    def xwininfo(self, *args: str, check: bool = False) -> str:
        wid = str(int(str(args[1]), 0))
        row = self.windows.get(wid)
        if row is None:
            raise RuntimeError("No such window")
        g = row["geo"]
        return (
            f"xwininfo: Window id: {args[1]}\n"
            f"  Absolute upper-left X:  {g['x']}\n"
            f"  Absolute upper-left Y:  {g['y']}\n"
            f"  Width: {g['width']}\n  Height: {g['height']}\n"
            f"  Map State: {'IsViewable' if row['mapped'] else 'IsUnMapped'}\n"
            f"  Override Redirect State: {'yes' if row.get('override_redirect') else 'no'}"
        )

    def xprop(self, *args: str, check: bool = False) -> str:
        row = self.windows.get(str(int(str(args[args.index("-id") + 1]), 0))) or {}
        if not row:
            return ""
        lines = [f"_NET_WM_PID(CARDINAL) = {row['pid']}"] if row.get("pid") else []
        if row.get("transient_for"):
            lines.append(f"WM_TRANSIENT_FOR(WINDOW): window id # {hex(int(row['transient_for']))}")
        if row.get("client_leader"):
            lines.append(f"WM_CLIENT_LEADER(WINDOW): window id # {hex(int(row['client_leader']))}")
        else:
            lines.append("WM_CLIENT_LEADER:  not found.")
        if row.get("marked", True):
            lines.append("WM_STATE(WM_STATE):\n\t\twindow state: Normal")
            lines.append("_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_NORMAL")
        else:
            lines.append("WM_STATE:  not found.\n_NET_WM_WINDOW_TYPE:  not found.")
        return "\n".join(lines)

    # -- the x11_native facts probe ----------------------------------------
    def probe(self) -> Any:
        server = self
        server.reads += 1

        class _Probe:
            root = _ROOT

            @staticmethod
            def children(window):
                window = str(window)
                if int(window) == _ROOT:
                    return [int(w) for w in server.stack]
                return []

            @staticmethod
            def tree():
                return [int(w) for w in server.stack]

            @staticmethod
            def attributes(window):
                row = server.windows.get(str(window))
                if row is None:
                    return None
                geo = row["geo"]
                return x11_native.WindowFacts(
                    x=geo["x"], y=geo["y"], width=geo["width"], height=geo["height"],
                    border_width=0, viewable=row["mapped"],
                    input_only=bool(row.get("input_only")),
                )

            @staticmethod
            def title(window):
                row = server.windows.get(str(window))
                return None if row is None else row.get("title", "")

            @staticmethod
            def cardinals(window, name):
                row = server.windows.get(str(window))
                if row is None:
                    return None
                key = {"_GTK_FRAME_EXTENTS": "gtk_extents", "_NET_FRAME_EXTENTS": "net_extents"}[name]
                value = row.get(key, [])
                return None if value is None else list(value)

            @staticmethod
            def client_of(window):
                return int(window) & ~_MASK

            @staticmethod
            def client_pids():
                return None if server.client_pids is None else dict(server.client_pids)

            @staticmethod
            def pids_comparable(pids):
                return bool(pids) and server.pids_comparable

            @staticmethod
            def watch(window, substructure=False):
                return int(window) == _ROOT or str(window) in server.windows

            @staticmethod
            def changes(tracked):
                if not server.scheduled_changes:
                    return []
                return server.scheduled_changes.pop(0)(server) or []

            @staticmethod
            def parent(window):
                row = server.windows.get(str(window)) or {}
                return int(row["frame_parent"]) if row.get("frame_parent") else _ROOT

            @staticmethod
            def top_level(window):
                row = server.windows.get(str(window))
                if row is None:
                    return None
                return int(row["frame_parent"]) if row.get("frame_parent") else int(window)

        return _Probe()


@pytest.fixture
def xserver(monkeypatch):
    server = _XServer()
    monkeypatch.setattr(_helpers, "_xdotool", server.xdotool)
    monkeypatch.setattr(_helpers, "_run_timed_subprocess", server.run)
    monkeypatch.setattr(_helpers, "_xwininfo", server.xwininfo)
    monkeypatch.setattr(_helpers, "_xprop", server.xprop)
    monkeypatch.setattr(x11_native, "connect", lambda: contextlib.nullcontext(server.probe()))
    monkeypatch.setattr("time.sleep", lambda _s: None)
    # xwininfo -root -tree (the resolution fallback): empty unless a test
    # installs a tree; the resolver treats a failed read as no candidates.
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **k: "")
    monkeypatch.setattr(
        subprocess, "Popen",
        lambda *a, **k: server.popen.append(a) or (_ for _ in ()).throw(AssertionError("real subprocess spawned")),
    )
    return server


def _backend(surface: str = A, anchor: str = A) -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = int(surface)
    backend._atspi_window_title = ""
    backend._exact_native_anchor = None if anchor is None else int(anchor)
    return backend


def _ownership_backend(xserver: _XServer, *frames: Dict[str, Any]) -> LinuxBackend:
    """A backend whose AT-SPI registry read is modelled: one application
    (pid 77) exposing ``frames`` (default: one independent titled frame of
    A's title and size)."""
    backend = _backend()
    backend._atspi_root = None
    backend._atspi_path = None
    backend._atspi_pid = 77
    top_levels = [dict(frame) for frame in (frames or (_FRAME,))]
    backend._available_atspi_apps = lambda: [{"pid": 77, "top_levels": top_levels}]
    return backend


def _resolver(xserver: _XServer):
    """A backend with no pid knowledge of its own; adoption is instrumented
    so tests can prove a selector never falls through to it."""
    backend = _backend(anchor=None)
    backend._pid = None
    backend._launch_pid = backend._agent_pid = None
    backend._atspi = False
    backend._find_title_re = None
    adopted: List[Dict[str, Any]] = []
    backend._adopt_atspi_window = lambda **k: adopted.append(k) or False
    return backend, adopted


def _drop(xserver: _XServer, window: str) -> None:
    del xserver.windows[window]
    if window in xserver.stack:
        xserver.stack.remove(window)


def _gtk4_shape(xserver: _XServer) -> None:
    """What GTK 4.22's X11 backend publishes (live, private Xvfb and WSLg):
    the frame window A plus its client leader M - a 1x1
    unmapped InputOutput override-redirect window of the same client,
    titled with the program name, carrying _NET_WM_PID, naming itself and
    named by A as WM_CLIENT_LEADER."""
    _drop(xserver, B)
    xserver.windows[A]["client_leader"] = M
    xserver.windows[M] = {"mapped": False, "pid": 77, "transient_for": None,
                          "geo": {"x": 0, "y": 0, "width": 1, "height": 1}, "activatable": False,
                          "marked": False, "override_redirect": True, "client_leader": M,
                          "title": "python3"}
    xserver.stack.append(M)


def _masked_frame_window(xserver: _XServer, *, title: str = _FRAME_TITLE) -> None:
    """B owns the frame but is masked behind the toolkit's back: unmapped,
    1x1, override-redirect, markerless, self-leader and named by A - every
    fact the rejected candidate's leader exclusion required. The toolkit
    tracks B's real size, so the frame now reports 1x1 too."""
    xserver.windows[B].update({
        "mapped": False, "geo": {"x": 0, "y": 0, "width": 1, "height": 1}, "marked": False,
        "override_redirect": True, "client_leader": B, "title": title,
    })
    xserver.windows[A]["client_leader"] = B


_MASKED_FRAME = {"role": "window", "title": "Masked Frame", "modal": False,
                 "extents": {"width": 1, "height": 1}}


# ---------------------------------------------------------------------------
# correspondence: may the application's one AT-SPI frame be attributed to A?
# ---------------------------------------------------------------------------


class TestWindowCorrespondence:
    def test_single_frame_is_not_attributed_to_an_unmapped_a(self, xserver):
        xserver.windows[A]["mapped"] = False
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert "not mapped" in ownership["detail"]

    def test_single_frame_is_not_attributed_while_a_mapped_sibling_exists(self, xserver):
        """B publishes the frame's title and size as well: nothing says
        which of the two windows the one frame is."""
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert ownership["other_windows"] == [int(B)]

    def test_natively_unmapped_b_with_exposed_frame_is_not_a(self, xserver):
        """A is the only MAPPED window of the process, yet B still exists
        (unmapped) and its accessibility frame stays exposed. Map state and
        accessibility exposure are separate inventories."""
        xserver.windows[B]["mapped"] = False
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert ownership["other_windows"] == [int(B)]

    def test_exclusive_native_frame_is_exact_and_ignores_leader_and_owned_dialogs(self, xserver):
        """The frame describes A (title and size) and nothing else does: an
        owned dialog of its own title and size and an InputOnly client
        leader are neither the frame's window nor a second candidate."""
        _drop(xserver, B)
        xserver.windows[D] = {"mapped": True, "pid": 77, "transient_for": A, "activatable": True,
                              "geo": {"x": 10, "y": 10, "width": 250, "height": 150}, "title": "Save As"}
        xserver.windows[M] = {"mapped": False, "pid": 77, "transient_for": None, "geo": dict(_GEO),
                              "activatable": False, "marked": False, "input_only": True,
                              "title": _FRAME_TITLE}
        assert _ownership_backend(xserver).current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}

    def test_frame_of_another_process_is_not_a(self, xserver):
        _drop(xserver, B)
        backend = _ownership_backend(xserver)
        backend._atspi_pid = 78
        backend._available_atspi_apps = lambda: [{"pid": 78, "top_levels": [dict(_FRAME)]}]
        ownership = backend.current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert "another process" in ownership["detail"]

    def test_unbound_single_frame_ownership_unchanged(self, xserver):
        backend = _ownership_backend(xserver)
        backend._exact_native_anchor = None
        assert backend.current_window_ownership() == {
            "exact": True, "basis": "single_independent_frame"}

    @pytest.mark.parametrize("variant", ["mapped", "unmapped", "override-redirect"])
    def test_markerless_b_keeps_correspondence_unproven(self, xserver, variant):
        """Missing toolkit metadata proves nothing: an InputOutput window of
        the process without WM_STATE/_NET_WM_WINDOW_TYPE that also matches
        the frame (here: its size, under another title) could own it, mapped
        or not."""
        xserver.windows[B].update(marked=False, title="")
        if variant == "unmapped":
            xserver.windows[B]["mapped"] = False
        if variant == "override-redirect":
            xserver.windows[B]["override_redirect"] = True
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert ownership["other_windows"] == [int(B)]

    def test_unmarked_hidden_inputoutput_helper_is_a_conflict_too(self, xserver):
        """False refusal is the accepted cost: a hidden InputOutput helper of
        the frame's size is not proven unable to own it by lacking markers."""
        _drop(xserver, B)
        xserver.windows[M] = {"mapped": False, "pid": 77, "transient_for": None, "geo": dict(_GEO),
                              "activatable": False, "marked": False, "title": ""}
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(M)]

    # -- positive correspondence ---------------

    def test_gtk4_client_leader_matching_neither_title_nor_size_does_not_block(self, xserver):
        """The ordinary GTK4/X11 window - the doctor fixture's shape - is
        exact because its frame describes A, not because its leader looks
        inert: no leader fact is consulted."""
        _gtk4_shape(xserver)
        assert _ownership_backend(xserver).current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}

    def test_independent_masked_frame_witness_refuses(self, xserver):
        """The frame is B's (masked into the leader shape), A is
        a different window. The rejected candidate attributed the frame to A
        and clicked B's button; the successor finds that the frame does not
        describe A, and that B matches it."""
        _masked_frame_window(xserver, title="Masked Frame")
        xserver.windows[A]["title"] = "Anchor A"
        ownership = _ownership_backend(xserver, _MASKED_FRAME).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"
        assert "title is not the exactly bound window's title" in ownership["detail"]
        assert ownership["frame_title"] == "Masked Frame"
        assert ownership["window_title"] == "Anchor A"

    def test_decoy_named_and_sized_like_the_frame_refuses_while_the_frame_window_exists(self, xserver):
        """A copies the masked frame's title and size; B, the frame's real
        window, still publishes that title - two candidates, no attribution."""
        _masked_frame_window(xserver, title="Masked Frame")
        xserver.windows[A].update(title="Masked Frame", geo={"x": 5, "y": 5, "width": 1, "height": 1})
        ownership = _ownership_backend(xserver, _MASKED_FRAME).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["other_windows"] == [int(B)]

    def test_retitled_frame_window_is_still_matched_by_its_size(self, xserver):
        """Stripping B's title does not hide it: the toolkit keeps the frame
        at B's real size, so B still matches the frame."""
        _masked_frame_window(xserver, title="python3")
        xserver.windows[A].update(title="Masked Frame", geo={"x": 5, "y": 5, "width": 1, "height": 1})
        ownership = _ownership_backend(xserver, _MASKED_FRAME).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["other_windows"] == [int(B)]

    def test_frame_window_stripped_of_its_pid_is_found_through_its_client(self, xserver):
        """Deleting B's _NET_WM_PID removes it from the pid listing, not from
        its creating X client: the client of every listed window (here A's)
        brings it back into the inventory."""
        xserver.windows[B]["pid"] = None
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["other_windows"] == [int(B)]

    def test_foreign_window_claiming_the_pid_neither_clears_nor_blocks_by_shape(self, xserver):
        """Another client forges the pid on a leader-shaped window and
        rewrites A's WM_CLIENT_LEADER to it: irrelevant to a rule that never
        reads leader facts. It blocks only by matching the frame."""
        _gtk4_shape(xserver)
        xserver.windows[F] = {"mapped": False, "pid": 77, "transient_for": None,
                              "geo": {"x": 0, "y": 0, "width": 1, "height": 1}, "activatable": False,
                              "marked": False, "override_redirect": True, "client_leader": F,
                              "title": "forged"}
        xserver.stack.append(F)
        xserver.windows[A]["client_leader"] = F
        assert _ownership_backend(xserver).current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}
        xserver.windows[F]["title"] = _FRAME_TITLE
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(F)]

    def test_server_attribution_refuses_a_bound_window_of_another_process(self, xserver):
        """Where X-Resource pids are comparable, the server - not a property
        any client can write - must attribute A's creator to the app."""
        _gtk4_shape(xserver)
        xserver.client_pids = {int(A) & ~_MASK: 4242}
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert "attributes the exactly bound window to another process" in ownership["detail"]
        assert ownership["window_client_pid"] == 4242

    @pytest.mark.parametrize("client_pids", [None, {int(A) & ~_MASK: 77}])
    def test_unattributable_display_refuses_even_the_honest_window(self, xserver, client_pids):
        """WSLg's shared XWayland measures client pids in another
        namespace (or X-Resource is absent), so no window can be tied to the
        accessibility application. The honest single-window state is refused
        too - the predecessor attributed it by _NET_WM_PID, title and size,
        which a foreign client copied onto its own decoy."""
        _gtk4_shape(xserver)
        xserver.client_pids = client_pids
        xserver.pids_comparable = False
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "native_attribution_unavailable"

    def test_foreign_decoy_on_an_unattributable_display_refuses(self, xserver):
        """The review's WSLg witness: a foreign client strips the app's pid
        from its own windows and publishes a decoy carrying that pid, the
        frame's title and its size. Nothing on such a display separates the
        decoy from the app's window, so the binding refuses before any read
        of the decoy's metadata could admit it."""
        _drop(xserver, B)
        xserver.windows[A]["pid"] = None
        xserver.windows[F] = {"mapped": True, "pid": 77, "transient_for": None,
                              "geo": dict(_GEO), "activatable": True, "title": _FRAME_TITLE}
        xserver.stack.append(F)
        xserver.pids_comparable = False
        backend = _ownership_backend(xserver)
        backend._exact_native_anchor = int(F)
        backend._window_id = int(F)
        ownership = backend.current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "native_attribution_unavailable"

    def test_server_attributed_windows_join_the_inventory_without_any_listing(self, xserver):
        """With comparable pids, every window the app's own process created
        is inventory - even one of another client that publishes no pid."""
        _gtk4_shape(xserver)
        xserver.windows[F] = {"mapped": False, "pid": None, "transient_for": None, "geo": dict(_GEO),
                              "activatable": False, "title": "hidden"}
        xserver.stack.append(F)
        xserver.client_pids = {int(A) & ~_MASK: 77, int(F) & ~_MASK: 77}
        xserver.pids_comparable = True
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(F)]

    def test_transient_lineage_is_not_an_exemption(self, xserver):
        """A masked frame window made transient for A would otherwise escape:
        lineage says who owns a dialog, not which window a frame is."""
        xserver.windows[B]["transient_for"] = A
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(B)]

    def test_input_only_windows_are_exempt(self, xserver):
        """Window class is immutable and no toolkit renders a frame into an
        InputOnly window, so even one of the frame's title and size is not a
        candidate."""
        xserver.windows[B]["input_only"] = True
        assert _ownership_backend(xserver).current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}

    def test_input_only_anchor_draws_no_frame(self, xserver):
        """The class that exempts every other window cannot hold
        the frame when it is the bound window either."""
        _drop(xserver, B)
        xserver.windows[A]["input_only"] = True
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert "InputOnly" in ownership["detail"]

    @pytest.mark.parametrize("geo, gtk, net, exact", [
        ({"width": 440, "height": 340}, [20, 20, 20, 20], [], True),   # CSD margins
        ({"width": 400, "height": 300}, [], [], True),                 # plain client size
        ({"width": 390, "height": 270}, [], [5, 5, 25, 5], True),      # WM frame included
        ({"width": 401, "height": 299}, [], [], True),                 # rounding
        ({"width": 800, "height": 600}, [], [], True),                 # GDK_SCALE=2
        ({"width": 1200, "height": 900}, [], [], True),                # GDK_SCALE=3
        ({"width": 600, "height": 450}, [], [], True),                 # Qt factor 1.5
        ({"width": 300, "height": 225}, [], [], True),                 # Qt factor 0.75
        ({"width": 400, "height": 400}, [], [], False),                # another shape
        ({"width": 440, "height": 340}, [10, 10, 10, 10], [], False),
        ({"width": 10, "height": 8}, [], [], False),                   # below the scale floor
    ])
    def test_frame_must_be_drawable_by_the_bound_window(self, xserver, geo, gtk, net, exact):
        """The frame reports the toolkit's own pixels: the bound window must
        render it at one scale (the same in both dimensions), from 1/20 up."""
        _drop(xserver, B)
        xserver.windows[A].update(geo={"x": 0, "y": 0, **geo}, gtk_extents=gtk, net_extents=net)
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is exact
        if not exact:
            assert "cannot draw the accessibility frame" in ownership["detail"]

    # -- coordinate divergence never removes a candidate

    def test_scaled_frame_window_blocks_a_decoy_at_the_logical_size(self, xserver):
        """GTK3 at GDK_SCALE=2. The
        frame (400x300 logical) is B's, an 800x600 window retitled behind the
        toolkit; decoy A of the same process copies the frame's logical size
        and title. The successor rule found B "different" and admitted A, and
        the click reached B's button. B draws the frame at scale 2, so it is
        a candidate beside A: refused."""
        xserver.windows[B].update(geo={"x": 0, "y": 0, "width": 800, "height": 600},
                                  title="vtcu-frame")
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["other_windows"] == [int(B)]

    def test_scaled_frame_window_bound_honestly_is_exact(self, xserver):
        """The same state bound to B itself (the review's R-a false refusal):
        B is the only window that can draw the frame."""
        xserver.windows.pop(A)
        xserver.stack.remove(A)
        xserver.windows[B].update(geo={"x": 0, "y": 0, "width": 800, "height": 600})
        backend = _ownership_backend(xserver)
        backend._exact_native_anchor = int(B)
        backend._window_id = int(B)
        assert backend.current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}

    @pytest.mark.parametrize("width, height", [(1200, 900), (2000, 1500), (600, 450), (300, 225),
                                               (20, 15)])
    def test_frame_window_at_any_admitted_scale_blocks_the_decoy(self, xserver, width, height):
        """Integer GDK scales up to any size, Qt's fractional factors above
        and below 1, down to the 1/20 floor: no scale is an exclusion."""
        xserver.windows[B].update(geo={"x": 0, "y": 0, "width": width, "height": height},
                                  title="vtcu-frame")
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(B)]

    def test_qt_screen_size_is_the_frame_size_when_window_size_is_not(self, xserver):
        """Qt 5 reports its WINDOW extents with the screen offset
        added (940x900 for a 600x420 frame at 340,240) and its SCREEN extents
        as the frame. The honest window draws the SCREEN size: exact."""
        _drop(xserver, B)
        xserver.windows[A].update(geo={"x": 340, "y": 240, "width": 600, "height": 420})
        frame = {**_FRAME, "extents": {"window": [940, 900], "screen": [600, 420]}}
        assert _ownership_backend(xserver, frame).current_window_ownership() == {
            "exact": True, "basis": "corresponding_native_frame"}

    def test_window_manager_frame_size_counts_for_every_window(self, xserver):
        """GTK 3 reports its manager frame's size when the manager publishes
        no _NET_FRAME_EXTENTS: B, reparented into a 476x397 frame, draws a
        476x397 accessibility frame through it, beside decoy A of that size."""
        xserver.windows[W] = {"mapped": True, "pid": None, "transient_for": None,
                              "geo": {"x": 0, "y": 0, "width": 476, "height": 397},
                              "activatable": False, "title": ""}
        xserver.stack.append(W)
        xserver.windows[B].update(frame_parent=W, title="vtcu-frame")
        xserver.windows[A].update(geo={"x": 0, "y": 0, "width": 476, "height": 397})
        frame = {**_FRAME, "extents": {"window": [476, 397], "screen": [476, 397]}}
        ownership = _ownership_backend(xserver, frame).current_window_ownership()
        assert ownership["exact"] is False and ownership["other_windows"] == [int(B)]

    def test_unresponsive_application_is_not_zero_frames(self, xserver):
        """The registry lists an application that stopped
        answering by pid only. Its zero top levels are unread, not "no
        frame" - neither the exact rule nor the single-frame rule may read
        them as a verdict."""
        _drop(xserver, B)
        backend = _ownership_backend(xserver)
        backend._available_atspi_apps = lambda: [
            {"pid": 77, "top_levels": [], "read": "unresponsive"}]
        ownership = backend.current_window_ownership()
        assert ownership == {"exact": False, "reason": "accessibility_application_unresponsive"}
        backend._exact_native_anchor = None
        assert backend.current_window_ownership() == {
            "exact": False, "reason": "accessibility_application_unresponsive"}

    @pytest.mark.parametrize("damage", [
        "frame_extents", "anchor_title", "anchor_extents", "other_title", "other_extents",
    ])
    def test_unreadable_facts_keep_correspondence_unproven(self, xserver, damage):
        _gtk4_shape(xserver)
        frame = dict(_FRAME)
        if damage == "frame_extents":
            frame.pop("extents")
        elif damage == "anchor_title":
            xserver.windows[A]["title"] = None
        elif damage == "anchor_extents":
            xserver.windows[A]["gtk_extents"] = None
        elif damage == "other_title":
            xserver.windows[M]["title"] = None
        else:
            xserver.windows[M]["net_extents"] = [1, 2]
        ownership = _ownership_backend(xserver, frame).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"

    def test_a_change_during_the_read_is_read_again(self, xserver):
        """The candidate's read gap: M is 1x1 when read, then mapped and
        grown before the read ends. The watch reports it, the read is
        discarded, and the fresh read sees M matching the frame."""
        _gtk4_shape(xserver)

        def grow(server):
            server.windows[M].update(mapped=True, geo=dict(_GEO))
            return [{"type": 19, "window": int(M)}]

        xserver.scheduled_changes = [grow]
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert xserver.reads == 2
        assert ownership["exact"] is False and ownership["other_windows"] == [int(M)]

    def test_a_change_that_reverts_inside_the_read_still_voids_it(self, xserver):
        _gtk4_shape(xserver)
        xserver.scheduled_changes = [lambda server: [{"type": 28, "window": int(M)}]]
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert xserver.reads == 2
        assert ownership == {"exact": True, "basis": "corresponding_native_frame"}

    def test_windows_that_never_stop_changing_refuse(self, xserver):
        _gtk4_shape(xserver)
        xserver.scheduled_changes = [lambda server: [{"type": 22, "window": int(A)}]] * 5
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert xserver.reads == 3
        assert ownership["exact"] is False
        assert "changed during every correspondence read" in ownership["detail"]

    def test_two_real_frames_stay_ambiguous(self, xserver):
        _gtk4_shape(xserver)
        second = {**_FRAME, "title": "Other - Text Editor"}
        ownership = _ownership_backend(xserver, _FRAME, second).current_window_ownership()
        assert ownership == {"exact": False, "reason": "window_ownership_ambiguous",
                             "independent_frames": 2}

    def test_destroyed_or_replaced_anchor_refuses(self, xserver):
        """A stale binding never transfers: a successor window with A's title
        and size is another XID, and the bound XID itself is gone."""
        _gtk4_shape(xserver)
        row = xserver.windows.pop(A)
        xserver.stack.remove(A)
        xserver.windows[D] = dict(row)
        xserver.stack.append(D)
        ownership = _ownership_backend(xserver).current_window_ownership()
        assert ownership["exact"] is False
        assert ownership["reason"] == "exact_native_correspondence_unproven"

    def test_a_reused_window_id_does_not_revive_a_destroyed_binding(self, xserver, monkeypatch):
        """The server handed a destroyed anchor's XID to a new
        window (a client that reconnects gets its resource base back), and
        the existence probe answers "live" for the newcomer. The destruction
        latched since binding makes that XID absent; unknown continuity is
        inconclusive, never live."""

        class _Watch:
            state = "continuous"

            def watch(self, _xid):
                return True

            def status(self, _xid):
                return self.state

        watch = _Watch()
        monkeypatch.setattr(x11_native, "AnchorWatch", lambda: watch)
        monkeypatch.setattr(_helpers, "_x11_window_liveness", lambda _wid: "live")
        backend = _backend()
        assert backend.watch_native_anchor(int(A)) is True
        assert backend.native_window_liveness(int(A)) == "live"
        watch.state = "destroyed"
        assert backend.native_window_liveness(int(A)) == "absent"
        watch.state = "unknown"
        assert backend.native_window_liveness(int(A)) == "inconclusive"
        # An XID the session never bound keeps the plain existence probe.
        assert backend.native_window_liveness(int(B)) == "live"


# ---------------------------------------------------------------------------
# resolution: pid / title selectors that cannot name one window refuse
# ---------------------------------------------------------------------------


class TestWindowResolution:
    def test_pid_never_resolves_to_a_hidden_helper(self, xserver):
        backend, _ = _resolver(xserver)
        xserver.windows[B]["mapped"] = False
        xserver.windows[M] = {"mapped": False, "pid": 77, "transient_for": None, "geo": dict(_GEO),
                              "activatable": False, "input_only": True}
        [ref] = backend.resolve_window(pid=77)
        assert int(ref.native_id, 0) == int(A)  # the one viewable window, never the helper
        assert ref.source == "ewmh_pid" and ref.pid == 77
        xserver.windows[A]["mapped"] = False
        assert backend.resolve_window(pid=77) == []
        assert backend._ambiguous_title_matches  # recorded, not guessed

    def test_pid_with_two_viewable_windows_is_ambiguous(self, xserver):
        backend, _ = _resolver(xserver)
        assert backend.resolve_window(pid=77) == []
        assert {m["window_id"] for m in backend._ambiguous_title_matches} == {int(A), int(B)}

    def test_ambiguous_title_refuses_cleanly_without_an_xidless_adoption(self, xserver, monkeypatch):
        backend, adopted = _resolver(xserver)
        tree = "\n".join(
            f'     {hex(int(w))} "Same - Text Editor": ()  1x1+0+0  +0+0' for w in (A, B))
        monkeypatch.setattr(subprocess, "check_output", lambda *a, **k: tree)
        with pytest.raises(RuntimeError, match="ambiguous"):
            backend.find_window(title="Same - Text Editor")
        assert adopted == []  # never falls through to an accessibility-only frame

    def test_accessibility_ambiguity_without_window_ids_is_not_a_keyerror(self, xserver, monkeypatch):
        """Two AT-SPI candidates that carry no native window id must produce
        the ambiguous-refusal RuntimeError; indexing them like native rows
        (a KeyError) is the regression the old name guards."""
        backend, _ = _resolver(xserver)

        def ambiguous_frames(**_k):
            backend._ambiguous_title_matches = [{"title": "Twin", "pid": 77, "source": "atspi"}] * 2
            return False

        backend._adopt_atspi_window = ambiguous_frames
        with pytest.raises(RuntimeError, match="ambiguous"):
            backend.find_window(title="Twin")
