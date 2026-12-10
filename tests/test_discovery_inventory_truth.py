"""A failed accessibility registry read at the public boundary.

Live, in a private headless Wayland cell: a registered native-Wayland window
was listed by ``windows``, the registry was then churned until the worker's
bounded reconciliation refused it (``WorkerError``), and the same public call
answered an ordinary ``{windows, count, scope, ...}`` without the window -
with 21 X11 rows still in it and nothing saying the registry had not been
read. ``_available_atspi_apps`` had turned the failure into ``[]``.

The model here is the two sources only: an X server that always answers and
a supervised registry client that raises exactly what the worker raised.
Everything between them and the reply - the Linux backend's listing,
``DesktopSession``, the dispatch table, the typed client and its wire
projection - is the real code. A reply that does not contain a registered
window must say the registry was not read, must still carry the X server's
rows, and must list the window again once the registry answers.

The same omission through a read that *succeeds*. Live, in
the same cell: three registered X11 applications were stopped, the worker
spent its metadata budget on them and listed the native-Wayland target that
registered after them by pid only (``read: "unread"``, no top levels). The
read returned, window conversion dropped the target because it had no top
levels, and ``windows`` answered ``ok: true`` with 13 rows and no marker,
three times out of three. The model below returns exactly such rows; the
second half of this file holds the reply, the attach, the modal and the
agent surface to the same statement: what was listed without being read is
not absent.

The same two sources decide what a row offers. The listing folds the frame
that carries an X11 row's pid and title into that row. When exactly one
frame does, and its address and title select it alone, the row's attach
object names it beside the window_id, so one attach binds both halves;
anything short of one, or a read that missed an application, leaves the
window_id alone.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List

import pytest

from src.backends.linux import LinuxBackend
from src.backends.linux import _helpers as linux_helpers
from src.backends.linux import x11_native
from src.mcp_agent_results import _project_agent_result
from src.platform.contracts import WorkerError
from src.sdk.client import InProcessClient, response_to_wire
from src.sdk.contracts import Request
from src.session import DesktopSession

#: The message the supervised client raised in the measured run.
_CHURN = (
    "a11y worker error during 'list_apps': RuntimeError: the accessibility "
    "registry changed during every one of 4 reads; no complete inventory was read"
)
_X11_ID = 111
_NATIVE = {"title": "Native Target", "pid": 200, "atspi_root": 0, "atspi_path": [0]}


class _Registry:
    """The supervised registry client: answers, or raises like the worker."""

    alive = True
    generation = 1

    def __init__(self) -> None:
        self.churning = False
        self.reads = 0
        #: What a read that succeeds returns: one row per registered member.
        self.apps: List[Dict[str, Any]] = [_read_app(200, "native", "Native Target")]

    def list_apps(self, *_args: Any, **_kwargs: Any) -> List[Dict[str, Any]]:
        self.reads += 1
        if self.churning:
            raise WorkerError(_CHURN, outcome="not_applied")
        return copy.deepcopy(self.apps)


def _read_app(pid: int, name: str, *titles: str, **frame: Any) -> Dict[str, Any]:
    """A registered application the worker read: its top levels are known."""
    return {
        "name": name,
        "pid": pid,
        "read": "complete",
        "windows": list(titles),
        "top_levels": [
            {
                "title": title,
                "role": "frame",
                "modal": False,
                "focused": False,
                "atspi_root": 0,
                "atspi_path": [index],
                **frame,
            }
            for index, title in enumerate(titles)
        ],
    }


def _listed_only(pid: int, read: str) -> Dict[str, Any]:
    """A registered application as the worker lists one it did not read:
    the pid the bus daemon answers, the label, and nothing else."""
    return {"name": "", "pid": pid, "child_count": -1, "toolkit": "",
            "windows": [], "top_levels": [], "read": read}


def _backend(monkeypatch) -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    for name, value in {
        "_pid": None, "_agent_pid": None, "_launch_pid": None,
        "_native_window_pid": None, "_window_id": None, "_atspi_pid": None,
        "_atspi_app_name": "", "_atspi_window_title": "", "_atspi_root": None,
        "_atspi_path": None, "_atspi_role": "", "_atspi_focused": False,
        "_atspi_identity_candidates": [], "_identity_warnings": [],
        "_pid_relations": {}, "_pid_provenance": {}, "_find_title_re": None,
        "_app_accessible": None, "_app_accessibles": None, "_walk_cache": None,
        "_scene_tree_cache": {}, "_atspi": False, "_a11y_generation": 0,
        "_ambiguous_title_matches": [], "_foreign_title_matches": [],
        "_unknown_title_matches": [], "_capture_broker": None,
        "_semantic_event_watcher": None,
    }.items():
        setattr(backend, name, value)
    backend._a11y_client = _Registry()

    def xdotool(*args: Any, check: bool = False) -> str:
        if args == ("getactivewindow",):
            return str(_X11_ID)
        if args == ("getwindowname", str(_X11_ID)):
            return "X11 Editor"
        if args == ("getwindowpid", str(_X11_ID)):
            return "100"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", xdotool)
    monkeypatch.setattr(linux_helpers, "_root_window_state", lambda: (str(_X11_ID), {_X11_ID: 0}))
    monkeypatch.setattr(
        linux_helpers, "_xwininfo_geometry",
        lambda _wid: {"x": 0, "y": 0, "width": 800, "height": 600},
    )
    monkeypatch.setattr(linux_helpers, "_xwininfo_window_tree", lambda: {})
    monkeypatch.setattr(
        backend, "_window_xprops",
        lambda _wid: {"modal": False, "transient_for": None, "window_type": "normal"},
    )
    return backend


@pytest.fixture
def public(tmp_path, monkeypatch):
    backend = _backend(monkeypatch)
    # The X server is modelled as well, so the test never reaches the host's
    # display: a bound window is watched continuously, and a repeat attach
    # to it reads as the same window.
    from tests.backends.linux.test_pending_close_watch import _Conn, _Server

    x_server = _Server()
    monkeypatch.setattr(x11_native, "NativeX", lambda: _Conn(x_server))
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(session, "_retire_event_stream", lambda: True)
    monkeypatch.setattr(session, "_ensure_event_stream", lambda: True)
    monkeypatch.setattr(session, "_start_a11y_worker", lambda: None)
    # The session installs its own supervised client; the modelled registry
    # takes its place for the calls below.
    supervised = backend._a11y_client
    backend._a11y_client = _Registry()
    client = InProcessClient(session)
    yield client, backend
    backend._a11y_client = supervised
    session.close()


def _windows(client: InProcessClient) -> Dict[str, Any]:
    return response_to_wire(client.process(Request(command="windows", args={}, id="w")))


def _titles(wire: Dict[str, Any]) -> List[str]:
    return [row["title"] for row in wire["result"]["windows"]]


def test_a_settled_registry_lists_the_native_window_beside_the_x11_one(public):
    client, _ = public
    wire = _windows(client)
    assert wire["ok"] is True
    assert _titles(wire) == ["X11 Editor", "Native Target"]
    assert "inventory_complete" not in wire["result"]
    native = wire["result"]["windows"][1]
    assert native["source"] == "atspi" and native["attach"] == _NATIVE


def test_a_failed_registry_read_is_a_failed_reply_that_keeps_the_x11_rows(public):
    """The measured counterexample: before the repair this reply was
    ``ok: true`` with one X11 row and nothing else."""
    client, backend = public
    backend._a11y_client.churning = True
    wire = _windows(client)

    assert wire["ok"] is False
    assert wire["error"]["message"] == "accessibility_inventory_failed"
    # Retrying is the right next step; nothing may forbid it.
    assert wire["error"].get("retryable") is not False
    result = wire["result"]
    assert result["status"] == "partial"
    assert result["inventory_complete"] is False
    assert result["inventory"]["accessibility"] == "failed"
    assert "registry changed during every one of 4 reads" in result["inventory"]["cause"]
    assert result["retry_allowed"] is True
    assert result["next"]["command"] == "windows"
    # The X server's row is legitimate and still attachable.
    assert _titles(wire) == ["X11 Editor"]
    assert result["windows"][0]["attach"] == {"window_id": _X11_ID}
    assert result["count"] == 1


def test_the_native_window_is_listed_again_once_the_registry_settles(public):
    client, backend = public
    before = _windows(client)
    backend._a11y_client.churning = True
    assert _windows(client)["ok"] is False
    backend._a11y_client.churning = False
    after = _windows(client)
    assert after["ok"] is True
    assert after["result"]["windows"] == before["result"]["windows"]


def test_the_agent_surface_does_not_call_a_partial_inventory_complete(public):
    client, backend = public
    backend._a11y_client.churning = True
    response = client.process(Request(command="windows", args={}, id="w"))
    projected = _project_agent_result("windows", dict(response.error.details))
    assert projected["postcondition"]["inventory_complete"] is False
    assert projected["status"] == "partial"


def test_attaching_a_registry_only_window_during_a_failed_read_is_not_window_not_found(public):
    """``window_not_found`` is a claim about an inventory. With the registry
    unread the attach fails as what it is, binds nothing, and the same
    selector attaches once the registry answers."""
    client, backend = public
    backend._a11y_client.churning = True
    failed = client.process(
        Request(command="attach", args={**_NATIVE, "mode": "best_effort", "observe": False}, id="a")
    )
    assert failed.ok is False
    assert failed.error.type == "AccessibilityInventoryError"
    assert "registry changed during every one of 4 reads" in failed.error.message
    assert backend._atspi_window_title == "" and backend._atspi_pid is None

    backend._a11y_client.churning = False
    attached = client.process(
        Request(command="attach", args={**_NATIVE, "mode": "best_effort", "observe": False}, id="b")
    )
    assert attached.ok is True
    assert backend._atspi_window_title == "Native Target" and backend._atspi_pid == 200


def test_an_x11_window_id_still_attaches_and_says_its_identity_is_provisional(public):
    client, backend = public
    backend._a11y_client.churning = True
    attached = client.process(
        Request(
            command="attach",
            args={"window_id": _X11_ID, "mode": "best_effort", "observe": False},
            id="a",
        )
    )
    assert attached.ok is True, attached.error
    assert backend._window_id == _X11_ID
    assert any("could not be read" in warning for warning in backend._identity_warnings)


def test_observation_reports_an_unread_registry_as_an_unknown_modal(public):
    """The same swallow, on the observation side: an unread registry is not
    "no external modal"."""
    client, backend = public
    session = client.session
    assert session._active_external_modal() is None
    session.invalidate_external_modals_cache()
    backend._a11y_client.churning = True
    unknown = session._active_external_modal()
    assert unknown["status"] == "unknown"
    assert unknown["reason"] == "accessibility_inventory_failed"
    assert unknown["attach"] is None
    session.invalidate_external_modals_cache()
    backend._a11y_client.churning = False
    assert session._active_external_modal() is None


def test_the_backend_listing_raises_with_the_x11_rows_instead_of_returning_them(monkeypatch):
    from src.platform.contracts import AccessibilityInventoryError

    backend = _backend(monkeypatch)
    backend._a11y_client.churning = True
    with pytest.raises(AccessibilityInventoryError) as raised:
        backend.list_desktop_windows()
    assert [row["window_id"] for row in raised.value.windows] == [_X11_ID]
    assert isinstance(raised.value.__cause__, AccessibilityInventoryError)
    assert isinstance(raised.value.__cause__.__cause__, WorkerError)


def test_the_in_process_registry_read_fails_the_same_way(monkeypatch):
    """No worker: the stable sweep's own refusal is not an empty registry."""
    from src.platform.contracts import AccessibilityInventoryError

    backend = _backend(monkeypatch)
    backend._a11y_client = None
    backend._atspi = True

    class _Atspi:
        @staticmethod
        def get_desktop(_index: int) -> object:
            return object()

    def unsettled(_desktop: object) -> List[Any]:
        raise RuntimeError("the accessibility registry changed during each of 4 sweeps")

    monkeypatch.setattr(linux_helpers, "Atspi", _Atspi, raising=False)
    monkeypatch.setattr(linux_helpers, "_registry_applications", unsettled)
    with pytest.raises(AccessibilityInventoryError, match="each of 4 sweeps"):
        backend._available_atspi_apps()
    with pytest.raises(AccessibilityInventoryError) as raised:
        backend.list_desktop_windows()
    assert [row["window_id"] for row in raised.value.windows] == [_X11_ID]


# -- a read that succeeds and lists what it did not read ---------

_OTHER = {"title": "Other Native", "pid": 300, "atspi_root": 0, "atspi_path": [0]}


def _budget_spent(backend: LinuxBackend) -> None:
    """The measured read: the X11 application (pid 100) stopped answering,
    the native target (pid 200) was never reached, another native
    application (pid 300) was read."""
    backend._a11y_client.apps = [
        _read_app(300, "other", "Other Native"),
        _listed_only(100, "unresponsive"),
        _listed_only(200, "unread"),
    ]


def test_an_application_listed_without_its_windows_makes_the_reply_partial(public):
    """The measured counterexample: before the repair this reply was
    ``ok: true`` with no marker and without the live native target."""
    client, backend = public
    _budget_spent(backend)
    wire = _windows(client)

    assert wire["ok"] is False
    assert wire["error"]["message"] == "accessibility_inventory_failed"
    assert wire["error"].get("retryable") is not False
    result = wire["result"]
    assert result["status"] == "partial"
    assert result["inventory_complete"] is False
    assert result["retry_allowed"] is True
    assert result["next"]["command"] == "windows"
    # The registry was read - that is not the failure - and the reply names
    # the members whose windows it does not know, by the worker's own label.
    inventory = result["inventory"]
    assert inventory["accessibility"] == "incomplete"
    assert inventory["registered_applications"] == 3
    assert inventory["unread_applications"] == {"unread": [200], "unresponsive": [100]}
    # What was read is kept and attachable: the X server's row and the frame
    # of the application that answered. Nothing is made up for the others.
    assert _titles(wire) == ["X11 Editor", "Other Native"]
    assert result["windows"][0]["attach"] == {"window_id": _X11_ID}
    assert result["windows"][1]["attach"] == _OTHER
    assert result["count"] == 2


def test_one_unanswered_application_is_enough_even_when_the_target_is_listed(public):
    """The lighter control (one stopped provider, budget not spent): the
    target is read and listed, and the reply still does not call itself the
    desktop. A count of rows is not a proof that nothing is missing."""
    client, backend = public
    backend._a11y_client.apps = [
        _listed_only(100, "unresponsive"),
        _read_app(200, "native", "Native Target"),
    ]
    wire = _windows(client)
    assert wire["ok"] is False and wire["result"]["status"] == "partial"
    assert wire["result"]["inventory_complete"] is False
    assert wire["result"]["inventory"]["unread_applications"] == {"unresponsive": [100]}
    assert _titles(wire) == ["X11 Editor", "Native Target"]


def test_the_reply_is_ordinary_again_once_every_application_answers(public):
    client, backend = public
    _budget_spent(backend)
    assert _windows(client)["ok"] is False
    backend._a11y_client.apps = [
        _read_app(300, "other", "Other Native"),
        _read_app(100, "editor", "X11 Editor"),
        _read_app(200, "native", "Native Target"),
    ]
    wire = _windows(client)
    assert wire["ok"] is True
    assert "inventory_complete" not in wire["result"] and "status" not in wire["result"]
    assert _titles(wire) == ["X11 Editor", "Other Native", "Native Target"]


def test_the_agent_tool_reports_an_incomplete_inventory_as_an_error(public):
    """The real default MCP surface over the same session."""
    import json

    from src.mcp_server import McpSessionServer

    client, backend = public
    _budget_spent(backend)
    server = McpSessionServer(client.session, tool_surface="agent")
    reply = server._call_tool(1, {"name": "windows", "arguments": {}})["result"]
    assert reply.get("isError") is True
    body = json.loads(next(item["text"] for item in reply["content"] if item["type"] == "text"))
    assert body["status"] == "partial"
    assert body["postcondition"]["inventory_complete"] is False
    assert body["inventory"]["unread_applications"] == {"unread": [200], "unresponsive": [100]}
    assert [row["title"] for row in body["windows"]] == ["X11 Editor", "Other Native"]


def test_a_title_attach_is_not_window_not_found_while_an_application_is_unread(public):
    """No application that answered shows "Native Target". One that did not
    answer may: the attach fails as an incomplete inventory, binds nothing,
    and succeeds unchanged once that application is read."""
    client, backend = public
    _budget_spent(backend)
    request = {"title": "Native Target", "mode": "best_effort", "observe": False}
    failed = client.process(Request(command="attach", args=request, id="a"))
    assert failed.ok is False
    assert failed.error.type == "AccessibilityInventoryError"
    assert "were not read" in failed.error.message
    assert backend._atspi_window_title == "" and backend._atspi_pid is None

    backend._a11y_client.apps = [
        _read_app(300, "other", "Other Native"),
        _read_app(200, "native", "Native Target"),
    ]
    attached = client.process(Request(command="attach", args=request, id="b"))
    assert attached.ok is True, attached.error
    assert backend._atspi_window_title == "Native Target" and backend._atspi_pid == 200


def test_a_title_that_only_the_read_applications_make_unique_selects_nothing(public):
    """"Other Native" is unique among the applications that answered. That
    is not unique on the desktop, so a title alone does not bind it."""
    client, backend = public
    _budget_spent(backend)
    failed = client.process(Request(
        command="attach", args={"title": "Other Native", "mode": "best_effort", "observe": False}, id="a"))
    assert failed.ok is False
    assert failed.error.type == "AccessibilityInventoryError"
    assert backend._atspi_window_title == "" and backend._atspi_pid is None


def test_a_listed_row_of_an_application_that_answered_still_attaches(public):
    """The partial reply's rows are usable: a row's attach object pins its
    process, and that process was read."""
    client, backend = public
    _budget_spent(backend)
    row = _windows(client)["result"]["windows"][1]["attach"]
    attached = client.process(
        Request(command="attach", args={**row, "mode": "best_effort", "observe": False}, id="a"))
    assert attached.ok is True, attached.error
    assert backend._atspi_window_title == "Other Native" and backend._atspi_pid == 300


def test_an_x11_attach_stays_provisional_when_only_a_title_would_identify_it(public):
    """The X window's pid (100) is not registered (a sandboxed pid). The one
    application that answered happens to carry its title; an unread one may
    too, so the title proves nothing and the identity stays provisional."""
    client, backend = public
    backend._a11y_client.apps = [
        _read_app(300, "sandboxed", "X11 Editor"),
        _listed_only(200, "unread"),
    ]
    attached = client.process(Request(
        command="attach", args={"window_id": _X11_ID, "mode": "best_effort", "observe": False}, id="a"))
    assert attached.ok is True, attached.error
    assert backend._window_id == _X11_ID
    assert backend._atspi_pid == 100  # the X window's own pid, not pid 300
    assert backend._pid_provenance["atspi_pid"] == "provisional X11 window PID"
    assert any("not read completely" in warning and "provisional" in warning
               for warning in backend._identity_warnings)

    # Read completely, the same title is evidence again.
    backend._a11y_client.apps = [_read_app(300, "sandboxed", "X11 Editor"), _read_app(200, "native", "Native Target")]
    again = client.process(Request(
        command="attach", args={"window_id": _X11_ID, "mode": "best_effort", "observe": False}, id="b"))
    assert again.ok is True, again.error
    assert backend._atspi_pid == 300


def test_an_x11_attach_keeps_a_pid_the_x_server_and_the_registry_agree_on(public):
    client, backend = public
    _budget_spent(backend)  # pid 100 is registered, and did not answer
    attached = client.process(Request(
        command="attach", args={"window_id": _X11_ID, "mode": "best_effort", "observe": False}, id="a"))
    assert attached.ok is True, attached.error
    assert backend._atspi_pid == 100
    assert backend._pid_provenance["atspi_pid"] == "AT-SPI exact window PID"


def test_observation_reports_an_unread_application_as_an_unknown_modal(public):
    client, backend = public
    session = client.session
    _budget_spent(backend)
    session.invalidate_external_modals_cache()
    unknown = session._active_external_modal()
    assert unknown is not None, "an unread application was reported as no modal"
    assert unknown["status"] == "unknown"
    assert unknown["reason"] == "accessibility_inventory_failed"
    assert "were not read" in unknown["error"]
    assert unknown["attach"] is None
    assert unknown["owner_relationship"] == "unknown"

    # A modal that *was* read is still the answer; nothing is withheld.
    backend._a11y_client.apps = [
        _read_app(300, "other", "Confirm", modal=True, focused=True, role="dialog"),
        _listed_only(200, "unread"),
    ]
    session.invalidate_external_modals_cache()
    modal = session._active_external_modal()
    assert modal["title"] == "Confirm" and modal["modal"] is True
    assert modal["attach"] == {"title": "Confirm", "pid": 300, "atspi_root": 0, "atspi_path": [0]}

    backend._a11y_client.apps = [_read_app(300, "other", "Other Native")]
    session.invalidate_external_modals_cache()
    assert session._active_external_modal() is None


def test_the_backend_listing_raises_with_every_row_that_was_read(monkeypatch):
    from src.platform.contracts import AccessibilityInventoryError

    backend = _backend(monkeypatch)
    _budget_spent(backend)
    with pytest.raises(AccessibilityInventoryError) as raised:
        backend.list_desktop_windows()
    assert [row["title"] for row in raised.value.windows] == ["X11 Editor", "Other Native"]
    assert raised.value.unread_applications == {"unresponsive": [100], "unread": [200]}
    assert raised.value.registered_applications == 3


def test_a_deep_find_inventory_keeps_the_read_rows_and_says_it_is_partial(public):
    """A search over an incomplete inventory may not conclude ``absent``:
    the windows it searched are the ones that were read, and it says so."""
    from src.sdk.deep_find import FindBudget

    client, backend = public
    _budget_spent(backend)
    records, partial = client.session._deep_find_window_records(
        scope="active_platform", budget=FindBudget.parse(None))
    assert partial == "provider_unavailable"
    assert [raw.get("title") for raw, _projected, _current in records] == ["X11 Editor", "Other Native"]


def test_a_title_selects_no_provider_while_a_listed_application_is_unread():
    """The rule both X11 consumers share (the attach reconciliation and the
    per-window provider read): a unique title among the applications that
    answered is unproven, not ambiguous; an agreed pid still selects."""
    apps = [_read_app(300, "sandboxed", "X11 Editor"), _listed_only(200, "unread")]
    assert linux_helpers._select_atspi_identity(apps, title="X11 Editor", window_pid=100) == (None, [], "")
    apps.append(_listed_only(100, "unresponsive"))
    chosen, _candidates, source = linux_helpers._select_atspi_identity(
        apps, title="X11 Editor", window_pid=100)
    assert chosen["pid"] == 100 and source == "AT-SPI exact window PID"


# -- a window's one frame, offered as a paired attach ---------------

_PAIRED = {"window_id": _X11_ID, "atspi_root": 0, "atspi_path": [0], "title": "X11 Editor"}


def test_a_window_with_one_frame_of_its_pid_and_title_offers_the_paired_attach(public):
    """In 75 of 90 DeepSeek save-copy runs the first three calls were
    ``windows``, an attach by window_id whose reply suggested the frame, and
    that paired attach. The row offers the pairing now: passed unchanged, it
    binds both halves in one attach, which still says it is not proven."""
    client, backend = public
    backend._a11y_client.apps = [
        _read_app(100, "editor", "X11 Editor"),
        _read_app(200, "native", "Native Target"),
    ]
    wire = _windows(client)
    assert wire["ok"] is True
    assert _titles(wire) == ["X11 Editor", "Native Target"]
    assert wire["result"]["windows"][0]["attach"] == _PAIRED

    attached = response_to_wire(client.process(Request(
        command="attach", args={**_PAIRED, "mode": "best_effort", "observe": False}, id="a")))
    assert attached["ok"] is True, attached.get("error")
    assert backend._window_id == _X11_ID
    assert backend._atspi_window_title == "X11 Editor" and backend._atspi_pid == 100
    codes = [row["code"] for row in attached["result"]["limitations"]]
    assert "frame_pair_unproven" in codes
    assert "window_ownership_ambiguous" not in codes


@pytest.mark.parametrize(
    "apps",
    [
        pytest.param(
            [_read_app(100, "editor", "X11 Editor", "X11 Editor")],
            id="two frames carry its pid and title",
        ),
        pytest.param(
            [_read_app(100, "editor", "X11 Editor"), _read_app(300, "other", "X11 Editor")],
            id="its frame's address and title select another frame too",
        ),
        pytest.param(
            [_read_app(100, "editor", "X11 Editor"), _listed_only(200, "unread")],
            id="an application was not read",
        ),
    ],
)
def test_a_window_is_offered_no_pairing_unless_one_frame_is_its_own(public, apps):
    """Choosing between two frames, offering an address the attach would
    resolve to two frames, or trusting a read that missed an application
    would be a guess: the row keeps its window_id alone."""
    client, backend = public
    backend._a11y_client.apps = apps
    rows = _windows(client)["result"]["windows"]
    assert rows[0]["title"] == "X11 Editor"
    assert rows[0]["attach"] == {"window_id": _X11_ID}


def test_two_windows_with_the_frame_pid_and_title_are_offered_no_pairing(public, monkeypatch):
    client, backend = public
    backend._a11y_client.apps = [_read_app(100, "editor", "X11 Editor")]

    def xdotool(*args: Any, check: bool = False) -> str:
        if args == ("getactivewindow",):
            return str(_X11_ID)
        if args[:1] == ("getwindowname",):
            return "X11 Editor"
        if args[:1] == ("getwindowpid",):
            return "100"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", xdotool)
    monkeypatch.setattr(
        linux_helpers, "_root_window_state", lambda: (str(_X11_ID), {_X11_ID: 0, 112: 1}))
    rows = _windows(client)["result"]["windows"]
    assert [row["attach"] for row in rows] == [{"window_id": _X11_ID}, {"window_id": 112}]
