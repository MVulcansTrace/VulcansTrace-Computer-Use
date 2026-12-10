"""The federated router refuses a Windows attach that names a WSLg RAIL mirror from the
Windows lane's reading of that window now - with or without an inventory before it.

A fresh router
admitted ``attach {platform: windows, hwnd: <mirror>, title: <its exact title>}`` with dispatched activation: the
router's mirror check read the kinds a previous ``windows`` inventory had retained, and a session that had listed
nothing had retained none. The same check also answered from that memory after the desktop had changed.

The two children here are the suite's fakes (``test_federated_client``). The Windows fake publishes each row's
``kind`` as the companion derives it from the Win32 class; where a request reaches the child, the fake answers with
the refusal the repaired companion publishes (``tests/backends/win/test_mirror_window_admission.py`` holds that
side).
"""
from __future__ import annotations

from typing import Any, Dict, List

import pytest

from src.continuation_contract import is_executable_continuation
from src.sdk import Request
from tests.sdk.test_federated_client import _router, _watch_round_desktop

MIRROR, MIRROR_TITLE = "3867960", "VulcansTrace (Ubuntu-26.04)"
CODE, CODE_TITLE = "525584", "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code"
LINUX_WINDOW = "4194319"
#: What the repaired Windows companion answers when a selection it resolved is a mirror.
COMPANION_REFUSAL: Dict[str, Any] = {
    "status": "refused", "attached": False, "outcome": "not_applied", "error": "mirror_window_refused",
    "kind": "wslg_mirror", "window_id": int(MIRROR), "title": MIRROR_TITLE, "window_class": "RAIL_WINDOW",
    "next": {"command": "windows", "reason": "This session serves Windows windows only."},
    "binding_preserved": False,
    "authorization": {"decision": "granted", "effects": [], "primary_outcome": "not_applied"},
}


def desktop(*, inventory: bool, active_platform: str | None = None):
    """The watch-round desktop (an application, its RAIL mirror, VS Code, the shell) beside the Linux window the
    mirror presents; ``inventory`` decides whether the session has listed it."""
    router, wslg, windows = _router(active_platform=active_platform)
    wslg.desktop_windows = [{"window_id": LINUX_WINDOW, "title": "VulcansTrace", "pid": 10, "geometry": {}}]
    _watch_round_desktop(windows)
    if inventory:
        assert router.process(Request(command="windows")).ok is True
    wslg.requests.clear()
    windows.requests.clear()
    return router, wslg, windows


def commands(client: Any) -> List[str]:
    return [request.command for request in client.requests]


def row(windows: Any, hwnd: str) -> Dict[str, Any]:
    return next(item for item in windows.desktop_windows if item["hwnd"] == hwnd)


def mirror_refused(response: Any, *, mode: str | None = "best_effort", hwnd: str = MIRROR) -> Dict[str, Any]:
    """The W-5 mirror refusal: the existing error, naming the hwnd and its kind, nothing applied, and the exact WSLg
    attach for the same window with the mode the request carried."""
    assert response.ok is False, response
    assert response.error.type == "MirrorWindowRefused", response.error
    details = response.error.details
    assert (details["platform"], details["hwnd"], details["kind"]) == ("windows", hwnd, "wslg_mirror")
    assert details["outcome"] == "not_applied"
    expected = {"platform": "wslg", "window_id": LINUX_WINDOW} | ({"mode": mode} if mode is not None else {})
    assert (details["next"]["command"], details["next"]["arguments"]) == ("attach", expected)
    return details


# ── M2: refused alike with and without an inventory, before the Windows lane sees an attach ───────────────────


@pytest.mark.parametrize("inventory", [False, True], ids=["cold-session", "after-inventory"])
@pytest.mark.parametrize(
    "selector",
    [{}, {"title": MIRROR_TITLE}, {"title_re": r"^VulcansTrace \("}, {"title": CODE_TITLE}],
    ids=["hwnd-only", "hwnd+exact-title", "hwnd+title-pattern", "hwnd+mismatched-title"],
)
def test_a_windows_attach_naming_the_mirror_is_refused_with_no_attach_dispatched(inventory, selector):
    router, wslg, windows = desktop(inventory=inventory)

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": int(MIRROR), "mode": "best_effort", **selector})
    )

    mirror_refused(response)
    # One read of each lane: what the hwnd is now, and which Linux window carries its title. No attach anywhere -
    # the mirror is not adopted and the Linux window is not substituted for it.
    assert commands(windows) == ["windows"]
    assert commands(wslg) == ["windows"]
    assert router.active_platform is None


def test_the_refusal_in_a_cold_session_carries_a_next_that_attaches_as_it_stands():
    """The reads the admission makes are not an inventory the caller was served: the WSLg attach the refusal
    publishes is admitted unchanged, and attaches the Linux window."""
    router, wslg, _windows = desktop(inventory=False)
    refusal = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE,
                                        "mode": "best_effort"})
    )

    followed = router.process(Request(command="attach", args=dict(mirror_refused(refusal)["next"]["arguments"])))

    assert followed.ok is True and followed.result["attached"] is True
    assert router.active_platform == "wslg"
    assert wslg.requests[-1].args["window_id"] == LINUX_WINDOW


@pytest.mark.parametrize("inventory", [False, True], ids=["cold-session", "after-inventory"])
def test_a_mirror_refusal_leaves_the_active_lane_where_it_was(inventory):
    router, wslg, windows = desktop(inventory=inventory, active_platform="wslg")

    mirror_refused(
        router.process(Request(command="attach", args={"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE})),
        mode=None,
    )
    router.process(Request(command="observe"))

    assert router.active_platform == "wslg"
    assert wslg.requests[-1].command == "observe"
    assert "observe" not in commands(windows)


def test_repeated_refusals_then_a_native_attach_and_the_linux_attach_both_work():
    router, wslg, windows = desktop(inventory=False)
    mirror = {"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE, "mode": "best_effort"}

    refusals = [router.process(Request(command="attach", args=dict(mirror))) for _ in range(3)]
    native = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": CODE, "title": CODE_TITLE,
                                        "mode": "best_effort"})
    )
    linux = router.process(Request(command="attach", args=dict(mirror_refused(refusals[-1])["next"]["arguments"])))

    for refusal in refusals:
        mirror_refused(refusal)
    assert native.ok is True and native.result["active_platform"] == "windows"
    assert [request.args.get("hwnd") for request in windows.requests if request.command == "attach"] == [CODE]
    assert linux.ok is True and router.active_platform == "wslg"


# ── Legitimate Windows attachments ───────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("inventory", [False, True], ids=["cold-session", "after-inventory"])
def test_a_native_windows_window_attaches_after_the_lane_is_read(inventory):
    router, wslg, windows = desktop(inventory=inventory)

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": CODE, "title": CODE_TITLE,
                                        "mode": "best_effort"})
    )

    assert response.ok is True and response.result["attached"] is True
    assert router.active_platform == "windows"
    assert commands(windows) == ["windows", "attach"]
    assert windows.requests[-1].args["hwnd"] == CODE
    assert commands(wslg) == []


# ── Identity is what the Windows lane reads now, never what an inventory retained ────────────────────────────────


def test_a_handle_the_inventory_listed_as_an_application_is_refused_once_it_is_a_mirror():
    """The retained row said ``application`` and the request carries its retained title: only the fresh read knows
    the handle now belongs to a mirror."""
    router, _wslg, windows = desktop(inventory=True)
    row(windows, CODE).update(kind="wslg_mirror", window_class="RAIL_WINDOW", title=MIRROR_TITLE)
    windows.desktop_windows.remove(row(windows, MIRROR))

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": CODE, "title": CODE_TITLE})
    )

    assert response.ok is False and response.error.type == "MirrorWindowRefused"
    assert response.error.details["hwnd"] == CODE
    assert response.error.details["next"]["arguments"] == {"platform": "wslg", "window_id": LINUX_WINDOW}
    assert commands(windows) == ["windows"]


def test_a_handle_the_inventory_listed_as_a_mirror_is_not_called_one_once_it_is_an_application():
    """The retained row said ``wslg_mirror``; the handle now belongs to a Windows application. It is not refused as
    a mirror: the stale inventory makes it a cold selection, and a fresh inventory admits it by its title."""
    router, _wslg, windows = desktop(inventory=True)
    row(windows, MIRROR).update(kind="application", window_class="Notepad", title="notes.txt - Notepad")
    reused = {"platform": "windows", "hwnd": MIRROR, "title": "notes.txt - Notepad", "mode": "best_effort"}

    stale = router.process(Request(command="attach", args=dict(reused)))
    router.process(Request(command="windows"))
    fresh = router.process(Request(command="attach", args=dict(reused)))

    assert stale.ok is False and stale.error.type == "ColdAttachRefused"
    assert fresh.ok is True and router.active_platform == "windows"


def test_a_mirror_that_has_gone_is_left_to_the_windows_lane_to_answer_for():
    """The router does not answer ``MirrorWindowRefused`` for a window that is no longer there, and publishes no
    WSLg attach for it: the request reaches the lane, whose stale-window refusal is the truthful one."""
    router, wslg, windows = desktop(inventory=True)
    windows.desktop_windows.remove(row(windows, MIRROR))
    windows.fail_command = "attach"
    windows.fail_details = {"status": "error", "error": "window_not_found", "attached": False,
                            "binding_preserved": False}

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE})
    )

    assert response.ok is False and response.error.type != "MirrorWindowRefused"
    assert response.error.details["error"] == "window_not_found"
    assert commands(windows) == ["windows", "attach"]
    assert commands(wslg) == []


# ── A selection only the Windows lane resolves, and a handle that changes after the read ─────────────────────────


@pytest.mark.parametrize(
    "selector",
    [{"title": MIRROR_TITLE}, {"title_re": r"^VulcansTrace \("}, {"active": True}, {"hwnd": CODE, "title": CODE_TITLE}],
    ids=["exact-title", "title-pattern", "foreground", "hwnd-that-became-a-mirror-after-the-read"],
)
def test_the_windows_lanes_own_mirror_refusal_is_published_as_the_w5_refusal(selector):
    """A title or foreground selection names no hwnd for the router to read, and a handle can change between the
    read and the attach: the lane refuses where its selection resolves, and the router publishes that as the same
    W-5 refusal - the WSLg attach as ``next``, the lane's receipt beside it, and the route it was on unchanged."""
    router, wslg, windows = desktop(inventory=False, active_platform="wslg")
    windows.fail_command = "attach"
    resolved = str(selector.get("hwnd", MIRROR))
    windows.fail_details = dict(COMPANION_REFUSAL, window_id=int(resolved))

    response = router.process(
        Request(command="attach", args={"platform": "windows", "mode": "best_effort", **selector})
    )

    details = mirror_refused(response, hwnd=resolved)
    assert details["authorization"] == COMPANION_REFUSAL["authorization"]
    assert details["binding_preserved"] is False
    assert router.active_platform == "wslg" and details["active_platform"] == "wslg"
    assert commands(windows)[-1] == "attach"
    assert commands(wslg) == ["windows"]  # the link read; the Linux window is not attached in the mirror's place


# ── The usable next, and what it never claims ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "linux_windows",
    [
        [],
        [{"window_id": "1", "title": "VulcansTrace", "pid": 10, "geometry": {}},
         {"window_id": "2", "title": "VulcansTrace", "pid": 11, "geometry": {}}],
        [{"window_id": "9", "title": "Another window", "pid": 10, "geometry": {}}],
    ],
    ids=["no-linux-window", "two-linux-windows-carry-the-title", "no-linux-window-carries-the-title"],
)
def test_without_one_linux_window_carrying_the_title_the_next_is_the_inventory_and_no_window_id(linux_windows):
    router, wslg, windows = desktop(inventory=False)
    wslg.desktop_windows = linux_windows

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE,
                                        "mode": "best_effort"})
    )

    assert response.ok is False and response.error.type == "MirrorWindowRefused"
    next_step = response.error.details["next"]
    assert set(next_step) == {"command", "reason"} and next_step["command"] == "windows"
    assert is_executable_continuation(next_step)
    assert commands(windows) == ["windows"]


def test_a_linux_inventory_that_fails_establishes_no_identity_and_one_that_is_partial_still_links_its_rows():
    router, wslg, _windows = desktop(inventory=False)
    mirror = {"platform": "windows", "hwnd": MIRROR, "title": MIRROR_TITLE, "mode": "best_effort"}
    wslg.fail_command = "windows"

    unread = router.process(Request(command="attach", args=dict(mirror)))
    wslg.fail_details = {"status": "partial", "error": "accessibility_inventory_failed",
                         "windows": list(wslg.desktop_windows)}
    partial = router.process(Request(command="attach", args=dict(mirror)))

    assert unread.error.type == "MirrorWindowRefused" and unread.error.details["next"]["command"] == "windows"
    mirror_refused(partial)


# ── A read that fails refuses the attach; nothing stands in for it ───────────────────────────────────────────────


@pytest.mark.parametrize("inventory", [False, True], ids=["cold-session", "after-inventory"])
@pytest.mark.parametrize("failure", ["fail_command", "raise_command"], ids=["lane-error", "transport-lost"])
@pytest.mark.parametrize("hwnd", [MIRROR, CODE], ids=["mirror", "application"])
def test_an_unclassified_hwnd_is_not_attached_and_no_earlier_inventory_decides_it(inventory, failure, hwnd):
    router, wslg, windows = desktop(inventory=inventory, active_platform="wslg")
    setattr(windows, failure, "windows")

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": hwnd, "title": row(windows, hwnd)["title"],
                                        "mode": "best_effort"})
    )

    assert response.ok is False
    assert response.error.type == ("ActionFailed" if failure == "fail_command" else "ConnectionError")
    details = response.error.details
    assert (details["refused_at"], details["attach_dispatched"], details["hwnd"]) == ("mirror_admission", False, hwnd)
    assert commands(windows) == ["windows"]
    assert commands(wslg) == []
    assert router.active_platform == "wslg"


# ── Other requests that would attach the Windows lane to a mirror ────────────────────────────────────────────────


def test_correlating_a_mirror_is_refused_before_either_lane_is_attached():
    """``correlate_window`` attaches the candidate hwnd on the Windows lane to capture it. A mirror candidate is the
    same W-5 refusal, decided on the inventory the command reads, before the Linux window is attached either."""
    router, wslg, windows = desktop(inventory=False, active_platform="wslg")

    response = router.process(
        Request(command="correlate_window",
                args={"wslg_window_id": LINUX_WINDOW, "windows_hwnd": MIRROR, "mode": "best_effort"})
    )

    mirror_refused(response)
    assert commands(windows) == ["windows"] and commands(wslg) == ["windows"]
    assert router.active_platform == "wslg"


def test_the_platform_namespace_refusals_are_answered_before_any_lane_is_read():
    router, wslg, windows = desktop(inventory=False)

    crossed = [
        router.process(Request(command="attach", args={"platform": "wslg", "hwnd": MIRROR})),
        router.process(Request(command="attach", args={"platform": "windows", "window_id": LINUX_WINDOW})),
    ]

    assert [response.error.type for response in crossed] == ["ValueError", "ValueError"]
    assert commands(windows) == [] and commands(wslg) == []
