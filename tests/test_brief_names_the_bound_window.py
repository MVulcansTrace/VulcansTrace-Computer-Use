"""The window a navigation brief names as the session's attachment.

``brief {navigation}`` took the known window that reads focused, else the
first present one in id order. Under Xvfb no window reads focused: attached to
VulcansTrace Linux Edition's main window, a brief named a "dotnet" window the
application's closed file dialog had left behind, and judged what blocks the
window against that one. The attachment is the bound window.
"""

from __future__ import annotations

from unittest.mock import patch

from src.session_observe import _brief_attachment
from tests.test_session import FakeBackend, _dialog, _session


def _row(window_id, title, **facts):
    return {"platform": "wslg", "identity": {"window_id": window_id}, "title": title,
            "focused": False, "present": True, "modal": False, "owner": None, **facts}


_LEFTOVER = _row("14681422", "dotnet")
_MAIN = _row("2097167", "VulcansTrace", pid=4242)


def test_the_attachment_is_the_bound_window_s_known_row():
    bound = _row("2097167", "VulcansTrace")

    attachment = _brief_attachment([_LEFTOVER, _MAIN], bound)

    assert attachment == _MAIN and attachment is not _MAIN


def test_another_window_that_reads_focused_does_not_take_its_place():
    focused = {**_LEFTOVER, "focused": True}

    assert _brief_attachment([focused, _MAIN], _row("2097167", "VulcansTrace")) == _MAIN


def test_a_bound_window_the_inventory_does_not_hold_is_still_the_attachment():
    bound = _row("2097167", "VulcansTrace")

    assert _brief_attachment([_LEFTOVER], bound) == bound


def test_a_bound_window_that_is_gone_is_named_as_gone():
    gone = {**_MAIN, "present": False}

    assert _brief_attachment([_LEFTOVER, gone], _row("2097167", "VulcansTrace")) == gone


def test_with_no_bound_window_to_go_by_the_focused_one_is_given_then_the_first_present():
    focused = {**_MAIN, "focused": True}
    absent = {**_LEFTOVER, "present": False}

    assert _brief_attachment([_LEFTOVER, focused], None) == focused
    assert _brief_attachment([absent, _MAIN], None) == _MAIN
    assert _brief_attachment([absent], None) is None
    assert _brief_attachment([], None) is None


class _NothingFocused(FakeBackend):
    """A display with no window manager: no window reads focused."""

    def get_window_info(self):
        return {**super().get_window_info(), "focused": False}

    def list_windows(self):
        return [{**window, "focused": False} for window in super().list_windows()]


def test_a_brief_names_the_bound_window_beside_a_window_that_sorts_before_it(tmp_path):
    backend = _NothingFocused()
    backend.extra_windows = [_dialog("0x100", "dotnet")]
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        brief = session.process({"command": "brief", "navigation": {}})

    assert [row["identity"]["window_id"] for row in brief["windows"]["known"]] == ["0x100", "0x123"]
    attachment = brief["workspace"]["attachment"]
    assert (attachment["identity"], attachment["title"]) == ({"window_id": "0x123"}, "VulcansTrace")
    assert brief["blocker"]["scope"]["window_identity"] == "0x123"
    assert brief["children"][0]["attachment"]["identity"] == {"window_id": "0x123"}
    session.close()
