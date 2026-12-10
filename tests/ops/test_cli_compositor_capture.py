"""Compositor CLI publication must wait for fallible connection teardown,
and its refusals must name a route both surfaces can actually reach."""

import json

from src.backends.linux.mutter_capture import MutterWindowCapture
from src.cli import main
from src.platform.contracts import CaptureUnavailableError


def test_list_teardown_failure_emits_only_refusal(monkeypatch, capsys):
    monkeypatch.setattr(MutterWindowCapture, "list_windows", lambda self: {"windows": []})

    def failed_close(self):
        raise CaptureUnavailableError(
            "Connection close failed", code="teardown_failed", route="compositor-capture --list"
        )

    monkeypatch.setattr(MutterWindowCapture, "close", failed_close)
    assert main(["compositor-capture", "--list"]) == 2
    # json.loads also rejects a success document followed by a refusal.
    response = json.loads(capsys.readouterr().out)
    assert response["status"] == "refused"
    assert response["capture_refusal"]["code"] == "teardown_failed"
    assert "windows" not in response


def test_broker_refusal_route_is_reachable_without_a_shell():
    """Route-advice tier 2 finding (src/backends/linux/mutter_capture.py).

    Every broker refusal named `compositor-capture --list`. The broker is
    reached from two surfaces and only one has a shell: an MCP agent cannot
    run a CLI, and its reachable equivalent is the `compositor_windows`
    tool, which returns the identical {compositor_instance, window_id}
    target. The route must name both.
    """
    from src.backends.linux import mutter_capture

    refusal = mutter_capture._fail("bus_unavailable", "A private cell bus is required")
    assert isinstance(refusal, CaptureUnavailableError)
    assert "compositor_windows" in refusal.route
    assert "compositor-capture --list" in refusal.route

    # The same holds for the target-shape refusal, which is what an agent
    # copying the wrong object actually hits.
    try:
        mutter_capture._target({"window_id": "7"})
    except CaptureUnavailableError as bad_target:
        assert "compositor_windows" in str(bad_target)
        assert "compositor_windows" in bad_target.route
    else:  # pragma: no cover - the validator must refuse this shape
        raise AssertionError("an incomplete target must be refused")
