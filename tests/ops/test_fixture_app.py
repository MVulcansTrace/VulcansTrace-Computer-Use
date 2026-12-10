"""Live AT-SPI contract for the bundled fixture application.

Guards the ``doctor --self-test`` live-slice target
(``src/fixture_app/fixture_app.py``): every control must be resolvable by
accessible name + role through the production walker, the toggle must be a
reversible semantic action with a text-observable postcondition, and teardown
must leave zero fixture processes.

This is the guard against app-specific sparse AT-SPI trees (
GTK4 gnome-text-editor exposed only 3 nodes). The
fixture's contract is proven, not assumed.

Opt-in live test:

    VT_LIVE_TESTS=1 .venv/bin/python -m pytest tests/ops/test_fixture_app.py -q

Prerequisites: Linux desktop session with AT-SPI, GTK4 (python3-gi +
gir1.2-gtk-4.0) importable from the test interpreter.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

FIXTURE = REPO_ROOT / "src" / "fixture_app" / "fixture_app.py"
WINDOW_TITLE = "VulcansTrace Fixture"

# (accessible name, normalized role) — the exact selector cascade a scenario
# or the self-test would use. Roles follow src/backends/roles.py
# normalization: entry → edit, push button → button, toggle button stays
# 'toggle button'. Gtk.CheckButton was rejected: GTK4 4.22's AT-SPI bridge
# exposes no Action for it — ToggleButton exposes 'click'.
EXPECTED_CONTROLS = {
    ("Feature toggle", "toggle button"),
    ("Fixture input", "edit"),
    ("Reflect text", "button"),
    ("Deep fixture target", "list item"),
}
STATUS_PREFIX = "status:"

_LEAK_GUARD_TIMEOUT_S = 90


def _skip_reason() -> str | None:
    if os.environ.get("VT_LIVE_TESTS") != "1":
        return "opt-in live test; set VT_LIVE_TESTS=1 to run"
    if platform.system() != "Linux":
        return "Linux only"
    if not FIXTURE.exists():
        return f"fixture app missing: {FIXTURE}"
    try:
        import gi  # noqa: F401

        gi.require_version("Gtk", "4.0")
    except Exception as exc:  # pragma: no cover - environment-dependent
        return f"GTK4 unavailable (apt install python3-gi gir1.2-gtk-4.0): {exc}"
    from src.platform.factory import detect_display_server, probe_capabilities

    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "no display session"
    capabilities = probe_capabilities(detect_display_server())
    if not capabilities.atspi_worker_alive:
        detail = "; ".join(capabilities.diagnostics) or "worker probe failed"
        return f"AT-SPI worker unavailable: {detail}"
    return None


_SKIP_REASON = _skip_reason()
pytestmark = pytest.mark.skipif(
    _SKIP_REASON is not None, reason=_SKIP_REASON or ""
)


def _fixture_processes() -> list[str]:
    """Fixture app processes only — the precise script path, not this test."""
    result = subprocess.run(
        ["pgrep", "-af", r"src/fixture_app/fixture_app\.py"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    me = str(os.getpid())
    return [
        line
        for line in result.stdout.splitlines()
        if line.strip() and not line.startswith(me + " ")
    ]


def _admitted(session, command: str, **fields):
    """One effectful request through the session's admitted entry point; a
    direct ``attach()`` or ``act()`` call runs under no operation grant and
    is refused."""
    return session.process({"command": command, "mode": "best_effort", **fields})


def _attach_with_retry(session, attempts: int = 15, delay_s: float = 1.0):
    """Attach by AT-SPI title discovery; the fixture may still be mapping.

    ``attach()`` reports failure as a dict (status=error), not an exception,
    so both shapes count as retryable.
    """
    last = None
    for _ in range(attempts):
        try:
            result = _admitted(session, "attach", title_re=WINDOW_TITLE, observe=False)
        except Exception as exc:  # noqa: BLE001 - retry any discovery miss
            last = exc
            time.sleep(delay_s)
            continue
        if result.get("attached"):
            return result
        last = result
        time.sleep(delay_s)
    raise AssertionError(f"could not attach to fixture window: {last}")


def test_fixture_atspi_contract_and_reversible_toggle(tmp_path):
    from src.backends.linux import LinuxBackend
    from src.session import DesktopSession

    proc = subprocess.Popen(
        [
            sys.executable,
            str(FIXTURE),
            "--timeout",
            str(_LEAK_GUARD_TIMEOUT_S),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    session = DesktopSession(
        LinuxBackend(), tmp_path / "session", annotate=False
    )
    try:
        attached = _attach_with_retry(session)
        assert attached.get("attached"), f"attach failed: {attached}"

        session.observe(label="fixture-contract-initial")
        controls = session.backend.snapshot_scene_tree()

        # Contract: every expected control resolvable by exact name+role,
        # and the status label present as a text node with its prefix.
        # GTK also exposes label children carrying the control's text as
        # name+role=text; the contract is that AT LEAST ONE node matches each
        # (name, role) exactly — the selector cascade resolves actionable
        # roles first, so label twins never shadow the control.
        pairs = {
            ((c.get("name") or "").strip(), (c.get("role") or "").strip())
            for c in controls
        }
        missing = sorted(
            f"{name} (role {role})"
            for name, role in EXPECTED_CONTROLS
            if (name, role) not in pairs
        )
        status_nodes = [
            c
            for c in controls
            if (c.get("role") or "").strip() == "text"
            and (c.get("name") or "").startswith(STATUS_PREFIX)
        ]
        assert len(status_nodes) == 1, (
            f"expected exactly one {STATUS_PREFIX!r} text node, "
            f"found {len(status_nodes)}"
        )
        assert not missing, f"fixture controls missing from AT-SPI tree: {missing}"

        # Contract: actionable names unique (self-test targets must be
        # unambiguous).
        actionable_roles = {"toggle button", "edit", "button"}
        actionable_names = sorted(
            (c.get("name") or "").strip()
            for c in controls
            if (c.get("role") or "").strip() in actionable_roles
        )
        assert len(actionable_names) == len(set(actionable_names)), (
            f"duplicate actionable names: {actionable_names}"
        )

        # Reversible semantic action with text-observable postconditions,
        # verified by fresh semantic polling — each poll is a full
        # re-observation, which cannot be masked by a stale walk cache. This
        # is the same discipline wait_for applies internally.
        q = {"name": "Feature toggle", "role": "toggle button"}
        on = _admitted(session, "act", observe=False,
                       action={"type": "toggle", "query": q, "checked": True})
        assert on.get("status") != "error", f"toggle-on failed: {on.get('error')}"
        assert _wait_status_contains(session, "toggle=on"), (
            "toggle-on postcondition not observed in status label"
        )

        off = _admitted(session, "act", observe=False,
                        action={"type": "toggle", "query": q, "checked": False})
        assert off.get("status") != "error", f"toggle-off failed: {off.get('error')}"
        assert _wait_status_contains(session, "toggle=off"), (
            "toggle-off postcondition not observed in status label"
        )
    finally:
        try:
            session.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    # Teardown contract: zero fixture processes remain.
    deadline = time.monotonic() + 5.0
    remaining = _fixture_processes()
    while remaining and time.monotonic() < deadline:
        time.sleep(0.3)
        remaining = _fixture_processes()
    assert not remaining, f"fixture processes leaked: {remaining}"


def _wait_status_contains(session, needle: str, timeout_s: float = 10.0) -> bool:
    """Fresh-semantic poll: re-observe and scan scene text for ``needle``."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        session.observe(label="status-poll")
        for node in (session.scene or {}).get("nodes", {}).values():
            name = str(node.get("name") or "")
            if name.startswith(STATUS_PREFIX) and needle in name:
                return True
        time.sleep(0.3)
    return False

