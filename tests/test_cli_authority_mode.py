"""The CLI `act`/`run`/`attach` surface under exact authority.

Three contract points:

1. ``--mode`` is a REQUIRED argparse argument on every subcommand that can
   produce an effect through this surface (``act``, ``run``, and the
   session-carrying commands via ``_add_session_args``). Omission exits 2
   naming ``--mode``; it is never read as best-effort.
2. The CLI routes effectful work through session admission
   (``DesktopSession.process``), so a refusal comes back as the typed
   ``refused`` envelope and the CLI reports it and exits non-zero — never
   retried as best-effort, never dispatched.
3. The typed SDK client classifies a session result with status
   ``refused``/``error`` as ``ok=False`` with the domain code on
   ``error.code``, ``retryable=False``, and the session result itself kept
   attached as ``result`` (it IS the refusal detail).
"""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from src import cli
from src import observability as src_observability
from src.sdk.client import InProcessClient, response_to_wire
from src.sdk.contracts import Request
from src.session import DesktopSession
from tests.test_session import FakeBackend


def _session(tmp_path: Path, backend: FakeBackend | None = None) -> DesktopSession:
    return DesktopSession(
        backend or FakeBackend(), tmp_path / "session", annotate=False, settle=0
    )


# ---------------------------------------------------------------------------
# 1. argparse: --mode is required, omission is never a default
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["act", "--type", "click"],
        ["run", "--script", "whatever.json"],
    ],
)
def test_missing_mode_exits_2_naming_mode(argv, capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2
    assert "--mode" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["session", "mcp", "daemon"])
def test_server_startup_selector_without_mode_is_refused_before_any_attach(command, monkeypatch, tmp_path, capsys):
    """A server started WITH a startup selector attaches at startup - an
    effect - so it needs the operator's mode; without one it stops before
    building anything that could touch the desktop. A server started with
    no selector performs no startup effect and needs no mode: every later
    effectful request carries its own."""
    built = []
    monkeypatch.setattr(cli, "_build_session", lambda args: built.append(args) or _session(tmp_path))
    with pytest.raises(SystemExit) as excinfo:
        cli.main([command, "--pid", "42", "--output", str(tmp_path / "s")])
    assert "--mode" in str(excinfo.value)
    assert "best_effort" in str(excinfo.value)


def test_server_without_selector_needs_no_mode_and_attaches_nothing(tmp_path):
    session = _session(tmp_path)
    calls = []
    session.process = lambda request: calls.append(request) or {"attached": True}  # type: ignore[method-assign]
    args = types.SimpleNamespace(mode=None, exe=None, pid=None, window_id=None, active=False,
                                 title=None, title_re=None, automation_id=None, launch_wait=0.0)
    assert cli._attach_session(session, args) == {"attached": False, "reason": "no_startup_selector"}
    assert calls == []


@pytest.mark.parametrize("mode", ["exact", "best_effort"])
def test_mode_only_accepts_the_two_literals(mode):
    from src.cli import build_parser

    args = build_parser().parse_args(
        ["act", "--mode", mode, "--type", "click", "--coords", "1,1"]
    )
    assert args.mode == mode


def test_run_dry_run_never_builds_a_session(monkeypatch, tmp_path, capsys):
    """Dry-run logs the script and dispatches nothing: no session, no
    platform, no admission — because nothing can touch the desktop."""
    script = tmp_path / "script.json"
    script.write_text(
        json.dumps({"actions": [{"type": "click", "coords": [1, 1]}]}),
        encoding="utf-8",
    )
    trace = tmp_path / "trace.jsonl"

    def _forbidden(args):
        raise AssertionError("dry-run must not build a session")

    monkeypatch.setattr(cli, "_build_session", _forbidden)
    rc = cli.main(
        [
            "run", "--mode", "exact", "--script", str(script),
            "--trace", str(trace), "--dry-run",
        ]
    )
    assert rc == 0
    entries = [json.loads(line) for line in trace.read_text().splitlines()]
    assert [e["action"] for e in entries] == ["meta", "click", "meta"]
    assert entries[0]["mode"] == "dry_run"
    assert entries[1]["status"] == "skip"


# ---------------------------------------------------------------------------
# 2. CLI `act`: the refused path fails, the granted path carries its receipt
# ---------------------------------------------------------------------------


def _act_session(monkeypatch, tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    monkeypatch.setattr(cli, "_build_session", lambda args: session)
    return session, backend


def test_cli_act_exact_refuses_and_never_dispatches(monkeypatch, tmp_path, capsys):
    session, backend = _act_session(monkeypatch, tmp_path)
    rc = cli.main(
        [
            "act", "--mode", "exact", "--type", "click", "--coords", "1,1",
            "--output", str(tmp_path / "out"), "--settle", "0", "--json",
        ]
    )
    assert rc != 0
    captured = capsys.readouterr()
    assert "route_unqualified" in captured.err
    payload = json.loads(captured.out)
    assert payload["status"] == "refused"
    assert payload["refusal"]["code"] == "route_unqualified"
    assert payload["authorization"]["decision"] == "denied"
    # Nothing was dispatched and nothing was retried as best-effort.
    assert backend.click_at_calls == []
    trace = (tmp_path / "out" / "trace.jsonl").read_text().splitlines()
    assert json.loads(trace[-1])["status"] == "refused"


@pytest.mark.parametrize("selector", ["ocr", "template", "retained-proposal"])
def test_cli_attached_pixel_input_does_not_first_launch_or_activate(tmp_path, monkeypatch, capsys, selector):
    # A one-shot command implies an attach. No session should see that
    # request when its only purpose is an unavailable pixel gesture.
    requests = []
    session = _session(tmp_path)
    monkeypatch.setattr(cli, "_build_session", lambda args: session)
    monkeypatch.setattr(session, "process", lambda req: requests.append(req) or {})
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({"mark": {"kind": "vision_proposal",
                                           "suggested_action": {"type": "click", "coords": [10, 20]}}}))
    args = {"ocr": ["--type", "click_text", "--text", "Apply"],
            "template": ["--type", "hover", "--visual", "mark.png"],
            "retained-proposal": ["--type", "click_target", "--target", "mark", "--targets-file", str(targets)]}
    try:
        rc = cli.main(["act", "--mode", "best_effort", "--title", "Document",
                       "--output", str(tmp_path / "out"), "--json", *args[selector]])
        assert rc != 0 and json.loads(capsys.readouterr().out)["refusal"]["code"] == "attached_visual_input_unavailable"
        assert requests == []
    finally:
        session.close()


def test_cli_act_best_effort_runs_admitted(monkeypatch, tmp_path, capsys):
    session, backend = _act_session(monkeypatch, tmp_path)
    rc = cli.main(
        [
            "act", "--mode", "best_effort", "--type", "click", "--coords", "1,1",
            "--output", str(tmp_path / "out"), "--settle", "0", "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["authorization"]["decision"] == "granted"
    assert payload["authorization"]["requested_mode"] == "best_effort"
    assert backend.click_at_calls == [(1, 1)]


def test_cli_act_reobserves_before_session_teardown(monkeypatch, tmp_path):
    """The post-action bundle is captured from a live backend; the session
    is torn down only afterwards."""
    session, _ = _act_session(monkeypatch, tmp_path)
    seen = {}
    real_capture = src_observability.capture_state_bundle

    def spy(backend, out_dir, **kwargs):
        seen["closed_at_capture"] = bool(session.closed)
        return real_capture(backend, out_dir, **kwargs)

    monkeypatch.setattr(src_observability, "capture_state_bundle", spy)
    rc = cli.main(
        [
            "act", "--mode", "best_effort", "--type", "click", "--coords", "1,1",
            "--output", str(tmp_path / "out"), "--settle", "0", "--json",
        ]
    )
    assert rc == 0
    assert seen["closed_at_capture"] is False
    assert session.closed is True


def test_cli_act_best_effort_optional_error_still_runs(
    monkeypatch, tmp_path, capsys
):
    """--optional keeps an action ERROR from failing the command, but a
    refusal under exact is an authorization verdict and still fails."""
    session, _ = _act_session(monkeypatch, tmp_path)
    rc = cli.main(
        [
            "act", "--mode", "exact", "--type", "click", "--coords", "1,1",
            "--output", str(tmp_path / "out"), "--settle", "0",
            "--json", "--optional",
        ]
    )
    assert rc != 0


# ---------------------------------------------------------------------------
# 3. CLI `run`: every action is admitted; refusals fail the run
# ---------------------------------------------------------------------------


def _script(tmp_path: Path, actions: list) -> Path:
    path = tmp_path / "script.json"
    path.write_text(json.dumps({"actions": actions}), encoding="utf-8")
    return path


def test_cli_run_exact_refuses_required_action(monkeypatch, tmp_path, capsys):
    session, backend = _act_session(monkeypatch, tmp_path)
    script = _script(tmp_path, [{"type": "click", "coords": [1, 1]}])
    trace = tmp_path / "trace.jsonl"
    rc = cli.main(
        [
            "run", "--mode", "exact", "--script", str(script),
            "--trace", str(trace), "--output", str(tmp_path / "run"),
        ]
    )
    assert rc != 0
    assert "route_unqualified" in capsys.readouterr().err
    assert backend.click_at_calls == []
    entries = [json.loads(line) for line in trace.read_text().splitlines()]
    assert entries[-2]["status"] == "refused"
    assert entries[-2]["refusal"]["code"] == "route_unqualified"
    assert entries[-1]["all_passed"] is False


def test_cli_run_best_effort_executes_each_action(monkeypatch, tmp_path, capsys):
    session, backend = _act_session(monkeypatch, tmp_path)
    script = _script(
        tmp_path,
        [
            {"type": "click", "coords": [3, 4]},
            {"type": "click", "coords": [5, 6]},
        ],
    )
    trace = tmp_path / "trace.jsonl"
    rc = cli.main(
        [
            "run", "--mode", "best_effort", "--script", str(script),
            "--trace", str(trace), "--output", str(tmp_path / "run"),
        ]
    )
    assert rc == 0
    assert backend.click_at_calls == [(3, 4), (5, 6)]
    entries = [json.loads(line) for line in trace.read_text().splitlines()]
    statuses = [e["status"] for e in entries if e["action"] == "click"]
    assert statuses == ["ok", "ok"]
    assert entries[-1]["all_passed"] is True


@pytest.mark.parametrize("lost_reply", [False, True], ids=["unconfirmed", "lost-reply"])
def test_cli_run_stops_before_prompt_input_after_optional_close(monkeypatch, tmp_path, lost_reply):
    seen = []

    def process(request):
        seen.append(request["action"]["type"])
        if lost_reply:
            raise RuntimeError("close reply lost")
        return {"status": "action_failed", "outcome": "unknown", "dispatched": True,
                "trace_entry": {"outcome": "unknown", "dispatched": True}}

    monkeypatch.setattr(cli, "_build_session", lambda _: types.SimpleNamespace(
        executor=types.SimpleNamespace(script={}), process=process, close=lambda: None))
    script = _script(tmp_path, [{"type": "close_window", "required": False},
                                {"type": "press_key", "key": "Return"}])
    rc = cli.main(["run", "--mode", "best_effort", "--script", str(script),
                   "--trace", str(tmp_path / "trace.jsonl"), "--output", str(tmp_path / "run")])
    assert rc != 0
    assert seen == ["close_window"]


def test_cli_run_holds_a_high_risk_click_until_an_operator_approves_it(monkeypatch, tmp_path, capsys):
    """A script names the control with a plain selector, not a query."""
    backends = []

    def build(_args):
        backends.append(FakeBackend())
        return _session(tmp_path, backends[-1])

    monkeypatch.setattr(cli, "_build_session", build)
    script = _script(tmp_path, [{"type": "click", "name": "Delete rule", "role": "button"}])
    trace = tmp_path / "trace.jsonl"
    output = tmp_path / "session"
    argv = ["run", "--mode", "best_effort", "--script", str(script),
            "--trace", str(trace), "--output", str(output)]

    assert cli.main(argv) != 0
    assert backends[-1].click_calls == []
    entries = [json.loads(line) for line in trace.read_text().splitlines()]
    blocked = [e for e in entries if e["action"] == "click"]
    assert [e["status"] for e in blocked] == ["risk_policy_blocked"]
    assert "high-risk keyword" in blocked[0]["error"]
    hint = [line for line in capsys.readouterr().err.splitlines() if "approve" in line][-1]
    approval_id = hint.split("src approve ")[1].split()[0]
    assert hint.endswith(f"--output {output}")

    assert cli.main(["approve", approval_id, "--output", str(output)]) == 0
    assert cli.main(argv) == 0
    assert len(backends[-1].click_calls) == 1


# ---------------------------------------------------------------------------
# 2b. `_attach_session`: the startup attach is admitted like any effect
# ---------------------------------------------------------------------------


def test_attach_session_refusal_is_fatal_and_raises(monkeypatch, tmp_path):
    session = _session(tmp_path)
    args = types.SimpleNamespace(
        mode="exact",
        exe=None,
        pid=42,
        window_id=None,
        active=False,
        title=None,
        title_re=None,
        automation_id=None,
        launch_wait=0.0,
    )
    with pytest.raises(RuntimeError, match="route_unqualified"):
        cli._attach_session(session, args)


def test_attach_session_best_effort_admits_and_returns_attached(tmp_path):
    session = _session(tmp_path)
    args = types.SimpleNamespace(
        mode="best_effort",
        exe=None,
        pid=4242,
        window_id=None,
        active=False,
        title=None,
        title_re=None,
        automation_id=None,
        launch_wait=0.0,
    )
    result = cli._attach_session(session, args)
    assert result.get("attached") is True
    assert result.get("authorization", {}).get("decision") == "granted"


def test_session_cli_startup_attach_refusal_fails_the_command(
    monkeypatch, tmp_path, capsys
):
    """`vtcu session --mode exact --pid …` reports the refusal and exits
    non-zero instead of serving an unadmitted session."""

    def _refusing_session(args):
        return _session(tmp_path)

    monkeypatch.setattr(cli, "_build_session", _refusing_session)
    rc = cli.main(
        ["session", "--mode", "exact", "--pid", "42", "--output", str(tmp_path / "s")]
    )
    assert rc != 0
    assert "route_unqualified" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 3. SDK: refused/error results classify as ok=False with the domain code
# ---------------------------------------------------------------------------


def test_client_exact_click_refused_with_code_and_result(tmp_path):
    client = InProcessClient(_session(tmp_path))
    response = client.process(
        Request(
            command="act",
            args={"mode": "exact", "action": {"type": "click", "coords": [1, 1]}},
        )
    )
    assert response.ok is False
    assert response.error is not None
    assert response.error.code == "route_unqualified"
    assert response.error.retryable is False
    assert response.result is not None
    assert response.result["status"] == "refused"
    assert response.result["refusal"]["code"] == "route_unqualified"
    assert response.result["authorization"]["decision"] == "denied"


def test_client_missing_mode_refused_as_mode_required(tmp_path):
    client = InProcessClient(_session(tmp_path))
    response = client.process(
        Request(command="act", args={"action": {"type": "click", "coords": [1, 1]}})
    )
    assert response.ok is False
    assert response.error.code == "mode_required"
    assert response.error.retryable is False
    assert response.result["status"] == "refused"


def test_client_best_effort_success_stays_ok(tmp_path):
    session = _session(tmp_path)
    client = InProcessClient(session)
    response = client.process(
        Request(
            command="act",
            args={
                "mode": "best_effort",
                "action": {"type": "click", "coords": [1, 1]},
                "observe": False,
            },
        )
    )
    assert response.ok is True
    assert response.error is None
    assert response.result["status"] == "ok"
    assert response.result["authorization"]["decision"] == "granted"


def test_client_error_status_keeps_result_and_code(tmp_path):
    """status "error" (e.g. a failed attach) carries its domain code and
    keeps the session result attached for detail."""

    class _ErrorSession:
        PROTOCOL_VERSION = 11
        COMMANDS = ("attach",)

        def process(self, request):
            return {
                "status": "error",
                "error": "window_not_found",
                "message": "no such window",
                "attached": False,
            }

        def _hello(self, request):
            return {}

        def close(self):
            pass

    response = InProcessClient(_ErrorSession()).process(Request(command="attach"))
    assert response.ok is False
    assert response.error.code == "window_not_found"
    assert response.error.retryable is False
    assert response.result == {
        "status": "error",
        "error": "window_not_found",
        "message": "no such window",
        "attached": False,
    }


def test_wire_shape_for_refused_response(tmp_path):
    client = InProcessClient(_session(tmp_path))
    response = client.process(
        Request(
            command="act",
            args={"mode": "exact", "action": {"type": "click", "coords": [1, 1]}},
        )
    )
    wire = response_to_wire(response)
    assert wire["ok"] is False
    assert wire["error"]["type"] == "Refused"
    assert wire["error"]["code"] == "route_unqualified"
    assert wire["error"]["retryable"] is False
    assert wire["result"]["status"] == "refused"


def test_wire_shape_unchanged_for_plain_failure():
    from src.sdk.client import _ERROR_STATUSES
    from src.sdk.contracts import ErrorPayload, Response

    assert "refused" in _ERROR_STATUSES
    resp = Response(
        ok=False,
        protocol=11,
        error=ErrorPayload(type="ActionFailed", message="click did not land"),
    )
    wire = response_to_wire(resp)
    assert wire["ok"] is False
    assert wire["error"] == {"type": "ActionFailed", "message": "click did not land"}
    assert "result" not in wire
