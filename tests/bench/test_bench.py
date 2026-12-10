"""Contract tests for Benchmarks, Trajectory Corpus.

Verifies:
1. Benchmark task schema validation and registry loading.
2. Deterministic evaluators (control_appeared, text_present, tree_changed).
3. Corpus export integrity (SHA-256 hashes match, redaction applied).
4. Corpus verification detects tampering.
5. Benchmark runner with mock session produces correct results.
"""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from src.bench import (
    BenchmarkTask,
    TaskRegistry,
    default_registry,
    EvaluationResult,
    run_evaluator,
    run_benchmark,
    run_benchmark_suite,
    CorpusEntry,
    export_corpus,
    verify_corpus,
)


# ── Task Schema & Registry Tests ────────────────────────────────────────


def test_benchmark_task_validation():
    """Verify BenchmarkTask validates required fields."""
    task = BenchmarkTask(
        id="test-task",
        version=1,
        description="Test",
        plan={"steps": [{"action": {"type": "click", "query": {"name": "OK"}}}]},
        evaluator="control_appeared",
    )
    assert task.id == "test-task"
    assert task.risk == "low"

    with pytest.raises(ValueError, match="id must be"):
        BenchmarkTask(id="", version=1, description="", plan={"steps": []}, evaluator="x")

    with pytest.raises(ValueError, match="plan must have"):
        BenchmarkTask(id="x", version=1, description="", plan={}, evaluator="x")

    with pytest.raises(ValueError, match="risk must be"):
        BenchmarkTask(
            id="x", version=1, description="", plan={"steps": [{"action": {"type": "click"}}]},
            evaluator="x", risk="extreme",
        )

    with pytest.raises(ValueError, match="timeout must be"):
        BenchmarkTask(
            id="x", version=1, description="",
            plan={"steps": [{"action": {"type": "click"}}]},
            evaluator="control_appeared", timeout=0,
        )

    for invalid_timeout in (True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="finite positive"):
            BenchmarkTask(
                id="x", version=1, description="",
                plan={"steps": [{"action": {"type": "click"}}]},
                evaluator="control_appeared", timeout=invalid_timeout,
            )

    with pytest.raises(ValueError, match="requires an 'action' object"):
        BenchmarkTask(
            id="x", version=1, description="",
            plan={"steps": [{"not_action": {}}]},
            evaluator="control_appeared",
        )

    with pytest.raises(ValueError, match="unsupported expectation"):
        BenchmarkTask(
            id="x", version=1, description="",
            plan={"steps": [{
                "action": {"type": "click"},
                "expect": {"tree_change": {}},
            }]},
            evaluator="control_appeared",
        )


def test_default_registry_has_seed_tasks():
    """Verify the default registry contains 10 seed benchmark tasks."""
    reg = default_registry()
    task_ids = reg.list()
    assert len(task_ids) == 10
    assert "vt-bench-nav-investigations" in task_ids
    assert "vt-bench-verify-finding" in task_ids
    assert "vt-bench-policy-rules-catalog" in task_ids
    assert "vt-bench-agent-composer-access" in task_ids
    assert "vt-bench-nav-system-logs" in task_ids
    assert "vt-bench-system-doctor-view" in task_ids
    assert "vt-bench-system-analyst-log" in task_ids

    task = reg.get("vt-bench-nav-investigations")
    assert task.version == 1
    assert task.evaluator == "control_appeared"
    assert len(task.plan["steps"]) >= 1
# ── Evaluator Tests ─────────────────────────────────────────────────────


def test_control_appeared_evaluator_found():
    """Verify control_appeared finds a matching node."""
    scene = {"nodes": {"tree:btn1": {"name": "Verify", "role": "button"}}}
    result = run_evaluator("control_appeared", scene, query={"name": "Verify"})
    assert result.passed is True
    assert result.score == 1.0
    assert len(result.evidence) > 0


def test_control_appeared_evaluator_not_found():
    """Verify control_appeared fails when target is absent."""
    scene = {"nodes": {"tree:btn1": {"name": "Submit", "role": "button"}}}
    result = run_evaluator("control_appeared", scene, query={"name": "Verify"})
    assert result.passed is False
    assert result.score == 0.0


def test_control_appeared_can_require_a_transition():
    before = {"nodes": {"old": {"name": "Verify", "role": "button"}}}
    after = {"nodes": {"new-id": {"name": "Verify", "role": "button"}}}
    result = run_evaluator(
        "control_appeared",
        after,
        query={"name": "Verify", "role": "button"},
        before_scene=before,
        require_new=True,
    )
    assert result.passed is False


def test_control_appeared_counts_a_new_duplicate_identity():
    before = {"nodes": {"old": {"name": "Row", "role": "list item"}}}
    after = {"nodes": {
        "old": {"name": "Row", "role": "list item"},
        "new": {"name": "Row", "role": "list item"},
    }}
    result = run_evaluator(
        "control_appeared",
        after,
        query={"name": "Row", "role": "list item"},
        before_scene=before,
        require_new=True,
    )
    assert result.passed is True


def test_empty_evaluator_targets_fail_closed():
    scene = {"nodes": {"x": {"name": "anything", "role": "button"}}}
    assert run_evaluator("control_appeared", scene, query={}).passed is False
    assert run_evaluator("text_present", scene, text="").passed is False


def test_text_present_evaluator():
    """Verify text_present finds text in scene nodes."""
    scene = {"nodes": {"ocr:msg1": {"name": "Verify D9-TEST-FINDING"}}}
    result = run_evaluator("text_present", scene, text="Verify")
    assert result.passed is True

    result2 = run_evaluator("text_present", scene, text="NOT_PRESENT")
    assert result2.passed is False


def test_tree_changed_evaluator():
    """Verify tree_changed detects revision advancement."""
    result = run_evaluator("tree_changed", None, revision_before=5, revision_after=7)
    assert result.passed is True

    result2 = run_evaluator("tree_changed", None, revision_before=5, revision_after=5)
    assert result2.passed is False


def test_finding_verified_evaluator():
    """Verify finding_verified detects the verification message."""
    scene = {"nodes": {"ocr:chat1": {"name": "You: Verify D9-TEST-FINDING"}}}
    result = run_evaluator("finding_verified", scene, finding_id="D9-TEST-FINDING")
    assert result.passed is True

    scene2 = {"nodes": {"ocr:chat1": {"name": "Idle"}}}
    result2 = run_evaluator("finding_verified", scene2, finding_id="D9-TEST-FINDING")
    assert result2.passed is False

def test_multi_control_present_evaluator():
    """Verify multi_control_present requires all queries to be satisfied."""
    scene = {
        "nodes": {
            "c1": {"name": "Agent workspace input", "role": "edit"},
            "c2": {"name": "Run Agent input", "role": "button"},
        }
    }
    res_pass = run_evaluator(
        "multi_control_present",
        scene,
        queries=[
            {"name": "Agent workspace input", "role": "edit"},
            {"name": "Run Agent input", "role": "button"},
        ],
    )
    assert res_pass.passed is True
    assert res_pass.score == 1.0

    res_partial = run_evaluator(
        "multi_control_present",
        scene,
        queries=[
            {"name": "Agent workspace input", "role": "edit"},
            {"name": "Missing Button", "role": "button"},
        ],
    )
    assert res_partial.passed is False
    assert res_partial.score == 0.5


def test_data_grid_populated_evaluator():
    """Verify data_grid_populated checks for control presence and child count."""
    scene = {
        "nodes": {
            "grid1": {"name": "Rules Catalog Table", "role": "data grid", "children": ["row1", "row2"]},
            "row1": {"name": "Row 1", "role": "row", "parent_id": "grid1"},
            "row2": {"name": "Row 2", "role": "row", "parent_id": "grid1"},
        }
    }
    res_pass = run_evaluator(
        "data_grid_populated",
        scene,
        query={"name": "Rules Catalog Table", "role": "data grid"},
        min_children=1,
    )
    assert res_pass.passed is True
    assert res_pass.score == 1.0

    res_fail = run_evaluator(
        "data_grid_populated",
        scene,
        query={"name": "Nonexistent Table", "role": "data grid"},
    )
    assert res_fail.passed is False

    empty_scene = {
        "nodes": {
            "grid1": {
                "name": "Rules Catalog Table",
                "role": "data grid",
                "children": [],
            }
        }
    }
    empty = run_evaluator(
        "data_grid_populated",
        empty_scene,
        query={"name": "Rules Catalog Table", "role": "data grid"},
    )
    assert empty.passed is False
    assert empty.score == 0.0

    invalid_threshold = run_evaluator(
        "data_grid_populated",
        scene,
        query={"name": "Rules Catalog Table", "role": "data grid"},
        min_children=0,
    )
    assert invalid_threshold.passed is False


def test_data_grid_task_schema_refuses_zero_population_threshold():
    with pytest.raises(ValueError, match="min_children"):
        BenchmarkTask(
            id="bad-empty-grid",
            version=1,
            description="must not accept an empty grid",
            plan={"steps": [{"action": {"type": "click", "query": {"name": "Grid"}}}]},
            evaluator="data_grid_populated",
            evaluator_args={
                "query": {"name": "Grid", "role": "data grid"},
                "min_children": 0,
            },
        )


def test_selection_verified_evaluator():
    """Verify selection_verified checks selected states."""
    scene = {
        "nodes": {
            "item1": {"name": "Selected Row", "role": "row", "states": ["selected"]},
            "item2": {"name": "Unselected Row", "role": "row", "states": []},
        }
    }
    res1 = run_evaluator(
        "selection_verified",
        scene,
        query={"name": "Selected Row"},
        expected_selected=True,
    )
    assert res1.passed is True

    res2 = run_evaluator(
        "selection_verified",
        scene,
        query={"name": "Unselected Row"},
        expected_selected=True,
    )
    assert res2.passed is False

    focused_only = run_evaluator(
        "selection_verified",
        {"nodes": {"item": {"name": "Focused Row", "role": "row", "states": ["focused"]}}},
        query={"name": "Focused Row"},
        expected_selected=True,
    )
    assert focused_only.passed is False


def test_modal_state_resolved_evaluator():
    """Verify modal_state_resolved checks modal stack size."""
    scene_empty = {"modal_stack": []}
    res1 = run_evaluator("modal_state_resolved", scene_empty, expected_modal_count=0)
    assert res1.passed is True

    scene_modal = {"modal_stack": ["dialog1"]}
    res2 = run_evaluator("modal_state_resolved", scene_modal, expected_modal_count=0)
    assert res2.passed is False

def test_unknown_evaluator_raises():
    """Verify unknown evaluator name raises."""
    with pytest.raises(ValueError, match="unknown evaluator"):
        run_evaluator("nonexistent", None)


# ── Corpus Export & Integrity Tests ─────────────────────────────────────


def test_corpus_export_and_verify(tmp_path):
    """Verify corpus export produces integrity-checked entry."""
    task = BenchmarkTask(
        id="test-corpus",
        version=1,
        description="Test corpus export",
        plan={"steps": [{"action": {"type": "click", "query": {"name": "OK"}}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id="test-corpus",
        task_version=1,
        status="passed",
        score=1.0,
        elapsed=1.5,
        evaluator_verdict={"passed": True, "score": 1.0},
        timestamp="2026-08-12T20:00:00Z",
    )

    # Create a mock session output dir with a RunJournal
    session_output = tmp_path / "session"
    session_output.mkdir()
    (session_output / "runjournal.jsonl").write_text(
        json.dumps({"kind": "request", "command": "observe"}) + "\n"
    )

    export_dir = tmp_path / "corpus_export"
    entry = export_corpus(task, result, session_output, export_dir)

    assert entry.task_id == "test-corpus"
    assert entry.schema_version == 2
    assert "result.json" in entry.artifacts
    assert "task.json" in entry.artifacts
    assert "runjournal.jsonl" in entry.artifacts
    assert entry.redaction_manifest["sensitive_keys_redacted"] is True

    # Verify integrity
    verification = verify_corpus(export_dir)
    assert verification["valid"] is True
    assert verification["checked"] >= 3


def test_corpus_verify_detects_tampering(tmp_path):
    """Verify corpus verification detects file tampering."""
    task = BenchmarkTask(
        id="tamper-test",
        version=1,
        description="Tamper test",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id="tamper-test",
        task_version=1,
        status="passed",
        score=1.0,
        elapsed=0.1,
        evaluator_verdict={"passed": True},
        timestamp="2026-08-12T20:00:00Z",
    )

    session_output = tmp_path / "session"
    session_output.mkdir()

    export_dir = tmp_path / "corpus_tamper"
    export_corpus(task, result, session_output, export_dir)

    # Tamper with result.json
    result_file = export_dir / "result.json"
    original = result_file.read_text()
    result_file.write_text(original + " TAMPERED")

    verification = verify_corpus(export_dir)
    assert verification["valid"] is False
    assert any("result.json" in m for m in verification["mismatches"])


def test_corpus_redaction_applied(tmp_path):
    """Verify corpus export redacts sensitive fields in task definition."""
    task = BenchmarkTask(
        id="redact-test",
        version=1,
        description="Redaction test",
        plan={"steps": [{"action": {"type": "type", "text": "hello"}}]},
        evaluator="control_appeared",
        evaluator_args={"password": "super_secret"},
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id="redact-test",
        task_version=1,
        status="passed",
        score=1.0,
        elapsed=0.1,
        evaluator_verdict={"passed": True},
        timestamp="2026-08-12T20:00:00Z",
    )

    session_output = tmp_path / "session"
    session_output.mkdir()

    export_dir = tmp_path / "corpus_redact"
    entry = export_corpus(task, result, session_output, export_dir)

    # Task definition should have redacted password
    task_json = json.loads((export_dir / "task.json").read_text())
    assert task_json["evaluator_args"]["password"] == "***REDACTED***"


def test_corpus_redacts_scene_text_and_omits_screenshot_by_default(tmp_path):
    task = BenchmarkTask(
        id="scene-redact", version=1, description="redact scene",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id=task.id, task_version=1, status="failed", score=0.0,
        elapsed=0.1, evaluator_verdict={"passed": False},
    )
    session_output = tmp_path / "session"
    observation = session_output / "0001_observe"
    observation.mkdir(parents=True)
    secret = "visible-secret-123"
    (observation / "scene.json").write_text(json.dumps({
        "nodes": {"x": {
            "name": secret,
            "label_text": "private label",
            "changes": {"name": {"before": "old secret", "after": secret}},
            "role": "edit",
            "screen_bbox": {"left": 1, "top": 2, "width": 3, "height": 4},
        }},
    }))
    (observation / "screenshot.png").write_bytes(b"raw-pixels")

    export_dir = tmp_path / "export"
    entry = export_corpus(task, result, session_output, export_dir)
    exported_scene = (export_dir / "0001_observe_scene.json").read_text()
    assert secret not in exported_scene
    assert "private label" not in exported_scene
    assert "old secret" not in exported_scene
    assert "scene_text" in exported_scene
    assert not list(export_dir.glob("*_screenshot.png"))
    assert entry.redaction_manifest["screenshots"] == "omitted"


def test_corpus_redacts_evaluator_evidence_and_nested_scene_paths(tmp_path):
    task = BenchmarkTask(
        id="result-redact", version=1, description="redact result",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    secret = "private finding D9-SECRET"
    result = BenchmarkResult(
        task_id=task.id, task_version=1, status="failed", score=0.0,
        elapsed=0.1,
        evaluator_verdict={"passed": False, "evidence": [secret]},
    )
    session_output = tmp_path / "session"
    observation = session_output / "0001_observe"
    observation.mkdir(parents=True)
    (observation / "scene.json").write_text(json.dumps({
        "nodes": {"x": {"role": "button", "path": ["Account", secret]}},
    }))

    export_dir = tmp_path / "export"
    export_corpus(task, result, session_output, export_dir)
    assert secret not in (export_dir / "result.json").read_text()
    assert secret not in (export_dir / "0001_observe_scene.json").read_text()


def test_corpus_screenshot_requires_explicit_unredacted_consent(tmp_path):
    task = BenchmarkTask(
        id="visual", version=1, description="visual",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id=task.id, task_version=1, status="failed", score=0.0,
        elapsed=0.1, evaluator_verdict={"passed": False},
    )
    session_output = tmp_path / "session"
    first = session_output / "0001_observe"
    latest = session_output / "0002_observe"
    first.mkdir(parents=True)
    latest.mkdir()
    (first / "screenshot.png").write_bytes(b"old")
    (latest / "screenshot.png").write_bytes(b"latest")

    with pytest.raises(ValueError, match="allow_unredacted_visuals"):
        export_corpus(
            task, result, session_output, tmp_path / "blocked",
            include_screenshots=True,
        )

    export_dir = tmp_path / "allowed"
    entry = export_corpus(
        task, result, session_output, export_dir,
        include_screenshots=True,
        allow_unredacted_visuals=True,
    )
    shot = export_dir / "0002_observe_screenshot.png"
    assert shot.read_bytes() == b"latest"
    assert entry.redaction_manifest["screenshots"] == (
        "included_raw_with_explicit_consent"
    )


def test_corpus_rejects_symlinked_input_artifacts(tmp_path):
    task = BenchmarkTask(
        id="symlink", version=1, description="symlink",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
    )
    from src.bench.runner import BenchmarkResult
    result = BenchmarkResult(
        task_id=task.id, task_version=1, status="failed", score=0.0,
        elapsed=0.1, evaluator_verdict={"passed": False},
    )
    session_output = tmp_path / "session"
    session_output.mkdir()
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"password": "secret"}\n')
    (session_output / "runjournal.jsonl").symlink_to(outside)

    with pytest.raises(ValueError, match="contained regular file"):
        export_corpus(task, result, session_output, tmp_path / "export")


# ── Benchmark Runner Tests ──────────────────────────────────────────────


class _ThroughProcess:
    """A session double the runner may reach only through process(): the
    perform request names its mode, as a real session requires."""

    def process(self, request):
        assert request["command"] == "perform"
        assert request["mode"] == "best_effort"
        return self.perform(request["plan"], request["budget"])


def test_benchmark_runner_with_mock_session(tmp_path):
    """Verify the benchmark runner produces correct results with a mock session."""

    class MockSession(_ThroughProcess):
        def __init__(self):
            self._scene_revision = 5
            self.perform_calls = 0

        def perform(self, plan, budget):
            self.perform_calls += 1
            self._scene_revision = 7
            return {"status": "verified", "completed_steps": ["s0"], "steps": []}

        def observe(self, **kwargs):
            if kwargs.get("label") == "bench_pre_task":
                return {"scene": {"nodes": {}}}
            return {"scene": {"nodes": {"tree:btn": {"name": "Findings", "role": "text"}}}}

    task = BenchmarkTask(
        id="runner-test",
        version=1,
        description="Runner test",
        plan={"steps": [{"action": {"type": "click", "query": {"name": "Investigations"}}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Findings"}},
    )

    session = MockSession()
    result = run_benchmark(task, session, output_dir=tmp_path)

    assert result.status == "passed"
    assert result.score == 1.0
    assert result.revision_before == 5
    assert result.revision_after == 7
    assert session.perform_calls == 1

    # Verify result was written to disk
    result_file = tmp_path / "runner-test.json"
    assert result_file.exists()
    saved = json.loads(result_file.read_text())
    assert saved["status"] == "passed"


def test_benchmark_runner_failed_perform(tmp_path):
    """Verify runner reports failure when perform doesn't verify."""

    class MockSession(_ThroughProcess):
        _scene_revision = 0

        def perform(self, plan, budget):
            return {"status": "failed", "completed_steps": [], "steps": []}

        def observe(self, **kwargs):
            return {"scene": {"nodes": {}}}

    task = BenchmarkTask(
        id="fail-test",
        version=1,
        description="Failure test",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Missing"}},
    )

    result = run_benchmark(task, MockSession())
    assert result.status == "failed"
    assert result.score == 0.0


def test_benchmark_runner_reuses_only_certified_current_scenes():
    class CurrentSession(_ThroughProcess):
        def __init__(self):
            self._scene_revision = 3
            self.scene = {"nodes": {}}
            self.observe_calls = 0

        def latest_state(self):
            return {"status": "ok", "snapshot_current": True}

        def observe(self, **_kwargs):
            self.observe_calls += 1
            raise AssertionError("certified retained scenes must avoid a new walk")

        def perform(self, plan, budget):
            self._scene_revision = 4
            self.scene = {
                "nodes": {"done": {"name": "Done", "role": "text"}}
            }
            return {"status": "verified"}

    task = BenchmarkTask(
        id="current-scene",
        version=1,
        description="reuse current scene",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Done"}},
    )
    session = CurrentSession()

    result = run_benchmark(task, session)

    assert result.status == "passed"
    assert result.revision_before == 3
    assert result.revision_after == 4
    assert session.observe_calls == 0


def test_benchmark_runner_executes_setup_and_checks_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("VTCU_BENCH_PROFILE", "isolated")

    class MockSession:
        _scene_revision = 0

        def __init__(self):
            self.setup = []

        def process(self, request):
            if request["command"] == "perform":
                assert request["mode"] == "best_effort"
                assert 0 < request["budget"]["deadline_seconds"] <= 5
                return {"status": "verified"}
            self.setup.append(request)
            return {"status": "ok"}

        def observe(self, **kwargs):
            return {"scene": {"nodes": (
                {} if kwargs.get("label") == "bench_pre_task"
                else {"x": {"name": "Done", "role": "text"}}
            )}}

    task = BenchmarkTask(
        id="setup", version=1, description="setup",
        plan={"steps": [{
            "action": {"type": "click"},
            "expect": {"control_added": "Done"},
        }]},
        evaluator="control_appeared",
        evaluator_args={
            "query": {"name": "Done"}, "require_new": True,
        },
        timeout=5,
        environment={"VTCU_BENCH_PROFILE": "isolated"},
        setup=[{"command": "recover"}, {"type": "click", "query": {"name": "Go"}}],
    )
    session = MockSession()
    result = run_benchmark(task, session)
    assert result.status == "passed"
    assert session.setup == [
        {"command": "recover", "mode": "best_effort"},
        {
            "command": "act",
            "action": {"type": "click", "query": {"name": "Go"}},
            "mode": "best_effort",
        },
    ]
    assert result.setup_results == [{"status": "ok"}, {"status": "ok"}]


def test_benchmark_runner_reports_timeout():
    import time

    class SlowSession(_ThroughProcess):
        _scene_revision = 0

        def observe(self, **kwargs):
            return {"scene": {"nodes": {}}}

        def perform(self, plan, budget):
            time.sleep(0.02)
            return {"status": "verified"}

    task = BenchmarkTask(
        id="timeout", version=1, description="timeout",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Done"}},
        timeout=0.005,
    )
    assert run_benchmark(task, SlowSession()).status == "timeout"


def test_benchmark_runner_rejects_uncertain_setup_and_missing_scenes():
    task = BenchmarkTask(
        id="fail-closed", version=1, description="fail closed",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Done"}},
        setup=[{"command": "act", "action": {"type": "click"}}],
    )

    class UncertainSetup:
        _scene_revision = 0

        def process(self, request):
            return {"status": "error", "outcome": "unknown"}

    result = run_benchmark(task, UncertainSetup())
    assert result.status == "error"
    assert "uncertain mutation outcome" in (result.error or "")

    task_without_setup = BenchmarkTask(
        id="missing-scene", version=1, description="missing scene",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Done"}},
    )

    class MissingScene(_ThroughProcess):
        _scene_revision = 0

        def observe(self, **kwargs):
            return {"status": "ok"}

        def perform(self, plan, budget):
            raise AssertionError("perform must not run without a baseline")

    result = run_benchmark(task_without_setup, MissingScene())
    assert result.status == "error"
    assert "no readable scene" in (result.error or "")


def test_benchmark_suite_requires_and_invokes_reset():
    task = BenchmarkTask(
        id="suite", version=1, description="suite",
        plan={"steps": [{"action": {"type": "click"}}]},
        evaluator="control_appeared",
        evaluator_args={"query": {"name": "Done"}},
    )

    class Session(_ThroughProcess):
        _scene_revision = 0

        def observe(self, **kwargs):
            return {"scene": {"nodes": {}}}

        def perform(self, plan, budget):
            return {"status": "failed"}

    with pytest.raises(ValueError, match="require a reset"):
        run_benchmark_suite([task, task], Session())

    resets = []
    results = run_benchmark_suite(
        [task, task], Session(),
        reset=lambda session, current: resets.append(current.id),
    )
    assert len(results) == 2
    assert resets == ["suite", "suite"]
