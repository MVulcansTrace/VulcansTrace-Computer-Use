"""VulcansTrace Bench: benchmark tasks, evaluators, runner, and corpus export."""

from __future__ import annotations

from .task_schema import BenchmarkTask, TaskRegistry, default_registry
from .evaluators import EvaluationResult, run_evaluator, EVALUATORS
from .runner import BenchmarkResult, run_benchmark, run_benchmark_suite
from .corpus import CorpusEntry, export_corpus, verify_corpus

__all__ = [
    "BenchmarkTask",
    "TaskRegistry",
    "default_registry",
    "EvaluationResult",
    "run_evaluator",
    "EVALUATORS",
    "BenchmarkResult",
    "run_benchmark",
    "run_benchmark_suite",
    "CorpusEntry",
    "export_corpus",
    "verify_corpus",
]
