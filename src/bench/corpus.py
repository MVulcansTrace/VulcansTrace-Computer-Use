"""Self-contained corpus exporter for benchmark trajectories.

Bundles RunJournal, privacy-preserving scene projections, evaluator results,
and provenance hashes into a versioned, integrity-checked entry. Raw pixels
are excluded unless the caller explicitly accepts their privacy boundary.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..runjournal_redaction import redact_request
from .task_schema import BenchmarkTask
from .runner import BenchmarkResult

CORPUS_SCHEMA_VERSION = 2

_SCENE_TEXT_KEYS = frozenset({
    "name", "text", "text_value", "value", "description", "label",
    "label_text", "accessible_name", "title", "window_title", "ocr_text",
    "placeholder", "help_text", "tooltip", "content", "dialog_message",
    "message", "automation_id", "command_str", "readback", "evidence",
    "error", "reason", "summary", "actual", "expected", "path", "paths",
    "ancestors", "alternatives", "candidates", "matched", "node_id",
})


@dataclass(frozen=True)
class CorpusEntry:
    """One self-contained, integrity-checked trajectory bundle."""

    task_id: str
    task_version: int
    schema_version: int
    result: Dict[str, Any]
    task_definition: Dict[str, Any]
    artifacts: Dict[str, str]  # filename → sha256
    redaction_manifest: Dict[str, Any]
    created_at: str
    environment: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_version": self.task_version,
            "schema_version": self.schema_version,
            "result": self.result,
            "task_definition": self.task_definition,
            "artifacts": self.artifacts,
            "redaction_manifest": self.redaction_manifest,
            "created_at": self.created_at,
            "environment": self.environment,
        }


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _scene_text_projection(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"[redacted:scene_text len={len(value)} sha256:{digest}]"


def _redact_scene(
    value: Any,
    key: Optional[str] = None,
    *,
    text_context: bool = False,
) -> Any:
    """Keep structure/geometry while removing all scene-visible text."""
    text_context = text_context or (
        key is not None and key.casefold() in _SCENE_TEXT_KEYS
    )
    if text_context:
        if isinstance(value, str):
            return _scene_text_projection(value)
    if isinstance(value, dict):
        return {
            str(k): _redact_scene(v, str(k), text_context=text_context)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _redact_scene(item, text_context=text_context) for item in value
        ]
    return value


def _export_jsonl(
    source: Path,
    destination: Path,
    *,
    scene_policy: bool,
) -> None:
    """Project a JSONL artifact without copying unchecked raw records."""
    projected: List[str] = []
    for line_number, line in enumerate(source.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except Exception as exc:
            raise ValueError(
                f"invalid JSONL artifact {source} line {line_number}: {exc}"
            ) from exc
        if not isinstance(record, dict):
            raise ValueError(
                f"invalid JSONL artifact {source} line {line_number}: object required"
            )
        redacted = redact_request(record)
        if scene_policy:
            redacted = _redact_scene(redacted)
        projected.append(json.dumps(redacted, sort_keys=True, default=str))
    destination.write_text("\n".join(projected) + ("\n" if projected else ""))


def _regular_source(path: Path, root: Path) -> bool:
    """Whether *path* is a non-symlink regular file contained by *root*."""
    try:
        return (
            path.is_file()
            and not path.is_symlink()
            and path.resolve().is_relative_to(root.resolve())
        )
    except (OSError, RuntimeError):
        return False


def export_corpus(
    task: BenchmarkTask,
    result: BenchmarkResult,
    session_output: Path,
    export_dir: Path,
    *,
    environment: Optional[Dict[str, Any]] = None,
    include_screenshots: bool = False,
    allow_unredacted_visuals: bool = False,
) -> CorpusEntry:
    """Export a self-contained corpus entry for one benchmark run.

    Bundles:
    - Benchmark result JSON
    - Task definition JSON
    - RunJournal (if present)
    - Scene projections (compact, if present)
    - Screenshot only with explicit unredacted-visual consent
    - Provenance hashes for every artifact
    - Redaction manifest

    Args:
        task: The benchmark task definition.
        result: The scored benchmark result.
        session_output: The session's output directory (contains RunJournal, scenes).
        export_dir: Where to write the corpus entry.
        environment: Optional environment fingerprint.
        include_screenshots: Include the latest raw screenshot.
        allow_unredacted_visuals: Required acknowledgement that screenshots
            can contain arbitrary sensitive pixels and are not redacted.

    Returns:
        CorpusEntry describing the exported bundle.
    """
    export_dir = Path(export_dir)
    export_dir.mkdir(parents=True, exist_ok=True)
    if any(export_dir.iterdir()):
        raise ValueError("corpus export_dir must be empty")
    if include_screenshots and not allow_unredacted_visuals:
        raise ValueError(
            "include_screenshots requires allow_unredacted_visuals=True"
        )
    session_output = Path(session_output)

    artifacts: Dict[str, str] = {}  # filename → sha256
    redacted_fields: List[str] = []

    # 1. Write result JSON
    result_dict = result.to_dict()
    result_redacted = _redact_scene(redact_request(result_dict))
    result_json = json.dumps(result_redacted, indent=2, default=str)
    result_path = export_dir / "result.json"
    result_path.write_text(result_json)
    artifacts["result.json"] = _sha256_file(result_path)
    if result_dict != result_redacted:
        redacted_fields.append("result")

    # 2. Write task definition (redacted)
    task_dict = task.to_dict()
    task_redacted = redact_request(task_dict)
    task_json = json.dumps(task_redacted, indent=2, default=str)
    task_path = export_dir / "task.json"
    task_path.write_text(task_json)
    artifacts["task.json"] = _sha256_file(task_path)
    if task_dict != task_redacted:
        redacted_fields.append("task_definition")

    if not session_output.is_dir() or session_output.is_symlink():
        raise ValueError("session_output must be a non-symlink directory")

    # 3. Export RunJournal through the field policy even though the writer
    # normally applies it already. Corpus export does not trust a copied or
    # manually edited journal merely because it has the expected filename.
    rj_path = session_output / "runjournal.jsonl"
    if rj_path.exists():
        if not _regular_source(rj_path, session_output):
            raise ValueError("runjournal.jsonl must be a contained regular file")
        dest = export_dir / "runjournal.jsonl"
        _export_jsonl(rj_path, dest, scene_policy=False)
        artifacts["runjournal.jsonl"] = _sha256_file(dest)

    # The legacy action trace and semantic journal can contain UI text, so
    # they are parsed and projected instead of byte-copied.
    for filename in ("session.jsonl", "events.jsonl"):
        source = session_output / filename
        if source.exists():
            if not _regular_source(source, session_output):
                raise ValueError(f"{filename} must be a contained regular file")
            dest = export_dir / filename
            _export_jsonl(source, dest, scene_policy=True)
            artifacts[filename] = _sha256_file(dest)
            if "trajectory_text" not in redacted_fields:
                redacted_fields.append("trajectory_text")

    # Include durable coverage/latest projections when the session produced
    # them, again with scene-visible strings hashed.
    for filename in ("feature_graph.json", "latest.json"):
        source = session_output / filename
        if source.exists():
            if not _regular_source(source, session_output):
                raise ValueError(f"{filename} must be a contained regular file")
            try:
                payload = json.loads(source.read_text())
            except Exception as exc:
                raise ValueError(f"invalid artifact {source}: {exc}") from exc
            dest = export_dir / filename
            dest.write_text(json.dumps(_redact_scene(payload), indent=2, default=str))
            artifacts[filename] = _sha256_file(dest)

    # 4. Export scene structure only after hashing every text-bearing field.
    for scene_file in sorted(session_output.glob("*/scene.json")):
        if not _regular_source(scene_file, session_output):
            raise ValueError(f"scene artifact must be a contained regular file: {scene_file}")
        rel = scene_file.parent.name + "_scene.json"
        dest = export_dir / rel
        try:
            scene = json.loads(scene_file.read_text())
        except Exception as exc:
            raise ValueError(f"invalid scene artifact {scene_file}: {exc}") from exc
        dest.write_text(json.dumps(_redact_scene(scene), indent=2, default=str))
        artifacts[rel] = _sha256_file(dest)
        if "scene_text" not in redacted_fields:
            redacted_fields.append("scene_text")

    # 5. Screenshots are raw pixels. Omit by default; explicit export copies
    # only the newest capture and labels the privacy boundary truthfully.
    screenshots = [
        path for path in sorted(session_output.glob("*/screenshot.png"))
        if _regular_source(path, session_output)
    ]
    if include_screenshots and screenshots:
        shot_file = screenshots[-1]
        rel = shot_file.parent.name + "_screenshot.png"
        dest = export_dir / rel
        shutil.copy2(shot_file, dest)
        artifacts[rel] = _sha256_file(dest)

    # 6. Write manifest
    redaction_manifest = {
        "policy": "L1 field-policy redaction (src/runjournal_redaction.py)",
        "sensitive_keys_redacted": True,
        "fields_redacted": redacted_fields,
        "hash_algorithm": "SHA-256",
        "scene_text": "hashed_with_length_no_raw_text",
        "short_request_text": "retained_by_L1_field_policy",
        "screenshots": (
            "included_raw_with_explicit_consent"
            if include_screenshots and screenshots
            else "omitted"
        ),
        "manifest_self_hash": "excluded_to_avoid_circular_integrity_claim",
    }

    environment_dict = environment or {}
    environment_redacted = redact_request(environment_dict)
    if environment_dict != environment_redacted:
        redacted_fields.append("environment")

    entry = CorpusEntry(
        task_id=task.id,
        task_version=task.version,
        schema_version=CORPUS_SCHEMA_VERSION,
        result=result_redacted,
        task_definition=task_redacted,
        artifacts=artifacts,
        redaction_manifest=redaction_manifest,
        created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        environment=environment_redacted,
    )

    # 7. Write corpus manifest
    manifest_path = export_dir / "corpus_manifest.json"
    manifest_path.write_text(json.dumps(entry.to_dict(), indent=2, default=str))
    return entry


def verify_corpus(export_dir: Path) -> Dict[str, Any]:
    """Verify the integrity of a corpus entry by re-computing all hashes.

    Returns:
        {"valid": bool, "checked": int, "mismatches": [...]}
    """
    export_dir = Path(export_dir)
    manifest_path = export_dir / "corpus_manifest.json"
    if not manifest_path.exists():
        return {"valid": False, "checked": 0, "mismatches": ["corpus_manifest.json missing"]}
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return {
            "valid": False,
            "checked": 0,
            "mismatches": ["corpus_manifest.json must be a regular file"],
        }

    try:
        manifest = json.loads(manifest_path.read_text())
    except Exception as exc:
        return {
            "valid": False,
            "checked": 0,
            "mismatches": [f"corpus_manifest.json invalid: {exc}"],
        }
    if manifest.get("schema_version") != CORPUS_SCHEMA_VERSION:
        return {
            "valid": False,
            "checked": 0,
            "mismatches": [
                f"unsupported schema_version {manifest.get('schema_version')!r}"
            ],
        }
    artifacts = manifest.get("artifacts") or {}
    if not isinstance(artifacts, dict):
        return {
            "valid": False,
            "checked": 0,
            "mismatches": ["corpus_manifest.json artifacts must be an object"],
        }
    mismatches: List[str] = []
    checked = 0

    for filename, expected_hash in artifacts.items():
        if not isinstance(filename, str) or not isinstance(expected_hash, str):
            mismatches.append(f"{filename!r}: invalid artifact entry")
            continue
        candidate = Path(str(filename))
        if candidate.is_absolute() or len(candidate.parts) != 1 or candidate.name != filename:
            mismatches.append(f"{filename}: unsafe artifact path")
            continue
        filepath = export_dir / filename
        if not filepath.exists():
            mismatches.append(f"{filename}: file missing")
            continue
        if filepath.is_symlink() or not filepath.is_file():
            mismatches.append(f"{filename}: artifact must be a regular file")
            continue
        actual_hash = _sha256_file(filepath)
        checked += 1
        if actual_hash != expected_hash:
            mismatches.append(f"{filename}: hash mismatch (expected {expected_hash[:16]}, got {actual_hash[:16]})")

    expected_files = set(artifacts) | {"corpus_manifest.json"}
    actual_files = {path.name for path in export_dir.iterdir()}
    for filename in sorted(actual_files - expected_files):
        mismatches.append(f"{filename}: unexpected artifact")

    return {
        "valid": len(mismatches) == 0,
        "checked": checked,
        "mismatches": mismatches,
    }
