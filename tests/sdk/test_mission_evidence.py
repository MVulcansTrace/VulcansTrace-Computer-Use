"""Linux-safe proof-bundle, privacy, validator, and report contracts."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct
from typing import Any, Mapping
import zlib

import pytest

import src.sdk.mission_evidence as mission_evidence
from src.sdk.mission_evidence import inventory, privacy_gate, raw_proof, renderer
from src.cli import main as cli_main
from src.sdk.contracts import Response
from src.sdk.mission import (
    MISSION_MANIFEST_SCHEMA,
    MISSION_RECEIPT_SCHEMA,
    MISSION_STEP_SCHEMA,
    MissionManifestValidator,
    MissionRunner,
)
from src.sdk.mission_checkpoint import MissionCheckpointJournal
from src.sdk.mission_evidence import (
    MISSION_BUNDLE_SCHEMA,
    MISSION_GATE_REPORT_SCHEMA,
    MISSION_PRIVACY_SCHEMA,
    MissionEvidenceError,
    create_mission_proof_bundle,
    validate_mission_proof_bundle,
    write_mission_html_report,
)

PUBLIC_MISSION_EVIDENCE_NAMES = [
    "MISSION_BUNDLE_SCHEMA",
    "MISSION_GATE_REPORT_SCHEMA",
    "MISSION_PRIVACY_SCHEMA",
    "MissionEvidenceError",
    "MissionProofValidation",
    "create_mission_proof_bundle",
    "validate_mission_proof_bundle",
    "write_mission_html_report",
]


def test_package_facade_preserves_exact_public_surface_and_private_ownership() -> None:
    assert mission_evidence.__all__ == PUBLIC_MISSION_EVIDENCE_NAMES
    assert MissionEvidenceError.__module__ == inventory.__name__
    assert mission_evidence.MissionProofValidation.__module__ == raw_proof.__name__
    assert create_mission_proof_bundle.__module__ == raw_proof.__name__
    assert validate_mission_proof_bundle.__module__ == raw_proof.__name__
    assert write_mission_html_report.__module__ == raw_proof.__name__
    for private_name in (
        "_RawProof",
        "_open_raw_proof",
        "_derive_gate_report",
        "_render_html_bytes",
        "_RAW_PRIVACY_KINDS",
    ):
        assert not hasattr(mission_evidence, private_name)
    assert hasattr(inventory, "_RawProof")
    assert hasattr(raw_proof, "_open_raw_proof")
    assert hasattr(privacy_gate, "_derive_gate_report")
    assert hasattr(renderer, "_render_html_bytes")


def _canonical(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical(value)[:-1]).hexdigest()


def _request_id(run_id: str, step_id: str) -> str:
    digest = hashlib.sha256(f"{run_id}\0{step_id}".encode()).hexdigest()
    return f"mission-request:{digest}"


def _request_sha256(request: Mapping[str, Any], platform: str) -> str:
    payload = copy.deepcopy(dict(request))
    command = payload.pop("command")
    if platform != "federation":
        payload["platform"] = platform
    return _sha256_json({"command": command, **payload})


def _authority() -> dict[str, Any]:
    return {
        "ok": True,
        "protocol": 11,
        "source": {
            "tool_commit": "a" * 40,
            "tool_dirty": False,
            "pin_manifest_hash": "b" * 64,
        },
        "active_platform": "wslg",
        "children": {
            "wslg": {
                "protocol": 11,
                "transport": "in_process",
                "session_generation": "wslg-session-1",
                "watcher_generation": 1,
                "watcher_active": True,
                "runtime_provenance": {
                    "protocol": 11,
                    "module_sha256": {"session": "c" * 64},
                },
                "attachment": {"window_id": "101", "title_sha256": "d" * 64},
                "windows": [],
            },
            "windows": {
                "protocol": 11,
                "transport": "stdio",
                "session_generation": "windows-session-1",
                "watcher_generation": 1,
                "watcher_active": True,
                "runtime_provenance": {
                    "protocol": 11,
                    "module_sha256": {"session": "e" * 64},
                },
                "attachment": {"hwnd": "202", "title_sha256": "f" * 64},
                "windows": [],
            },
        },
        "resources": {
            "transfers": {},
            "artifacts": {},
            "clipboards": {},
            "correlations": {},
        },
        "recoveries": [],
        "errors": [],
    }


def _manifest(*, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "w7-proof-fixture",
        "budget": {
            "deadline_seconds": 60,
            "max_steps": 6,
            "max_mutations": 0,
        },
        "evidence": evidence or {"mode": "structured"},
        "steps": [
            {
                "step_id": "wslg-observe",
                "platform": "wslg",
                "request": {"command": "observe"},
            },
            {
                "step_id": "federated-windows",
                "platform": "federation",
                "request": {"command": "windows"},
            },
            {
                "step_id": "windows-observe",
                "platform": "windows",
                "request": {"command": "observe"},
            },
        ],
        "cleanup": [],
    }


def _run_bundle(tmp_path: Path, *, manifest: dict[str, Any] | None = None):
    selected = manifest or _manifest()

    def dispatch(request):
        result = (
            {"status": "ok", "windows": [], "count": 0}
            if request.command == "windows"
            else {"status": "ok", "snapshot_current": True}
        )
        return Response(
            ok=True,
            protocol=11,
            request_id=request.id,
            result=result,
            transport=request.transport,
        )

    runner = MissionRunner(
        dispatch=dispatch,
        protocol=11,
        child_commands=("observe",),
        federation_commands=("windows",),
        checkpoint_root=tmp_path / "missions",
        authority_probe=lambda fresh: _authority(),
    )
    result = runner.run(selected)
    bundle = next((tmp_path / "missions").glob("run-*/proof-bundle"))
    return result, bundle


def _one_step_manifest(*, evidence: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "w7-proof-direct",
        "budget": {
            "deadline_seconds": 60,
            "max_steps": 4,
            "max_mutations": 2,
        },
        "evidence": evidence,
        "steps": [
            {
                "step_id": "observe",
                "platform": "wslg",
                "request": {"command": "observe"},
            }
        ],
        "cleanup": [],
    }


def _direct_bundle(
    tmp_path: Path,
    *,
    evidence: dict[str, Any],
    receipts: int = 1,
    outcome: str = "verified",
    visuals: Mapping[str, Path] | None = None,
):
    manifest = _one_step_manifest(evidence=evidence)
    validation = MissionManifestValidator(child_commands=("observe",), federation_commands=()).validate(manifest)
    assert validation.valid and validation.mission is not None
    mission = validation.mission
    run_id = "mission-run:direct-proof"
    request_id = _request_id(run_id, "observe")
    request_sha256 = _request_sha256({"command": "observe"}, "wslg")
    attempts = [
        {
            "schema": MISSION_STEP_SCHEMA,
            "phase": "task",
            "index": 0,
            "step_id": "observe",
            "platform": "wslg",
            "command": "observe",
            "request_id": request_id,
            "request_sha256": request_sha256,
            "mutation": True,
            "dispatched": True,
            "outcome": outcome,
            "ok": True,
            "expectation": {"provided": False, "met": outcome == "verified"},
            "exports": {},
        }
        for _ in range(receipts)
    ]
    state = {
        "schema": MISSION_RECEIPT_SCHEMA,
        "run_id": run_id,
        "mission_id": mission.mission_id,
        "manifest_sha256": mission.digest,
        "status": "completed",
        "phase": "completed",
        "task_outcome": outcome,
        "recovery_outcome": "not_required",
        "cleanup_outcome": "not_required",
        "evidence_outcome": "verified",
        "privacy_outcome": "verified",
        "mission_outcome": outcome,
        "started_mono": 1.0,
        "deadline_mono": 61.0,
        "completed_mono": 2.0,
        "elapsed_seconds": 1.0,
        "task_steps": [copy.deepcopy(attempts[-1])],
        "cleanup_steps": [],
        "task_attempts": copy.deepcopy(attempts),
        "cleanup_attempts": [],
        "exports": {},
        "cleanup_liabilities": [],
        "budget": {
            "deadline_seconds": 60,
            "max_steps": 4,
            "max_mutations": 2,
            "steps_dispatched": receipts,
            "mutations_dispatched": receipts,
        },
        "next_task_index": 1,
        "next_cleanup_index": 0,
        "stopped_at": None,
        "next_step": None,
        "resume_supported": True,
        "durable": True,
        "execution_persisted": True,
        "evidence": {"mode": evidence["mode"], "persisted": False},
        "resume_count": 0,
        "runtime": _authority(),
    }
    root = tmp_path / "missions"
    journal = MissionCheckpointJournal(
        root,
        run_id=run_id,
        mission_id=mission.mission_id,
        manifest_sha256=mission.digest,
        create=True,
    )
    for index, receipt in enumerate(attempts):
        journal.append(
            state=state,
            runtime=_authority(),
            reason="run_completed" if index == len(attempts) - 1 else "step_finished",
            step_receipt=receipt,
        )
    return create_mission_proof_bundle(
        root,
        run_id=run_id,
        manifest=mission.manifest,
        visuals=visuals,
    )


def _rewrite_indexed_member(bundle: Path, relative: str, data: bytes) -> None:
    (bundle / relative).write_bytes(data)
    index = json.loads((bundle / "bundle.json").read_text())
    for row in index["members"]:
        if row["path"] == relative:
            row["bytes"] = len(data)
            row["sha256"] = hashlib.sha256(data).hexdigest()
            break
    index_bytes = _canonical(index)
    (bundle / "bundle.json").write_bytes(index_bytes)
    (bundle / "bundle.json.sha256").write_text(hashlib.sha256(index_bytes).hexdigest() + "\n")


def _png(*, metadata: bool = False) -> bytes:
    def chunk(kind: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)

    raw = b"\x00\xff\x00\x00\xff"
    pieces = [
        b"\x89PNG\r\n\x1a\n",
        chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)),
    ]
    if metadata:
        pieces.append(chunk(b"tEXt", b"Comment\x00private"))
    pieces.extend((chunk(b"IDAT", zlib.compress(raw)), chunk(b"IEND", b"")))
    return b"".join(pieces)


def test_durable_runner_seals_independently_reopenable_three_lane_bundle(
    tmp_path: Path,
) -> None:
    result, bundle = _run_bundle(tmp_path)

    assert result["proof_bundle"]["passed"] is True
    validation = validate_mission_proof_bundle(bundle)
    assert validation.passed is True
    assert validation.gate_report["schema"] == MISSION_GATE_REPORT_SCHEMA
    assert validation.privacy_receipt["schema"] == MISSION_PRIVACY_SCHEMA
    assert set(row["lane"] for row in validation.gate_report["timeline"]) == {
        "wslg",
        "federation",
        "windows",
    }
    assert set(validation.gate_report["hard_zeros"].values()) == {0}
    index = json.loads((bundle / "bundle.json").read_text())
    assert index["schema"] == MISSION_BUNDLE_SCHEMA
    assert [row["path"] for row in index["members"]] == sorted(row["path"] for row in index["members"])


def test_report_rendering_is_byte_stable_and_raw_derived(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    first = tmp_path / "first.html"
    second = tmp_path / "second.html"

    one = write_mission_html_report(bundle, first)
    two = write_mission_html_report(bundle, second)

    assert first.read_bytes() == second.read_bytes() == (bundle / "report.html").read_bytes()
    assert one.html_sha256 == two.html_sha256
    assert b"WSLg lane" in first.read_bytes()
    assert b"Federation lane" in first.read_bytes()
    assert b"Windows lane" in first.read_bytes()


def test_corrupt_member_bytes_refuse(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    receipt = next((bundle / "steps").iterdir())
    receipt.write_bytes(receipt.read_bytes() + b" ")

    with pytest.raises(MissionEvidenceError, match="size changed") as caught:
        validate_mission_proof_bundle(bundle)
    assert caught.value.code == "member_size_drift"


def test_missing_receipt_refuses(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    next((bundle / "steps").iterdir()).unlink()

    with pytest.raises(MissionEvidenceError) as caught:
        validate_mission_proof_bundle(bundle)
    assert caught.value.code == "missing_bundle_member"


def test_swapped_receipts_refuse_even_with_rewritten_index(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    receipts = sorted((bundle / "steps").iterdir())
    first, second = receipts[0], receipts[1]
    first_bytes, second_bytes = first.read_bytes(), second.read_bytes()
    _rewrite_indexed_member(bundle, str(first.relative_to(bundle)), second_bytes)
    _rewrite_indexed_member(bundle, str(second.relative_to(bundle)), first_bytes)

    with pytest.raises(MissionEvidenceError) as caught:
        validate_mission_proof_bundle(bundle)
    assert caught.value.code == "step_receipt_digest_drift"


def test_stored_gate_boolean_is_not_trusted(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    gate = json.loads((bundle / "gate-report.json").read_text())
    gate["passed"] = False
    _rewrite_indexed_member(bundle, "gate-report.json", _canonical(gate))

    with pytest.raises(MissionEvidenceError) as caught:
        validate_mission_proof_bundle(bundle)
    assert caught.value.code == "gate_report_mismatch"


def test_html_verdict_is_recomputed_not_trusted(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    html = (bundle / "report.html").read_bytes().replace(b"VERIFIED", b"UNKNOWN ", 1)
    _rewrite_indexed_member(bundle, "report.html", html)

    with pytest.raises(MissionEvidenceError) as caught:
        validate_mission_proof_bundle(bundle)
    assert caught.value.code == "html_report_mismatch"


def test_extra_member_and_symlink_refuse(tmp_path: Path) -> None:
    _, bundle = _run_bundle(tmp_path)
    (bundle / "extra.json").write_text("{}\n")
    with pytest.raises(MissionEvidenceError) as extra:
        validate_mission_proof_bundle(bundle)
    assert extra.value.code == "bundle_inventory_drift"

    (bundle / "extra.json").unlink()
    receipt = next((bundle / "steps").iterdir())
    original = receipt.read_bytes()
    receipt.unlink()
    receipt.symlink_to(bundle / "manifest.json")
    with pytest.raises(MissionEvidenceError) as linked:
        validate_mission_proof_bundle(bundle)
    assert linked.value.code in {"unsafe_bundle_member", "missing_bundle_member"}
    receipt.unlink()
    receipt.write_bytes(original)


def test_duplicate_applied_mutation_is_derived_from_raw_attempts(tmp_path: Path) -> None:
    validation = _direct_bundle(
        tmp_path,
        evidence={"mode": "structured"},
        receipts=2,
        outcome="applied",
    )

    assert validation.passed is False
    assert validation.gate_report["hard_zeros"]["duplicate_mutation_count"] == 1
    assert validation.gate_report["mission_outcome"] == "applied"


def test_absolute_export_path_is_a_byte_level_privacy_failure(tmp_path: Path) -> None:
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "privacy-export",
        "budget": {"deadline_seconds": 30, "max_steps": 1, "max_mutations": 0},
        "evidence": {"mode": "structured"},
        "steps": [
            {
                "step_id": "observe",
                "platform": "wslg",
                "request": {"command": "observe"},
                "exports": {"path": {"path": ["path"], "type": "path"}},
            }
        ],
        "cleanup": [],
    }

    def dispatch(request):
        return Response(
            ok=True,
            protocol=11,
            request_id=request.id,
            result={"status": "ok", "snapshot_current": True, "path": "/home/private/doc"},
            transport=request.transport,
        )

    runner = MissionRunner(
        dispatch=dispatch,
        protocol=11,
        child_commands=("observe",),
        federation_commands=(),
        checkpoint_root=tmp_path / "missions",
        authority_probe=lambda fresh: _authority(),
    )
    result = runner.run(manifest)
    bundle = next((tmp_path / "missions").glob("run-*/proof-bundle"))
    validation = validate_mission_proof_bundle(bundle)

    assert result["mission_outcome"] == "failed"
    assert validation.passed is False
    assert validation.gate_report["hard_zeros"]["privacy_violation_count"] > 0
    assert any(row["code"] == "absolute_path" for row in validation.privacy_receipt["violations"])


def test_ephemeral_visual_mode_proves_no_visual_survived(tmp_path: Path) -> None:
    validation = _direct_bundle(
        tmp_path,
        evidence={"mode": "ephemeral_visual"},
    )
    assert validation.passed is True
    assert validation.privacy_receipt["visual_members"] == 0


def test_redacted_visual_accepts_only_registered_metadata_free_png(tmp_path: Path) -> None:
    image = tmp_path / "result.png"
    image.write_bytes(_png())
    evidence = {
        "mode": "redacted_visual",
        "visual_classes": [
            {
                "class_id": "result-crop",
                "kind": "crop",
                "max_bytes": 1024,
                "max_width": 8,
                "max_height": 8,
            }
        ],
    }
    validation = _direct_bundle(
        tmp_path,
        evidence=evidence,
        visuals={"result-crop": image},
    )

    assert validation.passed is True
    assert validation.privacy_receipt["visual_members"] == 1
    assert (validation.bundle_path / "visual" / "result-crop.png").read_bytes() == image.read_bytes()


def test_redacted_visual_metadata_and_unregistered_classes_refuse(tmp_path: Path) -> None:
    image = tmp_path / "private.png"
    image.write_bytes(_png(metadata=True))
    evidence = {
        "mode": "redacted_visual",
        "visual_classes": [
            {
                "class_id": "result-crop",
                "kind": "crop",
                "max_bytes": 1024,
                "max_width": 8,
                "max_height": 8,
            }
        ],
    }
    with pytest.raises(MissionEvidenceError) as metadata:
        _direct_bundle(
            tmp_path,
            evidence=evidence,
            visuals={"result-crop": image},
        )
    assert metadata.value.code == "visual_privacy_refused"

    clean_root = tmp_path / "unregistered"
    clean_root.mkdir()
    image.write_bytes(_png())
    with pytest.raises(MissionEvidenceError) as unregistered:
        _direct_bundle(
            clean_root,
            evidence=evidence,
            visuals={"other-crop": image},
        )
    assert unregistered.value.code == "visual_class_unregistered"


def test_manifest_privacy_modes_and_registrations_validate_pre_dispatch() -> None:
    validator = MissionManifestValidator(child_commands=("observe",), federation_commands=())
    valid = _one_step_manifest(
        evidence={
            "mode": "redacted_visual",
            "controlled_text": ["W7-PROOF-TOKEN"],
            "visual_classes": [
                {
                    "class_id": "result-crop",
                    "kind": "crop",
                    "max_bytes": 1000,
                    "max_width": 100,
                    "max_height": 100,
                }
            ],
        }
    )
    assert validator.validate(valid).valid is True

    invalid = copy.deepcopy(valid)
    invalid["evidence"]["mode"] = "structured"
    report = validator.validate(invalid).report
    assert report["valid"] is False
    assert report["errors"][0]["path"] == "manifest.evidence.visual_classes"


def test_offline_cli_validates_and_renders_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, bundle = _run_bundle(tmp_path)
    assert cli_main(["mission-validate-receipt", "--bundle", str(bundle), "--json"]) == 0
    validation = json.loads(capsys.readouterr().out)
    assert validation["valid"] is True
    assert validation["passed"] is True

    output = tmp_path / "mission.html"
    assert (
        cli_main(
            [
                "mission-report",
                "--bundle",
                str(bundle),
                "--output",
                str(output),
                "--json",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert output.read_bytes() == (bundle / "report.html").read_bytes()


def test_offline_cli_refuses_corrupt_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, bundle = _run_bundle(tmp_path)
    (bundle / "bundle.json.sha256").write_text("0" * 64 + "\n")

    assert cli_main(["mission-validate-receipt", "--bundle", str(bundle), "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is False
    assert result["error"]["code"] == "bundle_sidecar_drift"
