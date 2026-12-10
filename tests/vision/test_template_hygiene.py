"""Visual-target hygiene: registration quality gate, provenance, staleness.

Pins the contract:

* ``TemplateRegistry`` refuses zero-variance/low-information templates at
  registration (``add`` / ``load_dir``).
* Entries retain crop provenance (source-frame digest/size, crop bbox,
  scale, quality metrics) and round-trip through the
  ``vt.vision.templates/2`` manifest.
* ``assess_staleness`` classifies fresh / stale / moved_or_resized /
  inconclusive explicitly instead of failing silently.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import cv2
import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.vision.templates import (  # noqa: E402
    TEMPLATES_SCHEMA,
    TemplateRegistry,
    assess_staleness,
    check_template_quality,
)


def _patterned(w: int = 60, h: int = 24, seed: int = 7) -> np.ndarray:
    """A deterministic high-contrast pattern (text/icon-like, not uniform)."""
    rng = np.random.default_rng(seed)
    img = rng.integers(0, 255, size=(h, w, 3), dtype=np.uint8)
    return img


def _uniform(w: int = 60, h: int = 24) -> np.ndarray:
    img = np.zeros((h, w, 3), dtype=np.uint8)
    img[:] = (37, 37, 37)
    return img


def _write(path: Path, img: np.ndarray) -> str:
    assert cv2.imwrite(str(path), img)
    return str(path)


# ── quality gate ─────────────────────────────────────────────────────


def test_check_template_quality_accepts_patterned_image():
    metrics = check_template_quality(_patterned(), name="ok")
    assert metrics["width"] == 60
    assert metrics["height"] == 24
    assert metrics["gray_std"] > 2.0


def test_check_template_quality_rejects_zero_variance():
    with pytest.raises(ValueError, match="zero-variance"):
        check_template_quality(_uniform(), name="flat")


def test_check_template_quality_rejects_tiny_image():
    with pytest.raises(ValueError, match="minimum extent"):
        check_template_quality(_patterned(3, 2), name="tiny")


def test_registry_add_rejects_solid_color_template(tmp_path):
    path = _write(tmp_path / "flat.png", _uniform())
    reg = TemplateRegistry()
    with pytest.raises(ValueError, match="low-information"):
        reg.add(path)
    assert len(reg) == 0


def test_registry_add_records_quality_metrics(tmp_path):
    path = _write(tmp_path / "btn.png", _patterned())
    reg = TemplateRegistry()
    entry = reg.add(path, scope="main-view")
    assert entry.quality is not None
    assert entry.quality["width"] == 60
    assert entry.quality["gray_std"] > 2.0
    assert [e.name for e in reg.entries(scope="main-view")] == ["btn"]


def test_registry_load_dir_rejects_junk_directory(tmp_path):
    # Sorted registration: a_good.png registers before z_flat.png raises.
    _write(tmp_path / "a_good.png", _patterned(seed=1))
    _write(tmp_path / "z_flat.png", _uniform())
    reg = TemplateRegistry()
    with pytest.raises(ValueError, match="z_flat"):
        reg.load_dir(tmp_path)
    assert [e.name for e in reg.entries()] == ["a_good"]


# ── provenance + manifest round-trip ─────────────────────────────────



def test_registry_manifest_round_trips_provenance(tmp_path):
    path = _write(tmp_path / "chip.png", _patterned())
    reg = TemplateRegistry()
    reg.add(
        path,
        scope="agent",
        source_frame_sha256="a" * 64,
        source_frame_size={"width": 1800, "height": 1100},
        bbox={"left": 120, "top": 88, "width": 60, "height": 24},
        scale=1.5,
    )
    manifest = reg.to_manifest()
    assert manifest["schema"] == TEMPLATES_SCHEMA
    assert manifest["schema"] == "vt.vision.templates/2"

    restored = TemplateRegistry.from_manifest(manifest)
    (entry,) = restored.entries()
    assert entry.source_frame_sha256 == "a" * 64
    assert entry.source_frame_size == {"width": 1800, "height": 1100}
    assert entry.bbox == {"left": 120, "top": 88, "width": 60, "height": 24}
    assert entry.scale == 1.5
    assert entry.quality == reg.entries()[0].quality


def test_from_manifest_rejects_v1_schema():
    with pytest.raises(ValueError, match="schema"):
        TemplateRegistry.from_manifest(
            {"schema": "vt.vision.templates/1", "entries": []}
        )


def test_manifest_without_provenance_still_round_trips(tmp_path):
    path = _write(tmp_path / "bare.png", _patterned())
    reg = TemplateRegistry()
    reg.add(path)
    restored = TemplateRegistry.from_manifest(reg.to_manifest())
    (entry,) = restored.entries()
    assert entry.source_frame_sha256 == ""
    assert entry.bbox is None
    assert entry.quality is not None  # registration-time metrics are kept


def test_manifest_cannot_bypass_low_information_gate(tmp_path):
    path = Path(_write(tmp_path / "flat.png", _uniform()))
    manifest = {
        "schema": TEMPLATES_SCHEMA,
        "entries": [
            {
                "name": "flat",
                "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "scope": "",
                "quality": {
                    "width": 60,
                    "height": 24,
                    "gray_std": 99.0,
                },
            }
        ],
    }
    with pytest.raises(ValueError, match="low-information"):
        TemplateRegistry.from_manifest(manifest)


def test_manifest_quality_metadata_must_match_pixels(tmp_path):
    path = Path(_write(tmp_path / "chip.png", _patterned()))
    manifest = {
        "schema": TEMPLATES_SCHEMA,
        "entries": [
            {
                "name": "chip",
                "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "scope": "",
                "quality": {
                    "width": 60,
                    "height": 24,
                    "gray_std": 2.1,
                },
            }
        ],
    }
    with pytest.raises(ValueError, match="quality metadata drifted"):
        TemplateRegistry.from_manifest(manifest)


# ── staleness ────────────────────────────────────────────────────────


def _frame_with_chip(frame_w: int = 400, frame_h: int = 300) -> np.ndarray:
    frame = np.zeros((frame_h, frame_w, 3), dtype=np.uint8)
    frame[:] = (40, 40, 40)
    chip = _patterned(seed=11)
    h, w = chip.shape[:2]
    frame[100 : 100 + h, 150 : 150 + w] = chip
    return frame, chip


def test_assess_staleness_fresh_template(tmp_path):
    frame, chip = _frame_with_chip()
    path = _write(tmp_path / "chip.png", chip)
    reg = TemplateRegistry()
    reg.add(
        path,
        source_frame_sha256="f" * 64,
        source_frame_size={"width": 400, "height": 300},
        bbox={"left": 150, "top": 100, "width": chip.shape[1], "height": chip.shape[0]},
    )
    verdict = assess_staleness(reg.entries()[0], frame)
    assert verdict["status"] == "fresh"
    assert verdict["match_confidence"] >= 0.75


def test_assess_staleness_detects_changed_ui(tmp_path):
    frame, chip = _frame_with_chip()
    path = _write(tmp_path / "chip.png", chip)
    reg = TemplateRegistry()
    reg.add(
        path,
        source_frame_sha256="f" * 64,
        source_frame_size={"width": 400, "height": 300},
        bbox={"left": 150, "top": 100, "width": chip.shape[1], "height": chip.shape[0]},
    )
    # The UI moved on: same frame size, different pixels everywhere the
    # chip used to be.
    changed = frame.copy()
    changed[95 : 95 + chip.shape[0] + 10, 145 : 145 + chip.shape[1] + 10] = (
        200,
        30,
        30,
    )
    verdict = assess_staleness(reg.entries()[0], changed)
    assert verdict["status"] == "stale"
    assert "re-crop" in verdict["reason"]


def test_assess_staleness_moved_or_resized(tmp_path):
    frame, chip = _frame_with_chip()
    path = _write(tmp_path / "chip.png", chip)
    reg = TemplateRegistry()
    reg.add(
        path,
        source_frame_sha256="f" * 64,
        source_frame_size={"width": 400, "height": 300},
        bbox={"left": 150, "top": 100, "width": chip.shape[1], "height": chip.shape[0]},
    )
    # The window rendered at 2x resolution: the chip is now outside the
    # multiscale search range (0.8–1.2), but its recorded site — mapped
    # through the source frame size — still shows the same pixels.
    doubled = cv2.resize(frame, (800, 600), interpolation=cv2.INTER_AREA)
    verdict = assess_staleness(reg.entries()[0], doubled)
    assert verdict["status"] == "moved_or_resized"




def test_assess_staleness_inconclusive_without_provenance(tmp_path):
    frame, chip = _frame_with_chip()
    path = _write(tmp_path / "chip.png", chip)
    reg = TemplateRegistry()
    reg.add(path)
    blank = np.zeros((300, 400, 3), dtype=np.uint8)
    blank[:] = (40, 40, 40)
    verdict = assess_staleness(reg.entries()[0], blank)
    assert verdict["status"] == "inconclusive"


def test_assess_staleness_flags_uniform_template(tmp_path):
    """A zero-variance template correlates spuriously; the audit says so."""
    path = _write(tmp_path / "flat.png", _uniform())
    frame, _chip = _frame_with_chip()
    verdict = assess_staleness(path, frame)
    assert verdict["status"] == "low_information"
    assert "spuriously" in verdict["reason"]
    assert verdict["quality"]["gray_std"] == 0.0


def test_assess_staleness_accepts_bare_path(tmp_path):
    frame, chip = _frame_with_chip()
    path = _write(tmp_path / "chip.png", chip)
    verdict = assess_staleness(path, frame)
    assert verdict["status"] == "fresh"
