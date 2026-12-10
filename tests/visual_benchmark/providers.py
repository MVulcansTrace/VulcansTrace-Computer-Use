"""Provider adapters — the seam between the benchmark and proposal sources.

A provider is any object with a ``name`` attribute and a
``propose(frame_bgr, case_dir) -> list[proposal]`` method. A proposal is a
plain dict::

    {"region": {"left", "top", "width", "height"},
     "label": str, "kind": str, "confidence": float, "source": str}

This is deliberately a subset of the future ``RegionProposal`` contract:
the runner attaches frame hash, display generation, and
timing so the typed contract can adopt these adapters without
changing scoring.

Baseline providers wrap what exists today — RapidOCR (``src.vision.ocr``)
and ad-hoc cv2 template matching (``src.vision.template``) — with zero
behavior change to the wrapped code.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Protocol


class Provider(Protocol):
    name: str

    def propose(self, frame_bgr: Any, case_dir: Path) -> List[Dict[str, Any]]:
        ...


class OcrProvider:
    """Every OCR text line becomes one proposal (today's implicit tier-3)."""

    def __init__(self, min_confidence: float = 0.5):
        self.name = "ocr"
        self.min_confidence = min_confidence

    def propose(self, frame_bgr: Any, case_dir: Path) -> List[Dict[str, Any]]:
        from src.vision.ocr import list_text

        lines = list_text(frame_bgr, min_confidence=self.min_confidence)
        return [
            {
                "region": {
                    "left": int(line["left"]),
                    "top": int(line["top"]),
                    "width": int(line["width"]),
                    "height": int(line["height"]),
                },
                "label": str(line.get("text") or ""),
                "kind": "text",
                "confidence": float(line.get("confidence", 0.0)),
                "source": "ocr",
            }
            for line in lines
        ]


class TemplateProvider:
    """Registered templates shipped inside a case's ``templates/`` dir.

    Cases without a ``templates/`` dir simply yield no proposals — the
    template route is opt-in per case, exactly like today's ``--visual``
    flag.
    """

    def __init__(self, confidence: float = 0.8):
        self.name = "template"
        self.confidence = confidence

    def propose(self, frame_bgr: Any, case_dir: Path) -> List[Dict[str, Any]]:
        tdir = case_dir / "templates"
        if not tdir.is_dir():
            return []
        from src.vision.template import find_template, load_template

        out: List[Dict[str, Any]] = []
        for path in sorted(tdir.glob("*.png")):
            template = load_template(path)
            match = find_template(template, frame_bgr, confidence=self.confidence)
            if match is None:
                continue
            out.append(
                {
                    "region": {
                        "left": int(match["left"]),
                        "top": int(match["top"]),
                        "width": int(match["width"]),
                        "height": int(match["height"]),
                    },
                    "label": path.stem,
                    "kind": "template",
                    "confidence": float(match.get("confidence", 0.0)),
                    "source": "template",
                }
            )
        return out


def default_providers() -> List[Provider]:
    """The baseline provider set: today's implicit visual tier."""
    return [OcrProvider(), TemplateProvider()]


def providers_by_name(names: List[str]) -> List[Provider]:
    table = {"ocr": OcrProvider, "template": TemplateProvider}
    unknown = [n for n in names if n not in table]
    if unknown:
        raise ValueError(f"unknown providers: {unknown} (have: {sorted(table)})")
    return [table[n]() for n in names]
