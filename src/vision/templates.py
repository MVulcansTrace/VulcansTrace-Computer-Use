"""Registered template catalog.

A :class:`TemplateRegistry` replaces bare template paths with named,
hash-pinned, scoped entries.  Matching itself still lives in
``src/vision/template.py`` — this module only answers *which* templates
exist, proves the bytes on disk are the bytes that were registered, and
enforces visual-target hygiene at registration time:

* zero-variance / low-information templates are rejected (a solid-color
  template produces spurious matches — OpenCV's normalized correlation is
  noise-driven without contrast);
* every entry may retain crop provenance — the source frame's content
  digest and size, the crop bbox inside that frame, and the capture
  scale — so a template can be audited against the UI it was cut from;
* :func:`assess_staleness` classifies explicitly whether a template is
  still findable in a fresh frame, distinguishing "fresh",
  "moved_or_resized", "stale", and "inconclusive" instead of failing
  silently.

Manifest schema: ``vt.vision.templates/2``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

TEMPLATES_SCHEMA = "vt.vision.templates/2"

#: Grayscale standard deviation below which registration refuses a template.
#: Exactly-uniform images (std == 0) are the documented spurious-match case;
#: the small positive floor also refuses near-uniform compression noise.
MIN_TEMPLATE_GRAY_STD = 2.0

#: Smallest template extent (px) accepted at registration.
MIN_TEMPLATE_EXTENT = 4

#: Best-match confidence at/above which :func:`assess_staleness` calls a
#: template fresh for the frame.
STALE_FRESH_CONFIDENCE = 0.75

#: Origin-site similarity below which a globally-unmatched template whose
#: recorded crop site also changed is classified stale.
STALE_SITE_SIMILARITY = 0.5


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assess_template_quality(image: Any) -> Dict[str, Any]:
    """Measure the informational quality of a template image.

    Works on any BGR/grayscale array (the loader's output shape). Pure
    numpy — no cv2 call, so the metric is deterministic and cheap.
    """
    import numpy as np

    arr = np.asarray(image)
    gray = arr.mean(axis=2) if arr.ndim == 3 else arr
    height, width = gray.shape[:2]
    return {
        "width": int(width),
        "height": int(height),
        "gray_std": round(float(gray.std()), 4),
    }


def check_template_quality(image: Any, *, name: str = "template") -> Dict[str, Any]:
    """Assess quality and refuse zero-variance/low-information templates.

    Raises:
        ValueError: the image is smaller than ``MIN_TEMPLATE_EXTENT`` or its
            grayscale standard deviation is below ``MIN_TEMPLATE_GRAY_STD``.
    """
    metrics = assess_template_quality(image)
    width = int(metrics["width"])
    height = int(metrics["height"])
    std = float(metrics["gray_std"])
    if width < MIN_TEMPLATE_EXTENT or height < MIN_TEMPLATE_EXTENT:
        raise ValueError(
            f"template {name!r} rejected: {width}x{height}px is below the "
            f"{MIN_TEMPLATE_EXTENT}px minimum extent — it cannot carry a "
            "distinguishable visual identity"
        )
    if std < MIN_TEMPLATE_GRAY_STD:
        detail = "zero-variance (solid color)" if std == 0.0 else f"gray_std={std}"
        raise ValueError(
            f"template {name!r} rejected: low-information image "
            f"({detail} < {MIN_TEMPLATE_GRAY_STD}) — uniform templates match "
            "spuriously; re-crop with visible edges, text, or an icon"
        )
    return metrics


@dataclass(frozen=True)
class TemplateEntry:
    """One registered template: identity, file, content hash, provenance.

    ``scope`` is a free-form applicability tag (e.g. an app or view name);
    providers filter on it.  Empty scope means globally applicable.

    Provenance fields are optional and populated when the template was
    cropped from a known frame (``crop_template`` / ``capture-templates``):

    * ``source_frame_sha256`` — content digest (``hash_frame`` convention)
      of the frame the template was cut from;
    * ``source_frame_size`` — that frame's ``{"width", "height"}``;
    * ``bbox`` — the crop box inside the source frame (left/top/width/height,
      padding included);
    * ``scale`` — crop size over control size at capture (1.0 unless the
      frame resolution differed from the UI-tree coordinate space);
    * ``quality`` — registration-time ``assess_template_quality`` metrics.
    """

    name: str
    path: str
    sha256: str
    scope: str = ""
    source_frame_sha256: str = ""
    source_frame_size: Optional[Dict[str, int]] = None
    bbox: Optional[Dict[str, int]] = None
    scale: float = 1.0
    quality: Optional[Dict[str, Any]] = None

    def load(self):
        """Load the template image (BGR) via the existing engine."""
        from .template import load_template

        return load_template(self.path)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "name": self.name,
            "path": self.path,
            "sha256": self.sha256,
            "scope": self.scope,
        }
        if self.source_frame_sha256:
            out["source_frame_sha256"] = self.source_frame_sha256
        if self.source_frame_size is not None:
            out["source_frame_size"] = dict(self.source_frame_size)
        if self.bbox is not None:
            out["bbox"] = dict(self.bbox)
        if self.scale != 1.0:
            out["scale"] = self.scale
        if self.quality is not None:
            out["quality"] = dict(self.quality)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TemplateEntry":
        frame_size = data.get("source_frame_size")
        bbox = data.get("bbox")
        quality = data.get("quality")
        return cls(
            name=str(data["name"]),
            path=str(data["path"]),
            sha256=str(data["sha256"]),
            scope=str(data.get("scope") or ""),
            source_frame_sha256=str(data.get("source_frame_sha256") or ""),
            source_frame_size=(
                {
                    "width": int(frame_size["width"]),
                    "height": int(frame_size["height"]),
                }
                if isinstance(frame_size, dict)
                else None
            ),
            bbox=(
                {k: int(bbox[k]) for k in ("left", "top", "width", "height")}
                if isinstance(bbox, dict)
                else None
            ),
            scale=float(data.get("scale", 1.0) or 1.0),
            quality=dict(quality) if isinstance(quality, dict) else None,
        )


class TemplateRegistry:
    """An explicit, hash-verified set of template entries.

    Registration is explicit (``add`` / ``load_dir`` / ``from_manifest``);
    every registration path enforces the low-information quality gate, and
    ``verify()`` re-hashes every file so on-disk tampering between
    registration and use fails loudly instead of silently matching against
    different pixels.
    """

    def __init__(self, entries: Optional[List[TemplateEntry]] = None):
        checked: List[TemplateEntry] = []
        for entry in entries or []:
            actual_quality = check_template_quality(entry.load(), name=entry.name)
            if entry.quality is not None and entry.quality != actual_quality:
                raise ValueError(
                    f"template {entry.name!r} quality metadata drifted: "
                    f"manifest={entry.quality!r}, actual={actual_quality!r}"
                )
            checked.append(
                entry
                if entry.quality == actual_quality
                else replace(entry, quality=actual_quality)
            )
        self._entries = checked

    def add(
        self,
        path: Any,
        *,
        name: Optional[str] = None,
        scope: str = "",
        source_frame_sha256: str = "",
        source_frame_size: Optional[Dict[str, int]] = None,
        bbox: Optional[Dict[str, int]] = None,
        scale: float = 1.0,
    ) -> TemplateEntry:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"template not found: {p}")
        from .template import load_template

        entry_name = name or p.stem
        quality = check_template_quality(load_template(str(p)), name=entry_name)
        entry = TemplateEntry(
            name=entry_name,
            path=str(p),
            sha256=_sha256_file(p),
            scope=scope,
            source_frame_sha256=str(source_frame_sha256 or ""),
            source_frame_size=(
                {
                    "width": int(source_frame_size["width"]),
                    "height": int(source_frame_size["height"]),
                }
                if isinstance(source_frame_size, dict)
                else None
            ),
            bbox=(
                {k: int(bbox[k]) for k in ("left", "top", "width", "height")}
                if isinstance(bbox, dict)
                else None
            ),
            scale=float(scale or 1.0),
            quality=quality,
        )
        self._entries.append(entry)
        return entry

    def load_dir(self, directory: Any, *, scope: str = "") -> int:
        """Register every ``*.png`` in a directory (sorted). Returns count."""
        d = Path(directory)
        if not d.is_dir():
            raise FileNotFoundError(f"template directory not found: {d}")
        n = 0
        for path in sorted(d.glob("*.png")):
            self.add(path, scope=scope)
            n += 1
        return n

    def entries(self, *, scope: Optional[str] = None) -> List[TemplateEntry]:
        """Registered entries, sorted by name; ``scope`` filters when given."""
        out = [e for e in self._entries if scope is None or e.scope in ("", scope)]
        return sorted(out, key=lambda e: (e.name, e.path))

    def verify(self) -> None:
        """Re-hash every entry's file; raise on missing or drifted bytes."""
        for e in self._entries:
            p = Path(e.path)
            if not p.is_file():
                raise FileNotFoundError(f"registered template missing: {e.path}")
            actual = _sha256_file(p)
            if actual != e.sha256:
                raise ValueError(
                    f"template {e.name!r} drifted: registered sha256 {e.sha256}, "
                    f"on-disk {actual} — re-crop or re-register, never silently match"
                )

    def to_manifest(self) -> Dict[str, Any]:
        return {
            "schema": TEMPLATES_SCHEMA,
            "entries": [e.to_dict() for e in self.entries()],
        }

    @classmethod
    def from_manifest(cls, data: Dict[str, Any], *, verify: bool = True) -> "TemplateRegistry":
        if data.get("schema") != TEMPLATES_SCHEMA:
            raise ValueError(f"template manifest schema must be {TEMPLATES_SCHEMA!r}")
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise ValueError("template manifest entries must be a list")
        registry = cls([TemplateEntry.from_dict(e) for e in entries])
        if verify:
            registry.verify()
        return registry

    def __len__(self) -> int:
        return len(self._entries)


def _origin_site_similarity(
    template: Any,
    frame: Any,
    source_frame_size: Dict[str, int],
    bbox: Dict[str, int],
) -> Optional[float]:
    """Similarity between the template and its recorded crop site on *frame*.

    The recorded bbox is mapped proportionally from the source frame size to
    the current frame size, the site is cropped, resized to the template's
    extent, and compared via normalized cross-correlation. Returns ``None``
    when geometry degenerates (zero-size crop, resize failure).
    """
    try:
        import cv2
        import numpy as np

        src_w = max(1, int(source_frame_size["width"]))
        src_h = max(1, int(source_frame_size["height"]))
        fh, fw = frame.shape[:2]
        sx = fw / src_w
        sy = fh / src_h
        left = int(round(int(bbox["left"]) * sx))
        top = int(round(int(bbox["top"]) * sy))
        right = int(round((int(bbox["left"]) + int(bbox["width"])) * sx))
        bottom = int(round((int(bbox["top"]) + int(bbox["height"])) * sy))
        left, top = max(0, min(left, fw)), max(0, min(top, fh))
        right, bottom = max(left + 1, min(right, fw)), max(top + 1, min(bottom, fh))
        crop = frame[top:bottom, left:right]
        th, tw = template.shape[:2]
        if crop.size == 0 or tw < 1 or th < 1:
            return None
        crop = cv2.resize(crop, (tw, th), interpolation=cv2.INTER_AREA)
        if np.asarray(crop).std() == 0.0 or np.asarray(template).std() == 0.0:
            # Correlation is undefined against a uniform patch; the site
            # changed iff the template itself is not uniform.
            return 0.0 if np.asarray(template).std() > 0.0 else 1.0
        score = cv2.matchTemplate(
            np.asarray(crop, dtype=np.uint8),
            np.asarray(template, dtype=np.uint8),
            cv2.TM_CCOEFF_NORMED,
        )
        return float(score[0][0])
    except Exception:
        return None


def assess_staleness(
    entry: Union[TemplateEntry, Any],
    frame: Any,
    *,
    fresh_confidence: float = STALE_FRESH_CONFIDENCE,
) -> Dict[str, Any]:
    """Explicitly classify whether a template is stale for *frame*.

    Verdicts:

    * ``fresh`` — the template still matches somewhere in the frame at a
      healthy confidence (multiscale search);
    * ``stale`` — it matches nowhere, and its recorded crop site now holds
      different pixels: the UI changed under the template;
    * ``moved_or_resized`` — it matches nowhere, but its recorded crop site
      still looks like the template: the control moved or its scale left
      the searched range;
    * ``inconclusive`` — it matches nowhere and no crop provenance exists
      to attribute the miss;
    * ``low_information`` — the template itself is uniform/too small:
      matching it is meaningless (a zero-variance template correlates
      spuriously), so no staleness claim is made. Re-crop it.

    ``entry`` may be a :class:`TemplateEntry` (provenance enables the
    sharper verdicts) or a bare path.
    """
    name = entry.name if isinstance(entry, TemplateEntry) else str(entry)
    template = (
        entry.load() if isinstance(entry, TemplateEntry) else _load_path(entry)
    )
    result: Dict[str, Any] = {"name": name}
    quality = assess_template_quality(template)
    if (
        float(quality["gray_std"]) < MIN_TEMPLATE_GRAY_STD
        or int(quality["width"]) < MIN_TEMPLATE_EXTENT
        or int(quality["height"]) < MIN_TEMPLATE_EXTENT
    ):
        result["status"] = "low_information"
        result["quality"] = quality
        result["reason"] = (
            "uniform/too-small template — correlation matches spuriously "
            "and proves nothing about the UI; re-crop with visible edges, "
            "text, or an icon"
        )
        return result
    from .template import find_template_multiscale

    best = find_template_multiscale(template, frame, confidence=0.0)
    best_conf = float(best["confidence"]) if best else 0.0
    result["match_confidence"] = round(best_conf, 4)
    if best is not None and best_conf >= fresh_confidence:
        result["status"] = "fresh"
        result["reason"] = (
            f"matched at confidence {best_conf:.3f} (scale {best.get('scale', 1.0)})"
        )
        return result

    if (
        isinstance(entry, TemplateEntry)
        and entry.bbox is not None
        and entry.source_frame_size is not None
    ):
        similarity = _origin_site_similarity(
            template, frame, entry.source_frame_size, entry.bbox
        )
        result["origin_site_similarity"] = (
            round(similarity, 4) if similarity is not None else None
        )
        if similarity is not None:
            if similarity < STALE_SITE_SIMILARITY:
                result["status"] = "stale"
                result["reason"] = (
                    f"no multiscale match (best {best_conf:.3f}) and the "
                    f"recorded crop site changed (similarity {similarity:.3f} < "
                    f"{STALE_SITE_SIMILARITY}) — the UI changed under this "
                    "template; re-crop it"
                )
            else:
                result["status"] = "moved_or_resized"
                result["reason"] = (
                    f"no multiscale match (best {best_conf:.3f}) but the "
                    f"recorded crop site still shows the template "
                    f"(similarity {similarity:.3f}) — the control moved or "
                    "resized beyond the searched scales"
                )
            return result

    result["status"] = "inconclusive"
    result["reason"] = (
        f"no multiscale match (best {best_conf:.3f}) and no crop provenance "
        "to attribute the miss"
    )
    return result


def _load_path(path: Any):
    from .template import load_template

    return load_template(str(path))
