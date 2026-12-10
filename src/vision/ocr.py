"""OCR helpers for clicking on-screen text.

Uses RapidOCR (ONNX Runtime) so it works inside the venv without a system
Tesseract installation. RapidOCR's default model is Chinese+English, so on
noisy English UIs it occasionally emits a stray CJK glyph; recognized text
is run through ``_sanitize_ocr_text`` to strip those before they reach the
match dicts or result artifacts. RapidOCR returns rotated bounding boxes
and confidence scores for every text line it detects.
"""

from __future__ import annotations

from collections import OrderedDict
import copy
import hashlib
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import unicodedata

# CJK / CJK-adjacent code-point ranges. RapidOCR's default recognition model
# is Chinese+English, so on noisy English screenshots it occasionally emits a
# stray CJK ideograph glued to real text (e.g. an ideograph + "IncidentStory").
# These are the scripts that model can produce which we never want in English
# UI output. Scope is deliberately CJK-only (NOT "non-Latin"): arrows, ticks,
# bullets, dashes, accented Latin, and math/currency glyphs are preserved.
_CJK_CODEPOINT_RANGES = (
    (0x2E80, 0x2EFF),   # CJK Radicals Supplement
    (0x2F00, 0x2FDF),   # Kangxi Radicals
    (0x3000, 0x303F),   # CJK Symbols and Punctuation
    (0x3040, 0x309F),   # Hiragana
    (0x30A0, 0x30FF),   # Katakana
    (0x3100, 0x312F),   # Bopomofo
    (0x3130, 0x318F),   # Hangul Compatibility Jamo
    (0x31C0, 0x31EF),   # CJK Strokes
    (0x3400, 0x4DBF),   # CJK Unified Ideographs Extension A
    (0x4E00, 0x9FFF),   # CJK Unified Ideographs
    (0xAC00, 0xD7AF),   # Hangul Syllables
    (0xF900, 0xFAFF),   # CJK Compatibility Ideographs
    (0x20000, 0x2A6DF), # CJK Unified Ideographs Extension B
    (0x2A700, 0x2B73F), # Extension C
    (0x2B740, 0x2B81F), # Extension D
    (0x2B820, 0x2CEAF), # Extension E
    (0x2CEB0, 0x2EBEF), # Extension F
    (0x30000, 0x3134F), # Extension G+
)


def _is_cjk_char(ch: str) -> bool:
    """True if ch is a CJK ideograph or CJK-adjacent glyph."""
    cp = ord(ch)
    if any(lo <= cp <= hi for lo, hi in _CJK_CODEPOINT_RANGES):
        return True
    # Belt-and-suspenders: catch any CJK/kana/hangul char the ranges miss.
    name = unicodedata.name(ch, "")
    return name.startswith(("CJK", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO"))


def _sanitize_ocr_text(text):
    """Remove CJK glyphs the OCR model misreads on English UIs.

    RapidOCR's default model knows Chinese, so on noisy English screenshots
    it sometimes emits a stray CJK ideograph glued to real text (e.g. an
    ideograph immediately preceding "IncidentStory"). Stripping them keeps
    match dicts and result artifacts clean so CJK glyphs never reach the JSON
    output or the click matcher. This is the primary guard against the model's
    CJK misreads — a trust-boundary sanitizer on untrusted OCR output.

    Scope is deliberately CJK-only, NOT "non-Latin": arrows (→), checkmarks
    (✓), bullets (·), em/en dashes (— –), accented Latin (é ñ), and math or
    currency glyphs that real UIs use are all preserved.
    """
    if not text:
        return text
    return "".join(ch for ch in text if not _is_cjk_char(ch))


_ENGINE: Any = None
_ENGINE_LOCK = threading.Lock()

_OCR_FRAME_CACHE: OrderedDict[Tuple[Any, ...], List[Dict[str, Any]]] = OrderedDict()
_OCR_CACHE_LOCK = threading.Lock()
_OCR_CACHE_MAX_ENTRIES = 16


def clear_ocr_cache() -> None:
    """Clear the in-memory OCR frame-dedupe cache (for test isolation)."""
    with _OCR_CACHE_LOCK:
        _OCR_FRAME_CACHE.clear()


def _ocr_thread_cap() -> int:
    """Cap on ONNX Runtime worker threads (env ``VT_OCR_THREADS``).

    Default ``min(4, cpu_count)``: PP-OCR recognition parallelizes to ~4
    threads (measured 6-core, 1800x1100 frame: 2 thr 1.69 s, 4 thr 1.28 s,
    6 thr 1.38 s — 6 overshoots), and 4 leaves headroom for the overlapped
    AT-SPI tree walk: tree_ms is unchanged at thr=4 vs thr=2 in a live
    observe (only a fully *uncapped* engine starves the peer). ``0`` keeps
    the onnxruntime default (all physical cores).
    """
    raw = os.environ.get("VT_OCR_THREADS", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            pass
    return min(4, os.cpu_count() or 4)


def _ocr_max_side() -> int:
    """Max longest-side (px) for the OCR input (env ``VT_OCR_MAX_SIDE``).

    Frames larger than this on their longest side are AREA-downscaled before
    recognition — the dominant per-box cost — then detected-box coordinates
    are scaled back to the original space so scene/click coordinates stay
    exact. Default ``1280``: measured safe for 11 px+ UI text (5/5 recall on
    the VulcansTrace Findings view, 1800->1280) while cutting OCR ~30 %.
    ``0`` disables (full resolution).
    """
    try:
        return max(0, int(os.environ.get("VT_OCR_MAX_SIDE", "1280") or 0))
    except (TypeError, ValueError):
        return 1280


def _build_engine():
    """Construct RapidOCR, honoring the optional ``VT_OCR_THREADS`` cap.

    The cap is applied by wrapping ``SessionOptions`` in the rapidocr package
    namespace before construction (its ``OrtInferSession`` does not expose
    thread counts). Best-effort: if the package layout changes, the engine is
    built uncapped instead of failing.
    """
    try:
        from rapidocr_onnxruntime import RapidOCR
    except ImportError as exc:
        raise RuntimeError(
            "RapidOCR is required for OCR-based clicks: "
            "pip install rapidocr-onnxruntime"
        ) from exc
    threads = _ocr_thread_cap()
    if threads > 0:
        try:
            import onnxruntime
            from rapidocr_onnxruntime import utils as _rapidocr_utils

            base_options = onnxruntime.SessionOptions

            def _capped_session_options():
                opt = base_options()
                opt.intra_op_num_threads = threads
                opt.inter_op_num_threads = 1
                return opt

            _rapidocr_utils.SessionOptions = _capped_session_options
        except Exception:
            pass
    return RapidOCR()


def _load_engine():
    """Lazy-load RapidOCR so missing deps don't break imports.

    The engine is cached as a module-level singleton: constructing RapidOCR
    loads the detection/classification/recognition ONNX models (~0.3 s plus
    model I/O), and paying that on every ``list_text``/``find_text`` call
    would add seconds to each observe and text-based act. ONNX Runtime
    inference sessions are safe to invoke from multiple threads, so one
    shared instance is enough.
    """
    global _ENGINE
    if _ENGINE is not None:
        return _ENGINE
    with _ENGINE_LOCK:
        if _ENGINE is not None:
            return _ENGINE
        _ENGINE = _build_engine()
        return _ENGINE


def _rgb_array(screenshot) -> Any:
    """Ensure the screenshot is a 3-channel RGB numpy array for RapidOCR."""
    import numpy as np

    if screenshot is None:
        raise ValueError("screenshot is required")

    arr = np.asarray(screenshot)
    if arr.dtype != np.uint8:
        arr = arr.astype(np.uint8)

    # Drop alpha channel if present
    if len(arr.shape) == 3 and arr.shape[2] == 4:
        try:
            import cv2
            arr = cv2.cvtColor(arr, cv2.COLOR_BGRA2RGB)
        except ImportError:
            arr = arr[:, :, :3]
            # RapidOCR expects RGB; if no cv2, assume caller already gave RGB
    elif len(arr.shape) == 3 and arr.shape[2] == 3:
        try:
            import cv2
            arr = cv2.cvtColor(arr, cv2.COLOR_BGR2RGB)
        except ImportError:
            pass

    return arr


class AmbiguousOcrTextError(RuntimeError):
    """A text selector matched more than one OCR box."""


class OcrTextNotFoundError(RuntimeError):
    """OCR completed but no box matched the requested text."""



def _match_text_to_boxes(
    results: List[Any],
    target: str,
    min_confidence: float = 0.5,
    case_sensitive: bool = False,
    index: int = 0,
    require_unique: bool = False,
) -> Optional[Dict[str, Any]]:
    """Filter OCR results and return the index-th matching text box."""
    target_cmp = target if case_sensitive else target.lower()

    candidates = []
    for item in results:
        if not item or len(item) < 3:
            continue
        box, text, conf = item[0], _sanitize_ocr_text(item[1]), float(item[2])
        if conf < min_confidence:
            continue
        text_cmp = text if case_sensitive else text.lower()
        if target_cmp not in text_cmp:
            continue

        xs = [p[0] for p in box]
        ys = [p[1] for p in box]
        left = int(min(xs))
        top = int(min(ys))
        right = int(max(xs))
        bottom = int(max(ys))

        candidates.append({
            "left": left,
            "top": top,
            "right": right,
            "bottom": bottom,
            "width": right - left,
            "height": bottom - top,
            "center_x": (left + right) // 2,
            "center_y": (top + bottom) // 2,
            "confidence": conf,
            "text": text,
        })

    if not candidates:
        return None
    if require_unique and len(candidates) != 1:
        raise AmbiguousOcrTextError(
            f"OCR text is ambiguous: {target!r} matched "
            f"{len(candidates)} boxes"
        )

    # Sort by confidence descending so the best match is index 0.
    candidates.sort(key=lambda m: m["confidence"], reverse=True)
    idx = min(index, len(candidates) - 1)
    return candidates[idx]


class UnsafeClickPointError(RuntimeError):
    """No safe interior click point exists for an OCR match.

    Raised by :func:`safe_click_point` when the matched text box is too
    small to hold an interior point, or the computed point falls outside
    the frame — refuse instead of clicking a border/padding pixel that
    rounded or tall controls do not hit-test.
    """


def safe_click_point(
    match: Dict[str, Any],
    offset: Any = None,
    *,
    container: Optional[Dict[str, int]] = None,
    frame_size: Optional[Tuple[int, int]] = None,
    inset: int = 2,
    min_extent: int = 4,
) -> Tuple[int, int]:
    """Calculate a click point proven interior to the matched text region.

    The base point is the center of the effective box — the ``container``
    bbox when one is supplied and actually contains the match (the
    semantic control the text belongs to), otherwise the OCR match box
    itself (the only region OCR proved holds the target). A caller-supplied
    ``offset`` (``{"x", "y"}``) shifts the point but is CLAMPED into the
    effective box's interior, so a manual nudge can never move the click
    outside the region the match evidence covers.

    Refuses (raises :class:`UnsafeClickPointError`) when:

    * the effective box is smaller than ``min_extent`` on either axis —
      there is no interior to click;
    * ``frame_size`` is given and the point falls outside the frame.

    This replaces the manual ``{"offset": {"x": 0, "y": -15}}`` workaround
    for OCR clicks landing on the padding of rounded/tall controls:
    instead of a blind pixel nudge into unproven space, the
    point is calculated and bounded to stay inside matched pixels.
    """
    try:
        left = int(match["left"])
        top = int(match["top"])
        right = int(match["right"])
        bottom = int(match["bottom"])
    except (KeyError, TypeError, ValueError) as exc:
        raise UnsafeClickPointError(
            f"OCR match lacks a usable bounding box (need left/top/right/"
            f"bottom): {match!r}"
        ) from exc
    if right <= left or bottom <= top:
        raise UnsafeClickPointError(
            f"degenerate OCR match box {left},{top}–{right},{bottom}: "
            "no interior click point exists"
        )
    box_left, box_top, box_right, box_bottom = left, top, right, bottom
    if container is not None:
        c_left: Optional[int] = None
        c_top: Optional[int] = None
        c_right: Optional[int] = None
        c_bottom: Optional[int] = None
        try:
            c_left = int(container["left"])
            c_top = int(container["top"])
            if "right" in container and "bottom" in container:
                c_right = int(container["right"])
                c_bottom = int(container["bottom"])
            else:
                c_right = c_left + int(container["width"])
                c_bottom = c_top + int(container["height"])
        except (KeyError, TypeError, ValueError):
            c_left = c_top = c_right = c_bottom = None
        if (
            c_left is not None
            and c_top is not None
            and c_right is not None
            and c_bottom is not None
            and c_left <= left
            and c_top <= top
            and c_right >= right
            and c_bottom >= bottom
            and (c_right - c_left) >= (right - left)
            and (c_bottom - c_top) >= (bottom - top)
        ):
            box_left, box_top, box_right, box_bottom = c_left, c_top, c_right, c_bottom

    width = box_right - box_left
    height = box_bottom - box_top
    if width < min_extent or height < min_extent:
        raise UnsafeClickPointError(
            f"effective click box {box_left},{box_top}–{box_right},{box_bottom} "
            f"({width}x{height}) is below the {min_extent}px minimum extent — "
            "refusing to click an edge/padding pixel of a rounded control"
        )

    k = max(1, min(int(inset), (width - 1) // 2, (height - 1) // 2))
    x = (box_left + box_right) // 2
    y = (box_top + box_bottom) // 2
    if offset is not None and isinstance(offset, dict):
        x += int(offset.get("x", 0))
        y += int(offset.get("y", 0))
    x = max(box_left + k, min(box_right - k, x))
    y = max(box_top + k, min(box_bottom - k, y))

    if frame_size is not None:
        f_w, f_h = int(frame_size[0]), int(frame_size[1])
        if not (0 <= x < f_w and 0 <= y < f_h):
            raise UnsafeClickPointError(
                f"click point ({x}, {y}) falls outside the {f_w}x{f_h} frame"
            )
    return int(x), int(y)


def find_text(
    target: str,
    screenshot=None,
    confidence: float = 0.5,
    region: Optional[Dict[str, int]] = None,
    index: int = 0,
    case_sensitive: bool = False,
    require_unique: bool = False,
) -> Optional[Dict[str, Any]]:
    """Find on-screen text and return its bounding box.

    Args:
        target: The text to search for (substring match).
        screenshot: Optional pre-captured image. If None, captures the screen.
        confidence: Minimum OCR confidence (0.0–1.0).
        region: Optional crop region {left, top, width, height}. When given,
            OCR is run only on that crop and returned coordinates are screen
            absolute.
        index: Which match to return if multiple lines match (0 = best).
        case_sensitive: Whether text matching is case-sensitive.
        require_unique: Refuse if more than one box matches inside the region/frame.

    Returns:
        Match dict with left/top/right/bottom/width/height/center_x/
        center_y/confidence/text, or None if not found.
    """
    import numpy as np

    if screenshot is None:
        from . import _capture_screen
        screenshot = _capture_screen()

    arr = _rgb_array(screenshot)

    target_cmp = target if case_sensitive else target.lower()

    engine = _load_engine()
    result, _ = engine(arr)
    if not result:
        return None

    match = _match_text_to_boxes(
        result,
        target,
        min_confidence=confidence,
        case_sensitive=case_sensitive,
        index=index,
        require_unique=require_unique and region is None,
    )
    if match is None:
        return None

    if region:
        r_left = region.get("left", 0)
        r_top = region.get("top", 0)
        r_width = region.get("width", arr.shape[1] - r_left)
        r_height = region.get("height", arr.shape[0] - r_top)
        r_right = r_left + r_width
        r_bottom = r_top + r_height

        # Re-collect all matches and keep only those whose center falls inside
        # the requested region. This is more robust than cropping small regions
        # before OCR, which can strip the context RapidOCR needs.
        all_matches = []
        for item in result:
            if not item or len(item) < 3:
                continue
            box, text, conf = item[0], _sanitize_ocr_text(item[1]), float(item[2])
            if conf < confidence:
                continue
            text_cmp = text if case_sensitive else text.lower()
            if target_cmp not in text_cmp:
                continue
            xs = [p[0] for p in box]
            ys = [p[1] for p in box]
            left = int(min(xs))
            top = int(min(ys))
            right = int(max(xs))
            bottom = int(max(ys))
            cx = (left + right) // 2
            cy = (top + bottom) // 2
            if r_left <= cx < r_right and r_top <= cy < r_bottom:
                all_matches.append({
                    "left": left,
                    "top": top,
                    "right": right,
                    "bottom": bottom,
                    "width": right - left,
                    "height": bottom - top,
                    "center_x": cx,
                    "center_y": cy,
                    "confidence": conf,
                    "text": text,
                })

        if not all_matches:
            return None
        if require_unique and len(all_matches) != 1:
            raise AmbiguousOcrTextError(
                f"OCR text is ambiguous: {target!r} matched "
                f"{len(all_matches)} boxes in the requested region"
            )
        all_matches.sort(key=lambda m: m["confidence"], reverse=True)
        idx = min(index, len(all_matches) - 1)
        return all_matches[idx]

    return match


def list_text(
    screenshot=None,
    min_confidence: float = 0.5,
    regions: Optional[List[Dict[str, int]]] = None,
    timing: Optional[Dict[str, Any]] = None,
    frame_digest: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all detected text lines with bounding boxes.

    If ``regions`` is provided (a list of dicts with x/left, y/top, width, height),
    OCR is performed only on those sub-rectangles of the screenshot, and box
    coordinates are mapped back to the full frame space.

    ``frame_digest`` may carry a precomputed SHA-256 hex of the RAW array
    bytes (the ``hash_frame`` contract basis). When given it replaces the
    internal digest computation, so a caller that already hashed the frame
    pays for it once.
    """
    import numpy as np

    timing_on = timing is not None
    total_started = time.monotonic() if timing_on else 0.0
    prep_ms = 0.0
    engine_ms = 0.0
    postprocess_ms = 0.0
    engine_calls = 0
    cache_hit = False

    def elapsed_ms(started: float) -> float:
        if not timing_on:
            return 0.0
        return (time.monotonic() - started) * 1000.0

    def publish_timing() -> None:
        if timing is None:
            return
        timing.update(
            {
                "prep_ms": round(prep_ms, 1),
                # RapidOCR exposes detection/classification/recognition as one
                # engine call. Do not invent narrower NMS or recognition-only
                # buckets that the dependency cannot measure independently.
                "engine_ms": round(engine_ms, 1),
                "postprocess_ms": round(postprocess_ms, 1),
                "total_ms": round(elapsed_ms(total_started), 1),
                "engine_calls": engine_calls,
                "cache_hit": cache_hit,
            }
        )

    prep_started = time.monotonic() if timing_on else 0.0

    if screenshot is None:
        from . import _capture_screen
        screenshot = _capture_screen()

    # Cache identity binds the RAW array bytes (the hash_frame contract
    # basis): a cache hit must not pay the BGR->RGB conversion of the
    # full frame, so the conversion happens only on the miss path.
    raw = np.asarray(screenshot)
    h_orig, w_orig = raw.shape[:2]

    # Validate regions list if provided
    valid_regions = []
    if regions:
        for r in regions:
            x = max(0, int(r.get("x", r.get("left", 0))))
            y = max(0, int(r.get("y", r.get("top", 0))))
            w = int(r.get("width", r.get("right", w_orig) - x))
            h = int(r.get("height", r.get("bottom", h_orig) - y))
            w = min(w, w_orig - x)
            h = min(h, h_orig - y)
            if w > 20 and h > 20:
                valid_regions.append({"x": x, "y": y, "width": w, "height": h})

    # Load before the lookup so the in-memory key is bound to the engine that
    # will interpret the pixels. Engine construction is already singleton and
    # lazy; cache hits therefore do not rebuild it.
    engine = _load_engine()
    if (
        isinstance(frame_digest, str)
        and len(frame_digest) == 64
        and frame_digest == frame_digest.lower()
        and all(c in "0123456789abcdef" for c in frame_digest)
    ):
        frame_hash = frame_digest
    else:
        frame_hash = hashlib.sha256(raw.tobytes(order="C")).hexdigest()
    regions_key = (
        tuple((r["x"], r["y"], r["width"], r["height"]) for r in valid_regions)
        if valid_regions
        else None
    )
    cache_key = (
        frame_hash,
        tuple(int(part) for part in raw.shape),
        raw.dtype.str,
        (type(engine).__module__, type(engine).__qualname__, id(engine)),
        round(float(min_confidence), 4),
        regions_key,
        _ocr_max_side(),
        _ocr_thread_cap(),
    )

    with _OCR_CACHE_LOCK:
        if cache_key in _OCR_FRAME_CACHE:
            _OCR_FRAME_CACHE.move_to_end(cache_key)
            prep_ms += elapsed_ms(prep_started)
            post_started = time.monotonic() if timing_on else 0.0
            # Cached masters are never handed out; the copy below is a
            # per-line shallow copy — cached lines are flat scalar dicts.
            cached = [dict(line) for line in _OCR_FRAME_CACHE[cache_key]]
            postprocess_ms += elapsed_ms(post_started)
            cache_hit = True
            publish_timing()
            return cached

    prep_ms += elapsed_ms(prep_started)

    # Miss path: convert to RGB for the engine.
    arr = _rgb_array(raw)

    # Region-cropped OCR path
    if valid_regions:
        out = []
        for reg in valid_regions:
            prep_started = time.monotonic() if timing_on else 0.0
            rx, ry, rw, rh = reg["x"], reg["y"], reg["width"], reg["height"]
            crop_arr = arr[ry : ry + rh, rx : rx + rw]

            _side_scale = 1.0
            _cap = _ocr_max_side()
            if _cap > 0:
                _m = max(rh, rw)
                if _m > _cap:
                    _side_scale = _m / _cap
                    import cv2
                    crop_arr = cv2.resize(
                        crop_arr,
                        (int(rw / _side_scale), int(rh / _side_scale)),
                        interpolation=cv2.INTER_AREA,
                    )

            prep_ms += elapsed_ms(prep_started)
            engine_started = time.monotonic() if timing_on else 0.0
            result, _ = engine(crop_arr)
            engine_ms += elapsed_ms(engine_started)
            engine_calls += 1
            if not result:
                continue

            post_started = time.monotonic() if timing_on else 0.0
            for item in result:
                if not item or len(item) < 3:
                    continue
                box, text, conf = item[0], _sanitize_ocr_text(item[1]), float(item[2])
                if conf < min_confidence:
                    continue
                xs = [p[0] for p in box]
                ys = [p[1] for p in box]
                left = int(min(xs) * _side_scale) + rx
                top = int(min(ys) * _side_scale) + ry
                right = int(max(xs) * _side_scale) + rx
                bottom = int(max(ys) * _side_scale) + ry
                out.append({
                    "left": left,
                    "top": top,
                    "right": right,
                    "bottom": bottom,
                    "width": right - left,
                    "height": bottom - top,
                    "center_x": (left + right) // 2,
                    "center_y": (top + bottom) // 2,
                    "confidence": conf,
                    "text": text,
                })
            postprocess_ms += elapsed_ms(post_started)
        post_started = time.monotonic() if timing_on else 0.0
        with _OCR_CACHE_LOCK:
            _OCR_FRAME_CACHE[cache_key] = copy.deepcopy(out)
            while len(_OCR_FRAME_CACHE) > _OCR_CACHE_MAX_ENTRIES:
                _OCR_FRAME_CACHE.popitem(last=False)
        postprocess_ms += elapsed_ms(post_started)
        publish_timing()
        return out

    # Full-frame fallback path
    _side_scale = 1.0
    prep_started = time.monotonic() if timing_on else 0.0
    _cap = _ocr_max_side()
    if _cap > 0:
        _h, _w = arr.shape[:2]
        _m = max(_h, _w)
        if _m > _cap:
            _side_scale = _m / _cap
            import cv2
            arr = cv2.resize(
                arr, (int(_w / _side_scale), int(_h / _side_scale)),
                interpolation=cv2.INTER_AREA,
            )
    prep_ms += elapsed_ms(prep_started)
    engine_started = time.monotonic() if timing_on else 0.0
    result, _ = engine(arr)
    engine_ms += elapsed_ms(engine_started)
    engine_calls += 1
    if not result:
        post_started = time.monotonic() if timing_on else 0.0
        with _OCR_CACHE_LOCK:
            _OCR_FRAME_CACHE[cache_key] = []
            while len(_OCR_FRAME_CACHE) > _OCR_CACHE_MAX_ENTRIES:
                _OCR_FRAME_CACHE.popitem(last=False)
        postprocess_ms += elapsed_ms(post_started)
        publish_timing()
        return []

    post_started = time.monotonic() if timing_on else 0.0
    out = []
    for item in result:
        if not item or len(item) < 3:
            continue
        box, text, conf = item[0], _sanitize_ocr_text(item[1]), float(item[2])
        if conf < min_confidence:
            continue
        xs = [p[0] for p in box]
        ys = [p[1] for p in box]
        left = int(min(xs) * _side_scale)
        top = int(min(ys) * _side_scale)
        right = int(max(xs) * _side_scale)
        bottom = int(max(ys) * _side_scale)
        out.append({
            "left": left,
            "top": top,
            "right": right,
            "bottom": bottom,
            "width": right - left,
            "height": bottom - top,
            "center_x": (left + right) // 2,
            "center_y": (top + bottom) // 2,
            "confidence": conf,
            "text": text,
        })
    with _OCR_CACHE_LOCK:
        _OCR_FRAME_CACHE[cache_key] = copy.deepcopy(out)
        while len(_OCR_FRAME_CACHE) > _OCR_CACHE_MAX_ENTRIES:
            _OCR_FRAME_CACHE.popitem(last=False)
    postprocess_ms += elapsed_ms(post_started)
    publish_timing()
    return out
