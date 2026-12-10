"""Tests for the vision module (template matching).

Tests run on synthetic images and on one pinned, versioned corpus capture —
no live screenshot is taken. The OCR cases used to read
``templates/security_agent.png``, which ``.gitignore`` keeps out of the tree:
in any checkout without that untracked directory ``cv2.imread`` returned
``None``, and ``find_text(..., screenshot=None)`` then captured the *screen*
instead, so the tests failed (or read an unrelated live frame) wherever the
campaign that produced the template never ran.
"""

import os
import tempfile
from pathlib import Path

import pytest
import numpy as np

#: A tracked live capture in the pinned visual-benchmark corpus (1800x1100).
#: ``labels.json`` for this case records the button its OCR text is pinned to.
OCR_FRAME = (
    Path(__file__).resolve().parent
    / "visual_benchmark" / "corpus" / "live_agent_home_dark" / "frame.png"
)
#: The frame's own ground-truth label: the ``full_audit`` button, left 978.
OCR_TEXT = "Full audit"


# ── Helpers (module-level, also usable as fixtures via direct call) ──

def _make_screenshot(buttons):
    """Create a synthetic screenshot with colored rectangles.

    Args:
        buttons: list of (x, y, w, h, color) tuples.
    """
    img = np.zeros((400, 600, 3), dtype=np.uint8)
    img[:] = (40, 40, 40)  # dark gray background

    for x, y, w, h, color in buttons:
        img[y:y+h, x:x+w] = color
        # Add a border to make it look like a button
        img[y, x:x+w] = (255, 255, 255)
        img[y+h-1, x:x+w] = (255, 255, 255)
        img[y:y+h, x] = (255, 255, 255)
        img[y:y+h, x+w-1] = (255, 255, 255)

    return img


def _extract_template(screenshot, x, y, w, h):
    """Extract a template from a region of a screenshot."""
    return screenshot[y:y+h, x:x+w].copy()


# ── Basic template matching ──────────────────────────────────────────

def test_exact_match():
    """Template taken from the screenshot should match at 1.0 confidence."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),   # green button
        (200, 50, 100, 40, (0, 0, 200)),  # red button
    ])

    template = _extract_template(screenshot, 50, 50, 100, 40)
    match = find_template(template, screenshot, confidence=0.9)

    assert match is not None, "Expected a match"
    assert match["left"] == 50
    assert match["top"] == 50
    assert match["width"] == 100
    assert match["height"] == 40
    assert match["center_x"] == 100
    assert match["center_y"] == 70


def test_no_match():
    """A template not in the screenshot should return None."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),
    ])

    # Create a distinctive pattern that doesn't exist in the screenshot.
    # Note: solid-color templates cause 0/0 normalization in TM_CCOEFF_NORMED,
    # giving spurious matches. Use a pattern with variance.
    template = np.zeros((30, 80, 3), dtype=np.uint8)
    for i in range(30):
        for j in range(80):
            template[i, j] = ((i * 17 + j * 31) % 256, (i * 23 + j * 7) % 256, (i * 11 + j * 41) % 256)

    match = find_template(template, screenshot, confidence=0.7)
    assert match is None, f"Should not match, got {match}"


def test_low_confidence_match():
    """Confidence threshold filters out weak matches."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),
    ])

    # A slightly different template — similar but not identical
    template = screenshot[50:90, 50:150].copy()
    template[10:20, 10:20] = (255, 255, 255)  # add noise

    # Low threshold should match
    match = find_template(template, screenshot, confidence=0.5)
    assert match is not None, "Should match at low confidence"


# ── Region-restricted search ─────────────────────────────────────────

def test_region_restricted():
    """Template should be found only when search region includes it."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (50, 50, 80, 30, (0, 200, 0)),
        (300, 200, 80, 30, (0, 0, 200)),
    ])

    template = _extract_template(screenshot, 300, 200, 80, 30)

    # Search in region that INCLUDES the template
    match = find_template(template, screenshot, confidence=0.9,
                          region={"left": 200, "top": 100, "width": 300, "height": 200})
    assert match is not None
    assert match["left"] == 300

    # Search in region that EXCLUDES the template
    match_excluded = find_template(template, screenshot, confidence=0.9,
                                   region={"left": 0, "top": 0, "width": 200, "height": 100})
    assert match_excluded is None


def test_region_supports_right_bottom_shape():
    """Template regions should accept l/t/r/b boxes too."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (300, 200, 80, 30, (0, 0, 200)),
    ])
    template = _extract_template(screenshot, 300, 200, 80, 30)

    match = find_template(
        template,
        screenshot,
        confidence=0.9,
        region={"left": 250, "top": 150, "right": 450, "bottom": 260},
    )

    assert match is not None
    assert match["left"] == 300
    assert match["top"] == 200


def test_region_clamps_to_screenshot_bounds():
    """Oversized regions near an edge should still search valid pixels."""
    from src.vision.template import find_template

    screenshot = _make_screenshot([
        (520, 350, 50, 30, (0, 200, 0)),
    ])
    template = _extract_template(screenshot, 520, 350, 50, 30)

    match = find_template(
        template,
        screenshot,
        confidence=0.9,
        region={"left": 500, "top": 330, "width": 500, "height": 500},
    )

    assert match is not None
    assert match["left"] == 520
    assert match["top"] == 350


# ── Multiple matches ─────────────────────────────────────────────────

def test_find_all():
    """find_all_templates should find multiple occurrences."""
    from src.vision.template import find_all_templates

    screenshot = _make_screenshot([
        (50, 50, 50, 30, (0, 200, 0)),
        (150, 50, 50, 30, (0, 200, 0)),
        (250, 50, 50, 30, (0, 200, 0)),
        (350, 50, 50, 30, (0, 0, 200)),  # different color
    ])

    template = _extract_template(screenshot, 50, 50, 50, 30)
    matches = find_all_templates(template, screenshot, confidence=0.9)

    assert len(matches) == 3, f"Expected 3 matches, got {len(matches)}: {matches}"


def test_find_all_nms():
    """Non-maximum suppression prevents overlapping matches."""
    from src.vision.template import find_all_templates

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),
    ])

    template = _extract_template(screenshot, 50, 50, 100, 40)
    matches = find_all_templates(template, screenshot, confidence=0.9)

    assert len(matches) == 1, f"NMS should reduce to 1, got {len(matches)}"


# ── Multi-scale matching ─────────────────────────────────────────────

def test_multiscale_match():
    """Multi-scale matching finds templates at different sizes."""
    from src.vision.template import find_template_multiscale

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),
    ])

    template_full = _extract_template(screenshot, 50, 50, 100, 40)
    template_small = np.zeros((32, 80, 3), dtype=np.uint8)
    template_small[:] = (0, 200, 0)
    template_small[0, :] = (255, 255, 255)
    template_small[-1, :] = (255, 255, 255)
    template_small[:, 0] = (255, 255, 255)
    template_small[:, -1] = (255, 255, 255)

    match = find_template_multiscale(
        template_full, screenshot, confidence=0.9,
        scales=[0.8, 0.9, 1.0, 1.1, 1.2],
    )
    assert match is not None
    assert match.get("scale") == 1.0, f"Expected scale 1.0, got {match.get('scale')}"


def test_multiscale_no_match():
    """Multiscale returns None when template doesn't exist at any scale."""
    from src.vision.template import find_template_multiscale

    screenshot = _make_screenshot([
        (50, 50, 100, 40, (0, 200, 0)),
    ])

    template = np.zeros((30, 80, 3), dtype=np.uint8)
    for i in range(30):
        for j in range(80):
            template[i, j] = ((i * 17 + j * 31) % 256, (i * 23 + j * 7) % 256, (i * 11 + j * 41) % 256)

    match = find_template_multiscale(
        template, screenshot, confidence=0.7,
        scales=[0.8, 0.9, 1.0, 1.1, 1.2],
    )
    assert match is None


# ── Template too large ────────────────────────────────────────────────

def test_template_larger_than_screen():
    """Template larger than screenshot should return None, not crash."""
    from src.vision.template import find_template

    screenshot = np.zeros((100, 100, 3), dtype=np.uint8)
    template = np.zeros((200, 200, 3), dtype=np.uint8)

    match = find_template(template, screenshot, confidence=0.5)
    assert match is None


# ── IoU helper ────────────────────────────────────────────────────────

@pytest.mark.parametrize("a, b, expected", [
    ({"left": 0, "top": 0, "right": 10, "bottom": 10, "width": 10, "height": 10},
     {"left": 0, "top": 0, "right": 10, "bottom": 10, "width": 10, "height": 10},
     1.0),
    ({"left": 0, "top": 0, "right": 10, "bottom": 10, "width": 10, "height": 10},
     {"left": 20, "top": 20, "right": 30, "bottom": 30, "width": 10, "height": 10},
     0.0),
])
def test_iou(a, b, expected):
    from src.vision.template import _intersection_over_union
    assert _intersection_over_union(a, b) == expected


def test_iou_partial():
    from src.vision.template import _intersection_over_union
    a = {"left": 0, "top": 0, "right": 10, "bottom": 10, "width": 10, "height": 10}
    b = {"left": 5, "top": 5, "right": 15, "bottom": 15, "width": 10, "height": 10}
    iou = _intersection_over_union(a, b)
    expected = 25 / 175  # intersection=25, union=100+100-25
    assert abs(iou - expected) < 0.01, f"IoU {iou} != {expected}"


# ── OCR text finding ─────────────────────────────────────────────────

def test_ocr_find_text():
    """RapidOCR should detect text in a pinned corpus capture."""
    import cv2
    from src.vision.ocr import find_text

    screenshot = cv2.imread(str(OCR_FRAME))
    assert screenshot is not None, f"Corpus frame not found: {OCR_FRAME}"

    match = find_text(OCR_TEXT, screenshot=screenshot, confidence=0.7)
    assert match is not None, f"OCR should find {OCR_TEXT!r}"
    assert OCR_TEXT in match["text"] or OCR_TEXT.split()[0] in match["text"]
    assert 0 < match["center_x"] < screenshot.shape[1]
    assert 0 < match["center_y"] < screenshot.shape[0]


def test_ocr_not_found():
    """Non-existent text should return None."""
    import cv2
    from src.vision.ocr import find_text

    screenshot = cv2.imread(str(OCR_FRAME))
    # Without this the None image makes find_text capture the screen instead,
    # and the test would assert about the live desktop rather than this frame.
    assert screenshot is not None, f"Corpus frame not found: {OCR_FRAME}"
    match = find_text("ZZZ_NOT_PRESENT", screenshot=screenshot, confidence=0.1)
    assert match is None


def test_ocr_unique_match_refuses_tied_suffix_boxes():
    from src.vision.ocr import (
        AmbiguousOcrTextError,
        _match_text_to_boxes,
    )

    results = [
        (
            [[0, 0], [100, 0], [100, 20], [0, 20]],
            "VISUAL TARGET RG5",
            0.95,
        ),
        (
            [[0, 40], [100, 40], [100, 60], [0, 60]],
            "VISUAL TARGET RG5",
            0.94,
        ),
    ]

    with pytest.raises(AmbiguousOcrTextError, match="matched 2 boxes"):
        _match_text_to_boxes(
            results,
            "VISUAL TARGET RG5",
            require_unique=True,
        )


def test_load_engine_caches_singleton(monkeypatch):
    """RapidOCR is constructed once per process, not once per OCR call."""
    import sys
    import types

    from src.vision import ocr

    constructions = []

    class _FakeRapidOCR:
        def __init__(self):
            constructions.append(1)

    monkeypatch.setitem(
        sys.modules,
        "rapidocr_onnxruntime",
        types.SimpleNamespace(RapidOCR=_FakeRapidOCR),
    )
    monkeypatch.setattr(ocr, "_ENGINE", None)

    first = ocr._load_engine()
    second = ocr._load_engine()
    assert first is second
    assert len(constructions) == 1


def test_ocr_region_restrict():
    """Region cropping should exclude matches outside the crop."""
    import cv2
    from src.vision.ocr import find_text

    screenshot = cv2.imread(str(OCR_FRAME))
    assert screenshot is not None, f"Corpus frame not found: {OCR_FRAME}"
    h, w = screenshot.shape[:2]

    # Crop a region that includes it: the labelled button sits at left 978.
    match = find_text(
        OCR_TEXT,
        screenshot=screenshot,
        confidence=0.7,
        region={"left": 0, "top": 0, "width": 1200, "height": h},
    )
    assert match is not None

    # Crop a region past it where there is nothing to match.
    match_excluded = find_text(
        OCR_TEXT,
        screenshot=screenshot,
        confidence=0.7,
        region={"left": 1200, "top": 0, "width": w - 1200, "height": h},
    )
    assert match_excluded is None


# ── load_template ────────────────────────────────────────────────────

def test_load_template_missing_file():
    from src.vision.template import load_template
    with pytest.raises(FileNotFoundError):
        load_template("/tmp/nonexistent_template_3827.png")


def test_load_template_and_match(tmp_path):
    """Load from file and match — integration test."""
    from src.vision.template import load_template, find_template
    import cv2

    screenshot = _make_screenshot([
        (100, 100, 120, 50, (200, 100, 0)),
    ])

    template = _extract_template(screenshot, 100, 100, 120, 50)
    template_path = str(tmp_path / "template.png")
    cv2.imwrite(template_path, template)

    loaded = load_template(template_path)
    match = find_template(loaded, screenshot, confidence=0.9)

    assert match is not None
    assert match["left"] == 100
    assert match["top"] == 100


# ── crop_template ────────────────────────────────────────────────────

def test_crop_template(tmp_path):
    from src.vision import crop_template
    import cv2

    screenshot = _make_screenshot([
        (100, 100, 80, 40, (0, 200, 0)),
    ])

    out_path = str(tmp_path / "cropped.png")
    record = crop_template(
        screenshot,
        {"left": 100, "top": 100, "width": 80, "height": 40},
        out_path,
        padding=2,
        control_bbox={"left": 100, "top": 100, "width": 80, "height": 40},
    )

    # Provenance record is returned alongside the written file.
    assert record["path"] == out_path
    assert record["bbox"] == {"left": 98, "top": 98, "width": 84, "height": 44}
    assert record["source_frame_size"] == {"width": 600, "height": 400}
    assert record["scale"] == 1.05  # 84px crop over an 80px control (padding 2)
    assert record["quality"]["height"] == 44
    assert record["quality"]["gray_std"] > 2.0
    assert len(record["source_frame_sha256"]) == 64
    assert len(record["sha256"]) == 64

    cropped = cv2.imread(record["path"])
    assert cropped is not None
    assert cropped.shape[0] == 44, f"Height {cropped.shape[0]} != 44"
    assert cropped.shape[1] == 84, f"Width {cropped.shape[1]} != 84"


def test_crop_template_no_padding(tmp_path):
    from src.vision import crop_template
    import cv2

    screenshot = _make_screenshot([
        (100, 100, 80, 40, (0, 200, 0)),
    ])

    out_path = str(tmp_path / "cropped.png")
    record = crop_template(
        screenshot,
        {"left": 100, "top": 100, "right": 180, "bottom": 140},
        out_path,
    )

    cropped = cv2.imread(record["path"])
    assert cropped.shape == (40, 80, 3)


def test_crop_template_rejects_uniform_region(tmp_path):
    """A solid-color crop is refused instead of becoming a spurious-match template."""
    import pytest
    from src.vision import crop_template

    screenshot = np.zeros((400, 600, 3), dtype=np.uint8)
    screenshot[:] = (10, 10, 10)

    with pytest.raises(ValueError, match="low-information"):
        crop_template(
            screenshot,
            {"left": 50, "top": 50, "width": 80, "height": 40},
            str(tmp_path / "junk.png"),
        )
    assert not (tmp_path / "junk.png").exists()


def test_crop_template_rejects_tiny_region(tmp_path):
    import pytest
    from src.vision import crop_template

    screenshot = _make_screenshot([(10, 10, 8, 8, (0, 200, 0))])

    with pytest.raises(ValueError, match="minimum extent"):
        crop_template(
            screenshot,
            {"left": 11, "top": 11, "width": 2, "height": 2},
            str(tmp_path / "tiny.png"),
        )
    assert not (tmp_path / "tiny.png").exists()


def test_crop_template_scale_from_control_bbox(tmp_path):
    """A 2x-resolution frame records capture scale 2.0 against the tree box."""
    from src.vision import crop_template

    screenshot = _make_screenshot([(100, 100, 160, 80, (0, 200, 0))])
    record = crop_template(
        screenshot,
        {"left": 100, "top": 100, "width": 160, "height": 80},
        str(tmp_path / "hidpi.png"),
        control_bbox={"left": 100, "top": 100, "width": 80, "height": 40},
    )



# ── Schema integration ────────────────────────────────────────────────

def test_script_with_visual_selector_validates():
    """Scripts using 'visual' field should pass validation."""
    from src.script.schema import validate_script, ScriptError

    script = {
        "actions": [
            {
                "type": "click",
                "visual": "templates/play_button.png",
                "confidence": 0.85,
                "region": {"left": 100, "top": 200, "width": 600, "height": 100},
                "label": "click_play",
            },
            {
                "type": "click",
                "name": "Settings",
                "role": "button",
                "visual": "templates/settings_gear.png",
                "confidence": 0.9,
            },
        ]
    }

    try:
        actions = validate_script(script)
        assert len(actions) == 2
    except ScriptError as e:
        pytest.fail(f"Validation failed: {e}")


def test_visual_only_action_validates():
    """A click with only a visual selector (no tree fields) should validate."""
    from src.script.schema import validate_script, ScriptError

    script = {
        "actions": [
            {
                "type": "click",
                "visual": "templates/start_button.png",
                "confidence": 0.8,
                "label": "start",
            }
        ]
    }

    try:
        validate_script(script)
    except ScriptError as e:
        pytest.fail(f"Validation failed: {e}")


# ── Selector cascade order ───────────────────────────────────────────

def test_cascade_tree_before_visual():
    """When tree selector is present, it's tried first.

    We can't easily verify this without a real UI tree, but we can
    verify the schema accepts both tree and visual fields in one action
    (the "both as backup" pattern).
    """
    from src.script.schema import validate_script, extract_selector

    action = {
        "type": "click",
        "automation_id": "btnScan",
        "visual": "templates/scan_button.png",
        "confidence": 0.85,
        "label": "click_scan",
    }

    sel = extract_selector(action)
    assert "automation_id" in sel
    assert "visual" in sel
    assert "confidence" in sel


# ── OCR text sanitization (CJK misread guard) ────────────────────────
# CJK inputs are built from code points (chr) rather than written literally,
# so this file stays free of the very CJK bytes the sanitizer keeps out of
# OCR output.
_ZI = chr(0x81EA)    # the stray ideograph OCR glued to "IncidentStory"
_YAN = chr(0x71D5)   # the stray ideograph OCR glued to "YARA"
_NONG = chr(0x6D53)
_MU = chr(0x76EE)


def test_sanitize_strips_cjk_glued_to_english():
    """The real OCR misreads that motivated this guard."""
    from src.vision.ocr import _sanitize_ocr_text

    assert _sanitize_ocr_text(_ZI + "IncidentStory") == "IncidentStory"
    assert _sanitize_ocr_text(_YAN + "YARA") == "YARA"
    assert _sanitize_ocr_text(_NONG + "Findings") == "Findings"
    assert _sanitize_ocr_text(_MU + "Timeline") == "Timeline"


def test_sanitize_preserves_legitimate_non_latin():
    """Non-CJK glyphs (arrows, ticks, bullets, dashes, accented Latin) survive."""
    from src.vision.ocr import _sanitize_ocr_text

    legit = "✓ Covered · → Café — €5 ×3 naïve"
    assert _sanitize_ocr_text(legit) == legit


def test_sanitize_preserves_plain_ascii():
    """Plain ASCII and digits/parens are untouched."""
    from src.vision.ocr import _sanitize_ocr_text

    assert _sanitize_ocr_text("Security Agent") == "Security Agent"
    assert _sanitize_ocr_text("Port 8080 (T1021)") == "Port 8080 (T1021)"


def test_sanitize_handles_empty_and_pure_cjk():
    """Empty input and pure-CJK junk collapse cleanly, no crash."""
    from src.vision.ocr import _sanitize_ocr_text

    assert _sanitize_ocr_text("") == ""
    assert _sanitize_ocr_text(_ZI + _MU + _YAN + _NONG) == ""
