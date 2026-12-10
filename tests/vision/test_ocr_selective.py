"""Unit tests for Selective Region-Cropped OCR in src/vision/ocr.py."""

import numpy as np
import cv2
import pytest

from src.vision.ocr import list_text


def _make_test_image_with_text():
    """Create a synthetic 1800x1100 image with text at specific regions."""
    img = np.zeros((1100, 1800, 3), dtype=np.uint8)
    img[:] = (40, 40, 40)

    # Draw text in Region A (x=200, y=100, w=500, h=300)
    cv2.putText(img, "Finding_A", (250, 150), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (255, 255, 255), 2)

    # Draw text in Region B (x=800, y=500, w=600, h=400)
    cv2.putText(img, "Finding_B", (850, 550), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (255, 255, 255), 2)

    return img


def test_full_frame_ocr_backward_compatibility():
    """Verify list_text(regions=None) performs standard full-frame OCR."""
    img = _make_test_image_with_text()
    results = list_text(img)
    assert len(results) >= 2
    texts = [r["text"] for r in results]
    assert any("Finding_A" in t for t in texts)
    assert any("Finding_B" in t for t in texts)


def test_selective_region_ocr_single_region():
    """Verify list_text(regions=[...]) processes only the specified sub-rectangle."""
    img = _make_test_image_with_text()
    region_a = [{"x": 200, "y": 100, "width": 500, "height": 300}]

    results = list_text(img, regions=region_a)
    assert len(results) == 1
    text_item = results[0]
    assert "Finding_A" in text_item["text"]

    # Verify coordinates are translated back to frame space (x >= 200, y >= 100)
    assert text_item["left"] >= 200
    assert text_item["top"] >= 100


def test_selective_region_ocr_multiple_regions():
    """Verify list_text with multiple regions crops each region and maps coordinates back."""
    img = _make_test_image_with_text()
    regions = [
        {"x": 200, "y": 100, "width": 500, "height": 300},
        {"x": 800, "y": 500, "width": 600, "height": 400},
    ]

    results = list_text(img, regions=regions)
    assert len(results) == 2
    texts = [r["text"] for r in results]
    assert any("Finding_A" in t for t in texts)
    assert any("Finding_B" in t for t in texts)
