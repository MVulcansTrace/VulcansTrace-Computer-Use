"""Frozen visual failure corpus + benchmark harness.

Hermetic benchmark for visual region-proposal providers.
No display, no D-Bus, no network: the runner scores providers against a
versioned on-disk corpus of frames with ground-truth actionable regions.

Layout:
  corpus/<case_id>/frame.png    the captured frame
  corpus/<case_id>/labels.json  ground truth (vt.visual_benchmark.labels/1)
  corpus/<case_id>/meta.json    provenance (vt.visual_benchmark.meta/1)

"""

VISUAL_BENCHMARK_VERSION = 1
# Corpus v2: adds the tagged ``fallback_population`` synthetic
# sub-population (10 cases) — the non-vacuous measurement set for the
# replacement performance gate.
# v1's 24 cases are byte-unchanged.
CORPUS_VERSION = 2

LABELS_SCHEMA = "vt.visual_benchmark.labels/1"
META_SCHEMA = "vt.visual_benchmark.meta/1"
REPORT_SCHEMA = "vt.visual_benchmark.report/1"

# The eleven categories. Every category must be covered by
# at least two corpus cases; enforced by the integrity
# test.
CATEGORIES = (
    "icon_only",
    "canvas",
    "missing_peers",
    "low_contrast",
    "theme",
    "scaled_resized",
    "occlusion",
    "animation",
    "repeated_similar",
    "virtualized",
    "stale",
)

MIN_CASES_PER_CATEGORY = 2
