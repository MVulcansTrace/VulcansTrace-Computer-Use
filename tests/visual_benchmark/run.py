"""Benchmark runner — ``python -m tests.visual_benchmark.run``.

Hermetic: no display, no D-Bus, no network. Loads each corpus case, asks
every provider for proposals, scores them against the ground truth, and
writes a ``vt.visual_benchmark.report/1`` document.

Deterministic given the same corpus, provider code, and pinned dependency
versions: cases run in sorted order, proposals are sorted by (confidence,
top, left) descending confidence, and floating-point metrics come straight
from the scores. Volatile fields (created_utc, timings, rss, and the
checkout-relative corpus path) are isolated so ``strip_volatile()`` yields a
byte-stable comparison document.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import (
    CATEGORIES,
    CORPUS_VERSION,
    MIN_CASES_PER_CATEGORY,
    REPORT_SCHEMA,
    VISUAL_BENCHMARK_VERSION,
)
from .metrics import aggregate, score_case, score_case_intent
from .providers import Provider, providers_by_name
from .schema import validate_labels, validate_meta, validate_report

DEFAULT_CORPUS = Path(__file__).resolve().parent / "corpus"

#: Markers that identify the root of a checkout: the corpus lives under it.
_CHECKOUT_MARKERS = ("pytest.ini", "pyproject.toml", ".git")


def _checkout_relative(raw: Any) -> str:
    """``raw`` as a path relative to the checkout that contains it.

    ``corpus_dir`` records where *this checkout* keeps the corpus, so the
    absolute path differs between two checkouts of the same commit and a
    frozen report could only ever be compared in the one that generated it.
    The nearest ancestor carrying a checkout marker gives the same relative
    string in every checkout; a path under no checkout is left absolute.
    """
    path = Path(os.path.abspath(str(raw)))
    for candidate in (path, *path.parents):
        if any((candidate / marker).exists() for marker in _CHECKOUT_MARKERS):
            return path.relative_to(candidate).as_posix()
    return str(path)


#: Contract-mode provider ids, in precedence order.
CONTRACT_PROVIDER_IDS = ("template_registry", "ocr_lines", "contours_cv2")


def _contract_providers(case_dir: Path):
    """Build the contract provider set for one case.

    The template registry is per-case (the case's ``templates/`` dir), the
    benchmark analogue of an app-scoped registry; OCR and contours are
    case-independent.  Returns providers in registration order —
    ``collect_proposals`` applies precedence, not us.
    """
    from src.vision.providers import (
        ContoursProvider,
        OcrLinesProvider,
        TemplateRegistryProvider,
    )
    from src.vision.templates import TemplateRegistry

    registry = TemplateRegistry()
    tdir = case_dir / "templates"
    if tdir.is_dir():
        registry.load_dir(tdir)
    return [TemplateRegistryProvider(registry), OcrLinesProvider(), ContoursProvider()]

_VOLATILE_CASE_FIELDS = ("timing_ms", "peak_rss_kb")
_VOLATILE_TOP_FIELDS = ("created_utc", "environment")


def _rss_kb() -> int:
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def discover_cases(corpus_dir: Path) -> List[Path]:
    """Case dirs in sorted order, each with frame.png + labels.json + meta.json."""
    if not corpus_dir.is_dir():
        raise FileNotFoundError(f"corpus dir not found: {corpus_dir}")
    cases = []
    for meta_path in sorted(corpus_dir.glob("*/meta.json")):
        case_dir = meta_path.parent
        for required in ("frame.png", "labels.json"):
            if not (case_dir / required).is_file():
                raise FileNotFoundError(f"{case_dir.name}: missing {required}")
        cases.append(case_dir)
    if not cases:
        raise FileNotFoundError(f"no cases under {corpus_dir}")
    return cases


def load_case(case_dir: Path) -> Dict[str, Any]:
    labels = json.loads((case_dir / "labels.json").read_text(encoding="utf-8"))
    meta = json.loads((case_dir / "meta.json").read_text(encoding="utf-8"))
    validate_labels(labels, case_dir.name)
    validate_meta(meta, case_dir.name)
    if labels["case_id"] != case_dir.name or meta["case_id"] != case_dir.name:
        raise ValueError(f"{case_dir.name}: case_id mismatch between dir/labels/meta")
    frame_bytes = (case_dir / "frame.png").read_bytes()
    sha = hashlib.sha256(frame_bytes).hexdigest()
    if sha != meta["frame_sha256"]:
        raise ValueError(f"{case_dir.name}: frame.png hash does not match meta.frame_sha256")
    return {"case_id": case_dir.name, "labels": labels, "meta": meta, "frame_sha256": sha}


def check_category_coverage(metas: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {c: 0 for c in CATEGORIES}
    for meta in metas:
        counts[meta["category"]] += 1
    short = {c: n for c, n in counts.items() if n < MIN_CASES_PER_CATEGORY}
    if short:
        raise ValueError(
            f"corpus under-covers categories (need >= {MIN_CASES_PER_CATEGORY} each): {short}"
        )
    return counts


def _environment() -> Dict[str, Any]:
    env: Dict[str, Any] = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "peak_rss_kb": _rss_kb(),
    }
    try:
        import cv2

        env["cv2"] = cv2.__version__
    except ImportError:
        env["cv2"] = None
    try:
        import rapidocr_onnxruntime

        env["rapidocr_onnxruntime"] = getattr(rapidocr_onnxruntime, "__version__", "unknown")
    except ImportError:
        env["rapidocr_onnxruntime"] = None
    return env


def run_benchmark(
    corpus_dir: Path,
    providers: Sequence[Provider],
    *,
    contract: bool = False,
    progress: Optional[Any] = None,
) -> Dict[str, Any]:
    import cv2

    if contract:
        return _run_contract(corpus_dir, progress=progress)
    case_dirs = discover_cases(corpus_dir)
    cases: List[Dict[str, Any]] = []
    metas: List[Dict[str, Any]] = []
    per_provider: Dict[str, List[Dict[str, Any]]] = {p.name: [] for p in providers}

    for case_dir in case_dirs:
        case = load_case(case_dir)
        metas.append(case["meta"])
        frame = cv2.imread(str(case_dir / "frame.png"), cv2.IMREAD_COLOR)
        if frame is None:
            raise ValueError(f"{case['case_id']}: frame.png not decodable")
        provider_results: Dict[str, Any] = {}
        for provider in providers:
            t0 = time.perf_counter()
            proposals = provider.propose(frame, case_dir)
            timing_ms = (time.perf_counter() - t0) * 1000.0
            # Deterministic ranking: confidence desc, then top, then left.
            proposals = sorted(
                proposals,
                key=lambda p: (-float(p["confidence"]), p["region"]["top"], p["region"]["left"]),
            )
            # Attach provenance the contract will formalize.
            for p in proposals:
                p["provider_id"] = provider.name
                p["frame_sha256"] = case["frame_sha256"]
                p["display_generation"] = case["meta"]["display_generation"]
            score = score_case(case["labels"], proposals)
            provider_results[provider.name] = {
                "timing_ms": round(timing_ms, 3),
                "peak_rss_kb": _rss_kb(),
                "score": score,
                "proposals": proposals,
            }
            per_provider[provider.name].append(
                {"score": score, "timing_ms": timing_ms}
            )
        cases.append(
            {
                "case_id": case["case_id"],
                "category": case["meta"]["category"],
                "expectation": case["labels"]["expectation"],
                "fallback_population": bool(case["labels"].get("fallback_population")),
                "provider_results": provider_results,
            }
        )
        if progress:
            progress(case["case_id"])

    report = {
        "schema": REPORT_SCHEMA,
        "benchmark_version": VISUAL_BENCHMARK_VERSION,
        "corpus_version": CORPUS_VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "environment": _environment(),
        "corpus_dir": str(corpus_dir),
        "category_coverage": check_category_coverage(metas),
        "providers": [p.name for p in providers],
        "cases": cases,
        "aggregate": {
            name: aggregate(results) for name, results in per_provider.items()
        },
    }
    validate_report(report)
    return report


def _run_contract(corpus_dir: Path, *, progress: Optional[Any] = None) -> Dict[str, Any]:
    """Fused benchmark over the contract providers.

    Per case, the three providers run through ``collect_proposals`` (real
    precedence, dedupe, and receipts),
    and the fused set is scored under two lenses:

    * ``blind``  — top-1 of the fused order (today's implicit dispatch).
    * ``intent`` — the SOM consumption model: an agent with a goal selects
      the most specific label match; ambiguity refuses (``no_target``),
      never guesses.  The gate is ``intent.wrong_target_rate == 0``.
    """
    import cv2

    from src.vision.contracts import collect_proposals, hash_frame

    case_dirs = discover_cases(corpus_dir)
    metas: List[Dict[str, Any]] = []
    cases: List[Dict[str, Any]] = []
    blind_results: List[Dict[str, Any]] = []
    intent_results: List[Dict[str, Any]] = []

    for case_dir in case_dirs:
        case = load_case(case_dir)
        metas.append(case["meta"])
        frame = cv2.imread(str(case_dir / "frame.png"), cv2.IMREAD_COLOR)
        if frame is None:
            raise ValueError(f"{case['case_id']}: frame.png not decodable")

        providers = _contract_providers(case_dir)
        t0 = time.perf_counter()
        proposal_set = collect_proposals(
            frame,
            providers,
            frame_sha256=hash_frame(frame),
            display_generation=case["meta"]["display_generation"],
        )
        timing_ms = (time.perf_counter() - t0) * 1000.0

        fused = [p.to_dict() for p in proposal_set.proposals]
        blind = score_case(case["labels"], fused)
        intent = score_case_intent(case["labels"], fused)
        cases.append(
            {
                "case_id": case["case_id"],
                "category": case["meta"]["category"],
                "expectation": case["labels"]["expectation"],
                "fallback_population": bool(case["labels"].get("fallback_population")),
                "proposal_count": len(fused),
                "proposals": fused,
                "receipts": [r.to_dict() for r in proposal_set.provider_receipts],
                "blind": blind,
                "intent": intent,
                "timing_ms": round(timing_ms, 3),
            }
        )
        blind_results.append({"score": blind, "timing_ms": timing_ms})
        intent_results.append({"score": intent, "timing_ms": timing_ms})
        if progress:
            progress(case["case_id"])

    report = {
        "schema": REPORT_SCHEMA,
        "benchmark_version": VISUAL_BENCHMARK_VERSION,
        "corpus_version": CORPUS_VERSION,
        "mode": "contract",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "environment": _environment(),
        "corpus_dir": str(corpus_dir),
        "category_coverage": check_category_coverage(metas),
        "providers": list(CONTRACT_PROVIDER_IDS),
        "cases": cases,
        "aggregate": {
            "blind": aggregate(blind_results),
            "intent": aggregate(intent_results),
        },
        "notes": [
            "blind lens: top-1 of the fused order — today's implicit dispatch risk.",
            "intent lens: most-specific label match; ambiguity refuses (no_target).",
            "stale cases: providers are frame-local; refusal against a "
            "current-looking stale frame is the Task #5 generation gate's job. "
            "trap_proposal_count records candidates that gate must suppress.",
        ],
    }
    # Corpus v2: first-class measurement surface for the tagged
    # fallback_population — the non-vacuous set the replacement L5 gate is
    # pre-registered against. Same lenses, restricted to tagged cases.
    fallback_idx = [i for i, c in enumerate(cases) if c["fallback_population"]]
    if fallback_idx:
        report["aggregate"]["fallback_population"] = {
            "cases": len(fallback_idx),
            "blind": aggregate([blind_results[i] for i in fallback_idx]),
            "intent": aggregate([intent_results[i] for i in fallback_idx]),
        }
    validate_report(report)
    return report


def strip_volatile(report: Dict[str, Any]) -> Dict[str, Any]:
    """Drop timing/environment fields so two runs compare byte-identically."""
    import copy

    out = copy.deepcopy(report)
    for key in _VOLATILE_TOP_FIELDS:
        out.pop(key, None)
    # The corpus's location on disk is a property of the checkout, not of the
    # report: two checkouts of the same commit produce the same report and
    # different absolute paths.
    if "corpus_dir" in out:
        out["corpus_dir"] = _checkout_relative(out["corpus_dir"])
    for case in out["cases"]:
        if "provider_results" in case:
            for result in case["provider_results"].values():
                for field in _VOLATILE_CASE_FIELDS:
                    result.pop(field, None)
        else:
            # Contract-mode case shape.
            case.pop("timing_ms", None)
            for receipt in case.get("receipts", []):
                receipt.pop("latency_ms", None)
            for proposal in case.get("proposals", []):
                proposal.pop("timing_ms", None)
    for agg in out["aggregate"].values():
        agg.pop("mean_timing_ms", None)
        agg.pop("max_timing_ms", None)
        for sub in agg.values():
            # Nested sub-population slices (e.g. fallback_population) carry
            # their own lens aggregates one level down.
            if isinstance(sub, dict):
                sub.pop("mean_timing_ms", None)
                sub.pop("max_timing_ms", None)
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.visual_benchmark.run",
        description="Score visual region-proposal providers against the frozen corpus.",
    )
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--providers",
        default="ocr,template",
        help="comma-separated provider names (default: ocr,template)",
    )
    parser.add_argument(
        "--contract",
        action="store_true",
        help="fused mode over the Task #3 contract providers (template_registry, "
        "ocr_lines, contours_cv2) with blind+intent lenses",
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    providers = providers_by_name([n.strip() for n in args.providers.split(",") if n.strip()])
    progress = None if args.quiet else lambda cid: print(f"  {cid}", flush=True)
    report = run_benchmark(args.corpus, providers, contract=args.contract, progress=progress)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not args.quiet:
        for name, agg in report["aggregate"].items():
            if "completion" in agg:
                print(
                    f"{name}: completion={agg['completion']:.2f} "
                    f"wrong_target_rate={agg['wrong_target_rate']:.3f} "
                    f"precision={agg['precision_mean']:.2f} recall={agg['recall_mean']:.2f}"
                    if agg["completion"] is not None
                    else f"{name}: {agg}"
                )
                continue
            # Contract reports include nested population lenses. Print their
            # leaf aggregates without assuming every top-level value has the
            # flat provider shape.
            print(f"{name}: cases={agg.get('cases', '?')}")
            for lens_name, lens_agg in agg.items():
                if not isinstance(lens_agg, dict) or "completion" not in lens_agg:
                    continue
                completion = lens_agg.get("completion")
                if completion is None:
                    print(f"  {lens_name}: {lens_agg}")
                    continue
                print(
                    f"  {lens_name}: completion={completion:.2f} "
                    f"wrong_target_rate={lens_agg['wrong_target_rate']:.3f} "
                    f"precision={lens_agg['precision_mean']:.2f} "
                    f"recall={lens_agg['recall_mean']:.2f}"
                )
        print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
