"""Deterministic mission gate-report HTML rendering."""

from __future__ import annotations

from html import escape
from typing import Any, Mapping

from .privacy_gate import _HARD_ZERO_NAMES


def _render_html_bytes(gate: Mapping[str, Any]) -> bytes:
    lanes = {"wslg": [], "federation": [], "windows": []}
    for row in gate.get("timeline", []):
        if isinstance(row, Mapping) and row.get("lane") in lanes:
            lanes[str(row["lane"])].append(row)
    components = gate.get("component_outcomes")
    components = components if isinstance(components, Mapping) else {}
    hard_zeros = gate.get("hard_zeros")
    hard_zeros = hard_zeros if isinstance(hard_zeros, Mapping) else {}
    transitions = gate.get("transitions")
    transitions = transitions if isinstance(transitions, list) else []
    verdict = str(gate.get("mission_outcome") or "unknown")
    passed = gate.get("passed") is True

    def lane_cards(name: str) -> str:
        cards: list[str] = []
        for row in lanes[name]:
            outcome = escape(str(row.get("outcome") or "unknown"))
            digest = str(row.get("request_sha256") or "")[:12]
            cards.append(
                '<article class="step">'
                f'<div class="step-head"><strong>{escape(str(row.get("step_id") or ""))}</strong>'
                f'<span class="outcome {outcome}">{outcome}</span></div>'
                f"<div><code>{escape(str(row.get('command') or ''))}</code> · request {escape(digest)}</div>"
                f'<div class="meta">{escape(str(row.get("phase") or ""))} #{escape(str(row.get("index")))}'
                f" · {'mutation' if row.get('mutation') else 'read-only'}"
                f" · {'dispatched' if row.get('dispatched') else 'not dispatched'}"
                f" · postcondition {escape(str(row.get('expectation_met')))}"
                f"{' · reconciled' if row.get('reconciled') else ''}</div></article>"
            )
        return "".join(cards) or '<p class="empty">No retained step receipt.</p>'

    transition_rows = "".join(
        "<tr>"
        f"<td>{escape(str(row.get('sequence')))}</td>"
        f"<td>{escape(str(row.get('reason') or ''))}</td>"
        f"<td>{escape(str(row.get('active_platform') or 'none'))}</td>"
        f"<td>{escape(str(row.get('wslg_session_generation') or ''))}</td>"
        f"<td>{escape(str(row.get('windows_session_generation') or ''))}</td>"
        f"<td>{escape(str(row.get('wslg_watcher_generation') or ''))} / {escape(str(row.get('windows_watcher_generation') or ''))}</td>"
        "</tr>"
        for row in transitions
        if isinstance(row, Mapping)
    )
    component_cards = "".join(
        f'<div class="metric"><span>{escape(name)}</span><strong>{escape(str(components.get(name, "unknown")))}</strong></div>'
        for name in ("task", "recovery", "cleanup", "evidence", "privacy")
    )
    zero_rows = "".join(
        f"<tr><td><code>{escape(name)}</code></td><td>{escape(str(hard_zeros.get(name, 'missing')))}</td></tr>"
        for name in _HARD_ZERO_NAMES
    )
    status_class = "pass" if passed else "fail"
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulcansTrace mission proof</title>
<style>
:root{{--bg:#0b1020;--panel:#141b2f;--line:#2a3656;--text:#edf2ff;--muted:#9daccc;--pass:#54d6a1;--fail:#ff7b8b;--accent:#84a9ff}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}}main{{max-width:1440px;margin:auto;padding:32px}}h1,h2,h3,p{{margin-top:0}}.hero,.panel,.lane{{background:var(--panel);border:1px solid var(--line);border-radius:12px}}.hero{{padding:24px;margin-bottom:18px;display:flex;justify-content:space-between;gap:24px;align-items:center}}.verdict{{font-size:20px;font-weight:800;padding:9px 14px;border-radius:999px}}.verdict.pass{{color:#04150f;background:var(--pass)}}.verdict.fail{{color:#21050a;background:var(--fail)}}.metrics{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:18px 0}}.metric{{padding:12px;background:var(--panel);border:1px solid var(--line);border-radius:10px}}.metric span{{display:block;color:var(--muted);text-transform:uppercase;font-size:11px}}.metric strong{{font-size:16px}}.lanes{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}}.lane{{padding:14px;min-width:0}}.lane h2{{font-size:16px;color:var(--accent)}}.step{{padding:12px;margin-top:10px;border-left:3px solid var(--accent);background:#0f1628;border-radius:7px}}.step-head{{display:flex;justify-content:space-between;gap:8px}}.outcome{{font-size:11px;text-transform:uppercase}}.outcome.verified{{color:var(--pass)}}.meta,.empty{{color:var(--muted);font-size:12px}}.panel{{padding:18px;margin-top:18px;overflow:auto}}table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:8px;border-bottom:1px solid var(--line)}}th{{color:var(--muted)}}code{{color:#b9cbff}}@media(max-width:900px){{.lanes,.metrics{{grid-template-columns:1fr}}.hero{{align-items:flex-start;flex-direction:column}}}}
</style>
</head>
<body data-mission-verdict="{escape(verdict)}" data-proof-passed="{str(passed).lower()}">
<main>
<section class="hero"><div><h1>Cross-OS mission proof</h1><p>Raw-derived WSLg, federation, and Windows execution timeline.</p><code>{escape(str(gate.get("manifest_sha256") or ""))}</code></div><div class="verdict {status_class}">{escape(verdict.upper())}</div></section>
<section class="metrics">{component_cards}</section>
<section class="lanes"><div class="lane"><h2>WSLg lane</h2>{lane_cards("wslg")}</div><div class="lane"><h2>Federation lane</h2>{lane_cards("federation")}</div><div class="lane"><h2>Windows lane</h2>{lane_cards("windows")}</div></section>
<section class="panel"><h2>Authority and recovery transitions</h2><table><thead><tr><th>Seq</th><th>Boundary</th><th>Active</th><th>WSLg session</th><th>Windows session</th><th>Watcher generations</th></tr></thead><tbody>{transition_rows}</tbody></table></section>
<section class="panel"><h2>Hard-zero contract</h2><table><thead><tr><th>Counter</th><th>Derived total</th></tr></thead><tbody>{zero_rows}</tbody></table></section>
</main>
</body>
</html>
"""
    return html.encode("utf-8")
