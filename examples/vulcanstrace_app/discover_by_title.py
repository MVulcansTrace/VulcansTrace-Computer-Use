"""Discover VulcansTrace app window by title using the vtcu Windows backend.

Run this on Windows (requires uiautomation + pythoncom).

Usage:
    python examples/vulcanstrace_app/discover_by_title.py

Output:
    examples/vulcanstrace_app/vt_discover.json
"""
import sys
import json
from pathlib import Path

# Add repo root to path so src.discover.win is importable
REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import uiautomation as uia
import pythoncom
pythoncom.CoInitialize()

from src.discover.win import discover_tree_win

if __name__ == "__main__":
    result = discover_tree_win(title_re="VulcansTrace")
    out = Path(__file__).with_name("vt_discover.json")
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(f"OK: {result['control_count']} controls -> {out}")
