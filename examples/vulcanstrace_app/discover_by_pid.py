"""Auto-discover VulcansTrace by polling for its process, then discover via PID.

Run this on Windows (requires uiautomation + pythoncom).

Usage:
    python examples/vulcanstrace_app/discover_by_pid.py

Output:
    examples/vulcanstrace_app/vt_discover.json
"""
import sys
import os
import json
import time
import subprocess
from pathlib import Path

# COM init before any UIA import
sys.coinit_flags = 2  # COINIT_APARTMENTTHREADED

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
os.chdir(REPO)

from src.discover.win import discover_tree_win

PROCESS_NAME = "VulcansTrace.Linux.Avalonia.exe"
MAX_ATTEMPTS = 60
POLL_INTERVAL = 0.5


def find_pid() -> int | None:
    r = subprocess.run(
        ["tasklist", "/FI", f"IMAGENAME eq {PROCESS_NAME}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True,
    )
    lines = [l for l in r.stdout.strip().split("\n") if "VulcansTrace" in l]
    if lines:
        parts = lines[0].split(",")
        return int(parts[1].strip('"'))
    return None


if __name__ == "__main__":
    out = Path(__file__).with_name("vt_discover.json")

    for attempt in range(MAX_ATTEMPTS):
        pid = find_pid()
        if pid:
            print(f"Attempt {attempt}: pid={pid}, discovering...")
            try:
                result = discover_tree_win(pid=pid)
                with open(out, "w") as f:
                    json.dump(result, f, indent=2)
                print(f"OK: bbox={result['window']['bbox']} controls={result['control_count']}")
                sys.exit(0)
            except Exception as e:
                print(f"FAIL (pid): {e}")
                # Fallback to title search
                try:
                    print("Retrying with title search...")
                    result = discover_tree_win(title="VulcansTrace")
                    with open(out, "w") as f:
                        json.dump(result, f, indent=2)
                    print(f"OK (title): bbox={result['window']['bbox']} controls={result['control_count']}")
                    sys.exit(0)
                except Exception as e2:
                    print(f"TITLE FAIL: {e2}")
                    sys.exit(1)
        time.sleep(POLL_INTERVAL)

    print(f"TIMEOUT: no {PROCESS_NAME} process seen after {MAX_ATTEMPTS * POLL_INTERVAL}s")
    sys.exit(1)
