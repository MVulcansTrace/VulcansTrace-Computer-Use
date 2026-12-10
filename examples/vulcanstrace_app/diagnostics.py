"""Diagnostic script for troubleshooting UIA discovery of VulcansTrace.

Run this on Windows (requires uiautomation + pythoncom).

Usage:
    python examples/vulcanstrace_app/diagnostics.py [PID]

Args:
    PID (optional): Process ID to search for via Win32 enum.
                    Defaults to 12092 if not provided.
"""
import sys
import os
import json
import ctypes
import ctypes.wintypes as wt
from pathlib import Path

# COM must be initialized before any UIA call
sys.coinit_flags = 2  # COINIT_APARTMENTTHREADED
import pythoncom
pythoncom.CoInitialize()

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
os.chdir(REPO)

import uiautomation as uia
uia.SetGlobalSearchTimeout(3)

TARGET_PID = int(sys.argv[1]) if len(sys.argv) > 1 else 12092


if __name__ == "__main__":
    # Enumerate everything UIA sees at root
    root = uia.GetRootControl()
    children = root.GetChildren()
    print(f"Root children: {len(children)}")
    for c in children:
        print(f"  pid={c.ProcessId} name={c.Name!r} class={c.ClassName!r} type={c.ControlTypeName}")

    # Try title-based search
    print("\nSearching for VulcansTrace window...")
    for depth in (1, 2):
        try:
            wc = uia.WindowControl(SubName="VulcansTrace", searchDepth=depth)
            if wc.Exists:
                print(f"Found at depth {depth}: name={wc.Name!r} pid={wc.ProcessId}")
            else:
                print(f"Not found at depth {depth}")
        except Exception as e:
            print(f"Search error (depth={depth}): {e}")

    # Try by PID via Win32 then ControlFromHandle
    user32 = ctypes.windll.user32
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)
    hwnds = []

    def cb(hwnd, lp):
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == TARGET_PID:
            title = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, title, 256)
            hwnds.append((hwnd, title.value))
        return True

    user32.EnumWindows(WNDENUMPROC(cb), 0)
    print(f"\nWin32 hwnds for pid {TARGET_PID}: {len(hwnds)}")
    for hwnd, title in hwnds:
        print(f"  hwnd={hwnd} title={title!r}")
        try:
            c = uia.ControlFromHandle(hwnd)
            if c:
                print(f"  UIA: OK name={c.Name!r}")
            else:
                print("  UIA: None")
        except Exception as e:
            print(f"  UIA ERROR: {e}")

    input("\nPress Enter to exit...")
