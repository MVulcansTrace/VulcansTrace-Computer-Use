# VulcansTrace App Discovery Examples

These scripts demonstrate using the **vtcu** Windows discovery backend to inspect the [VulcansTrace Linux Avalonia](https://github.com/MVulcansTrace/VulcansTrace_Linux_Edition) app.

## Prerequisites

- Windows with `uiautomation` and `pythoncom` installed:
  ```bash
  pip install uiautomation pywin32
  ```
- VulcansTrace app running (either natively on Windows or via WSLg).

## Scripts

| Script | Purpose |
|--------|---------|
| `discover_by_title.py` | One-shot discovery by window title regex |
| `discover_by_pid.py` | Polls `tasklist` for the process, then discovers by PID |
| `diagnostics.py` | Verbose diagnostic output — enumerates root controls, tries title search at multiple depths, and does Win32 → UIA handle mapping |

## Output

All scripts write `vt_discover.json` (the full UI tree) to this folder.
