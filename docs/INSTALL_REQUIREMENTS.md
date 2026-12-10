# Installation and requirements

VulcansTrace Computer Use runs on Linux with AT-SPI (X11 or Wayland) and on
Windows through a per-user companion package driven from WSL. See
`docs/USER_GUIDE.md` for use and `docs/DEVELOPMENT.md` for development.

## 1. Supported platforms

| Platform | How it runs | Requirements |
|---|---|---|
| Linux (X11 or Wayland) | native | AT-SPI stack, session D-Bus, X11 client libraries, Python >= 3.11 |
| WSLg | the same Linux code on its X11/XWayland profile | as Linux |
| Windows | `vulcanstrace-windows-companion` package | regular (not free-threaded) CPython 3.11, driven from WSL over interop |

`pyproject.toml` declares `requires-python = ">=3.11"`; the pinned baseline
(section 5) fixes the Linux interpreter at Python 3.14. `doctor --self-test`
refuses a non-Linux interpreter (exit 2, `guard:platform`).

## 2. Linux system packages

`ops/bootstrap.sh` installs the full set through apt by package name only;
the table lists the load-bearing subset:

| Package | Provides | Needed by |
|---|---|---|
| `python3-gi`, `python3-pyatspi` | the `gi` and `pyatspi` modules; `python3-pyatspi` pulls in `gir1.2-atspi-2.0` | accessibility worker, every AT-SPI tree/state read, the fixture app |
| `at-spi2-core` (+ `at-spi2-common`, `libatspi2.0-0t64`) | accessibility bus and registry | `route:atspi` requires worker, bus, and registry probes |
| `gir1.2-gtk-4.0` | the GTK 4 typelib | the bundled fixture app the self-test drives |
| `dbus`, `dbus-user-session` | the session D-Bus | accessibility bus, portal receipts |
| `libx11-6`, `libxext6` | `libX11.so.6`, `libXext.so.6` | loaded with ctypes: XShm capture, native X11 reads |
| `x11-utils` | `xwininfo`, `xprop` | window geometry and property reads |
| `x11-apps`, `imagemagick` | `xwd` and `convert` | the `xwd` capture fallback (both halves required) |
| `xdotool` | coordinate and window-management input | the `xdotool` input driver |
| `xclip` | clipboard delivery and restore | clipboard routes |
| `libglib2.0-bin` | `gdbus` | portal and accessibility-bus receipts |
| `python3-venv`, `python3-yaml` | `venv`/`ensurepip`; PyYAML for the system interpreter | the install procedure; manifest parsing, YAML scripts, OCR imports |
| `build-essential` | a C compiler | building the two native helper libraries (`setup.py build_ext`) |

`bubblewrap` is required by worker sandbox launches but is not part of the
bootstrap set; without it the launch refuses (`bubblewrap (bwrap) is not on
the system tool path`). `libxres1` (`libXRes.so.1`) is optional: native X11
window reads use it to attribute windows to process IDs and return no client
PID without it. `doctor --self-test` reports exact apt repairs as hints (for
example `sudo apt install python3-gi gir1.2-gtk-4.0`).

## 3. Python dependencies

Runtime dependencies, pinned in `pyproject.toml`:

| Package | Pin | Platforms |
|---|---|---|
| `mss` | ==10.2.0 | all |
| `numpy` | ==2.4.6 | all |
| `websockets` | ==17.0.1 | all |
| `opencv-python-headless` | ==4.13.0.92 | Linux |
| `opencv-python`, `uiautomation`, `pywinauto` | ==4.14.0.94, ==2.0.29, ==0.6.9 | Windows |

The `test` extra adds `pytest==9.0.3` and `pytest-xdist==3.6.1`;
`requirements.txt` is the exact install target with the same pins (plus the
Windows tree-access packages); `ops/bootstrap.sh` installs it. `pyatspi` is
deliberately a system package (PyPI has no `pyatspi`). OCR is outside the
dependency set: install `rapidocr-onnxruntime` into the venv to enable OCR
text search in `observe` and `find`; without it (or without importable
`yaml`) `ocr_available` is false and the `ocr` check stays informational.

## 4. Installing

From a source checkout on a fresh Ubuntu host:

```bash
sudo ./ops/bootstrap.sh
```

The script applies `ops/pin-manifest.yaml`: apt packages, a
`--system-site-packages` virtual environment at `.venv`, `requirements.txt`,
the two native helper libraries, and the baseline probe (section 5). By
hand, the same stages:

```bash
# 1. system packages (section 2)
sudo apt install build-essential python3-venv python3-gi gir1.2-gtk-4.0 \
  python3-pyatspi at-spi2-core dbus xdotool x11-utils x11-apps libx11-6 libxext6
# 2. a virtual environment that can see the system packages
python3 -m venv --system-site-packages .venv
# 3. Python dependencies
.venv/bin/pip install --upgrade pip wheel "setuptools>=70.1"
.venv/bin/pip install -r requirements.txt
# 4. the two native helper libraries
.venv/bin/python setup.py build_ext --inplace
# 5. the product
.venv/bin/pip install -e .
```

Create the venv from the system interpreter and after the apt stage, so
`gi` and `pyatspi` resolve from system site-packages; the venv's own
site-packages still come first, so the pinned versions win. The helpers are
`src/backends/linux/_xdisplay_custody.so` (X display custody; native X11
reads refuse with `X11Unavailable` without it) and
`src/workers/_evidence_guard.so` (worker evidence guard); `pip install -e .`
builds them through the same build step, and `setup.py` declares them on
Linux only.

From a wheel — `setup.py bdist_wheel` builds
`dist/vulcanstrace_computer_use-0.1.0-*.whl`; a Linux wheel carries the two
helper libraries, is tagged `py3-none-<platform>` (pure off Linux), and
ships only the `src` package:

```bash
.venv/bin/pip install dist/vulcanstrace_computer_use-0.1.0-*.whl
```

A wheel install still needs the system packages of section 2 and a
`--system-site-packages` venv; install with dependencies (not `--no-deps`)
so the capture and vision libraries are present.

## 5. Pinned host baseline

`ops/pin-manifest.yaml` pins the host-side variables live runs depend on:

| Layer | Pinned |
|---|---|
| OS and apt packages | Ubuntu 26.04 (`resolute`); exact versions for 132 apt packages (X11/XCB, AT-SPI, D-Bus, GLib/GTK, fonts, Mesa, portals, build and toolchain, Python 3.14 system packages, .NET) |
| .NET | SDK floor `10.0.100`, feature band `10.0.1xx`; installed SDK and runtime versions recorded |
| Python | interpreter `python3.14`, venv at `.venv` |
| Python packages | minimum versions: uiautomation 2.0.13, pywinauto 0.6.8, mss 9.0.1, opencv-python-headless 4.8.0, numpy 1.24.0, pytest 8.0, websockets 17.0.1 |
| Test subject | repository path, git SHA, Avalonia 12.0.5 in the subject's `.csproj` files |

`ops/check_pinned_baseline.py` audits the host read-only against the
manifest: `dpkg-query` per apt pin, `dotnet --list-sdks` /
`--list-runtimes`, `python3 --version`, `pip show` per Python pin, and
`git rev-parse` plus the Avalonia versions for the test subject. It prints a
JSON report (`host`, `manifest_id`, `results`, `drift`, `all_ok`), exits 0
only when every probe is ok, and writes `ops/pinned_baseline.json`: the
manifest's pins as a CycloneDX 1.5 SBOM (deterministic serial number;
`--no-write` skips it). The file is generated and is not kept in git.
`ops/bootstrap.sh` runs the probe after provisioning and reports baseline
compliance separately from provisioning. Exit codes:

| Exit | Meaning |
|---|---|
| 0 | provisioned; host matches the manifest |
| 2 | pin manifest missing |
| 3 | `python3` missing after the apt stage |
| 4 | not an Ubuntu host |
| 5 | a required native helper was not built |
| 6 | apt stage failed |
| 7 | venv/pip stage failed |
| 8 | GI / AT-SPI bindings not importable from the venv |
| 9 | checkout owner unresolvable (root run) |
| 10 | provisioned, host differs from the manifest |
| 11 | provisioned, probe produced no verdict |

## 6. Windows companion

The companion package (`packaging/windows-companion/`) installs the native
Windows half of a federated session for the current user: no elevation, no
service, no listener. Prerequisite: regular (not free-threaded) CPython
3.11 reachable through the `py` launcher (`py.exe -3.11`). Run `install.ps1`
from the extracted package directory in PowerShell; it verifies
`manifest.json` and every file in `app\` (size, SHA-256, exact file-set
closure, no reparse points), creates a CPython 3.11 virtual environment,
installs `app\requirements-windows-companion.txt` (uiautomation 2.0.29,
pywinauto 0.6.9, pyautogui 0.9.54, mss 10.2.0, opencv-python 4.14.0.94,
numpy 2.4.6, websockets 17.0.1, rapidocr-onnxruntime 1.2.3, onnxruntime
1.27.0), writes the native launcher `vtcu-companion.cmd`, and stages the
result below `%LOCALAPPDATA%\VulcansTrace\VTCU\companion`. The install
receipt (`install-receipt.json`) is left in place only after the installed
companion starts, completes a side-effect-free handshake (`ready`, `hello`,
`status`, `close`) at its protocol, and exits 0 with no leftover processes;
otherwise the installer removes the new installation and restores the
previous one. Options: `-Upgrade` (staged replacement),
`-PythonPath <python.exe>` with `-SkipDependencies` (use an already
provisioned interpreter instead of creating a venv),
`-StartupTimeoutSeconds` (10-600, default 90). `uninstall.ps1` removes only
a receipted installation below the per-user VulcansTrace root and refuses
reparse-point paths; `-WhatIf` and `-Confirm` apply.

Using the companion from WSL: `session --federate-windows` composes the
WSLg session with one native Windows companion. The receipt's `python` and
`app_root` values are the exact `--windows-python` and `--windows-repo`
arguments, for example `.venv/bin/python -m src session --federate-windows
--windows-python 'C:\...\venv\Scripts\python.exe' --windows-repo 'C:\...\app'`.
`--windows-python` defaults to `py.exe` (resolved through WSL interop) or to
`VTCU_WINDOWS_PYTHON`; related options: `--windows-output`,
`--windows-startup-timeout` (default 30 s), `--windows-request-timeout`
(default 30 s). `python -m src windows-companion` bridges a WSL JSONL
client to the same child session.

## 7. Test subject (live benchmark only)

`scripts/l10_live_bench_proof.py` drives VulcansTrace Linux Edition, an
Avalonia desktop app in its own repository at
`~/Projects/VulcansTrace_Linux_Edition`; nothing here installs
it. Build it there (.NET SDK 10; `global.json` pins SDK floor `10.0.100`,
band `10.0.1xx`; Avalonia 12.0.5). The script runs its Debug `net10.0`
build with `AVALONIA_ACCESSIBILITY=1`, which exposes the app's AT-SPI
automation peers.

## 8. Verifying an installation

```bash
.venv/bin/python -m src capabilities              # session capabilities, JSON, exit 0
.venv/bin/python -m src doctor --json             # dependencies, tools, support claim, exit 0
.venv/bin/python -m src doctor --self-test --json # profile, route checks, live fixture slice
```

Self-test exit codes:

| Exit | Meaning |
|---|---|
| 0 | ready: every check is `pass` or `pass_refused` |
| 1 | at least one check `fail`; the report's `hints` carry exact repairs |
| 2 | environment refusal: a non-Linux interpreter (`guard:platform`), a non-empty `--output` directory, pytest-xdist parallelism or `--qualified-workers` (`guard:parallelism`), or an unreachable `--profile` |

Options: `--output` (default: a unique `state/doctor/run-*` directory),
`--profile auto|host|nested`, `--deep` (native-Wayland portal consent),
`--include-screenshots`. The bundle holds `report.json`, `profile.json`,
`journal.jsonl`, a best-effort `pin_snapshot.json`, and a sha256 integrity
`manifest.json`. The `ocr` check is informational and never gates the
verdict. The console script `vtcu` is equivalent to `python -m src`; for a
wheel install, verify from outside the checkout, `PYTHONPATH` unset, that
`import src` resolves to the venv's `site-packages`.
