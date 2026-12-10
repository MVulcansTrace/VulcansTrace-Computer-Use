# Development

How to set up a checkout, what the code and tests look like, and how a change
lands. Running the tool is covered in `docs/USER_GUIDE.md`; the test runner is
specified in `docs/TEST_PYRAMID.md`.

## Setting up a checkout

The interpreter is Python 3.11 or newer (`requires-python` in
`pyproject.toml`). The floor is 3.11 because the Windows companion runs this
code on CPython 3.11, so code under `src/` keeps to source 3.11 parses, which
`tests/ops/test_internal_reproducibility.py` checks. On Linux, the AT-SPI
bindings (`gi`, `Atspi`, `pyatspi`) exist only as system packages
(`python3-gi`, `python3-pyatspi`); PyPI has no `pyatspi`, so the venv is
created with access to the system site-packages.

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --upgrade pip wheel "setuptools>=70.1"
.venv/bin/pip install -r requirements.txt    # pinned runtime and test dependencies
.venv/bin/pip install -e ".[test]"           # editable install of this package
.venv/bin/python setup.py build_ext --inplace    # native helpers (below)
```

On Ubuntu, `sudo ./ops/bootstrap.sh` performs the system-package, venv and
build steps in one idempotent run. Host requirements are described in
`docs/INSTALL_REQUIREMENTS.md`.

### The native helpers

`setup.py` builds two plain C libraries next to their sources. They have no
Python API; their consumers load them with `ctypes`.

| Library | Consumer | What it does |
|---|---|---|
| `src/backends/linux/_xdisplay_custody.c` | `src/backends/linux/x11_native.py` | Custody of one libX11 `Display*`: opening and closing a display happen inside the same native call as the bookkeeping that records it, so an interruption between the libX11 call and the update cannot strand an open display or close it twice. |
| `src/workers/_evidence_guard.c` | `src/workers/evidence_guard.py` | Watches local evidence directories for moves and self-deletion (inotify) and constrains the name mutations a bounded-log route may perform at the VFS permission check (Landlock). |

Both are built for a platform, not for an interpreter: the files get a plain
`.so` suffix. A Linux build is tagged `py3-none-<platform>`; off Linux nothing
is compiled and the wheel stays pure. Neither guarded operation has a
Python-only fallback: with the library missing, the worker refuses with
`native evidence guard unavailable`, which is an environment fact, not a
regression. The editable install runs the same build step; a fresh checkout
that skips it needs the explicit `build_ext --inplace`.

### What a run imports

From a neutral directory, anywhere outside the checkout:

```bash
cd / && <repo>/.venv/bin/python -I -B -c 'import src; print(src.__file__)'
```

The printed path shows which `src` package a run resolves: the checkout's
editable install, or an installed wheel in site-packages.

## The wheel

`pyproject.toml` ships exactly one package: `src`
(`include = ["src", "src.*"]`). `ops/`, `tests/`, `scripts/` and `docs/` are
not in the wheel. Package data adds the GNOME Shell capture-broker extension
resources under `src/backends/linux/mutter_broker/` and the two C sources
beside their libraries. The console entry point is `vtcu` (`src.cli:main`).

```bash
.venv/bin/python setup.py bdist_wheel    # writes dist/
```

An editable install is for development only. A result that is scored or
released comes from a built wheel installed non-editable, never from the
source tree.

## Code conventions

- Every module starts with `from __future__ import annotations`; public APIs
  carry type hints.
- Refusals are structured values. Codes are constants in
  `src/platform/authority.py` (`mode_required`, `route_unqualified`,
  `authority_expired`, ...); refusal constructors such as
  `src/platform/helper_domain.py::refusal` return a typed error carrying the
  code, a detail string and the relevant facts. Callers branch on codes,
  never on message text.
- One concern per module. The JSONL session is split across
  `session_act.py`, `session_observe.py`, `session_query.py`,
  `session_perform.py`, `session_dispatch.py` and `session_ledger.py`
  instead of one large session module.
- `ruff check src tests` is advisory, not a gate, and selects a narrow rule
  set (F821, E9, W291/W292/W293). There is no formatter step. A finding on a
  clean tree is a real signal.

## Testing conventions

- The default is serial (`pytest.ini`: `addopts = -n 0`); the only broad
  parallelism is the runner's fast mode. See `docs/TEST_PYRAMID.md`.
- `tests/conftest.py` enforces two rules:
  - AT-SPI workers (`A11yClient`) that a test module starts are stopped when
    the module ends; a leaked worker polls the accessibility bus for the rest
    of the pytest process.
  - A real operation-owned helper domain (a real `xdotool` against the
    display an operation bound) materializes only in a module marked
    `real_helper_domain` — one that brings its own private X server.
    Everywhere else materialization refuses with `helper_domain_unavailable`.
- Test lanes and live desktop runs hold the host lock
  `/var/tmp/vtcu-live-qualification-20261018.lock` (`flock`), one at a time.
- Never weaken or delete a test to make a change pass. A failing test is
  addressed by fixing the code or the premise the test encodes, not the
  assertion.

### Worker confinement and the secure cell

Linux worker payloads run in a bubblewrap namespace planned by
`src/workers/runtime.py::plan_confinement`: read-only grants for the checkout
and its system dependencies, private `/tmp`, `/run`, `/dev` and `/dev/shm`,
an unshared network namespace, and only the worker's own slot writable.
Overlapping authorities and unsupported overlay setups are refused. The
secure cell (`vtcu-cell`) and its storage broker are provisioned separately;
`docs/CELL_A2_INTEGRATION.md` owns that contract.

## Repository layout

Every tracked entry at the top of the repository:

| Path | Contents |
|---|---|
| `src/` | The product package; the only code a wheel ships. |
| `tests/` | The pytest tree; every test carries exactly one isolation tier (`docs/TEST_PYRAMID.md`). |
| `ops/` | Operator scripts: host provisioning (`bootstrap.sh`, `check_pinned_baseline.py`, `pin-manifest.yaml`), the secure cell (`cell/`, `cell_*.py`), the task lanes for the model-free control and DeepSeek (`fresh_pair_round.py` and the scripts it runs), the daemon transport proof (`l8_task3_live_proof.py`). |
| `scripts/` | Developer entry points (table below). |
| `examples/` | `gtk4_fixture/`, the deterministic GTK4 fixture app for the headless cell script, and `vulcanstrace_app/`, the Windows discovery examples (below). |
| `demos/` | Declarative action scripts (`demo*.json`) for `vtcu run`. |
| `probes/` | One-off host and cell probes. |
| `packaging/` | `windows-companion/`, the Windows companion installer (`install.ps1`, `uninstall.ps1`). |
| `docs/` | The documents `README.md` lists. |
| `README.md` | What the tool is, the quick start, and the list of documents. |
| `STATUS.md` | What works, what does not, and the test for each. |
| `AGENTS.md` | Ground rules for agents working in this repository. |
| `CHANGELOG.md` | Observable changes, newest first. |
| `pyproject.toml` | Package metadata, the runtime dependencies and the `test` extra. |
| `setup.py` | Builds the two native helpers and sets the platform wheel tag. |
| `requirements.txt` | The pinned Linux host dependencies, runtime and test. |
| `requirements-windows-companion.txt` | The pinned dependencies of the Windows companion. |
| `pytest.ini` | Serial by default, the tier markers. |
| `conftest.py` | Makes `src` importable from tests, assigns each test its tier, writes the accounting report. |
| `.gitignore` | Build output, virtual environments, run output under `state/`. |
| `.github/` | `workflows/ci.yml`: the fast lane on every push to `main` (`docs/TEST_PYRAMID.md`, "CI"). |

## Scripts

| Script | Purpose |
|---|---|
| `scripts/run_test_pyramid.sh` | Test runner; modes `fast` and `full` (`docs/TEST_PYRAMID.md`). |
| `scripts/check_status.py` | Fails when `STATUS.md` names a path or test that does not exist, or a "Works" row names no test. Runs first in the fast lane. |
| `scripts/gtk_xvfb_cell.sh` | Headless Linux check: drives `examples/gtk4_fixture` with `observe`, `run` and `session` under `xvfb-run` and reads the result back over AT-SPI. |
| `scripts/gtk_xvfb_cell_atspi.py` | AT-SPI state probes `gtk_xvfb_cell.sh` uses to assert fixture state without screenshots. |
| `scripts/l10_live_bench_proof.py` | Live benchmark: runs the `src/bench` task catalog against the built VulcansTrace application twice, each in a fresh Xvfb display and session, compares the verdicts and exports a corpus. Takes no arguments and starts at once. |

## The VulcansTrace examples

`examples/vulcanstrace_app/` demonstrates the Windows discovery backend
against the VulcansTrace Avalonia app, running natively on Windows or via
WSLg. Each script writes `vt_discover.json` into the folder:

- `discover_by_title.py` — one-shot discovery by window-title regex.
- `discover_by_pid.py` — polls `tasklist` for the process, then discovers by PID.
- `diagnostics.py` — verbose diagnostics: enumerates root controls, tries the title search at several depths, maps Win32 to UIA handles.

## Comments

A comment or docstring says why the code is the way it is. History stays
in git: no dates, commit hashes, review or kit references, or phase and
task labels. The layer codes `L1`-`L10`, `W7` and `W8` are names, not
history: refusal and log messages use them too, so comments keep them.

## How a change lands

1. Branch from `main`, the only development line. Keep the branch
   short-lived.
2. Add or update the tests that cover the change.
3. Run those tests, then the fast lane: `./scripts/run_test_pyramid.sh fast`.
4. Merge to `main` and delete the branch.
5. If a user or an agent driving the tool can observe the change, add an
   entry under `## Unreleased` at the top of the root `CHANGELOG.md`.
