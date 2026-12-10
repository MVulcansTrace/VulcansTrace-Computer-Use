# Test Pyramid

Every test belongs to exactly one isolation tier. `conftest.py` classifies by
path; an explicit `@pytest.mark.tier_*` marker wins. `pytest.ini` declares the
markers; `scripts/run_test_pyramid.sh` is the runner.

## Tiers

| Marker | Tier | Meaning | Execution |
|---|---|---|---|
| `tier_unit` | 1 | Default contract tests; most of the tree. | Serial. |
| `tier_scenario` | 2 | End-to-end flow against a mocked or privately isolated driver. | Always serial. |
| `tier_host_truthfulness` | 3 | Depends on the actual host, desktop, installed subject or provider. | Always serial; some tests are opt-in. |

### Classification

`conftest.py::_classify` applies the first matching `TIER_RULES` entry (a
path-substring table) and defaults to `tier_unit`:

| Path substring | Tier |
|---|---|
| `tests/benchmarks/` | `tier_host_truthfulness` |
| `tests/ops/test_pinned_baseline.py` | `tier_host_truthfulness` |
| `tests/test_a11y_worker.py` | `tier_scenario` |
| everything else | `tier_unit` |

New directories are `tier_unit` by default; add an explicit marker when a
test's result depends on the real host, display or installed subject. The
`real_helper_domain` marker (also in `pytest.ini`) allows a module to
materialize real operation-owned helper domains against its own private X
server; enforcement is described in `docs/DEVELOPMENT.md`.

## The runner

`./scripts/run_test_pyramid.sh MODE` takes `fast` (the default) and `full`.

### fast

Routine smoke. First `scripts/check_status.py`: `STATUS.md` must not name a
path or test that does not exist. Then `FAST_SERIAL_TARGETS`, a curated list
of representative non-host contracts, run serially: platform, safety,
history, self-test, capability matrix and registry, Wayland profile cells,
internal reproducibility, terminality, capture parity on a private display,
the pyramid's own shape and runner checks, input certainty, revision
certificate, run-journal redaction, SDK, vision and schema contracts, and
the status-page check's own tests. The exact targets are in the script.

The script is a smoke, not a claim that every non-host test ran.

Both modes run their tests under `dbus-run-session`, on a session bus of
their own, so a lane needs no desktop login and does not read the desktop's
accessibility registry. That matters on Ubuntu 26.04: every accessibility
client that reads the desktop leaves descriptors open in its GTK 3
applications (`STATUS.md`, "Broken or blocked right now"). On the desktop's
bus one fast lane left 24 in each; on its own bus the fast lane and the
full lane leave none, with every test's outcome unchanged. The bus prints a
few activation lines, and "A connection to the bus can't be made" when it
closes; neither is a failure.

The accessibility bus such a session starts is named after `DISPLAY`, and
with none it would take the path of the login's own in the runtime
directory and remove that socket when it ends. A run with no `DISPLAY`
therefore gets a runtime directory of its own, removed when the run ends.

### full

Every test under `tests/`, serial, with an accounting report:

```bash
./scripts/run_test_pyramid.sh full   # pytest tests/ -n 0 -q --verification-report state/test-pyramid/full-<UTC-timestamp>-<pid>.json
```

## The accounting report

`--verification-report PATH` makes pytest account for a complete serial run
of `tests/`. It refuses:

- any target other than the complete `tests/` directory (a single argument,
  no `::` node id), narrowed collection (`-k`, `-m`, `--lf`, `--stepwise`,
  `--ignore`, `--ignore-glob`, `--deselect`), or a parallel run (`-n` not 0);
- an existing report path (file or symlink); a report is never overwritten.

The report is JSON, schema `vtcu.test_verification/2`:

| Field | Meaning |
|---|---|
| `schema` | Always `vtcu.test_verification/2`. |
| `counts.collected` | Number of collected tests. |
| `tests` | One row per collected test: `nodeid` and `phases`. |
| `tests[].phases` | `setup`/`call`/`teardown` entries with `outcome` and `duration`; failures and skips carry `longrepr` and `sections`; expected failures carry `wasxfail`. |
| `collection_complete` | Collection finished without collection errors. |
| `exit_code` | The pytest exit status. |
| `collect_only` | Whether the run was `--collect-only`. |
| `execution_complete` | Every collected test reached `teardown` and has a `call`, or a `setup` that did not pass. |
| `passed` | `exit_code` 0, `execution_complete`, and at least one test collected. |

The report is written at session finish. Only a complete, serial, fully
passing run has `passed: true`; a collection-only run cannot produce it.

## Line coverage

Not a lane and not in the `test` extra: a measurement of which lines of
`src/` the full lane runs. `.coveragerc` holds the configuration; the data
goes to `state/coverage/`.

```bash
.venv/bin/pip install coverage==7.18.0
rm -f state/coverage/.coverage*
flock /var/tmp/vtcu-live-qualification-20261018.lock \
  .venv/bin/python -m coverage run -m pytest tests/ -n 0 -q
.venv/bin/python -m coverage combine
.venv/bin/python -m coverage report --sort=cover
```

- Children are measured when they start with the `site` module and inherit
  the environment (`python`, `python -I`). A child started with `python -S`,
  with a cleared environment, or by an interpreter outside the venv is not,
  so the files that only run that way read as unrun.
- Four tests in `tests/x11_evidence/test_native_x_descriptor_ownership.py`
  fail under coverage and pass without it: each refuses one allocation at a
  time up to a fixed count, and a measured process makes more allocations
  than that. A result of the lane is a run without coverage.
- The package installs `a1_coverage.pth` in the venv's site-packages. It
  does nothing unless coverage's environment variables are set.

## Why serial by default

`pytest.ini` sets `addopts = -n 0`: several tests launch nested pytest
commands, the suite shares D-Bus, AT-SPI and X11 state and process-global
environment, and a repository-wide `-n auto` fans each nested collector out
again, exhausting WSL/terminal resources. The runner runs nothing in
parallel.

## The host lock

Test lanes and live desktop runs hold the host lock, one at a time:

```bash
flock /var/tmp/vtcu-live-qualification-20261018.lock <command>
```

## CI

`.github/workflows/ci.yml` runs the fast lane on every push to `main` and on
every pull request: a fresh checkout, the install procedure in
`docs/INSTALL_REQUIREMENTS.md`, then the lane.

## Opt-in live tests

Three tests need a real desktop and skip unless asked for:

- `VT_LIVE_TESTS=1`:
  `tests/ops/test_fixture_app.py::test_fixture_atspi_contract_and_reversible_toggle`
  (launches the bundled fixture and toggles it through the tool) and
  `tests/platform_conformance/test_nested_cell.py::test_live_nested_cell_starts_real_compositor_and_portals`
  (needs `gnome-shell`, `pipewire` and `wireplumber`).
- `VT_LIVE_CAPTURE_TESTS=1`:
  `tests/benchmarks/test_capture_perf.py::test_capture_performance_comparison`
  forces `DISPLAY=:0` against the logged-in X server and needs `xwd` and
  `convert` on PATH.
