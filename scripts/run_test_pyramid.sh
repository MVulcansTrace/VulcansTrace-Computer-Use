#!/usr/bin/env bash
# Test-pyramid runner.
#
# ``fast`` is the routine smoke command: the STATUS.md check, then a curated
# set of representative non-host contracts, run serially. It is intentionally
# not a substitute for final/full verification.
#
# ``full`` is the final verification command: every test under tests/, with an
# accounting report under state/test-pyramid/. It intentionally remains
# completely serial because the host, scenario, and process-global state are
# shared and must be observed in order.  Do not replace this with -n auto.
#
# Usage:
#   ./scripts/run_test_pyramid.sh fast
#   ./scripts/run_test_pyramid.sh full

set -euo pipefail

cd "$(dirname "$0")/.."

# Both lanes run on a session bus of their own. On a desktop login the tests
# would otherwise read the desktop's accessibility registry, and every client
# process that does leaves descriptors open in its GTK 3 applications.
PYTEST=(dbus-run-session -- .venv/bin/python -m pytest)
FAST_SERIAL_TARGETS=(
  tests/test_platform.py
  tests/platform_conformance
  tests/safety
  tests/history
  tests/selftest/test_selftest.py
  tests/capabilities/test_matrix.py
  tests/capabilities/test_registry.py
  tests/capabilities/test_wayland_profile_cells.py
  tests/ops/test_internal_reproducibility.py
  tests/test_terminality_contract.py
  tests/benchmarks/test_capture_perf.py::test_capture_parity_on_private_display
  tests/test_pyramid/test_pyramid.py::TestPyramidShape
  tests/test_pyramid/test_pyramid.py::TestPyramidRunner
  tests/test_input_certainty.py
  tests/test_revision_certificate.py
  tests/test_runjournal_redaction.py
  tests/sdk/test_contracts.py
  tests/vision/test_contracts.py
  tests/test_schema.py
  tests/test_status_page.py
)

usage() {
  cat <<'USAGE'
Usage: ./scripts/run_test_pyramid.sh MODE [options]

  fast      Quiet routine smoke: representative non-host contracts, serial.
  full      Every test under tests/, serial, with an accounting report in
            state/test-pyramid/.

Options:
  -h, --help   Show this help.
USAGE
}

MODE="${1:-fast}"
if [[ $# -gt 0 ]]; then
  shift
fi
case "$MODE" in
  fast|full) ;;
  -h|--help) usage; exit 0 ;;
  *) echo "Unknown mode: $MODE" >&2; usage >&2; exit 2 ;;
esac
if [[ $# -gt 0 ]]; then
  case "$1" in
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
fi

# The accessibility bus a session starts is named after DISPLAY. With none it
# takes the path of the login's own, replaces that socket file and removes it
# on the way out, and the login's accessibility bus cannot be reached again
# until it is restarted. A run without DISPLAY therefore gets a runtime
# directory of its own; a Wayland socket named relative to the login's stays
# reachable by its full path.
if [[ -z "${DISPLAY:-}" ]]; then
  if [[ -n "${WAYLAND_DISPLAY:-}" && "$WAYLAND_DISPLAY" != /* && -n "${XDG_RUNTIME_DIR:-}" ]]; then
    export WAYLAND_DISPLAY="$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY"
  fi
  XDG_RUNTIME_DIR="$(mktemp -d)"
  export XDG_RUNTIME_DIR
  trap 'rm -rf "$XDG_RUNTIME_DIR"' EXIT
fi

if [[ "$MODE" == "full" ]]; then
  status=0
  "${PYTEST[@]}" tests/ -n 0 -q \
    --verification-report "state/test-pyramid/full-$(date -u +%Y%m%dT%H%M%SZ)-$$.json" \
    || status=$?
  exit "$status"
fi

# STATUS.md must not name a test or file that is gone.
.venv/bin/python scripts/check_status.py

# A curated, representative contract smoke. Serial execution is deliberate;
# focused changed-contract tests still precede this runner.
echo "==> fast: representative non-host contracts (serial)"
if ! "${PYTEST[@]}" "${FAST_SERIAL_TARGETS[@]}" -n 0 -q --no-header; then
  echo "FAIL: fast representative verification had test failures" >&2
  exit 1
fi


echo "==> fast verification passed"
