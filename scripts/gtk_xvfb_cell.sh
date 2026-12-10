#!/usr/bin/env bash
# gtk_xvfb_cell.sh — headless GTK4 qualification cell.
#
# Runs the tool's GTK qualification contract against the deterministic
# fixture app (examples/gtk4_fixture/app.py) entirely under xvfb-run.
# No live desktop required; exit 0 = all green.
#
# Usage:
#   xvfb-run -a -s "-screen 0 1280x800x24" scripts/gtk_xvfb_cell.sh
#
# The tool runs from the source tree's .venv. To check an installed wheel,
# set VTCU_CELL_PYTHON to a program that starts that wheel's interpreter
# from a directory outside this checkout. The first line printed names the
# `src` package the run imports.
#
# Covers: launch/attach, observe tree+screenshot, text entry (the script
# action, and the session `type` command with and without key submission),
# toggle/check and button through accessibility clicks, dropdown via
# keyboard, clipboard, native AT-SPI events, recording, clean close.
# (The fixture has no scrollable area or dialog.) Every step runs in
# best_effort mode. On a failure the work directory is kept, with one log
# per step and the failure bundles of the `run` steps under failures/.

set -u
cd "$(dirname "$0")/.."

VENV=${VTCU_CELL_PYTHON:-.venv/bin/python}
SYSPY=/usr/bin/python3
TITLE="VT GTK4 Fixture"
WORK=$(mktemp -d /tmp/gtk_xvfb_cell.XXXXXX)
FIXTURE_PID=""
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected [$3] got [$2])"; fi; }

cleanup() {
    if [ -n "$FIXTURE_PID" ] && jobs -pr | grep -Fxq "$FIXTURE_PID"; then
        kill "$FIXTURE_PID" 2>/dev/null
        wait "$FIXTURE_PID" 2>/dev/null || :
    fi
    if [ "$FAIL" -eq 0 ]; then
        rm -rf "$WORK"
    else
        echo "artifacts kept: $WORK"
    fi
}
trap cleanup EXIT

export GDK_BACKEND=x11 GSK_RENDERER=cairo
echo "tool under test: $($VENV -c 'import src; print(src.__file__)' 2>/dev/null)"

# ── launch + single-window assertion (GtkApplication duplicate trap) ──
$SYSPY examples/gtk4_fixture/app.py >"$WORK/fixture.log" 2>&1 &
FIXTURE_PID=$!
sleep 3
if ! kill -0 "$FIXTURE_PID" 2>/dev/null; then
    bad "fixture launch"; tail -5 "$WORK/fixture.log"; exit 1
fi
mapfile -t fixture_windows < <(xdotool search --all --pid "$FIXTURE_PID" --name "^${TITLE}$")
if [ "${#fixture_windows[@]}" -ne 1 ]; then
    bad "cannot identify one window belonging to this fixture"; exit 1
fi
FIXTURE_XID=${fixture_windows[0]}
ok "launch: exactly one owned window"

# ── attach + observe ──────────────────────────────────────────────────
$VENV -m src observe --mode best_effort --title-re "$TITLE" --output "$WORK/state/" >"$WORK/observe.log" 2>&1 \
    && ok "attach+observe" || { bad "attach+observe"; tail -3 "$WORK/observe.log"; }
NNODES=$($SYSPY -c "import json;print(len(json.load(open('$WORK/state/0000_observe/ui_tree.json'))))" 2>/dev/null)
[ "${NNODES:-0}" -ge 20 ] && ok "observe tree ($NNODES nodes)" || bad "observe tree ($NNODES nodes)"
[ -s "$WORK/state/0000_observe/screenshot.png" ] && ok "observe screenshot" || bad "observe screenshot"

# ── text entry, script action (enter_text + raw AT-SPI readback) ─────
cat > "$WORK/a_entry.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "enter_text", "name": "Fixture Entry", "role": "edit", "text_value": "cell-entered"}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_entry.json" --trace "$WORK/t_entry.jsonl" >"$WORK/r_entry.log" 2>&1
ENTRY=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" entry-text 2>/dev/null)
check "enter_text lands (AT-SPI readback)" "$ENTRY" "cell-entered"

# ── text entry, session type with key submission (the focus path) ────
# Key submission needs keyboard focus, so this takes the path that reveals
# and focuses the control before it writes, like the script action above.
printf '%s\n' '{"id":"fixture-type-key","command":"type","mode":"best_effort","query":{"name":"Fixture Entry","role":"edit"},"text":"cell-submitted","submit":{"key":"Return"}}' |
    $VENV -m src session --mode best_effort --window-id "$FIXTURE_XID" --output "$WORK/typekeystate" \
        >"$WORK/typekey.jsonl" 2>"$WORK/typekey.log"
ENTRY=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" entry-text 2>/dev/null)
check "type with key submission lands (AT-SPI readback)" "$ENTRY" "cell-submitted"

# ── text entry, session type appending (replace: false) ──────────────
# An append adds to the end of the value wherever the caret was left; the
# whole-value write above left it at the start of the field.
printf '%s\n' '{"id":"fixture-type-append","command":"type","mode":"best_effort","query":{"name":"Fixture Entry","role":"edit"},"text":"-more","replace":false}' |
    $VENV -m src session --mode best_effort --window-id "$FIXTURE_XID" --output "$WORK/appendstate" \
        >"$WORK/append.jsonl" 2>"$WORK/append.log"
ENTRY=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" entry-text 2>/dev/null)
check "type append lands at the end (AT-SPI readback)" "$ENTRY" "cell-submitted-more"

# ── text entry, session type command (verified readback) ─────────────
printf '%s\n' '{"id":"fixture-type","command":"type","mode":"best_effort","query":{"name":"Fixture Entry","role":"edit"},"text":"cell-typed"}' |
    $VENV -m src session --mode best_effort --window-id "$FIXTURE_XID" --output "$WORK/typestate" \
        >"$WORK/type.jsonl" 2>"$WORK/type.log"
ENTRY=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" entry-text 2>/dev/null)
check "type lands (AT-SPI readback)" "$ENTRY" "cell-typed"

# ── clipboard: select-all + copy from the entry, read via xclip ──────
cat > "$WORK/a_clip.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "press_key", "key": "ctrl+a"},
  {"type": "press_key", "key": "ctrl+c"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_clip.json" --trace "$WORK/t_clip.jsonl" >"$WORK/r_clip.log" 2>&1
CLIP=$(xclip -selection clipboard -o 2>/dev/null)
check "clipboard round-trip" "$CLIP" "cell-typed"

# ── toggle + check through their accessibility click ─────────────────
# The OCR pointer route (click_text) is refused for an attached window: a
# pixel match cannot prove which window receives the click.
# NB: GTK4 never reports CHECKED for GtkToggleButton — the fixture surfaces
# toggle state in its status label instead ("Toggle: on/off"). The check
# box DOES report CHECKED and is asserted via AT-SPI.
cat > "$WORK/a_toggles.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "click", "name": "Fixture Toggle", "role": "toggle button"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_toggles.json" --trace "$WORK/t_toggles.jsonl" >"$WORK/r_toggles.log" 2>&1
TOG=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" status-label 2>/dev/null)
check "toggle flipped on (status label)" "$TOG" "Toggle: on"

cat > "$WORK/a_check.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "click", "name": "Fixture Check", "role": "checkbox"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_check.json" --trace "$WORK/t_check.jsonl" >"$WORK/r_check.log" 2>&1
CHK=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" toggle-states 2>/dev/null | cut -d' ' -f2)
check "check flipped on" "$CHK" "True"

# ── dropdown: AT-SPI click opens popup, keyboard selects ─────────────
cat > "$WORK/a_combo.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "click", "name": "Alpha", "role": "toggle button"},
  {"type": "wait", "seconds": 1},
  {"type": "press_key", "key": "Down"},
  {"type": "press_key", "key": "Return"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_combo.json" --trace "$WORK/t_combo.jsonl" >"$WORK/r_combo.log" 2>&1
COMBO=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" combo-name 2>/dev/null)
check "dropdown keyboard select" "$COMBO" "Bravo"

# ── AT-SPI button click ×2 → deterministic status label ──────────────
cat > "$WORK/a_button.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "click", "name": "Fixture Button", "role": "button"},
  {"type": "wait", "seconds": 0.6},
  {"type": "click", "name": "Fixture Button", "role": "button"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_button.json" --trace "$WORK/t_button.jsonl" >"$WORK/r_button.log" 2>&1
STATUS=$($SYSPY "$PWD/scripts/gtk_xvfb_cell_atspi.py" status-label 2>/dev/null)
check "AT-SPI button click ×2" "$STATUS" "Status: clicked 2"

# ── native AT-SPI events ──────────────────────────────────────────────
printf '%s\n' '{"id":"fixture-events","command":"act","mode":"best_effort","action":{"type":"click","name":"Fixture Button","role":"button"},"settle":2}' |
    $VENV -m src session --mode best_effort --window-id "$FIXTURE_XID" --output "$WORK/evstate" \
        >"$WORK/events.jsonl" 2>"$WORK/events.log"
NEV=$(grep -c 'object:\|window:' "$WORK/evstate/events.jsonl" 2>/dev/null || echo 0)
[ "${NEV:-0}" -gt 0 ] && ok "native events ($NEV AT-SPI journal lines)" || bad "native events"

# ── recording ─────────────────────────────────────────────────────────
cat > "$WORK/a_rec.json" <<EOF
{"failure_dir": "$WORK/failures", "actions": [
  {"type": "find_window", "title_re": "$TITLE"},
  {"type": "click", "name": "Fixture Button", "role": "button"},
  {"type": "wait", "seconds": 1}
]}
EOF
$VENV -m src run --mode best_effort --script "$WORK/a_rec.json" --video "$WORK/rec.mp4" \
    --trace "$WORK/t_rec.jsonl" >"$WORK/r_rec.log" 2>&1
FRAMES=$($VENV -c "
import cv2
cap = cv2.VideoCapture('$WORK/rec.mp4')
n = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
ok_, f = cap.read()
print(n if ok_ and f.mean() > 10 else 0)
" 2>/dev/null)
[ "${FRAMES:-0}" -gt 0 ] && ok "recording ($FRAMES non-black frames)" || bad "recording"

# Request closure of the original window once. For this single-window fixture
# check normal child exit as a separate witness, not disappearance of a title.
if printf '%s\n' '{"id":"fixture-close","command":"act","mode":"best_effort","action":{"type":"close_window"},"settle":0,"observe":false}' |
    $VENV -m src session --mode best_effort --window-id "$FIXTURE_XID" --output "$WORK/close" \
        >"$WORK/close.jsonl" 2>"$WORK/close.err" &&
    jq -es 'any(.[]; .id == "fixture-close" and .ok and .result.outcome == "applied")' "$WORK/close.jsonl" >/dev/null; then
    for _ in {1..20}; do
        jobs -pr | grep -Fxq "$FIXTURE_PID" || break
        sleep .05
    done
    if ! jobs -pr | grep -Fxq "$FIXTURE_PID" && wait "$FIXTURE_PID"; then
        FIXTURE_PID=""
        ok "selected window closed and fixture exited normally"
    else
        bad "fixture did not exit normally after close"
    fi
else
    bad "selected window close not confirmed"
fi

echo "----------------------------------------"
echo "gtk_xvfb_cell: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
