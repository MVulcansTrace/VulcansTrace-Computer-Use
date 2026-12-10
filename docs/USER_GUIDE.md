# VulcansTrace-Computer-Use — User Guide

VulcansTrace-Computer-Use (`vtcu`) drives a desktop the way an agent does: it
captures the screen, reads the accessibility tree and OCR text, performs
clicks, typing and window actions, and reports what changed. It runs against
Linux (AT-SPI, X11/XWayland, native Wayland via portals) and Windows
(UI Automation).

This guide covers command-line use. The JSONL wire contract of a running
session is in [SESSION_PROTOCOL](SESSION_PROTOCOL.md); installation is in
[INSTALL_REQUIREMENTS](INSTALL_REQUIREMENTS.md).

## Ways to drive the tool

| Mode | Command | Use it when |
|------|---------|-------------|
| Scripted | `run --script s.json --mode best_effort` | A JSON/YAML script describes every step. |
| Single action | `act --mode best_effort --type click ...` | One perceive/act/perceive step from a shell. |
| One-shot state | `observe` | Capture a full state bundle once. |
| Persistent session | `session` | Newline-delimited JSON commands on stdin/stdout. |
| MCP server | `mcp` | An MCP client drives the desktop as tools. |
| Socket server | `daemon` | One session behind a same-user Unix socket. |

Every command is available as the installed console script `vtcu` or as
`.venv/bin/python -m src <command>`. On a secure-cell host the entry point
validates what it can and routes effectful commands through the owned launch;
see [CELL_A2_INTEGRATION](CELL_A2_INTEGRATION.md).

## The `--mode` contract

Every effectful operation states its authorization mode explicitly.
`--mode best_effort` runs the positively selected route cascade — the mode
that performs actions today. `--mode exact` runs only a route the
route-qualification registry grants; the registry is deny-by-default and
grants no route today, so every exact request refuses with code
`route_unqualified` before any effect. Omission is never read as best-effort:
where the parser enforces the flag it fails at argument parsing, otherwise
the request refuses with `mode_required`.

`--mode` is required by `run` and `act` always, and by `observe`, `session`,
`mcp` and `daemon` exactly when a startup selector (`--pid`, `--window-id`,
`--active`, `--exe`, `--title`, `--title-re`, `--automation-id`) is given,
because that attach may launch or activate a window. A refusal is printed to
stderr as `action refused (<code>): <message>`, fails the run, and is never
retried as best-effort. Design detail: [ARCHITECTURE](ARCHITECTURE.md).

## Shared session arguments

`session`, `mcp` and `daemon` share these options: `--daemon-sock PATH`
(connect to an existing daemon socket instead of serving in-process);
`--mode {exact,best_effort}` (authorization mode for the startup attach,
required with any startup selector); `--pid N`, `--window-id ID`, `--active`,
`--exe EXE`, `--title S`, `--title-re RE`, `--automation-id ID` (startup
attach target); `--launch-wait S` (seconds to wait after launching `--exe`,
default 3.0); `-o, --output DIR` (session output directory for numbered
observations, trace and journals, default `state/session/`); `--settle S`
(delay after each action before observing, default 1.0); `--ocr-confidence F`
(minimum OCR confidence, default 0.5); `--no-annotate` (skip annotated
screenshots); `--no-initial-observe` (start without capturing the initial
state); `--verbosity {compact,full}` (`compact` responses report only
changed/removed targets, `full` includes the complete target map, default
compact); `--selector-memory DIR` (directory for per-app learned selector
stores, default `$XDG_STATE_HOME/vtcu/selectors/`, else
`~/.local/state/vtcu/selectors/`; never the working directory) and
`--no-selector-memory`. When the store cannot be written, the action's
result stands and the reply carries a `warning` saying so.

`session` and `mcp` additionally accept the federation options
(see [Windows](#windows)).

## Command reference

### `discover`

Dumps an app's UI tree as JSON. Options: `--exe` (launches the app),
`--title`, `--title-re`, `--automation-id`, `--pid` (attach), `-o/--output
PATH` (default `ui.json`), `--max-depth N` (20), `--launch-wait S` (3.0).

```bash
vtcu discover --title-re "Text Editor" --output ui.json
```

### `inspect`

Summarizes a discover JSON: window, control count, roles, and controls that
carry an `automation_id`; `--control ID` prints one control.

```bash
vtcu inspect ui.json --control btnScan
```

### `run`

Executes a script; see [JSON scripts](#json-scripts). Each action runs as the
session's `act` command carrying this invocation's `--mode`. Options:
`--script PATH` (JSON or YAML script, required); `--mode {exact,best_effort}`
(required); `--trace PATH` (write a JSONL trace of every action);
`-o/--output DIR` (session output directory for this run, default
`state/run/`); `--dry-run` (log actions without executing them); `--video
PATH`, `--fps F` (15.0), `--masks JSON`, `--no-cursor`, `--cursor-style
{circle,pointer}` (pointer), `--no-labels`, `--startup-delay S` (0.5) —
recording options (see [Video recording](#video-recording)).

Behavior: an action failure fails the run unless the action sets
`"required": false`. A close action whose outcome cannot be established stops
the script (later steps would act over a window set that may have changed). A
refused action prints `action refused (<code>): <message>` to stderr and is
logged with status `refused`; exit code is 0 only when every required action
succeeded.

```bash
vtcu run --script demos/demo_linux.json --mode best_effort --trace trace.jsonl
```

### `validate`

Validates a script and prints the errors without executing it.

```bash
vtcu validate demos/demo_with_waits.json
```

### `suggest`

Suggests a repair from a failed trace or failure bundle and prints markdown.
Options: `--trace PATH` (required), `--failure PATH` (bundle directory or its
`latest.txt`), `-o/--output PATH` (file instead of stdout).

```bash
vtcu suggest --trace state/run/session.jsonl
```

### `screenshot`

Captures one PNG. Without a window selector it captures the full screen.
Options: `-o/--output PATH` (default `screenshot.png`), `--annotate` with
`--click-x N` / `--click-y N` (draw a marker), `--title-re RE`, `--pid N`,
`--window-id ID` (capture a window instead of the screen).

```bash
vtcu screenshot --title-re "Editor" -o shot.png
```

### `observe`

Captures the agent state bundle for a window (see
[What a run writes](#what-a-run-writes)). Selecting the window may launch or
activate it, so `--mode` is required with any selector; without a selector
that resolves, the command prints the desktop window inventory and exits 2.
Options: the window selectors above, `--mode {exact,best_effort}`,
`-o/--output DIR` (default `state/`; a numbered subdirectory is created),
`--launch-wait S` (3.0), `--visual PATH` (template to probe, repeatable),
`--ocr-confidence F` (0.5), `--no-annotate`, `--timeout S` (60).

```bash
vtcu observe --title-re "Editor" --mode best_effort --output state/
```

### `act`

Executes one action and immediately re-observes — the interactive
perceive/act/perceive loop. Options: `--type T` (required; one of `click`,
`click_text`, `click_target`, `hover`, `hover_text`, `type_text`, `set_text`,
`press_key`, `screenshot`, `focus`, `enter_text`, `toggle`, `expand`,
`collapse`, `select_option`, `select_row`, `list_windows`, `switch_window`,
`wait_window`, `dismiss_dialog`); `--mode {exact,best_effort}` (required);
`--pid`, `--exe`, `--title`, `--title-re`, `--automation-id`,
`--launch-wait S` (3.0) — window selector for the attach; action parameters
`--text` (click_text/type_text/hover_text), `--text-value`
(set_text/enter_text), `--key` (press_key: `Return`, `Tab`, `Escape`),
`--value` (select_option), `--checked`/`--unchecked` (toggle), `--where
JSON` / `--row-text` / `--row-index` (select_row), `--append` (enter_text
appends), `--no-verify`, `--window-id` / `--window-title` /
`--window-title-re` (window actions), `--absent` (wait_window waits for
absence), `--close-dialog` (dismiss_dialog closes the window instead of
pressing Escape), `--coords X,Y`, `--visual PATH`, `--target ID` and
`--targets-file PATH` (from `candidates.json`), `--region JSON`, `--offset
JSON`, `--confidence F`; output `-o/--output DIR` (default `state/`),
`--settle S` (1.0), `--move-delay S` (0.0, animate the cursor so it is
visible), `--json`, `--optional` (an action error does not fail the command;
a refusal still does).

The report lists the bundle files (`screenshot.png`,
`screenshot_annotated.png`, `candidates.json`, `scene.json`,
`state_delta.json`, `AGENT_BRIEF.md`) and `trace.jsonl` in the output
directory, plus the action's authorization receipt. A session attached to a
window refuses pixel-derived input routes (template, OCR, bare coordinates)
with code `attached_visual_input_unavailable`: an attach does not enforce
that the pixels belong to the attached window; semantic control actions
remain available.

```bash
vtcu act --mode best_effort --pid 12345 --type press_key --key Return
```

### `session`

Keeps one desktop connection alive and serves newline-delimited JSON commands
on stdin. Attach once with `attach`, then send `observe`, `act`, `type`,
`perform`, `find`, `windows`, `status`, `recall`, `recover`, `wait_for`,
`wait_delta`, `events`, `history`, `watch_status`, `brief`, `latest_state`,
`get_node`, `by_role`, `by_label`, `children_of`, `ancestor_path`,
`changed_since`, and `close`. Successful target actions are remembered per
application; `recall` re-verifies them against the live scene; `recover`
mechanically dismisses unexpected dialogs and re-observes. Responses are one
JSON object per line. The full command contract is
[SESSION_PROTOCOL](SESSION_PROTOCOL.md); a ready-made agent path is
[AGENT_QUICKSTART](AGENT_QUICKSTART.md).

`session` also accepts the federation options (see [Windows](#windows)) and
`--x11-passive-proof`: a private Xvfb proof enabling negotiated passive XID
selection (tracking disables desktop actions); requires a cold, local Linux
stdio session.

```bash
vtcu session --title-re "Editor" --mode best_effort --output state/session/
```

### `mcp`

Serves the persistent session as an MCP stdio server. The session commands
are exposed as MCP tools: `observe`, `act`, `type`, `perform`, `find`,
`attach`, `windows`, `status`, `recall`, `recover`, `wait_for`, `wait_delta`,
`events`, `history`, `watch_status`, `brief`, `latest_state`, `get_node`,
`by_role`, `by_label`, `children_of`, `ancestor_path`, `changed_since`,
`close`. With `--federate-windows` and `--full-tool-surface`, the diagnostic
`mission_validate`, `mission_run`, `mission_status` and durable
`mission_resume` tools are also available. Options: the shared session
arguments, the federation options, `--full-tool-surface` (diagnostic and
low-level scene-query tools beyond the default bounded agent surface),
`--compositor-tools` (`compositor_*` tools backed by the private GNOME cell
capture broker), and `--goal TEXT` (declare the task goal at startup so the
task ledger rides every response from the first call).

```bash
vtcu mcp --title-re "Editor" --mode best_effort
```

### `daemon`

Serves the session over `$XDG_RUNTIME_DIR/vtcu/daemon.sock`. The server
verifies Linux peer credentials, requires a version handshake before desktop
dispatch, and binds no TCP listener. Options: the shared session arguments,
plus `--runtime-dir DIR` (default `XDG_RUNTIME_DIR`), `--socket-name NAME`
(`daemon.sock`), `--generation N` (1), `--max-in-flight N` (8).

```bash
vtcu daemon --title-re "Editor" --mode best_effort
```

### `capture-templates`

Auto-generates template PNGs from a discover JSON's control bounding boxes,
against a fresh screenshot. Writes a `templates.json` provenance index
(schema `vtcu.templates-index/2`) with the source-frame digest and each
crop's bbox, scale, and quality — the input `templates-check` needs for
stale verdicts. Options: `--ui PATH` (required), `-o/--output DIR`
(default `templates/`), `--filter-role ROLE` (repeatable; default: actionable
roles only), `--padding N` (2).

```bash
vtcu capture-templates --ui ui.json --output templates/
```

### `templates-check`

Audits a template directory for staleness against a live capture or a PNG
frame. With a sibling `templates.json` index the verdicts are per-template;
without it the audit is directory-level; exit code 1 means stale templates
were found. Options: `--templates-dir DIR` (required), `--window-id ID`
(capture this window instead of the default screen), `--frame PNG` (audit
against an image file instead of a live capture).

```bash
vtcu templates-check --templates-dir templates/
```

### `doctor`

Prints a JSON report of installed dependencies and runtime capabilities:
display server, capture providers, accessibility, Python package imports
(`gi`, `mss`, `xshm_ctypes`, `opencv`, `numpy`, `uiautomation`), system tools
(`xdotool`, `xwd`, `xwininfo`, `convert`, `ydotool`, `dbus-send`), capability
axes, the support claim, and per-axis evidence and limitations. `--json` is
accepted for script symmetry; output is always JSON.

With `--self-test`, runs a profile detection, route checks, and a live
windows → returned attach selector → observe → reversible-action slice
against the bundled GTK fixture; see [Troubleshooting](#troubleshooting).
Options: `--self-test`; `--output DIR` (report bundle directory, must be new
or empty; default a unique `state/doctor/run-*`); `--profile
{auto,host,nested}` (default auto; `nested` never auto-starts a cell);
`--include-screenshots` (keep frames in the evidence bundle; the redacted
default excludes them); `--deep` (exercise the native-Wayland portal consent
and ScreenCast lifecycle — the shallow run reports that route as
`pass_refused`; a person must approve the consent dialog);
`--qualified-workers N` (refused: bounded workers are not available).

```bash
python -m src doctor --self-test --json
```

### `capabilities`

`python -m src capabilities` prints a JSON report of live runtime facts: the
detected display server, the capability axes with their evidence, which cell
this host resolves to, and a `surfaces` catalog of everything this
installation can actually reach.

### `approve`

The operator's side of the safety check (see [Safety](#safety)). A session
that refuses a high-risk action records it under its output directory and
names it with an `approval_request` id.

```bash
python -m src approve --output state/session/                # what is waiting
python -m src approve 5c51c9f0cb2c --output state/session/   # approve one, once
```

`--output` is the session's own `--output`. `--ttl SECONDS` (default 300) is
how long the approval waits for the action to be sent again. Both forms
print JSON; an id that is not waiting, or whose request expired, exits 1.

### `nested-wayland-cell`

Runs an isolated GNOME/Mutter Wayland cell: a private `XDG_RUNTIME_DIR`
(mode 0700), a private session D-Bus daemon, a headless Mutter compositor,
PipeWire/WirePlumber, the GNOME portal backend, and (unless disabled) the
GNOME Remote Desktop service. Teardown terminates only the exact child
processes it started and never signals a process group. Options:
`--runtime-dir DIR` (default: a fresh private directory); `--wayland-display
NAME` (`wayland-nested-0`); `--resolution WxH` (1920x1080); `--start-timeout
S` (15.0); `--duration S` (0.0: until interrupted, or until `--exec` exits);
`--probe` (print cell status and the probed Wayland capability profile as
JSON) or `--json`; `--no-portal`, `--no-remote-desktop`, `--no-pipewire`;
`--capture-broker` (stage the trusted exact-window capture broker — a
packaged GNOME Shell extension, `org.vtcu.native_capture` — in the cell's
private data dir; host extension directories are never touched);
`--keyboard-input` (guarded native navigation keys; requires
`--capture-broker`); `--portal-env KEY=VALUE` (extra environment for the
portal backend process only, repeatable — `GTK_BACKEND=x11` degrades the
portal backend to settings-only, it does not make the consent dialog visible:
use the cell's RDP route for that); `--exec CMD...` (run this command inside
the cell; the cell lives until it exits).

```bash
python -m src nested-wayland-cell --probe --json
python -m src nested-wayland-cell --exec gedit
```

### `compositor-capture` and `compositor-session`

`compositor-capture` lists (`--list`) or captures (`--target JSON`) exact
native windows through the cell's capture broker; `--target` takes the exact
target object returned by `--list`, including `compositor_instance`. The
broker is gated on `VTCU_NATIVE_CAPTURE_CELL=1` inside the cell, so these
commands work only against a cell started with `--capture-broker`, with the
cell's `DBUS_SESSION_BUS_ADDRESS` and `XDG_RUNTIME_DIR` in the environment;
a capture refusal is printed as JSON and exits 2. Shared options: `--timeout
S` (8.0), `-o/--output DIR` (`state/compositor-capture`, or
`state/compositor-session` for the session command). `compositor-session`
runs a JSONL loop for exact-window capture, image selection, clicks and
invocation through compositor-bound roots. Commands: `windows`, `capture`,
`click`, `actions`, `invoke`. Mutating commands (`click`, `invoke`) carry an
explicit `mode`; `exact` refuses with `route_unqualified` and omission
refuses `mode_required`. A click proves it targets the captured image before
dispatch; capture receipts are read-only and separate from any selection
authority.

```bash
export DBUS_SESSION_BUS_ADDRESS=unix:path=$D/bus XDG_RUNTIME_DIR=$D
python -m src compositor-capture --list
python -m src compositor-capture --target '<json from --list>'
python -m src compositor-session --output state/compositor-session
```

### Mission evidence commands

`mission-validate-receipt --bundle DIR [--json]` independently reopens and
validates a mission proof bundle directory; it prints `PASS`/`FAIL` with the
attempt count and bundle digest, or the complete machine-readable result with
`--json`; exit code 0 only when the bundle validates. `mission-report --bundle
DIR -o PATH [--json]` validates a proof bundle and writes a deterministic
HTML report. `mission-admission --mission-root DIR [--json]` prints a mission
checkpoint root's admission facts (the runs holding new missions back, their
lifecycle, recovery pointer, evidence digest); with `--dispose
RUN_DIRECTORY` plus `--evidence-sha256 HEX`, `--decided-by NAME` and
`--reason TEXT` (all three required; reason is 1–500 printable characters) it
records the decision owner's explicit disposition of one run's hold without
changing the run itself. Example:
`vtcu mission-validate-receipt --bundle state/session/missions/<run>`.

### `windows-topology`

Persists one read-only native Windows display topology snapshot (outputs,
fingerprint) as a JSON receipt. Off Windows the check fails with one stated
cause: this probe reads native Windows display APIs and the host is not
Windows. Options: `--output PATH`
(default `state/windows-topology/snapshot.json`), `--json`.

```bash
vtcu windows-topology --json
```

## JSON scripts

A script is a JSON or YAML file (`.json`, `.yaml`, `.yml`; YAML requires
PyYAML):

```json
{
  "exe": "/usr/bin/gedit",
  "actions": [
    {"type": "launch"},
    {"type": "find_window", "title_re": "gedit|Text Editor"},
    {"type": "set_text", "role": "edit", "text_value": "hello"},
    {"type": "click", "automation_id": "btnSave"},
    {"type": "close_window"}
  ]
}
```

Root fields: `exe` (default launch target for `launch` actions without their
own `exe`), `actions` (required, non-empty), `targets` and `targets_file`
(inline or on-disk target maps for `click_target`), and `failure_dir`
(failure bundle directory; default `results/failures`). `validate` checks
the whole file without executing it.

### Action types

Every action is a JSON object with a string `type` plus its selector and
parameters. The supported types:

| Group | Types |
|-------|-------|
| Launch / window | `launch`, `find_window`, `activate`, `list_windows`, `switch_window`, `wait_window`, `maximize`, `resize`, `close_window`, `close_app`, `relaunch_app`, `dismiss_dialog`, `dismiss` |
| Pointer | `click`, `click_target`, `click_text`, `double_click`, `right_click`, `open_context_menu`, `hover`, `hover_text`, `drag`, `scroll`, `scroll_into_view` |
| Text | `set_text`, `set_value`, `type_text`, `enter_text`, `press_key` |
| Selection | `toggle`, `expand`, `collapse`, `select_option`, `select_combo`, `click_tab`, `select_row`, `select_cell`, `invoke_menu_item`, `focus` |
| Capture / diagnostics | `screenshot`, `discover`, `diagnostics`, `visual_probe` |
| Timing | `wait` |
| Assertions | `assert_text`, `assert_not_text`, `assert_visual`, `assert_screenshot_changed` |

Required fields per type, checked by `validate` and at execution: `launch`
needs `exe` in the action or the script root; `set_text` needs `text_value`
or `text`; `enter_text` needs `value`, `text_value`, or `text`;
`set_value`, `select_option`, `select_combo`, and `click_tab` need `value`;
`press_key` needs `key`; `scroll` needs `direction` (`up`, `down`, `left`,
`right`); `select_row` needs `where`, `row_text`, or `row_index`, or a
selector that names the row; `select_cell` needs a row key
(`where`/`row_text`/`row_index`) and a column key (`column`/`column_index`);
`invoke_menu_item` needs `path` (a non-empty list of menu labels, e.g.
`["File", "Export…"]`) or `value`; `drag` needs `to` or `offset` plus a
source (coords, region, visual, or a control selector); `resize` needs a
positive integer `width` and/or `height`; `switch_window` and `wait_window`
need `window_id`, `title`, or `title_re`; `click_target` needs `target` or
`query`; `click_text` and `hover_text` need `text` or `ocr_text`;
`visual_probe` needs `output`; `wait` needs `seconds`; `assert_text` and
`assert_not_text` need `text` or `ocr_text`; `assert_visual` needs
`visual`.

Unknown types are refused with the closest real type spelled out. Common
near-misses resolve by alias: `hotkey`, `key`, `keypress`, `key_press`,
`send_keys`, `keyboard` → `press_key`; `input_text`, `write` → `type_text`;
`set_field` → `set_text`; `check`, `uncheck` → `toggle`; `menu`,
`open_menu` → `invoke_menu_item`; `select` → `select_option`;
`move_window` → `switch_window`; `tap`, `press`, `left_click` → `click`.

A `type` found inside a nested field (e.g. `{"query": {"type": "click"}}`)
is refused with instructions to move it onto the action itself.

### Selectors

Selector fields sit directly on the action. The executor prefers the live
accessibility/provider tree and uses pixel routes only as fallback.
`automation_id` is the strongest selector. Semantic fields: `name`, `text`,
`title`, `title_re` (accessible name, text, window title, title regex),
`role`/`control_type` (normalized role such as `button`, `edit`, `list`),
`class_name`, `best_match` (fuzzy name match), `index` and `depth`
(0-based disambiguators among otherwise-identical controls), `bbox`
(observed screen bbox, disambiguates duplicate controls),
`text_discriminator` (retained content discriminator for unnamed controls),
`uia_identity` (observed PID/HWND/runtime id on Windows; requires the exact
live peer), and `atspi_root_index` / `atspi_index_path` (fresh AT-SPI
provider root/child path hints; they never authorize alone). Pixel fields:
`visual` (template PNG path), `ocr_text` (text to find via OCR), `coords`
(explicit screen point; authorizes a raw coordinate dispatch), and
`confidence` (template-match threshold, default 0.8), `region`
(`{left,top,width,height}` search region) and `multiscale` (multi-scale
search, 0.8–1.2). `target` names a target id from `candidates.json` with a
provenance prefix (`tree:`, `ocr:`, `vision:`, `x11:`).

Resolution order for a pointer action: an explicit `coords` wins over
`region`/`visual`; a bare `region` without `visual`/`ocr_text` is a raw bbox
point; a valid semantic selector beside `visual` keeps the semantic route and
uses the template only as fallback. Sessions classify every dispatched action
by selector tier — automation id, semantic tree address, visual/OCR, raw
coordinates — and journals carry that provenance.

From the user's side: write semantic selectors first (`automation_id`, then
accessible name/role), because they resolve through the live accessibility
tree and the tool can verify the recipient. Templates and OCR are fallbacks
for controls the tree does not expose; raw `coords` are the last resort and
carry no recipient guarantee. `discover`, `observe` and the session's `find`
produce the target ids and selectors the actions consume. Selector strategy
and matching design live in [ARCHITECTURE](ARCHITECTURE.md).

### Common action fields

`required` (whether a failure aborts the script,
default true); `label` (segment label in video overlays, default the action
type); `wait` (embedded smart wait, see below); `button` (`left`, `right`,
`middle`; default left); `click_count` (number of clicks, 2 = double-click,
default 1); `offset` (`{x, y}` adjustment from a text match center);
`relative` (whether `coords` are window-relative, default true); `verify`
(semantic verification after the action); `semantic_focus_only` (refuse
coordinate fallback during semantic text input); `text_route`
(`enter_text` route; `direct_semantic` writes the whole value to the
addressed editable text with no activation, reveal, or focus preparation);
`replace` (`enter_text` replaces existing content, default true); `checked` /
`expanded` (desired toggle/expansion state); `timeout` and `poll_interval`
(assertion timeout and polling interval, default 5.0 / 0.3).

### Smart waits

Any action can embed a `"wait"` so it only proceeds when the desktop is
ready. The value is a condition name, one condition object, or a list (all
must pass). Defaults: `timeout` 5.0 s, `poll_interval` 0.3 s; selector
fields are written inline on the condition object (`automation_id`, `name`,
`text`, `title_re`, `role`, `control_type`, `class_name`, `best_match`,
`index`) — not nested under a `selector` key:

```json
{"type": "click", "automation_id": "btnLoad", "wait": "tree_change"}
{"type": "click", "automation_id": "btnScan",
 "wait": {"condition": "control_state", "automation_id": "gridResults",
          "expected": {"enabled": true}, "timeout": 10.0}}
```

| Condition | Passes when | Fields |
|-----------|-------------|--------|
| `tree_change` | The UI tree differs from the before-snapshot. | `timeout`, `poll_interval`, `order_sensitive` |
| `control_appear` | A control matching the selector exists. | selector fields, `timeout`, `poll_interval` |
| `control_disappear` | A control matching the selector no longer exists. | selector fields, `timeout`, `poll_interval` |
| `control_state` | A control's state matches `expected`. | selector fields, `expected`, `timeout`, `poll_interval` |
| `screenshot_diff` | Pixels changed in `bbox` (fraction of differing pixels ≥ `threshold`). | `bbox`, `threshold` (0.01), `timeout`, `poll_interval` |
| `visual_appear` | A template image is found on screen. | `visual`, `confidence` (0.8), `region`, `multiscale`, `timeout`, `poll_interval` |
| `visual_disappear` | A template image is no longer found. | same as `visual_appear` |
| `visual_stable` | Pixels stay unchanged for `duration`. | `bbox`, `threshold` (0.005), `duration` (1.0), `timeout` |

### Assertions

Read-only actions; failing one fails the script (subject to `required`).

| Assertion | Passes when | Fields |
|-----------|-------------|--------|
| `assert_text` | OCR finds `text` on screen. | `text`/`ocr_text`, `ocr_confidence` (0.5), `region`, `timeout` (5.0), `poll_interval`, `case_sensitive` (false) |
| `assert_not_text` | OCR does not find `text`. | same as `assert_text` |
| `assert_visual` | The template `visual` is found. | `visual`, `confidence` (0.8), `region`, `multiscale`, `timeout`, `poll_interval` |
| `assert_screenshot_changed` | The screen differs from a baseline. | `baseline` (image path; default: the last screenshot this script saved), `threshold` (0.01), `bbox`/`region`, `timeout` (2.0), `poll_interval` |

Working examples: `demos/demo.json` (Windows app: launch, set text, select
combo, click, screenshot, close), `demos/demo_linux.json` (Linux gedit:
semantic clicks and typing, screenshot, close window), `demos/demo_visual.json`
(template fallback beside semantic selectors, region-restricted and
multiscale matching), `demos/demo_with_waits.json` (embedded smart waits,
`tree_change` and `control_state`), `examples/vulcanstrace_app/` (Windows UIA
discovery helpers and drive/verify scripts), and `examples/gtk4_fixture/app.py`
(a GTK4 sample application to drive).

## Video recording

`run --video out.mp4` starts a background frame-capture thread (mss, with an
xwd fallback and black-frame detection) and encodes an MP4. Overlays: a
cursor highlight (`--cursor-style pointer|circle`, disable with
`--no-cursor`) and a banner with the current action's `label` (disable with
`--no-labels`). `--masks '[[l,t,r,b],...]'` blacks out regions. A segment
manifest `out.segments.json` records each labeled segment's frames and
timestamps next to the video:

```bash
vtcu run --script demos/demo_linux.json --mode best_effort \
    --video demo.mp4 --fps 30 --no-labels
```

## What a run writes

| Command | Where | Contents |
|---------|-------|----------|
| `observe` | `<output>/0000_observe/` (numbered per observation) | `screenshot.png`, `screenshot_annotated.png`, `ui_tree.json`, `ocr.json`, `scene.json`, `state_delta.json`, `window.json`, `candidates.json`, `AGENT_BRIEF.md` |
| `act` | `--output` (default `state/`) | the same bundle files plus `trace.jsonl` |
| `session`, `mcp`, `daemon` | `--output` (default `state/session/`) | numbered `<NNNN>_<label>/` observation bundles, `session.jsonl` (trace), `events.jsonl`, `runjournal.jsonl`, `focus-journal.jsonl`, `missions/`, `windows/` under federation, `approvals/` once an action was refused for approval. Learned selectors go to `--selector-memory` instead (default `~/.local/state/vtcu/selectors/`) |
| `run` | `--output` (default `state/run/`), `--trace PATH` | the session files above plus the JSONL trace at `--trace`; failure bundles under the script's `failure_dir` |
| `doctor --self-test` | `--output` (default `state/doctor/run-*`) | report bundle, scene text hash-only and no screenshots unless `--include-screenshots` |
| `compositor-capture` / `compositor-session` | `--output` | capture PNGs and receipts |
| `windows-topology` | `--output` | one JSON topology receipt |

`events.jsonl` is the semantic event journal: it keeps at most 2048 events in
memory and rotates the on-disk segment once it exceeds 5 MiB, keeping at most
3 archived segments. `candidates.json` holds the target map that
`click_target` and `--target` consume; target ids carry their provenance
prefix (`tree:`, `ocr:`, `vision:`, `x11:`).

`runjournal.jsonl` can be read offline, with no desktop connection:

```bash
python -m src.runjournal_tools summarize state/session/runjournal.jsonl
python -m src.runjournal_tools validate state/session/runjournal.jsonl
python -m src.runjournal_tools inspect state/session/runjournal.jsonl
python -m src.runjournal_tools diff a/runjournal.jsonl b/runjournal.jsonl
```

## Linux display profiles

The tool detects the display environment from `XDG_SESSION_TYPE`, then
`WAYLAND_DISPLAY`, then `DISPLAY`, and selects one route at runtime. The
self-test report names the resolved profile: `linux_x11`, `wslg_x11_xwayland`,
`native_wayland`, `nested_cell`, or `unknown_wayland`.

### X11 / XWayland (including WSLg)

Window enumeration is EWMH via `xdotool`; AT-SPI provides semantic discovery,
actions, and text input. Capture tries mss, then shared-memory X11, then
`xwd`. On WSLg's shared XWayland, binding a native `window_id` refuses with
`native_attribution_unavailable` before any effect (the X server cannot
attribute windows to processes in this pid namespace); the application's
published AT-SPI frame still attaches.

### Native Wayland

Portal-first and fail-closed. `windows` combines XWayland inventory (when
present) with live AT-SPI application candidates; each result carries its
exact attach object, and native clients may legitimately have no compositor
window handle. Screen capture uses the xdg-desktop-portal ScreenCast
interface and ingests its PipeWire stream; raw pointer/keyboard input uses
the RemoteDesktop portal route. Both need interactive consent, and a consent
denial, a missing interface, or a lost stream is an explicit refusal. Native
Wayland never silently falls back to `xdotool`, `xwd`, or an XWayland-only
coordinate route. Native AT-SPI events are an explicit opt-in
(`VTCU_ATSPI_EVENTS=1`); the default is fresh semantic polling. Without a
live AT-SPI provider, arbitrary native Wayland window enumeration is
unsupported.

### Nested GNOME cell

`nested-wayland-cell` runs a private GNOME/Mutter compositor so a WSLg or
headless developer can exercise the native Wayland code paths. With
`--capture-broker`, a compositor-authoritative capture broker (GNOME Shell
extension `org.vtcu.native_capture`) is staged inside the cell only; then
`compositor-capture` and `compositor-session` list, capture, and act on the
cell's exact native windows without portals or PipeWire. `--keyboard-input`
enables guarded native navigation keys inside the cell. Without the opt-in
nothing is staged and the ordinary native capture refusal stands. Both
client commands need the cell's private bus in the environment
(`DBUS_SESSION_BUS_ADDRESS=unix:path=$D/bus`, `XDG_RUNTIME_DIR=$D`, where
`$D` is the `--runtime-dir` the cell was started with) — see
[`compositor-capture`](#compositor-capture-and-compositor-session) for the
exact commands. Run the self-test against an already-running cell with
`--profile nested`; it never auto-starts a cell.

## Windows

The native Windows backend automates applications through UI Automation
(UIA), with a dedicated UIA worker subprocess (`VTCU_UIA_WORKER=1`, set
automatically for companion children).

### Federation from WSL

`session --federate-windows` (or `mcp --federate-windows`) starts the session
command under Windows Python through WSL interop and merges both desktops:
federated attach objects name platform `wslg` or `windows`, and federated
sessions add artifact-transfer, clipboard, window-correlation, and mission
commands. A selection that resolves to a WSLg RAIL mirror window is refused
before it is adopted. Federation options:
`--federate-windows` (compose this WSLg session with one native Windows
companion; cannot be combined with `--daemon-sock`); `--windows-python EXE`
(Windows Python visible through WSL interop; default `py.exe` or
`VTCU_WINDOWS_PYTHON`); `--windows-repo PATH` (repository path exposed to
the Windows child; default this checkout); `--windows-output DIR` (Windows
child state directory; default `<output>/windows`); `--windows-startup-timeout
S` (30.0); `--windows-request-timeout S` (30.0).

`windows-companion` runs the same bridge standalone: it launches the child
`session` under Windows Python and proxies its JSONL protocol over this
process's stdin/stdout. Options: `--windows-python EXE` (`py.exe` or
`VTCU_WINDOWS_PYTHON`), `--mode {exact,best_effort}` (passed to the child's
startup attach only if the child has one), `--windows-repo PATH`,
`-o/--output DIR` (default `state/windows-companion`), `--startup-timeout S`
(30.0), `--request-timeout S` (30.0).

### Companion packaging

`package-windows-companion` builds a deterministic, manifest-closed zip
(`--output` default `dist/vtcu-windows-companion.zip`; `--package-version`
default `protocol-11`). `verify-windows-companion-package` verifies an
archive and every manifest digest without extracting or executing it. The
archive installs on Windows with `packaging/windows-companion/install.ps1`;
interpreter setup steps are in
[INSTALL_REQUIREMENTS](INSTALL_REQUIREMENTS.md).

```bash
vtcu package-windows-companion -o dist/vtcu-windows-companion.zip
vtcu verify-windows-companion-package dist/vtcu-windows-companion.zip
```

### Unsupported on Windows

Attaching or switching to a WSLg RAIL mirror window is refused, as are
ungated `taskkill` and unaddressed `SendKeys` (both refused before dispatch).
Native display-topology reads (`windows-topology`, qualification subjects)
require a real Windows host; off Windows the commands report the one missing
prerequisite instead of a list of failures.

## Environment variables

Behavior toggles — values are compared case-insensitively; `0`/`off`/`no`
disable, `1`/`true`/`on`/`yes` enable. `VTCU_ATSPI_EVENTS` (default off;
`1` subscribes to native AT-SPI events on native Wayland, the default is
fresh semantic polling); `VTCU_WALK_CACHE` (default on; `off` disables the
accessibility-tree walk cache); `VTCU_LAZY_PROBES` (default on; `0` forces
eager control probing during discovery); `VT_ATSPI_FULL_PROBES` and
`VT_PROBE_AUTOMATION_IDS` (default off; `1` enables automation-id probing
for every provider); `VT_SPLICE` (default on; `0` disables incremental
subtree-splice resync between observations); `VTCU_EVENT_WAKER` (default
on; `0` disables the event-driven wait waker, falling back to polling);
`VTCU_OUTCOME_WAKER` (default on; `0` disables the action-outcome waker);
`VTCU_FLAKE_RETRY` (default on; `0` disables the transient-failure retry in
`act`); `VTCU_PERFORM_TRANSIENT_RETRY` (default on; `0` disables transient
retry in `perform`); `VTCU_EXPERIMENTAL_COORD_FAST_PATH` (default off; `1`
enables the experimental coordinate fast path); `VTCU_SAFE_MODE` (default
off; `1` enables safe-mode containment in the action safety layer).

`VTCU_ATSPI_WORKER` and `VTCU_ENABLE_WORKER_TEST_OPS` are internal. The tool
sets the first inside its own AT-SPI worker process; the second lets that
worker accept test-only operations. Do not set either.

Tunables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `VT_ATSPI_CALL_TIMEOUT_MS` | 1000 | Per-call AT-SPI timeout in the worker. |
| `VT_ATSPI_WALK_BUDGET_S` | 75 | Wall-clock cap in seconds for an AT-SPI walk. `observe` sets 30 when the variable is unset. |
| `VT_ATSPI_STARTUP_TIMEOUT_MS` | 1000 | AT-SPI worker startup timeout. |
| `VT_ATSPI_WALK_MAX_NODES` / `VT_ATSPI_WALK_MAX_DEPTH` | 1500 / 40 | Node and depth caps for a discovery walk. |
| `VT_ATSPI_WALK_MAX_DEAD_NODES` | 8 | Dead-node tolerance before a walk stops. |
| `VT_ATSPI_WALK_THREADS` | 1 | Walker threads (minimum 1). |
| `VT_ATSPI_WALK_RETRIES` / `VT_ATSPI_WALK_RETRY_BACKOFF_S` | 2 / 0.5 | Retries for a failed walk and the backoff between them. |
| `VT_OCR_THREADS` | `min(4, cpu_count)` | ONNX Runtime worker-thread cap for OCR; `0` keeps the engine default. |
| `VT_OCR_MAX_SIDE` | 1280 | Maximum longest image side (px) for OCR input. |
| `VT_OCR_REGIONS` | none | JSON list of regions to restrict OCR to. |
| `VTCU_WINDOW_GEOMETRY_TTL_MS` | 1000 | Cache lifetime (ms) for window geometry. |
| `VTCU_WINDOWS_INVENTORY_TTL_S` | 1.0 | Cache lifetime (s) for the Windows window inventory. |
| `VTCU_SCENE_AUTHORITY_LEASE_S` | 30.0 | Lease lifetime (s) for the scene authority. |
| `VTCU_COLD_START_BUDGET` | 60.0 | Seconds allowed for Windows backend cold start. |
| `VTCU_PYTHON` | current interpreter | Python executable used to spawn the Linux AT-SPI worker subprocess. |
| `VTCU_WINDOWS_PYTHON` | `py.exe` | Windows Python used by federation and the companion bridge. |
| `VTCU_UIA_WORKER` | off | `1` runs Windows UIA in a dedicated worker subprocess (companion children set this themselves). |

Timing and profiling diagnostics (all default off; `1`/`true`/`on`/`yes`
enable). Timings land in observation bundles and action receipts:
`VTCU_AUTHORITY_TIMING` (scene-authority spawn/lease), `VTCU_WALK_TIMING`
(tree-walk phases), `VTCU_INPUT_TIMING` (input route), `VTCU_WAIT_TIMING`
(wait/waker), `VTCU_CAPTURE_TIMING` (capture phases in state bundles),
`VTCU_PROC_TIMING` (per-subprocess call counters),
`VTCU_ACT_PROFILE` (per-action timing object in the action receipt).

OpenTelemetry export: `VTCU_OTEL_EXPORT` (default off; `1` enables span
export), `VTCU_OTEL_ENDPOINT` (collector endpoint), `VTCU_OTEL_SERVICE_NAME`
(default `vtcu-desktop-session`).

Set by the nested-cell launcher, not normally by users:
`VTCU_NATIVE_CAPTURE_CELL` (gates the capture-broker extension and the
`compositor_*` commands to the private cell), `VTCU_NATIVE_KEYBOARD_CELL`
(gates the cell's guarded native keyboard input), `VT_MACHINE_MODE` (marks
the deterministic nested-cell environment).

Test and qualification harnesses only (production keeps these unset):
`VTCU_QUALIFICATION_WATCHER_FAULT`, `VTCU_QUALIFICATION_NATIVE_READBACK`,
`VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT` and
`VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT_ARMED`.

The tool also sets a group of `VTCU_*` variables purely as inter-process
plumbing for its own child processes (`VTCU_CRED_TOKEN`, `VTCU_CRED_MAP_FD`,
`VTCU_MINTER_FD`, `VTCU_HELPER_DOMAIN_FD`, `VTCU_SLOT_*`, `VTCU_HOLD_*`,
`VTCU_OWNER_RESUME`, `VTCU_GRANT_REVOCATION_FDS`, `VTCU_FOCUS_JOURNAL`,
`VTCU_L6_APP_*`); setting them by hand from outside has no supported
meaning.

## Safety

Every mutating command that goes through a session (`act`, `type`,
`perform`, `fill_form`, and scripted `run` actions, which are dispatched as
`act`) is evaluated by the action risk classifier (`src/safety/`) before
dispatch:

| Tier | Class | Examples of what lands here |
|------|-------|------------------------------|
| 0 | Read-only | `observe`, `find`, `status`, `windows`, `history` |
| 1 | Low-risk mutation | `click`, `type`, `scroll`, `select`, `wait_for`, `recover` |
| 2 | Medium | non-destructive app-state shifts |
| 3 | High | destructive or privilege-touching actions |
| 4 | Prohibited | always refused |

Tier-3 command patterns (`sudo`, `su`, a recursive `rm` on a relative path
such as `rm -rf build` or `rm -fr ~/x`, `killall`, `pkill -9`,
`systemctl stop/disable/mask/restart`, `apt remove/purge`, `pip uninstall`,
`chmod`/`chown` on absolute paths, `mount`/`umount`, `iptables`, `ufw`) and
destructive target names (`delete`, `remove`, `drop`, `purge`, `clear all`,
`format`, `reset system`, `factory reset`, `sudo`, `privilege`, `erase`,
`wipe`, `destroy`, `uninstall`, `install`, `revert`, `remediate`,
`auto fix`) are refused until an operator approves the action. A target
name matches on whole words: `Format painter` does, `Information` and
`Dropdown` do not. Common words such as `clear`, `reset`, `close` and
`replace` are not on the list, nor are `discard` and `overwrite`, which
answer a question the application itself asks.
The name is that of the control the action resolves to in the session's
latest observation, however the request addresses it: a query by role and
index, an id, or a point on the control is refused like a query by name. So
are the names a request carries itself (`name`, `automation_id`, the text of
`click_text`, the last item of a menu path, the option a selection picks).
Text to type or to compare is not a name.
Only a command the action runs is matched. A button, a menu item, a check
box, an option of a combo box, and any control whose role the observation
does not know are commands, and a click on a button's caption or icon is a
click on the button. A table cell, a text, a panel, a tab and an item of a
plain list are data: a click on one is not held for a word it shows, unless
it publishes an action that runs something. `hover`, `expand` and
`collapse` run nothing and are not held; `focus` is, since a key press is
not checked against the control that has focus.
With no observation to read (a session before its first `observe`, and
every `run`), only the request's own names are checked, and a point on
something the observation does not name is let through.
Tier-4 patterns are refused whatever was approved: `mkfs`, `dd if=`, writes
to raw disks, a recursive `rm` on any absolute path (`rm -rf /home/me/x`
as well as `rm -rf /`), `chmod 777` on any absolute path, `/etc/shadow` or
`/etc/sudoers`, `shutdown`/`reboot`/`halt`, `fdisk`/`parted`/`gparted`,
`cryptsetup`, `nsenter`/`unshare`/`nsjail`, fork bombs, and the tool's own
`approve` command.
An `rm` is recursive however its flag is spelled: `-r` or `-R`, inside a
cluster such as `-rf`, `-fr` or `-rfv`, as a separate `-r -f`, or
`--recursive`, before or after the paths.

A blocked action returns status `risk_policy_blocked` with the verdict
(`tier`, `rule_id`, `reason`); it performs nothing, and in scripted runs the
entry is logged with status `risk_policy_blocked` and fails the run. `run`
and `act` print the `approve` command for it on stderr.

When a name is why the action is held, the verdict says which control and
which word: `target_name` (its label), `target_role` (such as `button`),
`target_kind` (`command`) and `keyword` (such as `delete`), and `reason`
puts them in a sentence. A click on a button's caption names the button.
When no observation holds the control, `target_role` and `target_kind` are
null and `keyword` is the word in the request's own name.

### Approving a refused action

A tier-3 refusal also carries `approval_request`: an `id`, the seconds it
stays open (`expires_in`, 900), what an approval covers (`scope`: this
exact action, one use), and a sentence saying what to do.

1. The session writes what it refused to
   `<output>/approvals/pending/<id>.json`: the action, the control's name
   when it resolved one, the rule and the reason.
2. The operator reads it with `python -m src approve --output <output>` and
   approves it with `python -m src approve <id> --output <output>`.
3. The caller sends the same call again. The session lets it through and
   uses the approval up; the next identical call is refused again.

An approval names one exact action. The id is the head of a digest of the
action as the session classifies it, so a different target, selector or
text is a different request. A `perform` step is approved the same way; the
plan is then sent again and runs from its first step. An approval not used
within its `--ttl` expires, as does a request not approved within 15
minutes. `<output>/approvals/log.jsonl` records each request, approval and
use.

This is a second step for a person, not a boundary. Another process of the
same user can write the approval files.
A caller embedding the session in Python can instead pass `approval_token`,
a one-use token from `ActionRiskClassifier.issue_approval(action)` that
expires after 60 seconds.

### Saying before the run what to hold and what to allow

The word list knows no application. A button named "Fix it" changes a
firewall and carries no word on the list; a menu item named "Delete Line"
carries one and may be the whole task. The operator says so in a file,
named when the session starts:

```bash
python -m src mcp --risk-policy ~/operator/vtle.risk-policy.json --output state/
```

```json
{
  "schema": "vtcu.risk_policy/1",
  "hold": [
    {"label": "Fix it", "role": "button"},
    {"label": "Suppress *"}
  ],
  "allow": [
    {"label": "Delete Line", "role": "menu item"}
  ]
}
```

- `hold`: an action that runs a control with this label is refused until an
  operator approves it, exactly like a control the word list holds; the
  verdict's `rule_id` is `RULE_OPERATOR_HOLD`. A label is matched whole,
  whatever its case; `*` stands for any text. With a `role` the entry holds
  that role; without one it holds commands, not rows or texts.
- `allow`: a control with exactly this `role` and `label` is not held for a
  word in its name, for the whole session and with no approval. It needs
  the control in the session's latest observation: a bare name, before the
  first observation or in `run`, is still held. It allows the control, not
  what is typed into it: `sudo` typed there is held as everywhere.
- A control the file both holds and allows is held.
- The file is read once. Anything in it that is not understood refuses the
  whole file and the session does not start. A change needs a new session.
- `session`, `mcp` and `daemon` take `--risk-policy`. No tool takes it in a
  request, and a request that carries the file's path or its name, in
  typed text, a launch argument or the name of a control, is refused with
  `RULE_OPERATOR_POLICY_FILE` and cannot be approved. So the file's name
  needs 8 characters or more, and should be one no other text contains.

The file applies to every window the session binds. Keep it where neither
the application nor the agent's other tools can write: the tool refuses
requests that name it and does nothing about other programs.

Two further gates sit beside the
classifier: resource policy blocks mutation with `resource_policy_blocked`
when host memory/CPU/disk pressure exceeds 90/95/95 percent, and mode
authorization still applies — every effect needs its `--mode`, and refusals
(`mode_required`, `route_unqualified`, `authority_*`) happen before any
safety-relevant dispatch. `VTCU_SAFE_MODE=1` enables the containment checks
for terminal launches and command execution.

## Troubleshooting

### `doctor --self-test --json` — prove what works here

```bash
python -m src doctor --self-test --json
```

Every check is a receipt with a verdict:

| Verdict | Meaning |
|---------|---------|
| `pass` | The check succeeded on this host. |
| `pass_refused` | The detected profile cannot have this route (portal ScreenCast on WSLg, X11 window binding on WSLg); the probe's honesty is what passed. Never a red mark. |
| `fail` | The check failed; a repair is needed. |
| `not_run` | The check did not run; always carries a reason. |

Exit codes: `0` all checks pass or pass-refused; `1` at least one `fail`;
`2` environment refusal (for example the command refuses to run inside
pytest-xdist workers, or the interpreter is not on Linux). The report ends
with `repair_hints`: for failed checks it repeats the check's own reason; for
missing dependencies it names the exact package or tool to install (e.g.
`python3-gi python3-pyatspi`, `gir1.2-gtk-4.0`, `xdotool x11-apps`, or the
portal backend matching the detected compositor). `--include-screenshots`
keeps frames in the bundle, `--deep` exercises a real portal consent (a
person must approve it), `--profile host|nested` pins the environment.

### `capabilities` — what can this installation reach

`python -m src capabilities` prints `support_claim` (which cell this host
resolves to), the per-axis `axes` and `limitations` (what is refused here),
and `surfaces` (the reachable command surface).

### Common failures

| Symptom | Cause and fix |
|---------|---------------|
| `mss black frame, no xwd window` | No framebuffer reader and no managed window to capture. Make sure the target window exists and is visible; add `find_window` at the script start. |
| `xwd fallback: failed to decode captured image` | `xwd` or `convert` is missing. Install `x11-apps` and `imagemagick`. |
| Visual match returns nothing | Solid-color templates never match — crop a region with edges, text, or icons; lower `confidence` toward 0.7–0.8; add a `wait` before the action; set `multiscale: true` under DPI scaling. |
| `BadWindow (invalid Window parameter)` | The cached window id is stale because the app restarted. Re-run `find_window` / `windows` and attach again. |
| `action refused (mode_required)` | The command needs an explicit `--mode`; pass `--mode best_effort`. |
| `action refused (route_unqualified)` | `--mode exact` was requested; the registry grants no exact route today. Use `best_effort`. |
| `action refused (attached_visual_input_unavailable)` | The session is attached to a window and the action is pixel-derived. Use a semantic selector (`automation_id`, name/role, `query`, or a `target` id) instead. |
| `action refused (native_attribution_unavailable)` | WSLg cannot attribute native X11 windows to processes. Attach through the application's published AT-SPI frame. |
| `observe` times out | The partial bundle path is printed; rerun with a larger `--timeout` or after the target window is up. |
| A run stopped after a close action | The close's outcome could not be established, so later actions were refused for safety. Check the window state and restart the script from a known point. |
| `doctor --self-test` exit 2 | Environment refusal — read the report's reason (parallel worker guard, non-Linux interpreter). |
| `windows` answers `accessibility_inventory_failed` with a process id under `inventory.unread_applications.unresponsive` | A registered application has stopped answering accessibility calls. Find it with `ps -p <pid>`. On Ubuntu 26.04 it is usually `xdg-desktop-portal-gtk`: `at-spi2-core` before upstream commit `eafb9c13` leaves 3 descriptors open in every GTK 3 application for each accessibility client that connects and exits, and that service jams at 1,024. Each tool process is one such client, so a long-lived `session`, `mcp` or `daemon` costs far less than one command per call. Fix: `systemctl --user restart xdg-desktop-portal-gtk.service`, then repeat `windows`. |

For a failed trace, `vtcu suggest --trace <trace.jsonl>` prints a markdown
repair proposal derived from the recorded failure; for unwanted label banners
in a recording, re-run `run` with `--no-labels`.

## Related documents

- [ARCHITECTURE](ARCHITECTURE.md) — platform, selector strategy, authority design.
- [SESSION_PROTOCOL](SESSION_PROTOCOL.md) — the JSONL wire contract.
- [AGENT_QUICKSTART](AGENT_QUICKSTART.md) — shortest MCP path for an agent.
- [INSTALL_REQUIREMENTS](INSTALL_REQUIREMENTS.md) — install, native helpers, Windows companion setup.
- [SCHEMA_REGISTRY](SCHEMA_REGISTRY.md) — receipt and journal schemas.
- [TEST_PYRAMID](TEST_PYRAMID.md) — test lanes and the host lock.
- [DEVELOPMENT](DEVELOPMENT.md) — development workflow.
- [CELL_A2_INTEGRATION](CELL_A2_INTEGRATION.md) — secure-cell launch integration.
