# Agent Quickstart

The shortest path for an AI agent that drives a desktop through the MCP
server: start it, call `windows`, attach, then `observe`/`act`/`type`. The
server speaks MCP (JSON-RPC 2.0) and serves the bounded default surface of 14
agent tools; wire contract: [`SESSION_PROTOCOL.md`](SESSION_PROTOCOL.md).

## Start the server

```bash
# Cold start: serve unattached; the agent attaches with tools.
.venv/bin/python -m src mcp --output state/

# Pre-attached: any startup selector requires --mode; the server exits without it.
.venv/bin/python -m src mcp --window-id 6291471 --mode best_effort --output state/
```

Options that matter to an agent (from the `mcp` parser in `src/cli.py`):

| Option | Meaning |
| --- | --- |
| `--window-id ID` | Startup selector: native window id. Siblings: `--active`, `--title`, `--title-re`, `--automation-id`, `--exe`, `--pid`. |
| `--mode exact\|best_effort` | Mode of the startup attach only; required with any startup selector. Later calls carry their own `mode`. |
| `--output DIR` | Numbered observations and session trace (default `state/session/`). |
| `--goal TEXT` | Declare the task goal at startup; same ledger as a first `goal` call. |
| `--full-tool-surface` | Add diagnostic and low-level scene-query tools to the bounded agent surface. |
| `--federate-windows` | Compose with one native Windows companion; attach objects then name `platform` `wslg` or `windows`. |
| `--windows-python`, `--windows-repo`, `--windows-output` | Windows child interpreter (default `py.exe`, env `VTCU_WINDOWS_PYTHON`), repo path, state directory. |

## The agent tools

The default surface is exactly `AGENT_TOOL_NAMES` in `src/mcp_surface.py`: 14 tools.

| Tool | Purpose | Argument to remember |
| --- | --- | --- |
| `goal` | Declare the session goal once; the task ledger rides every later response. | `goal` (max 240 chars); no arguments reads it, `{"clear": true}` drops it. |
| `windows` | Native window inventory: desktop-wide while unattached, the attached application's windows otherwise (`desktop: true` forces desktop-wide). | Call with `{}`; keep each row's `attach` object unchanged. |
| `attach` | Attach to, switch to, or launch one window; post-attach observation by default (`observe: true`). | The chosen `windows[].attach` value unchanged, plus your own `mode`. |
| `brief` | Re-orientation without a screenshot, with freshness receipts. | `navigation` (required on this surface). |
| `find` | Bounded semantic search without changing attachment. | `query` (or `handle`); `mode` only with `realization.enabled: true`. |
| `navigation_route` | Deterministic, non-executing route proposal for a semantic goal. | `goal`, `scope`, `source_brief_revision`, `budget` (all required). |
| `observe` | Capture a numbered state bundle (screenshot, UI tree, OCR, scene graph); summary includes `state_delta`. | Call with `{}` after any scene change you did not cause. |
| `act` | Validate and execute one script action (`click_target`, `press_key`, ...). | `action.type`; `mode`. |
| `type` | Enter or replace text with native readback verification, optionally submitting in the same transaction. | `text`; one of `query`/`target`/`handle`; `mode`. |
| `recover` | Re-sync the active window, dismiss unexpected dialogs, re-observe. | `mode`; optional `dismiss`, `close`, `max_dismiss`. |
| `scroll_into_view` | Scroll a node fully into its scroller's viewport without acting on it; result carries `fully_visible`. | `query`, `target`, or `handle`; `mode`. |
| `wait_delta` | Block on native desktop events until quiescent, then patch or resync the scene. | Use instead of sleeping; optional `expect` postcondition. |
| `ancestor_path` | Ancestor chain of a scene node, for disambiguation. | `node_id`. |
| `close` | Flush the trace, end the session, stop the server. | Call with `{}`; takes no `mode`. |

`verbosity` is fixed to `compact`. Semantic queries share one shape:
`{name, label_text, role, within, above, below, left_of, right_of, index}`;
`role` takes the normalized role (`button`, `edit`, `list item`); `within`
alone lists what a container holds.

## `mode` on every effectful call

`attach`, `act`, `type`, `recover`, and `scroll_into_view` require a
top-level `mode`:

- `"best_effort"` runs the positively selected legacy cascade (AT-SPI
  actions, then coordinate/keyboard injection); it claims no exact recipient.
- `"exact"` refuses on this build: the route registry is empty, so every
  exact request refuses `route_unqualified` before any effect. A refused
  exact call never downgrades; start a new call.

Omission refuses `mode_required`, never read as `best_effort`. Read-only
calls (`windows`, `observe`, `brief`, `find`, `wait_delta`, `ancestor_path`,
`navigation_route`) take no `mode`; `find` needs one only with
`realization.enabled: true`, because a realizing find scrolls.

## Cold start

1. Call `windows` with `{}`. Rows carry `window_id`, `title`, `focused`,
   `pid`, `pid_source`, and an `attach` object such as `{"window_id": 6291471}`.
2. Call `attach` with that row's `attach` value as the complete input,
   unchanged, exact JSON types preserved, plus `mode`. The native window id
   is the identity; `pid` values are diagnostics, never reused across
   sandboxes.
3. To switch windows, call `windows` again and pass another row's `attach`
   object. Attaching never replaces the backend or known-window history.

A `windows` reply with `status: "partial"` and `inventory_complete: false` is
an error result: the accessibility registry could not be read
(`inventory.accessibility: "failed"`) or lists applications whose windows it
did not read (`"incomplete"`, under `inventory.unread_applications`). Returned
rows are real and attachable; a missing window is not ruled out.
`retry_allowed` is `true` and `next.command` names `windows`: call it again.

## Text entry

Text entry is `type`, one verified transaction that reads the payload back
from the input:

- Address the input with `query` (or `target`/`handle`); pass the complete
  payload as `text`, byte-exact (tabs and any requested final newline).
- `replace` defaults to `true` (whole-value replacement); `replace: false`
  appends; `replace: {"match": "<exact existing text>"}` replaces one unique
  occurrence and refuses when the match is absent or occurs more than once.
- Add `submit` in the same call only when submission is intended:
  `{"button": {...}}` (preferred) or `{"key": "Return"}`. A `brief` landmark
  advertising `enter_text` may carry a `submit` button; pass it unchanged.
  A landmark of the group `data` names a grid in view; send its `read` to
  list the rows.
- Never split a submission into a `type` call and a separate click: an
  applied write must not be replayed, and entry verification proves nothing
  about submission. Optional `expect` is checked against that transition.

## Re-observe before addressing

`act` and `type` re-observe by default and resolve targets against the latest
observation. After any view-changing action, work from the returned
post-action observation, or call `observe` (or `wait_delta`) to re-sync.
Stale targets do not match the new scene and refuse before dispatch. Never
sleep: `wait_delta` blocks on native events until quiescent, and where the
application sends none it reads the window until it has changed and is
still, and says what appeared.

## Reading a refusal

A refused call dispatched nothing and returns:

```json
{
  "status": "refused",
  "outcome": "not_applied",
  "error": "mode_required",
  "refusal": {"code": "mode_required", "message": "...", "requested_mode": null, "retryable": false},
  "next": {"command": null, "reason": "Repeat the same request with mode: \"best_effort\" ..."}
}
```

- `refusal.code` (repeated as `error`): the refusal class, for example
  `mode_required`, `mode_invalid`, `route_unqualified`, `exact_binding_stale`.
- `refusal.message`: the cause, as a sentence.
- `refusal.retryable`: whether resending the same request can succeed; `false`
  on admission refusals and stale bindings — re-observe, then retry fresh.
- `next.command` and `next.reason`: the offered next operation (for example
  `windows` to re-select a window); `command: null` means start a new one.

A high-risk action (a control named `Delete ...`, text such as `sudo ...`)
returns `status: "risk_policy_blocked"` instead. When it carries
`approval_request`, give its `id` to the operator; after they approve it,
send the same call again, unchanged. You cannot approve it yourself, and a
changed call is a new request.

## Worked example

One session, realistic arguments from the tool schemas (`tool  arguments`):

```text
windows  {}
attach   {"window_id": 6291471, "mode": "best_effort"}
goal     {"goal": "Save a Firewall profile named Work laptop"}
act      {"mode": "best_effort", "action": {"type": "click_target", "query": {"name": "Firewall", "role": "button"}}}
type     {"mode": "best_effort", "query": {"name": "Profile name", "role": "edit"}, "text": "Work laptop", "submit": {"button": {"name": "Save", "role": "button"}}}
```

For the standalone CLI and the operator-facing JSONL surface, see
[`USER_GUIDE.md`](USER_GUIDE.md).
