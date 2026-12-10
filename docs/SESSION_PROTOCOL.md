# Session Protocol

The JSONL session wire contract: one persistent desktop session behind one
stdin/stdout (or Unix-socket) stream of JSON requests. Derived from
`src/session.py`, `src/session_dispatch.py`, `src/session_common.py`,
`src/session_authority.py`, `src/session_exact_binding.py`,
`src/session_observe.py`, `src/session_act.py`, `src/session_perform.py`,
`src/platform/authority.py`, `src/sdk/client.py`, `src/sdk/daemon_server.py`
and `src/sdk/federated_client.py`.

For the shortest cold-agent path see [AGENT_QUICKSTART.md](AGENT_QUICKSTART.md);
for CLI usage beyond starting a session see [USER_GUIDE.md](USER_GUIDE.md);
for design background see [ARCHITECTURE.md](ARCHITECTURE.md). Schema
constants are tabulated in [SCHEMA_REGISTRY.md](SCHEMA_REGISTRY.md).

## 1. Transport and envelope

### Starting a session

```bash
.venv/bin/python -m src session --output state/session/
.venv/bin/python -m src session --title-re "VulcansTrace" --mode best_effort
```

`python -m src session` options (`src/cli.py`, `_add_session_args`):

| Option | Type / default | Meaning |
|---|---|---|
| `--daemon-sock PATH` | none | Talk to an existing daemon socket instead of spawning the session in-process. Cannot be combined with `--federate-windows`. |
| `--mode {exact,best_effort}` | none | Authorization mode for the startup attach. Required whenever a startup selector is given; omission is never read as best-effort. |
| `--pid N` | none | Startup attach selector: process ID. |
| `--window-id ID` | none | Startup attach selector: native window ID. |
| `--active` | flag | Startup attach selector: the currently active native window. |
| `--exe PATH` | none | Startup attach selector: launch this executable. |
| `--title TEXT` | none | Startup attach selector: exact window title. |
| `--title-re REGEX` | none | Startup attach selector: window title regex. |
| `--automation-id ID` | none | Startup attach selector: window automation ID. |
| `--launch-wait SECONDS` | `3.0` | Wait after a startup launch. |
| `--output`, `-o DIR` | `state/session/` | Numbered observation bundles, traces and journals. |
| `--settle SECONDS` | `1.0` | Default delay after each action before observation. |
| `--ocr-confidence FLOAT` | `0.5` | Minimum OCR confidence. |
| `--no-annotate` | flag | Skip annotated screenshots. |
| `--no-initial-observe` | flag | Start without capturing the initial state. |
| `--verbosity {compact,full}` | `compact` | Response detail for observe/act. |
| `--selector-memory DIR` | `$XDG_STATE_HOME/vtcu/selectors/`, else `~/.local/state/vtcu/selectors/` | Per-app learned-selector store. A failed write leaves the action's result as it is and adds a `warning`. |
| `--no-selector-memory` | flag | Disable learned selector recording and recall. |
| `--x11-passive-proof` | flag | Private-Xvfb proof session only; cold, local, stdio, no federation and no startup selector. |

Federation options (`--federate-windows` and its Windows-companion flags) are
covered in [Windows federation](#7-windows-federation).

### Wire framing

The first stdout line is a `ready` event; after that, write one JSON request
object per line on stdin and read one JSON response object per line on
stdout. Blank lines are skipped. A successful `close` request ends the loop
after its response; EOF ends it too.

```json
{"event":"ready","ok":true,"protocol":11,"result":{"status":{ },"observation":{ }}}
```

`observation` is `null` unless a startup attach succeeded and an initial
observation ran (suppressed by `--no-initial-observe`).

Request fields:

| Field | Required | Meaning |
|---|---|---|
| `command` | yes | Command name. A missing, empty or non-string command fails with `ValueError` ("request must name a command"). |
| `id` | no | Any JSON value; echoed on the response. A request without `id` is answered with `"id": ""`. |
| `client_protocol` | no | Client protocol version, checked by `hello`. |
| `transport` | no | Stamped by the transport (`"stdio"`); a caller-sent value is overwritten. |
| everything else | — | Passed to the command handler as flat arguments. |

`act` takes an envelope: `{"action": {"type": ..., ...}}`. A flattened form
(`{"type": "press_key", ...}` beside `action`) is refused with a message that
names the correction. `attach` fields are flat (see
[Attachment](#4-attachment)); a selector wrapped under a key is refused with a
`next` that carries the corrected flat request.

Response envelopes (`src/sdk/client.py`, `response_to_wire`):

```json
{"id":"1","ok":true,"protocol":11,"result":{ }}
{"id":"2","ok":false,"protocol":11,
 "error":{"type":"Refused","message":"...","code":"mode_required","retryable":false},
 "result":{"status":"refused","outcome":"not_applied","refusal":{ }}}
```

- Every envelope carries top-level `"protocol"` (`DesktopSession.PROTOCOL_VERSION`).
- Success: `"ok": true` and `result`.
- Failure: `"ok": false`, `error` (`type`, `message`, and `code` /
  `retryable` when the failure names them), and `result` carrying the
  session's own result whenever one exists.
- Statuses treated as failures: `error`, `action_failed`,
  `expectation_failed`, `failed`, `partial`, `refused`. A `refused` or
  `error` status keeps its result attached and sets
  `error.type` to `"Refused"` or `"ActionFailed"`, `error.code` from the
  result's `error`/`refusal.code`, and `retryable: false`.
- A raised exception produces `error.type` equal to the exception class name
  (for example `ScriptError`, `ValueError`, `ProtocolError`); when execution
  evidence or an operation receipt rode the exception it is merged into the
  published envelope.

`observe` responses additionally carry `protocol_timing`
(`parse_ms`, `dispatch_ms`, `wire_ms`) on the envelope and `session_timing`
(`journal_request_ms`, `dispatch_ms`, `journal_response_ms`) in the result.

### Verbosity

`compact` (default) and `full` (`DesktopSession.VERBOSITY_LEVELS`). The
session default is `--verbosity`; a request may pass `"verbosity"` on
`observe`, `act`, `type`, `fill_form`, `perform`, `recover`,
`scroll_into_view`, `wait_for`, `wait_delta` and `attach`. An unknown value
raises `ScriptError`. Compact projections bound target lists to
agent-consumable deltas; `full` returns the complete maps.

### Protocol version negotiation

- `DesktopSession.PROTOCOL_VERSION` is `11`; `MIN_CLIENT_PROTOCOL` is `1`.
- Send `{"id":"0","command":"hello","client_protocol":11}` first. `hello` is
  a non-advertised transport command; the daemon requires it before any
  desktop dispatch.
- A declared `client_protocol` below `MIN_CLIENT_PROTOCOL` fails with
  `ProtocolError`. One newer than the server is served with `compat:
  "newer-than-server"` and a `warning` (newer commands will fail as
  unknown). No declaration answers `compat: "undeclared"`.

`hello` result fields: `status`, `protocol`, `min_client_protocol`,
`commands` (the advertised command surface of this process),
`client_protocol`, `compat`, `runtime_provenance`, and
`qualification_commands` (present only when the qualification fault surface
is armed via `VTCU_QUALIFICATION_WATCHER_FAULT=1`).

### Session output files

All under `--output`: `session.jsonl` (trace), `runjournal.jsonl`
(request/response journal), `events.jsonl` (semantic event journal, rotated
at 5 MiB keeping 3 archives), numbered `<NNNN>_<label>/` observation bundles
and `latest.json` (written by full observations only), `failures/`,
`focus-journal.jsonl`, and learned selectors under `--selector-memory`.
`state/` is run output and is git-ignored.

### Daemon transport

```bash
.venv/bin/python -m src daemon --output state/session/
```

| Option | Default | Meaning |
|---|---|---|
| `--runtime-dir DIR` | `$XDG_RUNTIME_DIR` | Runtime root; the socket lives under `vtcu/`. |
| `--socket-name NAME` | `daemon.sock` | Socket file name. |
| `--generation N` | `1` | Runtime generation stamped in the version file. |
| `--max-in-flight N` | `8` | Concurrent request frames. |

- The socket is `AF_UNIX`, mode `0600`, same-user only. Peer-credential
  drift refuses with `permission_drift`.
- A desktop command before a successful `hello` is refused
  `version_mismatch`. A client that handshakes at generation N is refused
  `stale_generation` after a restart advances it.
- Meta commands usable before handshake: `hello`, `__health`, `__readiness`,
  `__version`, `__metrics`, `__cancel`, `close`.
- One dispatch lock serializes all session dispatch. `__readiness` answers
  desktop readiness (attached and responsive); while a request is being
  dispatched it answers the last value it read with `"busy": true`.
- One request frame is at most 16 MiB (`MAX_FRAME_BYTES`); larger frames are
  refused `backpressure` and dropped.
- `__cancel` is sent on a side connection (the request's own connection may
  be blocked in dispatch) and revokes the running operation's grant before
  `accepted` is answered; see [Cancellation](#cancellation).
- On stop, dispatch drains for up to five seconds. A request that outlives
  the drain is neither interrupted nor answered: its connection ends with
  the process, the client's call raises `ConnectionError`, and the `daemon`
  command still exits 0 with a stderr note that the session was not torn
  down under a running request.

## 2. Operation mode

Every effectful request names `mode`: `"exact"` or `"best_effort"`
(`src/platform/authority.py`, `MODE_FIELD`, `OperationMode`). Omission is
refused `mode_required`; any other value is refused `mode_invalid`. Nothing
defaults it, and a refused exact request never becomes best-effort: a caller
that accepts best-effort automation starts a new request that says so.

Effectful commands and the conditions that make them effectful:

| Command | Effectful when |
|---|---|
| `act` | always (read-only action types still run under a grant; their effect list is empty) |
| `type` | always |
| `fill_form` | always |
| `perform` | always |
| `recover` | always |
| `scroll_into_view` | always |
| `find` | `realization.enabled` is `true` |
| `attach` | always (`exe` makes it a launch) |
| `activate` | always |
| `launch` | always |
| `close_launch` | always |
| `close_activation` | always |

(`compositor_click`/`compositor_key`/`compositor_invoke`/`compositor_focus`
are MCP compositor tools, not commands of this JSONL protocol; they follow
the same mode contract on their own surface — see
[AGENT_QUICKSTART.md](AGENT_QUICKSTART.md).)

- `best_effort` runs the positively selected automation cascade (AT-SPI
  provider calls first, then coordinate/keyboard injection). Its grant lists
  the effects the cascade may produce; its receipt names no authoritative
  recipient (`exact_recipient_claimed: false`), because a dispatched input
  proves invocation, not delivery to the window the request named.
- `exact` executes only through a route whose qualification the registry
  lists, with an authoritative recipient. The qualification registry is deny-by-default and
  no route is listed for exact execution, so every exact request refuses
  `route_unqualified` before any preparation, input, probe, grab, clipboard
  or focus effect, and before the binding is probed. The refusal's `next`
  explains that the caller must start a new operation with
  `mode: "best_effort"` if that is acceptable.
- A startup attach (`--pid/--window-id/--active/--exe/--title/--title-re/
  --automation-id`) is itself an effectful operation: `--mode` is required
  exactly when a selector is given.

An exact-attached session may make a best-effort request; it inherits no
exact authority from its binding.

### The `authorization` receipt

Every granted effectful response carries an `authorization` receipt that
keeps the decision apart from the outcome. Fields
(`src/platform/authority.py`, `build_receipt`):

| Field | Meaning |
|---|---|
| `protocol_version` | `"vtcu.operation_grant/1"`. |
| `request_id`, `grant_id` | Grant identity, or `null` when denied. |
| `requested_mode` | The mode the request named. |
| `decision` | `granted` or `denied`. |
| `denial` | Typed denial (`code`, `message`, `route_id`?, `qualification`?) or `null`. |
| `route_id` | The route the grant (or would-have) used; best-effort grants use `backend.best_effort_cascade`. |
| `qualification` | `id`, `version`, `status`, `best_effort` of the route's registry entry. |
| `target` | `intended` (the recipient identity the grant bound) and `authoritative` (always `null`). |
| `environment`, `provider` | Host/back-end identity facts the grant was issued against. |
| `effects` | One row per effect an effect sink recorded: `sequence`, `kind`, `role` (`preparation`/`primary`/`cleanup`), `acknowledgement`, `outcome` (`not_applied`/`may_have_applied`/`applied` — never reverted), `material`, `at`, plus sink-specific detail. Rows read in host chronology. |
| `primary_outcome` | `applied`, `not_applied`, `refused`, `partial`, or `unknown_completion`. |
| `applied_prefix` | Sequences of effects that applied or may have applied. |
| `uncertainty` | `null`, or `{cause, effects:[sequence...]}` naming the effect(s) whose outcome is not known. |
| `retry_safe` | `true` only when nothing applied, nothing may have applied and nothing was interrupted or reported unknown: a replay would duplicate nothing. |
| `requested_mutation_applied` | `true`/`false` from the operation's own verdict, `null` when it does not know or when effects supersede or do not support the verdict. Effect evidence alone never promotes it to `true`. |
| `completion_source` | `operation_verdict`, `operation_verdict:unknown`, `operation_verdict:superseded_by_effects`, `operation_verdict:unsupported_by_effects`, or `effects_only`. |
| `exact_recipient_claimed` | Always `false`: best-effort grants claim no authoritative recipient. |
| `mutated_effect_kinds` | Sorted kinds of the applied prefix. |
| `owned_resources` | Per owned resource: `family`, `name`, `released`. |
| `derived_material` | Composed-text derivations recorded for this operation. |
| `plan_cursor` | `perform` plan cursor, or `null`. |
| `interrupted` | Present when the operation unwound (error/cancellation). |
| `remote_retirement` | Worker-side grant retirement: `confirmed`, `not_bound`, `worker_gone`, `worker_terminated`, or `unreachable`. |
| `revoked` | Present when the grant ended by cancellation. |
| `helper_domain` | Present when a helper domain existed or its closure is not confirmed: `{protocol, scope, status, owner, epoch, supervisor, fence, materialized, domain, members, descendants_reaped, evidence, restoration_claimed, quiescence_claimed, held_input?, reasons?}`. |

`requested_mutation_applied` rules worth programming against:

- The response's own `outcome` decides it: `applied` → `true`,
  `not_applied` → `false`, `unknown` → `null` with
  `primary_outcome: unknown_completion` even when every primary effect
  acknowledged (an applied prefix is not completion).
- A response with no verdict stays `null` — never promoted to `true` from
  effect rows.
- A refusal raised after an effect reports `outcome: "unknown"` with the
  earlier effects standing; a refusal before any effect is the ordinary
  `not_applied` refusal.
- A mutation whose completion is uncertain ends the operation unknown and
  latched: no second route, no fallback tier, no further effect under the
  same grant.

### Grant binding and cleanup

- The grant binds the request's material: text verbatim, coordinates, key,
  button, count, selectors, and for `perform` the ordered plan. A sink that
  would act on a value the request fixed differently refuses
  `authority_argument_mismatch` before the effect. Text an operation
  composes (a `replace: {"match": ...}` splice, an append) crosses as a
  recorded derivation the sink re-verifies.
- Cleanup effects (modifier/button release, clipboard restore, return to the
  bound window) run only for a concrete resource the same operation acquired
  and still owns, and only when its present state proves that. A clipboard
  another actor wrote since — text or not — is left alone
  (`cleanup_ownership_lost`); a clipboard whose state could not be read is
  left alone too (`cleanup_ownership_unproven`). A restore presenting any
  text other than the displaced value refuses `cleanup_unauthorized` and
  writes nothing.
- At the end of the operation the grant is retired locally and at the AT-SPI
  worker before the receipt is built, so the receipt carries
  `remote_retirement`. No later dispatch of a retired grant executes; a
  worker replaced or gone after admission ends the operation's authority for
  every remaining effect (`authority_stale`).

### Cancellation

A daemon request cancelled through `__cancel` revokes the grant of the
operation that request is executing before `accepted` is answered: first in
the session's ledger, then in the AT-SPI worker over its revocation channel.
An effect is either recorded before the revocation (it settles as it would
have) or refused after it with `authority_revoked` — no effect row, no
invocation. Cleanup is an effect: a cancelled operation releases nothing it
holds, and its receipt's `owned_resources` names what is still held
(`released: false`). No later operation can release it; an operator has to,
outside this tool. Revocation orders admissions, not physical invocations:
an effect recorded before it may still be mid-invocation, and the reply's
`effects_admitted` counts it. A request cancelled before admission is issued
no grant (an `authority_revoked` denial). The `__cancel` result carries
`revocation: {revoked, cause, reason, at, grants: [{grant_id,
effects_admitted, worker: {outcome, effects_admitted}}]}` where `outcome`
uses the retirement vocabulary; `worker_terminated` means the worker did not
acknowledge within 3 s and was terminated first. The cancelled request's own
`cancelled` envelope keeps the operation's `authorization` receipt beside
its `cancellation` receipt, whose outcome stays `indeterminate`. A deadline
that lapses during dispatch revokes nothing; only `__cancel` does.

## 3. Commands

Enumerated from the dispatch registry `SESSION_COMMAND_SPECS`
(`src/session_dispatch.py`). 33 public commands; `hello` is a non-advertised
transport command; `_qualification_stop_watcher` and
`_qualification_read_text` are qualification-only and advertised only when
`VTCU_QUALIFICATION_WATCHER_FAULT=1` / served only when
`VTCU_QUALIFICATION_NATIVE_READBACK=1`.

| Command | Class | Purpose |
|---|---|---|
| `observe` | read | Capture a numbered state bundle, or patch/resync since a revision. |
| `act` | mutate | Validate and execute one action, then patch or resync. |
| `type` | mutate | Enter text into one verified target; optionally submit. |
| `fill_form` | mutate | Fill several form fields in one transaction. |
| `perform` | mutate | Execute a declarative multi-step plan. |
| `find` | read (mutate with realization) | Search a semantic query or revalidate a handle. |
| `navigation_route` | read | Propose a bounded, non-executing route to a goal. |
| `launch` | launch | Start one executable without attaching or activating it. |
| `close_launch` | close | Close the windows of the launch this session owns. |
| `applications` | read | Enumerate Windows activation authority. |
| `activate` | activate | Activate an application or document by replaying an `applications` object. |
| `close_activation` | close | Close the windows of one activation. |
| `attach` | mutate/launch | Select and bind one window; auto-observes. |
| `windows` | read | Top-level window inventory with attach objects. |
| `status` | read | Session identity, windows, dialogs, health. |
| `recall` | read | Re-verify learned selectors against the live scene. |
| `recover` | recover | Re-sync, dismiss unexpected dialogs, re-observe. |
| `scroll_into_view` | mutate | Scroll a target fully into view without activating. |
| `wait_for` | read | Poll until an expect-style transition holds. |
| `wait_delta` | read | Wait for a quiescent event batch, then patch/resync. |
| `events` | read | Read the semantic event journal. |
| `watch_status` | read | Watcher health, revisions, resync flags. |
| `brief` | read | Re-orientation from session state alone. |
| `goal` | read | Declare, read or clear the task goal and ledger. |
| `close` | close | Flush the trace and end the session. |
| `latest_state` | read | Read this process's last full-observation summary. |
| `get_node` | read | One node from the retained scene. |
| `by_role` | read | Exact-role search over the retained scene. |
| `by_label` | read | Label/name/text substring search. |
| `children_of` | read | Direct children of a retained node. |
| `ancestor_path` | read | Root-to-parent context of a retained node. |
| `changed_since` | read | Event-journal target buckets since a revision. |
| `history` | read | Query the session's indexed journals. |

Every command the session refuses after `close` returns the
`session_closed` refusal (see [Refusals](#6-refusals-and-errors)); the
`close` command itself is answered, not refused. `act`, `type`, `fill_form`,
`perform`, `recover`, `scroll_into_view` and `attach` also refuse
`pending_close_recipient` while an unresolved native close suspends their
recipient. Mutating commands (`act`, `type`, `fill_form`, `perform`,
`recover`, `scroll_into_view`, `attach`, `close` and a realizing `find`)
force a fresh window-inventory read for their scope.

### observe

Capture a numbered bundle (`<output>/<NNNN>_<label>/`) and return its
machine summary, or pass `since_revision` for a cheap patch/resync decision.

| Request field | Type / default | Meaning |
|---|---|---|
| `label` | string, `"observe"` | Bundle directory suffix (slugified). |
| `verbosity` | `compact`\|`full` | Overrides the session default. |
| `since_revision` | int | Incremental: patch or resync since that scene revision. Ignored when `visuals` is set. |
| `resync` | bool, `true` | Allow a full resync when the delta is unsafe. |
| `visuals` | list of paths | Retained vision template paths for this capture. |
| `skip_ocr` | bool, `false` | Skip OCR in this capture. |

Result (`status: "ok"`): `sequence`, `timestamp`, `window`, `windows`,
`control_count`, `ocr_count`, `candidate_count`, `proposal_count`,
`targets` (full) or `targets_total` + `changed_targets` +
`removed_targets` with `*_count`/`*_truncated` (compact), `scene_summary`,
`dialogs`, `popups`, `state_delta`, `modal_stack`, `errors`
(`errors.ui_tree` marks a truncated walk), `capture_timing`, `tree_cache`,
`capture`, `topology`, `output`, `screenshot`, `screenshot_annotated`,
`brief`, `candidates`, `proposals`, `scene`, `state_delta_file`,
`revision`, `input_state`, `event_stream`, `pre_timing`, `post_timing`,
`session_timing`; plus `capture_refusal` (screenshots removed) when the
capture itself was refused, `popup_capture` when one semantic popup was
captured, and `active_modal`/`external_modals` when a focused modal was
read. A full capture writes `latest.json`.

### act

Validate and execute one action, then patch or resync the scene.

| Request field | Type / default | Meaning |
|---|---|---|
| `action` | object | `{"type", ...}` plus its selector (`query`, `target`, `handle`, ...). Required. |
| `settle` | seconds | Overrides `--settle` for this action. |
| `observe` | bool, `true` | Attach a post-action observation. |
| `verbosity` | `compact`\|`full` | Observation detail. |
| `expect` | object | Postcondition checked against the action's effects; see [Expect vocabulary](#expect-vocabulary). |
| `retry` | object | `{"max": N, "recover": bool, "close": bool}`; failed attempts run `recover` and retry. |

Action types (resolved via `src/script/schema.py`; aliases in
parentheses): `click` (`tap`, `press`, `left_click`), `double_click`,
`right_click`, `click_text`, `click_tab`, `click_target`, `hover`,
`hover_text`, `scroll`, `scroll_into_view`, `drag`, `press_key` (`key`,
`hotkey`, `keypress`, `key_press`, `send_keys`, `keyboard`), `type_text`
(`input_text`, `write`), `enter_text`, `set_text` (`set_field`), `focus`,
`toggle` (`check`, `uncheck`), `set_expanded`, `select_option` (`select`),
`select_row`, `select_cell`, `set_value`, `activate`, `invoke_menu_item`
(`menu`, `open_menu`), `switch_window` (`move_window`), `move_window`,
`dismiss_dialog`, `dismiss`, `wait_window`, `maximize`, `resize_window`,
`close_window`, `resize`, `close_app`, `launch`, `relaunch_app`, `expand`,
`collapse`, `select_combo`, `open_context_menu`, `find_window`, and the
read-only `assert_text`, `assert_not_text`, `assert_screenshot_changed`,
`assert_visual`, `screenshot`, `wait`, `list_windows`, `diagnostics`,
`discover`, `visual_probe`. An unknown type is refused before dispatch.
`select_option` leaves the combo box's list closed. A click that chooses
an option and leaves the list showing carries a `next` with the `collapse`
that closes it.

Result: `status` (`ok`, or an error/refusal status), `outcome`
(`applied`/`not_applied`/`unknown`), `error`, `observation` (when
`observe`), `state_delta`, `effects` (buckets: focus, windows
opened/closed, controls added/removed, text changes, state transitions,
changed regions — each capped, with uncapped `counts`), `expectations`
(`expectations_met`, per-clause `{expectation, met, actual}`), `attempts`
and `retries` when a retry policy ran, `authorization`, and the target
resolution block. A `click_target`/`switch_window`/window-form `activate`
target selection reports `selection: {committed, exact_binding}`.

Ambiguity is refused before input, with ancestor/editable context
(`editable_candidates` for writable targets). `retry_allowed: false` ends
any retry loop: no `recover` runs on the attempt's behalf
(`replay_suppressed`).

### type

Full contract in [Text entry](#text-entry-type). Dispatch fields: `query`,
`target` (node-id string), `handle`, `text` (string, `""`), `submit`,
`real_focus`, `replace`, `verify` (`"auto"`), `expect`, `settle`,
`observe` (`true`), `verbosity`, `timeout` (`3.0`), `approval_token`.

### fill_form

| Request field | Type / default | Meaning |
|---|---|---|
| `fields` | object, required | Field label/name query → value. String values go through `type`; boolean values toggle to that state and verify; numeric values are stringified. |
| `submit` | object | Same shape as `type`'s. |
| `expect` | object | Submission postcondition. |
| `settle` | seconds | Per-field settle. |
| `verbosity` | `compact`\|`full` | Observation detail. |

Result: `status` (`ok` only when every field verified), `field_results`
(per-field `field`, `action`, `status`, `error`, `outcome`, `verified`),
and `submit`/`expectations` blocks. The loop stops at the first failed
field; a field refused after earlier fields were written reports that
field's refusal on its own entry (`error: "field_refused"`).

### perform

| Request field | Type / default | Meaning |
|---|---|---|
| `plan` | object, required | `{"steps": [{"step_id", "action", "expect"?, "settle"?}, ...], "final_expect"?}`; each `action` is an `act` action. |
| `budget` | object | `{"max_steps", "deadline_seconds"}`; the derived default bounds both. |
| `verbosity` | `compact`\|`full` | Step observation detail. |

Result: `status` — `verified` (postconditions verified), `applied` (all
actions dispatched, no postcondition supplied), else the stopping status
(`failed`, `ambiguous`, `unknown`, `unsupported`, `budget_exhausted`);
`completed_steps`, `verified_steps`, `applied_steps`, `stopped_at`,
`steps` (one compact receipt per dispatched step), `budget_used`
(`steps_dispatched`, `elapsed_seconds`). A step whose effect is unresolved
stops the plan; `on_error` actions do not run after a refusal that already
produced effects.

Every step's target, and every `on_error` action's, is bound when the plan
is admitted, against the scene as it stands then. A plan whose later step
names a control that an earlier step reveals is refused before any step
runs: `admission.granted` is `false`, `admission.reason` is
`reference_unresolved`, `admission.path` names the step (for example
`request.plan.steps[1].action`) and `outcome` is `not_applied`. Send the
revealing action on its own first, then a plan for what it revealed.

### navigation_route

| Request field | Type / default | Meaning |
|---|---|---|
| `goal` | object, required | The goal statement; validated by `src/sdk/navigation_contract.py`. |
| `scope` | `current_window` \| `active_platform` \| `workspace` | Required. `workspace` is served by federated sessions only. |
| `source_brief_revision` | int | Consistency check against the current brief. |
| `budget` | object, required | `{"max_bytes", "max_steps", "max_mutations", "deadline_seconds"}`. |

Unknown request fields (beyond the envelope `command`, `id`,
`client_protocol`, `transport`) refuse `invalid_request`. The result is a
canonical, digest-bound `vtcu.navigation_route/1` payload: it dispatches no
desktop input and cannot report task success. Refusal codes:
`schema_mismatch`, `invalid_request`, `unsupported_scope`,
`budget_exhausted`, `context_budget_exceeded`, `route_invalidated`,
`postcondition_required`, `mutation_budget_exhausted`, `handle_invalid`.

### launch

| Request field | Type / default | Meaning |
|---|---|---|
| `exe` | string, required | Executable to launch. |
| `arguments` | list of strings | Shell-free arguments. |
| `wait` | seconds, `0.0` | Extra wait after launch. |
| `approval_token` | string | Approval token when policy requires one. |

On the Windows backend the child is created suspended, assigned to a
private job object, and resumed after ownership is established; the receipt
binds root PID and creation time, the live job PID set, and a `launch_id`.
The session never auto-attaches. `attach_incomplete` is refused when the
launch's window identity cannot be bound; `launch_target_not_found` and
`launch_window_identity_unavailable` are the other coded failures. Call
`windows` next.

### close_launch

| Request field | Type / default | Meaning |
|---|---|---|
| `timeout` | seconds, `5.0` | Confirmation wait. |
| `force` | bool, `false` | Explicit cleanup fallback. |

Closes only windows of the process set this session's `launch` created and
proves that set empty. A backend without a managed launch lifecycle answers
`status: "unsupported"`; a native watcher that would not retire answers
`status: "failed"`.

### applications

| Request field | Type / default | Meaning |
|---|---|---|
| `limit` | int, `400` | 1..400; enforced. |
| `query` | string | Case-insensitive substring filter over display/AUMID/executable fields. |

Windows backend only; other backends answer
`status: "unsupported"` with `error: "applications command requires Windows
backend"`. A filtered answer carries `filtered`, `match_count`,
`total_count`, `response_truncated` and omits shell associations.

### activate

| Request field | Type / default | Meaning |
|---|---|---|
| `target` | object, required | One exact `applications` row (AUMID request: `app_user_model_id`, `package_identity_fingerprint`, `inventory_generation`; shell-file request: absolute file below the session output, verb `open`, `association_fingerprint`). |
| `wait` | seconds, `5.0` | Foreground wait. |
| `approval_token` | string | Approval token. |

Windows only. The provider re-reads package/association/file identity
before dispatch and returns API/process/window/lifecycle/foreground
receipts separately. Statuses include `resource_policy_blocked` (with
`resource_gate`) and `failed`. It never auto-attaches.

### close_activation

| Request field | Type / default | Meaning |
|---|---|---|
| `activation_id` | string, required | The activation receipt's id. |
| `timeout` | seconds, `5.0` | Confirmation wait. |

No force option. Closes only after revalidating every activation-created
HWND, direct PID, process creation time and packaged-app PID. Reused or
unresolved lifecycles dispatch nothing.

### windows

Top-level window inventory. With an attachment and no `"desktop": true`,
lists the attached application's windows; otherwise the desktop inventory.

| Request field | Type / default | Meaning |
|---|---|---|
| `desktop` | bool, `false` | Force the desktop inventory. |

Result: `windows` (rows), `count`, `scope` (`desktop`/`application`),
`attached`, `launch` (owned-launch status when present), `modal_stack`,
`next` (selector guidance), plus `scope_widened` when a native-only
attachment forced the desktop inventory. Each row carries its native
identity (`window_id` or `hwnd`), `pid`, `title`, focus flags,
`transient_for` ownership, and — when a scene dialog matches — a `dialog`
object (`purpose`, `purpose_evidence`, `message`, `buttons`). Every row
publishes `attach`: exactly its selector object, to be passed unchanged as
the `attach` request's selector ([Attachment](#4-attachment)).

When the accessibility registry cannot be read as one coherent inventory —
it failed, or it lists applications whose windows were not read — the reply
is a failed one, never a shorter ordinary one: `ok: false`,
`status: "partial"`, `error: "accessibility_inventory_failed"`,
`inventory_complete: false`, `inventory` (which source failed and, for the
incomplete case, the unread applications), `retry_allowed: true`, `next:
{"command": "windows"}`. The rows that were read are kept and their
`attach` objects are valid; a window that is not listed has not been ruled
out.

### status

Session identity and state without a screenshot. Result fields:
`protocol`, `session_generation`, `commands`, `verbosity`,
`runtime_provenance`, `output`, `trace`, `actions`, `observations`,
`window` (current attachment), `known_windows`, `dialogs`, `popups`,
`orphan_windows`, `latest_observation`, `scene_summary`, `modal_stack`,
`topology`, `capabilities`, `selector_count`, `event_stream`, `input_state`;
plus `pending_closes` (each `{pending_close_id, window_id,
origin_window_id, state}` where `state` is `in_flight` or `unresolved`),
`exact_binding` when one is held, and `active_modal`/`external_modals` when
a focused modal was read.

### recall

Re-verify learned selectors against the latest scene. Result: `enabled`,
`app`, `verified`, `entries` (each `confirmed`, `repaired` (with the new
`target` id), `rejected`, or `unchecked`), `count`.

### recover

| Request field | Type / default | Meaning |
|---|---|---|
| `dismiss` | bool, `true` | Dismiss unexpected dialogs (Escape). |
| `close` | bool, `false` | Use window-close instead of Escape. |
| `max_dismiss` | int, `3` | Cap per call. |
| `window_id` | id | Target exactly this window, even a known one. |
| `verbosity` | `compact`\|`full` | Observation detail. |

A dialog is *unexpected* when no earlier observation in this session saw it
and it is modal, owned by another window, or newly focused. Detection is
not authority: without a binding, only a window whose owner chain reaches
the attachment is touched; every other detected window is reported with its
reason and left alone. Result: `recovered` (false while any detected dialog
remains), `dialogs`, `dismissed`, `remaining`, `observation`. The command
never raises for partial recovery.

### scroll_into_view

| Request field | Type / default | Meaning |
|---|---|---|
| `query` | object | Semantic selector. Exactly one of `query`/`target`/`handle`. |
| `target` | string | Retained node id. |
| `handle` | object | Semantic handle (revalidated; mutually exclusive with the others). |
| `verbosity` | `compact`\|`full` | Observation detail. |

At most six wheel/observe/re-resolve transitions. Success and an
already-contained `noop` require `fully_visible: true` in the capture and
every enclosing scroller. Assessed errors carry `fully_visible: false`:
`target_larger_than_viewport`, `scroll_geometry_unavailable`,
`not_scrollable`, `scroll_exhausted`. Address and authority refusals keep
their own codes.

### wait_for

| Request field | Type / default | Meaning |
|---|---|---|
| `expect` | object, required | Conditions; see below. |
| `timeout` | seconds, `10.0` | Deadline. |
| `poll` | seconds, `0.5` | Floor between polls (each poll is a full observation). |
| `verbosity` | `compact`\|`full` | Observation detail. |

Each poll re-observes and checks the transition from the entry scene, so a
condition that already holds at call time never fires: trigger the long
action with `"observe": false` first. Result: `status` (`ok` or `timeout`
— a timeout is not an error), `satisfied`, `expectations`, `polls`,
`elapsed`, `observation`, `export`.

`export_completed` is a filesystem wait: the file must exist, keep an
identical `(path, size, mtime)` signature across `stable_polls` (default 2)
consecutive polls, and have an mtime at least `min_age` (default 0.5)
seconds old. The value is a path string or `{"path": ...}` / `{"glob":
...}` (glob tracks the newest match). By default the candidate must have
been written at or after the latest session action began; `max_age`
widens that freshness window. The key ANDs with scene keys and forces
polling. It is unsupported in an `act` `expect` block.

### wait_delta

| Request field | Type / default | Meaning |
|---|---|---|
| `since_revision` | int | Defaults to the current scene revision. |
| `timeout` | seconds, `10.0` | Deadline. |
| `quiescence` | seconds, `0.12` | Quiet period that ends the wait. |
| `event_types` | list | Filter to these native event types. |
| `expect` | object | Postcondition checked on the patched scene. |
| `resync` | bool, `true` | Allow resync. |
| `verbosity` | `compact`\|`full` | Observation detail. |

Requires an observation first. Blocks on native event batches, patches or
resyncs the scene, and verifies `expect` without repeated captures; an
unsatisfied wait whose `resync` was allowed ends with one final full
observation (`fallback_observation: true`) so a missed notification cannot
read as a verified timeout. Where the event stream is unavailable (an
Avalonia application) the wait reads the window instead, each read an
observation: until what it shows has changed since the session's last
action and has stood still for `quiescence` (0.5 s at least), or until
`timeout`. Its reply adds `polled` (`reads`, `changed`, `settled`, and
`since`: `last_action` or `wait_start`) and `appeared` (`total`, and
`shown`: up to twelve `{role, name}`), and a wait uses up the scene it
judged from. Result fields: `status` (`ok`, `timeout`, `inconclusive`,
`resync_required`), `satisfied`, `since_revision`, `revision`, `events`,
`event_count`, `events_truncated`, `batches`, `elapsed`, `observation`,
`expectations`, `event_stream`.

### events

| Request field | Type / default | Meaning |
|---|---|---|
| `since_revision` | int | Defaults to the current scene revision. |
| `limit` | int, `500` | Maximum events returned. |

Reads the revisioned, action-correlated semantic event journal without
touching the desktop. The result is the journal page: `revision`,
`events` (`type`, `revision`, target facts, `structural` flag), and
`resync_required` / `resync_reasons` when a gap was detected.

### watch_status

No parameters. Result: the event-journal health (`revision`, `active`,
`resync_required`, drop counts, resync reasons), `scene_revision`,
`scene_stale`, `journal` (the events file path), and `native_watcher`
health when the platform provides one.

### brief

| Request field | Type / default | Meaning |
|---|---|---|
| `navigation` | object | Ask for the navigation brief instead (federated surfaces serve `workspace`). Its `landmarks` are grouped `workspace`, `page`, `selection`, `action` and, for each grid in view, `data`: `items`, `item_role` and `read`, the `find` that lists the grid's rows. |
| `acts` | int, `5` | How many recent outcomes to return (clamped 1..20). |

Answers from session state alone — no screenshot, no tree walk. Result:
`window`, `modal_stack`, `dialogs`, `popups`, `known_windows` (count),
`actions`, `observations`, `latest_observation`, `selector_count`,
`recent` (last outcomes; acts carry status, `expect` verdict and retry
count; recover carries dismissal counts; wait_for carries its
satisfied/timeout outcome), `pending` (`{dialogs, popups, occluded,
scene_stale}`), `revision`, `input_state`; plus `active_modal` when a
focused modal was read.

### goal

| Request field | Type / default | Meaning |
|---|---|---|
| `goal` | string | Declare (arms the task ledger). |
| `clear` | `true` | Drop the goal. |
| neither | — | Read the current goal. |

Result: `status: "ok"`, `goal`, `declared`. A non-string or empty `goal`
raises `ScriptError`. While a goal is armed, every later response carries a
`ledger` object: `goal`, `calls_since_goal`, `last_action` (what the last
command aimed at, its `outcome`/`proved`, `changed_scene`, `revision`,
`causal_events`), `established` (only what a tool receipt proved), 
`unverified`, and `stuck` when several mutations in a row made no
progress. Reads establish nothing; a new `goal` resets prior progress.

### close

No parameters. Returns `{"closing": true, "status": ...}` and ends the
JSONL loop. `close` commits first (`closed` becomes true), then releases
owned resources one per step. A close stopped part-way (an interruption or
a step that raised) leaves `close_state` at `closing`; calling `close`
again runs the remaining steps, and a finished close is a no-op. From the
moment it commits, `process` refuses every other command with
`session_closed` before any read or dispatch; the response's `close_state`
is `closed` when every resource is released and `closing` when teardown
was stopped.

### latest_state

No parameters. Returns the parsed `<output>/latest.json` of this process's
last full observation: `status` `ok` / `not_found` / `parse_error` /
`stale_state`, `path`, `data`, `revision`, `scene_revision`,
`current_revision`, `scene_stale`, `snapshot_current`. A file left by an
earlier process is ignored (`ignored_prior_session_file: true`).

### get_node / by_role / by_label / children_of / ancestor_path / changed_since

Retained-scene lookups; none captures implicitly. When known events or an
unobserved mutation make the snapshot unsafe they answer
`status: "stale_scene"` with scene/current revisions and
`next: {"command": "observe"}` instead of serving stale ids.

| Command | Request | Result |
|---|---|---|
| `get_node` | `node_id` (string, required) | `node_id`, `node` (compact node: `id`, `kind`, `role`, `name`, `label`, `automation_id`, `text`, `bbox`, `parent_id`, `children_count`, `actionable`, `confidence`) or `status: "not_found"`. |
| `by_role` | `role` (string, required) | `role`, `count`, `matches` (cap 50), `truncated`. |
| `by_label` | `prefix` (string, required) | Case-insensitive substring over `name`, `text`, `label_text`, `automation_id`; `prefix`, `count`, `matches` (cap 50), `truncated`. |
| `children_of` | `node_id` (string, required) | `node_id`, `count`, `total_count`, `matches` (cap 50), `truncated`; `not_found` for an unknown parent. |
| `ancestor_path` | `node_id` (string, required), `max_depth` (int, `4`; `0` = unlimited) | `node_id`, `max_depth`, `count`, `path` (root → parent). |
| `changed_since` | `since_revision` (int >= 0, required) | `since_revision`, `added`, `removed`, `changed` (each capped at 50 with truncation metadata); `resync_required` with `reasons` when the retained interval has a gap; `no_journal` before any events. `since_revision` beyond the current revision raises `ScriptError`. |

### history

| Request field | Type / default | Meaning |
|---|---|---|
| `query` | string, required | One of `request_status`, `events_since`, `events_for`, `actions_for`, `action_slice`, `changes_between`, `explain_state`, `fingerprint`. |
| `request_id` | string | For `request_status`. |
| `since_revision` / `limit` | int / int (`0` / `500`) | For `events_since`. |
| `locator` | object | `{name, role, ancestry, source}` for `events_for` / `actions_for` / `explain_state`. |
| `revision_range` | `[start, end]` | Restricts `events_for` / `actions_for`. |
| `action_id` | string | For `action_slice`. |
| `revision_a`, `revision_b` | int | For `changes_between`. |
| `revision` | int | For `explain_state` (needs `locator` or `revision`). |
| `run_id` | string | For `fingerprint`. |

Rebuilds a disposable index from `events.jsonl` and `runjournal.jsonl` per
request. Result carries `status: "ok"` with the query's payload and
`integrity` where applicable; unknown queries and malformed arguments
answer `status: "error"` with an `error` message.

## 4. Attachment

`attach` selects one window and binds the session to it; the automatic
observation is part of the same operation and the selection is provisional
until the whole command succeeds — a refused observation, any exception and
any cancellation roll the selection back to the previous binding.

### Selectors

| Request field | Type / default | Meaning |
|---|---|---|
| `mode` | `exact`\|`best_effort`, required | Effectful operation. |
| `exe` | string | Launch this executable, then bind its window. Mutually exclusive with `pid`/`window_id`/`atspi_root`/`atspi_path` (refused `invalid_request` with `conflicting_fields`). |
| `arguments` | list of strings | Launch arguments. |
| `pid` | int | Address an existing window by process. |
| `window_id` | id | Address an existing window by native ID. |
| `active` | bool, `false` | Select the currently active window. Mutually exclusive with `window_id`/`pid`/`atspi_root`/`atspi_path`/`automation_id` (refused `invalid_request`). |
| `title` / `title_re` | string | Constraints verified against the selected window, even beside a window ID or `active`. |
| `automation_id` | string | Window automation ID. |
| `atspi_root` / `atspi_path` | int / list of int | Native AT-SPI frame coordinates (`atspi_root` alone is ambiguous). |
| `launch_wait` | seconds, `3.0` | Wait after `exe`. |
| `observe` | bool, `true` | Attach the observation (dispatch field). |
| `approval_token` | string | Approval token when policy requires one. |

The `windows` command publishes each row's `attach` object — exactly the
selector fields above (plus `platform` on federated surfaces). Pass it
unchanged as the request's selector, beside your own explicit `mode`.
Wrapping it under a key supplies no target: the refusal's `next` carries
the caller's own request with the wrapped object's fields flattened to the
top level, ready to replay.

A successful attach returns `attached: true`, the bound window identity,
and `observation`; a failed attach returns `attached: false` and the
restored binding as `exact_binding` when one is held.

### Ownership and ambiguity refusals

A query that cannot name one control inside the attachment is refused
before any input with `status: "refused"`, `outcome: "not_applied"`,
`retry_allowed: false` and `refusal.code` `unsupported_scope`, plus a
`window_ownership_ambiguous` limitation carrying the stable reason. This
applies to `act`/`type`/`fill_form`/`perform`/`scroll_into_view` with a
`query`, to `find`, and to any presented semantic `handle`; a node-id
`target`, an issued handle where the binding can prove it, and
selector-free coordinate or keyboard input are unchanged. `find` mints no
handle under ambiguity (`handle_unavailable` with the reason instead).
Attaching the exact AT-SPI frame (`title`, `atspi_root`, `atspi_path` from
the attach observation's `suggested_action`) resolves it.

### What the binding covers

The session holds an exact binding with a generation: `exact_binding` in
`status`, and `exact_binding_state()` in attach results. Four codes come
from the binding lifecycle
(`src/session_exact_binding.py`):

| Code | Meaning |
|---|---|
| `exact_binding_stale` | The bound window no longer exists. Nothing was dispatched; its authority passes to no other window — not a same-title sibling, the focused survivor or a dialog. |
| `exact_binding_inconclusive` | Whether the bound window still exists could not be determined; no exact operation runs. Retry, or attach explicitly. |
| `exact_binding_surface_unmapped` | The bound window exists but its surface is not mapped; no pixels or accessibility frame on screen can be attributed to it. |
| `execution_surface_unauthorized` | The current surface has no proven owner link to the bound window. `observe` returns to the bound window; attach the surface explicitly to act on it. |

Loss of the execution surface does not select any other window. `observe`,
an act's scene refresh, its post-action observation and `recover` follow a
focused owned dialog or return to its owner. To move permanently, use
`windows` and `attach` with the row's `attach` object and an explicit
mode. If a bound X11 window is destroyed and the application reopens with
a new window ID, leave the application open, start a new session on the
same desktop, and attach there; the old binding stays stale even if X11
reuses the ID.

### Pending and suspended closes

A native close whose outcome is unresolved suspends its recipient and its
originating selection across requests. `status.pending_closes` lists every
unresolved attempt; at eight outstanding records a further close refuses
before sending.

- Implicit input, a retry, and a `perform` or recovery acting on that
  selection refuse `pending_close_recipient` (non-retryable,
  `pending_close_id` naming the record) before input.
- If close custody cannot be read, a numeric attach refuses
  `pending_close_state_unavailable`.
- There is no supported resume: no command, retry, recovery branch, plan
  step or script step ends the suspension. To act on a confirmation prompt,
  `attach` its own native window ID in a separate successful attach and
  issue the intended operation with its own mode.
- Only a direct `DestroyNotify` for the watched window retires a record; a
  synthetic notification is ignored, absence from an inventory is not
  destruction, and a later close of the same numeric ID does not settle an
  older attempt. Protection is backend-local: a new session starts without
  the fence, which is a lifetime fact, not evidence that the close was
  resolved.

### Owned popups and single-use visual selection

`find` may read controls inside a proven owned popup; the
`owned_popup_read_only` limitation withholds mutation authority. Blank
menu-item labels produce `popup_content_unreadable`, not a claim that the
requested item is absent. An observation may carry `popup_capture` — a
separate popup PNG with `capture_id` — and a `click` with
`popup_capture_id` plus coordinates measured inside that image invokes the
one native menu item containing the point through its own action; the
token is single-use, invalidated by any attach that replaced the binding,
launched a process, dispatched a desktop action or left a side effect
unresolved (the retirement is named `popup_authority_retired {retired,
reason, message}` on the result or the exception), and every outcome
prohibits automatic replay. `popup_selection_unavailable` names an arming
failure.

## 5. Text entry and the remaining surface

### Text entry: `type`

`type` resolves one input, enters text through verified `enter_text`, and
optionally submits, as one transaction.

| Request field | Type / default | Meaning |
|---|---|---|
| `query` | object | Semantic selector. One of `query`/`target`/`handle`. |
| `target` | string | Retained node id (a dict is refused with the correction to `query`). |
| `handle` | object | Semantic handle; mutually exclusive with `query`/`target`. |
| `text` | string, `""` | Text to enter. |
| `submit` | object | `{"button": <query-or-target>}` or `{"key": "Return"}`; omit to only enter text. |
| `real_focus` | bool | Only `true` asks for real keyboard focus (and the focus path); `false` requests semantic-only focus and is never permission to inject unfocused keystrokes. |
| `replace` | `true` (default) / `false` / `{"match": "..."}` | Overwrite the value / append / splice one occurrence. Only an omitted field defaults (dispatch maps `null` to `true`). |
| `verify` | `"auto"` | Readback verification mode; `"off"` when the control exposes no readable value. |
| `expect` | object | Submission transition postcondition. |
| `settle` | seconds | Delay before the fresh observation. |
| `observe` | bool, `true` | Attach a fresh observation. |
| `timeout` | seconds, `3.0` | Readback deadline. |
| `approval_token` | string | Approval token when policy requires one. |

Routing:

- A whole-value replacement (`replace: true` or the match form) with
  `real_focus` not `true` and no key submission takes the direct semantic
  route: one `EditableText` write on the freshly resolved control and exact
  readback from that same control — no activation, reveal, scroll or focus
  before it, and no other write after it. A control without `EditableText`
  refuses `direct_text_route_unavailable` before anything is sent.
- Append (`replace: false`), keyboard fallback, and key submission require
  fresh verified focus on the exact target; coordinate focus fallback
  requires authoritative screen geometry. Button submission is
  focus-independent.
- On Linux an append is typed after `ctrl+End`, so it lands at the end of
  the value wherever the caret was left; the grant of an append admits that
  one chord. It is verified against the value read before it: the control
  must read back as that value followed by the text. The text appearing
  anywhere else in the value fails verification with outcome `unknown`.

The `{"match": "..."}` splice reads the live value, refuses an absent or
ambiguous match before writing (and refuses rather than falling back to
keystrokes, because a splice needs the semantic path), and reports
`replaced: {match_length, occurrences, before_length, after_length,
preserved_length}`.

Result blocks: `status`, `enter` (route, outcome, verified readback),
`submit`, `expectations`, `handle_revalidation` (pre-dispatch evidence; no
executable handle), and the operation's `authorization`. A successful text
write followed by a refused submission is a partial application:
`status: "error"`, `error: "submit_refused"`, `retry_allowed: false`, the
refusal on `submit.result`. A submit that needs a scene refresh and is
refused there reports `pre_submit_observation_refused` with `enter` kept.
A key submission into an unfocused target refuses
`submit_key_refused_unfocused`.

### Expect vocabulary

`expect` on `act`, `type`, `fill_form`, `perform`, `wait_for` and
`wait_delta` (`src/scene.py::check_expectations`):

| Key | Matches |
|---|---|
| `focus` | Node id expected in the focus `after` set. |
| `window_opened` / `window_closed` | Window id or title substring (judged inside the attached window's observation). |
| `dialog_opened` | Substring over opened windows' id/title/purpose, or a mapping of `purpose`/`title`/`button` clauses that must all hold. |
| `popup_opened` / `popup_closed` | Substring over popup id/label/type, or a mapping of `type`/`label`/`anchor` clauses. |
| `control_added` / `control_removed` | Control id or label substring. |
| `text_added` / `text_removed` | Text or id substring. |
| `state` | Mapping of `"node_id.flag"` to the expected after-value. |
| `export_completed` | Filesystem wait; `wait_for` only. |

Matching is case-insensitive substring. An unknown key is reported as a
`met: null` row with `unsupported: true` and makes the verdict
inconclusive — `expectations_met` is `null`, never silently `true`.

### find

Read-only search: exactly one of `query` or a generation-bound `handle`,
plus `scope`, `fresh`, `return_handle`, `realization`, `budget`. Scopes:
`current_window`, `active_platform`, and `workspace` (federated only).
`realization.enabled: true` turns the request into an effectful operation
(it must carry `mode`); realization may use only `provider_native`,
`scroll`, or `navigation_safe_expand`, dispatches at most once, and takes a
mandatory fresh semantic read. Each match carries a digest-bound semantic
handle and its ancestor path — never coordinate authority or a raw
provider node id. A match that cannot be addressed on this attachment
comes back with `handle_unavailable` and a `query` that selects that row
alone. Distinct outcome classes are kept apart: `visible`, `off_viewport`,
`virtualized`, `filter_required`, `collapsed`, `blocked`, `other_window`,
`ambiguous`, `absent`, `inconclusive` — `absent` requires complete
provider closure. Refusal codes: `unsupported_scope`, `no_scene`,
`no_attachment`, `stale_scene`, `target_blocked`, `target_inconclusive`,
`window_identity_drift`, `handle_authority_unavailable`,
`provider_unavailable`, `handle_invalid`, and the fresh-read codes
`fresh_probe_unavailable`, `fresh_probe_failed`,
`fresh_probe_deadline_reached`, `fresh_probe_budget_exhausted`. An
ambiguous `current_window` answer caps matches at two (`partial:
"ambiguity_cap_reached"`, `matches_total`, `budget.truncated`). Sent with
`budget.max_results`, it lists the rest of that many beside the two as
`more_matches`, each `{index, name, role, state}` and, with `read_text`,
`full_name` where the name was cut; `query.index` selects one of them.
A `role` that no control in the window has is read as the role the window
gives such a control (`row`, `table row`, `data item` and `cell` on a grid
that publishes each row as a `table cell`; `table` and `grid`; `label` as
`text`), and the reply says so in a `limitations` row, code
`role_read_as`. A `query` of `within` alone lists what the container
holds, its items first.

### Event stream

Native events append to `events.jsonl`; every command's response carries
the synchronized scene's `state_delta`. The watcher is per-session
(`session_epoch` in `watch_status.native_watcher`); a source latched off
(a polling-only backend) is reported inactive rather than waited on.

## 6. Refusals and errors

A refusal is a returned result, never an exception on the wire:

```json
{"status":"refused","outcome":"not_applied","error":"<code>","retry_allowed":false,
 "refusal":{"code":"<code>","message":"...","retryable":false},
 "next":{"command":null,"reason":"..."}}
```

- `refusal.code` names the denial; the envelope's `error` repeats it.
- `outcome: "not_applied"` means nothing reached a primitive. After a
  dispatch the refusal is published under `later_refusal`
  (`after_dispatch: true`) with `status: "error"` and
  `outcome: "unknown"`: a top-level `refusal` never claims a post-dispatch
  result did not run.
- `retry_allowed` says whether replaying the same request can work; it is
  `false` for every coded refusal. `retry_safe` (on the authorization
  receipt) says whether a replay would duplicate an effect.
- `next` is guidance. It is an exact continuation
  (`continuation_available: true`, `requires_exact_next_replay: true`)
  only when replaying `next.command` with `next.arguments` unchanged is the
  proposed request on the serving surface; effectful proposals carry no
  `mode` (the caller must add it) and list what is missing in
  `postcondition.next_requires` / `next.requires`.

A high-risk action the safety classifier refuses is not a coded refusal. It
returns `status: "risk_policy_blocked"` with `verdict` and, when an
operator can lift it, `approval_request`:

```json
{"status":"risk_policy_blocked","error":"Risk policy blocked: ...",
 "verdict":{"tier":3,"tier_name":"HIGH","rule_id":"RULE_HIGH_RISK_TARGET","reason":"..."},
 "approval_request":{"id":"5c51c9f0cb2c","expires_in":900,"how":"..."}}
```

Nothing was dispatched. Once an operator has run
`python -m src approve <id> --output <the session's output>`, the same
request sent again is admitted, once. A prohibited action (`tier: 4`)
carries no `approval_request`. On `perform` the refused step's receipt
carries it. `docs/USER_GUIDE.md`, "Approving a refused action".

Codes, by the layer that defines them. All are refusal codes the session
can emit unless noted; "retry" means a new request may succeed.

Admission (`src/platform/authority.py`), all before any effect, all
`retryable: false`:

| Code | Meaning | Retry |
|---|---|---|
| `mode_required` | Effectful request named no `mode`. | Add the mode. |
| `mode_invalid` | `mode` is not `exact`/`best_effort`. | Fix the value. |
| `operation_unknown` | The command is not an effectful operation of this contract. | No. |
| `route_unqualified` | Exact mode and no route is listed for exact execution (the registry is deny-by-default and empty today). | Only as a new `best_effort` operation. |
| `route_unavailable` | No best-effort route is registered. | No. |
| `environment_unqualified` | Host environment facts do not satisfy the route's requirement. | No. |
| `protected_delegation_refused` | A protected-scope session starts no process (`exe` refused). | Reach a running window instead. |
| `protected_selection_refused` | A protected-scope session performs no selection replacement. | Attach explicitly. |
| `authority_missing` / `authority_malformed` / `authority_incompatible` | A presented grant record is absent, undecodable, or incoherent with this build's registry. | No. |
| `authority_expired` | The grant's deadline passed. Admission validity is a deadline; queue delay never extends it. | Re-request. |
| `authority_stale` | The bound worker was replaced or exited after admission. | Re-request. |
| `authority_displaced` | Another operation displaced this grant. | Re-request. |
| `authority_wrong_worker` | The grant was presented to a worker instance it does not name. | No. |
| `authority_consumed` | The grant was already used by another operation. | No. |
| `authority_revoked` | The request was cancelled after admission (`__cancel`). Equally terminal; a statement about authority, not about effects recorded before it. | No. |
| `authority_mode_mismatch` / `authority_route_mismatch` / `authority_operation_mismatch` | The dispatch does not match the grant's mode, route or operation. | No. |
| `authority_target_mismatch` | The dispatch does not present exactly the recipient the grant bound (`recipient_unbound`, `recipient_malformed`, `recipient_incomplete`, `recipient_field_omitted`, `recipient_field_mismatch`, `recipient_field_added` in the receipt `detail`). | Re-request with the bound identity. |
| `authority_argument_mismatch` | A sink would act on material the request fixed differently (`caller_added_unfixed`, `field_unclassified`, `popup_token_unbound` in the receipt `detail`). | Fix the request. |
| `authority_plan_violation` | A planned dispatch omitted `plan_index` or broke the forward-only cursor. | Fix the step. |
| `authority_effect_unlisted` / `authority_sequence_violation` / `authority_effect_budget_exhausted` | The effect is not in the grant's list, ran out of order, or exhausted its budget. | No. |
| `cleanup_unauthorized` | A cleanup presented content it does not own. | No. |
| `cleanup_ownership_lost` | Another actor wrote the resource; cleanup stands down. | No (intended). |
| `cleanup_ownership_unproven` | Ownership could not be proven; cleanup stands down. | No (intended). |
| `helper_domain_unavailable` / `helper_domain_closed` / `helper_membership_unproven` / `helper_contract_refused` / `helper_dispatch_unbound` | A covered helper (`xdotool`, the ICCCM close sender) could not run inside its operation's execution domain; nothing falls back to an uncontained run. | Only after the underlying cause (worker/channel) is replaced. |

Exact binding (`src/session_exact_binding.py`), all before dispatch:

| Code | Meaning | Retry |
|---|---|---|
| `exact_binding_stale` | The bound window is gone. | `windows`, then attach. |
| `exact_binding_inconclusive` | Liveness could not be determined. | Retry or attach. |
| `exact_binding_surface_unmapped` | The bound window's surface is unmapped. | Restore the window or attach another. |
| `execution_surface_unauthorized` | The current surface does not belong to the binding. | `observe` or attach. |

Session lifecycle and request shape:

| Code | Meaning | Retry |
|---|---|---|
| `session_closed` | The session has been closed; nothing was read, dispatched or recorded. | Start a new session. |
| `pending_close_recipient` | An unresolved native close suspends this recipient. | No (see [Pending closes](#pending-and-suspended-closes)). |
| `pending_close_state_unavailable` | Close custody could not be read for a numeric attach. | No. |
| `invalid_request` | Malformed request (wrong types, conflicting attach fields, unknown `navigation_route` fields). | Fix the request. |
| `bound_window_absent` | An implicit close/dismissal in an unbound session where the backend positively reports the selected surface gone. | Select a window first. |
| `accessibility_inventory_failed` | `windows` (or an attach that needs the registry) could not read a coherent inventory; the reply is `partial` and `retry_allowed: true` on that one status. | Yes — repeat `windows`. |
| `attach_incomplete` / `launch_target_not_found` / `launch_window_identity_unavailable` | Launch could not complete or bind its window identity. | Fix or retry the launch. |
| `window_not_found` / `ambiguous_window` | An external attach resolved no window, or several (the failure carries `candidates`, each with its `attach` object, and `next.choose`). | Retry with one candidate's selector. |
| `mirror_window_refused` | A Windows attach refused a WSLg RAIL mirror window (`kind: "wslg_mirror"`). | Attach the real window (federation: the WSLg side). |

Search, handles and readback (session modules, `src/sdk/navigation_contract.py`):

| Code | Meaning | Retry |
|---|---|---|
| `unsupported_scope` | The requested scope cannot be served on this attachment/session (single-platform `workspace`, ambiguous window ownership). | Refine the query, attach the right window, or use a federated session. |
| `no_attachment` | The request needs an attachment and none is held. | `windows` + `attach`. |
| `no_scene` | No provider scene for the handle. | `observe`. |
| `stale_scene` | The retained scene is not synchronized. | `observe`, then replay. |
| `target_blocked` | A blocker occupies the target. | Clear the blocker. |
| `target_inconclusive` | Presence could not be determined. | Re-observe and retry. |
| `window_identity_drift` | The handle's window identity moved. | Re-`find`. |
| `handle_authority_unavailable` | The handle's authority cannot be established here. | Re-`find` in scope. |
| `provider_unavailable` | The accessibility provider did not answer. | Retry later. |
| `handle_invalid` | The handle failed validation. | Re-`find`. |
| `schema_mismatch` | Payload/schema version not served. | Match the served schema. |
| `postcondition_required` / `budget_exhausted` / `mutation_budget_exhausted` / `route_invalidated` / `context_budget_exceeded` | Navigation-route validation/budget failures. | Adjust goal/budget. |
| `fresh_probe_unavailable` / `fresh_probe_failed` / `fresh_probe_deadline_reached` / `fresh_probe_budget_exhausted` | The fresh native read behind `find` could not run, failed, or ran out of time/budget. | Retry or widen the budget. |
| `direct_text_route_unavailable` | The semantic write route does not exist on this control. | Retry with `real_focus: true`. |
| `submit_refused` / `field_refused` / `pre_submit_observation_refused` / `submit_key_refused_unfocused` | Stage results of `type`/`fill_form` after an earlier stage applied (see the `type` contract). | Follow the stage's own `next`. |
| `node_vanished` / `stale_frame` / `target_not_found` | The resolved node or frame disappeared before dispatch. | Re-observe and retry. |
| `popup_selection_unavailable` / `popup_capture_refused` / `popup_item_unreadable` / `popup_recovery_unsupported` / `owned_popup_read_only` / `popup_content_unreadable` | Owned-popup read/selection limitations (read-only authority; no automatic dismissal). | Follow the refusal's `next`. |
| `window_ownership_ambiguous` | Limitation row (in `limitations`) naming why ownership could not be proven; accompanies `unsupported_scope`. | — |

Transport-level failures are not refusals: they arrive as
`error.type` naming the exception (`ScriptError` for unknown commands and
argument-shape errors, `ValueError` for a request without a command,
`ProtocolError` for a handshake floor violation) with no session result.

## 7. Windows federation

`session --federate-windows` (or `mcp --federate-windows`) composes the
WSLg session with one native Windows companion (`--windows-python`,
`--windows-repo`, `--windows-output`, `--windows-startup-timeout`,
`--windows-request-timeout`). Both children must advertise the same
protocol. The federated router (`src/sdk/federated_client.py`) serves one
request stream over two lanes:

- Requests carry `platform` (`wslg`, `windows`, or `federation`) where it
  matters; the router routes by it and consumes it before the child sees
  the request. Federated attach objects must name `platform` (`wslg` or
  `windows`); a Windows row's selector may be an `hwnd`.
- `windows` merges both lanes' inventories (rows carry their `platform`).
  A lane whose registry read fails answers
  `FederationInventoryFailed` with that child's listed rows in
  `available_windows`.
- `find` accepts `scope: "workspace"` and merges both lanes; each lane
  reports its own `partial` code.
- `launch`, `close_launch`, `applications` and `activate` may be served
  detached on the Windows lane: no active lane is required and none is
  switched. A later exact `attach` remains mandatory before semantic
  window work.
- A Windows attach never selects a WSLg RAIL mirror
  (`mirror_window_refused`, `kind: "wslg_mirror"`); over federation the
  router answers with the WSLg attach for the same window when exactly one
  WSLg row carries the mirror's inner title.
- A served inventory makes every attach cold: an attach is refused while
  no `find` has vouched for that window and the task has not named its
  exact title; the refusal names what it lacks in `next.requires`
  (`task_bound_selection`, `platform`).
- Additional commands served by federated sessions only:
  `register_shared_artifact`, `verify_shared_artifact_open`,
  `artifact_status`, `transfer_file`, `transfer_status`,
  `deliver_clipboard`, `clipboard_delivery_status`, `restore_clipboard`,
  `correlate_window`, `correlations`, `attach_correlated`,
  `mission_validate`, `mission_run`, `mission_status`, `mission_resume`.
  Their workflows are described in [USER_GUIDE.md](USER_GUIDE.md).
- A `brief` carrying a `navigation` key and `navigation_route` are served
  by the router itself; single-platform sessions refuse
  `scope: "workspace"` (`unsupported_scope`).
- Public federated CLI and MCP sessions configure the durable mission
  checkpoint root at `<output>/missions`.
