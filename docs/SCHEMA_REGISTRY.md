# Schema Registry

One table of every versioned contract in the code: the protocol and artifact
version constants, and every `vtcu.<name>/<n>` schema identifier. Fields of
the session wire are documented in [SESSION_PROTOCOL.md](SESSION_PROTOCOL.md);
this page lists versions and identifiers only.

Two identifier styles exist:

- Integer constants (`*_VERSION`): the single current version a writer emits.
- Schema id strings (`vtcu.<name>/<n>`): carried in a record's `schema`
  field. The version is part of the string; readers compare the whole string.

## Versioning rules

The rules below are what the code enforces, not convention.

- A version is one positive integer, or the `/n` suffix of a schema id.
  There is no patch level. An additive change does not change a version;
  readers keep what they do not interpret (worker receipts retain unknown
  fields and re-emit them; the session serves a newer client with a warning).
- A change a consumer cannot ignore without code changes ships as a new
  version: the constant or id changes, and the old version stays readable
  only where code names it (a supported-version set, an explicit importer,
  a read-only predecessor id).
- A reader never reinterprets a version it does not know: it refuses.

### Session protocol handshake

`DesktopSession._hello` (`src/session.py`) answers a `client_protocol`
declaration:

| Declared client protocol | Behaviour |
|---|---|
| absent | Served; `compat: "undeclared"`. |
| below `MIN_CLIENT_PROTOCOL` | `ProtocolError`; nothing is served. |
| `MIN_CLIENT_PROTOCOL` … `PROTOCOL_VERSION` | Served; `compat: "ok"`. |
| above `PROTOCOL_VERSION` | Served; `compat: "newer-than-server"` plus a `warning` that newer commands fail as unknown. |
| not a non-negative integer (booleans refused) | `ScriptError`. |

The hello result carries `protocol`, `min_client_protocol`, `compat`, the
advertised `commands`, and runtime provenance. The Windows companion install
receipt must record a `protocol` equal to the serving session's
`PROTOCOL_VERSION` or package import verification fails.

The MCP server reports `protocolVersion` and `serverInfo` in its `initialize`
result and `protocol`/`minClientProtocol` in the `initialize` `_meta`; it
performs no negotiation gate.

### SDK negotiation

`src/sdk/contracts.py` (`SDK_CONTRACTS_VERSION`) implements the same decision
as a state machine: `VersionNegotiation.negotiate` returns `undeclared`, `ok`,
`newer_than_server`, or `below_minimum`; only `below_minimum` is unservable.
`RuntimeGeneration.matches` fails closed in both directions
(`stale_generation`, `version_mismatch`).

### Worker receipts

Worker receipt wire I/O (`src/workers/contracts.py`,
`src/workers/receipt_io.py`) is stamped version 3 only:

- `from_dict` refuses a missing or non-integer `schema_version`, a version
  outside `SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS` (`{3}`), a mismatched
  `receipt_type`, and reserved keys that belong to another carrier.
- `to_dict` writes only version 3. Asking it for an older supported version
  raises `UnsupportedWorkerReceiptVersion` after a `DeprecationWarning`.
- Unknown extra fields are retained and re-emitted; they never become
  instructions or proof.
- `load_worker_receipt_json` decodes the original JSON bytes, refusing
  duplicate keys at every nesting level and non-finite numbers. A failed
  load never falls back to raw dictionaries.

Historical versions 1 and 2 are readable only through the explicit importers
in `src/workers/receipt_compat.py` (`migrate_worker_receipt_v1/_v2`,
`load_legacy_worker_receipt`). The record must carry a `legacy_source` marker
`{"schema_version", "receipt_type"}` matching the carrier; a v1/v2 record
carrying the version-3-reserved keys (`finalization`, `completed`,
`publication`) is refused. Import validates, then re-encodes as version 3.

### Version helpers and strict manifests

- Exact-match readers refuse anything else: the `brief` and `deep_find`
  response wrappers return `schema_mismatch` when the `schema` field differs;
  `windows_package` refuses a package manifest whose `schema_version` is not
  `PACKAGE_SCHEMA_VERSION`; the bench corpus refuses a manifest whose
  `schema_version` is not `CORPUS_SCHEMA_VERSION`; the mission checkpoint
  pointer refuses a `version` that is not
  `MISSION_CHECKPOINT_POINTER_VERSION`; `MissionCheckpointJournal` refuses to
  write the `/1` composite completion id (only `/2` is written).

## Session and MCP wire

| Constant | Value | Module | Governs |
|---|---|---|---|
| `PROTOCOL_VERSION` | `11` | `src/session.py` | JSONL session wire protocol version returned by `hello` and stamped in the run journal. |
| `MIN_CLIENT_PROTOCOL` | `1` | `src/session.py` | Oldest client protocol the server still serves. |
| `MCP_PROTOCOL_VERSION` | `"2025-03-26"` | `src/mcp_server.py` | MCP spec revision reported in the `initialize` result. |
| `SERVER_INFO` | `{"name": "vulcanstrace-computer-use", "version": "0.1.0"}` | `src/mcp_server.py` | MCP `serverInfo`. |
| `SDK_CONTRACTS_VERSION` | `1` | `src/sdk/contracts.py` | Typed SDK/daemon contract surface (requests, responses, negotiation, cancellation). |

| Schema id | Module | Describes |
|---|---|---|
| `vtcu.mcp_target_reference/1` | `src/mcp_target_refs.py` | Session-bound opaque target references projected from semantic handles for MCP clients; refusal codes `target_reference_invalid`, `_foreign_session`, `_unknown`, `_expired`, `_capacity_exceeded`, `_journal_error`. Advertised in the `initialize` `_meta`. |
| `vtcu.agent_result_projection/1` | `src/mcp_agent_results.py` | Bounded agent-facing projection of a command result (diagnostics, mutation steps, target state, terminal outcomes). |

## Scene and navigation

| Constant | Value | Module | Governs |
|---|---|---|---|
| `SCENE_VERSION` | `1` | `src/scene.py` | Fused AT-SPI/OCR scene graph with stable cross-frame node ids. |

All navigation ids are frozen in `src/sdk/navigation_contract.py`.

| Schema id | Describes |
|---|---|
| `vtcu.agent_navigation_brief/1` | Deterministic `brief` projection: router/child/window/workspace/blocker/transition/scene/landmark views with freshness and omission receipts and typed refusals. |
| `vtcu.semantic_handle/1` | Generation-bound semantic authority over a resolved node; revalidated before `find`/`act`/`type`/`scroll_into_view` use. |
| `vtcu.blocker_truth/1` | Exact-scope blocker classification: `blocking`, `non_blocking`, `none`, `ambiguous`, `inconclusive`. |
| `vtcu.deep_find/1` | Scoped `find` distinguishing visible, off-viewport, virtualized, filter-required, collapsed, blocked, other-window, ambiguous, absent, inconclusive; bounded realization budgets and typed `next` guidance. |
| `vtcu.navigation_route/1` | Read-only route proposal over the frozen public commands; never reports task success. |
| `vtcu.agent_navigation_benchmark_task/1` | One deterministic benchmark task (prompt, subject, state, budgets, witnesses). |
| `vtcu.agent_navigation_baseline_receipt/1` | One baseline task receipt with request/response byte and latency witnesses. |
| `vtcu.agent_navigation_baseline_summary/1` | Aggregate index recomputed from baseline receipts against frozen thresholds. |
| `vtcu.agent_navigation_registration/1` | Benchmark registration: runtime/app bindings, digests, thresholds, exact task order. |

## SDK and missions

| Schema id | Module | Describes |
|---|---|---|
| `vtcu.cross_os_mission_manifest/1` | `src/sdk/mission.py` (also `src/sdk/mission_evidence/raw_proof.py`) | Federated mission manifest: ordered steps over existing public requests. |
| `vtcu.cross_os_mission_step/1` | `src/sdk/mission.py` (also `src/sdk/mission_evidence/raw_proof.py`) | One step's request, budgets, exports, and cleanup bindings. |
| `vtcu.cross_os_mission_receipt/1` | `src/sdk/mission.py` | Detached per-step receipt. |
| `vtcu.cross_os_mission_checkpoint/1` | `src/sdk/mission_checkpoint.py` | Canonical checkpoint record in the per-run hash chain (durable resume state). |
| `vtcu.cross_os_mission_composite_completion/2` | `src/sdk/mission_checkpoint.py` | The only written completion record for composite routes (`workspace_find`, `navigation_brief`); child rows keep `effect_unresolved`. |
| `vtcu.cross_os_mission_composite_completion/1` | `src/sdk/mission_checkpoint.py` | Read-only predecessor; accepted on read, never written. |
| `vtcu.cross_os_mission_bundle/1` | `src/sdk/mission_evidence/raw_proof.py` | Proof-bundle index: covered checkpoint prefix, member inventory with byte counts and digests. |
| `vtcu.cross_os_mission_privacy/1` | `src/sdk/mission_evidence/privacy_gate.py` | Byte-level privacy inspection receipt over every bundle input. |
| `vtcu.cross_os_mission_gate_report/1` | `src/sdk/mission_evidence/privacy_gate.py`; failure payloads in `src/cli.py` | Raw-derived single-run mission verdict with hard-zero counters. |
| `vtcu.mission_admission/1` | `src/sdk/mission_admission.py` | Admission report for a checkpoint root: one executor per mission context, no new mission over an unresolved one. |
| `vtcu.mission_admission_disposition/1` | `src/sdk/mission_admission.py` | Disposition beside run directories that releases one run's admission exclusion. |
| `vtcu.mission_run_evidence/1` | `src/sdk/mission_admission.py` | Canonical member digest list of one run's durable evidence tree. |

| Constant | Value | Module | Governs |
|---|---|---|---|
| `MISSION_CHECKPOINT_POINTER_VERSION` | `1` | `src/sdk/mission_checkpoint.py` | `latest.json` pointer inside a checkpoint root. |

## Platform and display

Authority and process contracts (`src/platform/authority.py`,
`src/platform/helper_domain.py`, `src/cli.py`, `src/backends/win/`):

| Schema id | Module | Describes |
|---|---|---|
| `vtcu.operation_grant/1` | `src/platform/authority.py` (`PROTOCOL_VERSION`) | Wire/interpretation version of `OperationGrant`; a record naming another version is incompatible, never interpreted. |
| `vtcu.route_qualification/1` | `src/platform/authority.py` | Qualification registry a grant names. |
| `vtcu.lifetime.operation_deadline/1` | `src/platform/authority.py` | Admission validity is a deadline; revalidated at every sink, never extended by queue delay. |
| `vtcu.consumption.single_operation/1` | `src/platform/authority.py` | One operation, one grant; effects consumed only as enumerated, each recorded. |
| `vtcu.selection_replacement/1` | `src/platform/authority.py` | The one UIA selection-replacement primitive and effect a clause may carry. |
| `vtcu.protected_selection_designation/1` | `src/platform/authority.py` | Designation of the one protected selection container; states `ungoverned`, `designated`, `invalid`. |
| `vtcu.grant_revocation/1` | `src/platform/authority.py` | Out-of-band revocation channel protocol between a worker process and the transport. |
| `vtcu.helper_domain/1` | `src/platform/helper_domain.py` | Linux xdotool helper contract: process authority over helpers one operation starts. |
| `vtcu.helper_domain.xdotool_effect_helpers/1` | `src/platform/helper_domain.py` | Closure-certificate scope: exactly those helpers, not other effects. |
| `vtcu.compositor_visual/1` | `src/cli.py` | Mutter compositor-side visual helper handshake (`ready` plus window inventory) over stdin/stdout. |
| `vtcu.windows_topology_snapshot/1` | `src/platform/windows_display_provider.py`; writer `src/platform/windows_topology_snapshot.py` | Read-only native Windows display/DPI topology receipt (`win32_displayconfig`). Written by `python -m src windows-topology`. |
| `vtcu.windows_owned_launch/1` | `src/backends/win/owned_process.py` | Owned child-process launch receipt: launch id, root pid/creation time, exit codes, foreground window. |
| `vtcu.windows_activation/1` | `src/backends/win/activation.py` | One Windows activation attempt receipt: normalized request, native API result, process/window identity, lifecycle. |
| `vtcu.windows_activation_cleanup/1` | `src/backends/win/activation.py` | Cleanup receipt for an active activation (exact-HWND close of activation-created windows). |

Typed display/platform contract versions (in-process dataclasses; no wire
version — the package version is the contract):

| Constant | Value | Module |
|---|---|---|
| `PORTAL_CONTRACTS_VERSION` | `1` | `src/platform/portal_contracts.py` |
| `WAYLAND_PROFILE_VERSION` | `1` | `src/platform/wayland_probe.py` |
| `SURFACE_CATALOG_VERSION` | `1` | `src/platform/surface_catalog.py` |

`src/platform/contracts.py` and `src/platform/display_contracts.py` carry no
version constant.

## Vision

| Constant / id | Value | Module | Governs |
|---|---|---|---|
| `VISION_CONTRACTS_VERSION` | `1` | `src/vision/contracts.py` | Typed visual-tier contracts (`RegionProposal`, `ProposalSet`, provider protocol, fusion). |
| `vt.vision.templates/2` | — | `src/vision/templates.py` | Template-registry manifest: name, path, content digest, scope, source-frame provenance, quality metrics. |

Three further schema ids in `src/` use a `vt.` prefix:

| Schema id | Module | Describes |
|---|---|---|
| `vt.atspi.revision_certificate/1` | `src/backends/linux/revision_certificate.py` | Immutable per-walk attestation record. |
| `vt.l6.parallel_scenario_throughput/1` | `src/workers/fanout.py` | Worker fan-out throughput report (`batch_wall_s`, `waves`, per-slot rows). |
| `vt.vision.templates/2` | `src/vision/templates.py` | See above. |

## Workers and receipts

| Constant | Value | Module | Governs |
|---|---|---|---|
| `WORKERS_CONTRACTS_VERSION` | `3` | `src/workers/contracts.py` | Worker receipt wire version. |
| `SUPPORTED_WORKERS_CONTRACTS_VERSIONS` | `{1, 2, 3}` | `src/workers/contracts.py` | Versions the explicit importers accept; not automatic fallbacks. |
| `SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS` | `{3}` | `src/workers/contracts.py` | Versions normal wire I/O accepts and writes. |
| `RECORD_VERSION` | `2` | `src/workers/slot_identity.py` | On-disk slot identity record; an unknown version is refused, never reinterpreted. |
| `PROTOCOL_VERSION` | `1` | `src/workers/storage_broker.py` | Protected-storage broker protocol (`SOCK_SEQPACKET` JSON at its socket). |

| Schema id | Module | Describes |
|---|---|---|
| `vtcu.quarantine/1` | `src/workers/storage_broker.py` | Manifest for quarantined slot content from a former ownership incarnation; never promoted without explicit validation. |

Wire receipt carriers (`src/workers/contracts.py`, `runtime.py`,
`supervisor.py`): `WorkerRefusal`, `BoundedPayloadPartial`,
`BoundedPayloadResult`, `QuotaReceipt`, `EnvelopeReceipt`, `ReapReceipt`.
`WorkerSpec` and `WorkerLease` are not wire receipts.

## Run journal and on-disk artifacts

RunJournal (`src/runjournal.py`) — append-only JSONL, one record per line:

| Constant | Value | Governs |
|---|---|---|
| `RUNJOURNAL_SCHEMA_VERSION` | `1` | `run_started` record's `schema_version`. |

| Record type | When |
|---|---|
| `run_started` | Writer opens; carries `schema_version`, `protocol_version`, runtime `provenance`. |
| `run_aborted` | A new writer finds a previous run without `run_finished`; marks it aborted. |
| `request_received` | Before dispatch; stable `request_id`, canonical `request_sha256`, attempt count, command, redacted args. |
| `dispatch_finished` | After dispatch; outcome, response status and projection, revisions, elapsed time; an error row carries `dispatched`/`error` instead. |
| `transport_reconciled` | A daemon cancellation or deadline learned late; refusal reason and redacted receipt. |
| `run_finished` | Close; command count. Resumed if an interrupted finish left it incomplete. |

Sensitive keys (`password`, `token`, `secret`, `key`, `bearer`) are redacted
before persistence. `read_runjournal` skips truncated or corrupt lines;
`reconcile_runjournal_request` aggregates attempts by request id.

History index (`src/history/index.py`) — disposable SQLite derivative over the
journals; the JSONL files remain the source of truth:

| Constant | Value | Governs |
|---|---|---|
| `INDEX_VERSION` | `1` | Recorded in the index `meta` table. |
| `FINGERPRINT_VERSION` | `1` | Session fingerprint records (`src/history/fingerprints.py`). |

Tables: `events` (journal segments), `requests` (journal dispatch rows),
`runs` (per-run summary), `meta` (build metadata).

Other artifacts written by a session:

| Artifact | Versioning | Shape |
|---|---|---|
| `session.jsonl` (`src/script/jsonl.py`) | None emitted. | `seq` (monotonic), `ts` (wall clock, ms-rounded), `action`, `status`, `elapsed_ms`, plus action-specific `detail` fields. `action` discriminates payload shapes. |
| `latest.json` (`src/session_observe.py`) | None emitted. | Last full-observation summary, written only after a successful full capture. |
| Event journal (`src/events.py`) | None. | In-memory capacity 2048 events; on-disk segments of 5 MiB with up to 3 archives. State keys outside `PATCHABLE_STATE_FLAGS` (`active`, `busy`, `checked`, `collapsed`, `editable`, `enabled`, `expanded`, `focusable`, `focused`, `invalid`, `modal`, `multiselectable`, `pressed`, `read_only`, `selected`, `sensitive`, `showing`, `visible`) force a full resync. |
| Per-observation bundle (`src/observability.py`) | None emitted. | Fixed per-observation files; no manifest is written. |
| Windows companion package (`src/windows_package.py`) | `PACKAGE_SCHEMA_VERSION = 1`; any other value is refused. | Package manifest and install receipt. |
| Bench corpus (`src/bench/corpus.py`) | `CORPUS_SCHEMA_VERSION = 2`; any other value is refused. | Versioned, integrity-checked corpus entry over run journal and privacy-projected scene data. |

## Self-test and capabilities

Self-test evidence bundle (`src/selftest.py`), written by
`python -m src doctor --self-test --json [--output DIR]
[--include-screenshots]`. All three documents carry
`"version": SELF_TEST_VERSION` (`1`):

| Schema | File | Content |
|---|---|---|
| `vtcu.self_test.report` | `report.json` | Stage receipts, verdict, exit-code mapping. |
| `vtcu.self_test.profile` | `profile.json` | Detected profile, display server, Wayland probe receipts. |
| `vtcu.self_test.bundle_manifest` | `manifest.json` | Recursive relative-path digest and size for every bundled file except the manifest itself. |

The bundle also carries `journal.jsonl` (redacted session journal) and
`pin_snapshot.json` (probe output); screenshots only with
`--include-screenshots`.

Capability report (`src/platform/capability_registry.py`,
`CAPABILITY_REPORT_VERSION = 1`), emitted by `doctor`:

| Field | Content |
|---|---|
| `schema_version` | Report version. |
| `runtime` | Live `PlatformCapabilities` facts from the current process. |
| `axes` / `axes_resolved_from` | Matrix tuple (`display_server`, `compositor`, `accessibility_provider`, `topology`) and the probes that resolved it; `null` when unresolved. |
| `support_claim` | `{resolved: true, id, status}` or `{resolved: false, reason}`. |
| `qualification` | Separate qualification status; never inferred from installed dependencies. |
| `evidence` / `limitations` | Supporting paths; claim limitations plus runtime diagnostics. |
| `activation_surfaces` / `mission_workflows` / `agent_navigation_claims` | Checkout-owned claim catalogs. |
