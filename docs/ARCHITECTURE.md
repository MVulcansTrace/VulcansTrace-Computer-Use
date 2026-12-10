# Architecture

VulcansTrace-Computer-Use (VT-CU) is a Python tool for AI-driven desktop
automation on Linux and Windows: it observes a desktop, selects targets in
a running application, clicks and types, and reports what happened. On
Linux it reads user interfaces over AT-SPI and drives X11/XWayland and
Wayland sessions; on Windows it reads interfaces over UI Automation (UIA).
Four surfaces drive the same core: a CLI (`python -m src ...`), a
persistent JSONL session protocol, an MCP stdio server, and a typed Python
SDK with an optional local daemon. Every effectful operation passes
through an authority contract before anything is dispatched.

## Layers

```mermaid
flowchart TD
    CLI["src/cli.py<br/>discover, run, session, mcp, daemon"] --> SES
    MCP["src/mcp_server.py<br/>MCP stdio server"] --> SES
    SDK["src/sdk<br/>typed client, federated client, daemon"] --> SES
    SES["src/session.py — DesktopSession<br/>observe / act / dispatch / authority mixins"] --> SCN
    SES --> BE
    SCN["Scene and selectors<br/>src/scene.py, src/events.py,<br/>src/discover/"] --> BE
    BE["Backends<br/>src/backends/linux — AT-SPI, X11, portals<br/>src/backends/win — UIA, Win32"] --> PLT
    PLT["Platform layer<br/>src/platform — contracts, factory,<br/>authority, input router, capture broker"]
    SES -.runs inside.-> ISO["Worker sandbox and secure cell<br/>src/workers, src/cell_a2.py, src/cell_entry.py"]
    BE -.AT-SPI RPC.-> WRK["src/platform/a11y_worker.py<br/>isolated AT-SPI process"]
```

- **Entry points** parse arguments or protocol frames, construct a
  `DesktopSession` (or a one-shot backend), and project results.
- **Session** keeps one backend alive across requests — process/window
  identity, caches, and the target map survive between turns.
  `DesktopSession` composes observation (`session_observe`), action
  (`session_act`), multi-step execution (`session_perform`), exact native
  binding (`session_exact_binding`), and boundary admission
  (`session_authority`) mixins over a typed command registry
  (`session_dispatch`) and shared helpers (`session_common`).
- **Scene and selectors** turn raw trees into a fused semantic scene graph
  (`scene.py`), journal revisioned events (`events.py`), and resolve
  targets through strategy contracts, discovery walkers, and selector
  memory.
- **Backends** perform the work per operating system, each a facade over
  window, input, accessibility/text, capture, and tree mixins.
- **Platform layer** holds the shared OS-facing services: typed contracts,
  construction and capability probing, authority, the input router, the
  capture broker, display topology, and AT-SPI worker supervision.
- **SDK, worker sandbox, secure cell**: typed clients and the local
  daemon; sessions inside an isolated sandbox (`src/workers`); the secure
  cell gated by `cell_a2.py` and `cell_entry.py`.

## Module map — every tracked Python module under `src/`

| Module | Purpose |
|---|---|
| **`src` (root)** | |
| `src/__init__.py` | Package marker. |
| `src/__main__.py` | `python -m src` entry point delegating to the CLI. |
| `src/cell_a2.py` | Admission of the trusted owner of a secure-cell operation. |
| `src/cell_entry.py` | Entry enforcement for the installed `vtcu-cell` secure cell. |
| `src/cli.py` | Argument parsing and command dispatch for the CLI. |
| `src/continuation_contract.py` | Decides whether a returned `next` is a request the caller can make as it stands. |
| `src/events.py` | Revisioned semantic desktop events and safe incremental scene patches. |
| `src/mcp_agent_results.py` | Agent-facing MCP result projection and failure classification. |
| `src/mcp_server.py` | Zero-dependency MCP stdio server exposing the session as tools. |
| `src/mcp_surface.py` | Pure MCP tool-surface selection and bounded agent projection. |
| `src/mcp_target_refs.py` | Session-owned MCP references to immutable native semantic authority. |
| `src/observability.py` | Agent-facing observation and recovery bundles. |
| `src/runjournal.py` | Versioned append-only RunJournal of session request/response chronology. |
| `src/runjournal_redaction.py` | Field-policy redaction for RunJournal request arguments. |
| `src/runjournal_tools.py` | Offline RunJournal tooling: inspect, validate, summarize, diff. |
| `src/scene.py` | Fused semantic scene graph for AI-facing desktop observations. |
| `src/selector_memory.py` | Persistent per-app selector memory with verify-on-use. |
| `src/selftest.py` | One-command release-readiness self-test. |
| `src/session.py` | Persistent JSONL `DesktopSession`: construction, attach, protocol dispatch, event stream, window reconciliation. |
| `src/session_act.py` | Act/type/fill_form/recover commands and selector memory. |
| `src/session_authority.py` | Operation admission at the public command boundary. |
| `src/session_common.py` | Shared private helpers for the desktop session modules. |
| `src/session_dispatch.py` | Typed command registry and dispatch adapters for desktop sessions. |
| `src/session_exact_binding.py` | Exact native (X11) authorization binding, separate from the visited surface. |
| `src/session_ledger.py` | The agent's frame of reference, carried on every response. |
| `src/session_observe.py` | Observe/status/wait/find commands for the desktop session. |
| `src/session_perform.py` | Transactional multi-step execution (`perform`). |
| `src/session_popup_capture.py` | Receipt-gated popup pixel capture for the session layer. |
| `src/session_query.py` | Read-only retained-scene queries for the desktop session. |
| `src/timing.py` | Small flag-gated timing primitives for runtime diagnostics. |
| `src/windows_companion.py` | WSL-to-Windows bridge to a native Windows JSONL session. |
| `src/windows_package.py` | Builds and verifies a deterministic per-user Windows companion package. |
| `src/x11_passive_context.py` | Passive X11 selection proof state and public command interception. |
| `src/x11_passive_session.py` | Opt-in local stdio proof session; normal sessions never construct it. |
| **`src.backends`** | |
| `src/backends/__init__.py` | Action backends and the refusal contracts a backend reports when it will not select a window. |
| `src/backends/roles.py` | Normalized role names and per-platform role maps. |
| `src/backends/visual_policy.py` | Gates ordinary pixel-to-seat input, not capture or semantic actions. |
| **`src.backends.linux`** | |
| `src/backends/linux/__init__.py` | Linux backend facade composing the window/input/AT-SPI/capture/tree mixins. |
| `src/backends/linux/_event_source.py` | Reads one event's optional metadata without retrying a vanished accessible. |
| `src/backends/linux/_helpers.py` | Shared Linux helpers: xdotool/xprop wrappers, clipboard, AT-SPI action helpers. |
| `src/backends/linux/_icccm_close.py` | Fixed ICCCM `WM_DELETE_WINDOW` close-request helper role. |
| `src/backends/linux/atspi.py` | AT-SPI control finding, text, and semantic action mixin. |
| `src/backends/linux/capture.py` | Screenshot and region capture mixin for the Linux backend. |
| `src/backends/linux/compositor_artifacts.py` | Shared publication of compositor PNGs and receipts. |
| `src/backends/linux/events.py` | Native AT-SPI event adapter for the semantic event journal. |
| `src/backends/linux/input.py` | Input injection mixin: click, hover, scroll, keys, drag. |
| `src/backends/linux/mutter_capture.py` | Read-only exact-window PNG capture through the private GNOME broker. |
| `src/backends/linux/mutter_visual.py` | Single-use native authority in the opted-in private GNOME compositor. |
| `src/backends/linux/pending_close.py` | Custody of unresolved native close attempts. |
| `src/backends/linux/popup_association.py` | Exact popup-surface association receipts for the Linux backend. |
| `src/backends/linux/popup_selection.py` | Session-side proxy for the worker-owned popup watch and selection. |
| `src/backends/linux/portal_client.py` | XDG ScreenCast and RemoteDesktop portal clients. |
| `src/backends/linux/portal_transport.py` | Gio transport for portal requests and Unix descriptors. |
| `src/backends/linux/revision_certificate.py` | Gap-free revision certificate for AT-SPI snapshot reuse. |
| `src/backends/linux/tree.py` | Tree snapshot mixin: flat and scene trees, subtree splice. |
| `src/backends/linux/walk_index.py` | Hierarchical walk-tree index with exact descendant spans. |
| `src/backends/linux/windows.py` | Window management mixin: launch, find, activate, identity reconciliation. |
| `src/backends/linux/x11_native.py` | Read-only X11 window facts over a short-lived ctypes connection. |
| `src/backends/linux/x11_passive_wire.py` | Minimal raw X11 protocol client for the passive selection witness. |
| `src/backends/linux/x11_passive_witness.py` | Kernel-attested passive lifetime witness for one X11 window ID. |
| **`src.backends.linux.mutter_broker`** | |
| `src/backends/linux/mutter_broker/__init__.py` | Packaged GNOME Shell capture-broker extension resources (opt-in). |
| **`src.backends.win`** | |
| `src/backends/win/__init__.py` | Windows backend facade plus the raw-coordinate dispatch choke. |
| `src/backends/win/_helpers.py` | Lazy `uiautomation` import and Win32 HWND helpers. |
| `src/backends/win/activation.py` | Fail-closed Windows shell/AppModel activation provider. |
| `src/backends/win/capture.py` | Receipt-bearing Windows capture, isolated to the attached native window. |
| `src/backends/win/events.py` | Bounded Windows UI Automation event subscription. |
| `src/backends/win/input.py` | Raw coordinate and keyboard input mixin for the Windows backend. |
| `src/backends/win/keyboard.py` | Validated keyboard batches bound to an already-foreground Windows target. |
| `src/backends/win/owned_process.py` | Win32 no-activation launch and exact owned-process-tree lifecycle. |
| `src/backends/win/text.py` | Windows text transactions: one native control, one write, complete readback. |
| `src/backends/win/tree.py` | Tree snapshot mixin for the Windows backend. |
| `src/backends/win/uia.py` | UIA element resolution and pattern actions, including the selector cascade. |
| `src/backends/win/windows.py` | Window management mixin for the Windows backend. |
| **`src.bench`** | |
| `src/bench/__init__.py` | Benchmark tasks, evaluators, runner, and corpus export. |
| `src/bench/corpus.py` | Self-contained corpus exporter for benchmark trajectories. |
| `src/bench/evaluators.py` | Deterministic evaluators for benchmark tasks. |
| `src/bench/runner.py` | Executes benchmark tasks, evaluates outcomes, scores results. |
| `src/bench/task_schema.py` | Benchmark task schema and registry. |
| **`src.discover`** | |
| `src/discover/__init__.py` | UI tree discovery. |
| `src/discover/linux.py` | Linux UI tree discovery via AT-SPI2. |
| `src/discover/win.py` | Windows UI tree discovery via `uiautomation`. |
| **`src.fixture_app`** | |
| `src/fixture_app/__init__.py` | Package marker for the fixture application. |
| `src/fixture_app/fixture_app.py` | Minimal GTK4 fixture window used by the self-test as a live target. |
| **`src.history`** | |
| `src/history/__init__.py` | Indexed cross-run queries over events and RunJournal. |
| `src/history/api.py` | Public history query APIs. |
| `src/history/fingerprints.py` | Versioned session fingerprints for cross-run comparison. |
| `src/history/index.py` | Disposable SQLite index over event journal and RunJournal records. |
| `src/history/locator.py` | Stable semantic locators for scene nodes. |
| `src/history/segment_reader.py` | Disk reader for event journal segments. |
| **`src.platform`** | |
| `src/platform/__init__.py` | Platform abstraction layer. |
| `src/platform/_helper_domain_init.py` | Launcher and namespace init of one operation-owned helper domain. |
| `src/platform/a11y_client.py` | Supervised JSONL client for the isolated AT-SPI worker. |
| `src/platform/a11y_worker.py` | The isolated AT-SPI worker process; the only process importing GI/libatspi. |
| `src/platform/authority.py` | The exact-authority contract: mode, route registry, grants, effect receipts. |
| `src/platform/capability_registry.py` | Static catalog of implemented platform and workflow capabilities. |
| `src/platform/capture_broker.py` | Capture-provider selection with coordinate-aware receipts. |
| `src/platform/contracts.py` | Typed vocabulary: `ApplicationIdentity`, `WindowRef`, `CaptureResult`, `InputResult`, `PlatformCapabilities`, error hierarchy. |
| `src/platform/dispatch_scope.py` | Scoped execution evidence: who invoked what, what it did, what is unresolved. |
| `src/platform/display_contracts.py` | Display model and coordinate-space contracts. |
| `src/platform/display_providers.py` | Display topology providers building the `DisplayModel`. |
| `src/platform/display_transform.py` | Centralized coordinate transformations. |
| `src/platform/factory.py` | Backend construction, display-server detection, capability probing. |
| `src/platform/helper_domain.py` | Operation-owned execution domains for fixed, stateless helpers. |
| `src/platform/input_router.py` | Capability-based input driver chain with receipts. |
| `src/platform/nested_cell.py` | Nested GNOME/Mutter Wayland development cell. |
| `src/platform/portal_contracts.py` | Portal consent, session, and refusal contracts. |
| `src/platform/surface_catalog.py` | What this build can do on this host, named in one place. |
| `src/platform/topology_guard.py` | Stale topology detection and coordinate invalidation. |
| `src/platform/wayland_probe.py` | Composable Wayland capability profile probe. |
| `src/platform/windows_display_provider.py` | Native Windows display-topology and DPI truth. |
| `src/platform/windows_topology_snapshot.py` | Persistence boundary for one native Windows topology snapshot. |
| `src/platform/windows_window_capture.py` | Bounded background Win32 window rendering; never reads desktop pixels. |
| **`src.record`** | |
| `src/record/__init__.py` | Orchestrates video recording during script execution. |
| `src/record/capture.py` | Frame capture thread. |
| `src/record/overlay.py` | Overlay rendering: cursor highlight and mask regions. |
| **`src.safety`** | |
| `src/safety/__init__.py` | Action risk classification and privilege safety package. |
| `src/safety/classifier.py` | Action risk classifier for desktop and system interactions. |
| `src/safety/containment.py` | Privilege boundary containment for terminal launch and command execution. |
| `src/safety/contracts.py` | Data contracts and risk tiers for the action risk policy engine. |
| `src/safety/rules.py` | Rule definitions and pattern matchers for action risk evaluation. |
| `src/safety/sensors.py` | Environmental sensors for host system health. |
| **`src.script`** | |
| `src/script/__init__.py` | Package marker for the script engine. |
| `src/script/executor.py` | Executes a validated action script against a platform backend. |
| `src/script/jsonl.py` | Structured JSONL trace logger. |
| `src/script/loader.py` | Loads and parses JSON/YAML action scripts. |
| `src/script/schema.py` | Action types and script validation. |
| `src/script/waits.py` | Wait-condition engine (`time.monotonic` only). |
| **`src.sdk`** | |
| `src/sdk/__init__.py` | Typed runtime SDK, local daemon, and telemetry contracts. |
| `src/sdk/client.py` | In-process typed client over `DesktopSession`. |
| `src/sdk/contracts.py` | Typed runtime contract for the SDK and local daemon. |
| `src/sdk/daemon_client.py` | Client for the local daemon's Unix-socket transport. |
| `src/sdk/daemon_server.py` | Local same-user daemon over a mode-0600 Unix socket. |
| `src/sdk/deep_find.py` | Bounded semantic search and realization helpers. |
| `src/sdk/federated_client.py` | Typed composition of one WSLg session and one Windows companion session. |
| `src/sdk/mission.py` | Bounded, proof-carrying orchestration over one federated desktop client. |
| `src/sdk/mission_admission.py` | Mission admission: one executor per mission context; run lifecycle classification. |
| `src/sdk/mission_checkpoint.py` | Crash-readable, tamper-evident persistence for federated mission execution. |
| `src/sdk/navigation_brief.py` | Deterministic agent-navigation brief projections. |
| `src/sdk/navigation_contract.py` | Strict validators for agent-navigation wire contracts. |
| `src/sdk/navigation_route.py` | Deterministic, non-executing navigation route proposals. |
| `src/sdk/navigation_target.py` | Generation-bound semantic target authority. |
| `src/sdk/otel.py` | OpenTelemetry span exporter for RunJournal records. |
| `src/sdk/shared_artifact.py` | Fail-closed identity checks for files shared between WSL and Windows. |
| `src/sdk/stdio_process_client.py` | Typed client for a child process serving the canonical JSONL protocol. |
| `src/sdk/transactional_transfer.py` | Fail-closed file and clipboard delivery across the WSLg/Windows boundary. |
| `src/sdk/window_correlation.py` | Fail-closed current-frame correlation for WSLg and native HWND surfaces. |
| `src/sdk/windows_companion_client.py` | Typed platform adapter for a Windows session reached through WSL stdio. |
| **`src.sdk.mission_evidence`** | |
| `src/sdk/mission_evidence/__init__.py` | Independent, deterministic proof bundles for durable cross-OS missions. |
| `src/sdk/mission_evidence/inventory.py` | Byte inventory, safe paths, and filesystem primitives for mission evidence. |
| `src/sdk/mission_evidence/privacy_gate.py` | Raw-derived privacy receipts and mission gate reports. |
| `src/sdk/mission_evidence/raw_proof.py` | Mission proof-bundle creation, reopening, validation, and reporting. |
| `src/sdk/mission_evidence/renderer.py` | Deterministic mission gate-report HTML rendering. |
| **`src.vision`** | |
| `src/vision/__init__.py` | Screen capture and visual find API for tree-less UIs. |
| `src/vision/composite.py` | Text-anchored composite proposals. |
| `src/vision/contracts.py` | Visual region-proposal contracts. |
| `src/vision/glyphs.py` | Geometric glyph labeling. |
| `src/vision/ocr.py` | OCR helpers for clicking on-screen text. |
| `src/vision/providers.py` | Deterministic visual proposal providers. |
| `src/vision/som.py` | Set-of-Mark rendering for region proposals. |
| `src/vision/template.py` | OpenCV template matching engine. |
| `src/vision/templates.py` | Registered template catalog. |
| `src/vision/xshm_capture.py` | Direct X11 capture via `XShmGetImage` or `XGetImage`. |
| **`src.workers`** | |
| `src/workers/__init__.py` | Isolated desktop runner contracts and runtime. |
| `src/workers/_daemon_mount_hold.py` | Mount-namespace pre-hold, exec'd inside the final mount namespace. |
| `src/workers/_host_probe.py` | Short-lived stdlib probe of the kernel facilities a worker domain needs. |
| `src/workers/_owner_resume.py` | Continuation of one exec'd cell owner inside its namespace. |
| `src/workers/_sandbox_launcher.py` | Owner-bound launcher and namespace bootstrap of one worker sandbox. |
| `src/workers/cell_l6.py` | The supported secure-cell entry for an owner-bound driver. |
| `src/workers/cell_owner.py` | Owner-bound execution of one trusted Python driver inside the cell. |
| `src/workers/contracts.py` | Worker isolation contracts. |
| `src/workers/credential_minter.py` | Bounded credential minting and remote runtime acquisition. |
| `src/workers/descriptor_custody.py` | Descriptor custody: every acquired descriptor is registered before its syscall and closed once, with truthful outcomes. |
| `src/workers/evidence_guard.py` | Operation-time guards for bounded publication and slot reset. |
| `src/workers/fanout.py` | Bounded scenario fan-out over supervisor-owned worker leases. |
| `src/workers/host_admission.py` | Host and interpreter admission of a kernel execution domain. |
| `src/workers/lock_custody.py` | Lock custody: no interruption leaves a lock held that no frame will release. |
| `src/workers/membership.py` | The published membership of one worker's isolation domain. |
| `src/workers/outcomes.py` | In-process, immutable per-slot outcome records. |
| `src/workers/readiness.py` | Readiness evidence for one envelope start. |
| `src/workers/receipt_compat.py` | Explicit offline compatibility loading of v1 and v2 worker receipts. |
| `src/workers/receipt_io.py` | Validated worker receipt loading for persisted evidence. |
| `src/workers/runtime.py` | One isolated desktop envelope: sandbox, private X11/bus, readiness, receipts. |
| `src/workers/sandbox_birth.py` | Sandbox birth and closure: a sandbox runs only while its owner holds a verified kernel handle to it. |
| `src/workers/slot_identity.py` | Stable slot identity and exclusive cross-process ownership. |
| `src/workers/storage_broker.py` | Protected-storage broker: sole writer of protected names under the store. |
| `src/workers/store_client.py` | Owner-side client of the protected-storage broker (cell mode only). |
| `src/workers/supervisor.py` | Worker supervisor: claim, quota, reset, and reap over worker slots. |

## Platform boundary

Platform-neutral code — session, scene, events, selector strategy
contracts, script engine, SDK types, RunJournal, MCP/CLI surfaces —
contains no per-OS imports at module level. The Windows-only dependency
(`uiautomation`) is imported lazily inside `src/backends/win`; GI/libatspi
is imported only by the isolated AT-SPI worker.

Per-OS code lives in two places:

- `src/backends/linux` — AT-SPI discovery and semantic actions, xdotool
  window management and input fallback, mss/xwd/XShm capture, XDG portal
  clients, and the opt-in GNOME compositor broker.
- `src/backends/win` — UIA resolution and pattern actions, Win32 window
  and input primitives, per-monitor DPI awareness, and owned-process
  lifecycle. DPI awareness is write-once, so the backend package
  establishes it before any DPI-sensitive native object is created.

### Backend choice

`src/platform/factory.py` is the only construction path; every CLI command,
session, and executor obtains its backend there.

1. `detect_display_server()` classifies the session: `win32` on Windows;
   otherwise `XDG_SESSION_TYPE` (`wayland` or `x11`), then
   `WAYLAND_DISPLAY` (wayland), then `DISPLAY` (x11), else `unknown`.
2. `create_platform()` maps `x11`/`wayland` to `LinuxBackend`, `win32` to
   `WinBackend`; anything else raises `RuntimeError`.
3. `ensure_backend_services()` attaches the live services: on a Linux
   backend it starts the isolated AT-SPI worker before any accessibility
   discovery or event registration, probes capabilities, upgrades the
   backend exactly once, and marks it factory-managed.
4. `probe_capabilities()` reports implemented and currently reachable
   capabilities — never what an installed-but-unwired driver could do in
   principle. It fills `PlatformCapabilities` with input drivers
   (`atspi_action`, `xdotool`, `portal_remote_desktop`, `uia`), capture
   providers (`mss`, `xshm_ctypes`, `xwd`, `portal_pipewire`), a
   window-enumeration mode (`uia`, `ewmh+atspi`, `atspi`, `ewmh`, or
   `none`), accessibility-bus status, a Wayland profile on Wayland, and
   diagnostics for anything missing. On native Wayland, arbitrary window
   enumeration is unsupported without a live AT-SPI provider; EWMH
   handles reach only XWayland clients.

`Platform.close()` releases the services the bundle owns, including the
AT-SPI worker.

## AT-SPI worker isolation

The parent session process never imports GI/libatspi: those libraries can
block, cache stale state, or abort the importing process. All AT-SPI work
runs in `src/platform/a11y_worker.py` — the only production process allowed
to import GI/libatspi — which owns AT-SPI discovery, semantic actions,
control-state reads, and native event registration, and serves a
synchronous stdin/stdout JSONL loop with no GLib main loop, pumping the
default main context non-blockingly before each operation so libatspi's
D-Bus-updated caches answer freshly.

Supervision lives in `src/platform/a11y_client.py`:

- The factory's Linux path spawns `python -m src.platform.a11y_worker`
  (`VTCU_PYTHON` if set, else `sys.executable`) and waits for a health
  round-trip; an unhealthy worker is stopped and reported as a diagnostic.
- The worker mints one instance identity per process, published in its
  init reply; grants bind it, so a grant never executes in a replacement.
- The client keeps a supervisor generation that increments on every spawn.
  Read-only requests may retry once after an automatic restart; mutating
  requests are never replayed after dispatch — a crash or timeout raises
  `WorkerError` with `outcome="unknown"`, so the caller must observe first.
- `restart()` replaces the worker and returns the new generation; grants
  bound to an older provider generation are refused.
- Grant revocation travels a pipe pair with an acknowledgement round-trip;
  an unacknowledged worker is contained (SIGTERM, then SIGKILL, bounded).

## Selector resolution

Controls are resolved by a tiered cascade in each backend; find requests
are resolved against the retained scene.

### Linux

The backend cascade (`src/backends/linux/__init__.py`) is `automation_id`
(AT-SPI attributes or id property) → `name` (accessible name) → `role` +
`index` (normalized role) → coordinate fallback (bbox center click). Action
execution itself is tiered: AT-SPI `Action` first, AT-SPI `Text` for
editable controls, then xdotool input injection.

Avalonia applications on Linux do not surface `AutomationProperties` over
AT-SPI, so `src/discover/linux.py` detects the known provider pair
(`_provider_has_known_id_gap`) and elides automation-id probes for those
applications rather than issue probes that return empty.

### Windows

The backend cascade (`UiaMixin._cascade_find` in `src/backends/win/uia.py`)
walks the UIA tree to a bounded depth with all specified selector fields
ANDed and scores matches — AutomationId exact, name exact or substring,
role, class name, index, bbox, and a `uia_identity` binding (pid + HWND +
runtime id) that pins one exact element; the best score wins.

### Scene-level resolution

`src/scene.py` records for every node the most specific selector it can
support — `automation_id`, `name`/`role`/`index`, `bbox`,
`atspi_root_index`/`atspi_index_path`, `uia_identity`, `visual`, or raw
`coords` — in that order; `resolve_query()` resolves find requests against
the retained scene, and `src/selector_memory.py` re-verifies each learned
selector on use.

## Operation mode and authority

Authority attaches to operations, not to attachments or sessions: an
attached session grants no effect on its own. The contract lives in
`src/platform/authority.py`; `src/session_authority.py` applies it at the
public command boundary.

- Every effectful request carries `mode`, exactly `exact` or `best_effort`.
  Omission refuses `mode_required`; any other value, `mode_invalid`.
  Nothing defaults it — the CLI `act` command takes `--mode` as required.
- Layer 1, `admit()`, runs once per public operation before any
  preparation that could produce an effect. For `exact` it resolves the
  one route the operation would need (`exact_route_for()`) and checks it
  against `ROUTE_QUALIFICATIONS`, a deny-by-default registry whose entries
  — global X11 pointer/keyboard routes, clipboard and window management,
  AT-SPI action/text/value/selection/focus routes, portal and compositor
  routes, UIA and Win32 input — are all currently `unqualified`, each with
  the dependency that keeps it there. Exact execution therefore refuses
  with `route_unqualified` on every call, naming the route and its
  dependency, dispatches nothing, and does not fall back to best-effort:
  the caller must start a new operation with `mode: "best_effort"`.
- For `best_effort` the operation runs through the backend's legacy
  cascade (`backend.best_effort_cascade`), which picks among the
  registry's best-effort routes at run time. Admission issues an
  `OperationGrant`: immutable, operation-scoped, versioned
  (`vtcu.operation_grant/1`), carrying a deadline, the enumerated effects
  (preparation/primary/cleanup, each with an acknowledgement rule), and
  the bound material of the arguments named at admission. Grants cross
  process boundaries only as strictly validated wire records
  (`grant_from_wire()`).
- Layer 2, `require_effect()`, runs at every effect-producing sink —
  xdotool verbs, AT-SPI actions and writes, clipboard writes, window
  management, compositor and Windows primitives. A sink without a valid
  grant refuses; it never infers authority from an attached session.
- Outcomes are per-effect receipts (`not_applied`, `may_have_applied`,
  `applied`), merged monotonically, authorization kept apart from execution.

The wire fields of grants, receipts, and per-command mode handling belong
to the session protocol; see [SESSION_PROTOCOL.md](SESSION_PROTOCOL.md).

## Related documents

[README.md](../README.md) — overview and quick start ·
[AGENTS.md](../AGENTS.md) — agent guidance · [USER_GUIDE.md](USER_GUIDE.md) — CLI usage ·
[AGENT_QUICKSTART.md](AGENT_QUICKSTART.md) — agent onboarding ·
[SESSION_PROTOCOL.md](SESSION_PROTOCOL.md) — JSONL wire protocol ·
[SCHEMA_REGISTRY.md](SCHEMA_REGISTRY.md) — schema versions ·
[TEST_PYRAMID.md](TEST_PYRAMID.md) — test lanes · [DEVELOPMENT.md](DEVELOPMENT.md) — workflow ·
[INSTALL_REQUIREMENTS.md](INSTALL_REQUIREMENTS.md) — install requirements ·
[CELL_A2_INTEGRATION.md](CELL_A2_INTEGRATION.md) — secure-cell integration.
