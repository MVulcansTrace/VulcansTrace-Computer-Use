# VulcansTrace-Computer-Use

**Let an AI agent use real desktop applications, with guardrails against destructive actions and an honest record of what actually happened.**

[![CI](https://github.com/MVulcansTrace/VulcansTrace-Computer-Use/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MVulcansTrace/VulcansTrace-Computer-Use/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Platform: Linux](https://img.shields.io/badge/Platform-Linux-FCC624?logo=linux&logoColor=black)
![MCP server](https://img.shields.io/badge/MCP-stdio%20server-6E56CF)

VT-CU is a computer-use toolkit for AI agents. It gives any agent that speaks the Model Context Protocol (MCP) 14 tools to see a desktop application, click, type and wait for results. It finds controls through the application's accessibility tree (AT-SPI on Linux, UI Automation on Windows) by name and role, not by guessing pixel positions.

It was built by a security analyst, so it treats the agent as untrusted: destructive actions are refused before they reach the application, risky ones wait for a person's one-time approval, and every reply says whether the action verifiably landed.

![On a demo window, VT-CU refuses an agent's destructive command, holds a risky click until the operator approves it once, does not run an exact repeat, and holds the next request again; VT-CU's replies are quoted below the window](media/safety-approval.gif)

## Why it is different

- **Guardrails before effects.** A safety check reads the control an action would touch and the text it would type, before anything is sent. Prohibited commands such as `mkfs`, `dd` onto a disk or `rm -rf /` are refused outright. High-risk ones, such as `sudo` or a control named Delete, Remove or Format, wait until an operator approves that exact action, once; the agent cannot approve itself. An operator's policy file can hold any other control by name, and an exact repeat of a request that already applied is answered from the record instead of being run again.
- **Verified, not assumed.** Typed text is read back from the application before the reply says it landed. An action that may or may not have taken effect is reported as `may_have_applied`, never as success, and every request is journaled with whether it was applied.
- **Controls, not coordinates.** Actions address a control by name and role, so they still land when a layout shifts, and a reference read before the screen changed is checked against the current screen instead of being trusted.

## What works, and what is experimental

Every row on the left is backed by tests and a live run; [STATUS.md](STATUS.md) names each test and run, and lists everything that does not work.

| Works | Experimental |
|---|---|
| The safety checks above, live: `sudo rm -rf`, `mkfs`, `dd` onto a disk and `shutdown` refused before any effect; a held action approved once by its id | **Windows** (UI Automation, the companion package, federation from WSL): 1,818 tests pass against fakes, but nothing has run live on Windows on this build |
| Text entry verified by readback, and a run journal that records refused requests as not applied | **The secure cell** (`vtcu-cell`): its main gate never passed review |
| 14 MCP tools, a JSONL session and a CLI; headless runs on a private Xvfb display | **`exact` mode**: no route is qualified, so it refuses every call |
| A wheel that builds byte-identical twice; 10,607 tests in the full lane | **Pixel and OCR input**: only on unattached windows, and OCR needs a package the wheel does not install |
| An AI agent drove [VulcansTrace Linux Edition](https://github.com/MVulcansTrace/VulcansTrace_Linux_Edition) live through VT-CU to record that project's demo GIFs | **Low-cost models on long tasks**: DeepSeek completed 5 of 5 dialog-recovery runs, but at best 5 of 15 VulcansTrace tasks within a 500,000-token budget |

Known issue on Ubuntu 26.04: its `at-spi2-core` 2.60.4 makes GTK 3 applications keep three descriptors for every accessibility client that has connected and exited, from any client, not only this one, until they stop answering. It is fixed upstream and not yet in Ubuntu.

## See it drive a real app

The demo GIFs in VulcansTrace Linux Edition's README were recorded by an AI agent operating the app through VT-CU's MCP tools. They are edited for length: idle time is cut and the pointer's path between actions is drawn, and every click ring marks a real action on the control the agent used.

<a href="https://github.com/MVulcansTrace/VulcansTrace_Linux_Edition"><img src="https://raw.githubusercontent.com/MVulcansTrace/VulcansTrace_Linux_Edition/main/portfolio-agent.gif" alt="An AI agent asks VulcansTrace's Security Agent about the critical findings and opens a finding's evidence, through VT-CU" width="100%"></a>

## Quick start

From a fresh checkout, on Linux (Python 3.11+; the AT-SPI bindings come from system packages, see [docs/INSTALL_REQUIREMENTS.md](docs/INSTALL_REQUIREMENTS.md)):

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python setup.py build_ext --inplace
```

`build_ext` builds the two native helpers (`src/backends/linux/_xdisplay_custody.c`, `src/workers/_evidence_guard.c`). The editable install also provides the `vtcu` console command, equivalent to `python -m src`.

Check the host:

```bash
.venv/bin/python -m src capabilities
.venv/bin/python -m src doctor --self-test --json
```

`capabilities` reports what this host can do as JSON; `doctor --self-test` runs profile detection, route checks and a live reversible-action slice, and exits 0 when ready, 1 on a failure and 2 when refused.

## Connect an agent

Any MCP client can start the server over stdio, for example:

```json
{
  "mcpServers": {
    "vtcu": {
      "command": "/path/to/VulcansTrace-Computer-Use/.venv/bin/vtcu",
      "args": ["mcp", "--output", "/path/to/vtcu-session"]
    }
  }
}
```

The server starts unattached and performs no effect until the agent attaches. A session then runs:

1. `windows` lists the windows the agent can attach to (read-only).
2. `attach` takes a returned `attach` object unchanged, plus `"mode": "best_effort"`.
3. `type` enters text and reads it back; add `submit` in the same call only when the text should be submitted.
4. `act` performs any other action on a control, such as a click or choosing an option.
5. After the view changes, `observe` or `wait_delta` before the next action.

Add `--risk-policy FILE` to hold more controls by name. Start with [docs/AGENT_QUICKSTART.md](docs/AGENT_QUICKSTART.md); the full JSONL and MCP reference is [docs/SESSION_PROTOCOL.md](docs/SESSION_PROTOCOL.md). The same tools run as a newline-delimited JSON session (`vtcu session`) and as one-shot CLI commands; see [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## What it refuses

- Every effectful call (`attach`, `act`, `type`, `perform`, `recover`) must name `mode` (`"exact"` or `"best_effort"`); a call without it is refused with `mode_required` and is never read as best-effort (`src/session_authority.py`).
- `mode: "exact"` refuses every call with the code `route_unqualified`: no route is registered for exact execution in `src/platform/authority.py`.
- The safety classifier (`src/safety/`) blocks an action whose target control's name contains a high-risk word (`delete`, `remove`, `purge`, `format`, ...) or whose text matches a high-risk command pattern (`sudo`, `rm -rf`, ...) until an operator approves that exact action, once, with `python -m src approve <id>`. Prohibited command patterns (`mkfs`, `dd if=`, `rm -rf /`) are refused unconditionally.
- An action that may or may not have landed is reported as `may_have_applied`, never as success.

## Tests

```bash
./scripts/run_test_pyramid.sh fast   # routine smoke
./scripts/run_test_pyramid.sh full   # every test, serial; report under state/test-pyramid/
```

The full lane collects 10,607 tests. Test dependencies come from the `test` extra; lanes, markers and the runner's options are in [docs/TEST_PYRAMID.md](docs/TEST_PYRAMID.md). [STATUS.md](STATUS.md) says what works and what does not, with the test for each.

## Layout

| Path | Contents |
| --- | --- |
| `src/` | The Python package: CLI, session, MCP server, platform backends, discovery, script engine, vision, recorder. |
| `tests/` | pytest suites. |
| `ops/` | Operator scripts: host bootstrap, the secure cell, the task control lane, live checks. |
| `scripts/` | Development helpers, including `run_test_pyramid.sh`. |
| `examples/` | Sample target applications (a GTK4 fixture, a VulcansTrace discovery app). |
| `demos/` | Declarative JSON demo scripts. |
| `probes/` | Environment probes (nested display cells, custody helpers). |
| `packaging/` | Windows companion packaging assets. |
| `media/` | Images used by this README. |
| `docs/` | Documentation. |

## Documentation

| Document | Contents |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Ground rules for agents working in this repository. |
| [STATUS.md](STATUS.md) | What works, what does not, and the test for each. |
| [CHANGELOG.md](CHANGELOG.md) | Observable changes, newest first. |
| [docs/INSTALL_REQUIREMENTS.md](docs/INSTALL_REQUIREMENTS.md) | System packages, Python dependencies, the Windows companion, checking an installation. |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Every CLI command, JSON scripts, selectors, waits, display profiles, environment variables, troubleshooting. |
| [docs/AGENT_QUICKSTART.md](docs/AGENT_QUICKSTART.md) | Shortest path for an agent driving a desktop through the MCP server. |
| [docs/SESSION_PROTOCOL.md](docs/SESSION_PROTOCOL.md) | The JSONL session wire contract: commands, fields, refusal codes. |
| [docs/SCHEMA_REGISTRY.md](docs/SCHEMA_REGISTRY.md) | Every versioned schema and protocol constant, and the versioning rules. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layering, the module map, worker isolation, selector resolution. |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Development setup, building the helpers and the wheel, conventions. |
| [docs/TEST_PYRAMID.md](docs/TEST_PYRAMID.md) | Test tiers, the runner's two modes, the accounting report, the host lock. |
| [docs/CELL_A2_INTEGRATION.md](docs/CELL_A2_INTEGRATION.md) | The experimental secure cell: a WSL2 distribution with separate accounts for the tool, the applications and storage. |

## How it is built

VT-CU is developed with AI coding agents under the rules in [AGENTS.md](AGENTS.md): a claim that something works counts only as a passing test or a recorded run, and a change lands with the `STATUS.md` row that proves it.

## License

Apache License 2.0; see [LICENSE](LICENSE).
