"""Budget for the agent tool catalog's per-request token cost.

``tools/list`` is re-sent with every model request, so the byte size of
the 14 agent tools' descriptions plus their compact inputSchema JSON is
a cost the agent pays on every turn. These tests pin that cost near its
current size and keep the ``mode`` facts documented on every effectful
tool - the fact most likely to be lost while shrinking.
"""

from __future__ import annotations

import json

from src.mcp_server import TOOL_DEFS, _COMPOSITOR_TOOL_DEFS, _MISSION_TOOL_DEFS
from src.mcp_surface import AGENT_TOOL_NAMES, build_surface_manifest

#: Ceiling (bytes of description + compact inputSchema JSON over the 14
#: agent tools) on the per-request token cost an agent pays: the served
#: catalog rides on every model request.
TOOL_DESCRIPTION_BUDGET_BYTES = 22_350


def _served_agent_tools() -> list[dict]:
    """Build the agent catalog exactly as the server serves ``tools/list``."""
    manifest = build_surface_manifest(
        TOOL_DEFS,
        optional_tool_groups={
            "mission": _MISSION_TOOL_DEFS,
            "compositor": _COMPOSITOR_TOOL_DEFS,
        },
        negotiated_commands=(),
        tool_surface="agent",
        federated=False,
        instructions="",
        server_info={"name": "test"},
    )
    names = set(AGENT_TOOL_NAMES)
    return [tool for tool in manifest["tools"] if tool["name"] in names]


def _catalog_bytes(tools: list[dict]) -> int:
    return sum(
        len(tool.get("description", "").encode())
        + len(json.dumps(tool.get("inputSchema", {}), separators=(",", ":")).encode())
        for tool in tools
    )


def test_agent_catalog_serves_exactly_the_bounded_tools() -> None:
    tools = _served_agent_tools()
    assert sorted(tool["name"] for tool in tools) == sorted(AGENT_TOOL_NAMES)


def test_agent_catalog_stays_under_the_description_budget() -> None:
    assert _catalog_bytes(_served_agent_tools()) <= TOOL_DESCRIPTION_BUDGET_BYTES


def test_effectful_tools_document_mode_as_required() -> None:
    from src.platform.authority import EFFECTFUL_OPERATIONS

    tools = {tool["name"]: tool for tool in _served_agent_tools()}
    for name in sorted(set(AGENT_TOOL_NAMES) & EFFECTFUL_OPERATIONS):
        schema = tools[name]["inputSchema"]
        assert "mode" in schema["required"], (name, "mode not required")
        mode = schema["properties"]["mode"]
        text = mode["description"]
        assert text.startswith("Required"), (name, text)
        assert "best_effort" in text, (name, text)
        assert "route_unqualified" in text, (name, text)
        assert "mode_required" in text, (name, text)


def test_find_documents_its_conditional_mode_requirement() -> None:
    tools = {tool["name"]: tool for tool in _served_agent_tools()}
    mode = tools["find"]["inputSchema"]["properties"]["mode"]
    assert "realization.enabled" in mode["description"]
    assert mode["description"].startswith("Required only when")
