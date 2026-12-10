"""A handle from an older scene acts on its control while that control is
provably the same one.

A handle from ``find`` is bound to the scene revision it was read on, and
every action reads a new scene. A handle taken before an action was refused at
its next use (``scene_revision_drift``) even when nothing about its control
had changed, and the caller spent one call on the refusal and one on a fresh
``find`` that returned the same control. A newer revision is now re-proven:
the handle's query is resolved again on the current scene, and the handle is
honored only when it lands on the very control it was minted for - the same
provider snapshot, which names the AT-SPI object instance and its position,
and the same ancestors. Anything else is refused as before, and so is a node
whose provider names no object instance.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.mcp_agent_results import _project_agent_mutation_result
from src.mcp_target_refs import McpTargetReferences
from src.scene import ancestor_path, resolve_query
from src.sdk.navigation_target import (
    SemanticHandleRefusal,
    mint_semantic_handle,
    provider_snapshot_identity,
    revalidate_semantic_handle,
)
from tests.test_session import FakeBackend, _session

BUS = ":1.42"
RUN_OBJECT = "/org/a11y/atspi/accessible/7"
QUERY = {"name": "Run", "role": "button"}


def _scene(
    *,
    object_path: str | None = RUN_OBJECT,
    index_path: tuple[int, ...] = (0, 1),
    parent_name: str = "Agent",
    present: bool = True,
    collision: bool = False,
    sources: tuple[str, ...] = ("tree",),
) -> dict[str, Any]:
    nodes: dict[str, Any] = {
        "tree:root": {
            "id": "tree:root",
            "name": parent_name,
            "role": "panel",
            "sources": ["tree"],
            "parent_id": None,
            "state": {"visible": True, "offscreen": False},
        },
    }
    if present:
        nodes["tree:run"] = {
            "id": "tree:run",
            "name": "Run",
            "role": "button",
            "automation_id": "RunButton",
            "sources": list(sources),
            "parent_id": "tree:root",
            "state": {"visible": True, "offscreen": False},
            "actionable": True,
            "atspi_root_index": 0,
            "atspi_index_path": list(index_path),
            **(
                {"atspi_object": {"bus_name": BUS, "object_path": object_path}}
                if object_path is not None
                else {}
            ),
        }
    if collision:
        nodes["tree:run-2"] = {
            "id": "tree:run-2",
            "name": "Run",
            "role": "button",
            "automation_id": "RunButtonTwo",
            "sources": ["tree"],
            "parent_id": "tree:root",
            "state": {"visible": True, "offscreen": False},
            "actionable": True,
            "atspi_root_index": 0,
            "atspi_index_path": [0, 2],
            "atspi_object": {"bus_name": BUS, "object_path": "/org/a11y/atspi/accessible/8"},
        }
    return {"source": "provider", "nodes": nodes}


def _authority(
    *,
    revision: int,
    provider_snapshot: str = "provider:pending",
    watcher: int = 4,
) -> dict[str, Any]:
    return {
        "platform": "wslg",
        "router_source": "router:sha256:" + "1" * 64,
        "child_protocol": 11,
        "serving_runtime_sha256": "2" * 64,
        "session_generation": "run-1",
        "watcher_generation": watcher,
        "window": {"identity": "101", "generation": 3},
        "attachment": {"platform": "wslg", "identity": {"window_id": "101"}},
        "scene_revision": revision,
        "provider_snapshot": provider_snapshot,
    }


def _labels(scene: dict[str, Any], node_id: str) -> list[str]:
    return [str(row["label"]) for row in ancestor_path(scene, node_id, max_depth=12)]


def _mint(scene: dict[str, Any], *, revision: int) -> dict[str, Any]:
    node = scene["nodes"]["tree:run"]
    return mint_semantic_handle(
        authority=_authority(
            revision=revision,
            provider_snapshot=provider_snapshot_identity(scene, "tree:run", node),
        ),
        query=QUERY,
        scene=scene,
        node_id="tree:run",
        node=node,
        ancestor_labels=_labels(scene, "tree:run"),
        freshness="fresh",
    )


def _revalidate(
    handle: dict[str, Any],
    scene: dict[str, Any],
    *,
    revision: int,
    watcher: int = 4,
) -> dict[str, Any]:
    return revalidate_semantic_handle(
        handle,
        authority=_authority(revision=revision, watcher=watcher),
        scene=scene,
        resolve=lambda query: resolve_query(scene, query),
        ancestor_labels=lambda node_id: _labels(scene, node_id),
        freshness="fresh",
    )


def test_a_handle_from_an_older_scene_acts_on_the_same_control() -> None:
    handle = _mint(_scene(), revision=7)

    result = _revalidate(handle, _scene(), revision=8)

    assert result["node_id"] == "tree:run"
    assert result["reproven"] == {"from_revision": 7, "to_revision": 8}
    assert result["handle"]["authority"]["scene_revision"] == 8
    assert "reproven" not in _revalidate(handle, _scene(), revision=7)


def test_text_read_off_the_screen_does_not_change_which_control_a_handle_names() -> None:
    # Text typed into a box becomes readable to OCR, which then joins the
    # box's node in the next scene; the box is still the same object.
    handle = _mint(_scene(), revision=7)

    result = _revalidate(handle, _scene(sources=("ocr", "tree", "vision")), revision=8)

    assert result["node_id"] == "tree:run"
    assert result["reproven"] == {"from_revision": 7, "to_revision": 8}


@pytest.mark.parametrize(
    ("minted", "current"),
    [
        pytest.param({}, {"object_path": "/org/a11y/atspi/accessible/99"}, id="another-object-in-its-place"),
        pytest.param({}, {"index_path": (0, 2)}, id="moved"),
        pytest.param({}, {"present": False}, id="gone"),
        pytest.param({}, {"collision": True}, id="a-second-control-answers-its-query"),
        pytest.param({}, {"parent_name": "Settings"}, id="under-other-ancestors"),
        pytest.param({"object_path": None}, {"object_path": None}, id="no-object-instance-named"),
    ],
)
def test_a_handle_from_an_older_scene_is_refused_unless_its_control_is_the_same(
    minted: dict[str, Any],
    current: dict[str, Any],
) -> None:
    handle = _mint(_scene(**minted), revision=7)

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(handle, _scene(**current), revision=8)

    assert raised.value.code == "scene_revision_drift"
    assert raised.value.details["query"] == QUERY
    assert (raised.value.details["expected"], raised.value.details["actual"]) == (7, 8)


def test_a_newer_scene_does_not_excuse_other_authority_drift() -> None:
    handle = _mint(_scene(), revision=7)

    with pytest.raises(SemanticHandleRefusal) as raised:
        _revalidate(handle, _scene(), revision=8, watcher=5)

    assert raised.value.code == "watcher_generation_drift"


class _AccessibleBackend(FakeBackend):
    """The fake desktop with the identity a Linux walk records for each
    control: its AT-SPI position and the object instance that occupies it."""

    def __init__(self) -> None:
        super().__init__()
        self.with_input = True
        self.input_object = RUN_OBJECT

    def snapshot_tree(self):
        tree: dict[str, Any] = super().snapshot_tree()
        for index, control in enumerate(tree["controls"]):
            control["__atspi_root_index"] = 0
            control["__atspi_index_path"] = [0, index]
            control["__atspi_object"] = {
                "bus_name": BUS,
                "object_path": (
                    self.input_object
                    if control.get("name") == "Ask the Security Agent"
                    else f"/org/a11y/atspi/accessible/{index + 1}"
                ),
            }
        return tree


def _type_through_a_handle_found_before_a_click(tmp_path, *, replace_the_input: bool):
    backend = _AccessibleBackend()
    session = _session(tmp_path, backend)
    references = McpTargetReferences()
    query = {"name": "Ask the Security Agent", "role": "textbox"}
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="before-click")
            found = references.project_result(
                session.process({"command": "find", "query": query})
            )
            handle = found["matches"][0]["handle"]
            clicked = session.process(
                {
                    "command": "act",
                    "mode": "best_effort",
                    **references.expand_request(
                        "act", {"action": {"type": "click", "handle": handle}}
                    ),
                }
            )
            assert clicked["status"] == "ok"
            if replace_the_input:
                backend.input_object = "/org/a11y/atspi/accessible/99"
                session.observe(label="input-replaced")
            typed = session.process(
                {
                    "command": "type",
                    "mode": "best_effort",
                    **references.expand_request(
                        "type",
                        {
                            "handle": handle,
                            "text": "written through the older handle",
                            "real_focus": False,
                        },
                    ),
                }
            )
            return typed, backend
    finally:
        references.close()
        session.close()


def test_typing_through_a_handle_found_before_a_click_reaches_the_same_input(tmp_path) -> None:
    typed, backend = _type_through_a_handle_found_before_a_click(
        tmp_path, replace_the_input=False
    )

    assert typed["status"] == "ok"
    assert backend.text_value == "written through the older handle"
    reproven = typed["handle_revalidation"]["reproven"]
    assert reproven["from_revision"] < reproven["to_revision"]


def test_a_handle_whose_input_was_replaced_writes_nothing(tmp_path) -> None:
    typed, backend = _type_through_a_handle_found_before_a_click(
        tmp_path, replace_the_input=True
    )

    assert typed["error"] == "scene_revision_drift"
    assert backend.text_value == ""


def test_the_reply_says_each_time_a_handle_was_reproven() -> None:
    receipt = {
        "status": "resolved",
        "node_id": "tree:field",
        "resolution": {"query": {"name": "field"}, "matches": [{"id": "tree:field"}]},
        "previous_handle_id": "handle:abc",
        "revalidated": True,
        "phase": "pre_dispatch",
        "reproven": {"from_revision": 7, "to_revision": 9},
    }
    repeats: dict[str, Any] = {}
    for _ in range(2):
        reply = _project_agent_mutation_result(
            {"status": "ok", "outcome": "applied", "handle_revalidation": dict(receipt)},
            repeats=repeats,
        )
        assert reply["handle_revalidation"] == {
            "resolved": True,
            "reproven": {"from_revision": 7, "to_revision": 9},
        }
