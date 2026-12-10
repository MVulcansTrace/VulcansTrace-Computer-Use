"""
The task exit bar: what fresh-agent evidence is allowed to conclude.

The bar this replaces required *two consecutive rounds, one per model, both
lanes passing together* (``admission.repeat_only_if_both_pass``). Five rounds
scored 0/2, 0/2, 1/2, 0/2, 1/2 and it never closed. The reason was not the
tool: the model-free control lane reaches the same goal in 15 calls with zero
refusals, and the last round's failing lane spent 32 of its 45 on orientation
with no tool defect found. A simultaneity requirement makes the bar depend on
the weakest model in the pair, which nobody here owns.

So the bar separates two questions with different owners — is the tool
complete (control lane), and can agents navigate it (a passing model lane on
the same build) — and these tests pin the separation rather than any one
round's numbers.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ops.fresh_pair_round import (
    classify_lane,
    collect_runs,
    evaluate_task_exit,
    lane_exit_code,
    lane_stop_owner,
    provider_of,
    served_models,
)


def _run(
    model: str, passed: bool, build: str | None = "wheel-1", **extra: Any
) -> dict[str, Any]:
    # A real lane always records what answered it; these fixtures default to
    # "the endpoint served what was asked" so each test stays about its own
    # subject, and the substitution tests below override it explicitly.
    extra.setdefault("served_models", [model])
    return {"model": model, "passed": passed, "build": build, **extra}


_CONTROL_CLEARS = {"verdict": "tool_prerequisites_present"}


@pytest.mark.parametrize(
    "model,provider",
    [
        ("MiniMax-M3", "MiniMax"),
        ("MiniMax-M2.5", "MiniMax"),
        ("zai/glm-5.3-flash", "Z.ai"),
        ("GLM-5.3-Flash", "Z.ai"),
        ("gemini-3.8-flash", "Google"),
        # The lane's request and the name DeepSeek serves it under must read
        # as one vendor, or every DeepSeek lane would read as substituted.
        ("deepseek/deepseek-v4-flash", "DeepSeek"),
        ("deepseek-v4-flash", "DeepSeek"),
        ("scripted/deterministic", "scripted"),
        ("some-new-thing", "unknown:some-new-thing"),
    ],
)
def test_models_are_grouped_by_provider_not_by_name(model: str, provider: str):
    """A vendor is read from the model name's prefix, so a new model from a
    known vendor reads as that vendor."""
    assert provider_of(model) == provider


def test_one_passing_model_lane_on_the_build_clears_the_bar():
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[_run("deepseek/deepseek-v4-flash", True,
                   served_models=["deepseek-v4-flash"])],
    )
    assert verdict["qualified"] is True
    assert verdict["passing_providers"] == ["DeepSeek"]


def test_passes_need_not_be_simultaneous_or_consecutive():
    """The explicit reversal. Two passes compose even though they came from
    different rounds with failures between them — when a run happened is not
    what makes its pass composable."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("MiniMax-M3", True),
            _run("MiniMax-M2.5", False, owner="agent"),
            _run("MiniMax-M2.5", False, owner="agent"),
            _run("zai/glm-5.3-flash", True),
        ],
    )
    assert verdict["qualified"] is True


def test_the_control_lane_alone_does_not_clear_the_bar():
    """The control answers whether the tool is complete, never whether a
    model can drive it: with no model lane passing, the bar stays shut."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[_run("scripted/deterministic", True),
              _run("deepseek/deepseek-v4-flash", False, owner="agent")],
    )
    assert verdict["qualified"] is False
    assert verdict["blocked_on"] == ["agent_lane_passes"]


def test_one_tool_owned_run_blocks_however_many_passed():
    """A passing majority never outvotes a source defect."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("MiniMax-M3", True),
            _run("zai/glm-5.3-flash", True),
            _run("MiniMax-M2.5", False, classification="tool_owned_certain"),
        ],
    )
    assert verdict["qualified"] is False
    assert "no_open_tool_defect" in verdict["blocked_on"]
    assert verdict["tool_owned_runs"] == [
        {"model": "MiniMax-M2.5", "reason": "tool_owned_certain"}
    ]


def test_agent_owned_failures_never_block():
    """The finding the round program ended on: a lane that burned its budget
    orienting is cognition, and the control lane is what says so."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("MiniMax-M3", True),
            _run("zai/glm-5.3-flash", True),
            _run("MiniMax-M2.5", False, owner="agent"),
        ],
    )
    assert verdict["qualified"] is True


def test_a_control_lane_that_never_reached_the_goal_blocks_every_pass():
    verdict = evaluate_task_exit(
        control={"verdict": "tool_owned_certain"},
        runs=[_run("MiniMax-M3", True), _run("zai/glm-5.3-flash", True)],
    )
    assert verdict["qualified"] is False
    assert "control_lane_clears" in verdict["blocked_on"]


def test_a_missing_control_lane_is_not_a_silent_pass():
    verdict = evaluate_task_exit(
        control=None,
        runs=[_run("MiniMax-M3", True), _run("zai/glm-5.3-flash", True)],
    )
    assert verdict["qualified"] is False
    assert "control_lane_clears" in verdict["blocked_on"]


def test_passes_on_different_builds_are_not_a_joint_claim():
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("MiniMax-M3", True, build="wheel-1"),
            _run("zai/glm-5.3-flash", True, build="wheel-2"),
        ],
    )
    assert verdict["qualified"] is False
    assert verdict["blocked_on"] == ["shared_build"]


def test_an_unrecorded_build_is_refused_rather_than_assumed():
    """A pruned admission must not be read as "same build as the others"."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("MiniMax-M3", True, build=None),
            _run("zai/glm-5.3-flash", True, build=None),
        ],
    )
    assert verdict["qualified"] is False
    assert verdict["blocked_on"] == ["shared_build"]


def test_runs_are_collected_from_lane_artifacts_not_from_agent_claims(tmp_path: Path):
    lane = tmp_path / "round-x" / "a"
    lane.mkdir(parents=True)
    (lane / "verification.json").write_text(json.dumps({
        "model": "MiniMax-M3", "passed": True, "copy_byte_exact": True,
    }))
    (lane / "admission.json").write_text(json.dumps({"wheel_sha256": "abc123"}))
    pruned = tmp_path / "round-x" / "b"
    pruned.mkdir()
    (pruned / "verification.json").write_text(json.dumps({
        "model": "MiniMax-M2.5", "passed": False,
    }))

    runs = collect_runs([tmp_path / "round-x"])

    assert runs == [
        {"round": "round-x", "lane": "a", "model": "MiniMax-M3", "passed": True,
         "served_models": [], "build": "abc123", "owner": None,
         "owner_evidence": None,
         "classification": None, "rescore_provenance": None},
        {"round": "round-x", "lane": "b", "model": "MiniMax-M2.5", "passed": False,
         "served_models": [], "build": None, "owner": None,
         "owner_evidence": None,
         "classification": None, "rescore_provenance": None},
    ]
    # None, not absent: a lane that wrote its own receipt must say it was
    # not re-derived, so the field marks the exception and never the rule.


def test_a_control_lane_beside_its_agent_lanes_is_read_not_crashed(tmp_path: Path):
    """A scripted lane records its whole classification; an agent lane none.

    Every earlier round wrote the control lane outside the round
    root, so `collect_runs` never met both shapes at once and the gates
    compared a dict against a set of verdict strings.
    """
    round_root = tmp_path / "round-y"
    for lane, result in (
        ("control", {"passed": True, "model": "scripted/deterministic",
                     "classification": {"schema": "vtcu.fresh_pair_classification/2",
                                        "verdict": "tool_owned_certain"}}),
        ("a", {"passed": True, "model": "minimax-code/MiniMax-M3",
               "served_models": ["MiniMax-M3"]}),
    ):
        (round_root / lane).mkdir(parents=True)
        (round_root / lane / "verification.json").write_text(json.dumps(result))

    runs = collect_runs([round_root])

    # The verdict is read out of the object, so the tool-owned gate can see it.
    assert [run["classification"] for run in runs] == [None, "tool_owned_certain"]
    verdict = evaluate_task_exit(control=_CONTROL_CLEARS, runs=runs)
    # (These fixtures record no admission, so `shared_build` also refuses;
    # the subject here is that the tool-owned verdict was seen at all.)
    assert "no_open_tool_defect" in verdict["blocked_on"]


# --------------------------------------------------------------------------
# What a control-lane stop is allowed to accuse.
#
# The classifier used to default to ``tool_owned_certain`` whenever a stop
# offered no candidate list, so *not knowing whose fault a stop was* read as
# *proof the source was broken* — and class 1 authorises a source change.
# Five model-free `picker-reopen` runs were scored that way and all five were
# bugs in the instrument. These pin the
# inverted default: class 1 is earned, never defaulted to.
# --------------------------------------------------------------------------


def _stop(**extra: Any) -> dict[str, Any]:
    scripted = {"completed": False, "stopped_at": "some_step",
                "refusal": "command failed", "steps": [{"step": "some_step"}]}
    return {**scripted, **extra}


def test_a_stop_with_no_owner_in_the_evidence_accuses_nobody():
    """The whole defect, in one assertion: ignorance is not a tool defect."""
    verdict = classify_lane(scripted=_stop(), result={"passed": False})
    assert verdict["verdict"] == "control_stop_untriaged"


def test_an_ignored_offer_is_the_drivers_error_not_the_tools():
    """Run 1 of the picker floor: the lane read ``matches[].handle``, found a
    legitimate null, and ignored the exact ``next`` continuation beside it."""
    verdict = classify_lane(
        scripted=_stop(unused_offers=["next", "final.handle"]),
        result={"passed": False},
    )
    assert verdict["verdict"] == "control_lane_addressing_error"
    assert verdict["evidence"]["unused_offers"] == ["next", "final.handle"]


def test_a_fixture_that_never_staged_is_not_a_tool_defect():
    """Runs 3-5: a populated recent list the editor never loaded."""
    verdict = classify_lane(
        scripted=_stop(premise_held=False), result={"passed": False},
    )
    assert verdict["verdict"] == "fixture_premise_absent"


@pytest.mark.parametrize("completed", [False, True])
def test_a_broken_promise_is_the_only_route_to_class_one(completed):
    verdict = classify_lane(
        scripted=_stop(completed=completed, contract_violation="route promised produces_handle"),
        result={"passed": False},
    )
    assert verdict["verdict"] == "tool_owned_certain"


def test_a_broken_promise_outranks_an_unused_offer():
    """Precedence matters: a tool that broke its own contract is still a tool
    defect even when the same response offered somewhere else to go."""
    verdict = classify_lane(
        scripted=_stop(contract_violation="declared produces_handle, produced none",
                       unused_offers=["near_misses"], premise_held=False),
        result={"passed": False},
    )
    assert verdict["verdict"] == "tool_owned_certain"


def test_reaching_the_goal_still_clears_the_control_lane():
    verdict = classify_lane(
        scripted={"completed": True, "steps": [{"step": "a"}]},
        result={"passed": True},
    )
    assert verdict["verdict"] == "tool_prerequisites_present"


def test_driver_completion_denied_by_the_oracle_needs_triage():
    verdict = classify_lane(
        scripted={"completed": True, "steps": [{"step": "a"}]},
        result={"passed": False},
    )
    assert verdict["verdict"] == "control_stop_untriaged"


def test_an_untriaged_stop_blocks_the_bar_without_accusing_the_tool():
    """It must not qualify, and it must not appear as a tool defect either."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("minimax-code/MiniMax-M3", True),
            _run("zai/glm-5.3-flash", True),
            _run("qwen/qwen3.8-max", False, classification="control_stop_untriaged"),
        ],
    )
    assert verdict["blocked_on"] == ["no_untriaged_stop"]
    assert verdict["tool_owned_runs"] == []
    assert verdict["untriaged_runs"] == [
        {"model": "qwen/qwen3.8-max", "lane": None}
    ]


def test_an_untriaged_control_lane_blocks_on_both_of_its_own_gates():
    verdict = evaluate_task_exit(
        control={"verdict": "fixture_premise_absent"},
        runs=[_run("minimax-code/MiniMax-M3", True),
              _run("zai/glm-5.3-flash", True)],
    )
    assert verdict["blocked_on"] == ["control_lane_clears", "no_untriaged_stop"]


# --------------------------------------------------------------------------
# Which model actually answered.
#
# `--model` is a request. Five lanes asked for `zai/glm-5.3-flash` and every
# assistant message came back `MiniMax-M3`, because routing pointed at a
# MiniMax endpoint that ignored the name. A pass is credited to the model
# that answered, never to the one requested.
# --------------------------------------------------------------------------


def test_passing_providers_name_the_model_that_answered_not_the_one_requested():
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("minimax-code/MiniMax-M3", True, served_models=["MiniMax-M3"]),
            _run("zai/glm-5.3-flash", True, served_models=["MiniMax-M3"]),
        ],
    )
    assert verdict["passing_providers"] == ["MiniMax"]


def test_a_lane_with_no_served_model_receipt_is_refused_not_credited():
    """Same conservatism as `shared_build`: absent evidence is not a pass."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("minimax-code/MiniMax-M3", True, served_models=["MiniMax-M3"]),
            _run("zai/glm-5.3-flash", True, served_models=[]),
        ],
    )
    assert verdict["blocked_on"] == ["verified_providers"]
    assert verdict["unverified_provider_runs"] == [
        {"lane": None, "requested": "zai/glm-5.3-flash"}
    ]


def test_served_models_are_read_from_the_assistant_stream(tmp_path: Path):
    lane = tmp_path / "round" / "b"
    lane.mkdir(parents=True)
    (lane / "agent-output.jsonl").write_text(
        json.dumps({"type": "assistant",
                    "message": {"model": "deepseek-v4-flash"}}) + "\n"
        + json.dumps({"type": "assistant",
                      "message": {"model": "deepseek-v4-flash"}}) + "\n"
        + "not json\n"
    )
    # Each served name once, and a malformed line must not abort the read.
    assert served_models(lane) == ["deepseek-v4-flash"]


# --------------------------------------------------------------------------
# Who ended the lane.
#
# A lane the provider refused did not fail the task, but the scorer used to
# record it identically to one that did: `passed: false` and nothing else.
# One lane took a terminal HTTP 429 nine calls in and its receipt
# reads as a scored failure; it was kept out of the round only by a
# paragraph in an assessment, which no downstream reader parses.
# --------------------------------------------------------------------------


def _launcher(lane: Path, status: str, **extra: Any) -> Path:
    (lane / "agent").mkdir(parents=True, exist_ok=True)
    (lane / "agent" / "process-result.json").write_text(
        json.dumps({"status": status, "return_code": 1, **extra})
    )
    return lane


@pytest.mark.parametrize(
    "status,owner",
    [
        ("provider_refused", "provider"),
        ("provider_transport_error", "provider"),
        ("harness_error", "harness"),
        ("preflight_admitted_no_model_request", "harness"),
        # The model owns its own clock and always has: earlier rounds
        # recorded a lane ended by the harness deadline as
        # driver-owned. Excusing it here would retire a whole class of real
        # failures by mapping one string.
        ("deadline_exceeded", None),
        ("agent_exited", None),
        ("agent_completed_task_unadjudicated", None),
    ],
)
def test_the_launcher_receipt_decides_who_ended_the_lane(
    tmp_path: Path, status: str, owner: str | None
):
    lane = _launcher(tmp_path / "b", status)
    assert lane_stop_owner(lane)["owner"] == owner


def test_a_lane_with_no_launcher_receipt_is_unowned_not_guessed(tmp_path: Path):
    """Absent evidence names nobody: a lane with no receipt must not be read
    as an excuse."""
    lane = tmp_path / "b"
    lane.mkdir()
    assert lane_stop_owner(lane) == {
        "owner": None, "launcher_status": None, "evidence": None
    }


def test_a_provider_refused_lane_is_triaged_rather_than_untriaged():
    """The whole point: a 429 is an owner in the evidence, so it neither
    blocks `no_untriaged_stop` nor accuses the tool."""
    verdict = evaluate_task_exit(
        control=_CONTROL_CLEARS,
        runs=[
            _run("minimax-code/MiniMax-M3", True, served_models=["MiniMax-M3"]),
            _run("zai/glm-5.3-flash", True, served_models=["glm-5.3-flash"]),
            _run("alibaba-token-plan/qwen3.8-flash", False, owner="provider",
                 owner_evidence="b/agent/process-result.json status="
                                "'provider_refused'"),
        ],
    )
    assert verdict["qualified"] is True
    assert verdict["untriaged_runs"] == []
    assert verdict["tool_owned_runs"] == []


def test_an_unevidenced_owner_claim_is_stripped_and_still_blocks(tmp_path: Path):
    """`owner` without `owner_evidence` is a bare token, and a bare token has
    never been allowed to clear a blocking gate. Driven through the real
    `collect_runs`, because that is where the stripping lives - asserting it
    on a hand-built dict would pin nothing."""
    lane = tmp_path / "round" / "b"
    lane.mkdir(parents=True)
    (lane / "verification.json").write_text(json.dumps({
        "model": "alibaba-token-plan/qwen3.8-flash",
        "passed": False,
        "owner": "provider",
    }))
    runs = collect_runs([tmp_path / "round"])
    assert runs[0]["owner"] is None
    assert "no_untriaged_stop" in evaluate_task_exit(
        control=_CONTROL_CLEARS, runs=runs
    )["blocked_on"]


def test_an_evidenced_owner_claim_survives_collect_runs(tmp_path: Path):
    """The counterpart: a claim that names its evidence reaches the gate,
    so `lane_stop_owner`'s output actually triages the lane it wrote."""
    lane = tmp_path / "round" / "b"
    lane.mkdir(parents=True)
    (lane / "verification.json").write_text(json.dumps({
        "model": "alibaba-token-plan/qwen3.8-flash",
        "passed": False,
        "owner": "provider",
        "owner_evidence": "b/agent/process-result.json status='provider_refused'",
    }))
    runs = collect_runs([tmp_path / "round"])
    assert runs[0]["owner"] == "provider"
    assert evaluate_task_exit(
        control=_CONTROL_CLEARS, runs=runs
    )["untriaged_runs"] == []


def test_a_refused_lane_exits_5_not_1(tmp_path: Path):
    """Exit 1 means the model failed the task. Returning it for a transport
    refusal told every caller something untrue."""
    assert lane_exit_code({"passed": False}) == 1
    assert lane_exit_code({"passed": False, "stop": {"owner": "provider"}}) == 5
    assert lane_exit_code({"passed": False, "stop": {"owner": None}}) == 1
    # A lane that reached the goal is a pass whatever ended the transport
    # afterwards; ownership decides nothing once the criteria are met.
    assert lane_exit_code({"passed": True, "stop": {"owner": "provider"}}) == 0
