"""Unit tests for AT-SPI D-Bus AutomationId extraction."""

from typing import Any, Dict, Optional
import pytest

from src.discover.linux import (
    _get_automation_id,
    _full_probes,
    _should_probe_ids,
)


class MockAccessible:
    """Mock AT-SPI accessible object for testing attribute extraction."""

    def __init__(
        self,
        attrs: Optional[Any] = None,
        acc_id: Optional[Any] = None,
        name: str = "",
    ):
        self._attrs = attrs
        self._acc_id = acc_id
        self._name = name

    def get_attributes(self):
        if isinstance(self._attrs, Exception):
            raise self._attrs
        return self._attrs

    def get_id(self):
        if isinstance(self._acc_id, Exception):
            raise self._acc_id
        return self._acc_id

    def get_name(self):
        return self._name


def test_get_automation_id_exact_priority_keys():
    """Verify standard priority keys are correctly resolved."""
    cases = [
        ({"automation-id": "AgentWorkspaceInput"}, "AgentWorkspaceInput"),
        ({"automation_id": "FindingsDataGrid"}, "FindingsDataGrid"),
        ({"AutomationId": "VerifyFindingBtn"}, "VerifyFindingBtn"),
        ({"automationid": "RulesTable"}, "RulesTable"),
        ({"id": "CustomCtrl123"}, "CustomCtrl123"),
        ({"xml-id": "D9_TEST_FINDING"}, "D9_TEST_FINDING"),
        ({"toolkit_id": "ToolkitElem42"}, "ToolkitElem42"),
        ({"tag": "MainToolbarTag"}, "MainToolbarTag"),
        ({"control-id": "CtrlSubmitOrder"}, "CtrlSubmitOrder"),
        ({"x:Name": "AdvancedOptionsBtn"}, "AdvancedOptionsBtn"),
    ]
    for attrs, expected in cases:
        acc = MockAccessible(attrs=attrs)
        assert _get_automation_id(acc) == expected


def test_get_automation_id_semicolon_string():
    """Verify legacy semicolon-delimited string attribute formatting."""
    raw_str = "class:Button;toolkit:Avalonia;automation-id:RunAgentBtn;state:enabled"
    acc = MockAccessible(attrs=raw_str)
    assert _get_automation_id(acc) == "RunAgentBtn"


def test_get_automation_id_attached_property_normalization():
    """Verify Avalonia XAML attached properties (AutomationProperties.AutomationId)."""
    acc1 = MockAccessible(attrs={"AutomationProperties.AutomationId": "WorkspaceInputArea"})
    assert _get_automation_id(acc1) == "WorkspaceInputArea"

    acc2 = MockAccessible(attrs={"automation-properties.automation-id": "DynamicQueryInput"})
    assert _get_automation_id(acc2) == "DynamicQueryInput"


def test_get_automation_id_empty_and_sentinel_rejection():
    """Verify empty, zero, -1, null, and none sentinel values are rejected."""
    sentinels = ["", " ", "-1", "0", "null", "none", "None"]
    for sent in sentinels:
        acc = MockAccessible(attrs={"automation-id": sent, "id": sent}, acc_id=sent)
        assert _get_automation_id(acc) == ""


def test_get_automation_id_fallback_acc_id():
    """Verify fallback to acc.get_id() when attributes are absent."""
    acc = MockAccessible(attrs={}, acc_id="998877")
    assert _get_automation_id(acc) == "998877"


def test_get_automation_id_exception_resilience():
    """Verify exceptions during D-Bus calls degrade gracefully to empty string."""
    acc = MockAccessible(attrs=RuntimeError("D-Bus Timeout"), acc_id=RuntimeError("Peer Dead"))
    assert _get_automation_id(acc) == ""


def test_full_probes_flags(monkeypatch):
    """Verify environment variable overrides for automation-id full probing."""
    monkeypatch.delenv("VT_ATSPI_FULL_PROBES", raising=False)
    monkeypatch.delenv("VT_PROBE_AUTOMATION_IDS", raising=False)
    assert not _full_probes()

    monkeypatch.setenv("VT_ATSPI_FULL_PROBES", "1")
    assert _full_probes()

    monkeypatch.delenv("VT_ATSPI_FULL_PROBES", raising=False)
    monkeypatch.setenv("VT_PROBE_AUTOMATION_IDS", "1")
    assert _full_probes()
