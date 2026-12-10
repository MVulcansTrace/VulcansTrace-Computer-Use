"""Pins for xdotool delivery certainty.

The probes produced outcome=applied / method=xdotool for a click whose
handler crashed the app. These pins hold the fix: no silent outcome
default, and delivery confirmation only from the one path that observes
application-side acceptance (AT-SPI DoAction).
"""

import pytest

from src.platform.contracts import InputResult
from src.platform.input_router import InputRouter


def test_input_result_outcome_has_no_silent_default():
    """Constructing a receipt without an explicit outcome must fail."""
    with pytest.raises(TypeError):
        InputResult(driver="xdotool", action="click")


def test_synthetic_receipts_do_not_claim_confirmation():
    """An xdotool-method receipt reports delivery, never confirmation."""
    result = InputResult(driver="xdotool", outcome="applied", action="click")
    assert result.outcome == "applied"
    assert result.delivery_confirmed is False


def test_dispatch_operation_confirms_only_atspi(monkeypatch):
    """Router receipts: atspi_action confirmed; xdotool/portal not."""
    router = InputRouter.__new__(InputRouter)  # bypass env detection
    monkeypatch.setattr(router, "_release_modifiers", lambda: "")

    _, receipt = router.dispatch_operation(
        action="click", operation=lambda: "atspi_action", clear_before=False
    )
    assert receipt.driver == "atspi_action"
    assert receipt.outcome == "applied"
    assert receipt.delivery_confirmed is True

    _, receipt = router.dispatch_operation(
        action="click", operation=lambda: "xdotool", clear_before=False
    )
    assert receipt.driver == "xdotool"
    assert receipt.outcome == "applied"
    assert receipt.delivery_confirmed is False


def test_negative_atspi_sentinel_is_not_delivery_confirmation(monkeypatch):
    """Provider identity is not success: unavailable focus stays unconfirmed."""
    router = InputRouter.__new__(InputRouter)
    monkeypatch.setattr(router, "_release_modifiers", lambda: "")

    _, receipt = router.dispatch_operation(
        action="focus",
        operation=lambda: "atspi_focus_unavailable",
        clear_before=False,
    )

    assert receipt.driver == "atspi_action"
    assert receipt.outcome == "applied"
    assert receipt.delivery_confirmed is False

    _, receipt = router.dispatch_operation(
        action="focus",
        operation=lambda: "atspi_focus",
        clear_before=False,
    )
    assert receipt.delivery_confirmed is True


def test_structured_provider_can_state_delivery_confirmation(monkeypatch):
    """New semantic providers may carry an explicit confirmation bit."""
    router = InputRouter.__new__(InputRouter)
    monkeypatch.setattr(router, "_release_modifiers", lambda: "")

    _, receipt = router.dispatch_operation(
        action="set_text",
        operation=lambda: {
            "method": "atspi_editable_text",
            "delivery_confirmed": True,
        },
        clear_before=False,
    )

    assert receipt.delivery_confirmed is True


def test_a_refusal_keeps_the_keys_it_names_through_the_receipt_wrapper(monkeypatch):
    """A GTK 3 menu item's refusal names the keys that reach it instead. The
    receipt wrapper re-raises it with its action named; without its keys,
    the reply to Mousepad's refused Toolbar proposed nothing."""
    from src.platform.contracts import RouteUnavailableError

    router = InputRouter.__new__(InputRouter)
    monkeypatch.setattr(router, "_release_modifiers", lambda: "")

    def refuse():
        raise RouteUnavailableError("'Toolbar' (menu item): activated only from the keyboard",
                                    route="its menu path", code="menu_item_keyboard_only",
                                    keys=("Alt+V", "t"))

    with pytest.raises(RouteUnavailableError) as refused:
        router.dispatch_operation(action="click", operation=refuse, clear_before=False)
    assert str(refused.value).startswith("click failed: ")
    assert refused.value.keys == ("Alt+V", "t")
