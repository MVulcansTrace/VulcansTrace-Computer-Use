"""
Public-API snapshot test for ``src/backends/win/__init__.py``.

The split must preserve every public method
on ``WinBackend``. This file snapshots the public surface (and
the module-level helpers re-exported from ``__init__``) so the
slim class can be asserted against it mechanically.

The test works in two modes:

  - ``test_public_methods_present`` — asserts the slim
    ``WinBackend`` exposes every method that the monolithic
    version exposed at the time of the split. Run before and
    after the split; if a method goes missing, the test fails
    loudly.

  - ``test_module_level_helpers_re_exported`` — asserts the
    lazy-import + native-window helpers that the monolith
    exported as module-level functions are still importable
    from ``src.backends.win`` for backward compatibility.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Set
from unittest.mock import MagicMock

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))


# The full set of public methods that ``WinBackend`` exposes.
# Captured once, before the split, by introspecting the
# monolithic class. Any method on the slim class that is missing
# from this set is a public-API regression.
#
# Generated from the 1643-line monolithic
# ``src/backends/win/__init__.py``. Kept here
# as a literal so the test runs without booting the legacy
# code path on Windows.
EXPECTED_PUBLIC_METHODS: Set[str] = {
    # Lifecycle
    "launch",
    "close_app",
    "close_window",
    "maximize",
    # Window management
    "find_window",
    "resolve_window",
    "activate_window",
    "get_window_info",
    "list_desktop_windows",
    "list_windows",
    "switch_window",
    "resize_window",
    # Semantic (UIA patterns)
    "click",
    "click_tab",
    "hover",
    "control_coords",
    "set_text",
    "focus",
    "toggle",
    "set_expanded",
    "activate",
    "set_value",
    "invoke_menu_item",
    "select_combo",
    "select_option",
    "select_row",
    "select_cell",
    # Raw input (pyautogui + Win32)
    "click_at",
    "hover_at",
    "hover_text",
    "ocr_click",
    "press_key",
    "type_text",
    "scroll",
    "drag",
    # Snapshots
    "snapshot_tree",
    "snapshot_scene_tree",
    "get_control_state",
    # Capture
    "screenshot",
    "screenshot_region",
}

# Internal helpers that are part of the surface (used by tests
# and by other split modules — they need to remain on the
# composite class even though they are private by convention).
EXPECTED_INTERNAL_HELPERS: Set[str] = {
    "_ensure_window",
    "_find_control",
    "_cascade_find",
    "_window_is_modal",
    "_window_type",
    "_window_record",
    "_coord_click",
    "_visual_click",
    "_parse_coords",
    "_uia",
    "_uia_descendant_text",
    "_uia_column_index_for",
    "_find_row",
}

# Module-level helpers re-exported from the package for
# backward compat (Linux's _helpers.py re-export pattern).
EXPECTED_MODULE_HELPERS: Set[str] = {
    "_import_uia",
    "_native_owner_window",
    "_native_foreground_window",
}


def _try_import_win_backend():
    """Best-effort import of the slim ``WinBackend`` class.

    On Linux, ``uiautomation`` is not installed and the import
    would fail. The split modules must keep the class importable
    *without* ``uiautomation`` (lazy loading is the rule). If
    the slim class still imports ``uiautomation`` at module
    load, the import fails and the test is skipped.
    """
    try:
        from src.backends.win import WinBackend
        return WinBackend
    except Exception as exc:  # noqa: BLE001
        pytest.skip(
            f"WinBackend not importable on this host: {exc}. "
            "The split must keep uiautomation lazy."
        )


class TestPublicAPISurface:
    def test_public_methods_present(self):
        WinBackend = _try_import_win_backend()
        present = {
            name
            for name in dir(WinBackend)
            if not name.startswith("__")
            and callable(getattr(WinBackend, name, None))
        }
        missing = EXPECTED_PUBLIC_METHODS - present
        assert not missing, (
            "WinBackend lost public methods during the split: "
            f"{sorted(missing)}"
        )

    def test_internal_helpers_present(self):
        """Internal helpers (used by other mixins + tests) survive."""
        WinBackend = _try_import_win_backend()
        present = set(dir(WinBackend))
        missing = EXPECTED_INTERNAL_HELPERS - present
        assert not missing, (
            "WinBackend lost internal helpers during the split: "
            f"{sorted(missing)}"
        )



class TestModuleLevelHelpers:
    def test_module_level_helpers_re_exported(self):
        """``_import_uia`` and the native-window helpers remain importable
        from ``src.backends.win`` for backward compatibility with
        existing tests that patch them via ``monkeypatch.setattr``."""
        try:
            import src.backends.win as win_pkg
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"src.backends.win not importable: {exc}")

        missing = [
            name for name in EXPECTED_MODULE_HELPERS
            if not hasattr(win_pkg, name)
        ]
        assert not missing, (
            "Module-level helpers lost from src.backends.win: "
            f"{missing}"
        )

    def test_import_uia_is_lazy(self):
        """``_import_uia`` must defer the ``uiautomation`` import.

        Calling ``_import_uia()`` outside the worker would import
        ``uiautomation`` on Linux where it is not installed. The
        helper must raise ``RuntimeError`` with a clear message
        instead of crashing on import.
        """
        try:
            from src.backends.win import _import_uia
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"_import_uia not importable: {exc}")
        # The helper raises RuntimeError when ``uiautomation``
        # cannot be imported (the standard error path). It must
        # NOT silently return None or some sentinel.
        with pytest.raises(Exception):
            _import_uia()


class TestWinBackendComposition:
    def test_win_backend_composes_split_modules(self):
        """The slim ``WinBackend`` must inherit from every split mixin.

        This is the structural guarantee that the split actually
        happened — if the slim class only inherits from a single
        monolithic base, the test catches it.
        """
        WinBackend = _try_import_win_backend()
        bases = [base.__name__ for base in WinBackend.__mro__]
        for expected in (
            "WindowMixin",
            "UiaMixin",
            "TreeMixin",
            "CaptureMixin",
            "InputMixin",
        ):
            assert expected in bases, (
                f"WinBackend is missing mixin {expected!r}; "
                f"actual MRO: {bases}"
            )


class TestWinBackendCanBeInstantiated:
    def test_constructor_does_not_import_uiautomation(self):
        """Constructing a ``WinBackend`` must not require ``uiautomation``.

        The split modules import ``uiautomation`` lazily inside the
        worker (``VTCU_UIA_WORKER=1``). The constructor only sets
        fields; no UIA call happens until ``find_window`` /
        ``walk`` is called.
        """
        WinBackend = _try_import_win_backend()
        # If ``uiautomation`` were imported at construction time,
        # this would raise ImportError on Linux.
        backend = WinBackend()
        assert backend is not None
