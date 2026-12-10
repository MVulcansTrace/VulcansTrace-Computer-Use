"""Platform abstraction layer.

Public contracts live in :mod:`src.platform.contracts`.  The factory in
:mod:`src.platform.factory` is the single construction point for platform
services.  Backend-specific implementations live under ``src/backends/``
and are wired in by the factory — callers never import them directly.
"""

from __future__ import annotations
