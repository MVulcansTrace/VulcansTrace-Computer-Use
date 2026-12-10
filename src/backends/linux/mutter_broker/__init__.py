"""Packaged GNOME Shell 50 capture-broker extension resources (opt-in).

The extension under ``org.vtcu.native_capture/`` is plain data: it is staged
verbatim into the nested cell's private ``XDG_DATA_HOME`` by
``NestedGnomeCell(enable_capture_broker=True)`` before the compositor starts,
then enabled through the supported Shell Extensions D-Bus API. Importing this
Python module does not enable the extension; only the opted-in cell stages
the compositor code. Host extension/config directories are not touched.

The constants here are the single source of truth for the broker contract
shared between the staging side (``src/platform/nested_cell.py``) and D-Bus
clients.
"""

from __future__ import annotations

from pathlib import Path

#: GNOME Shell extension UUID (also the staged directory name).
EXTENSION_UUID = "org.vtcu.native_capture"

#: Bus name, object path and interface exported by the broker extension.
BROKER_DBUS_NAME = "org.vtcu.NativeCapture"
BROKER_OBJECT_PATH = "/org/vtcu/NativeCapture"
BROKER_INTERFACE = "org.vtcu.NativeCapture"

#: Opt-in gate. The broker refuses to own its bus name unless this flag is
#: ``"1"`` in the nested shell's environment AND the session bus lives
#: beneath the cell-private ``XDG_RUNTIME_DIR``. Trust boundary: same-user
#: access to the private bus — never protection from malicious same-UID
#: processes.
GATE_ENV = "VTCU_NATIVE_CAPTURE_CELL"


def broker_extension_dir() -> Path:
    """Directory of the packaged extension (``metadata.json`` + ``extension.js``)."""
    return Path(__file__).resolve().parent / EXTENSION_UUID
