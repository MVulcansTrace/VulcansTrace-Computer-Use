"""Start a VT-CU session under the production A2 owner-bound launcher (WSL2 cell).

The cell integration hosts the *real* session beneath the production
owner-bound namespace launcher (``src/workers/_sandbox_launcher.py``): the host-side helper
creates the owner's user/PID/mount namespaces with euid ``vtcu-nsown`` and execs the
continuation (``src/workers/_owner_resume.py``), which re-arms and verifies the creator binding
before the namespace init (PID 1) arms and verifies before it forks the session; the session's
AT-SPI worker is therefore a descendant of the owner, and the owner's death terminates stopped
and unarmed descendants by kernel PID-namespace teardown. The helper writes an *identity* uid/gid
map, so the worker keeps its host UID and D-Bus EXTERNAL authentication to the cell's
accessibility bus succeeds.

This tool and the installed ``python -m src session`` / ``vtcu session``
share one contract: :mod:`src.cell_entry` pins the state and judges the
display credential, and :mod:`src.cell_a2` performs the owner-bound launch
(``run_owned``) with the same callback the installed entry uses. The caller
supplies the cell desktop environment (``DISPLAY``, ``XAUTHORITY``,
``AT_SPI_BUS`` / ``DBUS_SESSION_BUS_ADDRESS``); it is inherited wholesale by the
session and its worker. The X11 credential ``XAUTHORITY`` names - or the
cell's own when it names none, which is then pinned into the environment so
libX11 never falls back to ``~/.Xauthority`` - is judged before the launcher
runs: if an account the accessibility bus does not admit can read it, or anyone
but its owner can write or replace it, input on that display is not the
session's alone and this refuses, exit 64.

Session state is pinned before anything is launched. ``--output`` is required
and names the session's state root; the learned-selector store goes under it
(``<output>/selectors``) unless the caller names one or passes
``--no-selector-memory``. Outside the cell the ordinary CLI defaults both to
paths relative to its working directory. That default is not safe in the cell:
an unwritable directory fails an ``act`` *after* its effect, and a shared
one (``/tmp``) puts the owner's state where the desktop principal can create
it first. Each state directory must be the caller's own
and replaceable by nobody else; otherwise this refuses, exit 64, before the
launcher runs: no namespace, no session, no worker. Every other argument is
passed to ``python -m src session`` unchanged.

Usage: ``python ops/cell_a2_session.py --output /home/vtcu/a2-state --verbosity compact``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import cell_a2, cell_entry  # noqa: E402

#: Refusal before launch: a usage error, a state root or a display credential this session must not use.
EXIT_REFUSED = cell_entry.EXIT_REFUSED


def session_arguments(argv: list[str]) -> tuple[list[str] | None, str | None]:
    """The ``python -m src session`` arguments with the state locations pinned, or why this refuses."""
    return cell_entry.pin_session_state(argv)


def main(argv: list[str]) -> int:
    session_argv, reason = session_arguments(argv)
    if session_argv is None:
        sys.stderr.write(f"cell_a2_session: refusing to start: {reason}\n")
        return EXIT_REFUSED
    # The cell always judges a credential: the caller's ``XAUTHORITY`` or the
    # cell's own. libX11 would otherwise fall back to ``~/.Xauthority``, which
    # the cell never judged, so the path is pinned before the launch.
    credential = os.environ.get("XAUTHORITY") or cell_entry.CREDENTIAL
    os.environ["XAUTHORITY"] = credential
    exposed = cell_entry.credential_findings(credential)
    if exposed:
        sys.stderr.write(f"cell_a2_session: refusing to start: X11 credential: {'; '.join(exposed)}\n")
        return EXIT_REFUSED
    try:
        from src.workers._owner_resume import KIND_CLI

        return cell_a2.run_owned(KIND_CLI, ["session", *session_argv])
    except OSError as exc:
        sys.stderr.write(f"cell_a2_session: cannot start the launcher: {exc}\n")
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
