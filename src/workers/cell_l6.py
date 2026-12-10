"""The supported secure-cell entry for an L6 owner-bound driver.

    python -m src.workers.cell_l6 /absolute/path/driver.py [args...]

The driver is an ordinary trusted Python script (run as ``__main__``, with
``sys.argv`` and ``sys.exit`` as usual).  The same contract is available as
``src.workers.cell_owner.run_owned_driver(path, args)`` for a trusted caller
that already runs inside the product.

Outside a cell the driver runs in this process.  Inside a cell the entry
refuses a driver that is not root-custodied (judged here, before the user
map), then hands control to ``src.cell_a2.run_owned(..., namespace_init=True)``
for a cold handoff; nested driver selection is refused.  That handoff maps the
owner's user namespace through the host-side ``vtcu-userns-map`` helper (the
subordinate per-slot gids cannot be mapped unprivileged), so a cell without its
helper refuses before any process exists. ``run_owned`` forks
the bound owner and returns its real exit status; nothing here has acquired a
slot authority, lock or lease first.  See :mod:`src.workers.cell_owner` for
the driver contract and the custody rule.

This is not an arbitrary privileged dispatcher: the caller names one regular
Python file and nothing else is executed.  There is no environment or argument
that selects a different cell profile, and no driver argument is passed to a
shell.
"""

from __future__ import annotations

import sys
from typing import Optional

from .cell_owner import EXIT_REFUSED, run_owned_driver

__all__ = ["EXIT_REFUSED", "main"]

_USAGE = (
    "usage: python -m src.workers.cell_l6 <absolute-driver.py> [args...]\n"
    "The script runs as __main__ and as the cell's admitted owner.\n"
)


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        sys.stderr.write(_USAGE)
        return EXIT_REFUSED if not args else 0
    driver = args[0]
    if not driver.startswith("/"):
        sys.stderr.write(f"cell_l6: refusing {driver}: the driver must be an absolute path\n{_USAGE}")
        return EXIT_REFUSED
    return run_owned_driver(driver, args[1:])


if __name__ == "__main__":  # pragma: no cover - exercised through the module entry
    sys.exit(main())
