"""The keeper's report channel as a test stand-in for a keeper holds it.

A real keeper inherits the write end of its report pipe (``report_fd`` in its config, one of the descriptors the
runtime hands its launch) and writes one ``vtcu_keeper_report`` line only after its sweep returned; a keeper that is
SIGKILLed writes nothing.  A stand-in that models a keeper does the same through this helper: it keeps its own copy
of the pipe from the moment it is constructed (the runtime drops its copy right after the launch returns) and either
reports once or just closes it.
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional, Sequence

import src.workers.runtime as runtime_module


def keeper_report_fd(argv: Sequence[str], pass_fds: Sequence[int]) -> Optional[int]:
    """The report pipe a keeper command was handed, when ``argv`` is the runtime's keeper command."""
    argv = list(argv)
    if len(argv) > 5 and argv[4] == runtime_module._KEEPER:
        try:
            fd = json.loads(argv[5]).get("report_fd")
        except ValueError:
            return None
        return fd if fd in tuple(pass_fds) else None
    return None


class StandInReport:
    """A stand-in keeper's own copy of its report pipe (``None`` when the launch carried no report channel)."""

    def __init__(self, argv: Sequence[str], pass_fds: Sequence[int]) -> None:
        fd = keeper_report_fd(argv, pass_fds)
        self._fd: Optional[int] = None if fd is None else os.dup(fd)

    def _write(self, **facts: Any) -> None:
        if self._fd is None:
            return
        try:
            os.write(self._fd, (json.dumps({"vtcu_keeper_report": 1, **facts}) + "\n").encode())
        finally:
            self.drop()

    def swept(self, launcher_returncode: Optional[int]) -> None:
        """The keeper's launcher ended and its sweep returned: its one report, then its copy closes."""
        self._write(launched=True, sweep="complete", reaped=[], launcher_returncode=launcher_returncode)

    def launched_nothing(self, reason: str) -> None:
        """The keeper refused before launching anything (``_KEEPER_NO_SUBREAPER``)."""
        self._write(launched=False, sweep="not needed", reason=reason)

    def drop(self) -> None:
        """A SIGKILLed keeper reports nothing: its copy of the pipe just closes."""
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __del__(self) -> None:
        self.drop()
