"""Continuation of one exec'd cell owner: the process the namespace-birth helper hands control to.

The host-side helper (``vtcu_userns_map.c``) creates the owner's top-level user/PID/mount
namespaces with euid ``vtcu-nsown``, writes the caller's identity uid map, makes the caller the
identity uid 1000 inside and execs

    <python> -I -B -m src.workers._owner_resume

in the caller's pid.  A Python callable cannot cross ``execve``, so what crosses is a *spec*:
a small JSON document in :data:`SPEC_ENV` naming the continuation kind, its argv, whether the
continuation is the namespace init, the creator task to re-prove, and - for a driver - the
number of an inherited sealed ``memfd`` holding the driver source captured before the user map.

The spec is untrusted input only in the sense that the environment is; it is written by our own
pre-namespace code, but it is parsed and validated here before anything is rebuilt.  A driver's
source travels as an open descriptor, never a pathname, so a file replaced between the host-side
custody judgment and this execution cannot be what runs.

``main`` is the first instruction of the continuation: the process is made non-dumpable before
it reads the spec (it will hold slot credential groups and, for a slot-credential init, the
owner-key pipe end, and a dumpable same-uid process is ptrace-readable by any same-uid host
process), then re-arms and re-proves its creator binding - ``execve`` of a file-capability
binary and the helper's euid change both cleared the parent-death signal - and verifies the
namespace facts the helper established: the uid identity, ``setgroups`` denied and a namespace
owner that is NOT this process's own uid.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from typing import cast

from ._sandbox_launcher import (
    EXIT_REFUSED,
    _PR_SET_DUMPABLE,
    _bind_to_owner,
    _prctl,
    drop_exec_capabilities,
    owner_identity_detail,
)

#: The environment variable carrying the continuation spec across ``execve``.
SPEC_ENV = "VTCU_OWNER_RESUME"

#: The continuation kinds: the L6 driver (source from a sealed memfd), the CLI command, and the
#: late slot's credential init.
KIND_DRIVER = "driver"
KIND_CLI = "cli"
KIND_SLOT_INIT = "slot_init"
_KINDS = frozenset({KIND_DRIVER, KIND_CLI, KIND_SLOT_INIT})

_REQUIRED = ("kind", "argv", "namespace_init", "creator")
_CREATOR_FIELDS = ("pid", "tid", "start")


class ContinuationRefused(ValueError):
    """The continuation spec is not one this module will run."""


def _refuse(detail: str) -> int:
    """Refuse: say why on stderr (best effort) and return the launcher's refusal status."""
    try:
        sys.stderr.write(f"vtcu-owner-resume: {detail}\n")
        sys.stderr.flush()
    except OSError:
        pass
    return EXIT_REFUSED


def make_spec(
    kind: str,
    argv: list[str],
    *,
    namespace_init: bool,
    creator: dict[str, int],
    source_fd: int | None = None,
) -> dict[str, object]:
    """A validated continuation spec; ``source_fd`` is required for a driver and refused otherwise."""
    spec: dict[str, object] = {
        "kind": kind,
        "argv": list(argv),
        "namespace_init": namespace_init,
        "creator": dict(creator),
    }
    if source_fd is not None:
        spec["source_fd"] = source_fd
    _validate(spec)
    return spec


def encode(spec: dict[str, object]) -> str:
    """The spec as the JSON text that rides in :data:`SPEC_ENV`."""
    _validate(spec)
    return json.dumps(spec, sort_keys=True)


def parse(text: str) -> dict[str, object]:
    """A spec from its JSON text, or :class:`ContinuationRefused`."""
    try:
        spec = json.loads(text)
    except ValueError as exc:
        raise ContinuationRefused(f"the owner continuation spec is not JSON ({exc})") from exc
    _validate(spec)
    return spec


def _validate(spec: object) -> None:
    if not isinstance(spec, dict):
        raise ContinuationRefused("the owner continuation spec is not an object")
    missing = [name for name in _REQUIRED if name not in spec]
    if missing:
        raise ContinuationRefused(f"the owner continuation spec names no {', '.join(missing)}")
    kind = spec["kind"]
    if kind not in _KINDS:
        raise ContinuationRefused(
            f"the owner continuation kind {kind!r} is not one of {', '.join(sorted(_KINDS))}"
        )
    argv = spec["argv"]
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        raise ContinuationRefused("the owner continuation argv is not a list of strings")
    if not isinstance(spec["namespace_init"], bool):
        raise ContinuationRefused("the owner continuation does not say whether it is the namespace init")
    creator = spec["creator"]
    if not isinstance(creator, dict):
        raise ContinuationRefused("the owner continuation names no creator task")
    for name in _CREATOR_FIELDS:
        value = creator.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ContinuationRefused(f"the owner continuation's creator {name} is not an integer")
    if creator["pid"] < 1 or creator["tid"] < 1 or creator["start"] < 0:
        raise ContinuationRefused("the owner continuation's creator task cannot be judged")
    if kind == KIND_DRIVER:
        source_fd = spec.get("source_fd")
        if not isinstance(source_fd, int) or isinstance(source_fd, bool) or source_fd < 3:
            raise ContinuationRefused("a driver continuation names no inherited source descriptor")
    elif "source_fd" in spec:
        raise ContinuationRefused(f"a {kind} continuation carries no driver source")


def _read_sealed_source(fd: int) -> bytes:
    """The driver source a sealed memfd holds, read to its sealed size; the descriptor is closed."""
    try:
        size = os.fstat(fd).st_size
        chunks: list[bytes] = []
        offset = 0
        while offset < size:
            chunk = os.pread(fd, size - offset, offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
        if offset != size:
            raise ContinuationRefused("the driver source descriptor is shorter than its sealed size")
        return b"".join(chunks)
    except OSError as exc:
        raise ContinuationRefused(f"the driver source cannot be read ({exc.strerror or exc})") from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def build_entry(spec: dict[str, object]) -> Callable[[list[str]], int]:
    """The admitted continuation the kind names, rebuilt in this (already unshared) process."""
    kind = spec["kind"]
    if kind == KIND_DRIVER:
        source = _read_sealed_source(cast(int, spec["source_fd"]))
        from . import cell_owner

        return lambda argv: cell_owner._execute(source, argv)
    if kind == KIND_CLI:
        from .. import cell_entry

        return cell_entry._run
    from . import credential_minter

    return credential_minter._slot_init_entry


def _creator(spec: dict[str, object]) -> tuple[int, int, int]:
    """The creator task the spec names (validated by :func:`_validate`)."""
    creator = cast(dict[str, int], spec["creator"])
    return creator["pid"], creator["tid"], creator["start"]


def main() -> int:
    _prctl(_PR_SET_DUMPABLE, 0)
    try:
        # The helper's ambient/inheritable raise was for its own execve only: nothing this
        # owner executes later may inherit the owner namespace's capabilities.
        drop_exec_capabilities()
    except OSError as exc:
        return _refuse(f"the owner continuation cannot drop its exec capabilities ({exc.strerror or exc})")
    text = os.environ.pop(SPEC_ENV, None)
    if text is None:
        return _refuse("this process was exec'd with no owner continuation spec")
    try:
        spec = parse(text)
    except ContinuationRefused as exc:
        return _refuse(str(exc))
    pid, tid, start = _creator(spec)
    detail = _bind_to_owner(pid, tid, start)
    if detail:
        return _refuse(detail)
    detail = owner_identity_detail()
    if detail:
        return _refuse(detail)
    try:
        entry = build_entry(spec)
    except ContinuationRefused as exc:
        return _refuse(str(exc))
    from .. import cell_a2

    return cell_a2.run_admitted(
        entry, cast(list[str], spec["argv"]), namespace_init=bool(spec["namespace_init"])
    )


if __name__ == "__main__":
    raise SystemExit(main())
