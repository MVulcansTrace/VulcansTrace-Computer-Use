"""Security-edge regression for the qualified application-argument input.

``WorkerRuntime.payload_env`` admits one per-call value whose content is a
path: ``VTCU_L6_APP_ARGS``, a JSON singleton naming precisely the
application assembly staged in the worker's own slot.  The consumer of
that value is the payload *inside* the envelope, and the payload's working
directory is the checkout — not the slot, and not whatever directory the
admitting process happened to be in.  A spelling that resolves to the
staged assembly against the host's working directory therefore names a
different file (or no file at all) once the payload reads it: the
admission check and the consumer disagree about what the value means, and
the disagreement is invisible until the app fails to launch.

These tests drive the public entry point and observe admission or
refusal.  They name no private policy constant, assert no error wording
and depend on no helper's structure; the staged application's own path is
the published qualified contract, and everything else is the worker's own
specification.  No envelope is started and no process is launched: the
admission decision is made before any dispatch, so it is observable on an
unstarted runtime with nothing but an owned temporary slot.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, Tuple

import pytest

from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import RUNTIME_IDENTITY, WorkerRuntime

#: The published qualified contract: the per-call name of the application
#: argument input, and the staged assembly it must name — relative to the
#: worker's own slot.
_APP_ARGS = "VTCU_L6_APP_ARGS"
_APP_DIR = "app"
_APP_ASSEMBLY = "VulcansTrace.Linux.Avalonia.dll"

#: Where each declared XDG root lives inside the slot.
_ROOT_DIRECTORIES = {
    "home_dir": "home",
    "config_dir": "config",
    "data_dir": "data",
    "cache_dir": "cache",
    "runtime_dir": "runtime",
}


def _owned_slot(tmp_path: Path) -> Tuple[WorkerSpec, Path, Path]:
    """An owned slot with absolute roots and a really staged assembly.

    Returns the specification, the slot directory and the pool directory
    that holds it.  The staged assembly is a real file, so an alias that
    resolves to it resolves to a real staged assembly and not to a
    dangling name.
    """
    pool = Path(tmp_path).resolve()
    slot = pool / "slot"
    roots: Dict[str, str] = {}
    for name in REQUIRED_XDG_ROOTS:
        directory = slot / _ROOT_DIRECTORIES[name]
        directory.mkdir(parents=True, exist_ok=True)
        roots[name] = str(directory)
    app_dir = slot / _APP_DIR
    app_dir.mkdir(parents=True, exist_ok=True)
    staged = app_dir / _APP_ASSEMBLY
    staged.write_bytes(b"staged application assembly\n")
    spec = WorkerSpec(
        slot_id="slot-env-args",
        runtime=RUNTIME_IDENTITY,
        display=":187",
        bus_address=f"unix:path={slot / 'bus'}",
        xdg_roots=roots,
        app_identity=f"dotnet {staged}",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot / "artifacts"),
        policy_context="policy-default",
    )
    return spec, slot, pool


def _runtime(tmp_path: Path) -> Tuple[WorkerRuntime, Path, Path]:
    """A runtime over an owned slot; no envelope is started, no process runs."""
    spec, slot, pool = _owned_slot(tmp_path)
    runtime = WorkerRuntime(spec, pool=pool, siblings=())
    return runtime, slot, pool


class TestQualifiedAppArgumentAdmission:
    """The admission of the one per-call value that carries a path."""

    def test_the_exact_own_slot_assembly_path_is_admitted(self, tmp_path):
        """The qualified spelling stays admissible: nothing else is."""
        runtime, slot, _pool = _runtime(tmp_path)
        exact = str(slot / _APP_DIR / _APP_ASSEMBLY)

        env = runtime.payload_env({_APP_ARGS: json.dumps([exact])})

        assert json.loads(env[_APP_ARGS]) == [exact]

    @pytest.mark.parametrize("base_is_slot", [True, False])
    def test_a_host_cwd_relative_spelling_is_refused(self, tmp_path, monkeypatch, base_is_slot):
        """A relative spelling is refused even when the host cwd makes it resolve.

        The host's working directory is not the payload's: the payload runs
        with the checkout as its working directory, so a relative spelling
        admitted because it resolved against the host's cwd names a
        different file inside the envelope.  The refusal must not depend
        on which directory the admitting process happened to be in.
        """
        runtime, slot, pool = _runtime(tmp_path)
        staged = slot / _APP_DIR / _APP_ASSEMBLY
        base = slot if base_is_slot else pool
        relative = os.path.relpath(staged, base)
        monkeypatch.chdir(base)

        with pytest.raises(ValueError):
            runtime.payload_env({_APP_ARGS: json.dumps([relative])})

    @pytest.mark.parametrize("alias_shape", ["file", "directory"])
    def test_a_host_only_alias_of_the_staged_assembly_is_refused(self, tmp_path, alias_shape):
        """An alias outside the slot is refused even when it resolves to the assembly.

        The alias names the staged assembly by resolution, but it lives in
        host space the envelope never grants: the payload cannot read it,
        so admitting it would launch something other than the staged
        application.
        """
        runtime, slot, _pool = _runtime(tmp_path)
        staged = slot / _APP_DIR / _APP_ASSEMBLY
        host_only = Path(tmp_path) / "host-only"
        host_only.mkdir(exist_ok=True)
        if alias_shape == "file":
            alias = host_only / _APP_ASSEMBLY
            alias.symlink_to(staged)
        else:
            (host_only / _APP_DIR).symlink_to(staged.parent, target_is_directory=True)
            alias = host_only / _APP_DIR / _APP_ASSEMBLY
        assert alias.resolve() == staged
        assert slot not in alias.parents

        with pytest.raises(ValueError):
            runtime.payload_env({_APP_ARGS: json.dumps([str(alias)])})
