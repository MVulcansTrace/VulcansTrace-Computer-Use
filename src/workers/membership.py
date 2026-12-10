"""M10: the published membership of one worker's isolation domain - its domain, its owner, every launch class.

The census names eight launch classes, M1-M8; host tooling (M9) is listed separately and is never a
class.  ``CLASSES`` is the product's own statement of how each class is created, by whom, under which lifetime
binding and who reaps it; ``membership`` joins it with one runtime's live facts (the domain it was pinned to, the
owner process and lifetime thread, and the launches of each class this runtime has built, with their gates'
evidence) into the one table a receipt publishes.

Published inside the receipts' existing free-form ``identity`` evidence (``membership``): no receipt field or
version is added and nothing here is interpreted on read. Ordinary launches have only a post-birth
parent-death arm. A secure-cell launch is also born in the already-admitted owner's PID namespace.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

__all__ = ["CLASSES", "HOST_TOOLING", "membership"]

#: The bound launch chain every gated sandbox class shares (Alternative F), as created by the owner's lifetime
#: thread; ``K`` precedes it for the two daemon classes.
_CHAIN = ("U (_sandbox_launcher spawn: armed to its creator thread, unshares user/PID/mount namespaces)"
          " -> I (namespace PID 1, armed to U) -> W (bubblewrap) -> C1 (bubblewrap's nested PID 1) -> command")
_DAEMON_CHAIN = ("K (keeper, bound_popen arm mode: armed to the lifetime thread) -> U (_sandbox_launcher daemon"
                 " mode) -> I (namespace PID 1, armed to U; pins the daemon) -> W (bubblewrap) -> C1"
                 " (bubblewrap's nested PID 1) -> hold -> daemon")
_FIRST_EDGE = "post-birth PR_SET_PDEATHSIG arm checked against the creator task (D2 creation-held binding: not met)"

#: In the secure cell the launch is born inside the A2 PID namespace: the
#: namespace init is its kernel-bound owner from creation, so the population
#: ends with that namespace.  The distinct creator thread still arms
#: ``PR_SET_PDEATHSIG`` after birth; that remains its post-birth edge.  The
#: ordinary host keeps ``_FIRST_EDGE`` unchanged.
CELL_FIRST_EDGE = (
    "namespace bound at creation: the launch is born behind the A2 PID-namespace init, which is its"
    " kernel-bound owner and whose death empties the namespace; the distinct"
    " creator thread still arms PR_SET_PDEATHSIG after birth"
)

_CELL_STANDING = {
    "profile": "/etc/vtcu",
    "owner": "namespace init (PID 1 of the A2 user/PID/mount namespace)",
    "namespace_bound_at_creation": True,
    "creator_thread_arms_after_birth": True,
}


#: The eight launch classes (M1-M8), as this product creates them.
CLASSES: Sequence[Dict[str, Any]] = (
    {"id": "M1", "class": "confinement probe", "created_by": "WorkerRuntime._prove_confinement through the runner",
     "launch": "run_gated (GatedPopen)", "chain": _CHAIN, "keeper": None, "reaper": "GatedPopen (owner)",
     "first_edge": _FIRST_EDGE},
    {"id": "M2", "class": "fontconfig cache warm (fc-cache)", "created_by": "WorkerRuntime._warm_font_cache",
     "launch": "run_gated (GatedPopen)", "chain": _CHAIN, "keeper": None, "reaper": "GatedPopen (owner)",
     "first_edge": _FIRST_EDGE},
    {"id": "M3", "class": "positive display readiness (xset -q with the envelope credential)",
     "created_by": "WorkerRuntime._wait_for_display and the R1 confirm leg", "launch": "run_gated (GatedPopen)",
     "chain": _CHAIN, "keeper": None, "reaper": "GatedPopen (owner)", "first_edge": _FIRST_EDGE},
    {"id": "M4", "class": "negative credential probe (xset -q without a credential)",
     "created_by": "WorkerRuntime._negative_display_leg", "launch": "run_gated (GatedPopen)", "chain": _CHAIN,
     "keeper": None, "reaper": "GatedPopen (owner)", "first_edge": _FIRST_EDGE},
    {"id": "M5", "class": "run() payload", "created_by": "WorkerRuntime.run (payload_command)",
     "launch": "run_gated (GatedPopen)", "chain": _CHAIN, "keeper": None, "reaper": "GatedPopen (owner)",
     "first_edge": _FIRST_EDGE},
    {"id": "M6", "class": "supervisor bounded payload", "created_by": "Supervisor._bounded_operation"
     " (WorkerRuntime.payload_command, launch_class M6)", "launch": "GatedPopen", "chain": _CHAIN, "keeper": None,
     "reaper": "Supervisor (quota, lease, generation and reap authority)", "first_edge": _FIRST_EDGE},
    {"id": "M7", "class": "Xvfb display daemon", "created_by": "WorkerRuntime.start (_spawn_keeper xvfb)",
     "launch": "bound_popen keeper", "chain": _DAEMON_CHAIN, "keeper": "K", "reaper": "WorkerRuntime (keeper handle)",
     "first_edge": _FIRST_EDGE},
    {"id": "M8", "class": "session bus daemon (supervisor-held bus)",
     "created_by": "WorkerRuntime._start_bus_daemon (_spawn_keeper bus)", "launch": "bound_popen keeper",
     "chain": _DAEMON_CHAIN, "keeper": "K", "reaper": "WorkerRuntime (keeper handle)", "first_edge": _FIRST_EDGE},
)

#: Host tooling: processes the owner runs outside any sandbox.  Never a launch class (M9 in the census).
HOST_TOOLING: Sequence[Dict[str, Any]] = (
    {"id": "M9", "non_class": True, "tool": "xauth",
     "use": "writes the envelope's credential file before Xvfb starts"},
    {"id": "M9", "non_class": True, "tool": "pgrep", "use": "teardown's survivor check for Xvfb on the display"},
    {"id": "M9", "non_class": True, "tool": "/bin/true",
     "use": "one-time probe that the kernel reports a reaped process's wait status through its pidfd"},
)


def membership(*, domain: Optional[Dict[str, Any]], owner: Dict[str, Any], bus_owner: str,
               launches: Dict[str, List[Dict[str, Any]]], counts: Dict[str, int],
               cell: bool = False) -> Dict[str, Any]:
    """The one membership table of a runtime: domain, owner identity, every class and its in-domain record.

    ``launches`` holds, per class id, the bounded tail of that class's gate evidence; ``counts`` how many commands
    of each class this runtime built.  A class this runtime never launched is listed with zero launches (M6 is
    launched by the supervisor through this runtime's commands; M8 only exists with a supervisor-held bus).
    """
    rows = []
    for spec in CLASSES:
        class_id = spec["id"]
        row = dict(spec)
        in_domain: Dict[str, Any] = {"launches_built": counts.get(class_id, 0),
                                     "recent": launches.get(class_id, [])}
        row["in_domain"] = in_domain
        if cell:
            row["first_edge"] = CELL_FIRST_EDGE
        if class_id == "M8" and bus_owner != "supervisor":
            in_domain["applicable"] = False
            in_domain["why"] = "the payload owns its session bus (dbus-run-session inside each payload)"
        rows.append(row)
    table = {"domain": domain, "owner": owner, "classes": rows, "host_tooling": list(HOST_TOOLING)}
    if cell:
        table["cell"] = dict(_CELL_STANDING)
    return table
