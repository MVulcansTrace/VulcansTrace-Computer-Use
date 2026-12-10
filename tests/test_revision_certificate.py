"""Contract tests for the gap-free revision certificate.

Covers every certificate clause (including forged, gapped, and expired
certificates), the worker's attended/paused snapshot paths and pump
accounting, the client's reuse-time attestation, tree-cache certificate
gating, and the deny-by-default reuse matrix.
"""

from __future__ import annotations

import importlib
import sys
import types

import pytest

from src.backends.linux.revision_certificate import RevisionCertificate


def _force_load_gi_glib() -> None:
    """Ensure gi.repository has a GLib attribute the patcher can swap.

    The worker's pump does ``from gi.repository import GLib``; if no test
    ever imports GLib the lazy proxy never populates the attribute, and
    our patcher (which reads/assigns ``repository.GLib``) raises. Import
    GLib here once so the attribute exists for every test.
    """
    from gi.repository import GLib  # noqa: F401 — populates the lazy proxy
    _ = importlib.import_module("gi.repository").GLib


_force_load_gi_glib()


def _valid(**overrides) -> RevisionCertificate:
    fields = dict(
        watcher_epoch=1,
        armed_before_walk=True,
        pre_event_count=5,
        post_event_count=5,
        pumps=4,
        pump_iterations=12,
        pump_cap_exhausted=False,
        pending_at_end=False,
        suspends=0,
        walked_nodes=120,
    )
    fields.update(overrides)
    return RevisionCertificate(**fields)


# ── certificate type clauses ─────────────────────────────────────────


def test_valid_certificate_is_gap_free_and_roundtrips() -> None:
    cert = _valid()
    assert cert.gap_free()
    assert RevisionCertificate.from_dict(cert.to_dict()) == cert


@pytest.mark.parametrize(
    "override",
    [
        {"armed_before_walk": False},
        {"post_event_count": 6},
        {"pump_cap_exhausted": True},
        {"pending_at_end": True},
        {"suspends": 1},
        {"pumps": 1},
    ],
)
def test_each_gap_clause_fails_independently(override) -> None:
    assert not _valid(**override).gap_free()


@pytest.mark.parametrize(
    "payload",
    [
        None,
        "forged",
        {},
        {"schema": "vt.atspi.revision_certificate/0"},
        {"schema": "vt.atspi.revision_certificate/1"},  # missing fields
        {**_valid().to_dict(), "watcher_epoch": "not-an-int"},
        {**_valid().to_dict(), "watcher_epoch": -1},
        {**_valid().to_dict(), "pre_event_count": True},
        {**_valid().to_dict(), "armed_before_walk": "false"},
        {**_valid().to_dict(), "pump_cap_exhausted": 0},
        {**_valid().to_dict(), "pending_at_end": ""},
        {**_valid().to_dict(), "schema": "other"},
    ],
)
def test_forged_or_truncated_certificates_parse_to_none(payload) -> None:
    assert RevisionCertificate.from_dict(payload) is None


def test_attestation_requires_matching_epoch_count_and_listener() -> None:
    cert = _valid()
    assert cert.attest_against(
        watcher_epoch=1, current_event_count=5, listener_active=True
    )
    assert not cert.attest_against(
        watcher_epoch=2, current_event_count=5, listener_active=True
    ), "re-armed listener must fail attestation"
    assert not cert.attest_against(
        watcher_epoch=1, current_event_count=6, listener_active=True
    ), "an event since issuance must fail attestation"
    assert not cert.attest_against(
        watcher_epoch=1, current_event_count=5, listener_active=False
    ), "a dead listener must fail attestation"


def test_gapped_certificate_never_attests() -> None:
    cert = _valid(post_event_count=9)
    assert not cert.attest_against(
        watcher_epoch=1, current_event_count=9, listener_active=True
    )
    # Even when the transported counts happen to match, a certificate
    # whose window contained events is void on its face.
    assert not cert.gap_free()


# ── worker: pump accounting ──────────────────────────────────────────


def _fake_glib(pending_sequence):
    """A gi.repository.GLib stand-in whose context drains a scripted
    pending() sequence; each iteration pops one level."""

    class _Context:
        def __init__(self):
            self.calls = 0

        def pending(self):
            return pending_sequence[min(self.calls, len(pending_sequence) - 1)]

        def iteration(self, _block):
            self.calls += 1

    context = _Context()
    glib = types.SimpleNamespace(
        MainContext=types.SimpleNamespace(default=lambda: context)
    )
    return glib, context


def test_pump_accounting_clean() -> None:
    from src.platform import a11y_worker

    glib, _context = _fake_glib([True, True, False])
    with _patched_glib(a11y_worker, glib):
        stats = a11y_worker._pump_main_context()
    assert stats == {
        "iterations": 2,
        "cap_exhausted": False,
        "pending_at_end": False,
        "error": False,
    }


def test_pump_accounting_cap_exhausted() -> None:
    from src.platform import a11y_worker

    glib, _context = _fake_glib([True])
    with _patched_glib(a11y_worker, glib):
        stats = a11y_worker._pump_main_context(max_iterations=3)
    assert stats["iterations"] == 3
    assert stats["cap_exhausted"] and stats["pending_at_end"]


def test_pump_accounting_error_is_unclean() -> None:
    from src.platform import a11y_worker

    class _Boom:
        @staticmethod
        def default():
            raise RuntimeError("no main context")

    glib = types.SimpleNamespace(MainContext=_Boom)
    with _patched_glib(a11y_worker, glib):
        stats = a11y_worker._pump_main_context()
    assert stats["error"] and stats["pending_at_end"]


class _patched_glib:
    """Swap sys.modules['gi.repository'].GLib for a fake during a block."""

    def __init__(self, worker_module, glib):
        self._glib = glib
        self._old = None

    def __enter__(self):
        repository = importlib.import_module("gi.repository")
        self._old = repository.GLib
        repository.GLib = self._glib
        return self

    def __exit__(self, *exc):
        sys.modules["gi.repository"].GLib = self._old
        return False


# ── worker: attended vs paused snapshot ──────────────────────────────


class _FakeWorkerWatcher:
    def __init__(self, counts, active=True):
        self.counts = list(counts)
        self.active = active

    def get_event_count(self):
        return self.counts.pop(0) if len(self.counts) > 1 else self.counts[0]


def _run_snapshot(monkeypatch, watcher, counts_clean=True, mode="bfs"):
    from src.platform import a11y_worker

    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", watcher)
    monkeypatch.setattr(a11y_worker, "_WATCHER_EPOCH", 7)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *_args, **_kwargs: object())

    clean = {"iterations": 1, "cap_exhausted": False, "pending_at_end": False, "error": False}
    dirty = dict(clean, pending_at_end=True)
    stats = clean if counts_clean else dirty
    monkeypatch.setattr(a11y_worker, "_pump_main_context", lambda: dict(stats))

    paused_calls = []
    monkeypatch.setattr(
        a11y_worker, "_pause_events_for_fresh_read", lambda backend: paused_calls.append(1) or False
    )
    monkeypatch.setattr(
        a11y_worker, "_resume_events_after_read", lambda backend, paused: None
    )

    import src.discover.linux as discover_linux

    bfs_calls = []

    def _fake_bfs(**kwargs):
        hook = kwargs.get("pump_hook")
        bfs_calls.append(bool(hook))
        if hook:
            hook()
        return [{"name": "node"}]

    monkeypatch.setattr(discover_linux, "discover_tree_bfs", _fake_bfs)
    monkeypatch.setattr(
        discover_linux, "discover_tree", lambda **_kwargs: [{"name": "node"}]
    )
    monkeypatch.setattr(discover_linux, "_LAST_WALK_STATUS", {})

    result = a11y_worker._op_snapshot({"pid": 42, "mode": mode})
    return result, bfs_calls, paused_calls


def test_attended_snapshot_certifies_clean_window(monkeypatch) -> None:
    result, bfs_calls, paused_calls = _run_snapshot(
        monkeypatch, _FakeWorkerWatcher([5, 5, 5])
    )
    assert paused_calls == [], "attended read must not pause the listener"
    assert bfs_calls == [True], "attended read must interleave pumps"
    assert result["cache_reusable"] is True
    certificate = RevisionCertificate.from_dict(result["certificate"])
    assert certificate is not None and certificate.gap_free()
    assert certificate.pre_event_count == certificate.post_event_count == 5
    assert certificate.watcher_epoch == 7
    assert certificate.walked_nodes == 1


def test_attended_snapshot_refuses_when_events_fire(monkeypatch) -> None:
    result, bfs, paused = _run_snapshot(
        monkeypatch, _FakeWorkerWatcher([5, 6])
    )
    assert paused == [1]
    assert bfs == [True, False], "event-tainted controls must be discarded and re-read"
    assert result["cache_reusable"] is False
    assert result["certificate"] is None
    assert result["cache_decline"] == {
        "reason": "event_during_walk",
        "pre_event_count": 5,
        "post_event_count": 6,
    }


def test_attended_snapshot_falls_back_when_pump_unclean(monkeypatch) -> None:
    result, _bfs, paused = _run_snapshot(
        monkeypatch, _FakeWorkerWatcher([5]), counts_clean=False
    )
    assert paused == [1], "unclean accounting must fall back to the paused read"
    assert result["cache_reusable"] is False
    assert result["certificate"] is None


def test_attended_snapshot_falls_back_when_final_pump_unclean(monkeypatch) -> None:
    from src.platform import a11y_worker
    import src.discover.linux as discover_linux

    monkeypatch.setattr(
        a11y_worker, "_EVENT_WATCHER", _FakeWorkerWatcher([5, 5, 5])
    )
    monkeypatch.setattr(a11y_worker, "_WATCHER_EPOCH", 7)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *_args, **_kwargs: object())

    pump_calls = 0

    def _scripted_pump():
        nonlocal pump_calls
        pump_calls += 1
        # Calls 1 (pre) and 2 (mid) are clean; call 3 (final) has work pending
        if pump_calls >= 3:
            return {
                "iterations": 1,
                "cap_exhausted": False,
                "pending_at_end": True,
                "error": False,
            }
        return {
            "iterations": 1,
            "cap_exhausted": False,
            "pending_at_end": False,
            "error": False,
        }

    monkeypatch.setattr(a11y_worker, "_pump_main_context", _scripted_pump)

    paused_calls = []
    monkeypatch.setattr(
        a11y_worker,
        "_pause_events_for_fresh_read",
        lambda backend: paused_calls.append(1) or False,
    )
    monkeypatch.setattr(
        a11y_worker, "_resume_events_after_read", lambda backend, paused: None
    )

    def _fake_bfs(**kwargs):
        hook = kwargs.get("pump_hook")
        if hook:
            hook()
        return [{"name": "node"}]

    monkeypatch.setattr(discover_linux, "discover_tree_bfs", _fake_bfs)
    monkeypatch.setattr(
        discover_linux, "discover_tree", lambda **_kwargs: [{"name": "node"}]
    )
    monkeypatch.setattr(discover_linux, "_LAST_WALK_STATUS", {})

    result = a11y_worker._op_snapshot({"pid": 42, "mode": "bfs"})
    assert paused_calls == [1], "unclean final pump must fall back to paused read"
    assert result["cache_reusable"] is False
    assert result["certificate"] is None

def test_snapshot_without_listener_uses_paused_path(monkeypatch) -> None:
    result, bfs_calls, paused = _run_snapshot(monkeypatch, None)
    assert paused == [1]
    assert bfs_calls == [False], "paused path never interleaves pumps"
    assert result["cache_reusable"] is False
    assert result["certificate"] is None
    assert result["cache_decline"]["reason"] == "listener_unavailable"


def test_dfs_walk_is_not_attended(monkeypatch) -> None:
    result, _bfs, paused = _run_snapshot(
        monkeypatch, _FakeWorkerWatcher([5]), mode="dfs"
    )
    assert paused == [1]
    assert result["cache_reusable"] is False


def test_event_status_reports_listener_state(monkeypatch) -> None:
    from src.platform import a11y_worker

    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", _FakeWorkerWatcher([11]))
    monkeypatch.setattr(a11y_worker, "_WATCHER_EPOCH", 3)
    status = a11y_worker._op_event_status({})
    assert status == {
        "listener_active": True,
        "event_count": 11,
        "watcher_epoch": 3,
        "target_pid": None,
        "pid_matches": True,
        "pump": {
            "iterations": 0,
            "cap_exhausted": False,
            "pending_at_end": False,
            "error": False,
        },
    }
    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", None)
    status = a11y_worker._op_event_status({})
    assert status == {
        "listener_active": False,
        "event_count": None,
        "watcher_epoch": 3,
        "target_pid": None,
        "pid_matches": True,
        "pump": {
            "iterations": 0,
            "cap_exhausted": False,
            "pending_at_end": False,
            "error": False,
        },
    }


def test_resume_increments_epoch_and_failure_discloses(monkeypatch) -> None:
    from src.platform import a11y_worker

    monkeypatch.setattr(a11y_worker, "_WATCHER_EPOCH", 4)

    class _Backend:
        def start_event_stream(self, callback):
            return _FakeWorkerWatcher([0])

    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", None)
    a11y_worker._resume_events_after_read(_Backend(), True)
    assert a11y_worker._WATCHER_EPOCH == 5
    assert a11y_worker._EVENT_WATCHER is not None

    class _FailingBackend:
        def start_event_stream(self, callback):
            raise RuntimeError("registry gone")

    a11y_worker._resume_events_after_read(_FailingBackend(), True)
    assert a11y_worker._EVENT_WATCHER is None


# ── client: reuse-time attestation ───────────────────────────────────


def _remote_watcher(monkeypatch, status):
    from src.platform.a11y_client import RemoteAtspiEventWatcher

    client = types.SimpleNamespace(
        generation=1,
        alive=True,
        event_status=lambda pid: {
            "target_pid": pid,
            "pid_matches": True,
            "pump": {
                "iterations": 0,
                "cap_exhausted": False,
                "pending_at_end": False,
                "error": False,
            },
            **status,
        },
    )
    watcher = RemoteAtspiEventWatcher(client, 42, lambda _event: None)
    watcher.active = True
    return watcher


def test_attest_reuse_uses_synchronous_worker_state(monkeypatch) -> None:
    cert = _valid(watcher_epoch=3, pre_event_count=9, post_event_count=9)
    watcher = _remote_watcher(
        monkeypatch,
        {"listener_active": True, "event_count": 9, "watcher_epoch": 3},
    )
    assert watcher.attest_reuse(cert)


def test_attest_reuse_supports_watcher_epoch_zero(monkeypatch) -> None:
    cert = _valid(watcher_epoch=0, pre_event_count=0, post_event_count=0)
    watcher = _remote_watcher(
        monkeypatch,
        {"listener_active": True, "event_count": 0, "watcher_epoch": 0},
    )
    assert watcher.attest_reuse(cert)

@pytest.mark.parametrize(
    "status",
    [
        {"listener_active": False, "event_count": 9, "watcher_epoch": 3},
        {"listener_active": True, "event_count": 10, "watcher_epoch": 3},
        {"listener_active": True, "event_count": None, "watcher_epoch": 3},
        {"listener_active": True, "event_count": 9, "watcher_epoch": 4},
        {
            "listener_active": True,
            "event_count": 9,
            "watcher_epoch": 3,
            "target_pid": 43,
        },
        {
            "listener_active": True,
            "event_count": 9,
            "watcher_epoch": 3,
            "pump": {
                "iterations": 1,
                "cap_exhausted": False,
                "pending_at_end": True,
                "error": False,
            },
        },
    ],
)
def test_attest_reuse_fails_closed(monkeypatch, status) -> None:
    cert = _valid(watcher_epoch=3, pre_event_count=9, post_event_count=9)
    watcher = _remote_watcher(monkeypatch, status)
    assert not watcher.attest_reuse(cert)


def test_attest_reuse_fails_on_rpc_error(monkeypatch) -> None:
    cert = _valid(watcher_epoch=3, pre_event_count=9, post_event_count=9)

    class _Client:
        generation = 1

        def event_status(self, pid):
            raise RuntimeError("worker dead")

    from src.platform.a11y_client import RemoteAtspiEventWatcher

    watcher = RemoteAtspiEventWatcher.__new__(RemoteAtspiEventWatcher)
    watcher.client = _Client()
    watcher.pid = 42
    assert not watcher.attest_reuse(cert)


def _fence_status(*, count=0, epoch=1, pending=False):
    return {
        "listener_active": True,
        "event_count": count,
        "watcher_epoch": epoch,
        "target_pid": 42,
        "pid_matches": True,
        "pump": {
            "iterations": 1,
            "cap_exhausted": False,
            "pending_at_end": pending,
            "error": False,
        },
    }


def test_event_authority_brackets_independent_snapshot_worker(monkeypatch) -> None:
    statuses = [_fence_status(count=4), _fence_status(count=4)]
    watcher = _remote_watcher(monkeypatch, statuses[0])
    watcher.client.event_status = lambda _pid: statuses.pop(0)

    class SnapshotClient:
        def snapshot(self, **_kwargs):
            return {
                "controls": [{"name": "fresh"}],
                "worker_generation": 8,
            }

    result = watcher.certify_snapshot(SnapshotClient(), pid=42, retries=0)
    certificate = RevisionCertificate.from_dict(result["certificate"])

    assert result["cache_reusable"] is True
    assert result["cache_authority"] == "event_worker_bracket"
    assert certificate is not None and certificate.gap_free()
    assert certificate.pre_event_count == certificate.post_event_count == 4


def test_event_authority_retries_crossed_snapshot_then_certifies(monkeypatch) -> None:
    statuses = [
        _fence_status(count=4),
        _fence_status(count=5),
        _fence_status(count=5),
        _fence_status(count=5),
    ]
    watcher = _remote_watcher(monkeypatch, statuses[0])
    watcher.client.event_status = lambda _pid: statuses.pop(0)

    class SnapshotClient:
        calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            return {"controls": [{"name": "fresh"}]}

    client = SnapshotClient()
    result = watcher.certify_snapshot(client, pid=42)
    certificate = RevisionCertificate.from_dict(result["certificate"])

    assert client.calls == 2
    assert certificate is not None
    assert certificate.pre_event_count == certificate.post_event_count == 5


def test_event_authority_timing_aggregates_every_retry(monkeypatch) -> None:
    statuses = [
        _fence_status(count=4),
        _fence_status(count=5),
        _fence_status(count=5),
        _fence_status(count=5),
    ]
    clock = {"now": 0.0}

    def advance(seconds):
        clock["now"] += seconds

    watcher = _remote_watcher(monkeypatch, statuses[0])

    def event_status(_pid):
        advance(0.002)
        return statuses.pop(0)

    watcher.client.event_status = event_status
    monkeypatch.setenv("VTCU_AUTHORITY_TIMING", "1")
    monkeypatch.setattr(
        "src.platform.a11y_client.time.monotonic", lambda: clock["now"]
    )

    class SnapshotClient:
        def snapshot(self, **_kwargs):
            advance(0.003)
            return {"controls": [{"name": "fresh"}]}

    result = watcher.certify_snapshot(SnapshotClient(), pid=42)

    assert result["cache_reusable"] is True
    assert result["authority_timing"] == {
        "fence_before_ms": 4.0,
        "snapshot_ms": 6.0,
        "fence_after_ms": 4.0,
        "authority_total_ms": 14.0,
        "authority_overhead_ms": 0.0,
        "attempt_count": 2,
        "attempts": [
            {
                "attempt": 1,
                "fence_before_ms": 2.0,
                "snapshot_ms": 3.0,
                "fence_after_ms": 2.0,
                "outcome": "event_during_snapshot",
            },
            {
                "attempt": 2,
                "fence_before_ms": 2.0,
                "snapshot_ms": 3.0,
                "fence_after_ms": 2.0,
                "outcome": "certified",
            },
        ],
    }


def test_event_authority_declines_continuous_events(monkeypatch) -> None:
    statuses = [
        _fence_status(count=1),
        _fence_status(count=2),
        _fence_status(count=2),
        _fence_status(count=3),
    ]
    watcher = _remote_watcher(monkeypatch, statuses[0])
    watcher.client.event_status = lambda _pid: statuses.pop(0)
    snapshot_client = types.SimpleNamespace(
        snapshot=lambda **_kwargs: {"controls": [{"name": "fresh"}]}
    )

    result = watcher.certify_snapshot(snapshot_client, pid=42)

    assert result["cache_reusable"] is False
    assert result["certificate"] is None
    assert result["cache_decline"]["reason"] == "authority_bracket_declined"
    assert [
        item["reason"] for item in result["cache_decline"]["attempts"]
    ] == ["event_during_snapshot", "event_during_snapshot"]


def test_event_authority_declines_unclean_fence(monkeypatch) -> None:
    statuses = [
        _fence_status(count=1, pending=True),
        _fence_status(count=1),
    ]
    watcher = _remote_watcher(monkeypatch, statuses[0])
    watcher.client.event_status = lambda _pid: statuses.pop(0)
    snapshot_client = types.SimpleNamespace(
        snapshot=lambda **_kwargs: {"controls": [{"name": "fresh"}]}
    )

    result = watcher.certify_snapshot(snapshot_client, pid=42, retries=0)

    assert result["cache_reusable"] is False
    assert result["cache_decline"]["attempts"][0]["reason"] == "before_fence_unclean"


def test_event_authority_failure_degrades_to_uncertified_fresh_snapshot(
    monkeypatch,
) -> None:
    watcher = _remote_watcher(monkeypatch, _fence_status())
    watcher.client.event_status = lambda _pid: (_ for _ in ()).throw(
        RuntimeError("event worker stopped")
    )
    snapshot_client = types.SimpleNamespace(
        snapshot=lambda **_kwargs: {
            "controls": [{"name": "fresh"}],
            "worker_generation": 2,
        }
    )

    result = watcher.certify_snapshot(snapshot_client, pid=42)

    assert result["controls"] == [{"name": "fresh"}]
    assert result["cache_reusable"] is False
    assert result["certificate"] is None
    assert result["cache_decline"]["attempts"][0]["reason"] == "before_fence_failed"


# ── tree: certificate-gated store and reuse ──────────────────────────


def _certified_backend(monkeypatch, certificate_dict, attest):
    from src.backends.linux import LinuxBackend

    certificate = RevisionCertificate.from_dict(certificate_dict)

    class Authority:
        certifies_gap_free_reads = True
        alive = True
        generation = 1

        def __init__(self):
            self.calls = 0

        def authority_event_count(self):
            return certificate.post_event_count if certificate is not None else 0

        def attest_reuse(self, _certificate):
            return attest

        def certify_snapshot(self, snapshot_client, **kwargs):
            self.calls += 1
            result = dict(snapshot_client.snapshot(**kwargs))
            result.update(
                cache_reusable=True,
                certificate=certificate_dict,
                cache_decline=None,
            )
            return result

    authority = Authority()
    command_client = types.SimpleNamespace(
        alive=True,
        generation=1,
        snapshot=lambda **_kwargs: {
            "controls": [{"name": "fresh"}],
            "walk_status": {},
            "worker_generation": 1,
        },
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 7
    backend._a11y_generation = command_client.generation
    backend._a11y_client = command_client
    backend._semantic_event_watcher = authority
    backend._scene_tree_cache = {}
    backend.accessibility_process_pid = lambda: 42
    backend._window_geometry = lambda: {"x": 0, "y": 0, "width": 10, "height": 10}
    return backend, authority


def test_tree_stores_and_reuses_with_valid_certificate(monkeypatch) -> None:
    backend, client = _certified_backend(
        monkeypatch, _valid().to_dict(), attest=True
    )
    backend.snapshot_scene_tree()
    assert backend._last_scene_tree_cache_reused is False
    assert backend._last_scene_tree_generation_receipt["source"] == "worker_snapshot"
    backend.snapshot_scene_tree()
    assert client.calls == 1, "second read must reuse the certified snapshot"
    assert backend._last_scene_tree_cache_reused is True
    assert backend._last_scene_tree_generation_receipt == {
        "source": "certified_cache",
        "snapshot_generation": 1,
        "current_generation": 1,
        "coherent": True,
        "authority": "event_worker_bracket",
    }


def test_tree_certified_hit_pays_one_fence(monkeypatch) -> None:
    """The single-fence path: a certified hit fences once, never twice.

    The hit previously paid two authority round-trips (count for the
    cache key, attest for the certificate). With ``authority_fence_once``
    available, one clean fence serves both and ``attest_reuse`` is never
    called.
    """
    certificate_dict = _valid().to_dict()
    certificate = RevisionCertificate.from_dict(certificate_dict)
    backend, client = _certified_backend(
        monkeypatch, certificate_dict, attest=True
    )
    authority = backend._semantic_event_watcher
    fence_calls = {"n": 0}
    legacy_calls = {"count": 0, "attest": 0}

    def fence_once():
        fence_calls["n"] += 1
        return {
            "decline": None,
            "status": {
                "event_count": certificate.post_event_count,
                "watcher_epoch": certificate.watcher_epoch,
            },
        }

    def legacy_count():
        legacy_calls["count"] += 1
        return certificate.post_event_count

    def legacy_attest(_certificate):
        legacy_calls["attest"] += 1
        return True

    authority.authority_fence_once = fence_once
    authority.authority_event_count = legacy_count
    authority.attest_reuse = legacy_attest
    backend.snapshot_scene_tree()  # fresh snapshot, populates the cache
    assert fence_calls["n"] == 1  # fresh path fences once (as before)
    fence_calls["n"] = 0
    backend.snapshot_scene_tree()  # certified hit

    assert backend._last_scene_tree_cache_reused is True
    assert client.calls == 1, "second read must reuse the certified snapshot"
    assert fence_calls["n"] == 1, "hit must pay exactly one fence"
    assert legacy_calls == {"count": 0, "attest": 0}



def test_walk_timing_does_not_require_authority_timing(monkeypatch) -> None:
    backend, _client = _certified_backend(
        monkeypatch, _valid().to_dict(), attest=True
    )
    monkeypatch.setenv("VTCU_WALK_TIMING", "1")
    monkeypatch.delenv("VTCU_AUTHORITY_TIMING", raising=False)

    backend.snapshot_scene_tree()
    fresh = backend._last_scene_tree_cache_authority_receipt["timing"]
    assert fresh["walk_full_ms"] >= 0.0
    assert fresh["walk_cache_reused"] is False

    backend.snapshot_scene_tree()
    reused = backend._last_scene_tree_cache_authority_receipt["timing"]
    assert reused["walk_full_ms"] >= 0.0
    assert reused["walk_cache_reused"] is True


def test_tree_refuses_store_without_certificate(monkeypatch) -> None:
    backend, client = _certified_backend(monkeypatch, None, attest=True)
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()
    assert client.calls == 2


def test_tree_refuses_gapped_certificate(monkeypatch) -> None:
    backend, client = _certified_backend(
        monkeypatch, _valid(post_event_count=99).to_dict(), attest=True
    )
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()
    assert client.calls == 2


def test_tree_rewalks_when_attestation_fails(monkeypatch) -> None:
    backend, client = _certified_backend(
        monkeypatch, _valid().to_dict(), attest=False
    )
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()
    assert client.calls == 2, "failed attestation must force a fresh walk"


def test_tree_rejects_certificate_from_a_different_worker() -> None:
    """A listener cannot certify a command worker's unrelated snapshot."""
    from src.backends.linux import LinuxBackend

    class AdvisoryWatcher:
        certifies_gap_free_reads = True

        def get_event_count(self):
            return 0

        def attest_reuse(self, _certificate):
            return True

    class CommandClient:
        alive = True
        generation = 1

        def __init__(self):
            self.calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            return {
                "controls": [{"name": "fresh"}],
                "walk_status": {},
                "cache_reusable": True,
                "certificate": _valid().to_dict(),
                "worker_generation": 1,
            }

    command = CommandClient()
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 7
    backend._a11y_generation = 1
    backend._a11y_client = command
    backend._semantic_event_watcher = AdvisoryWatcher()
    backend._scene_tree_cache = {}
    backend.accessibility_process_pid = lambda: 42
    backend._window_geometry = lambda: {"x": 0, "y": 0, "width": 10, "height": 10}

    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()

    assert command.calls == 2
    assert backend._scene_tree_cache == {}
    assert backend._last_scene_tree_cache_authority_receipt["provider"] == "command_worker"


def test_invalidate_caches_drops_every_cache() -> None:
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._scene_tree_cache = {"k": "v"}
    backend._walk_cache = (0.0, [], None)
    backend._app_accessible = "app"
    backend._app_accessibles = ["app"]
    backend._cache_revision = 3
    backend.invalidate_caches()
    assert backend._scene_tree_cache == {}
    assert backend._walk_cache is None
    assert backend._cache_revision == -1
