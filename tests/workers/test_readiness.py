"""R1/R2/R3 discriminators: what earns readiness credit and what must refuse."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from src.workers import readiness
from src.workers.readiness import BusRoundTripFailed, ReadinessAttestation, bus_round_trip, classify_negative_leg

# What the host's Xvfb/Xlib print for each negative-leg outcome (observed: no credential, wrong cookie, no display).
_NO_CREDENTIAL = 'Authorization required, but no authorization protocol specified\n\nxset:  unable to open display ":1"\n'
_WRONG_COOKIE = 'Invalid MIT-MAGIC-COOKIE-1 key\nxset:  unable to open display ":1"\n'
_NO_DISPLAY = 'xset:  unable to open display ":2"\n'


@pytest.mark.parametrize("stderr,signature", [
    (_NO_CREDENTIAL, "Authorization required, but no authorization protocol specified"),
    (_WRONG_COOKIE, "Invalid MIT-MAGIC-COOKIE-1 key"),
])
def test_only_an_x_server_authorization_rejection_earns_negative_credit(stderr, signature):
    assert classify_negative_leg(1, stderr) == (True, "auth_rejected", signature)


@pytest.mark.parametrize("returncode,stderr,classification", [
    (1, _NO_DISPLAY, "transport_failure"),
    (1, "", "tool_failure"),
    (127, "sh: xset: not found\n", "tool_failure"),
    (0, "", "accepted"),
])
def test_every_other_negative_outcome_is_refused(returncode, stderr, classification):
    credited, observed, _signature = classify_negative_leg(returncode, stderr)
    assert not credited and observed == classification


_OWNER = {"process": [100, 7]}
_DOMAIN = {"slot": [1, 2]}
_DISPLAY = {"keeper": [10, 1], "daemon": [12, 3]}
_BUS = {"keeper": [20, 4], "daemon": [22, 5]}
_FULL = {"owner": _OWNER, "domain": _DOMAIN, "display": _DISPLAY, "bus": _BUS}


def _contract(*, bus: bool = True) -> ReadinessAttestation:
    attestation = ReadinessAttestation()
    attestation.declare("owner", ("process",))
    attestation.declare("domain", ("slot",))
    attestation.declare("display", ("keeper", "daemon"))
    if bus:
        attestation.declare("bus", ("keeper", "daemon"))
    else:
        attestation.declare("bus", not_applicable="the payload owns its session bus")
    return attestation


def _established(*, bus: bool = True) -> ReadinessAttestation:
    attestation = _contract(bus=bus)
    for role in ("owner", "domain", "display") + (("bus",) if bus else ()):
        assert attestation.establish(role, _FULL[role]) is None
    assert attestation.complete_contract() is None
    return attestation


def test_a_phase_that_finds_a_required_owner_gone_names_the_phase_and_the_member():
    attestation = _established()
    assert attestation.observe("display_positive", _FULL) is None
    detail = attestation.observe("display_negative", {**_FULL, "display": {"keeper": [10, 1], "daemon": None}})
    # Named by phase, daemon, member and the pid that died - not by its slot in the identity table.
    assert detail.startswith("readiness phase display_negative: ") and "Xvfb daemon 12" in detail
    assert attestation.refusal["phase"] == "display_negative" and attestation.refusal["role"] == "display"
    assert attestation.evidence()["attested"] is False


def test_no_phase_is_credited_before_the_whole_contract_is_established():
    """The display phases cannot be credited while the bus identity is still pending."""
    attestation = _contract()
    for role in ("owner", "domain", "display"):
        assert attestation.establish(role, _FULL[role]) is None
    detail = attestation.observe("display_positive", {key: _FULL[key] for key in ("owner", "domain", "display")})
    assert detail is not None and "not complete (pending: bus)" in detail
    evidence = attestation.evidence()
    assert evidence["complete"] is False and evidence["attested"] is False
    assert evidence["phases"][0]["equal"] is None  # refused, never an equality over a partial set
    assert evidence["establishment"][-1]["pending"] == ["bus"]  # named as pending, not omitted


def test_an_identity_missing_a_member_is_never_established():
    attestation = _contract()
    assert attestation.establish("owner", _OWNER) is None
    detail = attestation.establish("display", {"keeper": [10, 1], "daemon": None})
    assert detail.startswith("readiness phase establishment (display): ") and "Xvfb daemon is not available" in detail
    assert attestation.refusal["phase"] == "establishment" and attestation.refusal["established"] == ["owner"]
    assert sorted(attestation.refusal["pending"]) == ["bus", "display", "domain"]
    assert "display" not in attestation.required


def test_every_phase_compares_the_complete_set_and_a_partial_observation_refuses():
    attestation = _established()
    partial = {key: _FULL[key] for key in ("owner", "domain", "display")}
    detail = attestation.observe("display_positive", partial)
    assert detail is not None and "session bus owner" in detail and "is gone" in detail


def test_a_launch_that_ended_whole_names_its_daemon_not_only_its_keeper():
    """A bus daemon killed mid-phase takes its keeper with it (the keeper mirrors its end); the phase's
    refusal names every gone member, the daemon's own pinned pid among them, not only the first in the table."""
    attestation = _established()
    gone = dict(_FULL, bus={"keeper": None, "daemon": None})
    detail = attestation.observe("display_negative", gone)
    assert detail == "readiness phase display_negative: the session bus keeper 20 and daemon 22 are gone"
    assert attestation.refusal["role"] == "bus" and attestation.refusal["required"] == _BUS


@pytest.mark.parametrize("bus", [True, False], ids=["supervisor-bus", "payload-bus"])
def test_attested_only_for_five_phases_in_order_on_the_complete_contract(bus):
    attestation = _established(bus=bus)
    observed = _FULL if bus else {key: _FULL[key] for key in ("owner", "domain", "display")}
    for phase in ReadinessAttestation.PHASES:
        if phase == "bus_round_trip" and not bus:
            attestation.not_applicable(phase, "the payload owns its session bus")
        else:
            assert attestation.observe(phase, observed) is None
    assert attestation.evidence()["attested"] is True
    attestation.observe("publication", observed)  # a repeated phase is not the attested sequence
    assert attestation.evidence()["attested"] is False


def test_a_bus_phase_marked_not_applicable_needs_a_contract_that_says_so():
    attestation = _established(bus=True)
    for phase in ReadinessAttestation.PHASES:
        if phase == "bus_round_trip":
            attestation.not_applicable(phase, "skipped")
        else:
            attestation.observe(phase, _FULL)
    assert attestation.evidence()["attested"] is False


@pytest.fixture
def bus():
    """A real session bus daemon on a short socket path (no sandbox: the protocol is what is under test)."""
    if shutil.which("dbus-daemon") is None:
        pytest.skip("dbus-daemon is not installed")
    root = Path(tempfile.mkdtemp(prefix="vt-r-", dir="/var/tmp"))
    process = subprocess.Popen(
        ["dbus-daemon", "--session", "--nofork", "--print-address=1", f"--address=unix:path={root}/bus"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        address = process.stdout.readline().strip()
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield process, fd, address
        finally:
            os.close(fd)
    finally:
        process.kill()
        process.wait(timeout=5)
        shutil.rmtree(root, ignore_errors=True)


def test_an_authenticated_round_trip_with_the_pinned_daemon_passes(bus):
    process, fd, address = bus
    transcript = bus_round_trip(fd, "bus", process.pid, timeout=5.0)
    assert transcript["peer"]["pid"] == process.pid
    assert transcript["hello_reply"].startswith(":")
    assert address.endswith(f"guid={transcript['auth_guid']}")


def test_a_socket_whose_peer_is_not_the_pinned_daemon_is_refused(bus):
    process, fd, _address = bus
    with pytest.raises(BusRoundTripFailed, match="not the pinned bus daemon"):
        bus_round_trip(fd, "bus", process.pid + 100000, timeout=5.0)


def test_a_bus_that_refuses_the_credential_is_refused(bus, monkeypatch):
    process, fd, _address = bus
    claimed = os.getuid() + 1  # an identity the daemon's peer credentials contradict
    monkeypatch.setattr(readiness.os, "getuid", lambda: claimed)
    with pytest.raises(BusRoundTripFailed, match="refused authentication"):
        bus_round_trip(fd, "bus", process.pid, timeout=5.0)


def test_a_stopped_bus_is_refused_within_the_timeout(bus):
    process, fd, _address = bus
    os.kill(process.pid, 19)  # SIGSTOP: alive, bound, silent
    try:
        started = time.monotonic()
        with pytest.raises(BusRoundTripFailed):
            bus_round_trip(fd, "bus", process.pid, timeout=0.5)
        assert time.monotonic() - started < 2.0
    finally:
        os.kill(process.pid, 18)  # SIGCONT
