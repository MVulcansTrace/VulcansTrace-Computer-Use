"""L6 — Worker isolation contract tests.

Pure construction, validation, and clock-injected expiry/generation tests;
no display, D-Bus, or subprocess needed.  The module is inert (nothing
imports it until the supervisor wires it), so these tests pin the
contract in isolation.
"""

from __future__ import annotations

import json

import pytest

from src.workers.contracts import (
    FINALIZATION_CAUSES,
    LEASE_ID_MIN_HEX,
    PUBLICATION_UNRECORDED,
    REQUIRED_XDG_ROOTS,
    WORKER_DISPLAY_MAX,
    WORKER_DISPLAY_MIN,
    WORKERS_CONTRACTS_VERSION,
    BoundedPayloadPartial,
    InvalidWorkerReceipt,
    WorkerLease,
    WorkerRefusal,
    WorkerRefusalReason,
    WorkerSpec,
    new_lease_id,
    validate_completed,
    validate_finalization,
    validate_legacy_source,
    validate_quota_publication,
    validate_route_effects,
)


def _xdg_roots(**over) -> dict:
    base = {key: f"/tmp/worker/{key}" for key in REQUIRED_XDG_ROOTS}
    base.update(over)
    return base


def _spec(**over) -> WorkerSpec:
    base = dict(
        slot_id="slot-1",
        runtime="xvfb-dbus",
        display=":97",
        bus_address="unix:path=/tmp/dbus-test",
        xdg_roots=_xdg_roots(),
        app_identity="dotnet run --project VulcansTrace",
        fixture_set="fixtures/findings.json",
        clipboard="x11-display",
        artifact_root="/tmp/worker/artifacts",
        policy_context="policy-default",
    )
    base.update(over)
    return WorkerSpec(**base)


def _lease(**over) -> WorkerLease:
    base = dict(
        lease_id=new_lease_id(),
        slot_id="slot-1",
        generation=0,
        issued_at=100.0,
        renewed_at=100.0,
        expires_at=160.0,
    )
    base.update(over)
    return WorkerLease(**base)


# ── WorkerSpec ─────────────────────────────────────────────────────────────

class TestWorkerSpecConstruction:
    def test_minimal_construction(self):
        s = _spec()
        assert s.slot_id == "slot-1"
        assert s.display == ":97"
        assert len(s.xdg_roots) == len(REQUIRED_XDG_ROOTS)

    def test_fixture_set_may_be_empty(self):
        s = _spec(fixture_set="")
        assert s.fixture_set == ""

    @pytest.mark.parametrize("field", [
        "slot_id", "runtime", "display", "bus_address", "app_identity",
        "clipboard", "artifact_root", "policy_context",
    ])
    def test_every_ownership_field_required(self, field):
        with pytest.raises(ValueError):
            _spec(**{field: ""})

    def test_xdg_roots_required(self):
        with pytest.raises(ValueError, match="xdg_roots"):
            _spec(xdg_roots={})

    def test_xdg_roots_missing_key(self):
        roots = _xdg_roots()
        del roots["runtime_dir"]
        with pytest.raises(ValueError, match="runtime_dir"):
            _spec(xdg_roots=roots)

    def test_xdg_roots_empty_value_rejected(self):
        with pytest.raises(ValueError, match="config_dir"):
            _spec(xdg_roots=_xdg_roots(config_dir=""))


class TestWorkerSpecDisplay:
    def test_display_at_range_min(self):
        assert _spec(display=f":{WORKER_DISPLAY_MIN}").display == f":{WORKER_DISPLAY_MIN}"

    def test_display_at_range_max(self):
        assert _spec(display=f":{WORKER_DISPLAY_MAX}").display == f":{WORKER_DISPLAY_MAX}"

    def test_display_below_range_rejected(self):
        with pytest.raises(ValueError, match="reserved worker range"):
            _spec(display=f":{WORKER_DISPLAY_MIN - 1}")

    def test_display_above_range_rejected(self):
        with pytest.raises(ValueError, match="reserved worker range"):
            _spec(display=f":{WORKER_DISPLAY_MAX + 1}")

    def test_display_host_rejected(self):
        # The host display (:0) is never a worker display.
        with pytest.raises(ValueError, match="reserved worker range"):
            _spec(display=":0")

    def test_display_malformed_rejected(self):
        with pytest.raises(ValueError, match="display"):
            _spec(display="97")

    def test_display_no_colon_rejected(self):
        with pytest.raises(ValueError, match="display"):
            _spec(display="localhost:97")


class TestWorkerSpecSerialization:
    def test_round_trip(self):
        s = _spec()
        restored = WorkerSpec.from_dict(s.to_dict())
        assert restored == s

    def test_from_dict_filters_unknown(self):
        data = _spec().to_dict()
        data["not_a_field"] = "noise"
        assert WorkerSpec.from_dict(data) == _spec()


# ── WorkerLease ────────────────────────────────────────────────────────────

class TestWorkerLeaseConstruction:
    def test_minimal_construction(self):
        lease = _lease()
        assert lease.generation == 0
        assert len(lease.lease_id) >= LEASE_ID_MIN_HEX

    def test_lease_id_unguessable_length(self):
        lease_id = new_lease_id()
        assert len(lease_id) >= LEASE_ID_MIN_HEX
        # CSPRNG — two fresh ids never collide in practice.
        assert new_lease_id() != lease_id

    def test_lease_id_too_short_rejected(self):
        with pytest.raises(ValueError, match="lease_id"):
            _lease(lease_id="abc123")

    def test_lease_id_non_hex_rejected(self):
        with pytest.raises(ValueError, match="lease_id"):
            _lease(lease_id="z" * LEASE_ID_MIN_HEX)

    def test_slot_id_required(self):
        with pytest.raises(ValueError, match="slot_id"):
            _lease(slot_id="")

    def test_generation_rejects_negative(self):
        with pytest.raises(ValueError, match="generation"):
            _lease(generation=-1)

    def test_generation_rejects_bool(self):
        with pytest.raises(ValueError, match="generation"):
            _lease(generation=True)

    def test_expiry_must_be_after_issue(self):
        with pytest.raises(ValueError, match="expires_at"):
            _lease(issued_at=100.0, expires_at=100.0)

    def test_expiry_before_issue_rejected(self):
        with pytest.raises(ValueError, match="expires_at"):
            _lease(issued_at=100.0, expires_at=50.0)

    def test_timestamps_reject_non_numeric(self):
        with pytest.raises(ValueError, match="issued_at"):
            _lease(issued_at="100")


class TestWorkerLeaseExpiry:
    def test_not_expired_before_deadline(self):
        lease = _lease(expires_at=160.0)
        assert lease.is_expired(now=159.999) is False

    def test_expired_at_deadline_exclusive(self):
        lease = _lease(expires_at=160.0)
        assert lease.is_expired(now=160.0) is True

    def test_expired_after_deadline(self):
        lease = _lease(expires_at=160.0)
        assert lease.is_expired(now=160.001) is True


class TestWorkerLeaseGeneration:
    def test_matches_same_slot_and_generation(self):
        lease = _lease(slot_id="slot-1", generation=3)
        assert lease.matches("slot-1", 3) is True

    def test_mismatch_generation_fails_closed(self):
        lease = _lease(slot_id="slot-1", generation=3)
        # Supervisor reaped the slot; generation bumped to 4.
        assert lease.matches("slot-1", 4) is False

    def test_mismatch_slot_fails_closed(self):
        lease = _lease(slot_id="slot-1", generation=3)
        assert lease.matches("slot-2", 3) is False

    def test_both_mismatch_fails_closed(self):
        lease = _lease(slot_id="slot-1", generation=3)
        assert lease.matches("slot-2", 4) is False


class TestWorkerLeaseRenew:
    def test_renew_advances_deadline(self):
        lease = _lease(issued_at=100.0, expires_at=160.0)
        renewed = lease.renew(now=150.0, ttl=60.0)
        assert renewed.expires_at == 210.0
        assert renewed.renewed_at == 150.0
        assert renewed.issued_at == 100.0  # identity preserved

    def test_renew_preserves_identity(self):
        lease = _lease()
        renewed = lease.renew(now=150.0, ttl=60.0)
        assert renewed.lease_id == lease.lease_id
        assert renewed.slot_id == lease.slot_id
        assert renewed.generation == lease.generation

    def test_renew_zero_ttl_rejected(self):
        with pytest.raises(ValueError, match="ttl"):
            _lease().renew(now=150.0, ttl=0)

    def test_renew_negative_ttl_rejected(self):
        with pytest.raises(ValueError, match="ttl"):
            _lease().renew(now=150.0, ttl=-1)

    def test_renew_does_not_resurrect_expired(self):
        # An expired lease's renewal still computes a future deadline, but
        # the caller decides whether a lapsed claim may renew.  The method
        # itself is pure deadline arithmetic.
        lease = _lease(expires_at=160.0)
        renewed = lease.renew(now=200.0, ttl=60.0)
        assert renewed.expires_at == 260.0


class TestWorkerLeaseSerialization:
    def test_round_trip(self):
        lease = _lease()
        assert WorkerLease.from_dict(lease.to_dict()) == lease

    def test_from_dict_filters_unknown(self):
        lease = _lease()
        data = lease.to_dict()
        data["noise"] = True
        assert WorkerLease.from_dict(data) == lease


# ── WorkerRefusal ──────────────────────────────────────────────────────────

_ROUTE = WorkerRefusalReason.EVIDENCE_ROUTE_REFUSED.value
_COMPLETED = {"returncode": 3, "output_bytes": 17, "timed_out": False}
_DIRECTORY = {"kind": "directory", "path": "/ev/made", "directory": [2049, 10], "identity": [2049, 11]}
_STAGING = {"kind": "staging_name", "path": "/ev/made/.vtcu-log-x", "directory": [2049, 11], "identity": [2049, 12]}


def _record(**over) -> dict:
    """An effects record that, unless ``over`` adds one, says nothing happened."""
    record = {
        "kind": "route_contended", "phase": "open", "pre_effect": True, "payload_started": False,
        "cause": None, "errno": {"name": "EAGAIN", "number": 11},
        "created": [], "surviving": [], "removed": [], "uncertain": [],
    }
    record.update(over)
    return record


def _partial(**over) -> BoundedPayloadPartial:
    fields = {
        "slot_id": "slot-1", "lease_id": "ab" * 16, "generation": 2, "log_path": "/ev/made/run.log",
        "effects": _record(
            kind="route_relocated", phase="post_link", pre_effect=False, payload_started=True, errno=None,
            created=[_DIRECTORY], surviving=[_STAGING],
            uncertain=[{"cause": "path_relocated", "subject": _STAGING["path"], "errno": None}],
        ),
        "detail": "payload log refused: evidence route refused: route_relocated [phase=post_link] ...",
        "finalization": [],
    }
    fields.update(over)
    return BoundedPayloadPartial(**fields)


class TestWorkerRefusal:
    def test_each_reason_constructible(self):
        for reason in WorkerRefusalReason:
            effects = _record() if reason.value == _ROUTE else None
            r = WorkerRefusal(reason=reason.value, slot_id="slot-1", effects=effects)
            assert r.reason == reason.value

    def test_unknown_reason_rejected(self):
        with pytest.raises(ValueError, match="reason"):
            WorkerRefusal(reason="made_up", slot_id="slot-1")

    def test_slot_id_required(self):
        with pytest.raises(ValueError, match="slot_id"):
            WorkerRefusal(reason=WorkerRefusalReason.LEASE_EXPIRED.value, slot_id="")

    def test_full_receipt(self):
        r = WorkerRefusal(
            reason=WorkerRefusalReason.GENERATION_MISMATCH.value,
            slot_id="slot-1",
            detail="slot reaped; generation bumped",
            lease_id="ab" * 16,
            generation=3,
        )
        assert r.generation == 3
        assert r.lease_id == "ab" * 16
        assert r.effects is None

    def test_generation_may_be_none(self):
        r = WorkerRefusal(
            reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value, slot_id="slot-1"
        )
        assert r.generation is None

    def test_round_trip(self):
        r = WorkerRefusal(
            reason=WorkerRefusalReason.WORKER_REPLACED.value,
            slot_id="slot-1",
            detail="replaced",
            lease_id="cd" * 16,
            generation=1,
            finalization=[],
        )
        assert WorkerRefusal.from_dict(r.to_dict()) == r


    def test_a_route_refusal_round_trips_its_effects_record(self):
        r = WorkerRefusal(
            reason=_ROUTE, slot_id="slot-1", detail="payload log refused: ...", lease_id="cd" * 16,
            generation=1, effects=_record(errno={"name": "EOPNOTSUPP", "number": 95}),
            finalization=[],
        )
        data = r.to_dict()
        assert data["effects"]["kind"] == "route_contended" and data["effects"]["pre_effect"] is True
        assert data["effects"]["errno"] == {"name": "EOPNOTSUPP", "number": 95}
        assert WorkerRefusal.from_dict(data) == r

    def test_effects_belong_to_route_refusals_and_route_refusals_carry_them(self):
        with pytest.raises(ValueError, match="carries its effects record"):
            WorkerRefusal(reason=_ROUTE, slot_id="slot-1")
        with pytest.raises(ValueError, match="only an evidence_route_refused refusal"):
            WorkerRefusal(reason=WorkerRefusalReason.ISOLATION_UNPROVEN.value, slot_id="slot-1", effects=_record())

    @pytest.mark.parametrize("effect", [
        {"payload_started": True},
        {"created": [_DIRECTORY]},
        {"surviving": [_STAGING]},
        {"removed": [_STAGING]},
    ], ids=["payload-started", "directory-created", "name-surviving", "name-removed"])
    def test_a_refusal_never_carries_an_effect(self, effect):
        # Whatever the operation did, a refusal that says it did it is not constructible,
        # and neither is one that hides it behind pre_effect.
        for pre_effect in (False, True):
            with pytest.raises(ValueError, match="pre-effect|pre_effect"):
                WorkerRefusal(reason=_ROUTE, slot_id="slot-1", effects=_record(pre_effect=pre_effect, **effect))


# ── Effects record and partial outcome ─────────────────────────────────────

class TestRouteEffects:

    @pytest.mark.parametrize("change, message", [
        ({"phase": ""}, "phase"),
        ({"payload_started": 1}, "payload_started"),
        ({"errno": {"name": "EAGAIN"}}, "errno"),
        ({"pre_effect": False, "created": [dict(_DIRECTORY, kind="file")]}, "kind"),
        ({"pre_effect": False, "created": [dict(_DIRECTORY, identity=[True, 11])]}, "identity"),
        ({"pre_effect": False, "created": [dict(_DIRECTORY, directory=None)]}, "directory"),
        ({"uncertain": [{"cause": "path_relocated", "subject": "/ev"}]}, "uncertain"),
        ({"uncertain": [{"cause": "path_relocated", "subject": "/ev", "errno": None}]}, "no uncertainty"),
    ], ids=["empty-phase", "int-flag", "half-errno", "unknown-effect-kind", "bool-inode",
            "missing-directory", "uncertain-without-errno", "uncertain-pre-effect"])
    def test_a_malformed_record_is_refused(self, change, message):
        with pytest.raises(ValueError, match=message):
            validate_route_effects(_record(**change))

    def test_a_missing_key_is_refused(self):
        record = _record()
        del record["removed"]
        with pytest.raises(ValueError, match="missing"):
            validate_route_effects(record)


class TestBoundedPayloadPartial:
    def test_round_trip(self):
        partial = _partial()
        data = partial.to_dict()
        assert data["effects"]["surviving"][0]["identity"] == [2049, 12]
        assert BoundedPayloadPartial.from_dict(dict(data, junk=1)) == partial

    def test_a_partial_outcome_must_have_had_an_effect(self):
        with pytest.raises(ValueError, match="pre_effect"):
            _partial(effects=_record(pre_effect=False))
        with pytest.raises(ValueError, match="had an effect"):
            _partial(effects=_record())

    @pytest.mark.parametrize("field, value", [
        ("slot_id", ""), ("log_path", ""), ("lease_id", None), ("generation", True), ("detail", None),
    ])
    def test_identity_fields_are_validated(self, field, value):
        with pytest.raises(ValueError, match=field):
            _partial(**{field: value})

    # A stop after the publication (RB-1): the published log stays in the record.
    _FINAL = {"kind": "final_name", "path": "/ev/made/run.log", "directory": [2049, 11], "identity": [2049, 12]}
    _STAMP = "2026-10-24T12:00:00.000000Z"

    def _published(self, **over) -> BoundedPayloadPartial:
        fields = {
            "effects": _record(
                kind="route_io_error", phase="post_replace", pre_effect=False, payload_started=True,
                errno={"name": "EIO", "number": 5}, created=[_DIRECTORY], surviving=[self._FINAL],
            ),
            "log_identity": (2049, 12), "verified_at_utc": self._STAMP,
            "finalization": [], "completed": _COMPLETED,
        }
        fields.update(over)
        return _partial(**fields)

    def test_a_publication_round_trips_with_its_final_name(self):
        partial = self._published()
        data = partial.to_dict()
        assert (data["log_identity"], data["verified_at_utc"]) == ([2049, 12], self._STAMP)
        assert BoundedPayloadPartial.from_dict(data) == partial

    def test_a_partial_without_the_publication_fields_loads_as_unpublished(self):
        data = _partial().to_dict()
        del data["log_identity"], data["verified_at_utc"]
        loaded = BoundedPayloadPartial.from_dict(data)
        assert loaded.log_identity is None and loaded.verified_at_utc is None

    @pytest.mark.parametrize("over, match", [
        ({"verified_at_utc": None}, "together"),
        ({"log_identity": None}, "together"),
        ({"log_identity": [2049]}, "log_identity"),
        ({"log_identity": [2049, True]}, "log_identity"),
        ({"verified_at_utc": ""}, "verified_at_utc"),
        ({"log_identity": [2049, 99]}, "final name"),
        ({"effects": _record(
            kind="route_io_error", phase="post_replace", pre_effect=False, payload_started=True,
            created=[_DIRECTORY], surviving=[],
        )}, "final name"),
        ({"effects": _record(
            kind="route_io_error", phase="post_replace", pre_effect=False, payload_started=True,
            surviving=[_STAGING],
        )}, "final name"),
        ({"effects": _record(
            kind="route_io_error", phase="post_replace", pre_effect=False, payload_started=False,
            surviving=[_FINAL],
        )}, "payload that started"),
    ])
    def test_a_publication_names_its_final_name_with_the_written_identity(self, over, match):
        with pytest.raises(ValueError, match=match):
            self._published(**over)


# ── Publication pair domain ────────────────────
#
# A publication pair (``log_identity`` + ``verified_at_utc``) is asserted only
# with ``kind == "route_io_error"`` at ``phase == "post_replace"``, a
# nonnegative integer identity, a valid UTC instant spelled
# ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z`` (both producer forms: no fraction when the
# microsecond is 0), and exactly one surviving final name carrying that
# identity.  The stamp is never compared against the clock, and the pair makes
# no claim that the final pathname still holds the inode.

_PUB_FINAL = {"kind": "final_name", "path": "/ev/run.log", "directory": [2049, 11], "identity": [2049, 12]}
_STAMP_NO_FRACTION = "2026-10-24T12:00:00Z"  # producer form: microsecond == 0
_STAMP_FRACTION = "2026-10-24T12:00:00.000000Z"  # producer form: six fractional digits


def _pub_effects(**over) -> dict:
    effects = {
        "kind": "route_io_error", "phase": "post_replace", "pre_effect": False,
        "payload_started": True, "cause": None, "errno": {"name": "EIO", "number": 5},
        "created": [_DIRECTORY], "surviving": [dict(_PUB_FINAL)], "removed": [], "uncertain": [],
    }
    effects.update(over)
    return effects


def _published(**over) -> dict:
    """Wire-shaped constructor arguments for a published (paired) partial."""
    fields = {
        "slot_id": "slot-1", "lease_id": "ab" * 16, "generation": 2, "log_path": "/ev/run.log",
        "effects": _pub_effects(), "detail": "",
        "log_identity": [2049, 12], "verified_at_utc": _STAMP_NO_FRACTION,
        "finalization": [], "completed": dict(_COMPLETED),
    }
    fields.update(over)
    return fields


def _partial_wire(fields):
    return dict(fields, schema_version=WORKERS_CONTRACTS_VERSION, receipt_type="BoundedPayloadPartial")


def _set_stamp(value):
    return lambda fields: fields.update(verified_at_utc=value)


def _set_identity(value):
    return lambda fields: fields.update(log_identity=value)


def _set_effects(**over):
    return lambda fields: fields.update(effects=_pub_effects(**over))


class TestPublicationPairAuthorizedForms:
    """Accepted shapes: both entry points, JSON wire roundtrip included."""

    @pytest.mark.parametrize("stamp", [_STAMP_NO_FRACTION, _STAMP_FRACTION], ids=["no-fraction", "fraction6"])
    def test_both_producer_timestamp_forms_round_trip(self, stamp):
        fields = _published(verified_at_utc=stamp)
        receipt = BoundedPayloadPartial(**fields)
        assert (receipt.log_identity, receipt.verified_at_utc) == ([2049, 12], stamp)
        loaded = BoundedPayloadPartial.from_dict(_partial_wire(fields))
        assert loaded == receipt
        wire = json.loads(json.dumps(receipt.to_dict()))
        assert wire["verified_at_utc"] == stamp
        assert BoundedPayloadPartial.from_dict(wire) == receipt

    @pytest.mark.parametrize("stamp", [
        "2099-12-31T23:59:59Z", "2099-12-31T23:59:59.000000Z",
    ], ids=["future-no-fraction", "future-fraction6"])
    def test_a_future_stamp_is_accepted_without_any_clock_comparison(self, stamp):
        receipt = BoundedPayloadPartial(**_published(verified_at_utc=stamp))
        assert receipt.verified_at_utc == stamp
        assert BoundedPayloadPartial.from_dict(_partial_wire(_published(verified_at_utc=stamp))) == receipt

    @pytest.mark.parametrize("stamp", [
        "2024-02-29T00:00:00Z", "2024-02-29T06:30:15.123456Z",
    ], ids=["leap-day-no-fraction", "leap-day-fraction6"])
    def test_a_valid_leap_day_is_accepted(self, stamp):
        receipt = BoundedPayloadPartial(**_published(verified_at_utc=stamp))
        assert BoundedPayloadPartial.from_dict(_partial_wire(_published(verified_at_utc=stamp))) == receipt

    def test_a_staging_name_may_survive_beside_the_final_name(self):
        fields = _published(effects=_pub_effects(surviving=[_STAGING, dict(_PUB_FINAL)]))
        receipt = BoundedPayloadPartial(**fields)
        assert BoundedPayloadPartial.from_dict(_partial_wire(fields)) == receipt

    def test_the_pair_claims_no_pathname_equality(self):
        # The pair says the inode was written and linked; the spelling the
        # caller asked for is not vouched for, so it need not equal the
        # surviving final path.
        fields = _published(
            log_path="/elsewhere/asked.log",
            effects=_pub_effects(surviving=[dict(_PUB_FINAL, path="/ev/run.log")]),
        )
        receipt = BoundedPayloadPartial(**fields)
        assert BoundedPayloadPartial.from_dict(_partial_wire(fields)) == receipt

    def test_a_tuple_identity_is_normalized_to_the_wire_list(self):
        fields = _published(log_identity=(2049, 12))
        receipt = BoundedPayloadPartial(**fields)
        assert receipt.log_identity == [2049, 12]
        assert json.loads(json.dumps(receipt.to_dict()))["log_identity"] == [2049, 12]
        assert BoundedPayloadPartial.from_dict(receipt.to_dict()) == receipt

    def test_zero_identity_components_are_permitted(self):
        fields = _published(
            log_identity=[0, 0],
            effects=_pub_effects(surviving=[dict(_PUB_FINAL, identity=[0, 0])]),
        )
        receipt = BoundedPayloadPartial(**fields)
        assert receipt.log_identity == [0, 0]
        assert BoundedPayloadPartial.from_dict(receipt.to_dict()) == receipt


class TestPublicationPairRefusals:
    """Each authorized S-A invariant refuses its malformed shape on both entry points."""

    @pytest.mark.parametrize("mutate", [
        _set_effects(phase="post_link"),
        _set_effects(phase="payload"),
        _set_effects(phase="open"),
        _set_effects(kind="route_relocated"),
        _set_effects(kind="unshared_writer_unavailable"),
        _set_stamp("not-a-time"),
        _set_stamp("2026-10-24T12:00:00"),
        _set_stamp("2026-10-24T12:00:00+00:00"),
        _set_stamp("2026-10-24T12:00:00+01:00"),
        _set_stamp("2026-10-24T12:00:00.0Z"),
        _set_stamp("2026-10-24T12:00:00.000Z"),
        _set_stamp("2026-10-24T12:00:00.00000Z"),
        _set_stamp("2026-10-24T12:00Z"),
        _set_stamp("2026-10-24"),
        _set_stamp("2026-10-24t12:00:00z"),
        _set_stamp("2026-10-24T12:00:00Z "),
        _set_stamp("2026-10-24T12:00:00Z\n"),
        _set_stamp("2026-10-24T12:00:00Zjunk"),
        _set_stamp("2026-02-30T12:00:00Z"),
        _set_stamp("2026-13-01T00:00:00Z"),
        _set_stamp("2026-10-24T24:00:00Z"),
        _set_stamp("2025-02-29T00:00:00Z"),
        _set_stamp("２０２６-10-24T12:00:00Z"),
        _set_stamp("2026-10-24T12:00:0５Z"),
        _set_stamp(""),
        _set_stamp(1761340800),
        _set_stamp(b"2026-10-24T12:00:00Z"),
        lambda fields: fields.update(
            log_identity=[-1, 12],
            effects=_pub_effects(surviving=[dict(_PUB_FINAL, identity=[-1, 12])]),
        ),
        lambda fields: fields.update(
            log_identity=[2049, -5],
            effects=_pub_effects(surviving=[dict(_PUB_FINAL, identity=[2049, -5])]),
        ),
        _set_identity("2049,12"),
        _set_identity({"dev": 2049, "ino": 12}),
        _set_identity([2049, 12.0]),
        _set_identity(2049),
        _set_identity([2049]),
        _set_identity([2049, 12, 5]),
        _set_identity([2049, True]),
        _set_identity(None),
        _set_stamp(None),
        _set_effects(surviving=[]),
        _set_effects(surviving=[dict(_PUB_FINAL, identity=[2049, 99])]),
        _set_effects(surviving=[_STAGING]),
        _set_effects(surviving=[dict(_PUB_FINAL), dict(_PUB_FINAL)]),
        _set_effects(surviving=[dict(_PUB_FINAL, identity=[2049, 99]), dict(_PUB_FINAL)]),
        _set_effects(surviving=[dict(_PUB_FINAL), dict(_PUB_FINAL, identity=[2049, 99])]),
        _set_effects(payload_started=False, pre_effect=False, cause="eio"),
    ], ids=[
        "phase-post_link", "phase-payload", "phase-open",
        "kind-route_relocated", "kind-unshared_writer_unavailable",
        "stamp-not-a-time", "stamp-naive-no-zone", "stamp-offset-plus00", "stamp-offset-plus01",
        "stamp-fraction1", "stamp-fraction3", "stamp-fraction5", "stamp-missing-seconds",
        "stamp-date-only", "stamp-lowercase-t-z", "stamp-trailing-space", "stamp-trailing-newline",
        "stamp-trailing-junk", "stamp-feb-30", "stamp-month-13", "stamp-hour-24",
        "stamp-non-leap-feb-29", "stamp-unicode-fullwidth-year", "stamp-unicode-fullwidth-second",
        "stamp-empty", "stamp-type-int", "stamp-type-bytes",
        "identity-negative-dev", "identity-negative-ino", "identity-type-str", "identity-type-dict",
        "identity-type-float", "identity-type-scalar-int", "identity-one-element",
        "identity-three-elements", "identity-bool-ino",
        "pairing-stamp-without-identity", "pairing-identity-without-stamp",
        "finals-none", "finals-mismatched-identity", "finals-staging-only",
        "finals-duplicate-identical", "finals-duplicate-matching-second", "finals-duplicate-matching-first",
        "payload-not-started",
    ])
    def test_a_malformed_pair_is_refused_by_constructor_and_loader(self, mutate):
        fields = _published()
        mutate(fields)
        with pytest.raises(ValueError):
            BoundedPayloadPartial(**fields)
        with pytest.raises(ValueError):
            BoundedPayloadPartial.from_dict(_partial_wire(fields))


class TestPublicationPairLegacyRecords:
    """Records without the pair are legitimate: the tightened rules never apply to them."""

    def test_a_legacy_unpublished_partial_round_trips_through_json(self):
        wire = json.loads(json.dumps(_partial().to_dict()))
        loaded = BoundedPayloadPartial.from_dict(wire)
        assert loaded.log_identity is None and loaded.verified_at_utc is None
        assert loaded == _partial()

    def test_an_unpublished_partial_at_post_replace_loads_without_the_pair(self):
        # route_io_error@post_replace without the pair says only which stage
        # was reached; it stays a legitimate unpublished record.
        fields = _published()
        del fields["log_identity"], fields["verified_at_utc"], fields["completed"]
        loaded = BoundedPayloadPartial(**fields)
        assert (loaded.log_identity, loaded.verified_at_utc) == (None, None)
        wire = json.loads(json.dumps(loaded.to_dict()))
        assert "completed" not in wire
        assert BoundedPayloadPartial.from_dict(wire) == loaded


# ── Contract v3: the finishing record ────────────────────────

_CLOSE_FAILURE = {
    "step": "command_close", "outcome": "may_have_applied", "error": "OSError",
    "errno": {"name": "EIO", "number": 5},
}
_RELEASE_FAILURE = {
    "step": "authority_release", "outcome": "not_applied", "error": "RuntimeError", "errno": None,
}


class TestFinalization:
    def test_empty_list_is_the_native_no_failure_record(self):
        receipt = WorkerRefusal(reason=_ROUTE, slot_id="slot-1", effects=_record(), finalization=[])
        assert receipt.to_dict()["finalization"] == []
        assert WorkerRefusal.from_dict(receipt.to_dict()) == receipt

    def test_omitting_the_argument_is_a_native_empty_list(self):
        # Omission is "nothing failed while finishing", never an unserializable
        # historical ghost; the wire still requires the key.
        refusal = WorkerRefusal(reason=_ROUTE, slot_id="slot-1", effects=_record())
        assert refusal.finalization == []
        assert refusal.to_dict()["finalization"] == []
        fields = _partial().to_dict()
        for key in ("schema_version", "receipt_type", "finalization"):
            fields.pop(key)
        partial = BoundedPayloadPartial(**fields)
        assert partial.finalization == []
        assert partial.to_dict()["finalization"] == []

    def test_reserved_fields_cannot_ride_the_wrong_carrier(self):
        refusal_wire = WorkerRefusal(
            reason=_ROUTE, slot_id="slot-1", effects=_record(), finalization=[],
        ).to_dict()
        refusal_wire["completed"] = dict(_COMPLETED)
        with pytest.raises(InvalidWorkerReceipt, match="completed"):
            WorkerRefusal.from_dict(refusal_wire)
        partial_wire = _partial().to_dict()
        partial_wire["publication"] = None
        with pytest.raises(InvalidWorkerReceipt, match="publication"):
            BoundedPayloadPartial.from_dict(partial_wire)
        partial_wire = _partial().to_dict()
        partial_wire["legacy_source"] = {"schema_version": 3, "receipt_type": "BoundedPayloadPartial"}
        with pytest.raises(InvalidWorkerReceipt, match="schema_version"):
            BoundedPayloadPartial.from_dict(partial_wire)

    def test_both_steps_round_trip_in_order(self):
        partial = _partial(finalization=[_CLOSE_FAILURE, _RELEASE_FAILURE])
        wire = json.loads(json.dumps(partial.to_dict()))
        assert [entry["step"] for entry in wire["finalization"]] == ["command_close", "authority_release"]
        assert BoundedPayloadPartial.from_dict(wire) == partial

    def test_a_single_step_round_trips(self):
        for entry in (_CLOSE_FAILURE, _RELEASE_FAILURE):
            partial = _partial(finalization=[entry])
            assert BoundedPayloadPartial.from_dict(partial.to_dict()) == partial

    @pytest.mark.parametrize("change, match", [
        ({"outcome": "maybe"}, "outcome"),
        ({"step": "close"}, "step"),
        ({"error": ""}, "error"),
        ({"error": 5}, "error"),
        ({"errno": {"name": "EIO"}}, "errno"),
        ({"errno": {"name": "EIO", "number": 5, "step": "close"}}, "exactly name and number"),
        ({"step": "command_close", "note": "extra"}, "exactly step, outcome, error and errno"),
        ({"step": "authority_release", "outcome": "not_applied", "error": "EIO", "errno": 5}, "errno"),
    ], ids=["outcome-unknown", "step-unknown", "error-empty", "error-type", "errno-half",
            "errno-additive", "entry-additive", "errno-scalar"])
    def test_malformed_entries_are_refused_by_constructor_and_loader(self, change, match):
        entry = dict(_CLOSE_FAILURE, **change)
        with pytest.raises(ValueError, match=match):
            _partial(finalization=[entry])
        fields = _published()
        fields["finalization"] = [entry]
        with pytest.raises(ValueError, match=match):
            BoundedPayloadPartial.from_dict(_partial_wire(fields))

    def test_each_step_is_told_once_and_in_execution_order(self):
        with pytest.raises(ValueError, match="more than once"):
            validate_finalization([_CLOSE_FAILURE, _CLOSE_FAILURE])
        with pytest.raises(ValueError, match="execution order"):
            validate_finalization([_RELEASE_FAILURE, _CLOSE_FAILURE])
        with pytest.raises(ValueError, match="list"):
            validate_finalization({})

    def test_a_native_wire_must_carry_the_key(self):
        wire = _partial().to_dict()
        del wire["finalization"]
        with pytest.raises(InvalidWorkerReceipt, match="finalization"):
            BoundedPayloadPartial.from_dict(wire)

    def test_null_is_only_the_historical_state(self):
        wire = _partial().to_dict()
        wire["finalization"] = None
        with pytest.raises(InvalidWorkerReceipt, match="legacy_source"):
            BoundedPayloadPartial.from_dict(wire)
        wire["legacy_source"] = {"schema_version": 2, "receipt_type": "BoundedPayloadPartial"}
        loaded = BoundedPayloadPartial.from_dict(wire)
        assert loaded.finalization is None
        assert loaded.to_dict()["finalization"] is None

    def test_a_historical_marker_cannot_carry_a_native_list(self):
        wire = _partial().to_dict()
        wire["legacy_source"] = {"schema_version": 2, "receipt_type": "BoundedPayloadPartial"}
        with pytest.raises(InvalidWorkerReceipt, match="native finalization"):
            BoundedPayloadPartial.from_dict(wire)

    def test_a_refusal_may_record_its_own_finishing_failures(self):
        # A refusal can own a constructed command or held authority: its close
        # or release may fail even though nothing was executed.
        receipt = WorkerRefusal(
            reason=_ROUTE, slot_id="slot-1", effects=_record(), finalization=[_CLOSE_FAILURE],
        )
        assert receipt.finalization == [_CLOSE_FAILURE]
        assert WorkerRefusal.from_dict(receipt.to_dict()) == receipt
        wire = _partial().to_dict()
        wire["receipt_type"] = "WorkerRefusal"
        wire["reason"] = "lease_expired"
        wire["effects"] = None
        wire["finalization"] = [_CLOSE_FAILURE, _RELEASE_FAILURE]
        assert WorkerRefusal.from_dict(wire).finalization == [_CLOSE_FAILURE, _RELEASE_FAILURE]

    def test_null_refusal_requires_a_marker(self):
        wire = WorkerRefusal(reason=_ROUTE, slot_id="slot-1", effects=_record(), finalization=[]).to_dict()
        wire["finalization"] = None
        with pytest.raises(InvalidWorkerReceipt, match="legacy_source"):
            WorkerRefusal.from_dict(wire)
        wire["legacy_source"] = {"schema_version": 2, "receipt_type": "WorkerRefusal"}
        assert WorkerRefusal.from_dict(wire).finalization is None

    def test_a_route_refusal_cannot_assert_finalization_incomplete(self):
        with pytest.raises(ValueError, match="finalization_incomplete"):
            WorkerRefusal(
                reason=_ROUTE, slot_id="slot-1",
                effects=_record(kind="finalization_incomplete", errno=None), finalization=[],
            )

    @pytest.mark.parametrize("record, match", [
        (_record(kind="route_io_error", cause="command_not_closed", pre_effect=False, payload_started=True),
         "finishing failures belong in finalization"),
        (_record(kind="route_io_error", cause="authority_not_released", pre_effect=False, payload_started=False),
         "finishing failures belong in finalization"),
        (_record(pre_effect=False, payload_started=True, uncertain=[
            {"cause": "command_not_closed", "subject": "/ev", "errno": None}]), "finishing step"),
    ], ids=["route-cause-close", "route-cause-release", "uncertain-cause"])
    def test_finishing_tokens_cannot_reuse_a_route_field(self, record, match):
        with pytest.raises(ValueError, match=match):
            validate_route_effects(record)

class TestCompleted:
    def test_present_exactly_with_the_publication_pair(self):
        receipt = BoundedPayloadPartial(**_published())
        wire = receipt.to_dict()
        assert wire["completed"] == _COMPLETED
        assert BoundedPayloadPartial.from_dict(wire) == receipt

    def test_a_null_returncode_round_trips(self):
        completed = {"returncode": None, "output_bytes": 0, "timed_out": True}
        receipt = BoundedPayloadPartial(**_published(completed=completed))
        assert receipt.to_dict()["completed"] == completed

    def test_a_published_partial_cannot_omit_it(self):
        with pytest.raises(ValueError, match="carries completed"):
            BoundedPayloadPartial(**_published(completed=None))

    def test_an_unpublished_partial_cannot_carry_it(self):
        with pytest.raises(ValueError, match="only with a publication pair"):
            _partial(completed=dict(_COMPLETED))
        wire = _partial().to_dict()
        wire["completed"] = dict(_COMPLETED)
        with pytest.raises(ValueError, match="only with a publication pair"):
            BoundedPayloadPartial.from_dict(wire)

    def test_the_key_is_absent_when_there_is_no_pair(self):
        wire = _partial().to_dict()
        assert "completed" not in wire

    def test_a_present_null_is_not_a_block(self):
        wire = _partial().to_dict()
        wire["completed"] = None
        with pytest.raises(InvalidWorkerReceipt, match="never null"):
            BoundedPayloadPartial.from_dict(wire)

    @pytest.mark.parametrize("block, match", [
        ({"returncode": 3, "output_bytes": 17, "timed_out": False, "tail": "x"}, "exactly"),
        ({"returncode": True, "output_bytes": 17, "timed_out": False}, "returncode"),
        ({"returncode": 3, "output_bytes": -1, "timed_out": False}, "output_bytes"),
        ({"returncode": 3, "output_bytes": True, "timed_out": False}, "output_bytes"),
        ({"returncode": 3, "output_bytes": 17, "timed_out": "no"}, "timed_out"),
        ({"returncode": 3, "output_bytes": 17}, "exactly"),
        ({"returncode": 3, "output_bytes": 17, "timed_out": False, "note": 1}, "exactly"),
    ], ids=["tail", "bool-returncode", "negative-bytes", "bool-bytes", "timed-out-type",
            "missing", "additive"])
    def test_malformed_blocks_are_refused(self, block, match):
        with pytest.raises(ValueError, match=match):
            validate_completed(block)
        with pytest.raises(ValueError, match=match):
            BoundedPayloadPartial(**_published(completed=block))


class TestFinalizationIncomplete:
    def _fields(self, step: str = "command_close", **over) -> dict:
        fields = _published(
            effects=_pub_effects(kind="finalization_incomplete", cause=FINALIZATION_CAUSES[step], errno=None),
            finalization=[{
                "step": step, "outcome": "may_have_applied", "error": "OSError",
                "errno": {"name": "EIO", "number": 5},
            }],
        )
        fields.update(over)
        return fields

    @pytest.mark.parametrize("step", ["command_close", "authority_release"])
    def test_each_first_failing_step_round_trips(self, step):
        fields = self._fields(step)
        for loaded in (BoundedPayloadPartial(**fields), BoundedPayloadPartial.from_dict(_partial_wire(fields))):
            assert loaded.effects["kind"] == "finalization_incomplete"
            assert loaded.effects["cause"] == FINALIZATION_CAUSES[step]
            assert loaded.finalization[0]["step"] == step
            assert loaded.to_dict()["completed"] == _COMPLETED

    def test_it_requires_a_non_empty_finalization(self):
        with pytest.raises(ValueError, match="non-empty finalization"):
            BoundedPayloadPartial(**self._fields(finalization=[]))

    def test_its_cause_is_the_first_failing_step(self):
        with pytest.raises(ValueError, match="command_not_closed"):
            BoundedPayloadPartial(**self._fields(
                effects=_pub_effects(kind="finalization_incomplete", cause="authority_not_released", errno=None),
            ))

    def test_its_errno_lives_in_finalization(self):
        with pytest.raises(ValueError, match="errno in finalization"):
            BoundedPayloadPartial(**self._fields(
                effects=_pub_effects(
                    kind="finalization_incomplete", cause="command_not_closed", errno={"name": "EIO", "number": 5},
                ),
            ))

    def test_it_requires_the_publication_pair(self):
        fields = self._fields()
        del fields["log_identity"], fields["verified_at_utc"], fields["completed"]
        with pytest.raises(ValueError, match="publication pair"):
            BoundedPayloadPartial(**fields)

    def test_it_is_never_a_historical_classification(self):
        fields = self._fields(finalization=None)
        del fields["completed"]
        with pytest.raises(ValueError, match="v3 classification"):
            BoundedPayloadPartial(**fields)

    def test_a_published_route_error_keeps_its_own_cause_and_errno(self):
        fields = _published(finalization=[_CLOSE_FAILURE])
        receipt = BoundedPayloadPartial(**fields)
        assert receipt.effects["kind"] == "route_io_error"
        assert receipt.effects["cause"] is None and receipt.effects["errno"] == {"name": "EIO", "number": 5}
        assert BoundedPayloadPartial.from_dict(receipt.to_dict()) == receipt

    def test_a_published_partial_refuses_another_kind(self):
        with pytest.raises(ValueError, match="route_io_error or finalization_incomplete"):
            BoundedPayloadPartial(**_published(effects=_pub_effects(kind="route_relocated")))


# ── Contract v3: the quota publication record (Decision B) ─────────────────

_FINAL_PAIR = [2049, 12]


def _quota_publication(**over) -> dict:
    record = {
        "outcome": "published", "log_identity": list(_FINAL_PAIR),
        "verified_at_utc": _STAMP_NO_FRACTION, "effects": None,
    }
    record.update(over)
    return record


class TestQuotaPublication:
    def test_native_none_is_no_capped_log(self):
        assert validate_quota_publication(None) is None

    def test_the_sentinel_is_never_a_native_value(self):
        assert repr(PUBLICATION_UNRECORDED) == "PUBLICATION_UNRECORDED"
        with pytest.raises(ValueError, match="historical marker"):
            validate_quota_publication(PUBLICATION_UNRECORDED)

    def test_the_sentinel_is_a_singleton_across_copies(self):
        import copy

        assert copy.copy(PUBLICATION_UNRECORDED) is PUBLICATION_UNRECORDED
        assert copy.deepcopy(PUBLICATION_UNRECORDED) is PUBLICATION_UNRECORDED

    def test_published_round_trips(self):
        record = validate_quota_publication(_quota_publication())
        assert record == _quota_publication()
        assert validate_quota_publication(json.loads(json.dumps(record))) == record

    def test_a_stopped_publication_without_the_pair(self):
        effects = _pub_effects(phase="post_link")
        effects["surviving"] = [dict(_PUB_FINAL)]
        record = _quota_publication(log_identity=None, verified_at_utc=None, outcome="stopped", effects=effects)
        normalized = validate_quota_publication(record)
        assert normalized["log_identity"] is None and normalized["effects"]["phase"] == "post_link"

    def test_a_stopped_publication_with_the_pair(self):
        effects = _pub_effects()
        record = _quota_publication(outcome="stopped", effects=effects)
        normalized = validate_quota_publication(record)
        assert normalized["log_identity"] == _FINAL_PAIR
        assert normalized["effects"]["surviving"][0]["identity"] == _FINAL_PAIR

    def test_additive_keys_are_retained_not_interpreted(self):
        record = _quota_publication(note={"owner": "runtime"})
        assert validate_quota_publication(record)["note"] == {"owner": "runtime"}

    @pytest.mark.parametrize("record, match", [
        (_quota_publication(outcome="unknown"), "outcome"),
        (_quota_publication(log_identity=None, verified_at_utc=None), "identity"),
        (_quota_publication(verified_at_utc=None), "together"),
        (_quota_publication(effects=_pub_effects()), "no stopped effects"),
        (_quota_publication(
            outcome="stopped", log_identity=None, verified_at_utc=None, effects=None), "effects record"),
        (_quota_publication(outcome="stopped", log_identity=None, verified_at_utc=None, effects=_record()),
         "payload that started"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(pre_effect=True, payload_started=False)),
         "pre_effect|payload"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(phase="post_link")), "post_replace"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(kind="route_relocated")), "route_io_error"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(surviving=[])), "final name"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(
            surviving=[dict(_PUB_FINAL, identity=[2049, 99])])), "final name"),
        (_quota_publication(outcome="stopped", effects=_pub_effects(kind="finalization_incomplete", cause=None)),
         "not a quota route kind"),
        (_quota_publication(log_identity=[-1, 12]), "nonnegative"),
        ("published", "object"),
        ({}, "missing"),
    ], ids=["outcome", "published-no-pair", "pairing", "published-with-effects", "stopped-no-effects",
            "stopped-no-payload", "stopped-pre-effect", "pair-at-post-link", "pair-route-kind",
            "no-final-name", "wrong-final-identity", "finishing-kind", "negative-identity",
            "not-an-object", "missing-key"])
    def test_contradictory_records_are_refused(self, record, match):
        with pytest.raises(ValueError, match=match):
            validate_quota_publication(record)


class TestLegacySourceMarker:
    def test_valid_markers_are_normalized(self):
        assert validate_legacy_source(
            {"schema_version": 2, "receipt_type": "BoundedPayloadPartial"},
            receipt_type="BoundedPayloadPartial",
        ) == {"schema_version": 2, "receipt_type": "BoundedPayloadPartial"}

    @pytest.mark.parametrize("value, match", [
        (None, "object"),
        ({"schema_version": 3, "receipt_type": "WorkerRefusal"}, "schema_version"),
        ({"schema_version": True, "receipt_type": "WorkerRefusal"}, "schema_version"),
        ({"schema_version": 1, "receipt_type": "BoundedPayloadPartial"}, "receipt_type"),
        ({"schema_version": 1, "receipt_type": "WorkerRefusal", "extra": 1}, "exactly"),
        ({"schema_version": 1}, "exactly"),
    ], ids=["none", "v3", "bool", "carrier-mismatch", "additive", "missing"])
    def test_malformed_markers_are_refused(self, value, match):
        with pytest.raises(ValueError, match=match):
            validate_legacy_source(value, receipt_type="WorkerRefusal")


# ── Module invariants ──────────────────────────────────────────────────────

class TestModuleInvariants:
    def test_version_pinned(self):
        assert WORKERS_CONTRACTS_VERSION == 3

    def test_refusal_reasons_journal_persistent(self):
        # DoD: string values are journal-persistent; pin the exact set so a
        # rename is a deliberate schema-bump decision, not an accident.
        assert sorted(r.value for r in WorkerRefusalReason) == [
            "evidence_route_refused",
            "generation_mismatch",
            "isolation_unproven",
            "lease_expired",
            "worker_replaced",
        ]

    def test_display_range_bounds(self):
        assert WORKER_DISPLAY_MIN >= 1
        assert WORKER_DISPLAY_MAX > WORKER_DISPLAY_MIN

    def test_no_heavy_imports(self):
        # Contract modules must stay stdlib-only so they are safe to import
        # anywhere (portal_contracts / vision contracts convention).
        import src.workers.contracts as mod

        source_path = mod.__file__
        assert source_path is not None
        text = open(source_path).read()
        for banned in ("import cv2", "import numpy", "import torch", "import dbus"):
            assert banned not in text, f"contract module imports {banned}"
