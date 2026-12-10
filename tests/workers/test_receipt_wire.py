"""Consumer-visible worker wire boundaries and preservation of execution evidence."""
import copy
import json

import pytest

from src.workers.contracts import (
    PUBLICATION_UNRECORDED,
    BoundedPayloadPartial,
    InvalidWorkerReceipt,
    UnsupportedWorkerReceiptVersion,
    WorkerRefusal,
)
from src.workers.receipt_compat import (
    load_legacy_worker_receipt,
    migrate_worker_receipt_v1,
    migrate_worker_receipt_v2,
)
from src.workers.receipt_io import load_worker_receipt, load_worker_receipt_json
from src.workers.runtime import EnvelopeReceipt, ReapReceipt
from src.workers.supervisor import BoundedPayloadResult, QuotaReceipt
from tests.workers.test_contracts import _published, _pub_effects, _record


def receipts():
    return [
        WorkerRefusal('lease_expired', 'slot-1', 'expired', 'ab'*16, 2, None, []),
        BoundedPayloadPartial(**_published()),
        BoundedPayloadResult(3, 17, '/e/run.log', False, 'failed\n', (2049, 12), '2026-10-25T12:00:00Z'),
        QuotaReceipt('wall_time', 'slot-1', 4, 8,
                     ReapReceipt(':99', surviving_pids=[123], errors=['close EIO'],
                                 identity={'release': {'uncertain': True}}), 3, 'cleanup incomplete',
                     publication=None),
        EnvelopeReceipt('xvfb-dbus', ':99', 1.5, True, identity={'owner': [2049, 12]}),
        ReapReceipt(':99', True, True, [123], True, ['close EIO'], {'uncertain': True}),
    ]


@pytest.fixture(params=range(6), ids=['refusal', 'partial', 'result', 'quota', 'envelope', 'reap'])
def receipt(request):
    return receipts()[request.param]


def test_all_carriers_round_trip_evidence_through_json(receipt):
    wire = json.loads(json.dumps(receipt.to_dict()))
    assert wire["schema_version"] == 3
    loaded = load_worker_receipt(wire)
    assert type(loaded) is type(receipt)
    assert loaded == receipt
    assert loaded.to_dict() == wire


@pytest.mark.parametrize('version', [None, 0, 1, 2, 4, 99, -1, True, False, 3.0, '3', 'v3', [], {}])
def test_versions_cannot_be_inferred_coerced_or_ignored(receipt, version):
    wire = receipt.to_dict()
    wire['schema_version'] = version
    for reader in (type(receipt).from_dict, load_worker_receipt):
        with pytest.raises(UnsupportedWorkerReceiptVersion):
            reader(wire)


def test_missing_version_is_not_legacy_by_default(receipt):
    wire = receipt.to_dict()
    del wire['schema_version']
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        type(receipt).from_dict(wire)


@pytest.mark.parametrize('carrier', [None, 'UnknownReceipt', '', [], 3])
def test_unknown_carrier_is_not_guessed(receipt, carrier):
    wire = receipt.to_dict()
    wire['receipt_type'] = carrier
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt(wire)
    with pytest.raises(InvalidWorkerReceipt):
        type(receipt).from_dict(wire)


def test_a_known_carrier_cannot_be_loaded_as_a_different_carrier():
    with pytest.raises(InvalidWorkerReceipt):
        WorkerRefusal.from_dict(receipts()[1].to_dict())


def test_writers_refuse_old_and_future_versions(receipt):
    for version in (1, 2):
        with pytest.warns(DeprecationWarning), pytest.raises(UnsupportedWorkerReceiptVersion):
            receipt.to_dict(schema_version=version)
    for version in (4, [], {}, set()):
        with pytest.raises(UnsupportedWorkerReceiptVersion):
            receipt.to_dict(schema_version=version)


def test_unrelated_additive_evidence_survives_without_interpretation(receipt):
    wire = receipt.to_dict()
    wire['trace'] = {'owner': 'runtime', 'nested': [1, {'retained': True}]}
    original = copy.deepcopy(wire)
    loaded = load_worker_receipt(wire)
    wire['trace']['owner'] = 'changed'
    assert loaded.to_dict() == original
    assert type(loaded) is type(receipt)  # extensions never promote a partial or refusal


def test_nested_effect_and_uncertainty_extensions_are_lossless():
    wire = receipts()[1].to_dict()
    wire['effects']['auxiliary'] = {'completed': False}
    wire['effects']['surviving'][0]['owner'] = {'verified': False}
    wire['effects']['errno']['operation'] = 'write'
    wire['effects']['uncertain'] = [{
        'cause': 'cleanup_failed', 'subject': '/e/run.log',
        'errno': {'name': 'EIO', 'number': 5, 'step': 'close'},
        'ordered': [1, 2],
    }]
    assert load_worker_receipt(wire).to_dict() == wire


@pytest.mark.parametrize('value', [float('nan'), float('inf'), object(), {1: 'key'}])
def test_unserializable_extensions_are_refused_not_dropped(receipt, value):
    wire = receipt.to_dict()
    wire['trace'] = value
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt(wire)


@pytest.mark.parametrize('index,mutate', [
    (0, lambda r: setattr(r, 'reason', 'evidence_route_refused')),
    (1, lambda r: r.effects['surviving'].clear()),
    (2, lambda r: setattr(r, 'verified_at_utc', 'not-a-time')),
    (3, lambda r: r.reap_receipt.errors.append(7)),
    (4, lambda r: setattr(r, 'ready', 'yes')),
    (5, lambda r: setattr(r, 'surviving_pids', [True])),
])
def test_post_construction_mutation_is_revalidated(index, mutate):
    receipt = receipts()[index]
    mutate(receipt)
    with pytest.raises(ValueError):
        receipt.to_dict()


def test_quota_preserves_cleanup_failure_and_checks_summary():
    wire = receipts()[3].to_dict()
    assert wire['reap_clean'] is False
    assert wire['reap_receipt']['errors'] == ['close EIO']
    assert wire['reap_receipt']['surviving_pids'] == [123]
    assert wire['reap_receipt']['identity'] == {'release': {'uncertain': True}}
    wire['reap_clean'] = True
    with pytest.raises(InvalidWorkerReceipt):
        QuotaReceipt.from_dict(wire)


def test_nested_reap_requires_its_own_version():
    wire = receipts()[3].to_dict()
    del wire['reap_receipt']['schema_version']
    with pytest.raises(ValueError):
        load_worker_receipt(wire)


def test_serialized_snapshots_do_not_alias_mutable_evidence():
    receipt = receipts()[1]
    wire = receipt.to_dict()
    wire['effects'].get('surviving', []).clear()
    assert receipt.to_dict()['effects']['surviving'] == _published()['effects']['surviving']


def test_json_loading_preserves_the_publication_and_nonzero_exit(receipt):
    encoded = json.dumps(receipt.to_dict()).encode()
    assert load_worker_receipt_json(encoded).to_dict() == receipt.to_dict()


@pytest.mark.parametrize("text", [
    '{"schema_version":99,"schema_version":3,"receipt_type":"WorkerRefusal","reason":"lease_expired","slot_id":"s"}',
    '{"schema_version":3,"receipt_type":"WorkerRefusal","reason":"lease_expired","slot_id":"s","trace":{"a":1,"a":0}}',
    '{"schema_version":3,"receipt_type":"WorkerRefusal","reason":"lease_expired","slot_id":"s","extra":NaN}',
    '{"schema_version":3,"receipt_type":"WorkerRefusal","reason":"lease_expired","slot_id":"s","extra":Infinity}',
    'null', '[]', '{', b'\xff',
])
def test_json_loading_refuses_lossy_or_malformed_input(text):
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt_json(text)


def test_reap_clean_summary_cannot_override_cleanup_errors():
    wire = receipts()[5].to_dict()
    wire["clean"] = True
    with pytest.raises(InvalidWorkerReceipt):
        ReapReceipt.from_dict(wire)


@pytest.mark.parametrize("field", ["errors", "surviving_pids", "leftover_socket", "clean"])
def test_missing_reap_evidence_cannot_default_to_clean(field):
    wire = receipts()[5].to_dict()
    del wire[field]
    with pytest.raises(InvalidWorkerReceipt):
        ReapReceipt.from_dict(wire)


# ── Historical evidence: explicit v1/v2 import, never implicit ─────────────

def _v2_partial(**over) -> dict:
    wire = {
        "schema_version": 2, "receipt_type": "BoundedPayloadPartial",
        "slot_id": "slot-1", "lease_id": "ab" * 16, "generation": 2,
        "log_path": "/ev/run.log", "effects": _pub_effects(), "detail": "",
        "log_identity": [2049, 12], "verified_at_utc": "2026-10-24T12:00:00Z",
    }
    wire.update(over)
    return wire


def _v2_reap(**over) -> dict:
    wire = {
        "schema_version": 2, "receipt_type": "ReapReceipt", "display": ":99",
        "xvfb_killed": True, "bus_killed": True, "surviving_pids": [], "leftover_socket": False,
        "errors": [], "identity": {}, "clean": True,
    }
    wire.update(over)
    return wire


def _v2_quota(**over) -> dict:
    wire = {
        "schema_version": 2, "receipt_type": "QuotaReceipt", "kind": "output_size",
        "slot_id": "slot-1", "limit": 4, "observed": 8, "reap_receipt": _v2_reap(),
        "reap_clean": True, "generation_after": 1, "detail": "",
    }
    wire.update(over)
    return wire


def _v2_refusal(**over) -> dict:
    wire = {
        "schema_version": 2, "receipt_type": "WorkerRefusal", "reason": "evidence_route_refused",
        "slot_id": "slot-1", "detail": "", "lease_id": "ab" * 16, "generation": 1,
        "effects": _record(),
    }
    wire.update(over)
    return wire


def test_v2_partial_keeps_an_unknown_finishing_channel_unrecorded():
    wire = _v2_partial()
    migrated = migrate_worker_receipt_v2(wire, receipt_type="BoundedPayloadPartial", source_version=2)
    assert migrated["schema_version"] == 3
    assert migrated["legacy_source"] == {"schema_version": 2, "receipt_type": "BoundedPayloadPartial"}
    assert migrated["finalization"] is None
    assert "completed" not in migrated
    loaded = load_legacy_worker_receipt(wire, receipt_type="BoundedPayloadPartial", source_version=2)
    assert isinstance(loaded, BoundedPayloadPartial)
    assert loaded.finalization is None and loaded.completed is None
    assert loaded.log_identity == [2049, 12]
    assert load_worker_receipt_json(json.dumps(loaded.to_dict())).to_dict() == loaded.to_dict()


def test_v2_partial_without_a_pair_stays_unpublished():
    wire = _v2_partial()
    del wire["log_identity"], wire["verified_at_utc"]
    loaded = load_legacy_worker_receipt(wire, receipt_type="BoundedPayloadPartial", source_version=2)
    assert loaded.log_identity is None and loaded.completed is None
    assert "completed" not in loaded.to_dict()


def test_v2_route_refusal_keeps_its_effects_and_records_nothing_finishing():
    wire = _v2_refusal()
    loaded = load_legacy_worker_receipt(wire, receipt_type="WorkerRefusal", source_version=2)
    assert loaded.reason == "evidence_route_refused"
    assert loaded.effects == _record()
    assert loaded.finalization is None
    assert loaded.to_dict()["legacy_source"] == {"schema_version": 2, "receipt_type": "WorkerRefusal"}


def test_v2_refusal_with_a_route_effect_cannot_be_laundered():
    wire = _v2_refusal(effects=_record(pre_effect=False, payload_started=True))
    with pytest.raises(ValueError, match="pre-effect"):
        load_legacy_worker_receipt(wire, receipt_type="WorkerRefusal", source_version=2)


def test_v2_quota_carries_no_publication_channel():
    wire = _v2_quota()
    original = copy.deepcopy(wire)
    migrated = migrate_worker_receipt_v2(wire, receipt_type="QuotaReceipt", source_version=2)
    assert wire == original  # migration re-encodes a copy; the stored record is untouched
    assert migrated["schema_version"] == 3
    assert "publication" not in migrated
    assert migrated["legacy_source"] == {"schema_version": 2, "receipt_type": "QuotaReceipt"}
    assert migrated["reap_receipt"]["schema_version"] == 3
    loaded = load_legacy_worker_receipt(wire, receipt_type="QuotaReceipt", source_version=2)
    assert isinstance(loaded, QuotaReceipt)
    assert loaded.publication is PUBLICATION_UNRECORDED
    serialized = loaded.to_dict()
    assert "publication" not in serialized
    assert serialized["legacy_source"] == {"schema_version": 2, "receipt_type": "QuotaReceipt"}
    assert load_worker_receipt(serialized) == loaded


def test_v2_quota_requires_its_stamped_nested_reap():
    wire = _v2_quota()
    del wire["reap_receipt"]["schema_version"]
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        load_legacy_worker_receipt(wire, receipt_type="QuotaReceipt", source_version=2)
    wire = _v2_quota()
    wire["reap_receipt"]["schema_version"] = 1
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        load_legacy_worker_receipt(wire, receipt_type="QuotaReceipt", source_version=2)
    wire = _v2_quota()
    del wire["reap_receipt"]["receipt_type"]
    with pytest.raises(InvalidWorkerReceipt, match="ReapReceipt"):
        load_legacy_worker_receipt(wire, receipt_type="QuotaReceipt", source_version=2)


def test_a_v2_record_cannot_masquerade_as_its_own_migration():
    with pytest.raises(InvalidWorkerReceipt, match="original v1"):
        load_legacy_worker_receipt(
            _v2_refusal(legacy_source={"schema_version": 2, "receipt_type": "WorkerRefusal"}),
            receipt_type="WorkerRefusal", source_version=2,
        )


def test_an_already_migrated_v1_record_keeps_its_original_provenance():
    wire = _v2_refusal(
        reason="lease_expired", effects=None,
        legacy_source={"schema_version": 1, "receipt_type": "WorkerRefusal"},
    )
    loaded = load_legacy_worker_receipt(wire, receipt_type="WorkerRefusal", source_version=2)
    assert loaded.finalization is None
    assert loaded.to_dict()["legacy_source"] == {"schema_version": 1, "receipt_type": "WorkerRefusal"}


def test_a_v1_provenance_record_must_also_satisfy_v1_rules():
    marker = {"schema_version": 1, "receipt_type": "WorkerRefusal"}
    with pytest.raises(InvalidWorkerReceipt, match="v1 refusal reason"):
        load_legacy_worker_receipt(
            _v2_refusal(reason="evidence_route_refused", effects=None, legacy_source=marker),
            receipt_type="WorkerRefusal", source_version=2,
        )
    with pytest.raises(InvalidWorkerReceipt, match="v1 refusal cannot assert"):
        load_legacy_worker_receipt(
            _v2_refusal(reason="lease_expired", effects=_record(), legacy_source=marker),
            receipt_type="WorkerRefusal", source_version=2,
        )
    with pytest.raises(InvalidWorkerReceipt, match="no v1 worker carrier"):
        load_legacy_worker_receipt(
            _v2_partial(legacy_source={"schema_version": 1, "receipt_type": "BoundedPayloadPartial"}),
            receipt_type="BoundedPayloadPartial", source_version=2,
        )
    with pytest.raises(InvalidWorkerReceipt, match="lossy"):
        load_legacy_worker_receipt(
            _v2_quota(legacy_source={"schema_version": 1, "receipt_type": "QuotaReceipt"}),
            receipt_type="QuotaReceipt", source_version=2,
        )


@pytest.mark.parametrize("key", ["finalization", "completed", "publication"])
def test_a_v2_record_cannot_carry_a_version_3_field(key):
    wire = _v2_quota(**{key: None})
    with pytest.raises(InvalidWorkerReceipt, match="version 3 field"):
        load_legacy_worker_receipt(wire, receipt_type="QuotaReceipt", source_version=2)


def test_v2_provenance_must_match_the_record():
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        load_legacy_worker_receipt(_v2_refusal(schema_version=1), receipt_type="WorkerRefusal", source_version=2)
    with pytest.raises(InvalidWorkerReceipt):
        load_legacy_worker_receipt(
            _v2_refusal(receipt_type="ReapReceipt"), receipt_type="WorkerRefusal", source_version=2,
        )
    with pytest.raises(InvalidWorkerReceipt, match="legacy_source"):
        load_legacy_worker_receipt(
            _v2_refusal(legacy_source={"schema_version": 2, "receipt_type": "ReapReceipt"}),
            receipt_type="WorkerRefusal", source_version=2,
        )


def test_native_provenance_is_validated_on_every_carrier():
    envelope = receipts()[4].to_dict()
    for marker in (
        {"schema_version": 3, "receipt_type": "EnvelopeReceipt"},
        {"schema_version": 1, "receipt_type": "ReapReceipt"},
        {"schema_version": 1, "receipt_type": "EnvelopeReceipt", "extra": True},
    ):
        with pytest.raises(InvalidWorkerReceipt):
            EnvelopeReceipt.from_dict(dict(envelope, legacy_source=marker))


def test_a_v3_record_with_a_v1_marker_must_satisfy_v1_rules():
    refusal = WorkerRefusal(
        reason="evidence_route_refused", slot_id="slot-1", effects=_record(), finalization=[],
    ).to_dict()
    refusal["finalization"] = None
    refusal["legacy_source"] = {"schema_version": 1, "receipt_type": "WorkerRefusal"}
    with pytest.raises(InvalidWorkerReceipt, match="v1 refusal"):
        WorkerRefusal.from_dict(refusal)
    refusal["reason"] = "lease_expired"
    refusal["effects"] = None
    loaded = WorkerRefusal.from_dict(refusal)
    assert loaded.finalization is None
    result = receipts()[2].to_dict()
    result["legacy_source"] = {"schema_version": 1, "receipt_type": "BoundedPayloadResult"}
    with pytest.raises(InvalidWorkerReceipt, match="publication pair"):
        BoundedPayloadResult.from_dict(result)
    del result["log_identity"], result["verified_at_utc"]
    assert BoundedPayloadResult.from_dict(result).log_identity is None
    partial = BoundedPayloadPartial(**_published()).to_dict()
    partial["legacy_source"] = {"schema_version": 1, "receipt_type": "BoundedPayloadPartial"}
    with pytest.raises(InvalidWorkerReceipt, match="no v1 worker carrier"):
        BoundedPayloadPartial.from_dict(partial)


def test_a_v1_record_cannot_assert_v2_or_v3_evidence():
    with pytest.raises(InvalidWorkerReceipt, match="v1 refusal"):
        load_legacy_worker_receipt(
            {"reason": "lease_expired", "slot_id": "s", "effects": _record()},
            receipt_type="WorkerRefusal", source_version=1,
        )
    with pytest.raises(InvalidWorkerReceipt, match="version 3 field"):
        load_legacy_worker_receipt(
            {"reason": "lease_expired", "slot_id": "s", "finalization": None},
            receipt_type="WorkerRefusal", source_version=1,
        )


def test_legacy_quota_cannot_manufacture_clean_reap_proof():
    wire = {'kind': 'output_size', 'slot_id': 's', 'limit': 4, 'observed': 8,
            'generation_after': 1, 'reap_clean': True, 'detail': ''}
    with pytest.raises(InvalidWorkerReceipt, match='lossy'):
        load_legacy_worker_receipt(wire, receipt_type='QuotaReceipt', source_version=1)


def test_unstamped_draft_v2_is_not_a_supported_legacy_target():
    wire = receipts()[1].to_dict()
    del wire['schema_version']
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        load_legacy_worker_receipt(wire, receipt_type='BoundedPayloadPartial', source_version=2)


def test_v1_entry_point_refuses_other_versions():
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        migrate_worker_receipt_v1(_v2_refusal(), receipt_type="WorkerRefusal", source_version=2)
    with pytest.raises(UnsupportedWorkerReceiptVersion):
        migrate_worker_receipt_v2(_v2_refusal(), receipt_type="WorkerRefusal", source_version=1)


def test_incomplete_legacy_reap_cannot_default_to_clean():
    with pytest.raises(InvalidWorkerReceipt, match="omits cleanup evidence"):
        load_legacy_worker_receipt(
            {"display": ":99", "xvfb_killed": True, "clean": True},
            receipt_type="ReapReceipt", source_version=1,
        )


def test_complete_legacy_reap_keeps_failure_without_inventing_identity():
    wire = dict(display=":99", xvfb_killed=True, bus_killed=True, surviving_pids=[],
                leftover_socket=False, errors=["EIO"])
    loaded = load_legacy_worker_receipt(wire, receipt_type="ReapReceipt", source_version=1)
    assert not loaded.clean and loaded.errors == ["EIO"] and loaded.identity == {}


def test_legacy_result_does_not_gain_publication_proof():
    wire = dict(returncode=3, output_bytes=17, log_path="/e/old.log", timed_out=False, tail="failed")
    loaded = load_legacy_worker_receipt(wire, receipt_type="BoundedPayloadResult", source_version=1)
    assert loaded.returncode == 3
    assert loaded.log_identity is None and loaded.verified_at_utc is None


def test_native_quota_must_say_whether_a_log_was_opened():
    wire = receipts()[3].to_dict()
    assert wire["publication"] is None and wire["kind"] == "wall_time"
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt(dict(wire, kind="output_size"))
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt(dict(wire, legacy_source={"schema_version": 2, "receipt_type": "QuotaReceipt"}))
    del wire["publication"]
    with pytest.raises(InvalidWorkerReceipt):
        load_worker_receipt(wire)
