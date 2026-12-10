"""Receipts recorded from real runs under worker contracts 1 and 2 are read
only through the explicit legacy import, and migrate without losing or
inventing evidence. The fixtures carry their own provenance."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.workers.contracts import (
    PUBLICATION_UNRECORDED,
    SUPPORTED_WORKERS_CONTRACTS_VERSIONS,
    UnsupportedWorkerReceiptVersion,
)
from src.workers.receipt_compat import (
    load_legacy_worker_receipt,
    migrate_worker_receipt_v1,
)
from src.workers.receipt_io import load_worker_receipt

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestRecordedRefusalV1:
    """A live gate refusal written under contract 1."""

    @pytest.fixture
    def worker_v1(self):
        return json.loads((FIXTURES / "worker_refusal_v1.json").read_text())

    def test_old_refusal_loads_only_through_explicit_compatibility(self, worker_v1):
        assert 1 in SUPPORTED_WORKERS_CONTRACTS_VERSIONS
        old = worker_v1["receipt"]
        with pytest.raises(UnsupportedWorkerReceiptVersion):
            load_worker_receipt(old)
        loaded = load_legacy_worker_receipt(old, receipt_type="WorkerRefusal", source_version=1)
        assert loaded.reason == old["reason"]
        assert loaded.detail == old["detail"]
        assert loaded.generation == old["generation"]
        assert loaded.effects is None

    def test_migration_produces_valid_current_evidence_without_erasing_old_fields(self, worker_v1):
        old = worker_v1["receipt"]
        new = migrate_worker_receipt_v1(old, receipt_type="WorkerRefusal", source_version=1)
        assert new["schema_version"] == 3
        assert new["finalization"] is None
        assert new["legacy_source"] == {"schema_version": 1, "receipt_type": "WorkerRefusal"}
        assert {key: new[key] for key in old} == old
        assert load_worker_receipt(new).to_dict() == new

    def test_new_writer_refuses_old_version(self, worker_v1):
        loaded = load_legacy_worker_receipt(
            worker_v1["receipt"], receipt_type="WorkerRefusal", source_version=1,
        )
        with pytest.warns(DeprecationWarning), pytest.raises(UnsupportedWorkerReceiptVersion):
            loaded.to_dict(schema_version=1)

    @pytest.mark.parametrize("version", [0, 2, 3, 99, None, True, "1", 1.0])
    def test_guarded_v1_reader_refuses_unknown_or_malformed_embedded_version(self, worker_v1, version):
        with pytest.raises(UnsupportedWorkerReceiptVersion):
            load_legacy_worker_receipt(
                dict(worker_v1["receipt"], schema_version=version),
                receipt_type="WorkerRefusal", source_version=1,
            )


class TestRecordedQuotaV2:
    """An observed quota stop survives the version boundary, without inventing a publication."""

    @pytest.fixture
    def quota_v2(self):
        return json.loads((FIXTURES / "worker_quota_v2.json").read_text())["receipt"]

    def test_explicit_nested_migration_preserves_reap_but_not_inferred_publication(self, quota_v2):
        with pytest.raises(UnsupportedWorkerReceiptVersion):
            load_worker_receipt(quota_v2)
        loaded = load_legacy_worker_receipt(quota_v2, receipt_type="QuotaReceipt", source_version=2)
        current = loaded.to_dict()
        assert loaded.publication is PUBLICATION_UNRECORDED
        assert "publication" not in current  # not the native 'no capped log opened' null
        assert current["legacy_source"] == {"schema_version": 2, "receipt_type": "QuotaReceipt"}
        assert current["detail"] == quota_v2["detail"]
        assert current["reap_receipt"]["schema_version"] == current["schema_version"] == 3
        for key, value in quota_v2["reap_receipt"].items():
            if key != "schema_version":
                assert current["reap_receipt"][key] == value
        assert load_worker_receipt(current).to_dict() == current
        with pytest.warns(DeprecationWarning), pytest.raises(UnsupportedWorkerReceiptVersion):
            loaded.to_dict(schema_version=2)
