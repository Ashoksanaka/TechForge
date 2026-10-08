from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.evaluation.ai_ground_truth import (
    SCHEMA_VERSION,
    AIThreatGroundTruthCatalog,
    REVIEWED_THREAT_CONCEPTS,
    TASK_1_66_ITEM_IDS,
    architecture_model,
    evidence_ids,
    items_for_scenario,
    load_ground_truth,
    reviewed_positives,
    validate_ground_truth_against_models,
)
from app.evaluation.dataset.expected import SCENARIOS


_FORBIDDEN = ("confirmed", "validated", "vulnerable")


def test_catalog_schema_and_version() -> None:
    with pytest.raises(ValidationError):
        AIThreatGroundTruthCatalog(items=[], extra_field="no")  # type: ignore[call-arg]
    catalog = load_ground_truth()
    assert catalog.schema_version == SCHEMA_VERSION
    assert catalog.schema_version == "ai_threat_ground_truth_v1"
    assert catalog.items
    assert len(catalog.items) == len(REVIEWED_THREAT_CONCEPTS)


def test_eight_scenarios_covered() -> None:
    covered = {item.scenario_id for item in REVIEWED_THREAT_CONCEPTS}
    assert covered == set(SCENARIOS)
    assert not validate_ground_truth_against_models()


def test_evidence_exists_and_tropic_separated() -> None:
    for item in REVIEWED_THREAT_CONCEPTS:
        model = architecture_model(item.scenario_id)
        known = evidence_ids(model)
        assert item.architecture_evidence_refs
        assert all(ref in known for ref in item.architecture_evidence_refs)
        assert all(not ref.startswith(("physical:", "software:", "fido:")) for ref in item.architecture_evidence_refs)
        for ref in item.knowledge_refs:
            assert ref.startswith(("physical:", "software:", "fido:"))
            assert ref not in item.architecture_evidence_refs


def test_claim_level_candidate_only() -> None:
    for item in REVIEWED_THREAT_CONCEPTS:
        assert item.claim_level == "candidate_threat"
        assert item.expected_status == "candidate"
        blob = " ".join([item.title, item.description, item.claim_level]).lower()
        for word in _FORBIDDEN:
            assert word not in blob


def test_unknown_has_no_positives() -> None:
    assert reviewed_positives("unknown_security_properties") == []
    cats = {item.review_category for item in items_for_scenario("unknown_security_properties")}
    assert cats == {"not_reviewed"}


def test_http_positive_is_exposure_not_exploit() -> None:
    positives = reviewed_positives("http_service")
    assert len(positives) == 1
    assert "exposure" in positives[0].title.lower()
    negatives = [item for item in items_for_scenario("http_service") if item.review_category == "reviewed_negative"]
    assert negatives


_TASK_1_66_DUMP_SHA256 = "a0abe7477c34b3bb28a29d2afc17a04310657c6e66c6078d6bcafe3df9de2c3c"


def test_task_1_66_items_unchanged() -> None:
    import hashlib
    import json

    by_id = {item.id: item for item in REVIEWED_THREAT_CONCEPTS}
    assert tuple(item.id for item in REVIEWED_THREAT_CONCEPTS[:19]) == TASK_1_66_ITEM_IDS
    dumps = {key: by_id[key].model_dump(mode="json") for key in TASK_1_66_ITEM_IDS}
    blob = json.dumps(dumps, sort_keys=True, separators=(",", ":"))
    assert hashlib.sha256(blob.encode()).hexdigest() == _TASK_1_66_DUMP_SHA256


def test_expanded_coverage_bounds() -> None:
    positives = [item for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "reviewed_positive"]
    negatives = [item for item in REVIEWED_THREAT_CONCEPTS if item.review_category == "reviewed_negative"]
    assert 20 <= len(positives) <= 30
    assert 1 <= len(negatives) <= 3
    ids = {item.id for item in REVIEWED_THREAT_CONCEPTS}
    assert {
        "gt_csg_jtag_mcu",
        "gt_csg_uart_mcu",
        "gt_csg_spi_sensor",
        "gt_csg_fw_update",
        "gt_csg_mqtt_spoof",
        "gt_fw_update_mgr",
        "gt_dbg_jtag_mcu",
        "gt_dbg_uart_mcu",
        "gt_periph_sensor",
        "gt_priv_eop_consider",
        "gt_https_automatically_safe",
        "gt_fw_verify_failure",
        "gt_csg_jtag_implies_fi",
    } <= ids
    blob = " ".join(item.title.lower() + " " + (item.attack_surface_category or "") for item in REVIEWED_THREAT_CONCEPTS)
    for token in ("jtag", "uart", "spi", "firmware", "mqtt", "http"):
        assert token in blob
    assert any("privilege" in item.title.lower() or "privileged" in item.title.lower() for item in positives)
    fi = [item for item in REVIEWED_THREAT_CONCEPTS if "fault injection" in item.title.lower() or "glitch" in item.title.lower()]
    assert fi
    assert all(item.review_category != "reviewed_positive" for item in fi)
