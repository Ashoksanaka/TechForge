from __future__ import annotations

from app.evaluation.identity_binding_drift_validation import _load_fixtures, _models, _run_case
from app.security.drift.source_alignment import align_and_compare
from app.security.drift.source_cases import case_models


def test_binding_driven_findings_carry_full_provenance() -> None:
    for case_id in ("A", "D"):
        payload = next(item for item in _load_fixtures() if item["case_id"] == case_id)
        architecture, implementation, bindings = _models(payload)
        _alignment, findings = align_and_compare(architecture, implementation, identity_bindings=bindings)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.architecture_entity_id == bindings[0].architecture_entity_id
        assert finding.implementation_entity_id == bindings[0].implementation_entity_id
        assert finding.identity_binding_id == bindings[0].id
        assert finding.identity_binding_evidence_ids == bindings[0].evidence
        assert finding.architecture_evidence_id == "e_arch"
        assert finding.implementation_evidence_id == "e_src"
        assert finding.confidence <= 0.5
        assert finding.identity_binding_id != str(finding.confidence)


def test_l1_l2_drift_does_not_invent_binding_id() -> None:
    architecture, implementation = case_models("B")
    alignment, findings = align_and_compare(architecture, implementation)
    assert findings
    finding = findings[0]
    assert finding.identity_binding_id is None
    assert finding.identity_binding_evidence_ids == []
    assert finding.architecture_entity_id
    assert finding.implementation_entity_id
    pair = next(item for item in alignment.matches if item.architecture_entity_id == finding.architecture_entity_id)
    assert finding.implementation_entity_id == pair.implementation_entity_id
    assert finding.architecture_evidence_id == "e_arch"
    assert finding.implementation_evidence_id == "e_src"


def test_suppressed_cases_have_no_findings() -> None:
    for case_id in ("B", "C", "E", "F", "G", "U1", "U2"):
        payload = next(item for item in _load_fixtures() if item["case_id"] == case_id)
        row, traces, _counts = _run_case(payload)
        assert row.actual_findings == 0
        assert traces == []


def test_compare_drift_without_alignment_leaves_optional_fields_empty() -> None:
    from app.security.drift.compare import compare_drift
    from app.security.drift.source_cases import case_models as models

    intended, observed = models("B")
    observed = observed.model_copy(
        update={"interfaces": [observed.interfaces[0].model_copy(update={"id": intended.interfaces[0].id})]}
    )
    findings = compare_drift(intended, observed)
    assert findings
    assert findings[0].identity_binding_id is None
    assert findings[0].architecture_entity_id is None
    assert findings[0].implementation_entity_id is None
