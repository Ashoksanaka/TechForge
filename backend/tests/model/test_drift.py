from pydantic import ValidationError
import pytest

from app.model.drift import DriftFinding, DriftStatus
from app.model.enums import Criticality


def test_drift_finding_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        DriftFinding(
            id="drift_if_protocol",
            entity_id="if",
            property_name="protocol",
            expected="HTTPS",
            observed="HTTP",
            architecture_evidence_id="e_arch",
            implementation_evidence_id="e_impl",
            confidence=0.4,
            reason="Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
            extra_field="no",
        )


def test_drift_finding_defaults_are_conservative() -> None:
    finding = DriftFinding(
        id="drift_if_protocol",
        entity_id="if",
        property_name="protocol",
        expected="HTTPS",
        observed="HTTP",
        architecture_evidence_id="e_arch",
        implementation_evidence_id="e_impl",
        confidence=0.4,
        reason="Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
    )
    assert finding.severity is Criticality.unknown
    assert finding.status is DriftStatus.candidate
    assert finding.reason
    assert finding.architecture_entity_id is None
    assert finding.implementation_entity_id is None
    assert finding.identity_binding_id is None
    assert finding.identity_binding_evidence_ids == []


def test_drift_finding_accepts_optional_binding_provenance() -> None:
    finding = DriftFinding(
        id="drift_if_encryption",
        entity_id="TLS__interface",
        property_name="encryption",
        expected="enabled",
        observed="disabled",
        architecture_evidence_id="e_arch",
        implementation_evidence_id="e_src",
        confidence=0.4,
        reason="Architecture evidence states encryption=enabled, while implementation/configuration evidence states encryption=disabled.",
        architecture_entity_id="TLS__interface",
        implementation_entity_id="src_tls",
        identity_binding_id="cfg_bind_TLS__interface_src_tls_interface",
        identity_binding_evidence_ids=["cfg_bind_ev_cfg_bind_TLS__interface_src_tls_interface"],
    )
    loaded = DriftFinding.model_validate(
        {
            "id": "drift_if_protocol",
            "entity_id": "if",
            "property_name": "protocol",
            "expected": "HTTPS",
            "observed": "HTTP",
            "architecture_evidence_id": "e_arch",
            "implementation_evidence_id": "e_impl",
            "confidence": 0.4,
            "reason": "Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
        }
    )
    assert loaded.identity_binding_id is None
    assert finding.identity_binding_id.startswith("cfg_bind_")
