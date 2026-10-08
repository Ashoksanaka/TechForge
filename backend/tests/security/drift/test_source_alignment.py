from __future__ import annotations

from app.model.enums import InterfaceType
from app.security.drift.compare import compare_drift
from app.security.drift.source_alignment import align_and_compare, align_canonical_models
from app.security.drift.source_cases import architecture_evidence, case_models, interface, model, source_evidence


def test_case_a_matching_https_has_no_drift() -> None:
    alignment, findings = align_and_compare(*case_models("A"))
    assert findings == []
    assert alignment.matches
    assert alignment.matches[0].alignment_method.value == "protocol_type"


def test_case_b_https_vs_http_is_protocol_drift() -> None:
    alignment, findings = align_and_compare(*case_models("B"))
    assert [item.property_name for item in findings] == ["protocol"]
    assert findings[0].expected == "HTTPS"
    assert findings[0].observed == "HTTP"
    assert findings[0].architecture_evidence_id == "e_arch"
    assert findings[0].implementation_evidence_id == "e_src"
    assert findings[0].confidence <= 0.5
    assert alignment.matches[0].alignment_method.value == "normalized_name"


def test_case_c_enabled_vs_unknown_encryption_is_not_drift() -> None:
    _, findings = align_and_compare(*case_models("C"))
    assert findings == []


def test_case_d_enabled_vs_disabled_encryption_is_drift() -> None:
    _, findings = align_and_compare(*case_models("D"))
    assert [item.property_name for item in findings] == ["encryption"]
    assert findings[0].expected == "enabled"
    assert findings[0].observed == "disabled"


def test_case_e_auth_unknown_is_not_drift() -> None:
    _, findings = align_and_compare(*case_models("E"))
    assert findings == []


def test_case_f_auth_disabled_is_drift() -> None:
    _, findings = align_and_compare(*case_models("F"))
    assert [item.property_name for item in findings] == ["authentication"]


def test_case_g_unmatched_architecture_is_not_drift() -> None:
    alignment, findings = align_and_compare(*case_models("G"))
    assert findings == []
    assert len(alignment.unmatched_architecture) == 1
    assert alignment.unmatched_architecture[0].architecture_entity_id == "arch_jtag"
    assert alignment.unmatched_architecture[0].alignment_method.value == "unmatched"


def test_case_h_unmatched_source_is_not_drift() -> None:
    alignment, findings = align_and_compare(*case_models("H"))
    assert findings == []
    assert len(alignment.unmatched_implementation) == 1
    assert alignment.unmatched_implementation[0].implementation_entity_id == "src_uart"


def test_exact_id_compare_drift_unchanged_for_same_ids() -> None:
    intended, observed = case_models("B")
    observed = observed.model_copy(
        update={"interfaces": [observed.interfaces[0].model_copy(update={"id": intended.interfaces[0].id})]}
    )
    findings = compare_drift(intended, observed)
    assert [item.property_name for item in findings] == ["protocol"]


def test_negative_same_protocol_unknown_properties() -> None:
    for protocol, itype in (
        ("JTAG", InterfaceType.physical),
        ("UART", InterfaceType.physical),
        ("SPI", InterfaceType.peripheral),
        ("I2C", InterfaceType.peripheral),
    ):
        intended = model(
            system_id="arch",
            evidence=[architecture_evidence()],
            interfaces=[
                interface(
                    interface_id=f"arch_{protocol.lower()}",
                    name=protocol,
                    protocol=protocol,
                    evidence="e_arch",
                    interface_type=itype,
                )
            ],
        )
        observed = model(
            system_id="src",
            evidence=[source_evidence()],
            interfaces=[
                interface(
                    interface_id=f"src_{protocol.lower()}",
                    name=protocol,
                    protocol=protocol,
                    evidence="e_src",
                    interface_type=itype,
                )
            ],
        )
        _, findings = align_and_compare(intended, observed)
        assert findings == []


def test_spi_does_not_become_dma_or_fault_injection() -> None:
    intended = model(
        system_id="arch",
        evidence=[architecture_evidence()],
        interfaces=[
            interface(
                interface_id="arch_spi",
                name="SPI",
                protocol="SPI",
                evidence="e_arch",
                interface_type=InterfaceType.peripheral,
            )
        ],
    )
    observed = model(
        system_id="src",
        evidence=[source_evidence()],
        interfaces=[
            interface(
                interface_id="src_dma",
                name="DMA",
                protocol="DMA",
                evidence="e_src",
                interface_type=InterfaceType.memory,
            )
        ],
    )
    alignment, findings = align_and_compare(intended, observed)
    assert findings == []
    assert alignment.matches == []
    blob = alignment.model_dump_json().lower()
    assert "fault injection" not in blob
    assert "secure boot" not in blob


def test_repeatable_alignment_ids() -> None:
    first = align_canonical_models(*case_models("B"))
    second = align_canonical_models(*case_models("B"))
    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    _, left = align_and_compare(*case_models("B"))
    _, right = align_and_compare(*case_models("B"))
    assert [item.model_dump(mode="json") for item in left] == [item.model_dump(mode="json") for item in right]


def test_https_unknown_encryption_does_not_use_source_lexical_confidence_as_proof() -> None:
    _, findings = align_and_compare(*case_models("C"))
    assert findings == []
    _, contradicted = align_and_compare(*case_models("D"))
    assert contradicted[0].confidence <= 0.5
    assert contradicted[0].status.value == "candidate"
