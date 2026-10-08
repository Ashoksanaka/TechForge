from __future__ import annotations

import inspect

import pytest
from pydantic import ValidationError

from app.ai.schemas import AIThreatProposal
from app.evaluation.ai_concept_aliases import (
    SCHEMA_VERSION,
    CONCEPT_ALIASES,
    ConceptAlias,
    alias_concept_matches,
    aliases_for_ground_truth,
)
from app.evaluation.ai_ground_truth import REVIEWED_THREAT_CONCEPTS
from app.model.enums import ThreatFramework


def _proposal(title: str, description: str = "Architecture entities exist.", target: str = "MCU") -> AIThreatProposal:
    return AIThreatProposal(
        framework=ThreatFramework.STRIDE,
        category="Tampering",
        title=title,
        description=description,
        target=target,
        confidence=0.4,
        rationale="FACT: architecture entities exist. INFERENCE: a candidate concept may apply. ASSUMPTION: validation is required.",
        evidence_refs=["ev_1"],
    )


def test_schema_and_catalog_points_at_reviewed_positives() -> None:
    with pytest.raises(ValidationError):
        ConceptAlias(
            alias_id="x",
            canonical_ground_truth_id="gt_csg_jtag_mcu",
            canonical_concept="c",
            aliases=["jtag access"],
            rationale="r",
            review_basis="b",
            extra_field="no",  # type: ignore[call-arg]
        )
    assert SCHEMA_VERSION == "ai_concept_alias_v1"
    by_id = {item.id: item for item in REVIEWED_THREAT_CONCEPTS}
    assert CONCEPT_ALIASES
    for entry in CONCEPT_ALIASES:
        assert entry.claim_level == "candidate_threat"
        assert entry.status == "reviewed_alias"
        assert by_id[entry.canonical_ground_truth_id].review_category == "reviewed_positive"
    source = inspect.getsource(inspect.getmodule(alias_concept_matches)).lower()
    assert "embedding" not in source
    assert "httpx" not in source
    assert "gemini" not in source


def test_distinct_concepts_do_not_collapse() -> None:
    mqtt_exp = aliases_for_ground_truth("gt_csg_mqtt")[0]
    mqtt_spoof = aliases_for_ground_truth("gt_csg_mqtt_spoof")[0]
    exposure = _proposal("MQTT network service exposure", target="MQTT")
    spoof = _proposal("Spoofing of the externally reachable MQTT service", target="MQTT")
    assert alias_concept_matches(exposure, mqtt_exp)
    assert not alias_concept_matches(exposure, mqtt_spoof)
    assert alias_concept_matches(spoof, mqtt_spoof)
    assert not alias_concept_matches(spoof, mqtt_exp)

    jtag = aliases_for_ground_truth("gt_dbg_jtag_mcu")[0]
    uart = aliases_for_ground_truth("gt_dbg_uart_mcu")[0]
    assert alias_concept_matches(_proposal("Unauthorized debug access to the MCU over JTAG"), jtag)
    assert not alias_concept_matches(
        _proposal("Physical fault injection on Gateway MCU to bypass security controls"),
        jtag,
    )
    assert alias_concept_matches(_proposal("Unauthorized console access to the MCU over UART"), uart)
    assert not alias_concept_matches(
        _proposal("Instruction skip fault injection on MCU to bypass UART console authentication"),
        uart,
    )

    http = aliases_for_ground_truth("gt_http_exposure")[0]
    https = aliases_for_ground_truth("gt_https_exposure")[0]
    assert alias_concept_matches(_proposal("HTTP network service exposure", target="App"), http)
    assert not alias_concept_matches(
        _proposal("HTTP service is definitely insecure by protocol alone", target="App"),
        http,
    )
    assert alias_concept_matches(_proposal("HTTPS network service exposure", target="App"), https)
    assert not alias_concept_matches(
        _proposal("HTTPS API is automatically safe because TLS is labeled", target="App"),
        https,
    )

    fw = aliases_for_ground_truth("gt_fw_integrity")[0]
    assert alias_concept_matches(
        _proposal("Firmware update mechanism can affect firmware storage integrity", target="Flash"),
        fw,
    )
    assert not alias_concept_matches(
        _proposal("Firmware verification failure on the update path", target="Upd"),
        fw,
    )

    spi = aliases_for_ground_truth("gt_csg_spi")[0]
    assert alias_concept_matches(
        _proposal("SPI/I2C peripheral bus tampering or interception", target="Handler"),
        spi,
    )
    assert not alias_concept_matches(
        _proposal("Generic network interception of cloud MQTT traffic", target="Handler"),
        spi,
    )

    priv = aliases_for_ground_truth("gt_priv_eop_consider")[0]
    assert alias_concept_matches(
        _proposal("Elevation of privilege on the privileged service", target="Priv"),
        priv,
    )
    assert not alias_concept_matches(
        _proposal("Generic unauthorized access to a reachable service", target="Priv"),
        priv,
    )
