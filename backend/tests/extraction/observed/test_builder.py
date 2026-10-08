from __future__ import annotations

import inspect

import pytest

from app.evaluation.kimi_run import fingerprint
from app.extraction import observed as observed_module
from app.extraction.mermaid import parse_mermaid
from app.extraction.observed import build_observed_model
from app.extraction.semantic import build_canonical_model
from app.model.enums import SourceType
from app.security.drift import compare_drift

_INTENDED = """flowchart LR
    App[HTTPS Application]
    Internet[Internet]
    App --> Internet
"""

_OBSERVED = """flowchart LR
    App[HTTP Application]
    Internet[Internet]
    App --> Internet
"""

_OBSERVED_OTHER_ID = """flowchart LR
    Svc[HTTP Application]
    Internet[Internet]
    Svc --> Internet
"""


def _intended(text: str = _INTENDED, artifact: str = "intended.mmd"):
    return build_canonical_model(parse_mermaid(text), artifact)


def test_same_node_ids_produce_matching_canonical_ids() -> None:
    intended = _intended()
    observed = build_observed_model(_OBSERVED)
    assert {item.id for item in intended.components} == {item.id for item in observed.components}
    assert {item.id for item in intended.interfaces} == {item.id for item in observed.interfaces}
    assert "App" in {item.id for item in intended.components}
    assert "App__interface" in {item.id for item in intended.interfaces}


def test_observed_evidence_is_configuration_and_keeps_ids() -> None:
    intended = _intended()
    observed = build_observed_model(_OBSERVED, artifact_name="deploy.mmd")
    assert intended.evidence
    assert all(item.source_type is SourceType.architecture for item in intended.evidence)
    assert all(item.source_type is SourceType.configuration for item in observed.evidence)
    assert all(item.artifact == "deploy.mmd" for item in observed.evidence)
    assert {item.id for item in intended.evidence} == {item.id for item in observed.evidence}


def test_source_code_provenance_when_requested() -> None:
    observed = build_observed_model(_OBSERVED, source_type=SourceType.source_code)
    assert all(item.source_type is SourceType.source_code for item in observed.evidence)


def test_architecture_source_type_is_rejected() -> None:
    with pytest.raises(ValueError, match="configuration"):
        build_observed_model(_OBSERVED, source_type=SourceType.architecture)


def test_https_vs_http_compare_drift_two_findings() -> None:
    intended = _intended()
    observed = build_observed_model(_OBSERVED)
    findings = compare_drift(intended, observed)
    assert [item.property_name for item in findings] == ["encryption", "protocol"]
    assert all(item.entity_id == "App__interface" for item in findings)
    protocol = next(item for item in findings if item.property_name == "protocol")
    encryption = next(item for item in findings if item.property_name == "encryption")
    assert protocol.expected == "HTTPS"
    assert protocol.observed == "HTTP"
    assert encryption.expected == "enabled"
    assert encryption.observed == "disabled"
    assert protocol.architecture_evidence_id in {item.id for item in intended.evidence}
    assert protocol.implementation_evidence_id in {item.id for item in observed.evidence}


def test_matching_labels_emit_no_findings() -> None:
    intended = _intended()
    observed = build_observed_model(_INTENDED)
    assert compare_drift(intended, observed) == []


def test_different_node_ids_do_not_fuzzy_match() -> None:
    intended = _intended()
    observed = build_observed_model(_OBSERVED_OTHER_ID)
    assert compare_drift(intended, observed) == []


def test_observed_builder_does_not_mutate_intended() -> None:
    intended = _intended()
    before = fingerprint(intended)
    dump = intended.model_dump()
    types = [item.source_type for item in intended.evidence]
    findings = compare_drift(intended, build_observed_model(_OBSERVED))
    assert findings
    assert fingerprint(intended) == before
    assert intended.model_dump() == dump
    assert [item.source_type for item in intended.evidence] == types


def test_observed_module_does_not_import_external_providers() -> None:
    source = inspect.getsource(observed_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
    assert "requests" not in source.lower()
