import inspect

import pytest
from pydantic import ValidationError

from app.evaluation.kimi_run import fingerprint
from app.model.canonical import CanonicalModel, System
from app.model.drift import DriftFinding
from app.model.project import ProjectAnalysisResult
from app.model import project as project_module


def _analysis() -> CanonicalModel:
    return CanonicalModel(system=System(id="sys1", name="Device", version="1.0"))


def _finding(*, finding_id: str = "drift_if_protocol") -> DriftFinding:
    return DriftFinding(
        id=finding_id,
        entity_id="if",
        property_name="protocol",
        expected="HTTPS",
        observed="HTTP",
        architecture_evidence_id="e_arch",
        implementation_evidence_id="e_impl",
        confidence=0.4,
        reason=(
            "Architecture evidence states protocol=HTTPS, while "
            "implementation/configuration evidence states protocol=HTTP."
        ),
    )


def test_analysis_only() -> None:
    result = ProjectAnalysisResult(analysis=_analysis())
    assert result.drift_findings == []
    assert result.drift_enabled is False
    assert result.ai_enabled is False
    assert result.ai_output_status is None
    assert result.ai_proposals is None
    assert result.ai_rejected_proposals == []
    assert result.analysis.system.id == "sys1"


def test_analysis_with_one_finding() -> None:
    result = ProjectAnalysisResult(
        analysis=_analysis(),
        drift_findings=[_finding()],
        drift_enabled=True,
    )
    assert len(result.drift_findings) == 1
    assert result.drift_findings[0].id == "drift_if_protocol"


def test_analysis_with_multiple_findings() -> None:
    result = ProjectAnalysisResult(
        analysis=_analysis(),
        drift_findings=[_finding(finding_id="a"), _finding(finding_id="b")],
        drift_enabled=True,
    )
    assert [item.id for item in result.drift_findings] == ["a", "b"]


def test_drift_disabled_with_zero_findings() -> None:
    result = ProjectAnalysisResult(analysis=_analysis(), drift_enabled=False)
    assert result.drift_findings == []
    assert result.drift_enabled is False


def test_drift_enabled_with_zero_findings() -> None:
    result = ProjectAnalysisResult(analysis=_analysis(), drift_enabled=True)
    assert result.drift_findings == []
    assert result.drift_enabled is True


def test_drift_finding_count_matches_length() -> None:
    empty = ProjectAnalysisResult(analysis=_analysis())
    filled = ProjectAnalysisResult(
        analysis=_analysis(),
        drift_findings=[_finding(finding_id="a"), _finding(finding_id="b")],
        drift_enabled=True,
    )
    assert empty.drift_finding_count == len(empty.drift_findings) == 0
    assert filled.drift_finding_count == len(filled.drift_findings) == 2
    assert "drift_finding_count" not in filled.model_dump()


def test_invalid_analysis_type_is_rejected() -> None:
    with pytest.raises(ValidationError):
        ProjectAnalysisResult(analysis="not-a-model")


def test_invalid_drift_finding_type_is_rejected() -> None:
    with pytest.raises(ValidationError):
        ProjectAnalysisResult(analysis=_analysis(), drift_findings=["not-a-finding"])


def test_canonical_model_does_not_contain_drift_findings() -> None:
    assert "drift_findings" not in CanonicalModel.model_fields
    assert "drift_enabled" not in CanonicalModel.model_fields
    assert "project_analysis" not in CanonicalModel.model_fields
    assert "observed_model" not in CanonicalModel.model_fields
    assert "ai_enabled" not in CanonicalModel.model_fields
    assert "ai_proposals" not in CanonicalModel.model_fields


def test_canonical_model_fingerprint_and_dump_unchanged() -> None:
    analysis = _analysis()
    before = fingerprint(analysis)
    keys_before = set(analysis.model_dump().keys())
    ProjectAnalysisResult(analysis=analysis, drift_findings=[_finding()], drift_enabled=True)
    assert fingerprint(analysis) == before
    keys_after = set(analysis.model_dump().keys())
    assert keys_after == keys_before
    assert "drift_findings" not in keys_after
    assert "drift_enabled" not in keys_after
    assert "project_analysis" not in keys_after
    assert "observed_model" not in keys_after


def test_input_objects_are_not_mutated() -> None:
    analysis = _analysis()
    finding = _finding()
    result = ProjectAnalysisResult(
        analysis=analysis,
        drift_findings=[finding],
        drift_enabled=True,
    )
    analysis.system.name = "Changed"
    finding.expected = "TLS"
    result.analysis.system.name = "ResultChanged"
    result.drift_findings[0].observed = "FTP"
    assert analysis.system.name == "Changed"
    assert finding.expected == "TLS"
    assert result.analysis.system.name == "ResultChanged"
    assert result.drift_findings[0].expected == "HTTPS"
    assert result.drift_findings[0].observed == "FTP"
    assert finding.observed == "HTTP"


def test_unknown_ai_field_rejected() -> None:
    with pytest.raises(ValidationError):
        ProjectAnalysisResult(analysis=_analysis(), ai_raw="secret")


def test_module_does_not_import_live_clients() -> None:
    source = inspect.getsource(project_module)
    assert "gemini" not in source.lower()
    assert "nvidia" not in source.lower()
    assert "httpx" not in source.lower()
    assert "provider" not in source.lower()
