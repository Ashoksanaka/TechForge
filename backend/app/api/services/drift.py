"""Drift detection compares known intended facts from architecture evidence with
known observed facts from implementation/configuration evidence.

Observed artifacts may currently be supplied either as Mermaid or as the
project's explicit configuration schema. Configuration is intentionally
schema-constrained; arbitrary JSON is not interpreted.

Missing or unknown configuration properties are not treated as insecure.
"""

from __future__ import annotations

from app.api.schemas.drift import (
    DriftAnalyzeRequest,
    DriftAnalyzeResponse,
    DriftEvidence,
    DriftFindingView,
)
from app.api.services.analysis import AnalysisError
from app.extraction.configuration import build_configuration_model
from app.extraction.mermaid import parse_mermaid
from app.extraction.mermaid.parser import MermaidParseError
from app.extraction.observed import build_observed_model
from app.extraction.semantic import build_canonical_model
from app.model.canonical import CanonicalModel
from app.model.drift import DriftFinding
from app.model.enums import SourceType
from app.model.evidence import Evidence
from app.security.drift import compare_drift
from app.security.drift.source_alignment import align_and_compare

_ARCH_TYPES = {SourceType.architecture}
_IMPL_TYPES = {SourceType.configuration, SourceType.source_code}


def run_drift(request: DriftAnalyzeRequest) -> DriftAnalyzeResponse:
    intended_text = request.intended_text.strip()
    if not intended_text:
        raise AnalysisError("empty_intended", "Intended architecture source must not be empty.")
    try:
        intended = build_canonical_model(
            parse_mermaid(intended_text),
            request.intended_artifact_name,
        )
        observed = _build_observed(request)
    except MermaidParseError as exc:
        raise AnalysisError(exc.code, str(exc)) from exc
    except ValueError as exc:
        raise AnalysisError("invalid_observed_source_type", str(exc)) from exc
    bindings = []
    if request.observed_configuration is not None:
        bindings = list(request.observed_configuration.identity_bindings)
    findings = findings_for_models(intended, observed, bindings, request.observed_artifact_name)
    views = views_for_findings(findings, intended.evidence, observed.evidence)
    return DriftAnalyzeResponse(
        findings=views,
        finding_count=len(findings),
        intended_component_count=len(intended.components),
        observed_component_count=len(observed.components),
        intended_interface_count=len(intended.interfaces),
        observed_interface_count=len(observed.interfaces),
        intended_datastore_count=len(intended.data_stores),
        observed_datastore_count=len(observed.data_stores),
    )


def findings_for_models(
    intended: CanonicalModel,
    observed: CanonicalModel,
    identity_bindings: list | None,
    artifact_name: str = "observed.json",
) -> list[DriftFinding]:
    """Exact-ID compare_drift unless explicit IdentityBindings are supplied."""
    if identity_bindings:
        _alignment, findings = align_and_compare(
            intended,
            observed,
            identity_bindings=list(identity_bindings),
            binding_artifact_name=artifact_name,
        )
        return findings
    return compare_drift(intended, observed)


def _build_observed(request: DriftAnalyzeRequest) -> CanonicalModel:
    if request.observed_artifact_type == "configuration":
        if request.observed_configuration is None:
            raise AnalysisError(
                "missing_observed_configuration",
                "observed_configuration is required when observed_artifact_type is configuration",
            )
        return build_configuration_model(
            request.observed_configuration,
            artifact_name=request.observed_artifact_name,
        )
    observed_text = (request.observed_text or "").strip()
    if not observed_text:
        raise AnalysisError("empty_observed", "Observed artifact source must not be empty.")
    return build_observed_model(
        observed_text,
        artifact_name=request.observed_artifact_name,
        source_type=SourceType(request.observed_source_type),
    )


def views_for_findings(
    findings: list[DriftFinding],
    intended_evidence: list[Evidence],
    observed_evidence: list[Evidence],
) -> list[DriftFindingView]:
    intended_catalog = {item.id: item for item in intended_evidence}
    observed_catalog = {item.id: item for item in observed_evidence}
    views: list[DriftFindingView] = []
    for finding in findings:
        architecture = intended_catalog.get(finding.architecture_evidence_id)
        implementation = observed_catalog.get(finding.implementation_evidence_id)
        if architecture is None or architecture.source_type not in _ARCH_TYPES:
            raise AnalysisError(
                "unresolved_evidence",
                "Architecture evidence could not be resolved from the intended model.",
                status_code=500,
            )
        if implementation is None or implementation.source_type not in _IMPL_TYPES:
            raise AnalysisError(
                "unresolved_evidence",
                "Implementation evidence could not be resolved from the observed model.",
                status_code=500,
            )
        views.append(
            DriftFindingView(
                **finding.model_dump(),
                architecture_evidence=_as_drift_evidence(architecture),
                implementation_evidence=_as_drift_evidence(implementation),
            )
        )
    return views


def _as_drift_evidence(item: Evidence) -> DriftEvidence:
    return DriftEvidence(
        evidence_id=item.id,
        source_type=item.source_type,
        artifact=item.artifact,
        location=item.location,
        excerpt=item.excerpt,
        extraction_method=item.extraction_method,
        confidence=item.confidence,
    )
