"""Project analysis runs the same deterministic architecture security-analysis
pipeline used by the existing analysis workflow. Optional observed artifacts
are compared separately for architecture-vs-implementation drift.

Optional AI augmentation runs after deterministic analysis and drift. AI
proposals are never merged into CanonicalModel collections.

Drift analysis does not replace threat modeling; it complements it.

The intended CanonicalModel remains the primary analysis result. An observed
CanonicalModel is used transiently for drift comparison and is not embedded in
ProjectAnalysisResult.

drift_enabled=False means drift analysis was not performed.
drift_enabled=True with zero findings means drift analysis ran and found no
known mismatches. Those cases are not equivalent.

ai_enabled=False means AI augmentation was not requested.
"""

from __future__ import annotations

from app.api.schemas.project import DeterministicAnalysisView, ProjectAnalyzeRequest, ProjectAnalyzeResponse
from app.api.services.analysis import AnalysisError
from app.api.services.deterministic import enrich_canonical_model
from app.api.services.drift import findings_for_models, views_for_findings
from app.extraction.configuration import ConfigurationArtifact, build_configuration_model
from app.extraction.mermaid import parse_mermaid
from app.extraction.mermaid.parser import MermaidParseError
from app.extraction.observed import build_observed_model
from app.extraction.semantic import build_canonical_model
from app.model.enums import SourceType
from app.model.project import ProjectAIProposals, ProjectAnalysisResult, TropicKnowledgeView


def analyze_project(
    intended_text: str,
    *,
    observed_mermaid_text: str | None = None,
    observed_configuration: ConfigurationArtifact | None = None,
    observed_source_type: SourceType | None = None,
    intended_artifact_name: str = "architecture.mmd",
    observed_artifact_name: str = "observed.mmd",
    run_ai: bool = False,
    use_tropic_knowledge: bool = False,
    llm: object | None = None,
) -> ProjectAnalysisResult:
    intended_source = intended_text.strip()
    if not intended_source:
        raise AnalysisError("empty_intended", "Intended architecture source must not be empty.")
    if observed_mermaid_text is not None and observed_configuration is not None:
        raise AnalysisError(
            "conflicting_observed_artifacts",
            "Supply either observed Mermaid or observed configuration, not both.",
        )
    try:
        intended = build_canonical_model(parse_mermaid(intended_source), intended_artifact_name)
        enrich_canonical_model(intended, run_validation=True)
        if observed_mermaid_text is None and observed_configuration is None:
            return _result(intended, [], False, run_ai, use_tropic_knowledge, llm)
        observed = _build_observed(
            observed_mermaid_text=observed_mermaid_text,
            observed_configuration=observed_configuration,
            observed_source_type=observed_source_type,
            observed_artifact_name=observed_artifact_name,
        )
    except MermaidParseError as exc:
        raise AnalysisError(exc.code, str(exc)) from exc
    except ValueError as exc:
        raise AnalysisError("invalid_observed_source_type", str(exc)) from exc
    findings = findings_for_models(
        intended,
        observed,
        list(observed_configuration.identity_bindings) if observed_configuration is not None else [],
        observed_artifact_name,
    )
    return _result(intended, findings, True, run_ai, use_tropic_knowledge, llm)


def _result(
    intended,
    findings,
    drift_enabled: bool,
    run_ai: bool,
    use_tropic_knowledge: bool,
    llm: object | None,
) -> ProjectAnalysisResult:
    tropic_enabled = bool(run_ai and use_tropic_knowledge)
    tropic_view, knowledge_context = _tropic_context(intended, tropic_enabled)
    if not run_ai:
        return ProjectAnalysisResult(
            analysis=intended,
            drift_findings=findings,
            drift_enabled=drift_enabled,
            ai_enabled=False,
            ai_output_status=None,
            ai_proposals=None,
            ai_rejected_proposals=[],
            tropic_knowledge=tropic_view,
        )
    from app.ai.reasoning import run_ai_analysis
    from app.evaluation.evaluator import ai_output_status_from_result

    analysis = run_ai_analysis(intended, llm, knowledge_context=knowledge_context)
    return ProjectAnalysisResult(
        analysis=intended,
        drift_findings=findings,
        drift_enabled=drift_enabled,
        ai_enabled=True,
        ai_output_status=ai_output_status_from_result(analysis),
        ai_proposals=ProjectAIProposals(
            threat_proposals=list(analysis.threat_proposals),
            attack_path_proposals=list(analysis.attack_path_proposals),
            test_proposals=list(analysis.test_proposals),
        ),
        ai_rejected_proposals=list(analysis.rejected_proposals),
        tropic_knowledge=tropic_view,
    )


def _tropic_context(model, enabled: bool) -> tuple[TropicKnowledgeView, object | None]:
    if not enabled:
        return TropicKnowledgeView(), None
    from app.ai.knowledge import retrieve_applicable_tropic_knowledge, tropic_ai_context_from_filtered

    filtered = retrieve_applicable_tropic_knowledge(model)
    ai_ctx = tropic_ai_context_from_filtered(filtered)
    by_class = {label: 0 for label in ("direct", "conditional", "not_relevant", "unresolved")}
    for decision in filtered.decisions:
        by_class[decision.classification] += 1
    view = TropicKnowledgeView(
        tropic_knowledge_enabled=True,
        candidate_count=len(filtered.candidates.hits),
        applicable_count=len(ai_ctx.items),
        direct_count=by_class["direct"],
        conditional_count=by_class["conditional"],
        excluded_not_relevant_count=by_class["not_relevant"],
        unresolved_count=by_class["unresolved"],
        context_record_ids=ai_ctx.record_ids(),
    )
    return view, filtered.candidates


def _build_observed(
    *,
    observed_mermaid_text: str | None,
    observed_configuration: ConfigurationArtifact | None,
    observed_source_type: SourceType | None,
    observed_artifact_name: str,
):
    if observed_configuration is not None:
        if observed_source_type is not SourceType.configuration:
            raise AnalysisError(
                "invalid_observed_source_type",
                "observed_source_type must be configuration when observed configuration is supplied.",
            )
        return build_configuration_model(
            observed_configuration.model_copy(deep=True),
            artifact_name=observed_artifact_name,
        )
    observed_text = (observed_mermaid_text or "").strip()
    if not observed_text:
        raise AnalysisError("empty_observed", "Observed artifact source must not be empty.")
    source_type = observed_source_type if observed_source_type is not None else SourceType.configuration
    return build_observed_model(
        observed_text,
        artifact_name=observed_artifact_name,
        source_type=source_type,
    )


def run_project_analyze(request: ProjectAnalyzeRequest, llm: object | None = None) -> ProjectAnalyzeResponse:
    source_type = SourceType(request.observed_source_type) if request.observed_source_type else None
    result = analyze_project(
        request.intended_text,
        observed_mermaid_text=request.observed_mermaid_text,
        observed_configuration=request.observed_configuration,
        observed_source_type=source_type,
        intended_artifact_name=request.intended_artifact_name,
        observed_artifact_name=request.observed_artifact_name,
        run_ai=request.run_ai,
        use_tropic_knowledge=request.use_tropic_knowledge,
        llm=llm,
    )
    model = result.analysis
    views = []
    if result.drift_enabled:
        observed = _build_observed(
            observed_mermaid_text=request.observed_mermaid_text,
            observed_configuration=request.observed_configuration,
            observed_source_type=source_type,
            observed_artifact_name=request.observed_artifact_name,
        )
        views = views_for_findings(list(result.drift_findings), model.evidence, observed.evidence)
    return ProjectAnalyzeResponse(
        analysis=DeterministicAnalysisView(
            system=model.system,
            canonical_model=model,
            attack_surfaces=list(model.attack_surfaces),
            threats=list(model.threats),
            attack_trees=list(model.attack_trees),
            security_tests=list(model.security_tests),
            test_results=list(model.test_results),
        ),
        drift_enabled=result.drift_enabled,
        drift_finding_count=len(views),
        drift_findings=views,
        ai_enabled=result.ai_enabled,
        ai_output_status=result.ai_output_status,
        ai_proposals=result.ai_proposals,
        ai_rejected_proposals=list(result.ai_rejected_proposals),
        tropic_knowledge=result.tropic_knowledge,
    )
