from __future__ import annotations

import json

from app.evaluation.baseline import BaselineControlReport
from app.evaluation.metrics import EvaluationReport
from app.evaluation.project_evaluation import ProjectAnalysisEvaluationResult


def _fmt_rate(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def report_to_json(report: EvaluationReport) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True)


def format_summary(report: EvaluationReport) -> str:
    lines = [
        f"provider={report.provider} model={report.model} available={report.provider_available} ai_output_status={report.ai_output_status}",
        f"baseline threats={report.baseline_threat_count} trees={report.baseline_attack_tree_count} tests={report.baseline_test_count}",
        f"AI threats accepted={report.accepted_ai_threat_count} rejected={report.rejected_ai_threat_count} duplicates={report.duplicate_ai_threat_count}",
        f"AI paths accepted={report.accepted_ai_attack_path_count} tests accepted={report.accepted_ai_test_count}",
        f"additive-candidate proxy={report.ai_additive_candidate_count} additive_rate={_fmt_rate(report.ai_additive_value_rate)}",
        f"AI-unique additive-candidate proxy={report.ai_unique_additive_candidate_count} unique_rate={_fmt_rate(report.ai_unique_additive_value_rate)} duplicate_rate={_fmt_rate(report.ai_duplicate_rate)}",
        f"evidence_rate={_fmt_rate(report.evidence_validation_rate)} safety_rejections={report.safety_rejection_count} unsupported_entity_rate={_fmt_rate(report.unsupported_entity_rate)}",
        f"concept_coverage={report.concept_coverage}",
    ]
    return "\n".join(lines)


def baseline_to_json(report: BaselineControlReport) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True)


def format_baseline_summary(report: BaselineControlReport) -> str:
    return "\n".join(
        [
            f"schema={report.schema_version} scenario={report.scenario_id}",
            (
                f"canonical components={report.canonical.component_count} "
                f"interfaces={report.canonical.interface_count} "
                f"flows={report.canonical.data_flow_count} "
                f"stores={report.canonical.data_store_count} "
                f"assets={report.canonical.asset_count} "
                f"boundaries={report.canonical.trust_boundary_count} "
                f"security_properties={report.canonical.security_property_count}"
            ),
            (
                f"attack_surfaces={report.attack_surfaces.total} "
                f"evidence_backed={report.attack_surfaces.evidence_backed} "
                f"without_evidence={report.attack_surfaces.without_evidence}"
            ),
            (
                f"candidate threats={report.threats.total} "
                f"frameworks={report.threats.by_framework} "
                f"status={report.threats.by_status}"
            ),
            f"attack_trees={report.attack_trees.total} security_tests={report.security_tests.total}",
            f"evidence={report.evidence.total} not_run_tests={report.security_tests.by_status.get('not_run', 0)}",
        ]
    )


def project_evaluation_to_json(report: ProjectAnalysisEvaluationResult) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True)


def format_project_evaluation_summary(report: ProjectAnalysisEvaluationResult) -> str:
    actual = report.analysis.actual_counts
    return "\n".join(
        [
            f"schema={report.schema_version} scenario={report.scenario_id} passed={report.passed}",
            (
                f"baseline_match={report.analysis.baseline_match} "
                f"status={report.analysis.analysis_status} "
                f"components={actual.component_count} "
                f"interfaces={actual.interface_count} "
                f"flows={actual.data_flow_count} "
                f"surfaces={actual.attack_surface_count} "
                f"threats={actual.threat_count} "
                f"trees={actual.attack_tree_count} "
                f"tests={actual.security_test_count} "
                f"validation_results={actual.validation_result_count}"
            ),
            (
                f"drift_enabled={report.drift.drift_enabled} "
                f"findings={report.drift.finding_count} "
                f"invariants={report.invariants.passed} "
                f"repeatable={report.deterministic_repeatability.passed}"
            ),
        ]
    )


def format_end_to_end_summary(report) -> str:
    from app.evaluation.end_to_end import EndToEndBenchmarkResult

    if not isinstance(report, EndToEndBenchmarkResult):
        report = EndToEndBenchmarkResult.model_validate(report)
    agg = report.aggregate
    return "\n".join(
        [
            f"schema={report.schema_version} passed={report.passed}",
            f"Scenarios evaluated: {agg.scenarios_evaluated}",
            (
                f"Deterministic: scenarios passed={agg.deterministic_scenarios_passed} "
                f"baseline mismatches={agg.baseline_mismatches} "
                f"invariant failures={agg.invariant_failures}"
            ),
            (
                f"Drift: evaluated={agg.drift_scenarios_evaluated} "
                f"not_applicable={agg.drift_scenarios_not_applicable} "
                f"expected findings={agg.drift_expected_findings} "
                f"actual findings={agg.drift_actual_findings} "
                f"control failures={agg.drift_control_failures}"
            ),
            (
                f"AI: evaluated={agg.ai_scenarios_evaluated} "
                f"provider failures={agg.provider_failures} "
                f"accepted threats={agg.accepted_threats} "
                f"paths={agg.accepted_paths} "
                f"tests={agg.accepted_tests} "
                f"rejected={agg.rejected_proposals} "
                f"additive candidates={agg.additive_candidates} "
                f"AI-unique additive candidates={agg.unique_additive_candidates} "
                f"schema/evidence/safety failures={agg.schema_evidence_safety_failures}"
            ),
            (
                f"Repeatability: deterministic={report.repeatability.deterministic_repeatability} "
                f"AI={report.repeatability.ai_repeatability}"
            ),
        ]
    )


def format_unified_research_summary(report) -> str:
    from app.evaluation.unified_research_benchmark import UnifiedResearchBenchmark

    if not isinstance(report, UnifiedResearchBenchmark):
        report = UnifiedResearchBenchmark.model_validate(report)
    agg = report.aggregate
    rq = report.research_questions
    lines = [
        f"schema={report.schema_version} passed={report.passed} fixture={report.fixture} winner={report.declared_winner}",
        f"scenarios={agg.scenario_count} deterministic_passed={agg.deterministic_passed} repeatable={report.repeatability}",
        (
            f"Drift: evaluated={agg.drift_scenarios_evaluated} expected={agg.drift_expected} actual={agg.drift_actual}"
        ),
        (
            f"TROPIC: candidates={agg.total_tropic_candidates} applicable={agg.total_tropic_applicable} "
            f"direct={agg.total_tropic_direct} conditional={agg.total_tropic_conditional} "
            f"not_relevant={agg.total_tropic_not_relevant} unresolved={agg.total_tropic_unresolved} "
            f"leakage={agg.total_context_leakage}"
        ),
        (
            f"AI accepted threats control={agg.control_accepted_threats} tropic={agg.tropic_accepted_threats} "
            f"GT P/R/F1 control={agg.control_gt_precision}/{agg.control_gt_recall}/{agg.control_gt_f1} "
            f"tropic={agg.tropic_gt_precision}/{agg.tropic_gt_recall}/{agg.tropic_gt_f1}"
        ),
        (
            f"RQ1={rq.rq1_deterministic_repeatable} RQ2={rq.rq2_drift_without_unknown_as_insecure} "
            f"RQ3={rq.rq3_tropic_retrieval_returns_candidates} RQ4={rq.rq4_applicability_filters_ai_context} "
            f"RQ5={rq.rq5_filtered_context_changes_mockllm} RQ6={rq.rq6_proposals_evaluable_against_gt}"
        ),
        "Scenario | Control TP/FP/NE | TROPIC TP/FP/NE | Context | Notes",
    ]
    for row in agg.comparison_table:
        lines.append(
            f"{row.scenario_id} | {row.control_tp_fp_ne} | {row.tropic_tp_fp_ne} | {row.context_count} | {row.notes}"
        )
    return "\n".join(lines)


def format_live_llm_pilot_summary(report) -> str:
    from app.evaluation.live_llm_pilot import LiveLlmPilot, format_live_llm_pilot_summary as _format

    if not isinstance(report, LiveLlmPilot):
        report = LiveLlmPilot.model_validate(report)
    return _format(report)


def format_live_llm_diagnostics_summary(report) -> str:
    from app.evaluation.live_llm_diagnostics import LiveLlmDiagnostics
    from app.evaluation.live_llm_diagnostics import format_live_llm_diagnostics_summary as _format

    if not isinstance(report, LiveLlmDiagnostics):
        report = LiveLlmDiagnostics.model_validate(report)
    return _format(report)


def format_alias_diagnostics_summary(report) -> str:
    from app.evaluation.ai_alias_evaluation import AliasEvaluationReport
    from app.evaluation.ai_alias_evaluation import format_alias_diagnostics_summary as _format

    if not isinstance(report, AliasEvaluationReport):
        report = AliasEvaluationReport.model_validate(report)
    return _format(report)


def format_ground_truth_coverage_summary(report) -> str:
    from app.evaluation.ground_truth_coverage import GroundTruthCoverageReport
    from app.evaluation.ground_truth_coverage import format_ground_truth_coverage_summary as _format

    if not isinstance(report, GroundTruthCoverageReport):
        report = GroundTruthCoverageReport.model_validate(report)
    return _format(report)


def format_ground_truth_expansion_summary(report) -> str:
    from app.evaluation.ground_truth_expansion import GroundTruthExpansionReport
    from app.evaluation.ground_truth_expansion import format_expansion_summary as _format

    if not isinstance(report, GroundTruthExpansionReport):
        report = GroundTruthExpansionReport.model_validate(report)
    return _format(report)


def format_expanded_gt_pilot_summary(report) -> str:
    from app.evaluation.live_llm_expanded_gt_pilot import LiveLlmExpandedGtPilot
    from app.evaluation.live_llm_expanded_gt_pilot import format_expanded_gt_pilot_summary as _format

    if not isinstance(report, LiveLlmExpandedGtPilot):
        report = LiveLlmExpandedGtPilot.model_validate(report)
    return _format(report)


def format_research_synthesis_summary(report) -> str:
    from app.evaluation.research_synthesis import ResearchEvidenceSynthesis
    from app.evaluation.research_synthesis import format_research_synthesis_summary as _format

    if not isinstance(report, ResearchEvidenceSynthesis):
        report = ResearchEvidenceSynthesis.model_validate(report)
    return _format(report)


def format_availability_summary(report) -> str:
    from app.evaluation.gemini_availability import GeminiAvailabilityReport
    from app.evaluation.gemini_availability import format_availability_summary as _format

    if not isinstance(report, GeminiAvailabilityReport):
        report = GeminiAvailabilityReport.model_validate(report)
    return _format(report)


def format_release_audit_summary(report) -> str:
    from app.evaluation.release_audit import ResearchReleaseAudit
    from app.evaluation.release_audit import format_release_audit_summary as _format

    if not isinstance(report, ResearchReleaseAudit):
        report = ResearchReleaseAudit.model_validate(report)
    return _format(report)
