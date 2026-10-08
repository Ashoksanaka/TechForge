import type { EvaluationReport } from "../types/analysis";
import { formatPercent } from "../utils/format";

type Props = {
  report: EvaluationReport | null;
  requested: boolean;
};

export function EvaluationPanel({ report, requested }: Props) {
  if (!requested) {
    return <p className="muted">Evaluation was not requested.</p>;
  }
  if (!report) {
    return <p className="muted">No evaluation report was returned.</p>;
  }
  return (
    <section>
      <p className="banner">
        These metrics are evaluation proxies, not proof of candidate-threat coverage or human usefulness.
      </p>
      <div className="eval-block">
        <h3>Baseline</h3>
        <dl className="metrics">
          <dt>Baseline threats</dt>
          <dd>{report.baseline_threat_count}</dd>
          <dt>Baseline attack trees</dt>
          <dd>{report.baseline_attack_tree_count}</dd>
          <dt>Baseline tests</dt>
          <dd>{report.baseline_test_count}</dd>
        </dl>
      </div>
      <div className="eval-block">
        <h3>AI augmentation</h3>
        <dl className="metrics">
          <dt>AI proposals (threats)</dt>
          <dd>{report.ai_threat_proposal_count}</dd>
          <dt>Accepted proposals (threats)</dt>
          <dd>{report.accepted_ai_threat_count}</dd>
          <dt>Duplicates (threats)</dt>
          <dd>{report.duplicate_ai_threat_count}</dd>
          <dt>Additive candidates</dt>
          <dd>{report.ai_additive_candidate_count}</dd>
          <dt>Additive candidate rate</dt>
          <dd>{formatPercent(report.ai_additive_value_rate)}</dd>
          <dt>Evidence validation rate</dt>
          <dd>{formatPercent(report.evidence_validation_rate)}</dd>
          <dt>Safety rejection rate</dt>
          <dd>{formatPercent(report.safety_rejection_rate)}</dd>
          <dt>Unsupported entity rate</dt>
          <dd>{formatPercent(report.unsupported_entity_rate)}</dd>
          <dt>Concept coverage</dt>
          <dd>{formatPercent(report.concept_coverage)}</dd>
        </dl>
      </div>
      <div className="eval-block">
        <h3>Provider status</h3>
        <dl className="metrics">
          <dt>Provider available</dt>
          <dd>{report.provider_available ? "yes" : "no"}</dd>
          <dt>Provider</dt>
          <dd>{report.provider}</dd>
          <dt>Model</dt>
          <dd>{report.model}</dd>
        </dl>
        <p className="muted">Provider unavailability is not an AI-quality score.</p>
      </div>
    </section>
  );
}
