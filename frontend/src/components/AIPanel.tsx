import type { AIAnalysisResult } from "../types/analysis";

type Props = {
  analysis: AIAnalysisResult | null;
  requested: boolean;
};

export function AIPanel({ analysis, requested }: Props) {
  if (!requested) {
    return <p className="muted">AI analysis was not requested. Use AI Analysis to request proposals from the backend.</p>;
  }
  if (!analysis) {
    return <p>AI analysis unavailable. Deterministic analysis is still available.</p>;
  }
  const hasErrors = analysis.errors.length > 0;
  return (
    <section className="ai-panel">
      <h2>AI-ASSISTED ANALYSIS</h2>
      <h2>AI Proposals</h2>
      <span className="badge">Proposal mode</span>
      <p className="banner">AI proposal — not merged into deterministic security findings.</p>
      <p className="muted">
        AI suggestions are proposals. The deterministic security model remains the source of truth. Proposals may be
        accepted or rejected by the existing validator. Evidence-backed items cite architecture evidence IDs. They are not
        confirmed findings.
      </p>
      <div className="ai-flow">
        <span>Deterministic Security Model</span>
        <span>AI Proposal</span>
        <span>Validation</span>
        <span>Accepted / Rejected</span>
      </div>
      {hasErrors ? (
        <p className="banner warn">AI analysis unavailable. Deterministic analysis is still available.</p>
      ) : null}
      {analysis.errors.map((error) => (
        <p key={error.code} className="muted">
          {error.code}: {error.message}
        </p>
      ))}
      <h3>Threat Proposals</h3>
      {analysis.threat_proposals.length === 0 ? <p className="muted">None.</p> : null}
      {analysis.threat_proposals.map((proposal, index) => (
        <article className="proposal" key={`${proposal.title}-${index}`}>
          <p className="muted">Type: threat proposal · Validation status: accepted</p>
          <h4>{proposal.title}</h4>
          <p>{proposal.description}</p>
          <p>
            <strong>Target.</strong> {proposal.target}
          </p>
          <p>
            <strong>Rationale.</strong> {proposal.rationale}
          </p>
          <p>
            <strong>Assumptions.</strong> {proposal.assumptions.join("; ") || "—"}
          </p>
          <p>
            <strong>Evidence refs.</strong> {proposal.evidence_refs.join(", ") || "—"}
          </p>
          <p>
            <strong>Confidence.</strong> {proposal.confidence.toFixed(2)}
          </p>
        </article>
      ))}
      <h3>Attack Path Proposals</h3>
      {analysis.attack_path_proposals.length === 0 ? <p className="muted">None.</p> : null}
      {analysis.attack_path_proposals.map((proposal, index) => (
        <article className="proposal" key={`${proposal.goal}-${index}`}>
          <p className="muted">Type: attack path · Validation status: accepted</p>
          <h4>{proposal.goal}</h4>
          <p>Threat {proposal.threat}</p>
          <ol>
            {proposal.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
          <p>
            <strong>Logic.</strong> {proposal.logic.toUpperCase()}
          </p>
          <p>
            <strong>Assumptions.</strong> {proposal.assumptions.join("; ") || "—"}
          </p>
          <p>
            <strong>Evidence refs.</strong> {proposal.evidence_refs.join(", ") || "—"}
          </p>
        </article>
      ))}
      <h3>Test Proposals</h3>
      {analysis.test_proposals.length === 0 ? <p className="muted">None.</p> : null}
      {analysis.test_proposals.map((proposal, index) => (
        <article className="proposal" key={`${proposal.objective}-${index}`}>
          <p className="muted">Type: test proposal · Validation status: accepted</p>
          <h4>{proposal.objective}</h4>
          <p>
            <strong>Rationale.</strong> {proposal.rationale}
          </p>
          <p>
            <strong>Evidence refs.</strong> {proposal.evidence_refs.join(", ") || "—"}
          </p>
        </article>
      ))}
      <h3>AI Errors</h3>
      {analysis.errors.length === 0 ? <p className="muted">None.</p> : null}
    </section>
  );
}
