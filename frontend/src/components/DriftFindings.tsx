import type { DriftEvidence, DriftEvidenceLocation, DriftFinding } from "../types/drift";
import { displayEnum, isUnknown } from "../utils/format";

export function DriftFindingsList({ findings }: { findings: DriftFinding[] }) {
  return (
    <div className="drift-findings">
      {findings.map((finding) => (
        <FindingCard key={finding.id} finding={finding} />
      ))}
    </div>
  );
}

function FindingCard({ finding }: { finding: DriftFinding }) {
  const unknownPair = isUnknown(finding.expected) || isUnknown(finding.observed);
  return (
    <article className="evidence-card">
      <p className="finding-kicker">Property drift finding</p>
      <h4 className="mono">{finding.entity_id}</h4>
      <p className="correspondence">
        {finding.architecture_entity_id ?? finding.entity_id}
        {" ↕ "}
        {finding.identity_binding_id ?? "no IdentityBinding"}
        {" ↕ "}
        {finding.implementation_entity_id ?? "—"}
      </p>
      <p>
        Property: <strong>{finding.property_name}</strong>
      </p>
      <p>
        Expected: {displayEnum(finding.expected)} → Observed: {displayEnum(finding.observed)}
      </p>
      <div className="property-compare">
        <div className="property-box">
          <strong>Expected</strong>
          {finding.property_name}: {displayEnum(finding.expected)}
        </div>
        <div className="property-box">
          <strong>Observed</strong>
          {finding.property_name}: {displayEnum(finding.observed)}
        </div>
      </div>
      {unknownPair ? (
        <p className="muted">Security property not established by available evidence.</p>
      ) : null}
      {finding.reason ? (
        <p>
          <strong>Reason:</strong> {finding.reason}
        </p>
      ) : null}
      <dl>
        <dt>Architecture entity</dt>
        <dd>{finding.architecture_entity_id ?? finding.entity_id}</dd>
        <dt>Implementation entity</dt>
        <dd>{finding.implementation_entity_id ?? "—"}</dd>
        <dt>Severity</dt>
        <dd>{displayEnum(finding.severity)}</dd>
        <dt>Confidence</dt>
        <dd>{finding.confidence}</dd>
        <dt>Status</dt>
        <dd>{finding.status}</dd>
      </dl>
      <div className="drift-evidence-pair">
        <EvidenceBlock
          title="Architecture Evidence"
          evidence={finding.architecture_evidence}
          fallbackId={finding.architecture_evidence_id}
        />
        <EvidenceBlock
          title="Implementation Evidence"
          evidence={finding.implementation_evidence}
          fallbackId={finding.implementation_evidence_id}
        />
        {finding.identity_binding_id ? (
          <div className="drift-evidence-side">
            <h5>Configuration Binding Evidence</h5>
            <dl>
              <dt>Architecture entity</dt>
              <dd>{finding.architecture_entity_id ?? finding.entity_id}</dd>
              <dt>Implementation entity</dt>
              <dd>{finding.implementation_entity_id ?? "—"}</dd>
              <dt>IdentityBinding ID</dt>
              <dd>{finding.identity_binding_id}</dd>
              <dt>Binding evidence IDs</dt>
              <dd>{(finding.identity_binding_evidence_ids ?? []).join(", ") || "—"}</dd>
            </dl>
          </div>
        ) : null}
      </div>
      {finding.assumptions.length > 0 ? (
        <ul>
          {finding.assumptions.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      ) : null}
    </article>
  );
}

function EvidenceBlock({
  title,
  evidence,
  fallbackId,
}: {
  title: string;
  evidence?: DriftEvidence | null;
  fallbackId: string;
}) {
  return (
    <div className="drift-evidence-side">
      <h5>{title}</h5>
      <dl>
        <dt>Source type</dt>
        <dd>{formatSourceType(evidence?.source_type)}</dd>
        <dt>Evidence ID</dt>
        <dd>{evidence?.evidence_id ?? fallbackId}</dd>
        <dt>Artifact</dt>
        <dd>{evidence?.artifact ?? "—"}</dd>
        <dt>Location</dt>
        <dd>{formatDriftLocation(evidence?.location)}</dd>
        <dt>Excerpt</dt>
        <dd>{formatExcerpt(evidence?.excerpt)}</dd>
        <dt>Extraction method</dt>
        <dd>{evidence?.extraction_method ?? "—"}</dd>
        <dt>Confidence</dt>
        <dd>{evidence?.confidence ?? "—"}</dd>
      </dl>
    </div>
  );
}

function formatSourceType(value: string | undefined): string {
  if (value === "architecture") {
    return "Architecture";
  }
  if (value === "configuration") {
    return "Configuration";
  }
  if (value === "source_code") {
    return "Source Code";
  }
  return value ?? "—";
}

function formatExcerpt(excerpt: string | null | undefined): string {
  if (excerpt == null || excerpt.trim() === "") {
    return "No excerpt available.";
  }
  return excerpt;
}

function formatDriftLocation(location: DriftEvidenceLocation | null | undefined): string {
  if (!location) {
    return "Location not specified.";
  }
  const start = location.line_start != null ? `L${location.line_start}` : "";
  const end =
    location.line_end != null && location.line_end !== location.line_start ? `–L${location.line_end}` : "";
  return start ? `${start}${end}` : "Location not specified.";
}
