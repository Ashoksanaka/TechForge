import type { Evidence } from "../types/analysis";
import { formatLocation } from "../utils/format";

type Props = {
  evidenceIds: string[];
  catalog: Evidence[];
  entityId?: string | null;
};

export function EvidencePanel({ evidenceIds, catalog, entityId }: Props) {
  if (evidenceIds.length === 0) {
    return (
      <p className="muted">Select a surface, candidate threat, tree, or security test to inspect supporting evidence.</p>
    );
  }
  const byId = new Map(catalog.map((item) => [item.id, item]));
  return (
    <div className="evidence-list">
      {evidenceIds.map((id) => {
        const item = byId.get(id);
        if (!item) {
          return (
            <article className="evidence-card" key={id}>
              <h4 className="mono">{id}</h4>
              <p className="muted">No excerpt available</p>
            </article>
          );
        }
        return (
          <article className="evidence-card" key={id}>
            <h4 className="mono">{item.id}</h4>
            <dl>
              <dt>Evidence ID</dt>
              <dd>{item.id}</dd>
              {entityId ? (
                <>
                  <dt>Entity ID</dt>
                  <dd>{entityId}</dd>
                </>
              ) : null}
              <dt>Source</dt>
              <dd>{item.artifact}</dd>
              <dt>Source type</dt>
              <dd>{item.source_type}</dd>
              <dt>Artifact</dt>
              <dd>{item.artifact}</dd>
              <dt>Location</dt>
              <dd>{formatLocation(item.location)}</dd>
              <dt>Extraction method</dt>
              <dd>{item.extraction_method}</dd>
              <dt>Confidence</dt>
              <dd>{item.confidence.toFixed(2)}</dd>
            </dl>
            <p className="excerpt">{item.excerpt ?? "No excerpt available"}</p>
          </article>
        );
      })}
    </div>
  );
}
