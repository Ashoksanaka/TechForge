import type { CanonicalModel } from "../types/analysis";

type Props = {
  model: CanonicalModel | null;
};

export function ArchitectureModel({ model }: Props) {
  if (!model) {
    return (
      <div className="panel">
        <h3>Architecture Model</h3>
        <p className="muted">Run an analysis to populate the security model.</p>
      </div>
    );
  }

  return (
    <div className="panel model-panel">
      <div className="panel-head">
        <h3>Architecture Model</h3>
        <p className="muted">Parsed CanonicalModel summary. Categories are those present in the result.</p>
      </div>
      <Section title="Components" items={model.components} />
      <Section title="Interfaces" items={model.interfaces} />
      <Section title="Flows" items={model.data_flows} />
      {model.trust_boundaries.length > 0 ? <Section title="Trust boundaries" items={model.trust_boundaries} /> : null}
      {model.evidence.length > 0 ? (
        <p className="muted panel-foot">Evidence records: {model.evidence.length}</p>
      ) : null}
    </div>
  );
}

function Section({ title, items }: { title: string; items: Record<string, unknown>[] }) {
  return (
    <section className="model-group">
      <h4 className="model-group-title">
        <span>{title}</span>
        <span className="model-group-count">{items.length}</span>
      </h4>
      {items.length === 0 ? <p className="muted">None in this result.</p> : null}
      <div className="model-list">
        {items.map((item, index) => {
          const id = String(item.id ?? item.name ?? index);
          const label = String(item.name ?? item.id ?? "—");
          const category = categoryOf(item);
          return (
            <div className="model-row" key={id}>
              <span className="mono">{label}</span>
              {category ? <span className={`badge cat-${category}`}>{category}</span> : null}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function categoryOf(item: Record<string, unknown>): string | null {
  const raw = String(item.category ?? item.type ?? item.kind ?? "").toLowerCase();
  const allowed = ["network", "physical", "peripheral", "memory", "storage", "firmware"];
  return allowed.includes(raw) ? raw : null;
}
