import { Fragment, useMemo, useState } from "react";
import type { Threat } from "../types/analysis";

type Props = {
  threats: Threat[];
  selectedId: string | null;
  onSelect: (threat: Threat) => void;
};

export function ThreatsPanel({ threats, selectedId, onSelect }: Props) {
  const [framework, setFramework] = useState("");
  const [category, setCategory] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [query, setQuery] = useState("");

  const options = useMemo(
    () => ({
      frameworks: unique(threats.map((item) => item.framework)),
      categories: unique(threats.map((item) => item.category)),
      statuses: unique(threats.map((item) => item.status)),
      severities: unique(threats.map((item) => item.severity)),
    }),
    [threats],
  );

  const filtered = threats.filter((item) => {
    if (framework && item.framework !== framework) return false;
    if (category && item.category !== category) return false;
    if (status && item.status !== status) return false;
    if (severity && item.severity !== severity) return false;
    if (query && !`${item.title} ${item.id} ${item.target}`.toLowerCase().includes(query.toLowerCase())) return false;
    return true;
  });

  return (
    <section>
      <p className="muted">
        Candidate threats from the deterministic engine. Status is engine-reported; these are not confirmed findings.
      </p>
      <div className="filters">
        <label>
          Framework
          <select value={framework} onChange={(event) => setFramework(event.target.value)}>
            <option value="">All</option>
            {options.frameworks.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label>
          Category
          <select value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All</option>
            {options.categories.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label>
          Status
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All</option>
            {options.statuses.map((value) => (
              <option key={value} value={value}>
                {`status:${value}`}
              </option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All</option>
            {options.severities.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label>
          Search
          <input value={query} onChange={(event) => setQuery(event.target.value)} />
        </label>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Framework</th>
              <th>Category</th>
              <th>Title</th>
              <th>Target</th>
              <th>Attack surface</th>
              <th>Severity</th>
              <th>Confidence</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((threat) => {
              const open = selectedId === threat.id;
              return (
                <Fragment key={threat.id}>
                  <tr className={open ? "selected" : undefined} onClick={() => onSelect(threat)}>
                    <td className="mono">{threat.id}</td>
                    <td>
                      <span className={`badge framework-${threat.framework.toLowerCase()}`}>{threat.framework}</span>
                    </td>
                    <td>{threat.category}</td>
                    <td>{threat.title}</td>
                    <td>{threat.target}</td>
                    <td>{threat.attack_surface ?? "—"}</td>
                    <td>{threat.severity}</td>
                    <td>{threat.confidence.toFixed(2)}</td>
                    <td>
                      <span className={`badge status-${threat.status}`}>{threat.status}</span>
                    </td>
                  </tr>
                  {open ? (
                    <tr className="detail-row">
                      <td colSpan={9}>
                        <p>
                          <strong>Description.</strong> {threat.description}
                        </p>
                        <p>
                          <strong>Assumptions.</strong> {threat.assumptions.length ? threat.assumptions.join("; ") : "—"}
                        </p>
                        <p>
                          <strong>Mitigations.</strong> {threat.mitigations.length ? threat.mitigations.join("; ") : "—"}
                        </p>
                        <p>
                          <strong>Evidence IDs.</strong> {threat.evidence.length ? threat.evidence.join(", ") : "—"}
                        </p>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function unique(values: string[]): string[] {
  return [...new Set(values)].sort();
}
