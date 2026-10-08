import { useMemo, useState } from "react";
import type { AttackSurface } from "../types/analysis";
import { displayEnum, isUnknown } from "../utils/format";

type Props = {
  surfaces: AttackSurface[];
  selectedId: string | null;
  onSelect: (surface: AttackSurface) => void;
};

export function SurfacesPanel({ surfaces, selectedId, onSelect }: Props) {
  const [category, setCategory] = useState("");
  const [exposure, setExposure] = useState("");
  const [protocol, setProtocol] = useState("");

  const options = useMemo(() => {
    return {
      categories: unique(surfaces.map((item) => item.category)),
      exposures: unique(surfaces.map((item) => item.exposure)),
      protocols: unique(surfaces.map((item) => item.protocol ?? "")),
    };
  }, [surfaces]);

  const filtered = surfaces.filter((item) => {
    if (category && item.category !== category) return false;
    if (exposure && item.exposure !== exposure) return false;
    if (protocol && (item.protocol ?? "") !== protocol) return false;
    return true;
  });

  return (
    <section>
      <div className="filters">
        <label>
          Category
          <select value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All</option>
            {options.categories.map((value) => (
              <option key={value} value={value}>
                {displayEnum(value)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Exposure
          <select value={exposure} onChange={(event) => setExposure(event.target.value)}>
            <option value="">All</option>
            {options.exposures.map((value) => (
              <option key={value} value={value}>
                {displayEnum(value)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Protocol
          <select value={protocol} onChange={(event) => setProtocol(event.target.value)}>
            <option value="">All</option>
            {options.protocols.map((value) => (
              <option key={value || "none"} value={value}>
                {value ? displayEnum(value) : "—"}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="inventory-list">
        {filtered.map((surface) => (
          <article
            key={surface.id}
            className={selectedId === surface.id ? "inventory-card selected" : "inventory-card"}
            onClick={() => onSelect(surface)}
          >
            <p className="inventory-id">{surface.id}</p>
            <h4>{surface.name}</h4>
            <p>
              <span className={`badge cat-${surface.category.toLowerCase()}`}>{displayEnum(surface.category)}</span>
            </p>
            <p className="muted">
              Component: {surface.component} · Interface: {surface.interface ?? "—"} · Protocol:{" "}
              {displayEnum(surface.protocol)}
            </p>
            <p>
              Exposure: <EnumCell value={surface.exposure} /> Auth: <EnumCell value={surface.authentication} />{" "}
              Encryption: <EnumCell value={surface.encryption} /> Confidence: {surface.confidence.toFixed(2)}
            </p>
          </article>
        ))}
      </div>
    </section>
  );
}

function EnumCell({ value }: { value: string | null }) {
  const label = displayEnum(value);
  if (isUnknown(value)) {
    return <span className="badge unknown">{label}</span>;
  }
  return <>{label}</>;
}

function unique(values: string[]): string[] {
  return [...new Set(values)].sort();
}
