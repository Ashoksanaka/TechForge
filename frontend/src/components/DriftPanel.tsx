import { useState } from "react";
import { detectDrift } from "../api/client";
import { GATEWAY_MERMAID } from "../data/gateway";
import { ApiError } from "../types/analysis";
import type { DriftAnalyzeResponse, ObservedSourceType } from "../types/drift";
import type { ConfigurationArtifact } from "../types/project";
import { DriftFindingsList } from "./DriftFindings";

export function DriftPanel() {
  const [intendedText, setIntendedText] = useState(GATEWAY_MERMAID);
  const [observedText, setObservedText] = useState("");
  const [bindingJson, setBindingJson] = useState("");
  const [sourceType, setSourceType] = useState<ObservedSourceType>("configuration");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DriftAnalyzeResponse | null>(null);

  const run = async () => {
    const intended = intendedText.trim();
    const observed = observedText.trim();
    const bindingText = bindingJson.trim();
    if (!intended) {
      setError("Intended architecture must be provided.");
      return;
    }
    if (!bindingText && !observed) {
      setError("Intended architecture and observed implementation must both be provided.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      let response: DriftAnalyzeResponse;
      if (bindingText) {
        let parsed: ConfigurationArtifact;
        try {
          parsed = JSON.parse(bindingText) as ConfigurationArtifact;
        } catch {
          setError("Identity-binding configuration JSON is invalid.");
          setLoading(false);
          return;
        }
        response = await detectDrift({
          intended_text: intended,
          observed_configuration: parsed,
          intended_artifact_name: "architecture.mmd",
          observed_artifact_name: "observed.json",
          observed_source_type: "configuration",
        });
      } else {
        response = await detectDrift({
          intended_text: intended,
          observed_text: observed,
          intended_artifact_name: "architecture.mmd",
          observed_artifact_name: "observed.mmd",
          observed_source_type: sourceType,
        });
      }
      setResult(response);
    } catch (caught) {
      setResult(null);
      if (caught instanceof ApiError) {
        setError(caught.message);
      } else {
        setError("Drift detection failed.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="drift-block" aria-labelledby="drift-heading">
      <h2 id="drift-heading">Drift Detection</h2>
      <p className="muted">
        Compare known design intent with known observed implementation/configuration facts. Missing or
        unknown facts are not treated as insecure. Optional identity_bindings are explicit configuration
        mappings, not automatically discovered relationships.
      </p>
      <div className="drift-pipeline">
        <span>Architecture</span>
        <span>Correspondence</span>
        <span>Implementation</span>
        <span>Property comparison</span>
        <span>Drift</span>
      </div>

      <div className="drift-editors">
        <div className="editor-block">
          <label htmlFor="intended-mermaid">Intended Architecture</label>
          <textarea
            id="intended-mermaid"
            value={intendedText}
            onChange={(event) => setIntendedText(event.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="editor-block">
          <label htmlFor="observed-mermaid">Observed Implementation / Configuration</label>
          <textarea
            id="observed-mermaid"
            value={observedText}
            onChange={(event) => setObservedText(event.target.value)}
            spellCheck={false}
          />
        </div>
      </div>
      <div className="editor-block">
        <label htmlFor="identity-binding-json">Optional configuration JSON (explicit identity_bindings)</label>
        <textarea
          id="identity-binding-json"
          value={bindingJson}
          onChange={(event) => setBindingJson(event.target.value)}
          spellCheck={false}
        />
      </div>

      <div className="actions">
        <label className="option" htmlFor="observed-source-type">
          Source
          <select
            id="observed-source-type"
            value={sourceType}
            onChange={(event) => setSourceType(event.target.value as ObservedSourceType)}
          >
            <option value="configuration">Configuration</option>
            <option value="source_code">Source Code</option>
          </select>
        </label>
        <button type="button" onClick={() => void run()}>
          Detect Drift
        </button>
      </div>

      {loading ? <p role="status">Detecting drift…</p> : null}
      {error ? <p role="alert">{error}</p> : null}

      {result && !loading ? (
        <div className="drift-results">
          <h3>Drift Results</h3>
          <div className="summary-cards">
            <article>
              <h3>Findings</h3>
              <p className="count">{result.finding_count}</p>
            </article>
            <article>
              <h3>Components</h3>
              <p className="count">
                {result.intended_component_count} → {result.observed_component_count}
              </p>
              <p className="muted">intended → observed</p>
            </article>
            <article>
              <h3>Interfaces</h3>
              <p className="count">
                {result.intended_interface_count} → {result.observed_interface_count}
              </p>
              <p className="muted">intended → observed</p>
            </article>
            <article>
              <h3>Data Stores</h3>
              <p className="count">
                {result.intended_datastore_count} → {result.observed_datastore_count}
              </p>
              <p className="muted">intended → observed</p>
            </article>
          </div>

          {result.finding_count === 0 ? (
            <p role="status">
              No confirmed drift found. Unknown or missing information is not treated as drift.
            </p>
          ) : (
            <DriftFindingsList findings={result.findings} />
          )}
        </div>
      ) : null}
    </section>
  );
}
