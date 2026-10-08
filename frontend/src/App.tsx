import { useMemo, useState } from "react";
import { analyzeArchitecture, analyzeProject } from "./api/client";
import { AIPanel } from "./components/AIPanel";
import { ArchitectureModel } from "./components/ArchitectureModel";
import { DriftFindingsList } from "./components/DriftFindings";
import { DriftPanel } from "./components/DriftPanel";
import { EvaluationPanel } from "./components/EvaluationPanel";
import { EvidencePanel } from "./components/EvidencePanel";
import { SummaryCards } from "./components/SummaryCards";
import { SurfacesPanel } from "./components/SurfacesPanel";
import { TestsPanel } from "./components/TestsPanel";
import { ThreatsPanel } from "./components/ThreatsPanel";
import { TreesPanel } from "./components/TreesPanel";
import { ValidationPanel } from "./components/ValidationPanel";
import { DEMO_BINDING_CONFIG, HANDLER_HTTPS_MERMAID } from "./data/demo";
import { GATEWAY_MERMAID } from "./data/gateway";
import "./styles/workbench.css";
import { ApiError, type AnalysisResponse } from "./types/analysis";
import type { DriftFinding, ObservedSourceType } from "./types/drift";
import type { ConfigurationArtifact, ProjectAnalyzeRequest } from "./types/project";

type Tab =
  | "surfaces"
  | "threats"
  | "evidence"
  | "trees"
  | "tests"
  | "validation"
  | "ai"
  | "evaluation";

type ObservedKind = "none" | "mermaid" | "configuration";
type DemoPath = "baseline" | "ai" | "drift";

type ProjectDriftState = {
  enabled: boolean;
  finding_count: number;
  findings: DriftFinding[];
};

const TABS: { id: Tab; label: string }[] = [
  { id: "surfaces", label: "Surfaces" },
  { id: "threats", label: "Threats" },
  { id: "evidence", label: "Evidence" },
  { id: "trees", label: "Trees" },
  { id: "tests", label: "Tests" },
  { id: "validation", label: "Validation" },
  { id: "ai", label: "AI Proposals" },
  { id: "evaluation", label: "Evaluation" },
];

const NAV: { id: string; label: string; aria: string; tab: Tab | null; target: string }[] = [
  { id: "project", label: "Project / Analysis", aria: "Open project analysis", tab: null, target: "architecture-workspace" },
  { id: "architecture", label: "Architecture", aria: "Open architecture editor", tab: null, target: "architecture-workspace" },
  { id: "surfaces", label: "Attack Surfaces", aria: "Open attack surfaces", tab: "surfaces", target: "results-workspace" },
  { id: "threats", label: "Threat Model", aria: "Open threat model", tab: "threats", target: "results-workspace" },
  { id: "trees", label: "Attack Trees", aria: "Open attack trees", tab: "trees", target: "results-workspace" },
  { id: "tests", label: "Security Tests", aria: "Open security tests", tab: "tests", target: "results-workspace" },
  { id: "validation", label: "Validation", aria: "Open validation results", tab: "validation", target: "results-workspace" },
  { id: "ai", label: "AI Analysis", aria: "Open AI proposals", tab: "ai", target: "results-workspace" },
  { id: "drift", label: "Drift Detection", aria: "Open drift detection", tab: null, target: "project-drift-heading" },
  { id: "evaluation", label: "Evaluation", aria: "Open evaluation results", tab: "evaluation", target: "results-workspace" },
];

const DEFAULT_CONFIG_JSON = `{
  "interfaces": [
    {
      "id": "App__interface",
      "protocol": "HTTP",
      "encrypted": "disabled"
    }
  ]
}`;

function App() {
  const [architecture, setArchitecture] = useState(GATEWAY_MERMAID);
  const [includeEvaluation, setIncludeEvaluation] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [lastFlags, setLastFlags] = useState({ run_ai: false, run_evaluation: false, run_validation: false });
  const [tab, setTab] = useState<Tab>("surfaces");
  const [navId, setNavId] = useState("project");
  const [selectedSurfaceId, setSelectedSurfaceId] = useState<string | null>(null);
  const [selectedThreatId, setSelectedThreatId] = useState<string | null>(null);
  const [selectedTreeId, setSelectedTreeId] = useState<string | null>(null);
  const [selectedTestId, setSelectedTestId] = useState<string | null>(null);
  const [evidenceIds, setEvidenceIds] = useState<string[]>([]);
  const [observedKind, setObservedKind] = useState<ObservedKind>("none");
  const [demoPath, setDemoPath] = useState<DemoPath>("baseline");
  const [observedMermaid, setObservedMermaid] = useState("");
  const [observedConfigJson, setObservedConfigJson] = useState(DEFAULT_CONFIG_JSON);
  const [observedSourceType, setObservedSourceType] = useState<ObservedSourceType>("configuration");
  const [projectLoading, setProjectLoading] = useState(false);
  const [projectError, setProjectError] = useState<string | null>(null);
  const [projectDrift, setProjectDrift] = useState<ProjectDriftState | null>(null);

  const catalog = result?.canonical_model.evidence ?? [];
  const model = result?.canonical_model ?? null;
  const componentCount = model?.components.length;
  const interfaceCount = model?.interfaces.length;
  const flowCount = model?.data_flows.length;

  const clearSelection = () => {
    setSelectedSurfaceId(null);
    setSelectedThreatId(null);
    setSelectedTreeId(null);
    setSelectedTestId(null);
    setEvidenceIds([]);
  };

  const applyDemoPath = (path: DemoPath) => {
    setDemoPath(path);
    if (path === "drift") {
      setArchitecture(HANDLER_HTTPS_MERMAID);
      setObservedKind("configuration");
      setObservedConfigJson(DEMO_BINDING_CONFIG);
      return;
    }
    setArchitecture(GATEWAY_MERMAID);
    setObservedKind("none");
  };

  const run = async (flags: { run_ai: boolean; run_evaluation: boolean; run_validation: boolean }) => {
    setLoading(true);
    setError(null);
    setProjectError(null);
    setProjectDrift(null);
    try {
      const response = await analyzeArchitecture({
        architecture,
        artifact_name: "architecture.mmd",
        ...flags,
      });
      setResult(response);
      setLastFlags(flags);
      clearSelection();
    } catch (caught) {
      if (caught instanceof ApiError) {
        setError(caught.message);
      } else {
        setError("Analysis failed.");
      }
    } finally {
      setLoading(false);
    }
  };

  const runProject = async () => {
    const request: ProjectAnalyzeRequest = {
      intended_text: architecture,
      intended_artifact_name: "architecture.mmd",
    };
    if (observedKind === "mermaid") {
      request.observed_mermaid_text = observedMermaid;
      request.observed_source_type = observedSourceType;
    } else if (observedKind === "configuration") {
      let parsed: ConfigurationArtifact;
      try {
        parsed = JSON.parse(observedConfigJson) as ConfigurationArtifact;
      } catch {
        setProjectError("Configuration JSON is invalid.");
        return;
      }
      request.observed_configuration = parsed;
      request.observed_source_type = "configuration";
    }
    setProjectLoading(true);
    setProjectError(null);
    setError(null);
    try {
      const response = await analyzeProject(request);
      setResult({
        ...response.analysis,
        ai_analysis: null,
        evaluation: null,
      });
      setLastFlags({ run_ai: false, run_evaluation: false, run_validation: false });
      setProjectDrift({
        enabled: response.drift_enabled,
        finding_count: response.drift_finding_count,
        findings: response.drift_findings,
      });
      clearSelection();
    } catch (caught) {
      if (caught instanceof ApiError) {
        setProjectError(caught.message);
      } else {
        setProjectError("Project analysis failed.");
      }
    } finally {
      setProjectLoading(false);
    }
  };

  const executed = result?.test_results.length ?? 0;
  const selectedEvidenceNote = useMemo(() => evidenceIds, [evidenceIds]);

  const openNav = (item: (typeof NAV)[number]) => {
    setNavId(item.id);
    if (item.tab) {
      setTab(item.tab);
    }
    const node = document.getElementById(item.target);
    node?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const scenario = demoPath === "drift" ? "HTTPS Handler" : "Connected Sensor Gateway";

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand">
          <span className="brand-name">Techgium</span>
          <h1>Security Analysis Workbench</h1>
          <span className="engine-status">Analysis Engine Online</span>
        </div>
        <div className="header-meta">
          <span>
            Scenario <strong>{scenario}</strong>
          </span>
          <label className="option" htmlFor="demo-path">
            Demo path
            <select
              id="demo-path"
              value={demoPath}
              onChange={(event) => applyDemoPath(event.target.value as DemoPath)}
            >
              <option value="baseline">A. Baseline analysis</option>
              <option value="ai">B. AI augmentation</option>
              <option value="drift">C. Architecture vs implementation drift</option>
            </select>
          </label>
        </div>
      </header>

      <div className="app-body">
        <nav className="sidebar" aria-label="Workbench">
          <div className="sidebar-label">Workspace</div>
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              className={navId === item.id ? "nav-item active" : "nav-item"}
              aria-label={item.aria}
              onClick={() => openNav(item)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <main className="workspace">
          <section className="hero">
            <h2>CONNECTED SENSOR GATEWAY</h2>
            <p className="subtitle">Security Analysis</p>
            <div className="meta-row">
              <span>
                Architecture <strong>{componentCount ?? "—"}</strong> components
              </span>
              <span>
                <strong>{interfaceCount ?? "—"}</strong> interfaces
              </span>
              <span>
                <strong>{flowCount ?? "—"}</strong> flows
              </span>
            </div>
            <ol className="demo-path">
              <li>Project / Scenario</li>
              <li>Architecture Analysis</li>
              <li>Attack Surface</li>
              <li>Threat Model</li>
              <li>AI Augmentation</li>
              <li>Implementation Alignment</li>
              <li>Drift Findings</li>
              <li>Evidence</li>
            </ol>
            <p className="muted">
              Candidate threats, attack surfaces, drift findings, security tests, and validation results are evidence-backed
              analysis outputs. UNKNOWN is not treated as insecure. AI output is an optional proposal layer.
            </p>
          </section>

          <section id="architecture-workspace">
            <div className="split-pane">
              <div className="editor-block panel">
                <label htmlFor="mermaid-editor">Architecture (Mermaid)</label>
                <textarea
                  id="mermaid-editor"
                  value={architecture}
                  onChange={(event) => setArchitecture(event.target.value)}
                  spellCheck={false}
                />
              </div>
              <ArchitectureModel model={model} />
            </div>
            <div className="actions">
              <label className="option" htmlFor="observed-artifact">
                Observed Artifact
                <select
                  id="observed-artifact"
                  value={observedKind}
                  onChange={(event) => setObservedKind(event.target.value as ObservedKind)}
                >
                  <option value="none">None</option>
                  <option value="mermaid">Mermaid</option>
                  <option value="configuration">Configuration</option>
                </select>
              </label>
              {observedKind === "mermaid" ? (
                <label className="option" htmlFor="project-observed-source">
                  Observed source
                  <select
                    id="project-observed-source"
                    value={observedSourceType}
                    onChange={(event) => setObservedSourceType(event.target.value as ObservedSourceType)}
                  >
                    <option value="configuration">Configuration</option>
                    <option value="source_code">Source Code</option>
                  </select>
                </label>
              ) : null}
            </div>
            {observedKind === "mermaid" ? (
              <div className="editor-block">
                <label htmlFor="project-observed-mermaid">Observed Mermaid</label>
                <textarea
                  id="project-observed-mermaid"
                  className="compact-editor"
                  value={observedMermaid}
                  onChange={(event) => setObservedMermaid(event.target.value)}
                  spellCheck={false}
                />
              </div>
            ) : null}
            {observedKind === "configuration" ? (
              <div className="editor-block">
                <label htmlFor="project-observed-config">Observed Configuration (JSON)</label>
                <p className="muted">
                  Optional identity_bindings are explicit configuration mappings, not discovered relationships.
                </p>
                <textarea
                  id="project-observed-config"
                  className="compact-editor"
                  value={observedConfigJson}
                  onChange={(event) => setObservedConfigJson(event.target.value)}
                  spellCheck={false}
                />
              </div>
            ) : null}
            <div className="actions">
              <button
                type="button"
                className="primary-action"
                onClick={() => void run({ run_ai: false, run_evaluation: false, run_validation: false })}
              >
                Analyze
              </button>
              <button
                type="button"
                className="ai-action"
                onClick={() => void run({ run_ai: true, run_evaluation: includeEvaluation, run_validation: false })}
              >
                AI Analysis
              </button>
              <button type="button" onClick={() => void run({ run_ai: false, run_evaluation: false, run_validation: true })}>
                Validate
              </button>
              <button type="button" onClick={() => void runProject()}>
                Analyze Project
              </button>
              <label className="option">
                <input
                  type="checkbox"
                  checked={includeEvaluation}
                  onChange={(event) => setIncludeEvaluation(event.target.checked)}
                />
                Include evaluation with AI Analysis
              </label>
            </div>
            {demoPath === "baseline" ? (
              <p className="muted">
                Baseline: Analyze or Analyze Project with no observed artifact. Expected gateway counts stay 6 / 4 / 8 / 15
                / 58 / 58 / 117 / 117.
              </p>
            ) : null}
            {demoPath === "ai" ? (
              <p className="muted">AI augmentation: use AI Analysis. The reproducible demo uses MockLLM and does not require a live provider.</p>
            ) : null}
            {demoPath === "drift" ? (
              <p className="muted">
                Drift: use Analyze Project. The loaded JSON is an explicit IdentityBinding, not a discovered mapping. A drift
                finding is a known-vs-known property mismatch.
              </p>
            ) : null}
            {loading ? <p role="status">Analyzing architecture…</p> : null}
            {projectLoading ? <p role="status">Analyzing project…</p> : null}
            {error ? <p role="alert">{error}</p> : null}
            {projectError ? <p role="alert">{projectError}</p> : null}
            {result && !loading && !projectLoading ? <p role="status">Analysis complete.</p> : null}
          </section>

          {projectDrift ? (
            <section className="drift-block panel" aria-labelledby="project-drift-heading">
              <h2 id="project-drift-heading">Drift Detection</h2>
              <div className="drift-pipeline">
                <span>Architecture</span>
                <span>Correspondence</span>
                <span>Implementation</span>
                <span>Property comparison</span>
                <span>Drift</span>
              </div>
              <p>Findings: {projectDrift.finding_count}</p>
              {projectDrift.enabled ? (
                projectDrift.finding_count === 0 ? (
                  <>
                    <p role="status">No known drift found.</p>
                    <p className="muted">No confirmed property drift in the supplied artifacts. This is not a security proof.</p>
                  </>
                ) : (
                  <DriftFindingsList findings={projectDrift.findings} />
                )
              ) : (
                <p role="status">Drift analysis not performed.</p>
              )}
            </section>
          ) : (
            <div id="project-drift-heading" />
          )}

          <DriftPanel />

          {result ? (
            <div id="results-workspace">
              <section>
                <h2>Analysis Summary</h2>
                <SummaryCards
                  surfaces={result.attack_surfaces.length}
                  threats={result.threats.length}
                  trees={result.attack_trees.length}
                  tests={result.security_tests.length}
                  executed={executed}
                />
              </section>

              <nav className="tabs" aria-label="Results">
                {TABS.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={tab === item.id ? "active" : undefined}
                    onClick={() => {
                      setTab(item.id);
                      setNavId(item.id === "ai" ? "ai" : item.id);
                    }}
                  >
                    {item.label}
                  </button>
                ))}
              </nav>

              {tab === "surfaces" ? (
                <SurfacesPanel
                  surfaces={result.attack_surfaces}
                  selectedId={selectedSurfaceId}
                  onSelect={(surface) => {
                    setSelectedSurfaceId(surface.id);
                    setEvidenceIds(surface.evidence);
                  }}
                />
              ) : null}
              {tab === "threats" ? (
                <ThreatsPanel
                  threats={result.threats}
                  selectedId={selectedThreatId}
                  onSelect={(threat) => {
                    setSelectedThreatId(threat.id);
                    setEvidenceIds(threat.evidence);
                  }}
                />
              ) : null}
              {tab === "evidence" ? (
                <EvidencePanel
                  evidenceIds={selectedEvidenceNote}
                  catalog={catalog}
                  entityId={selectedSurfaceId ?? selectedThreatId ?? selectedTreeId ?? selectedTestId}
                />
              ) : null}
              {tab === "trees" ? (
                <TreesPanel
                  trees={result.attack_trees}
                  selectedId={selectedTreeId}
                  onSelect={(tree) => {
                    setSelectedTreeId(tree.id);
                    const root = tree.nodes.find((node) => node.id === tree.root_goal) ?? tree.nodes[0];
                    setEvidenceIds(root?.evidence ?? []);
                  }}
                />
              ) : null}
              {tab === "tests" ? (
                <TestsPanel
                  tests={result.security_tests}
                  selectedId={selectedTestId}
                  onSelect={(test) => {
                    setSelectedTestId(test.id);
                    setEvidenceIds(test.evidence);
                  }}
                />
              ) : null}
              {tab === "validation" ? (
                <ValidationPanel
                  requested={lastFlags.run_validation}
                  results={result.test_results}
                  onSelect={(item) => setEvidenceIds(item.evidence)}
                />
              ) : null}
              {tab === "ai" ? <AIPanel analysis={result.ai_analysis} requested={lastFlags.run_ai} /> : null}
              {tab === "evaluation" ? (
                <EvaluationPanel report={result.evaluation} requested={lastFlags.run_evaluation} />
              ) : null}
            </div>
          ) : (
            <p className="empty-state">Run an analysis to populate the security model.</p>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
