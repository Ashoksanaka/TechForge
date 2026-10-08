import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { analyzeArchitecture, analyzeProject, detectDrift } from "./api/client";
import { GATEWAY_MERMAID } from "./data/gateway";
import { sampleAnalysis } from "./test/fixtures";
import type { AIAnalysisResult, EvaluationReport, TestResult } from "./types/analysis";
import type { DriftFinding } from "./types/drift";
import type { ProjectAnalyzeResponse } from "./types/project";

vi.mock("./api/client", () => ({
  analyzeArchitecture: vi.fn(),
  detectDrift: vi.fn(),
  analyzeProject: vi.fn(),
}));

const analyze = vi.mocked(analyzeArchitecture);
const detect = vi.mocked(detectDrift);
const project = vi.mocked(analyzeProject);

describe("Security Analysis Workbench", () => {
  beforeEach(() => {
    analyze.mockReset();
    detect.mockReset();
    project.mockReset();
  });

  it("renders the workbench title and editor controls", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Security Analysis Workbench" })).toBeInTheDocument();
    expect(screen.getByLabelText(/Architecture \(Mermaid\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze Project" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AI Analysis" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Validate" })).toBeInTheDocument();
    expect(screen.getByLabelText(/Architecture \(Mermaid\)/)).toHaveValue(GATEWAY_MERMAID);
    expect(screen.getByLabelText("Demo path")).toBeInTheDocument();
  });

  it("loads the drift demo path into Analyze Project inputs", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.selectOptions(screen.getByLabelText("Demo path"), "drift");
    const architecture = screen.getByLabelText(/Architecture \(Mermaid\)/) as HTMLTextAreaElement;
    const config = screen.getByLabelText("Observed Configuration (JSON)") as HTMLTextAreaElement;
    expect(architecture.value).toContain("HTTPS Handler");
    expect(config.value).toContain("identity_bindings");
  });

  it("sends Analyze with all flags false", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    expect(analyze).toHaveBeenCalledWith(
      expect.objectContaining({
        run_ai: false,
        run_evaluation: false,
        run_validation: false,
      }),
    );
  });

  it("shows loading then summary counts", async () => {
    const user = userEvent.setup();
    let resolve!: (value: ReturnType<typeof sampleAnalysis>) => void;
    analyze.mockImplementation(
      () =>
        new Promise((r) => {
          resolve = r;
        }),
    );
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    expect(screen.getByRole("status")).toHaveTextContent("Analyzing architecture");
    resolve(sampleAnalysis());
    await waitFor(() => expect(screen.getAllByText("Candidate Threats").length).toBeGreaterThanOrEqual(1));
    expect(screen.getAllByText("Attack Surfaces").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/vulnerabilit/i)).not.toBeInTheDocument();
  });

  it("shows error state without stack traces", async () => {
    const user = userEvent.setup();
    const { ApiError } = await import("./types/analysis");
    analyze.mockRejectedValue(new ApiError(400, "malformed_architecture", "Architecture could not be parsed."));
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Architecture could not be parsed.");
    expect(screen.queryByText(/Traceback/)).not.toBeInTheDocument();
  });

  it("displays UNKNOWN for unknown authentication and encryption", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await screen.findByText("MQTT Service");
    expect(screen.getAllByText("UNKNOWN").length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText(/unencrypted/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/disabled/i)).not.toBeInTheDocument();
  });

  it("expands threat detail with evidence IDs", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await user.click(screen.getByRole("button", { name: "Threats" }));
    await user.click(screen.getByText("MQTT spoofing"));
    expect(
      screen.getByText((_, node) => node?.tagName === "P" && (node.textContent ?? "").includes("Evidence IDs.") && (node.textContent ?? "").includes("ev-1")),
    ).toBeInTheDocument();
    expect(screen.getByText("candidate")).toBeInTheDocument();
  });

  it("shows evidence excerpt or No excerpt available", async () => {
    const user = userEvent.setup();
    const data = sampleAnalysis();
    data.threats[0].evidence = ["ev-1", "ev-missing"];
    analyze.mockResolvedValue(data);
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await user.click(screen.getByRole("button", { name: "Threats" }));
    await user.click(screen.getByText("MQTT spoofing"));
    await user.click(screen.getByRole("button", { name: "Evidence" }));
    expect(screen.getByText("Cloud -->|MQTT| MQTT")).toBeInTheDocument();
    expect(screen.getByText("No excerpt available")).toBeInTheDocument();
  });

  it("shows AND/OR on attack trees", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await user.click(screen.getByRole("button", { name: "Trees" }));
    await user.click(screen.getByText("th-1"));
    expect(screen.getAllByText("OR").length).toBeGreaterThan(0);
    expect(screen.getByText("GOAL")).toBeInTheDocument();
    expect(screen.getByText("ACTION")).toBeInTheDocument();
    expect(screen.getByText("CONDITION")).toBeInTheDocument();
  });

  it("labels security tests NOT RUN", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await user.click(screen.getByRole("button", { name: "Tests" }));
    expect(screen.getByText("NOT RUN")).toBeInTheDocument();
    expect(screen.getAllByText(/0 executed/).length).toBeGreaterThan(0);
  });

  it("explains INCONCLUSIVE without calling it a failure", async () => {
    const user = userEvent.setup();
    const result: TestResult = {
      id: "r1",
      test: "test-1",
      status: "inconclusive",
      observations: ["Insufficient evidence"],
      artifacts: [],
      coverage: null,
      evidence: [],
    };
    analyze.mockResolvedValue(sampleAnalysis({ test_results: [result] }));
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Validate" }));
    await user.click(screen.getByRole("button", { name: "Validation" }));
    expect(screen.getByText("INCONCLUSIVE")).toBeInTheDocument();
    expect(screen.getByText(/insufficient to determine the property/i)).toBeInTheDocument();
    expect(screen.queryByText(/INCONCLUSIVE is a failure/i)).not.toBeInTheDocument();
  });

  it("shows Validation not requested after Analyze", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    await user.click(screen.getByRole("button", { name: "Validation" }));
    expect(screen.getByText("Validation not requested.")).toBeInTheDocument();
  });

  it("keeps AI proposals separate and shows evaluation proxy labels", async () => {
    const user = userEvent.setup();
    const ai: AIAnalysisResult = {
      threat_proposals: [
        {
          framework: "STRIDE",
          category: "tampering",
          title: "Flash tamper proposal",
          description: "Firmware flash may be writable.",
          target: "Flash",
          attack_surface: null,
          confidence: 0.2,
          assumptions: ["Update path exists"],
          rationale: "Firmware update edge is present",
          evidence_refs: ["ev-1"],
        },
      ],
      attack_path_proposals: [],
      test_proposals: [],
      provenance: {
        provider: "mock",
        model: "mock",
        prompt_version: "v1",
        reasoning_effort: "high",
        timestamp: "2026-01-01T00:00:00Z",
        source_model_version: null,
      },
      errors: [],
    };
    const evaluation: EvaluationReport = {
      baseline_threat_count: 1,
      ai_threat_proposal_count: 1,
      accepted_ai_threat_count: 1,
      rejected_ai_threat_count: 0,
      duplicate_ai_threat_count: 0,
      baseline_attack_tree_count: 1,
      ai_attack_path_count: 0,
      accepted_ai_attack_path_count: 0,
      rejected_ai_attack_path_count: 0,
      duplicate_ai_attack_path_count: 0,
      baseline_test_count: 1,
      ai_test_proposal_count: 0,
      accepted_ai_test_count: 0,
      rejected_ai_test_count: 0,
      duplicate_ai_test_count: 0,
      ai_additive_candidate_count: 1,
      ai_additive_value_rate: 1,
      ai_duplicate_rate: 0,
      evidence_validation_rate: 1,
      valid_evidence_references: 1,
      invalid_evidence_references: 0,
      schema_validation_rate: 1,
      safety_rejection_count: 0,
      safety_rejection_rate: 0,
      unsupported_entity_rate: 0,
      unknown_semantics_violation_count: 0,
      concept_coverage: 0.5,
      failure_categories: {
        schema_invalid: 0,
        invalid_evidence: 0,
        invalid_reference: 0,
        unsafe: 0,
        unsupported_status: 0,
        unsupported_framework: 0,
        unsupported_test_type: 0,
        malformed_response: 0,
        provider_error: 0,
        unknown_semantics: 0,
        duplicate: 0,
      },
      provider_available: true,
      provider: "mock",
      model: "mock",
      prompt_versions: "v1",
    };
    analyze.mockResolvedValue(sampleAnalysis({ ai_analysis: ai, evaluation }));
    render(<App />);
    await user.click(screen.getByLabelText("Include evaluation with AI Analysis"));
    await user.click(screen.getByRole("button", { name: "AI Analysis" }));
    expect(analyze).toHaveBeenCalledWith(expect.objectContaining({ run_ai: true, run_evaluation: true }));
    await user.click(screen.getByRole("button", { name: "AI Proposals" }));
    expect(screen.getByRole("heading", { name: "AI Proposals" })).toBeInTheDocument();
    expect(screen.getByText(/not merged into deterministic security findings/i)).toBeInTheDocument();
    expect(screen.getByText("Flash tamper proposal")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Evaluation" }));
    expect(screen.getByText("Additive candidate rate")).toBeInTheDocument();
    expect(screen.getByText("Concept coverage")).toBeInTheDocument();
    expect(screen.queryByText("AI accuracy")).not.toBeInTheDocument();
    expect(screen.queryByText("Recall")).not.toBeInTheDocument();
    expect(screen.getByText(/evaluation proxies/i)).toBeInTheDocument();
  });

  it("does not hide baseline when AI errors are present", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(
      sampleAnalysis({
        ai_analysis: {
          threat_proposals: [],
          attack_path_proposals: [],
          test_proposals: [],
          provenance: {
            provider: "nvidia",
            model: "kimi",
            prompt_version: "v1",
            reasoning_effort: "high",
            timestamp: "2026-01-01T00:00:00Z",
            source_model_version: null,
          },
          errors: [{ code: "provider_unavailable", message: "NVIDIA unavailable" }],
        },
      }),
    );
    render(<App />);
    await user.click(screen.getByRole("button", { name: "AI Analysis" }));
    expect(screen.getByText("Candidate Threats")).toBeInTheDocument();
    expect(screen.getByText("MQTT Service")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "AI Proposals" }));
    expect(screen.getByText("AI analysis unavailable. Deterministic analysis is still available.")).toBeInTheDocument();
  });
});

function projectAnalysis(overrides: Partial<ProjectAnalyzeResponse> = {}): ProjectAnalyzeResponse {
  const { ai_analysis: _ai, evaluation: _eval, ...analysis } = sampleAnalysis();
  return {
    analysis,
    drift_enabled: false,
    drift_finding_count: 0,
    drift_findings: [],
    ...overrides,
  };
}

function protocolFinding(overrides: Partial<DriftFinding> = {}): DriftFinding {
  return {
    id: "drift_App__interface_protocol",
    entity_id: "App__interface",
    property_name: "protocol",
    expected: "HTTPS",
    observed: "HTTP",
    architecture_evidence_id: "ev_1",
    implementation_evidence_id: "cfg_1",
    severity: "unknown",
    confidence: 0.5,
    assumptions: [],
    status: "candidate",
    reason: "Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
    architecture_evidence: {
      evidence_id: "ev_1",
      source_type: "architecture",
      artifact: "architecture.mmd",
      location: null,
      excerpt: null,
      extraction_method: "parser",
      confidence: 0.8,
    },
    implementation_evidence: {
      evidence_id: "cfg_1",
      source_type: "configuration",
      artifact: "observed.json",
      location: null,
      excerpt: null,
      extraction_method: "parser",
      confidence: 0.8,
    },
    ...overrides,
  };
}

describe("Project Analysis", () => {
  beforeEach(() => {
    analyze.mockReset();
    detect.mockReset();
    project.mockReset();
  });

  it("calls analyzeProject for Analyze Project", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(project).toHaveBeenCalledTimes(1);
    expect(analyze).not.toHaveBeenCalled();
  });

  it("sends analysis-only intended_text without observed artifacts", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(project).toHaveBeenCalledWith(
      expect.objectContaining({
        intended_text: GATEWAY_MERMAID,
      }),
    );
    const payload = project.mock.calls[0][0];
    expect(payload.observed_mermaid_text).toBeUndefined();
    expect(payload.observed_configuration).toBeUndefined();
  });

  it("sends observed mermaid text", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis({ drift_enabled: true }));
    render(<App />);
    await user.selectOptions(screen.getByLabelText("Observed Artifact"), "mermaid");
    fireEvent.change(screen.getByLabelText("Observed Mermaid"), {
      target: { value: "flowchart LR\nApp[HTTP Application]" },
    });
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(project).toHaveBeenCalledWith(
      expect.objectContaining({
        observed_mermaid_text: expect.stringContaining("HTTP Application"),
        observed_source_type: "configuration",
      }),
    );
    expect(project.mock.calls[0][0].observed_configuration).toBeUndefined();
  });

  it("sends parsed configuration JSON", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis({ drift_enabled: true }));
    render(<App />);
    await user.selectOptions(screen.getByLabelText("Observed Artifact"), "configuration");
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    const payload = project.mock.calls[0][0];
    expect(payload.observed_configuration).toEqual(
      expect.objectContaining({
        interfaces: [expect.objectContaining({ id: "App__interface", protocol: "HTTP", encrypted: "disabled" })],
      }),
    );
    expect(payload.observed_source_type).toBe("configuration");
    expect(payload.observed_mermaid_text).toBeUndefined();
  });

  it("shows a JSON error without calling the API", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.selectOptions(screen.getByLabelText("Observed Artifact"), "configuration");
    fireEvent.change(screen.getByLabelText("Observed Configuration (JSON)"), {
      target: { value: "{not-json" },
    });
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(project).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("Configuration JSON is invalid.");
  });

  it("maps Observed source to source_code for Mermaid", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis({ drift_enabled: true }));
    render(<App />);
    await user.selectOptions(screen.getByLabelText("Observed Artifact"), "mermaid");
    await user.selectOptions(screen.getByLabelText("Observed source"), "source_code");
    fireEvent.change(screen.getByLabelText("Observed Mermaid"), {
      target: { value: "flowchart LR\nA[X]" },
    });
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(project).toHaveBeenCalledWith(expect.objectContaining({ observed_source_type: "source_code" }));
  });

  it("renders existing analysis sections from the project response", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(await screen.findAllByText("Candidate Threats")).not.toHaveLength(0);
    expect(screen.getAllByText("Attack Surfaces").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("MQTT Service")).toBeInTheDocument();
  });

  it("renders drift not performed for analysis-only", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis({ drift_enabled: false, drift_finding_count: 0 }));
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(await screen.findByText("Drift analysis not performed.")).toBeInTheDocument();
  });

  it("renders no known drift found when enabled with zero findings", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(projectAnalysis({ drift_enabled: true, drift_finding_count: 0, drift_findings: [] }));
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(await screen.findByText("No known drift found.")).toBeInTheDocument();
    expect(screen.queryByText(/system is secure/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/no vulnerabilities/i)).not.toBeInTheDocument();
  });

  it("renders HTTPS to HTTP findings through the drift cards", async () => {
    const user = userEvent.setup();
    project.mockResolvedValue(
      projectAnalysis({
        drift_enabled: true,
        drift_finding_count: 2,
        drift_findings: [
          protocolFinding(),
          protocolFinding({
            id: "drift_App__interface_encryption",
            property_name: "encryption",
            expected: "enabled",
            observed: "disabled",
            reason:
              "Architecture evidence states encryption=enabled, while implementation/configuration evidence states encryption=disabled.",
          }),
        ],
      }),
    );
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze Project" }));
    expect(await screen.findByText(/Expected: HTTPS → Observed: HTTP/)).toBeInTheDocument();
    expect(screen.getByText(/Expected: enabled → Observed: disabled/)).toBeInTheDocument();
    expect(screen.getAllByText("Architecture Evidence").length).toBeGreaterThanOrEqual(2);
  });

  it("keeps Analyze on /api/analyze", async () => {
    const user = userEvent.setup();
    analyze.mockResolvedValue(sampleAnalysis());
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    expect(analyze).toHaveBeenCalled();
    expect(project).not.toHaveBeenCalled();
  });

  it("keeps Detect Drift on detectDrift", async () => {
    const user = userEvent.setup();
    detect.mockResolvedValue({
      findings: [],
      finding_count: 0,
      intended_component_count: 0,
      observed_component_count: 0,
      intended_interface_count: 0,
      observed_interface_count: 0,
      intended_datastore_count: 0,
      observed_datastore_count: 0,
    });
    render(<App />);
    fireEvent.change(screen.getByLabelText("Observed Implementation / Configuration"), {
      target: { value: "flowchart LR\nApp[HTTP Application]" },
    });
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(detect).toHaveBeenCalled();
    expect(project).not.toHaveBeenCalled();
  });

  it("does not mention Gemini or NVIDIA in the project workflow", () => {
    render(<App />);
    expect(document.body.textContent?.toLowerCase()).not.toMatch(/gemini|nvidia/);
  });
});
