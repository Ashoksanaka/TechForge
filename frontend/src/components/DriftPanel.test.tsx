import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { detectDrift } from "../api/client";
import { DriftPanel } from "./DriftPanel";
import { GATEWAY_MERMAID } from "../data/gateway";
import type { DriftAnalyzeResponse, DriftEvidence, DriftFinding } from "../types/drift";

vi.mock("../api/client", () => ({
  detectDrift: vi.fn(),
}));

const detect = vi.mocked(detectDrift);

function evidence(overrides: Partial<DriftEvidence> = {}): DriftEvidence {
  return {
    evidence_id: "ev_1",
    source_type: "architecture",
    artifact: "architecture.mmd",
    location: { line_start: 2, line_end: 2, column_start: null, column_end: null },
    excerpt: null,
    extraction_method: "parser",
    confidence: 0.8,
    ...overrides,
  };
}

function finding(overrides: Partial<DriftFinding> = {}): DriftFinding {
  return {
    id: "drift_App__interface_protocol",
    entity_id: "App__interface",
    property_name: "protocol",
    expected: "HTTPS",
    observed: "HTTP",
    architecture_evidence_id: "ev_1",
    implementation_evidence_id: "cfg_interface_App__interface",
    severity: "unknown",
    confidence: 0.5,
    assumptions: ["This is a candidate mismatch."],
    status: "candidate",
    reason:
      "Architecture evidence states protocol=HTTPS, while implementation/configuration evidence states protocol=HTTP.",
    architecture_evidence: evidence(),
    implementation_evidence: evidence({
      evidence_id: "cfg_interface_App__interface",
      source_type: "configuration",
      artifact: "observed.json",
      location: null,
    }),
    ...overrides,
  };
}

function sampleDrift(overrides: Partial<DriftAnalyzeResponse> = {}): DriftAnalyzeResponse {
  return {
    findings: [
      finding(),
      finding({
        id: "drift_App__interface_encryption",
        property_name: "encryption",
        expected: "enabled",
        observed: "disabled",
        reason:
          "Architecture evidence states encryption=enabled, while implementation/configuration evidence states encryption=disabled.",
      }),
    ],
    finding_count: 2,
    intended_component_count: 1,
    observed_component_count: 1,
    intended_interface_count: 1,
    observed_interface_count: 1,
    intended_datastore_count: 0,
    observed_datastore_count: 0,
    ...overrides,
  };
}

const OBSERVED = `flowchart LR
    App[HTTP Application]
    Internet[Internet]
    App --> Internet
`;

function fillObserved() {
  fireEvent.change(screen.getByLabelText("Observed Implementation / Configuration"), {
    target: { value: OBSERVED },
  });
}

async function detectAndWait(payload: DriftAnalyzeResponse = sampleDrift()) {
  const user = userEvent.setup();
  detect.mockResolvedValue(payload);
  render(<DriftPanel />);
  fillObserved();
  await user.click(screen.getByRole("button", { name: "Detect Drift" }));
  await screen.findByText("Drift Results");
  return user;
}

describe("Drift Detection", () => {
  beforeEach(() => {
    detect.mockReset();
  });

  it("sends Detect Drift to detectDrift with both texts and configuration", async () => {
    const user = userEvent.setup();
    detect.mockResolvedValue(sampleDrift());
    render(<DriftPanel />);
    fillObserved();
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(detect).toHaveBeenCalledWith(
      expect.objectContaining({
        intended_text: GATEWAY_MERMAID.trim(),
        observed_text: OBSERVED.trim(),
        observed_source_type: "configuration",
      }),
    );
  });

  it("maps Source Code to source_code", async () => {
    const user = userEvent.setup();
    detect.mockResolvedValue(sampleDrift());
    render(<DriftPanel />);
    fillObserved();
    await user.selectOptions(screen.getByLabelText("Source"), "source_code");
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(detect).toHaveBeenCalledWith(expect.objectContaining({ observed_source_type: "source_code" }));
  });

  it("renders reason, expected, observed, and evidence ids", async () => {
    await detectAndWait();
    expect(
      screen.getByText(
        /Architecture evidence states protocol=HTTPS, while implementation\/configuration evidence states protocol=HTTP/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(/Expected: HTTPS → Observed: HTTP/)).toBeInTheDocument();
    expect(screen.getByText(/Expected: enabled → Observed: disabled/)).toBeInTheDocument();
    expect(screen.getAllByText("ev_1").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("cfg_interface_App__interface").length).toBeGreaterThanOrEqual(1);
    const sides = document.querySelectorAll(".drift-evidence-side");
    expect(sides[0]).toHaveTextContent("Architecture");
    expect(sides[1]).toHaveTextContent("Implementation Evidence");
    expect(sides[1]).toHaveTextContent("Configuration");
    expect(screen.getAllByText("No excerpt available.").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("candidate").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/vulnerabilit/i)).not.toBeInTheDocument();
  });

  it("renders Source Code source type", async () => {
    await detectAndWait(
      sampleDrift({
        findings: [
          finding({
            implementation_evidence: evidence({
              evidence_id: "src_1",
              source_type: "source_code",
              artifact: "app.c",
              excerpt: "listen(80)",
            }),
          }),
        ],
        finding_count: 1,
      }),
    );
    const sides = document.querySelectorAll(".drift-evidence-side");
    expect(sides[1]).toHaveTextContent("Source Code");
    expect(screen.getByText("listen(80)")).toBeInTheDocument();
  });

  it("shows configuration binding provenance when IdentityBinding IDs are present", async () => {
    await detectAndWait(
      sampleDrift({
        findings: [
          finding({
            architecture_entity_id: "TLS__interface",
            implementation_entity_id: "src_tls",
            identity_binding_id: "cfg_bind_TLS__interface_src_tls_interface",
            identity_binding_evidence_ids: ["cfg_bind_ev_cfg_bind_TLS__interface_src_tls_interface"],
          }),
        ],
        finding_count: 1,
      }),
    );
    expect(screen.getByText("Configuration Binding Evidence")).toBeInTheDocument();
    expect(screen.getByText("cfg_bind_TLS__interface_src_tls_interface")).toBeInTheDocument();
    expect(screen.getAllByText("src_tls").length).toBeGreaterThan(0);
  });

  it("renders zero findings copy", async () => {
    await detectAndWait(sampleDrift({ findings: [], finding_count: 0 }));
    expect(screen.getByText(/No confirmed drift found/)).toBeInTheDocument();
    expect(screen.queryByText(/system is secure/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/no vulnerabilities/i)).not.toBeInTheDocument();
  });

  it("displays UNKNOWN without rewriting it", async () => {
    await detectAndWait(
      sampleDrift({
        findings: [finding({ property_name: "encryption", expected: "unknown", observed: "unknown" })],
        finding_count: 1,
      }),
    );
    expect(screen.getByText(/Expected: UNKNOWN → Observed: UNKNOWN/)).toBeInTheDocument();
    expect(screen.queryByText(/disabled/i)).not.toBeInTheDocument();
  });

  it("keeps needs_review status unchanged", async () => {
    await detectAndWait(
      sampleDrift({
        findings: [finding({ status: "needs_review" })],
        finding_count: 1,
      }),
    );
    expect(screen.getByText("needs_review")).toBeInTheDocument();
    expect(screen.queryByText(/confirmed/i)).not.toBeInTheDocument();
  });

  it("shows API errors without crashing", async () => {
    const user = userEvent.setup();
    const { ApiError } = await import("../types/analysis");
    detect.mockRejectedValue(new ApiError(400, "malformed_node", "Malformed node syntax."));
    render(<DriftPanel />);
    fillObserved();
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Malformed node syntax.");
  });

  it("does not call the API when observed input is empty", async () => {
    const user = userEvent.setup();
    render(<DriftPanel />);
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(detect).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/both be provided/i);
  });

  it("does not mention Gemini or NVIDIA", () => {
    render(<DriftPanel />);
    expect(document.body.textContent?.toLowerCase()).not.toMatch(/gemini|nvidia/);
  });

  it("submits explicit identity_bindings configuration JSON", async () => {
    const user = userEvent.setup();
    detect.mockResolvedValue(
      sampleDrift({
        findings: [
          finding({
            identity_binding_id: "cfg_bind_Handler__interface_handle_request__interface_interface",
            architecture_entity_id: "Handler__interface",
            implementation_entity_id: "handle_request__interface",
            identity_binding_evidence_ids: ["cfg_bind_ev_x"],
          }),
        ],
        finding_count: 1,
      }),
    );
    render(<DriftPanel />);
    fireEvent.change(screen.getByLabelText("Optional configuration JSON (explicit identity_bindings)"), {
      target: {
        value: JSON.stringify({
          interfaces: [{ id: "handle_request__interface", protocol: "HTTPS", encrypted: "disabled" }],
          identity_bindings: [
            {
              architecture_entity_id: "Handler__interface",
              implementation_entity_id: "handle_request__interface",
              implementation_kind: "interface",
            },
          ],
        }),
      },
    });
    await user.click(screen.getByRole("button", { name: "Detect Drift" }));
    expect(detect).toHaveBeenCalledWith(
      expect.objectContaining({
        observed_configuration: expect.objectContaining({
          identity_bindings: [expect.objectContaining({ architecture_entity_id: "Handler__interface" })],
        }),
      }),
    );
    expect(await screen.findByText("Configuration Binding Evidence")).toBeInTheDocument();
  });
});
