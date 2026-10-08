import { afterEach, describe, expect, it, vi } from "vitest";
import { analyzeArchitecture, analyzeProject, detectDrift } from "./client";
import { ApiError } from "../types/analysis";

describe("analyzeArchitecture", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("parses 400 error envelopes", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        json: async () => ({ error: { code: "malformed_architecture", message: "Architecture could not be parsed." } }),
      }),
    );
    await expect(analyzeArchitecture({ architecture: "bad" })).rejects.toMatchObject({
      code: "malformed_architecture",
      message: "Architecture could not be parsed.",
    });
  });

  it("maps network failures", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new TypeError("Failed to fetch")),
    );
    await expect(analyzeArchitecture({ architecture: "x" })).rejects.toBeInstanceOf(ApiError);
  });
});

describe("detectDrift", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("posts intended and observed text to /api/drift", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        findings: [],
        finding_count: 0,
        intended_component_count: 1,
        observed_component_count: 1,
        intended_interface_count: 1,
        observed_interface_count: 1,
        intended_datastore_count: 0,
        observed_datastore_count: 0,
      }),
    });
    vi.stubGlobal("fetch", fetchMock);
    await detectDrift({
      intended_text: "intended",
      observed_text: "observed",
      observed_source_type: "configuration",
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/drift",
      expect.objectContaining({
        method: "POST",
        body: expect.stringContaining("intended_text"),
      }),
    );
    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.intended_text).toBe("intended");
    expect(body.observed_text).toBe("observed");
    expect(body.observed_source_type).toBe("configuration");
    expect(body.observed_configuration).toBeUndefined();
  });

  it("posts observed_configuration instead of mermaid when bindings are supplied", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        findings: [],
        finding_count: 0,
        intended_component_count: 1,
        observed_component_count: 0,
        intended_interface_count: 1,
        observed_interface_count: 1,
        intended_datastore_count: 0,
        observed_datastore_count: 0,
      }),
    });
    vi.stubGlobal("fetch", fetchMock);
    await detectDrift({
      intended_text: "intended",
      observed_source_type: "configuration",
      observed_configuration: {
        interfaces: [],
        identity_bindings: [{ architecture_entity_id: "Handler__interface", implementation_entity_id: "handle_request__interface" }],
      },
    });
    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.observed_artifact_type).toBe("configuration");
    expect(body.observed_configuration.identity_bindings).toHaveLength(1);
    expect(body.observed_text).toBeUndefined();
  });
});

describe("analyzeProject", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("posts analysis-only bodies to /api/project/analyze", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        analysis: { system: { id: "s", name: "n", description: null, version: "1" } },
        drift_enabled: false,
        drift_finding_count: 0,
        drift_findings: [],
      }),
    });
    vi.stubGlobal("fetch", fetchMock);
    await analyzeProject({ intended_text: "flowchart LR\nA[X]" });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/project/analyze",
      expect.objectContaining({ method: "POST" }),
    );
    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.intended_text).toContain("flowchart");
    expect(body.observed_mermaid_text).toBeUndefined();
    expect(body.observed_configuration).toBeUndefined();
  });

  it("never sends both observed forms", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ analysis: {}, drift_enabled: true, drift_finding_count: 0, drift_findings: [] }),
    });
    vi.stubGlobal("fetch", fetchMock);
    await analyzeProject({
      intended_text: "intended",
      observed_mermaid_text: "obs",
      observed_configuration: { interfaces: [] },
      observed_source_type: "configuration",
    });
    const body = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(body.observed_configuration).toEqual({ interfaces: [] });
    expect(body.observed_mermaid_text).toBeUndefined();
  });
});
