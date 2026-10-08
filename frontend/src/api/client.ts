import type { AnalysisResponse, AnalyzeRequest } from "../types/analysis";
import { ApiError } from "../types/analysis";
import type { DriftAnalyzeRequest, DriftAnalyzeResponse } from "../types/drift";
import type { ProjectAnalyzeRequest, ProjectAnalyzeResponse } from "../types/project";

export async function analyzeArchitecture(request: AnalyzeRequest): Promise<AnalysisResponse> {
  return postJson<AnalysisResponse>(
    "/api/analyze",
    {
      architecture: request.architecture,
      artifact_name: request.artifact_name ?? "architecture.mmd",
      run_ai: request.run_ai ?? false,
      run_evaluation: request.run_evaluation ?? false,
      run_validation: request.run_validation ?? false,
    },
    "Architecture could not be parsed.",
    "Analysis failed.",
  );
}

export async function detectDrift(request: DriftAnalyzeRequest): Promise<DriftAnalyzeResponse> {
  const body: Record<string, unknown> = {
    intended_text: request.intended_text,
    intended_artifact_name: request.intended_artifact_name ?? "architecture.mmd",
    observed_artifact_name: request.observed_artifact_name ?? "observed.mmd",
    observed_source_type: request.observed_source_type,
  };
  if (request.observed_configuration != null) {
    body.observed_artifact_type = "configuration";
    body.observed_configuration = request.observed_configuration;
    body.observed_source_type = "configuration";
  } else {
    body.observed_text = request.observed_text;
    if (request.observed_artifact_type) {
      body.observed_artifact_type = request.observed_artifact_type;
    }
  }
  return postJson<DriftAnalyzeResponse>(
    "/api/drift",
    body,
    "Request could not be parsed.",
    "Drift detection failed.",
  );
}

export async function analyzeProject(request: ProjectAnalyzeRequest): Promise<ProjectAnalyzeResponse> {
  const body: Record<string, unknown> = {
    intended_text: request.intended_text,
    intended_artifact_name: request.intended_artifact_name ?? "architecture.mmd",
    observed_artifact_name: request.observed_artifact_name ?? "observed.mmd",
  };
  if (request.observed_configuration != null) {
    body.observed_configuration = request.observed_configuration;
    body.observed_source_type = request.observed_source_type ?? "configuration";
  } else if (request.observed_mermaid_text != null) {
    body.observed_mermaid_text = request.observed_mermaid_text;
    if (request.observed_source_type) {
      body.observed_source_type = request.observed_source_type;
    }
  }
  return postJson<ProjectAnalyzeResponse>(
    "/api/project/analyze",
    body,
    "Request could not be parsed.",
    "Project analysis failed.",
  );
}

async function postJson<T>(
  url: string,
  body: unknown,
  parseFallback: string,
  failFallback: string,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network_error", "Unable to reach the analysis service.");
  }
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError(response.status, "invalid_json", "The analysis service returned a non-JSON response.");
  }
  if (!response.ok) {
    throw new ApiError(response.status, parseErrorCode(payload), parseErrorMessage(payload, response.status, parseFallback, failFallback));
  }
  return payload as T;
}

function parseErrorCode(payload: unknown): string {
  if (isRecord(payload) && isRecord(payload.error) && typeof payload.error.code === "string") {
    return payload.error.code;
  }
  return "request_error";
}

function parseErrorMessage(
  payload: unknown,
  status: number,
  parseFallback: string,
  failFallback: string,
): string {
  if (isRecord(payload) && isRecord(payload.error) && typeof payload.error.message === "string") {
    return payload.error.message;
  }
  if (status === 400) {
    return parseFallback;
  }
  if (status === 422) {
    return "The request was invalid.";
  }
  return failFallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
