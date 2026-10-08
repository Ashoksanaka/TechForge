import type { AnalysisResponse } from "./analysis";
import type { DriftFinding, ObservedSourceType } from "./drift";

export type ConfigurationArtifact = {
  components?: unknown[];
  interfaces?: unknown[];
  datastores?: unknown[];
  identity_bindings?: unknown[];
};

export type ProjectAnalyzeRequest = {
  intended_text: string;
  intended_artifact_name?: string;
  observed_mermaid_text?: string;
  observed_configuration?: ConfigurationArtifact;
  observed_source_type?: ObservedSourceType;
  observed_artifact_name?: string;
};

export type ProjectAnalysisView = Omit<AnalysisResponse, "ai_analysis" | "evaluation">;

export type ProjectAnalyzeResponse = {
  analysis: ProjectAnalysisView;
  drift_enabled: boolean;
  drift_finding_count: number;
  drift_findings: DriftFinding[];
};
