export type ObservedSourceType = "configuration" | "source_code";

export type DriftEvidenceLocation = {
  line_start: number | null;
  line_end: number | null;
  column_start: number | null;
  column_end: number | null;
};

export type DriftEvidence = {
  evidence_id: string;
  source_type: string;
  artifact: string;
  location: DriftEvidenceLocation | null;
  excerpt: string | null;
  extraction_method: string;
  confidence: number;
};

export type DriftFinding = {
  id: string;
  entity_id: string;
  property_name: string;
  expected: string;
  observed: string;
  architecture_evidence_id: string;
  implementation_evidence_id: string;
  severity: string;
  confidence: number;
  assumptions: string[];
  status: string;
  reason?: string;
  architecture_entity_id?: string | null;
  implementation_entity_id?: string | null;
  identity_binding_id?: string | null;
  identity_binding_evidence_ids?: string[];
  architecture_evidence?: DriftEvidence | null;
  implementation_evidence?: DriftEvidence | null;
};

export type DriftAnalyzeRequest = {
  intended_text: string;
  observed_text?: string;
  observed_configuration?: import("./project").ConfigurationArtifact;
  observed_artifact_type?: "mermaid" | "configuration";
  intended_artifact_name?: string;
  observed_artifact_name?: string;
  observed_source_type: ObservedSourceType;
};

export type DriftAnalyzeResponse = {
  findings: DriftFinding[];
  finding_count: number;
  intended_component_count: number;
  observed_component_count: number;
  intended_interface_count: number;
  observed_interface_count: number;
  intended_datastore_count: number;
  observed_datastore_count: number;
};
