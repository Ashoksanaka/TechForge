export type AnalyzeRequest = {
  architecture: string;
  artifact_name?: string;
  run_ai?: boolean;
  run_evaluation?: boolean;
  run_validation?: boolean;
};

export type EvidenceLocation = {
  line_start: number | null;
  line_end: number | null;
  column_start: number | null;
  column_end: number | null;
};

export type Evidence = {
  id: string;
  source_type: string;
  artifact: string;
  location: EvidenceLocation | null;
  excerpt: string | null;
  extraction_method: string;
  confidence: number;
};

export type SystemInfo = {
  id: string;
  name: string;
  description: string | null;
  version: string;
};

export type AttackSurface = {
  id: string;
  name: string;
  category: string;
  interface: string | null;
  component: string;
  exposure: string;
  trust_boundary: string | null;
  protocol: string | null;
  authentication: string;
  encryption: string;
  input: boolean;
  output: boolean;
  assets_accessible: string[];
  evidence: string[];
  confidence: number;
};

export type Threat = {
  id: string;
  framework: string;
  category: string;
  title: string;
  description: string;
  target: string;
  attack_surface: string | null;
  severity: string;
  confidence: number;
  status: string;
  evidence: string[];
  mitigations: string[];
  assumptions: string[];
};

export type AttackTreeNode = {
  id: string;
  type: string;
  text: string;
  logic: string | null;
  children: string[];
  evidence: string[];
  confidence: number;
};

export type AttackTree = {
  id: string;
  root_goal: string;
  threat: string;
  nodes: AttackTreeNode[];
  feasibility_score: number;
  confidence: number;
};

export type SecurityTest = {
  id: string;
  threat: string;
  attack_path: string | null;
  type: string;
  target: string;
  objective: string;
  inputs: string[];
  expected_behavior: string;
  status: string;
  evidence: string[];
};

export type TestResult = {
  id: string;
  test: string;
  status: string;
  observations: string[];
  artifacts: string[];
  coverage: number | null;
  evidence: string[];
};

export type CanonicalModel = {
  system: SystemInfo;
  external_entities: Record<string, unknown>[];
  components: Record<string, unknown>[];
  interfaces: Record<string, unknown>[];
  data_flows: Record<string, unknown>[];
  data_stores: Record<string, unknown>[];
  assets: Record<string, unknown>[];
  trust_boundaries: Record<string, unknown>[];
  security_properties: Record<string, unknown>[];
  attack_surfaces: AttackSurface[];
  threats: Threat[];
  attack_trees: AttackTree[];
  security_tests: SecurityTest[];
  test_results: TestResult[];
  evidence: Evidence[];
};

export type AIThreatProposal = {
  framework: string;
  category: string;
  title: string;
  description: string;
  target: string;
  attack_surface: string | null;
  confidence: number;
  assumptions: string[];
  rationale: string;
  evidence_refs: string[];
};

export type AITestProposal = {
  threat: string;
  type: string;
  target: string;
  objective: string;
  inputs: string[];
  expected_behavior: string;
  rationale: string;
  evidence_refs: string[];
};

export type AIAttackPathProposal = {
  threat: string;
  goal: string;
  steps: string[];
  logic: string;
  assumptions: string[];
  evidence_refs: string[];
};

export type AIError = {
  code: string;
  message: string;
};

export type AIProvenance = {
  provider: string;
  model: string;
  prompt_version: string;
  reasoning_effort: string;
  timestamp: string;
  source_model_version: string | null;
};

export type AIAnalysisResult = {
  threat_proposals: AIThreatProposal[];
  attack_path_proposals: AIAttackPathProposal[];
  test_proposals: AITestProposal[];
  provenance: AIProvenance;
  errors: AIError[];
};

export type FailureCategories = {
  schema_invalid: number;
  invalid_evidence: number;
  invalid_reference: number;
  unsafe: number;
  unsupported_status: number;
  unsupported_framework: number;
  unsupported_test_type: number;
  malformed_response: number;
  provider_error: number;
  unknown_semantics: number;
  duplicate: number;
};

export type EvaluationReport = {
  baseline_threat_count: number;
  ai_threat_proposal_count: number;
  accepted_ai_threat_count: number;
  rejected_ai_threat_count: number;
  duplicate_ai_threat_count: number;
  baseline_attack_tree_count: number;
  ai_attack_path_count: number;
  accepted_ai_attack_path_count: number;
  rejected_ai_attack_path_count: number;
  duplicate_ai_attack_path_count: number;
  baseline_test_count: number;
  ai_test_proposal_count: number;
  accepted_ai_test_count: number;
  rejected_ai_test_count: number;
  duplicate_ai_test_count: number;
  ai_additive_candidate_count: number;
  ai_additive_value_rate: number;
  ai_duplicate_rate: number;
  evidence_validation_rate: number;
  valid_evidence_references: number;
  invalid_evidence_references: number;
  schema_validation_rate: number;
  safety_rejection_count: number;
  safety_rejection_rate: number;
  unsupported_entity_rate: number;
  unknown_semantics_violation_count: number;
  concept_coverage: number | null;
  failure_categories: FailureCategories;
  provider_available: boolean;
  provider: string;
  model: string;
  prompt_versions: string;
};

export type AnalysisResponse = {
  system: SystemInfo;
  canonical_model: CanonicalModel;
  attack_surfaces: AttackSurface[];
  threats: Threat[];
  attack_trees: AttackTree[];
  security_tests: SecurityTest[];
  test_results: TestResult[];
  ai_analysis: AIAnalysisResult | null;
  evaluation: EvaluationReport | null;
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "ApiError";
  }
}
