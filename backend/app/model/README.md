# Canonical Security Model

This package is the central data contract for the application. Ingestion, extraction, security analysis, AI, and testing all normalize into or consume these types.

Evidence and provenance should eventually distinguish FACT, INFERENCE, and ASSUMPTION. Full cross-reference validation between IDs is intentionally deferred.

## Orchestration boundary

- **CanonicalModel**: facts extracted from one artifact/system representation.
- **DriftFinding**: a mismatch between known intended and known observed facts. It is not a vulnerability.
- **ProjectAnalysisResult**: an orchestration-level result combining the primary architecture analysis with optional drift findings.

CanonicalModel describes one system representation. Drift detection compares two CanonicalModels. ProjectAnalysisResult may aggregate the primary architecture analysis with resulting drift findings without modifying either canonical model. Drift findings are not stored on CanonicalModel. The observed model is not stored on ProjectAnalysisResult.

Project analysis runs the same deterministic architecture security-analysis pipeline used by the existing analysis workflow. Optional observed artifacts are compared separately for architecture-vs-implementation drift. Drift analysis does not replace threat modeling; it complements it.

- `drift_enabled=False`: drift analysis was not performed.
- `drift_enabled=True` and zero findings: drift analysis was performed and no known mismatches were found.
