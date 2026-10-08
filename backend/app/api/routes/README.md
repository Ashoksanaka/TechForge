# Analysis API

Stateless HTTP contract for the existing engines. No persistence, no frontend.

## POST /api/analyze

Request:

```json
{
  "architecture": "flowchart LR\nA[Client] -->|HTTPS| B[API]",
  "artifact_name": "example.mmd",
  "run_ai": false,
  "run_evaluation": false,
  "run_validation": false
}
```

`architecture` is Mermaid source only (max 200k characters). There is no file path field.

Flags default to false: deterministic offline analysis (parse → CanonicalModel → surfaces → threats → trees → tests). `test_results` is `[]` unless `run_validation` is true (Task 1.10 local checks only). `ai_analysis` and `evaluation` are `null` unless those flags are true. Evaluation without AI stays `null`.

AI proposals appear only under `ai_analysis`, never in `threats` or `canonical_model.threats`. If the AI provider is unavailable, the response is still HTTP 200 with deterministic results and `ai_analysis.errors`.

## POST /api/project/analyze

Runs deterministic architecture analysis and, when an observed artifact is supplied, performs optional drift comparison.

```json
{
  "intended_text": "flowchart LR\nApp[HTTPS Application]",
  "intended_artifact_name": "architecture.mmd",
  "observed_mermaid_text": null,
  "observed_configuration": null,
  "observed_source_type": null,
  "observed_artifact_name": "observed.mmd"
}
```

Supply at most one observed artifact (Mermaid text or explicit configuration schema). Do not send both. Configuration requires `observed_source_type`=`configuration`. Observed Mermaid may use `configuration` or `source_code`. Architecture is not a valid observed source type.

Response fields: `analysis` (same deterministic collections as `/api/analyze`, without AI), `drift_enabled`, `drift_finding_count`, `drift_findings` (evidence-backed findings with `expected`/`observed`).

- `drift_enabled=false`: drift was not requested.
- `drift_enabled=true` and `drift_finding_count=0`: drift was performed and no known mismatches were found. This is not a claim that the system is secure.

Findings are candidate mismatches, not vulnerabilities.

## Errors

HTTP 400 `{ "error": { "code", "message" } }` for empty or malformed Mermaid. HTTP 422 for invalid JSON/schema. HTTP 500 for unexpected failures without stack traces or secrets.

## Security

Architecture text is untrusted. It is not executed, not treated as code, and cannot load files or open network/hardware.
