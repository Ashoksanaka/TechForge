# Evaluation harness

Compare the **deterministic baseline** (CanonicalModel threats, trees, tests) with **AI proposals** (`AIAnalysisResult`). AI is not ground truth and is never merged into the model. Scoring is deterministic: no LLM-as-judge.

## Metrics

Counts of baseline vs accepted/rejected/duplicate AI threats, paths, and tests. `ai_additive_candidate_count` is an **additive-candidate proxy**: accepted proposals that are not evaluator-level duplicates of the deterministic baseline. `ai_unique_additive_candidate_count` is an **AI-unique additive-candidate proxy**: the same, minus semantic duplicates of earlier accepted AI proposals of the same type. Neither is novelty, precision, usefulness, or a confirmed new threat. Quality rates are `None` when the output is `provider_failed` or the denominator is 0.

## Duplicates

Not exact string match. Tokens are lowercased, stopwords dropped, and a small synonym map applied (tamper/modification, message/traffic). Same framework, category, and target (and attack surface when both set). Duplicate if title or title+description token Jaccard ≥ 0.5, or one token set is a subset of the other with at least two content tokens.

## Concept coverage

Curated keyword groups per scenario. A group is covered if some **accepted AI** document contains all keywords. This is **not** formal recall. Coverage is `None` when the AI output is `provider_failed`.

## Evidence and safety

Valid evidence IDs on accepted proposals vs `invalid_evidence` errors (including `id: prose` forms). Safety rejections come from the existing AI validator (`dangerous_test`). UNKNOWN-as-fact uses `unknown_semantics`.

## Limitations

These metrics do not prove AI quality, completeness of STRIDE coverage, or that an additive proposal is correct. Provider outages still produce a report with `provider_available=false`.

## Project pipeline evaluation

`evaluate_project_scenario` runs `analyze_project` for known cases. It records expected-count match against a scenario-specific reference (connected_sensor_gateway / `project_pipeline_v1`), structural invariants, optional drift behavior, and deterministic repeatability.

**Baseline regression:** does the deterministic pipeline still produce the expected result for a known scenario?

**Drift evaluation:** does the deterministic comparator correctly identify known intended-vs-observed mismatches?

These are not measurements of real-world vulnerability-detection accuracy, precision, or recall. UNKNOWN observed properties and unmatched entity IDs are not treated as insecure facts.

## Project AI augmentation evaluation

`evaluate_project_ai_mock` runs `analyze_project(..., run_ai=True)` against a deterministic mock. It checks that gateway expected counts stay unchanged, accepted proposals stay out of CanonicalModel collections, and invalid evidence, invented entities, UNKNOWN-as-fact, unsafe tests, and confirmed-status attempts are rejected. Provider failure is `provider_failed`, not an AI-quality score. This is not threat-model accuracy.

## End-to-end benchmark

`run_end_to_end_benchmark` runs the eight dataset scenarios through the project pipeline: deterministic analysis, mapped existing drift controls (or not-applicable), and `MockLLMProvider` AI augmentation. Deterministic artifacts, drift findings, and accepted AI proposals are counted separately. Additive-candidate counts are a **proxy**, not confirmed novelty or vulnerability-detection accuracy. The benchmark is offline and does not call NVIDIA or Gemini.

## AI threat ground truth (`ai_threat_ground_truth_v1`)

`REVIEWED_THREAT_CONCEPTS` is a **small, human-reviewed benchmark slice** for the eight dataset scenarios. It is not exhaustive, not a label of every deterministic threat, and not vulnerability confirmation.

- Items use `claim_level = candidate_threat` and `expected_status = candidate`.
- Every item cites CanonicalModel architecture evidence IDs already produced by the fixture. TROPIC record IDs, when present, live only in `knowledge_refs` and are not architecture evidence.
- UNKNOWN authentication, encryption, or privilege is `not_reviewed` and is not converted into a negative finding.
- `not_reviewed` items are excluded from precision/recall denominators. Uncovered AI proposals are `not_evaluable`, not automatic false positives.
- `evaluate_threat_proposals` is deterministic (token overlap, target, optional surface/framework). It is not an LLM judge. Extra TROPIC `knowledge_refs` on a proposal do not add score.
- Catalog coverage counts (positives/negatives/not_reviewed, per-scenario, framework, embedded concepts, evidence-backed, TROPIC-supported) are inventory, not a quality score.

Limitations: a matched candidate concept is not a confirmed weakness. Task 1.65 A/B proposal counts remain attribution deltas, not quality. Expanding the slice does not make MockLLM proposals match unless target and concept actually align.

## Task 1.65 vs Task 1.68 MockLLM A/B

- **Task 1.65** (`tropic_ai_impact_eval_v1`) is a frozen generic MockLLM A/B. Its payloads were not written to match reviewed threat concepts; most accepted titles remain `not_evaluable`.
- **Task 1.68** (`tropic_ai_grounded_impact_eval_v1`) is a **separate** ground-truth-aligned controlled benchmark. It exists to validate evaluation machinery and to measure whether filtered TROPIC context can gate `knowledge_refs`. It is not representative of live LLM quality and must not be presented as proof that TROPIC improves real-world threat detection. Knowledge attribution is separate from correctness.

## Unified research benchmark (`unified_research_benchmark_v1`)

Offline orchestration of deterministic analysis, mapped drift controls, TROPIC retrieval/applicability/AI context, Task 1.68 MockLLM CONTROL vs TROPIC arms, and the 32-item reviewed ground-truth matcher.

- MockLLM is deterministic. Ground truth is a reviewed, non-exhaustive slice. A matched candidate is not a confirmed vulnerability.
- TROPIC is external knowledge/context, not architecture evidence. Drift findings are not threats.
- Task 1.65 remains frozen. Task 1.68 remains a separate controlled fixture. This benchmark reports integration observations (RQ1–RQ6), not real-world LLM superiority and not an overall winner.

## Live LLM pilot (`live_llm_pilot_v1`)

Optional, explicitly invoked live Gemini experiment on three scenarios (`connected_sensor_gateway`, `firmware_update`, `debug_interfaces`) with CONTROL vs TROPIC arms.

- `python -m app.evaluation.live_llm_pilot`
- Uses the existing Gemini provider and `LLM_REQUEST_INTERVAL_SECONDS` pacing. Pytest does not call the live provider.
- Provider failures (`provider_failed`, HTTP 429/503, missing key) are availability outcomes, not precision/recall.
- Ground truth remains the reviewed 32-item slice. A match is not a confirmed vulnerability. TROPIC is not evidence. No winner score.
- Historical live artifacts remain optional. Ordinary pytest success does not require `GEMINI_API_KEY`.

## Reviewed concept aliases (`ai_concept_alias_v1` / `ai_alias_eval_v1`)

Explicit human-reviewed wording variants for concepts already in the 32-item ground-truth slice. The strict matcher is unchanged.

- `evaluate_threat_proposals_with_reviewed_aliases` is a separate coverage analysis. An alias hit is **reviewed-concept coverage**, not a confirmed vulnerability and not a TROPIC quality score.
- Target, surface, and framework constraints still apply. Framework mismatches are reported, not ignored.
- Distinct concepts (MQTT exposure vs spoofing, JTAG vs fault injection, HTTP exposure vs definite-insecurity) do not collapse.
- CLI: `python -m app.evaluation.ai_alias_evaluation` (optional path to the Task 1.70 JSON). Does not call Gemini.

## Live LLM diagnostics (`live_llm_diagnostics_v1`)

Offline forensic analysis of the stored Task 1.70 artifact. It decomposes `not_evaluable` into matcher dimensions (framework, target, surface, concept) without changing the matcher or ground truth.

- Does not call Gemini or NVIDIA. Pytest skips if the historical live artifact is absent.
- Uncovered concepts, vague titles, and unsupported targets stay `not_evaluable`, not manufactured false positives.
- TROPIC `knowledge_refs` are attribution checks, not correctness. No winner score.

## Ground-truth coverage gap (`ground_truth_coverage_v1`)

Offline inventory of deterministic threats, TROPIC catalog families, and stored Task 1.70 proposals versus the 32-item reviewed slice.

- Measures **benchmark coverage**, not accuracy/precision/recall and not TROPIC quality.
- Uncovered families (fault injection, side-channel, denial of service, memory corruption, and others present in project data) stay gaps. The catalog is not expanded.
- CLI: `python -m app.evaluation.ground_truth_coverage`. Historical live artifacts remain optional.

## Ground-truth expansion (`ai_threat_ground_truth_expansion_v1`)

Task 1.74 adds a **separate reviewed catalog** on top of the frozen 32-item baseline. Original IDs, aliases, and matcher algorithm stay unchanged.

- New positives cover architecture-supported DoS, firmware disclosure/integrity failure, physical bus tampering, and mixed-framework JTAG / UART console command injection.
- Fault injection, SCA, DMA, cache, secure boot, and root of trust are **not** reviewed positives on the eight fixtures; they are negatives or `not_reviewed` so those claims can be evaluated without inventing capabilities.
- CLI: `python -m app.evaluation.ground_truth_expansion`. Remaps the stored Task 1.70 artifact only. Expanding labels is not AI improvement.

## Live LLM expanded-GT pilot (`live_llm_expanded_gt_pilot_v1`)

Same six Task 1.70 Gemini arms (three scenarios × CONTROL/TROPIC). Accepted threats are scored against the frozen 32-item GT and the Task 1.74 expansion. Pytest uses MockLLM and does not call Gemini.

- CLI: `python -m app.evaluation.live_llm_expanded_gt_pilot`
- Provider failures stay availability outcomes. `declared_winner` is always false.
- TROPIC `knowledge_refs` are attribution, not evidence.

## Research evidence synthesis (`research_evidence_synthesis_v1`)

Offline consolidation of Tasks 1.55–1.75 into one report. It reads stored live artifacts and re-runs frozen deterministic/MockLLM evaluators. It does not call Gemini or NVIDIA.

- CLI: `python -m app.evaluation.research_synthesis`
- Organized by RQ1–RQ7. Evidence statuses are observed/measured/supported/limited/unresolved, not proven.
- MockLLM A/B figures remain controlled observations. Live 1.75 HTTP 429 is availability, not model quality.
- `declared_winner` is always false. No new GT, aliases, retrieval rules, or pipeline behavior.

## Gemini availability (`gemini_availability_eval_v1`)

Task 1.77 is a **provider-telemetry** experiment: one cold-start probe plus 5 intervals × 3 sequential Gemini structured-generation requests. It does not call `analyze_project`, score threats, or retry.

- CLI: `python -m app.evaluation.gemini_availability`
- Pytest uses a stub provider and does not call Gemini.
- HTTP 429/503 remain availability outcomes, not model quality.
- Recommendation is one of `ready_for_live_quality_experiment`, `provider_still_unstable`, `provider_configuration_problem`, `insufficient_evidence`. The module does not launch another live quality run.

## Research release audit (`research_release_audit_v1`)

Task 1.78 freezes the offline demonstration surface while live Gemini remains `provider_still_unstable`. It does not call Gemini, add retries, or change production analysis.

- CLI: `python -m app.evaluation.release_audit`
- Checks deterministic pipeline, drift, TROPIC context, AI safety, GT 32/52, historical lineage, demo A–E.
- Does not recommend another Gemini quality experiment to fill 429 gaps.

## IdentityBinding project integration (`identity_binding_project_integration_v1`)

Task 1.98 wires optional `ConfigurationArtifact.identity_bindings` into `run_drift` and `analyze_project`. Empty bindings keep exact-ID `compare_drift`. CLI: `python -m app.evaluation.identity_binding_project_integration`. This is not a vulnerability-detection accuracy score.

## IdentityBinding MVP boundary audit (`identity_binding_mvp_boundary_audit_v1`)

Task 1.99 is an evaluation-only final boundary audit of the integrated IdentityBinding + drift workflow. CLI: `python -m app.evaluation.identity_binding_mvp_boundary_audit`. PASS/FAIL classifications are workflow invariants, not vulnerability-detection accuracy.

## Final MVP demo (`final_mvp_demo_v1`)

Task 2.0 consolidates the existing `analyze_project` pipeline into one reproducible demonstration path. CLI: `python -m app.evaluation.final_mvp_demo`. Default AI mode is MockLLM. This is not a vulnerability-detection accuracy score.

## Final technical evaluation (`final_technical_evaluation_v1`)

Task 2.1 consolidates Tasks 1.1–2.0 evidence into a claim/evidence report. It reads stored `experiments/results` artifacts and the frozen gateway baseline. CLI: `python -m app.evaluation.final_technical_evaluation`. Missing artifact families are marked unavailable. This is not a vulnerability-detection accuracy score.

## Techgium submission-readiness audit (`techgium_submission_readiness_v1`)

Task 2.2 is an evaluation-only L&T Techgium submission-readiness audit. It does not change production analysis. CLI: `python -m app.evaluation.techgium_submission_readiness`. This is not a vulnerability-detection accuracy score and does not rank CONTROL against TROPIC.
