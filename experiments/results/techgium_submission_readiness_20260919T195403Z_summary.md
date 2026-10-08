# Techgium submission-readiness audit (Task 2.2)

Evaluator-facing audit of the implemented MVP. Not a ranking and not a vulnerability-detection score.
schema=techgium_submission_readiness_v1 overall=SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK freeze=True
critical_implementation_gap=NO_CRITICAL_IMPLEMENTATION_GAP
source_evaluation=experiments/results/final_technical_evaluation_20260919T194213Z.json

## Problem-statement alignment

- automatic attack-surface identification from architecture/code: PARTIALLY_SUPPORTED — Architecture-driven deterministic surface candidates are generated. C/C++ extraction records implementation evidence and does not run the same surface engine. (gateway attack_surface_count=15 freeze=True; experiments/results/final_mvp_demo_*; backend/app/extraction/README.md)
- threat-model generation: SUPPORTED — The pipeline generates STRIDE + selected EMB3D candidate threats. Candidates are not confirmed vulnerabilities. (candidate threat_count=58 freeze=True)
- STRIDE: SUPPORTED — STRIDE candidate generation is part of the deterministic baseline. (final_mvp_demo threat_summary / evaluate_project_scenario)
- attack trees: SUPPORTED — Trees follow generated candidates; existence is not exploitability. (attack_tree_count=58 matching candidate threats)
- security test generation: SUPPORTED — Generated artifacts are specifications, not hardware executions. (security_test_count=117 specifications)
- validation strategy: PARTIALLY_SUPPORTED — A safe local harness exists, including INCONCLUSIVE outcomes. It is not operational exploitation of hardware. (validation_result_count=117; research_release_audit safe/local checks)
- embedded-system-specific security concerns: PARTIALLY_SUPPORTED — Embedded surfaces and TROPIC/EMB3D knowledge are used on the gateway fixture. Coverage is fixture-scale, not a product inventory. (EMB3D candidates; TROPIC overlay README; MQTT/JTAG/UART/Flash correspondence)
- AI assistance: PARTIALLY_SUPPORTED — Offline MockLLM proposals are validated and kept out of CanonicalModel. Live Gemini/NVIDIA availability is unstable and is not required for the demo. (final_mvp_demo MockLLM accepted_threats=1 rejected=5; gemini_availability provider_still_unstable)

## Differentiators (demonstration, not novelty claims)

- deterministic security model + AI augmentation: DEMONSTRATED — Demonstrated on the offline MockLLM path. This is not live-LLM quality evidence. (freeze 6/4/8/15/58/58/117/117; MockLLM accepted_threats=1; AI not merged into CanonicalModel)
- STRIDE + selected EMB3D: DEMONSTRATED — Implemented candidate generation on the gateway fixture, not a claim of complete EMB3D coverage. (gateway candidate threats include both frameworks in the deterministic pipeline)
- evidence/provenance-first AI proposals: DEMONSTRATED — Validator gates are shown on MockLLM fixtures. The validator is not a quality judge. (final_mvp_demo rejected=5; evaluate_project_ai_mock invalid-evidence rejections)
- UNKNOWN-preserving semantics: DEMONSTRATED — Missing/UNKNOWN is not treated as disabled or insecure. (identity_binding_mvp_boundary_audit unknown_safety=PASS; compare_drift UNKNOWN!=DISABLED)
- architecture/source drift detection: DEMONSTRATED — Known-vs-known property mismatch. Zero source-fixture findings are not a security proof. (final_mvp_demo valid_binding_findings=1; project_evaluation mapped drift controls)
- explicit implementation identity binding: DEMONSTRATED — Bindings are explicit configuration, not discovered mappings. (IdentityBinding overlay below L1/L2; no-binding=0 findings vs valid-binding=1 encryption finding)
- conservative correspondence instead of speculative matching: DEMONSTRATED — Unmatched entities remain unmatched. L3 did not expand real coverage. (L1/L2 MQTT/JTAG/UART/Flash; L3 accepted pairs=0 on real gateway/source fixture)
- safe validation: DEMONSTRATED — Intentionally not operational exploitation. (117 local validation results; dangerous_test rejections in AI validator)
- TROPIC embedded-security knowledge integration: PARTIALLY_DEMONSTRATED — Retrieval and applicability filtering are demonstrated. TROPIC is not architecture evidence and is not shown to improve production accuracy. (research_release_audit 12 retrieved → 7 AI-context)

## Claims that can be made

- the system performs threat modeling [SUPPORTED] Responsible phrasing: candidate threat modeling from architecture, not vulnerability confirmation.
- the system detects architecture/implementation security drift [SUPPORTED] Responsible phrasing: known-vs-known property mismatch with evidence on both sides.
- deterministic rules identify candidate attack surfaces from architecture [SUPPORTED] Surfaces are interaction-point candidates, not confirmed exposures.
- AI proposals can be schema/evidence/safety validated and kept out of CanonicalModel [SUPPORTED] Demonstrated offline. MockLLM is not a production LLM.

## Claims that must not be made

- AI automatically finds vulnerabilities [NOT_SUPPORTED] Do not make this claim.
- AI detects all attack surfaces [NOT_SUPPORTED] Do not make this claim.
- AI eliminates false positives [NOT_SUPPORTED] Do not make this claim.
- zero drift means secure [NOT_SUPPORTED] Do not make this claim.
- LLM improves threat detection [NOT_SUPPORTED] Do not make this claim.
- TROPIC improves production accuracy [NOT_SUPPORTED] Do not make this claim.
- the system performs vulnerability detection [NOT_SUPPORTED] Do not make this claim.

## Demo story

Coherent 3–5 minute Path A/B/C: True
Story coverage: PARTIALLY_COVERED
Minimum changes: Document a 3–5 minute script: Path A Analyze Project with no observed artifact (counts 6/4/8/15/58/58/117/117); open Threat/Trees/Tests tabs; Path B AI Analysis with MockLLM; Path C configuration IdentityBinding and one encryption drift finding. Do not require live APIs.
Gap class: minor documentation work

## Evaluation credibility cautions

- additive candidate count: measures accepted AI proposals that are not evaluator-level duplicates of the deterministic baseline; must not be presented as novelty, precision, or confirmed new threats
- AI-unique additive count: measures additive candidates minus semantic duplicates of earlier accepted AI proposals; must not be presented as unique real-world findings
- concept coverage: measures whether accepted AI text contains curated keyword groups; must not be presented as formal recall
- MockLLM results: measures deterministic validator/regression behavior; must not be presented as production LLM quality
- live Gemini results: measures provider availability / intermittent generation; must not be presented as model quality or TROPIC superiority
- TROPIC CONTROL vs TROPIC comparisons: measures offline MockLLM context attribution and stored live availability; must not be presented as production accuracy improvement
- zero source drift: measures no known-vs-known mismatches on comparable properties for the fixture; must not be presented as proof of no defects or a secure system
- L3 = 0: measures bounded contextual rules accepted no new real gateway/source pairs; must not be presented as failed product or proof that correspondence is complete
- gateway counts 6/4/8/15/58/58/117/117: measures repeatable deterministic generation on one fixture; must not be presented as vulnerability detections or completeness of embedded security

## Limitations

### dataset limitations
- Primary evidence is the Connected Sensor Gateway fixture plus a small set of scenarios, not a product inventory. [acceptable limitation] (evaluate_project_scenario; Task 2.1 dimension A)
- Reviewed ground-truth slices are non-exhaustive; several embedded families remain not_reviewed. [acceptable limitation] (backend/app/evaluation/README.md GT 32/52)
### architecture limitations
- CanonicalModel is architecture-first; source ingestion is not equivalent to the Mermaid path. [acceptable limitation] (backend/app/extraction/README.md; research_release_audit scope)
### source-code limitations
- C/C++ extraction is lexical/structural and does not perform taint, exploitability, or general vulnerability analysis. [acceptable limitation] (backend/app/extraction/README.md)
- Many gateway/source entities remain unmatched; L3 accepted pairs = 0 on the real fixture. [acceptable limitation] (source_alignment / contextual_alignment_value)
### AI/provider limitations
- MockLLM is not representative of production LLM behavior. [acceptable limitation] (final_mvp_demo)
- Live Gemini availability was unstable (persistent 429) and is not part of the required demo. [acceptable limitation] (stopped_persistent_429)
### correspondence limitations
- Explicit IdentityBinding is required for some cross-artifact drift cases; bindings are not discovered mappings. [acceptable limitation] (final_mvp_demo no-binding vs valid-binding)
### validation limitations
- Validation is intentionally safe/local and is not hardware exploitation. [acceptable limitation] (security test specifications; research_release_audit)
### evaluation limitations
- Additive/coverage metrics are proxies. They are not precision, recall, or vulnerability-detection accuracy. [acceptable limitation] (backend/app/evaluation/README.md)
- Zero source-fixture drift is not proof of zero real-world defects. [acceptable limitation] (Task 2.1 limitations)
### documentation limitations
- Evaluator questions are answered across package READMEs and experiment summaries, not in a single root README. [minor documentation work] (repository listing: no README.md at repo root)

## Reproducibility (no NVIDIA/Gemini required)

- demo: `python -m app.evaluation.final_mvp_demo`
- evaluation: `python -m app.evaluation.final_technical_evaluation`
- this audit: `python -m app.evaluation.techgium_submission_readiness`
- compose tests: `docker compose up --build -d && docker compose exec backend pytest -q`
- frontend tests: `cd frontend && npm test -- --run`
- live APIs required: False
- secrets in artifacts: False

## Documentation gaps

- What problem does the system solve?: gap [minor documentation work] (no root README; implied by workbench eyebrow and evaluation summaries) — No repository-root problem statement.
- Why embedded systems?: answerable [minor documentation work] (backend/app/knowledge/tropic/README.md)
- Why STRIDE + EMB3D?: gap [minor documentation work] (tropic README + evaluation README) — Rationale is split; not summarized for an evaluator in one place.
- What is deterministic?: answerable [minor documentation work] (backend/app/evaluation/README.md) — Answers exist in package READMEs/workbench copy, not a single evaluator landing page.
- Where is AI used?: answerable [minor documentation work] (evaluation README; frontend Demo path B)
- What is the source of truth?: answerable [minor documentation work] (backend/app/model/README.md CanonicalModel)
- What does UNKNOWN mean?: answerable [minor documentation work] (backend/app/security/drift/README.md)
- What is a candidate threat?: answerable [minor documentation work] (evaluation README; Task 2.1 summary) — Not defined on a root landing page.
- How does drift detection work?: answerable [minor documentation work] (backend/app/security/drift/README.md)
- What is an IdentityBinding?: answerable [minor documentation work] (drift README; workbench configuration help text)
- What does the system NOT claim to do?: gap [minor documentation work] (Task 2.1 claim matrix in experiments/results) — Unsupported claims are in evaluation artifacts, not a root README.
- How do I run the demo?: answerable [minor documentation work] (backend/app/evaluation/README.md; frontend Demo path) — No root quickstart.
- How do I reproduce the evaluation?: answerable [minor documentation work] (backend/app/evaluation/README.md) — No root quickstart.
- Is there a repository-root README?: answerable [minor documentation work] (README.md at repository root)
- C/C++ extraction bounds?: answerable [acceptable limitation] (backend/app/extraction/README.md)

## Checklist

- technical implementation: READY (gateway freeze=True; IdentityBinding wired into analyze_project (Task 1.98); demo CLI exists)
- deterministic demo: READY (python -m app.evaluation.final_mvp_demo; workbench Path A)
- AI demonstration: READY (MockLLM Path B / final_mvp_demo; live APIs not required)
- embedded-security differentiation: READY (STRIDE+EMB3D, TROPIC overlay, UART/JTAG/MQTT/Flash correspondence)
- drift demonstration: READY (Path C IdentityBinding encryption mismatch; mapped drift controls)
- evaluation evidence: READY (experiments/results/final_technical_evaluation_20260919T194213Z.json)
- reproducibility: READY (offline demo and pytest; empty GEMINI/NVIDIA keys allowed)
- documentation: NEEDS_MINOR_EDIT (Package READMEs exist; repository-root evaluator README is absent)
- safety/claim discipline: READY (automatic vulnerability detection NOT_SUPPORTED; UNKNOWN preserved; AI isolated from CanonicalModel)
- test/regression status: READY (recorded Task 2.1 baseline 840 backend passed / 9 skipped, 45 frontend passed)
- workbench Path A/B/C present: READY (frontend/src/App.tsx Demo path select)

## Overall readiness

SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK

## Recommended next actions

- Write a repository-root evaluator README that answers the documented question list in one place.
- Add a 3–5 minute Path A/B/C presenter script that names the exact buttons and expected counts.
- Keep live Gemini/NVIDIA out of the required demonstration until availability is independently stable.
- NO_CRITICAL_IMPLEMENTATION_GAP

## Notes

- This audit does not rank CONTROL against TROPIC and does not score vulnerability-detection accuracy.
- Task 1.97 HTTP IdentityBinding gap is closed by Task 1.98 wiring; this audit does not reopen it as a critical implementation gap.
- Missing experiments/results families are marked unavailable rather than reconstructed.
