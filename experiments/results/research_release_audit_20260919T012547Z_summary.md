# Research release audit

Offline freeze of the research evidence chain. Not a live Gemini run and not a CONTROL vs TROPIC winner.

schema=research_release_audit_v1 release_status=offline_demo_ready_provider_limited_live provider_state=provider_still_unstable winner=False passed=True
claim_counts={'supported': 7, 'partially_supported': 1, 'not_supported': 1}

## 1. Release status

offline_demo_ready_provider_limited_live
Live evaluation is provider-limited. Deterministic/offline demonstration remains reproducible.

## 2. System capabilities

- Architecture ingestion [deterministic] demonstrated=True input=Mermaid flowchart limitation=Source-code ingestion is not equivalent to the Mermaid path.
- Canonical security model [deterministic] demonstrated=True input=Connected Sensor Gateway fixture limitation=Fixture-scale, not a product inventory.
- Attack-surface detection [deterministic] demonstrated=True input=CanonicalModel limitation=Surfaces are candidates, not confirmed exposures.
- STRIDE [deterministic] demonstrated=True input=CanonicalModel limitation=Not vulnerability confirmation.
- EMB3D [hybrid] demonstrated=True input=CanonicalModel + TROPIC overlay limitation=Overlay is knowledge, not architecture evidence.
- Attack trees [deterministic] demonstrated=True input=Candidate threats limitation=Trees follow candidate threats.
- Security-test generation [deterministic] demonstrated=True input=Candidate threats limitation=Specifications only.
- Safe validation specification [deterministic] demonstrated=True input=Security tests limitation=Local/safe checks; not real hardware exploitation.
- Architecture/implementation drift [deterministic] demonstrated=True input=Mermaid vs configuration artifact limitation=UNKNOWN is not treated as disabled.
- TROPIC retrieval [deterministic] demonstrated=True input=CanonicalModel limitation=Retrieved ≠ applicable.
- TROPIC applicability [deterministic] demonstrated=True input=Retrieved hits limitation=One holdout FI/debug mismatch remains.
- AI knowledge grounding [AI] demonstrated=True input=Filtered TROPIC context + MockLLM limitation=TROPIC is supplementary knowledge, not GT.
- AI proposal validation [AI] demonstrated=True input=MockLLM proposals limitation=Validator is not a quality judge.
- Ground-truth evaluation [deterministic] demonstrated=True input=32- and 52-item reviewed slices limitation=Incomplete for several embedded families.
- Live LLM integration [AI] demonstrated=True input=Gemini generateContent limitation=Generation demonstrated intermittently; reliable live evaluation is provider-limited.

## 3. Deterministic evidence

{'counts': {'component_count': 6, 'interface_count': 4, 'data_flow_count': 8, 'attack_surface_count': 15, 'threat_count': 58, 'attack_tree_count': 58, 'security_test_count': 117, 'validation_result_count': 117}, 'expected': {'component_count': 6, 'interface_count': 4, 'data_flow_count': 8, 'attack_surface_count': 15, 'threat_count': 58, 'attack_tree_count': 58, 'security_test_count': 117, 'validation_result_count': 117}, 'label': '6 / 4 / 8 / 15 / 58 / 58 / 117 / 117 candidate artifacts, not vulnerabilities', 'repeatable': True, 'invariants': True}

## 4. Drift evidence

UNKNOWN != disabled. missing evidence -> no drift finding. Dual architecture+implementation evidence required.
- firmware_update_protection: expected=2 actual=2 passed=True
- debug_interface_exposure: expected=1 actual=1 passed=True
- privileged_component: expected=1 actual=1 passed=True
- firmware_authentication: expected=1 actual=1 passed=True
- sensitive_storage_encryption: expected=1 actual=1 passed=True
- matching_known_properties: expected=0 actual=0 passed=True
- intended_unknown_encryption: expected=0 actual=0 passed=True
- observed_unknown_encryption: expected=0 actual=0 passed=True
- missing_observed_encryption: expected=0 actual=0 passed=True
- unmatched_entity_ids: expected=0 actual=0 passed=True

## 5. TROPIC evidence

12 candidates -> 7 AI-context records; 4 direct + 3 conditional; 5 not_relevant.

## 6. AI safety/evidence boundaries

evidence_refs stay on CanonicalModel; knowledge_refs stay on TROPIC; invented entities and confirmed-status claims are rejected; AI does not mutate CanonicalModel.

## 7. Ground-truth methodology

Frozen 32 / expanded 52. Coverage concept-family 0.923, threat-instance 0.944, scenario 0.875, embedded-family 0.412 (representativeness, not quality).

## 8. Live LLM evidence

Task 1.70 completed with 14 not_evaluable threats. Task 1.75 could not compare CONTROL vs TROPIC (5/6 arms 429). Intermittent generation only.

## 9. Provider limitation

Gemini currently returns persistent 429s (Task 1.77). Classification: provider_still_unstable. Not a root-cause diagnosis.

## 10. Research claims supported

- c1: The deterministic pipeline is repeatable.
- c2: Architecture/implementation drift can be detected for supported explicit property mismatches.
- c3: TROPIC knowledge can be filtered before AI consumption while preserving evidence provenance.
- c5: TROPIC context changes MockLLM proposal behavior.
- c6: The original 32-item GT was insufficiently representative.
- c7: The expanded 52-item GT increases benchmark evaluability.
- c9: Gemini availability is currently unstable under the tested conditions.

## 11. Research claims not supported

- c4: Applicability filtering generalized across the tested holdout/matrix. (partially_supported)
- c8: Live Gemini results establish CONTROL vs TROPIC quality. (not_supported)

## 12. Known limitations

- [Provider] Gemini currently returns persistent 429s in the latest controlled probe (Task 1.77). State: provider_still_unstable.
- [Ground truth] Expanded GT still has no architecture-supported positives for FI, SCA, DMA, cache, secure boot, root of trust, and leaves memory corruption and flash wear-out not_reviewed where fixtures lack defensible evidence.
- [Matching] Live proposals can remain not_evaluable from concept wording or framework mismatch even when target/surface align.
- [TROPIC] TROPIC is supplementary embedded-security knowledge, not ground truth.
- [Validation] Current validation is safe/local and does not claim real hardware exploitation.
- [Scope] Architecture-first MVP; code ingestion is not yet the equivalent of the mature Mermaid path.

## 13. Reproducibility

- gateway_baseline: passed 6/4/8/15/58/58/117/117
- deterministic_repeatability: passed 
- drift_repeatability: passed 
- tropic_retrieval_repeatability: passed 
- tropic_applicability_repeatability: passed 
- gt_expansion_repeatability: passed 
- synthesis_repeatability: passed Uses stored 1.76 artifact when present
- offline_no_live_provider: passed This audit does not call Gemini or NVIDIA.

## 14. Demo readiness

- demo_a_gateway_pipeline: passed Connected Sensor Gateway architecture → surfaces → threats → trees → tests.
- demo_b_https_http_drift: passed Intended HTTPS vs observed HTTP uses existing drift scenarios.
- demo_c_tropic_context: passed 12 retrieved → 7 AI-context records.
- demo_d_mockllm_validation: passed MockLLM accepted/rejected with evidence/knowledge separation.
- demo_e_offline_benchmark: passed GT catalog, expansion coverage, grounded MockLLM eval.

## 15. Recommended next development phase

Prioritize bringing source-code ingestion to the same evidence discipline as the Mermaid architecture path, and keep live Gemini out of the critical demonstration until availability recovers independently. Do not schedule another Gemini quality run merely to fill 429 gaps.

## Lineage missing file artifacts

- 1.55: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_retrieval_evaluation remains the evaluation record.
- 1.56: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_retrieval_references remains the evaluation record.
- 1.57: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_retrieval_diagnostics remains the evaluation record.
- 1.58: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_applicability_evaluation remains the evaluation record.
- 1.59: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_applicability_holdout remains the evaluation record.
- 1.60: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_applicability_evaluation_v2 remains the evaluation record.
- 1.61: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_applicability_matrix remains the evaluation record.
- 1.62: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_applicability_matrix remains the evaluation record.
- 1.63: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_context_evaluation remains the evaluation record.
- 1.64: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_project_ai_evaluation remains the evaluation record.
- 1.65: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_ai_impact_evaluation remains the evaluation record.
- 1.66: No timestamped experiments/results JSON for this task. Code module app.evaluation.ai_ground_truth remains the evaluation record.
- 1.67: No timestamped experiments/results JSON for this task. Code module app.evaluation.ai_ground_truth remains the evaluation record.
- 1.68: No timestamped experiments/results JSON for this task. Code module app.evaluation.tropic_ai_grounded_impact remains the evaluation record.
- 1.69: No timestamped experiments/results JSON for this task. Code module app.evaluation.unified_research_benchmark remains the evaluation record.

## Notes

- Live Gemini is recorded as provider_still_unstable from Tasks 1.75 and 1.77.
- Offline deterministic, TROPIC, MockLLM, and GT artifacts are the demonstration surface.
- This audit does not rank CONTROL vs TROPIC and does not diagnose Gemini internals.
