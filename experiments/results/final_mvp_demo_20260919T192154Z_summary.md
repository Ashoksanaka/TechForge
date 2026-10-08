# Final MVP demo (Task 2.0)

schema=final_mvp_demo_v1 status=PASS repeatable=True
entry=python -m app.evaluation.final_mvp_demo
revision=None

## Workflow

Architecture → Canonical System Model → Attack Surface → STRIDE + EMB3D candidate threats →
Attack Trees → Security Tests → Optional AI Proposals → Optional Implementation Artifact →
Explicit Correspondence → Drift Findings → Evidence/Provenance

baseline_counts=(6, 4, 8, 15, 58, 58, 117, 117)
ai_mode=MockLLMProvider (default; live Gemini/NVIDIA not required) accepted_threats=1
drift_valid_findings=1
provenance_complete=True

Candidate threats are not confirmed findings. Drift findings are property mismatches, not exploits.
UNKNOWN is not treated as disabled. Security tests remain specifications until the validation harness runs.

production_semantics_changed=False
- A_baseline: PASS (6, 4, 8, 15, 58, 58, 117, 117)
- B_ai_mock: PASS status=evaluated accepted_threats=1 rejected=5
- C_no_binding: PASS 0
- D_valid_binding: PASS encryption
- E_unresolved: PASS 0
- F_unknown: PASS 0
- attack_model_isolation: PASS bindings do not change surfaces/threats
- source_fixture_no_binding_drift: PASS 0

- Demo consolidates existing analyze_project; it does not add correspondence intelligence.
- Live providers remain optional and must not fail the deterministic demo.
