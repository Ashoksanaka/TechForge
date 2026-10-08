# Techgium — evaluator briefing

AI-assisted threat modeling and security validation for embedded systems. Security Analysis Workbench.

## Problem

Embedded architectures mix software, network, physical, peripheral, firmware, and storage interaction points. Manual threat models are hard to keep aligned when architecture and implementation diverge. This project produces a **deterministic CanonicalModel** first, then optional **validated AI proposals**.

## Core contribution

Architecture / code / configuration → Canonical Security Model → attack surfaces → STRIDE + selected EMB3D → attack trees → security tests → optional AI proposals → conservative correspondence → drift → evidence.

## What is actually demonstrated

| Capability | Evidence |
| --- | --- |
| Architecture threat modeling | Gateway freeze; `evaluate_project_scenario` |
| Attack-surface extraction | 15 architecture-driven **candidates** |
| STRIDE | Deterministic candidate threats |
| Selected EMB3D | Same pipeline; not complete EMB3D coverage |
| Attack trees | 58 trees from candidates |
| Security-test generation | 117 **specifications** (not hardware execution) |
| AI augmentation | MockLLM CLI: 1 accepted / 5 rejected; kept out of CanonicalModel |
| Evidence / provenance | Evidence IDs; drift architecture + implementation + IdentityBinding |
| Architecture / implementation drift | Path C: no binding → 0; valid binding → 1 encryption **property** mismatch |

C/C++ extraction is bounded implementation evidence, not a second threat engine. Validation is local/safe, not hardware.

## Gateway baseline

| Components | Interfaces | Flows | Surfaces | Candidate threats | Trees | Tests | Validation |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 4 | 8 | 15 | 58 | 58 | 117 | 117 |

Candidate threats are not confirmed vulnerabilities.

## 3-minute demo cues

**A — Baseline.** Demo path `A. Baseline analysis` → **Analyze**. Summary: 15 / 58 / 58 / 117; freeze **6 / 4 / 8 / 15 / 58 / 58 / 117 / 117**. Tabs Surfaces / Threats / Trees / Tests. Candidates, not vulnerabilities.

**B — AI.** Demo path `B. AI augmentation` → check **Include evaluation with AI Analysis** → **AI Analysis** → tab **AI Proposals**. Accepted proposal + evidence refs. CanonicalModel stays source of truth. UI lists accepted proposals only. Reproducible demo uses MockLLM.

**C — Drift.** Demo path `C` → **Analyze Project**. Remove `identity_bindings` → Findings **0** (unmatched; no invented comparison). Re-select C → **Analyze Project** → Findings **1** encryption property drift. Show Architecture / Implementation / IdentityBinding evidence. Not a vulnerability.

## Five evaluator questions

1. **Why not use an LLM for the whole pipeline?** CanonicalModel, surfaces, threats, trees, and tests are deterministic. AI only proposes extras after schema/evidence/safety checks.
2. **What is the source of truth?** CanonicalModel. AI output is isolated under `ai_analysis`.
3. **Why STRIDE + EMB3D?** STRIDE alone does not cover debug/JTAG/UART, firmware/storage, and similar embedded surfaces. EMB3D coverage here is **selected**, not complete.
4. **How does drift detection avoid false correspondence?** L1 exact ID, then L2 semantic identity, then explicit 1:1 IdentityBinding, then bounded L3, else unmatched. UNKNOWN ≠ insecure.
5. **What does the system NOT claim?** Automatic vulnerability detection; production LLM accuracy; TROPIC as a production-accuracy gain; security from zero drift.

## Critical numbers

```
6 / 4 / 8 / 15 / 58 / 58 / 117 / 117     gateway candidate-analysis freeze
842 backend tests passed, 9 skipped      45 frontend tests passed
1 accepted / 5 rejected                  MockLLM CLI demo (not production LLM quality)
L3 real gateway pairs = 0                no extra L3 matches on the real fixture (not “no bugs”)
source-fixture drift = 0                 no known-vs-known mismatches on that pair (not “secure”)
```

## Reproduction

From `backend/`:

```
python -m app.evaluation.final_mvp_demo
python -m app.evaluation.final_technical_evaluation
python -m app.evaluation.techgium_submission_readiness
```

## Say this / Don’t say this

| Say | Don’t say |
| --- | --- |
| candidate threat | vulnerability |
| encryption property drift | security vulnerability |
| no observed drift in this fixture | implementation is secure |
| AI proposal | AI-confirmed vulnerability |
| MockLLM regression | production LLM accuracy |
| TROPIC knowledge context | TROPIC improves production accuracy |

## Final status

**SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK**  
**NO_CRITICAL_IMPLEMENTATION_GAP**
