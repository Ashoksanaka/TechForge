# Techgium

AI-assisted threat modeling and security validation for embedded systems.

This README is for an L&T Techgium evaluator. The workbench UI title is **Security Analysis Workbench**. CanonicalModel is the deterministic source of truth. AI proposals are optional and never merged into that model.

## 1. Problem

Embedded architectures mix software, network, physical, peripheral, firmware, debug, and storage interaction points. Manual threat modeling is slow and hard to trace. Architecture drawings and implementation artifacts can disagree. Security analysis therefore needs a repeatable model, candidate (not confirmed) findings, and explicit UNKNOWN when a property is not established.

## 2. What the system does

Implemented workflow:

```text
Architecture / C/C++ source / configuration
  → Canonical Security Model
  → Attack-surface detection
  → STRIDE + selected EMB3D candidate threats
  → Attack trees
  → Security-test specifications
  → Safe local validation
  → Optional AI proposals (validated, isolated)
  → Implementation correspondence
  → Drift detection
  → Evidence / provenance
```

Architecture (Mermaid) is the primary analysis path. C/C++ extraction records implementation evidence; it does not run the same surface/threat engines. Configuration is used for observed overlays and optional IdentityBinding.

## 3. What is deterministic vs AI-assisted

| Stage | Deterministic | AI-assisted |
| --- | --- | --- |
| Mermaid / configuration / C/C++ extraction | Yes | No |
| CanonicalModel | Yes (source of truth) | No — AI cannot modify it |
| Attack surfaces | Yes | No |
| STRIDE + selected EMB3D candidate threats | Yes | Optional extra *proposals* only |
| Attack trees | Yes | Optional path *proposals* only |
| Security-test specifications | Yes | Optional test *proposals* only |
| Safe validation harness | Yes | AI cannot emit TestResult |
| TROPIC retrieval / applicability | Yes (read-only overlay) | Context may be attached to AI prompts |
| Architecture↔implementation correspondence | Yes (conservative) | No embeddings / no LLM matching |
| Drift comparison (`compare_drift`) | Yes | No |
| IdentityBinding | Yes (explicit configuration) | Not discovered by AI |
| Proposal schema / evidence / safety gates | Yes | Applied *to* AI output |

AI proposals live under `ai_analysis`. Rejected proposals stay rejected. Provider failure is an availability outcome, not an AI-quality score.

## 4. Embedded-system focus

STRIDE covers spoofing, tampering, repudiation, disclosure, denial of service, and elevation of privilege. Embedded systems also expose debug/JTAG/UART, firmware/storage, peripheral buses, physical access, and (where the extractor supports them) memory/MMIO/DMA surfaces. This project therefore generates **STRIDE plus a selected EMB3D category list**. It does not claim complete EMB3D coverage or official technique IDs.

## 5. Core architecture

```text
Input (Mermaid, configuration JSON, C/C++ tree)
  → Extraction (`backend/app/extraction`)
  → Canonical Model (`backend/app/model`)
  → Security analysis (`backend/app/security`: attack_surface, threats, attack_tree, testing, validation, drift)
  → Optional AI augmentation (`backend/app/ai`)
  → Evaluation (`backend/app/evaluation`)
  → API (`backend/app/api`) / UI (`frontend/src`)
```

| Path | Role |
| --- | --- |
| `backend/app/extraction` | Mermaid, configuration, C/C++ IR |
| `backend/app/model` | CanonicalModel, Evidence, DriftFinding, ProjectAnalysisResult |
| `backend/app/security/attack_surface` | Candidate interaction points |
| `backend/app/security/threats` | STRIDE + selected EMB3D candidates |
| `backend/app/security/attack_tree` | Trees from candidate threats |
| `backend/app/security/testing` | Security-test specifications |
| `backend/app/security/validation` | Safe local harness |
| `backend/app/security/drift` | Alignment, IdentityBinding overlay, `compare_drift` |
| `backend/app/knowledge/tropic` | Read-only TROPIC/EMB3D overlay |
| `backend/app/ai` | Provider-neutral proposals + validator |
| `backend/app/api` | `POST /api/analyze`, `POST /api/project/analyze` |
| `frontend/src` | Security Analysis Workbench (Demo path A/B/C) |
| `knowledge/` | Bundled STRIDE/EMB3D/protocol reference data |
| `tropic-adf/` | Cloned TROPIC catalog (overlay source) |

## 6. Connected Sensor Gateway demonstration

Fixture: `examples/architectures/connected_sensor_gateway.mmd`.

| Metric | Count |
| --- | ---: |
| Components | 6 |
| Interfaces | 4 |
| Data flows | 8 |
| Attack surfaces | 15 |
| Candidate threats | 58 |
| Attack trees | 58 |
| Security tests | 117 |
| Validation results | 117 |

These are **candidate-analysis artifacts**, not confirmed vulnerabilities.

## 7. AI augmentation

- Interface: `LLMProvider.generate_structured` in `backend/app/ai/provider.py`.
- `MockLLMProvider` is used for pytest and the reproducible demo.
- `GeminiProvider` / `NVIDIAKimiProvider` are used only when configured.
- `backend/app/ai/validator.py` enforces schema, evidence IDs, entity IDs, UNKNOWN wording, and safety (`dangerous_test` and related rules).
- Invalid items are rejected, not trusted.
- HTTP 429/503/missing key are **availability**, not quality.

The final reproducible demo does **not** require live Gemini or NVIDIA access. MockLLM is **not** production LLM quality.

## 8. TROPIC / embedded knowledge

`backend/app/knowledge/tropic` is a **read-only knowledge overlay** over `tropic-adf/`. It answers associated catalog knowledge for a label/ID. It is not architecture evidence and is not part of CanonicalModel construction.

Stored evaluation: 12 retrieved candidates → 7 AI-context records, with applicability/holdout checks in the research release audit. Offline CONTROL vs TROPIC figures are MockLLM/context observations.

The project does **not** establish that TROPIC improves production accuracy.

## 9. Architecture vs implementation drift

```text
Architecture artifact
+ implementation or configuration artifact
+ explicit IdentityBinding when IDs differ
  → conservative correspondence
  → known-vs-known property comparison
  → DriftFinding
  → evidence / provenance
```

Correspondence hierarchy (highest first):

1. L1 exact ID
2. L2 deterministic semantic identity (protocol+type, storage semantics, unambiguous normalized name)
3. Explicit 1:1 IdentityBinding (below L1/L2; not a discovered mapping)
4. Bounded L3 contextual rules
5. Unmatched

Ambiguous, conflicting, or unsupported pairs stay unmatched. Unmatched is not a finding and is not proof that entities are unrelated.

**UNKNOWN ≠ disabled / insecure.** Architecture `enabled` vs source `unknown` is not drift.

Concrete demo: HTTPS `Handler__interface` bound to configuration `handle_request__interface` with `encrypted=disabled`. That produces one encryption **property mismatch** with provenance. It is not a vulnerability. With no binding, that pair is not compared (0 findings). On the real gateway vs `embedded_probe` source fixture, L1/L2 bind MQTT/JTAG/UART/Flash; L3 accepted pairs = 0; source-fixture drift count = 0, which is **not** proof of no defects.

## 10. Evidence and provenance

`Evidence` (`backend/app/model/evidence.py`) records:

- `artifact` (source artifact)
- `source_type`
- `extraction_method`
- `location` (line/column range when known)
- `excerpt`
- `confidence`
- `id` (referenced by surfaces, threats, tests, drift)

Drift findings carry architecture entity IDs, implementation entity IDs, and IdentityBinding IDs when a binding unlocked the comparison. The Handler demo chain is independently auditable: architecture evidence → binding configuration evidence → implementation/configuration evidence → DriftFinding.

## 11. Safety boundaries

- Candidate threat ≠ vulnerability
- UNKNOWN ≠ insecure
- AI proposal ≠ confirmed finding
- Security-test specification ≠ executed hardware test
- Zero drift ≠ proof of security
- Unmatched correspondence ≠ proof that entities are unrelated
- Provider failure ≠ poor AI quality
- Automatic vulnerability detection is **NOT_SUPPORTED**

## 12. Reproducible demo

API keys are **not** required. Empty `NVIDIA_API_KEY` / `GEMINI_API_KEY` is the expected demo configuration.

Workbench:

```bash
docker compose up --build -d
```

- UI: http://localhost:5173
- API health: `curl http://localhost:8000/api/health` → `{"status":"ok"}`

CLI (working directory `backend/`):

```bash
cd backend
python -m app.evaluation.final_mvp_demo
python -m app.evaluation.final_technical_evaluation
python -m app.evaluation.techgium_submission_readiness
```

Tests:

```bash
docker compose up --build -d
docker compose exec backend pytest -q
cd frontend && npm test -- --run
```

Recorded regression (Task 2.2): 842 backend tests passed, 9 skipped; 45 frontend tests passed.

## 13. Demo Path A/B/C

In the workbench, use the **Demo path** control.

**A — Baseline analysis**

- Select `A. Baseline analysis`.
- Click **Analyze** or **Analyze Project** with Observed Artifact = None.
- Open Surfaces / Threats / Trees / Tests (and Validate if you want harness outcomes).
- Expected gateway counts: 6 / 4 / 8 / 15 / 58 / 58 / 117 / 117.

**B — AI augmentation**

- Select `B. AI augmentation`.
- Click **AI Analysis**.
- CLI demo uses MockLLM (1 accepted threat proposal, 5 rejected in the stored demo). Live Gemini/NVIDIA is optional and must not be required.
- Accepted proposals appear under AI Proposals; they are not added to CanonicalModel threats.

**C — Drift detection**

- Select `C. Architecture vs implementation drift` (loads HTTPS Handler + IdentityBinding JSON).
- Click **Analyze Project**.
- Valid binding: one encryption drift finding (`Handler__interface` ↔ `handle_request__interface`) with provenance. Not a vulnerability.
- No binding: set Observed Artifact to None (or remove `identity_bindings`) and Analyze Project → 0 findings for that pair.

## 14. Evaluation

Use stored artifacts; do not invent accuracy scores.

| Claim / capability | Status |
| --- | --- |
| Architecture → CanonicalModel | SUPPORTED |
| Deterministic attack-surface candidates from architecture | SUPPORTED |
| STRIDE + selected EMB3D candidate threats | SUPPORTED |
| Attack trees / security-test specifications | SUPPORTED |
| Threat modeling (candidate generation) | SUPPORTED |
| Architecture/implementation drift (known-vs-known) | SUPPORTED |
| Evidence/schema/safety gates on AI proposals | SUPPORTED |
| UNKNOWN preserved | SUPPORTED |
| Attack-surface identification from C/C++ (same engine as architecture) | PARTIALLY_SUPPORTED |
| Safe validation as a strategy (not hardware exploitation) | PARTIALLY_SUPPORTED |
| AI assistance (MockLLM yes; live providers unstable) | PARTIALLY_SUPPORTED |
| TROPIC as additional knowledge context | PARTIALLY_SUPPORTED |
| Conservative architecture/source correspondence | PARTIALLY_SUPPORTED |
| TROPIC improves production accuracy | NOT_SUPPORTED |
| Automatic vulnerability detection | NOT_SUPPORTED |
| Zero drift means secure | NOT_SUPPORTED |
| LLM improves threat detection | NOT_SUPPORTED |

Overall readiness recorded in Task 2.2: **SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK**. Critical implementation gap: **NO_CRITICAL_IMPLEMENTATION_GAP**.

## 15. Limitations

**Architecture / data.** CanonicalModel is architecture-first. Primary counts are the Connected Sensor Gateway fixture, not a product inventory. Reviewed ground-truth slices are non-exhaustive.

**Source-code analysis.** C/C++ extraction is lexical/structural. No taint, exploitability, or general vulnerability analysis. Many gateway/source entities remain unmatched. L3 accepted pairs = 0 on the real fixture.

**AI / provider.** MockLLM is not production LLM behavior. Live Gemini was `provider_still_unstable` (persistent HTTP 429) in stored availability experiments.

**Correspondence.** Some drift cases require an explicit 1:1 IdentityBinding. Bindings are not discovered mappings.

**Validation.** Local model inspection only. No JTAG/UART/network/firmware execution.

**Evaluation.** Additive-candidate and concept-coverage metrics are proxies, not precision/recall or vulnerability-detection accuracy.

## 16. What the system does NOT claim

- Automatic vulnerability detection
- Complete embedded-security coverage
- Complete source-code security analysis
- Automatic correspondence between arbitrary architecture and implementation entities
- Production-grade LLM accuracy
- Proof of security from zero drift
- That TROPIC improves production accuracy
- That AI detects all attack surfaces or eliminates false positives

## 17. Repository structure

```text
techgium/
├── README.md
├── docker-compose.yml
├── .env.example
├── backend/                 FastAPI app, pytest
│   ├── app/
│   │   ├── extraction/
│   │   ├── model/
│   │   ├── security/
│   │   ├── knowledge/tropic/
│   │   ├── ai/
│   │   ├── evaluation/
│   │   ├── api/
│   │   └── main.py
│   └── tests/
├── frontend/                Security Analysis Workbench
│   └── src/
├── knowledge/               Bundled STRIDE / EMB3D / protocol data
├── tropic-adf/              TROPIC catalog clone (overlay source)
├── adf/                     Related ADF checkout
├── examples/architectures/  connected_sensor_gateway.mmd
└── experiments/results/     Timestamped evaluation artifacts
```

## 18. Evaluation artifacts

Repository-relative:

- Demo: `experiments/results/final_mvp_demo_20260919T192154Z.json` and `_summary.md`
- Technical evaluation: `experiments/results/final_technical_evaluation_20260919T194213Z.json` and `_summary.md`
- Submission-readiness: `experiments/results/techgium_submission_readiness_20260919T195403Z.json` and `_summary.md`
- Supporting families live under `experiments/results/` (source alignment, IdentityBinding audits, live-LLM availability, research release audit)
- Package notes: `backend/app/evaluation/README.md`

CLI regenerates timestamped copies; the files above are the Task 2.0–2.2 freeze used by this README.

## 19. Current status

**SUBMISSION_READY_WITH_MINOR_DOCUMENTATION_WORK**

Remaining work is presentation/documentation (this evaluator landing page, and a separate 3–5 minute presenter script if needed). There is **NO_CRITICAL_IMPLEMENTATION_GAP**.
