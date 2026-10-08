# 3–5 Minute Techgium Demo

Presenter script for the Security Analysis Workbench. Use the live UI labels below; do not invent controls.

**Before the session:** `docker compose up --build -d`, then open http://localhost:5173. API keys are not required.

**Do not say:** we detect vulnerabilities automatically; we guarantee security; the AI has high accuracy; TROPIC improves production accuracy; zero drift means the implementation is secure.

---

## 0:00–0:30 — Problem

**Show:** Header “Security Analysis Workbench” and the eight-step list (Project / Scenario → … → Evidence).

**Say:**

Embedded systems mix software, network, physical, peripheral, firmware, and storage interaction points. Manual threat models are hard to keep aligned when architecture and implementation change. This project runs **deterministic** security analysis first, then optional **constrained AI proposals** that never replace the canonical model.

---

## 0:30–1:30 — Path A: Deterministic Architecture Analysis

1. **Demo path** → `A. Baseline analysis`.
2. Confirm **Architecture (Mermaid)** shows the Connected Sensor Gateway (MQTT, JTAG, UART, Firmware Flash). **Observed Artifact** should be `None`.
3. Click **Analyze**.
4. Wait for “Analysis complete.”
5. Point at **Analysis Summary**: Attack Surfaces **15**, Candidate Threats **58**, Attack Trees **58**, Security Tests **117**.
6. State the frozen baseline: **6 / 4 / 8 / 15 / 58 / 58 / 117 / 117** (components / interfaces / flows / surfaces / threats / trees / tests / validation results). The first three counts are the CanonicalModel freeze; the summary cards show the last four. The hint under the buttons also repeats the full sequence.
7. Results tabs, in order:
   - **Surfaces** — filter Protocol or Category if needed; point to MQTT, JTAG/UART, firmware/storage.
   - **Threats** — Framework column: STRIDE and EMB3D; status is `candidate`.
   - **Trees** — one tree per candidate threat.
   - **Tests** — specifications, status NOT RUN until **Validate**.
8. Optional, if time: **Validate**, then **Validation** tab (117 local results). Skip if the clock is tight.

**Say once:** These are candidate-analysis artifacts, not confirmed vulnerabilities.

**Say:** STRIDE plus a **selected** EMB3D category list covers network/MQTT, debug/JTAG/UART, and firmware/storage on this fixture. That is not complete EMB3D coverage.

---

## 1:30–2:15 — Path B: AI Augmentation

1. **Demo path** → `B. AI augmentation` (gateway architecture, Observed Artifact `None`).
2. Check **Include evaluation with AI Analysis**.
3. Click **AI Analysis**.
4. Open the **AI Proposals** tab.
5. Point at the banner: “AI proposal — not merged into deterministic security findings.”
6. Under **Threat Proposals**, show an accepted item and its **Evidence refs**.
7. Open **Evaluation**. Treat Additive candidates / Concept coverage as **proxies**, not accuracy. Note **Accepted proposals (threats)** and **Safety rejection rate**.

**The workbench lists accepted proposals only.** It does not list each rejected proposal. The stored CLI demo (`python -m app.evaluation.final_mvp_demo`) recorded **accepted_threats=1**, **rejected=5**.

**Say:**

The deterministic model remains the source of truth. AI only proposes additional analysis, and proposals are validated before acceptance.

This live path uses the configured backend provider; the **reproducible** demo uses **MockLLM**, so evaluation does not depend on external APIs. An accepted proposal is **not** a confirmed vulnerability.

---

## 2:15–3:45 — Path C: Architecture vs Implementation Drift

Use **Analyze Project**. Ignore the always-visible lower **Drift Detection** form unless recovery needs it. Use the **Drift Detection** block that appears **after** Analyze Project (`Findings: …`).

### 1. No binding

1. **Demo path** → `C. Architecture vs implementation drift` (loads HTTPS Handler and binding JSON).
2. In **Observed Configuration (JSON)**, delete the `identity_bindings` array (keep the `handle_request__interface` object with `"encrypted": "disabled"`).
3. Click **Analyze Project**.
4. Drift Detection: **Findings: 0** and “No known drift found.”

**Say:**

Without explicit correspondence, the implementation entity remains unmatched, so the system does not invent a comparison.

### 2. Valid IdentityBinding

1. **Demo path** → `C. Architecture vs implementation drift` again (restores the JSON).
2. Point at `architecture_entity_id`: `Handler__interface` and `implementation_entity_id`: `handle_request__interface`.
3. Click **Analyze Project**.
4. Drift Detection: **Findings: 1**.
5. On the finding card, show:
   - Architecture entity: `Handler__interface`
   - Implementation entity: `handle_request__interface`
   - Property: encryption
   - Expected → Observed (architecture vs configuration)
   - **Architecture Evidence**
   - **Implementation Evidence**
   - **Configuration Binding Evidence** / **IdentityBinding ID**

**Say:**

An observed difference between the architecture's expected security property and the implementation artifact's observed property.

Do **not** call it a vulnerability.

Unresolved, ambiguous, or conflicting bindings, and UNKNOWN properties, do not produce automatic drift.

---

## 3:45–4:30 — Why This Architecture Matters

**Say:**

Deterministic extraction establishes factual system structure. AI augments rather than replaces that source of truth. Evidence IDs make generated results auditable. Conservative correspondence refuses unsupported cross-artifact conclusions. UNKNOWN stays UNKNOWN instead of becoming “insecure.” Drift becomes visible only when correspondence is explicitly established.

---

## 4:30–5:00 — Closing

**Say:**

What you saw is architecture-first embedded threat modeling, plus deterministic attack-surface, threat, tree, and test generation, plus constrained AI augmentation, plus auditable architecture/implementation drift detection.

---

# Presenter cheat sheet

| Time | Action | What to show | Expected result | What to say |
| --- | --- | --- | --- | --- |
| 0:00 | Open workbench | Title + eight-step list | Page loaded | Embedded surfaces; deterministic first, AI second |
| 0:30 | Demo path **A. Baseline analysis** → **Analyze** | Gateway Mermaid; Analysis Summary | 15 / 58 / 58 / 117; freeze 6/4/8/15/58/58/117/117 | Candidate artifacts, not vulnerabilities |
| 0:50 | Tabs **Surfaces**, **Threats**, **Trees**, **Tests** | MQTT, JTAG, UART, Flash; STRIDE + EMB3D | Surfaces filterable; threats `candidate` | Selected EMB3D, not complete coverage |
| 1:30 | Demo path **B** → check **Include evaluation with AI Analysis** → **AI Analysis** | **AI Proposals** + **Evaluation** | Accepted proposal + evidence refs; evaluation proxies | CanonicalModel is source of truth; MockLLM for the reproducible demo |
| 2:15 | Demo path **C**; remove `identity_bindings`; **Analyze Project** | Drift Detection | Findings: 0 | Unmatched; no invented comparison |
| 3:00 | Demo path **C** again; **Analyze Project** | Finding card + evidence blocks | Findings: 1 encryption mismatch | Property mismatch, not a vulnerability |
| 3:45 | Face the evaluators | Same screen | — | Conservative correspondence; UNKNOWN preserved |
| 4:30 | Close | — | — | Architecture-first + deterministic generation + constrained AI + auditable drift |

---

# If something goes wrong

Do not change production code during the demo.

| Symptom | Likely cause | Recovery |
| --- | --- | --- |
| Workbench does not load | Frontend container down | `docker compose up --build -d`; reload http://localhost:5173 |
| Analyze / Analyze Project / AI Analysis fails or hangs | Backend down | `curl http://localhost:8000/api/health` should return `{"status":"ok"}`; restart compose; retry |
| Analysis Summary empty / no tabs | Request failed or still running | Wait for “Analysis complete.” If an alert appears, retry **Analyze**. Confirm Demo path **A** and gateway Mermaid |
| AI Proposals empty or “AI analysis unavailable” | Provider error or AI not requested | Deterministic tabs still count. Use the CLI: from `backend/`, `python -m app.evaluation.final_mvp_demo` (MockLLM). Do not require live APIs |
| Evaluation tab: “Evaluation was not requested.” | Checkbox off | Check **Include evaluation with AI Analysis**, click **AI Analysis** again |
| Drift Findings: 0 after Path C | Bindings missing or wrong button | Re-select **C. Architecture vs implementation drift**, confirm `identity_bindings` in the JSON, click **Analyze Project** (not **Analyze**) |
| Drift analysis not performed | Observed Artifact is `None` | Set Observed Artifact to **Configuration** with the Path C JSON, then **Analyze Project** |
| Two “Drift Detection” blocks | Project result vs always-on form | Use the block immediately under the buttons after **Analyze Project**. Skip the lower form |
| Counts not 15/58/58/117 | Wrong diagram | Demo path **A** reloads the gateway; click **Analyze** again |

Offline fallback if the UI is unusable: `cd backend && python -m app.evaluation.final_mvp_demo` and show `experiments/results/final_mvp_demo_*_summary.md`.

---

# Questions evaluators may ask

1. **Why not use an LLM for the whole threat model?**  
   The CanonicalModel, surfaces, STRIDE/EMB3D candidates, trees, and tests are deterministic and repeatable. AI is an optional proposal layer with schema, evidence, and safety validation. It does not modify CanonicalModel.

2. **What is the source of truth?**  
   CanonicalModel from architecture extraction (`backend/app/model`). AI output lives under `ai_analysis` only.

3. **Why STRIDE + EMB3D?**  
   STRIDE does not by itself cover debug/JTAG/UART, firmware/storage, and peripheral/physical surfaces typical of embedded systems. The project adds a **selected** EMB3D category list. It does not claim complete EMB3D coverage.

4. **What is the difference between a threat and a vulnerability?**  
   Generated items are **candidate threats** (status `candidate`). They are not confirmed weaknesses, exploits, or CVE-class findings. Automatic vulnerability detection is **NOT_SUPPORTED**.

5. **How do you handle UNKNOWN security properties?**  
   UNKNOWN is not treated as disabled or insecure. Architecture `enabled` vs implementation `unknown` is not drift. AI proposals that treat UNKNOWN as fact are rejected.

6. **How does drift detection establish correspondence?**  
   Hierarchy: L1 exact ID, then L2 deterministic semantic identity, then explicit 1:1 IdentityBinding, then bounded L3, else unmatched. `compare_drift` compares known vs known properties only.

7. **Why require IdentityBinding?**  
   Architecture IDs and implementation IDs often differ (`Handler__interface` vs `handle_request__interface`). Without an explicit 1:1 binding, the pair stays unmatched. Bindings are configuration-declared, not discovered by AI.

8. **What does the AI actually contribute?**  
   Optional extra threat/path/test **proposals**, gated by the validator. Stored MockLLM demo: 1 accepted threat proposal, 5 rejected. That is not production LLM quality.

9. **How did you evaluate the system?**  
   Frozen gateway baseline 6/4/8/15/58/58/117/117; Task 2.1 technical evaluation; Task 2.2 submission-readiness audit. Metrics such as additive-candidate count and concept coverage are **proxies**. Live Gemini availability was unstable and is not required for the demo. See `experiments/results/final_technical_evaluation_20260919T194213Z_summary.md` and `experiments/results/techgium_submission_readiness_20260919T195403Z_summary.md`.

10. **What are the current limitations?**  
    Architecture-first fixture scale; C/C++ extraction is lexical, not vulnerability analysis; L3 accepted pairs = 0 on the real gateway/source fixture; source-fixture drift = 0 is not proof of no defects; validation is local/safe, not hardware; MockLLM ≠ production LLM; TROPIC is not shown to improve production accuracy.

---

# Verification notes (for authors, not spoken)

| Item | Verified against |
| --- | --- |
| Demo path options, Analyze, Analyze Project, AI Analysis, Validate, Include evaluation… | `frontend/src/App.tsx` |
| Tabs Surfaces, Threats, Evidence, Trees, Tests, Validation, AI Proposals, Evaluation | `frontend/src/App.tsx` `TABS` |
| Summary cards 15/58/58/117 (not 6/4/8) | `SummaryCards.tsx`; freeze text under Path A |
| AI panel shows accepted proposals + evidence refs, not a rejected list | `AIPanel.tsx` |
| Evaluation proxies | `EvaluationPanel.tsx` |
| Drift finding fields and IdentityBinding block | `DriftFindings.tsx`; `frontend/src/data/demo.ts` |
| Path C JSON Handler ↔ handle_request, encrypted disabled | `demo.ts` |
| MockLLM 1 accepted / 5 rejected | `experiments/results/final_mvp_demo_20260919T192154Z.json` |
| Gateway freeze | README.md §6; Task 2.1/2.2 artifacts |
| Claims / non-claims | README.md §11, §14, §16 |

**Could not be verified in this documentation task:** live click-through of the workbench after compose; whether a given live **AI Analysis** click returns MockLLM or a configured provider (the reproducible CLI uses MockLLM; the UI calls the backend as configured).
