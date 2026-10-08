# Experiments

`run_experiment(scenario_id, provider=None)` loads a dataset scenario, builds the deterministic baseline, runs AI analysis, evaluates with Task 1.12 metrics, and returns an `ExperimentResult`. AI output is never written into CanonicalModel.

## Providers

- **mock** (default): deterministic payloads in `dataset/mocks.py`. Repeats with `repeat_count` must match.
- **nvidia**: `NVIDIAKimiProvider` when `NVIDIA_API_KEY` is set. Output may vary; provenance includes model, prompt versions, reasoning effort, timestamp, scenario, run number. Aggregate **numeric** mean/min/max only — do not average text.

Missing NVIDIA key yields `provider_available=false` / errors; pytest does not require the key.

## Metrics

Reuse `EvaluationReport`. `ai_additive_value_rate` is an additive-candidate **proxy**, not precision or usefulness. `ai_unique_additive_value_rate` is the AI-unique additive-candidate **proxy** (baseline-non-duplicate accepted proposals, collapsing same-type AI-vs-AI semantic duplicates). Neither is novelty. `concept_coverage` is not formal recall.

## Repeatability

Deterministic IDs (surfaces, threats, trees, tests) must match across two baseline builds. Mock experiment results match across repeats. LLM results are not claimed deterministic.
