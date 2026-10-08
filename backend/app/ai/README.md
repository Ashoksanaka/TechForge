# AI reasoning layer

The deterministic pipeline (CanonicalModel, surfaces, threats, trees, tests, TestResult) is the source of truth. This package asks an LLM for **proposals** (`AIAnalysisResult`) and never merges them into those collections.

## Provider abstraction

`LLMProvider.generate_structured(system, user, task)` is the only engine-facing API. `NVIDIAKimiProvider` calls NVIDIA's OpenAI-compatible `POST /v1/chat/completions`. Swap providers by injecting a different object; do not change threat/tree/test generators.

Initial model: `moonshotai/kimi-k3` at `https://integrate.api.nvidia.com/v1`. Configure `NVIDIA_API_KEY`, `NVIDIA_MODEL`, `NVIDIA_BASE_URL`, `NVIDIA_REASONING_EFFORT` (default `high`). Never log the API key.

## Structured output

Responses must be JSON `{"proposals":[...]}` matching `AIThreatProposal`, `AIAttackPathProposal`, or `AITestProposal` (`extra=forbid`). Schema validation, exact evidence IDs, existing entity IDs, framework/test-type enums, safety, UNKNOWN wording, and duplicate detection happen in `validator.py`. Invalid items are rejected, not trusted.

## UNKNOWN

Unknown authentication/encryption/privilege is not disabled, enabled, or vulnerable. Proposals that assert "unencrypted", "is unauthenticated", or kernel escalation as fact are rejected.

## Safety

Analysis only. Destructive firmware ops, uncontrolled flood, hardware paths, shell/code, credential dump, and exploit instructions are rejected. AI cannot execute tests or emit `TestResult`. Threat proposals have no status field; they are not confirmed/validated/mitigated.

## Provenance

Each result records provider, model, prompt version, reasoning effort, UTC timestamp, and optional source model version. No API keys.

## Failure isolation

Missing key, timeout, HTTP errors, empty/invalid JSON, and schema failures return `errors` and empty proposal lists. `generate_threats` and the rest of the security pipeline are unchanged.

## Mock and replacement

`MockLLMProvider` supplies fixtures for pytest. Future vendors implement `LLMProvider` only.
