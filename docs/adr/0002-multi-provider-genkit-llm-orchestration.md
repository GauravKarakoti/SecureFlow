# ADR-0002: Multi-Provider LLM Orchestration via Genkit

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decision Owners:** SecureFlow AI & Scanner Maintainers

## Context

SecureFlow pairs deterministic static scanners with LLM reasoning for context-aware vulnerability explanation, prioritization, and remediation patch suggestions. Teams deploying SecureFlow have conflicting requirements: hosted users want ultra-low-latency cloud inference (e.g., Groq), whereas regulated organizations and air-gapped environments prohibit sending proprietary code outside private VPCs or developer workstations.

## Decision

Standardize AI flows on **Firebase Genkit** (`src/ai/genkit.ts`, `src/ai/flows/*`) with **Groq** as the default cloud provider and an OpenAI-compatible provider abstraction (`getAiInstance()` in `src/ai/genkit.ts`) for local and private endpoints:

- **Default Cloud Provider:** `genkitx-groq` with `DEFAULT_AI_MODEL_ID = "openai/gpt-oss-20b"` for low-latency PR analysis.
- **Pluggable Local & Private Providers (`src/ai/model-config.ts`, `src/ai/local-model.ts`):** Selecting `AI_PROVIDER` (`groq`, `ollama`, `vllm`, `openai`) and `AI_BASE_URL` routes every Genkit flow cleanly through a unified `getAiInstance()` call without duplicating flow logic.
- **Security & Resilience Boundaries:**
  - Deterministic scanners and secret redaction (`src/lib/armor/secret-masking.ts`) run _before_ model prompts are constructed so raw secrets never reach external LLM APIs.
  - Prompt-injection heuristics (`src/ai/flows/heist-prompt-guard.ts`) isolate untrusted diff text as data rather than instructions.
  - Circuit breakers, fallback models, and response validation (`src/ai/resilience.ts`) degrade safely if an upstream provider fails or throttles.
  - `MOCK_LLM=true` enables deterministic CI, Playwright E2E, and load-test execution with zero external API calls.

## Alternatives Considered

- **Direct Single-Vendor SDK Calls Scattered Across Workers:** Rejected because switching providers or adding fallback chains would require updating every prompt/flow independently.
- **Mandatory External Cloud LLM Only:** Rejected because self-hosted and enterprise teams need zero-egress local inference (`Ollama` / `vLLM`) without losing explainability.

## Consequences

### Positive

- Flows call `getAiInstance()` once and automatically honor `AI_PROVIDER`, `AI_MODEL`, and `AI_BASE_URL`.
- Air-gapped deployments can keep source code completely inside their own network (`docs/local-inference.md`).
- Deterministic static checks still complete and gate PRs even when the AI circuit breaker trips.

### Trade-offs & Mitigations

- Model identifiers differ slightly between `groq-sdk` and Genkit namespaces (`groq/` prefix); `toGenkitGroqModel()` centralizes normalization so callers never silently hit `NOT_FOUND`.
- Output schemas must tolerate imperfect model JSON (`confidence` / severity fallbacks tested across `src/lib/severity.ts`).

## Related Files & References

- `src/ai/genkit.ts`, `src/ai/model-config.ts`, `src/ai/local-model.ts`, `src/ai/resilience.ts`
- `src/ai/flows/heist-prompt-guard.ts`
- [Local Inference & VRAM Guide](../local-inference.md)
- [AI Security & Prompt Injection Defense](../security/prompt-injection.md)
