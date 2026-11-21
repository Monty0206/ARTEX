# ARTEX AI Model Policy

This document governs which AI models ARTEX uses, how they are isolated, and the
explicit decision taken on *abliterated* (safety-stripped) models.

## 1. The four ASRI roles

ARTEX's reasoning layer (ASRI) uses four **architecturally distinct** roles so
that independent models can examine the same finding and disagree:

| Role | Purpose | Default model class |
|------|---------|---------------------|
| `lead` | Lead architect & reasoning coordinator | Claude (Fable/Opus class) via API |
| `research` | Independent security-research agent, alternative-hypothesis generation | Standard open-weight instruct model (Qwen3 / Llama-3.x) on Modal + vLLM |
| `coder` | Source-code & API implementation analysis | Qwen2.5-Coder-Instruct on Modal + vLLM |
| `reviewer` | Independent validation & report review | Qwen reasoning-class model on Modal + vLLM |

The value of the multi-model design comes from **architectural diversity** —
different pretraining, different failure modes — not from removing safety from
any one model.

## 2. Decision: no abliterated / safety-stripped models

**ARTEX does not source, verify, deploy, or route to abliterated models.**

### What "abliterated" means
Abliteration identifies the "refusal direction" in a model's activation space
and removes it from the weights, so the model stops refusing. It is not a
security capability — it is the removal of safety behavior from a
general-purpose model. The result will comply with arbitrary harmful requests,
not only authorized-security ones.

### Why ARTEX excludes it
- Standing up a safety-stripped general model as a **networked, agentic**
  attack-hypothesis generator is a capability-uplift risk that the platform's
  isolation controls do not mitigate. Isolation constrains what the model can
  **touch** (OS, network, credentials); it does not constrain what the model
  **emits** when prompted off-task.
- The platform's trustworthiness depends on an auditable, defensible AI supply
  chain. "We deployed an uncensored model" is not defensible to a customer,
  auditor, or regulator.

### Why this costs nothing functionally
The `research` role needs a model that (a) reasons well about SSRF / IDOR /
injection / authz and (b) does not bail on *authorized* security analysis.
Standard instruct models (Qwen3, Llama-3.x) given:
1. a security-research system prompt,
2. explicit authorized-scope + evidence context, and
3. the ASRI evidence-grounding wrapper,
do this well. The independent-hypothesis and cross-model-disagreement value is
preserved because it derives from model diversity, not from uncensoring.

### Handling genuine over-refusal
If a standard model over-refuses a *legitimate authorized* task, the remedy is
prompt/context engineering (clear authorization framing, scope, and the fact
that findings feed defensive remediation) — handled in
`artex/ai/prompts.py` — **not** weight modification.

## 3. Model isolation (applies to every open-weight role)

Each open-weight role gets its own:
- Modal deployment & inference endpoint (`infra/modal/`)
- Resource allocation (GPU type, scale-to-zero, concurrency cap)
- Structured logging & usage/token/GPU-cost tracking (`artex.ai.usage`)
- Model configuration & evaluation benchmarks (`artex.ai.benchmark`)

Open-weight models receive **no** OS access, **no** credentials, and **no**
outbound network access beyond the inference request/response. They return text
only. All authorization, scope, and execution decisions are made by the
deterministic engine (`artex.authorization`, `artex.engines`).

## 4. Hard rule

> An AI model's agreement is **never** treated as proof of a vulnerability.
> Findings require deterministic evidence. Models rank, hypothesize, and
> explain; the engine verifies.
