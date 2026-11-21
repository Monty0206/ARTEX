"""AI provider interface and implementations.

Providers are interchangeable. The OfflineProvider lets the entire ARTEX
pipeline run and be tested with no credentials and zero cost; ClaudeProvider and
ModalProvider are drop-in replacements when configured.

A provider NEVER executes actions or touches targets — it returns text only.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class ModelRequest:
    role: str
    system: str
    prompt: str
    max_tokens: int = 800
    temperature: float = 0.2
    context: dict = field(default_factory=dict)


@dataclass
class ModelResponse:
    text: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: int = 0
    ok: bool = True
    error: str | None = None
    # Structured analysis parsed/derived from the model (see schema below).
    analysis: dict = field(default_factory=dict)


def _approx_tokens(text: str) -> int:
    # Cheap deterministic token estimate (~4 chars/token).
    return max(1, len(text) // 4)


class Provider(Protocol):
    name: str

    def generate(self, req: ModelRequest) -> ModelResponse: ...


class OfflineProvider:
    """Deterministic, credential-free provider.

    Produces a structured security-analysis object derived deterministically from
    the request so the pipeline, router, and comparison engine are fully
    exercisable (and the comparison can surface agreement/disagreement) offline.
    The output is clearly labelled as heuristic, never as verified fact.
    """

    name = "offline"

    # A small deterministic "model personality" per role so different roles can
    # legitimately disagree (which is the point of ASRI comparison).
    _ROLE_BIAS = {
        "lead": 0.60,
        "research": 0.75,     # more willing to hypothesize
        "coder": 0.55,
        "reviewer": 0.40,     # more skeptical / downgrades confidence
    }

    def __init__(self, label: str = "offline-deterministic"):
        # Label lets a config-registered offline model surface its own id while
        # remaining a zero-cost, no-network deterministic provider.
        self.label = label

    def generate(self, req: ModelRequest) -> ModelResponse:
        start = time.time()
        seed = int(hashlib.sha256((req.role + req.prompt).encode()).hexdigest(), 16)
        bias = self._ROLE_BIAS.get(req.role, 0.5)
        # Deterministic pseudo-confidence in [0,1].
        base = (seed % 1000) / 1000.0
        confidence = round(min(1.0, max(0.0, 0.5 * base + 0.5 * bias)), 3)

        evidence = req.context.get("evidence", [])
        has_evidence = bool(evidence)
        # Without evidence, every role must refuse to assert and ask for a test.
        asserts_vuln = has_evidence and confidence >= 0.6

        hypothesis = req.context.get("hypothesis", "potential access-control weakness")
        analysis = {
            "role": req.role,
            "heuristic": True,
            "asserts_vulnerability": asserts_vuln,
            "confidence": confidence,
            "hypothesis": hypothesis,
            "assumptions": []
            if has_evidence
            else [f"assumes {hypothesis} without supporting evidence"],
            "evidence_cited": list(evidence),
            "recommended_tests": []
            if asserts_vuln
            else [f"controlled in-scope validation of: {hypothesis}"],
            "note": "offline heuristic output — not a verified finding",
        }
        text = json.dumps(analysis, indent=2)
        return ModelResponse(
            text=text,
            model=self.label,
            prompt_tokens=_approx_tokens(req.system + req.prompt),
            completion_tokens=_approx_tokens(text),
            latency_ms=int((time.time() - start) * 1000),
            analysis=analysis,
        )


class ClaudeProvider:
    """Lead-role provider backed by the Anthropic API.

    Only constructed when an API key is configured. Falls back are handled by the
    router, not here. Network call is intentionally lazy-imported so the package
    imports with no extra deps.
    """

    name = "claude"

    def __init__(self, api_key: str, model: str):
        self.api_key = api_key
        self.model = model

    def generate(self, req: ModelRequest) -> ModelResponse:
        start = time.time()
        try:
            import httpx

            resp = httpx.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": self.model,
                    "max_tokens": req.max_tokens,
                    "system": req.system,
                    "messages": [{"role": "user", "content": req.prompt}],
                },
                timeout=60,
            )
            resp.raise_for_status()
            data = resp.json()
            text = "".join(
                block.get("text", "") for block in data.get("content", [])
                if block.get("type") == "text"
            )
            usage = data.get("usage", {})
            return ModelResponse(
                text=text,
                model=data.get("model", self.model),
                prompt_tokens=usage.get("input_tokens", _approx_tokens(req.prompt)),
                completion_tokens=usage.get("output_tokens", _approx_tokens(text)),
                latency_ms=int((time.time() - start) * 1000),
                analysis=_try_parse_json(text),
            )
        except Exception as exc:  # noqa: BLE001 — surfaced to router for fallback
            return ModelResponse(
                text="", model=self.model, ok=False, error=str(exc),
                latency_ms=int((time.time() - start) * 1000),
            )


class ModalProvider:
    """Open-weight role provider backed by a Modal /generate endpoint.

    The endpoint runs a STANDARD open-weight instruct model on vLLM (see
    MODEL_POLICY.md — no abliterated models). The model receives only the
    request/response; no OS, credentials, or outbound network.
    """

    name = "modal"

    def __init__(self, url: str, model_label: str):
        self.url = url
        self.model_label = model_label

    def generate(self, req: ModelRequest) -> ModelResponse:
        start = time.time()
        try:
            import httpx

            resp = httpx.post(
                self.url,
                json={
                    "system": req.system,
                    "prompt": req.prompt,
                    "max_tokens": req.max_tokens,
                    "temperature": req.temperature,
                },
                timeout=120,
            )
            resp.raise_for_status()
            data = resp.json()
            text = data.get("text", "")
            return ModelResponse(
                text=text,
                model=data.get("model", self.model_label),
                prompt_tokens=data.get("prompt_tokens", _approx_tokens(req.prompt)),
                completion_tokens=data.get("completion_tokens", _approx_tokens(text)),
                latency_ms=int((time.time() - start) * 1000),
                analysis=_try_parse_json(text),
            )
        except Exception as exc:  # noqa: BLE001
            return ModelResponse(
                text="", model=self.model_label, ok=False, error=str(exc),
                latency_ms=int((time.time() - start) * 1000),
            )


class OpenAICompatibleProvider:
    """Generic provider for any OpenAI-compatible /chat/completions endpoint.

    Works with most self-hosted and third-party open-weight inference servers
    (vLLM's OpenAI server, TGI, Ollama's OpenAI shim, etc.). Model-specific
    settings come entirely from the ModelSpec — nothing is hardcoded in core.
    """

    name = "openai_compatible"

    def __init__(self, endpoint: str, model_id: str, api_key: str | None = None):
        self.endpoint = endpoint.rstrip("/")
        self.model_id = model_id
        self.api_key = api_key

    def generate(self, req: ModelRequest) -> ModelResponse:
        start = time.time()
        try:
            import httpx

            headers = {"content-type": "application/json"}
            if self.api_key:
                headers["authorization"] = f"Bearer {self.api_key}"
            url = self.endpoint
            if not url.endswith("/chat/completions"):
                url = url + "/v1/chat/completions"
            resp = httpx.post(
                url,
                headers=headers,
                json={
                    "model": self.model_id,
                    "max_tokens": req.max_tokens,
                    "temperature": req.temperature,
                    "messages": [
                        {"role": "system", "content": req.system},
                        {"role": "user", "content": req.prompt},
                    ],
                },
                timeout=120,
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"]
            usage = data.get("usage", {})
            return ModelResponse(
                text=text,
                model=data.get("model", self.model_id),
                prompt_tokens=usage.get("prompt_tokens", _approx_tokens(req.prompt)),
                completion_tokens=usage.get("completion_tokens", _approx_tokens(text)),
                latency_ms=int((time.time() - start) * 1000),
                analysis=_try_parse_json(text),
            )
        except Exception as exc:  # noqa: BLE001
            return ModelResponse(
                text="", model=self.model_id, ok=False, error=str(exc),
                latency_ms=int((time.time() - start) * 1000),
            )


def _expand_env(value: str | None) -> str | None:
    """Expand ${VAR} placeholders in a config string from the environment."""
    if value is None:
        return None
    import re

    def sub(m):
        return os.environ.get(m.group(1), "")

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", sub, value)


class ProviderBuildError(RuntimeError):
    pass


def build_provider(spec) -> Provider:
    """Factory: construct a Provider from a ModelSpec. Credentials are read from
    the environment variable the spec NAMES — never stored in spec or code.

    Raises ProviderBuildError if a required endpoint/credential is missing, so the
    router can fall back to offline instead of crashing.
    """
    provider = spec.provider
    api_key = os.environ.get(spec.api_key_env) if spec.api_key_env else None
    endpoint = _expand_env(spec.endpoint)

    if provider == "offline":
        return OfflineProvider(label=spec.model_id)
    if provider == "claude":
        if not api_key:
            raise ProviderBuildError(
                f"model '{spec.key}' needs credential env '{spec.api_key_env}'"
            )
        return ClaudeProvider(api_key, spec.model_id)
    if provider == "modal":
        if not endpoint:
            raise ProviderBuildError(f"model '{spec.key}' needs an endpoint")
        return ModalProvider(endpoint, spec.model_id)
    if provider == "openai_compatible":
        if not endpoint:
            raise ProviderBuildError(f"model '{spec.key}' needs an endpoint")
        return OpenAICompatibleProvider(endpoint, spec.model_id, api_key)
    raise ProviderBuildError(f"unknown provider '{provider}'")


def _try_parse_json(text: str) -> dict:
    try:
        start = text.index("{")
        end = text.rindex("}") + 1
        return json.loads(text[start:end])
    except (ValueError, json.JSONDecodeError):
        return {}
