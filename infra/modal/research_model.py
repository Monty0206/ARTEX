"""Modal deployment for the ASRI `research` role — a STANDARD open-weight model.

Per docs/MODEL_POLICY.md, this is NOT an abliterated model. Pick a standard
open-weight instruct model whose architecture, revision, licence, quantisation
and GPU fit you have VERIFIED. Scale-to-zero keeps cost within the <$100/mo
target (docs/DEPLOYMENT.md).

Isolation (MODEL_POLICY §3): the container has no ARTEX credentials, no access
to targets, and no outbound network beyond model-weight download. It exposes a
single /generate endpoint that returns text only. The deterministic ARTEX engine
enforces all authorization/scope/execution decisions — never this model.

Deploy:
    modal deploy infra/modal/research_model.py

Then set ARTEX_MODAL_RESEARCH_URL to the deployed endpoint URL and run the
backend with ARTEX_AI_MODE=auto.

NOTE: `MODEL_ID` / `REVISION` are intentionally placeholders. Choose and pin an
exact verified model + revision before deploying; do not deploy an unpinned ref.
"""
from __future__ import annotations

import os

import modal

# ---- Choose & VERIFY before deploying (architecture, revision, licence, quant,
# GPU memory, vLLM compatibility, benchmark). Pin an exact revision, never a tag.
MODEL_ID = os.environ.get("ARTEX_RESEARCH_MODEL_ID", "<pin-a-verified-open-weight-instruct-model>")
REVISION = os.environ.get("ARTEX_RESEARCH_MODEL_REVISION", "<pin-exact-commit-sha>")
GPU = os.environ.get("ARTEX_RESEARCH_GPU", "A10G")  # right-size for the chosen model
SCALEDOWN_SECONDS = 120  # scale-to-zero: no idle GPU burn

image = (
    modal.Image.debian_slim()
    .pip_install("vllm==0.6.3", "fastapi==0.115.5")
)

app = modal.App("artex-research-model")


@app.cls(
    image=image,
    gpu=GPU,
    scaledown_window=SCALEDOWN_SECONDS,
    # No secrets mounted: this model receives no ARTEX credentials.
)
class ResearchModel:
    @modal.enter()
    def load(self):
        from vllm import LLM  # imported in-container only

        if MODEL_ID.startswith("<"):
            raise RuntimeError(
                "MODEL_ID is a placeholder. Pin a verified open-weight model + revision first."
            )
        self.llm = LLM(model=MODEL_ID, revision=REVISION, dtype="auto")

    @modal.fastapi_endpoint(method="POST")
    def generate(self, payload: dict) -> dict:
        from vllm import SamplingParams

        system = payload.get("system", "")
        prompt = payload.get("prompt", "")
        full = f"<|system|>\n{system}\n<|user|>\n{prompt}\n<|assistant|>\n"
        params = SamplingParams(
            temperature=float(payload.get("temperature", 0.2)),
            max_tokens=int(payload.get("max_tokens", 800)),
        )
        out = self.llm.generate([full], params)[0]
        text = out.outputs[0].text
        return {
            "text": text,
            "model": MODEL_ID,
            "prompt_tokens": len(out.prompt_token_ids),
            "completion_tokens": len(out.outputs[0].token_ids),
        }
