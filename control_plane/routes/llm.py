"""LLM provider / model configuration endpoints.

Routes (all under /v1 to match the existing prefix):
  GET    /v1/llm/config        – current org's LLM config
  PUT    /v1/llm/config        – switch model / provider
  POST   /v1/llm/config/key    – save / rotate encrypted provider API key
  POST   /v1/llm/config/test   – smoke-test the stored key with 1-token inference
  DELETE /v1/llm/config/key    – remove key, revert to platform free tier
  GET    /v1/llm/models        – full model catalogue with tier + cost metadata
"""

from __future__ import annotations

import os
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import LlmConfig, LlmProvider, Org, Secret
from ..routes.runs import current_org   # reuse existing dev-stub dep

router = APIRouter(prefix="/v1/llm", tags=["llm"])

# ── Pydantic schemas ──────────────────────────────────────────────────────────

class LlmConfigOut(BaseModel):
    provider: str
    model_id: str
    has_key: bool
    key_preview: str | None = None   # first 12 chars + "••••••••"

    model_config = {"from_attributes": True}


class UpdateLlmConfigIn(BaseModel):
    provider: LlmProvider
    model_id: str = Field(min_length=3, max_length=256)

    @field_validator("model_id")
    @classmethod
    def free_models_only_on_platform(cls, v: str, info: Any) -> str:
        provider = info.data.get("provider")
        if provider == LlmProvider.platform:
            free_prefixes = (
                "openrouter/z-ai/glm-5.3",
                "openrouter/meta-llama/",
                "openrouter/google/gemma",
                "openrouter/moonshotai/kimi-k2:free",
            )
            if not any(v.startswith(p) for p in free_prefixes):
                raise ValueError(
                    "Platform tier only supports free models. "
                    "Add your own OpenRouter key to unlock paid models."
                )
        return v


class SaveKeyIn(BaseModel):
    provider: LlmProvider
    api_key: str = Field(min_length=10, max_length=512)


class LlmModelInfo(BaseModel):
    model_id: str
    display_name: str
    provider: str
    tier: str                    # "free" | "openrouter" | "direct"
    context_k: int
    cost_per_1m_input: float     # USD; 0 = free
    cost_per_1m_output: float
    description: str
    requires_key: bool


# ── Model catalogue ───────────────────────────────────────────────────────────

_CATALOGUE: list[LlmModelInfo] = [
    # Free (platform key)
    LlmModelInfo(model_id="openrouter/z-ai/glm-5.3", display_name="GLM-5.3", provider="openrouter", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Fast, free model from Zhipu AI. Great for onboarding and low-volume testing. Rate-limited on the platform key.", requires_key=False),
    LlmModelInfo(model_id="openrouter/meta-llama/llama-3.1-8b-instruct:free", display_name="Llama 3.1 8B", provider="openrouter", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Meta's open-source 8B model. Solid reasoning, completely free.", requires_key=False),
    LlmModelInfo(model_id="openrouter/google/gemma-3-12b-it:free", display_name="Gemma 3 12B", provider="openrouter", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Google's open-source 12B model. Good balance of speed and quality.", requires_key=False),
    LlmModelInfo(model_id="openrouter/moonshotai/kimi-k2:free", display_name="Kimi K2 Free", provider="openrouter", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Moonshot AI K2 free tier. Strong at code and reasoning.", requires_key=False),
    # Paid via OpenRouter
    LlmModelInfo(model_id="openrouter/anthropic/claude-haiku-4-5", display_name="Claude Haiku 4.5", provider="openrouter", tier="openrouter", context_k=200, cost_per_1m_input=1.00, cost_per_1m_output=5.00, description="Anthropic's fastest model. Excellent speed-to-quality ratio for high-volume pentesting.", requires_key=True),
    LlmModelInfo(model_id="openrouter/google/gemini-2.5-flash", display_name="Gemini 2.5 Flash", provider="openrouter", tier="openrouter", context_k=1000, cost_per_1m_input=0.30, cost_per_1m_output=1.00, description="Google's best value model. Massive context, very cheap.", requires_key=True),
    LlmModelInfo(model_id="openrouter/moonshotai/kimi-k2", display_name="Kimi K2", provider="openrouter", tier="openrouter", context_k=128, cost_per_1m_input=2.00, cost_per_1m_output=2.00, description="Moonshot AI flagship. Strong code reasoning and security analysis.", requires_key=True),
    LlmModelInfo(model_id="openrouter/openai/gpt-4o-mini", display_name="GPT-4o Mini", provider="openrouter", tier="openrouter", context_k=128, cost_per_1m_input=0.60, cost_per_1m_output=0.60, description="OpenAI's affordable model. Fast and capable for most pentesting tasks.", requires_key=True),
    LlmModelInfo(model_id="openrouter/anthropic/claude-sonnet-4-5", display_name="Claude Sonnet 4.5", provider="openrouter", tier="openrouter", context_k=200, cost_per_1m_input=3.00, cost_per_1m_output=15.00, description="Anthropic's best balance of intelligence and speed. Recommended for deep assessments.", requires_key=True),
    LlmModelInfo(model_id="openrouter/openai/gpt-4o", display_name="GPT-4o", provider="openrouter", tier="openrouter", context_k=128, cost_per_1m_input=5.00, cost_per_1m_output=15.00, description="OpenAI's flagship. Best for complex, multi-step vulnerability chains.", requires_key=True),
    # Direct provider
    LlmModelInfo(model_id="anthropic/claude-haiku-4-5", display_name="Claude Haiku 4.5 (Direct)", provider="anthropic", tier="direct", context_k=200, cost_per_1m_input=1.00, cost_per_1m_output=5.00, description="Use your Anthropic API key directly. No OpenRouter middleman.", requires_key=True),
    LlmModelInfo(model_id="openai/gpt-4o-mini", display_name="GPT-4o Mini (Direct)", provider="openai", tier="direct", context_k=128, cost_per_1m_input=0.60, cost_per_1m_output=0.60, description="Use your OpenAI API key directly.", requires_key=True),
    LlmModelInfo(model_id="google/gemini-2.5-flash", display_name="Gemini 2.5 Flash (Direct)", provider="google", tier="direct", context_k=1000, cost_per_1m_input=0.30, cost_per_1m_output=1.00, description="Use your Google AI API key directly.", requires_key=True),
]

# ── KMS stubs ─────────────────────────────────────────────────────────────────
# Replace these with your real KMS helpers when you have them.
# For now: XOR with an env-var key (adequate for local dev, NOT for production).

def _dev_encrypt(plaintext: str) -> str:
    """Dev-only: base64-encode. Swap for real AES-256-GCM + KMS in prod."""
    import base64
    return base64.b64encode(plaintext.encode()).decode()

def _dev_decrypt(ciphertext: str) -> str:
    import base64
    return base64.b64decode(ciphertext.encode()).decode()

# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_or_create_config(org: Org, db: Session) -> LlmConfig:
    cfg = db.query(LlmConfig).filter(LlmConfig.org_id == org.id).first()
    if cfg is None:
        cfg = LlmConfig(org_id=org.id)
        db.add(cfg)
        db.flush()
    return cfg

def _mask(key: str) -> str:
    return key[:12] + "••••••••"

def _config_out(cfg: LlmConfig, db: Session) -> LlmConfigOut:
    has_key = cfg.key_secret_id is not None
    preview = None
    if has_key:
        sec = db.get(Secret, cfg.key_secret_id)
        if sec:
            preview = _mask(_dev_decrypt(sec.ciphertext))
    return LlmConfigOut(provider=cfg.provider, model_id=cfg.model_id, has_key=has_key, key_preview=preview)

# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/config", response_model=LlmConfigOut)
def get_config(db: Session = Depends(get_db), org: Org = Depends(current_org)) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    db.commit()
    return _config_out(cfg, db)


@router.put("/config", response_model=LlmConfigOut)
def update_config(body: UpdateLlmConfigIn, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    cfg.provider = body.provider
    cfg.model_id = body.model_id
    if body.provider == LlmProvider.platform:
        cfg.key_secret_id = None
    db.commit()
    db.refresh(cfg)
    return _config_out(cfg, db)


@router.post("/config/key", response_model=LlmConfigOut)
def save_key(body: SaveKeyIn, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    ciphertext = _dev_encrypt(body.api_key)

    if cfg.key_secret_id:
        sec = db.get(Secret, cfg.key_secret_id)
        if sec:
            sec.ciphertext = ciphertext
        else:
            cfg.key_secret_id = None

    if cfg.key_secret_id is None:
        sec = Secret(org_id=org.id, kind="llm_key", ciphertext=ciphertext)
        db.add(sec)
        db.flush()
        cfg.key_secret_id = sec.id

    cfg.provider = body.provider
    db.commit()
    db.refresh(cfg)
    return _config_out(cfg, db)


@router.post("/config/test")
def test_key(db: Session = Depends(get_db), org: Org = Depends(current_org)) -> dict[str, Any]:
    cfg = _get_or_create_config(org, db)
    if not cfg.key_secret_id:
        raise HTTPException(422, "No provider key configured. Add a key first.")
    sec = db.get(Secret, cfg.key_secret_id)
    if not sec:
        raise HTTPException(500, "Key record missing — please re-save your API key.")

    api_key = _dev_decrypt(sec.ciphertext)
    provider = cfg.provider
    t0 = time.monotonic()

    try:
        if provider == LlmProvider.openrouter:
            reply = _ping_openrouter(api_key)
        elif provider == LlmProvider.anthropic:
            reply = _ping_anthropic(api_key)
        elif provider == LlmProvider.openai:
            reply = _ping_openai(api_key)
        elif provider == LlmProvider.google:
            reply = _ping_google(api_key)
        else:
            raise HTTPException(400, "Platform tier has no stored key to test.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"Provider test failed: {exc}") from exc

    return {"ok": True, "provider": provider, "model_id": cfg.model_id,
            "response_ms": int((time.monotonic() - t0) * 1000), "reply": reply}


@router.delete("/config/key", response_model=LlmConfigOut)
def remove_key(db: Session = Depends(get_db), org: Org = Depends(current_org)) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    if cfg.key_secret_id:
        sec = db.get(Secret, cfg.key_secret_id)
        if sec:
            db.delete(sec)
        cfg.key_secret_id = None
    cfg.provider = LlmProvider.platform
    cfg.model_id = "openrouter/z-ai/glm-5.3"
    db.commit()
    db.refresh(cfg)
    return _config_out(cfg, db)


@router.get("/models", response_model=list[LlmModelInfo])
def list_models(_org: Org = Depends(current_org)) -> list[LlmModelInfo]:
    return _CATALOGUE


# ── Provider ping helpers ─────────────────────────────────────────────────────

_PING = "Reply with exactly the word: pong"

def _ping_openrouter(api_key: str) -> str:
    r = httpx.post("https://openrouter.ai/api/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"model": "openrouter/z-ai/glm-5.3",
              "messages": [{"role": "user", "content": _PING}], "max_tokens": 5},
        timeout=15)
    if r.status_code == 401: raise HTTPException(401, "OpenRouter key invalid or expired.")
    if r.status_code == 402: raise HTTPException(402, "OpenRouter credits exhausted.")
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()

def _ping_anthropic(api_key: str) -> str:
    r = httpx.post("https://api.anthropic.com/v1/messages",
        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
        json={"model": "claude-haiku-4-5-20251001", "max_tokens": 5,
              "messages": [{"role": "user", "content": _PING}]},
        timeout=15)
    if r.status_code == 401:
        raise HTTPException(401, "Anthropic key invalid or revoked.")
    if r.status_code == 400:
        body = r.json()
        msg = body.get("error", {}).get("message", "Bad request")
        if "credit" in msg.lower() or "balance" in msg.lower():
            raise HTTPException(402, f"Anthropic account has no credits. Top up at console.anthropic.com → Plans & Billing.")
        raise HTTPException(400, f"Anthropic API error: {msg}")
    r.raise_for_status()
    return r.json()["content"][0]["text"].strip()

def _ping_openai(api_key: str) -> str:
    r = httpx.post("https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"model": "gpt-4o-mini",
              "messages": [{"role": "user", "content": _PING}], "max_tokens": 5},
        timeout=15)
    if r.status_code == 401: raise HTTPException(401, "OpenAI key invalid.")
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()

def _ping_google(api_key: str) -> str:
    r = httpx.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}",
        json={"contents": [{"parts": [{"text": _PING}]}], "generationConfig": {"maxOutputTokens": 5}},
        timeout=15)
    if r.status_code == 400: raise HTTPException(401, "Google AI key invalid.")
    r.raise_for_status()
    return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
