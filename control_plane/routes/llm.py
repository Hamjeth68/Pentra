"""LLM provider / model configuration endpoints.

Routes (all under /v1 to match the existing prefix):
  GET    /v1/llm/config        – current org's LLM config
  PUT    /v1/llm/config        – switch model / provider
  POST   /v1/llm/config/key    – save / rotate the encrypted key for one provider
                                 (one key per provider; saving makes it active)
  POST   /v1/llm/config/test   – smoke-test the stored key with 1-token inference
  DELETE /v1/llm/config/key    – remove a provider's key (?provider=…, default active)
  GET    /v1/llm/balance       – provider account balance (OpenRouter only)
  GET    /v1/llm/models        – full model catalogue with tier + cost metadata
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require_role
from ..db import get_db
from ..models import LlmConfig, LlmProvider, Org, Role, Secret
from ..routes.runs import current_org   # shared tenancy dependency (now real auth)

router = APIRouter(prefix="/v1/llm", tags=["llm"])
logger = logging.getLogger(__name__)


def local_models_enabled() -> bool:
    """Self-hosted (Ollama) models run on the operator's own machine and need no
    key. Off by default so a hosted deployment never lets tenants spend the
    operator's compute; turn on with PENTRA_LOCAL_MODELS=1 for local demos."""
    return os.environ.get("PENTRA_LOCAL_MODELS", "").strip().lower() in {"1", "true", "yes"}

# Models the platform tier may run on the platform's own key. Shared by the
# config endpoint and run launch (control_plane.routes.runs) so a run cannot
# pick a paid model the org has not configured.
PLATFORM_FREE_PREFIXES = (
    "openrouter/z-ai/glm-5.3",
    "openrouter/meta-llama/",
    "openrouter/google/gemma",
    "openrouter/moonshotai/kimi-k2:free",
)

# ── Pydantic schemas ──────────────────────────────────────────────────────────

class LlmConfigOut(BaseModel):
    provider: str
    model_id: str
    has_key: bool
    key_preview: str | None = None   # first 12 chars + "••••••••"
    saved_key_providers: list[str] = []   # providers with a stored key, active or not

    model_config = {"from_attributes": True}


class UpdateLlmConfigIn(BaseModel):
    provider: LlmProvider
    model_id: str = Field(min_length=3, max_length=256)

    @field_validator("model_id")
    @classmethod
    def free_models_only_on_platform(cls, v: str, info: Any) -> str:
        provider = info.data.get("provider")
        if provider == LlmProvider.platform:
            if not v.startswith(PLATFORM_FREE_PREFIXES):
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
    LlmModelInfo(model_id="anthropic/claude-opus-5-5", display_name="Claude Opus 5.5 (Direct)", provider="anthropic", tier="direct", context_k=1000, cost_per_1m_input=4.00, cost_per_1m_output=20.00, description="Anthropic's most capable Opus. Best for deep, multi-step assessments.", requires_key=True),
    LlmModelInfo(model_id="anthropic/claude-sonnet-5-5", display_name="Claude Sonnet 5.5 (Direct)", provider="anthropic", tier="direct", context_k=1000, cost_per_1m_input=2.00, cost_per_1m_output=10.00, description="Fast and capable. Good default for most scans.", requires_key=True),
    LlmModelInfo(model_id="anthropic/claude-haiku-4-5", display_name="Claude Haiku 4.5 (Direct)", provider="anthropic", tier="direct", context_k=200, cost_per_1m_input=1.00, cost_per_1m_output=5.00, description="Use your Anthropic API key directly. No OpenRouter middleman.", requires_key=True),
    LlmModelInfo(model_id="openai/gpt-4o-mini", display_name="GPT-4o Mini (Direct)", provider="openai", tier="direct", context_k=128, cost_per_1m_input=0.60, cost_per_1m_output=0.60, description="Use your OpenAI API key directly.", requires_key=True),
    LlmModelInfo(model_id="gemini/gemini-2.5-flash", display_name="Gemini 2.5 Flash (Direct)", provider="google", tier="direct", context_k=1000, cost_per_1m_input=0.30, cost_per_1m_output=1.00, description="Use your Google AI API key directly.", requires_key=True),
    # Free-of-charge tiers — bring your own free key (Google AI Studio / Groq).
    # Great for demos: real agent execution at $0, just rate-limited.
    LlmModelInfo(model_id="groq/openai/gpt-oss-20b", display_name="GPT-OSS 20B · Groq (Free tier)", provider="groq", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Groq free tier — very fast, strong tool-calling. Best free option for demos. Get a key at console.groq.com.", requires_key=True),
    LlmModelInfo(model_id="groq/openai/gpt-oss-120b", display_name="GPT-OSS 120B · Groq (Free tier)", provider="groq", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Larger Groq free model — higher quality, still fast and free.", requires_key=True),
    LlmModelInfo(model_id="groq/qwen/qwen3.8-27b", display_name="Qwen 3.8 27B · Groq (Free tier)", provider="groq", tier="free", context_k=128, cost_per_1m_input=0, cost_per_1m_output=0, description="Qwen on Groq free tier — good reasoning and tool-calling.", requires_key=True),
    # Self-hosted via Ollama on the operator's machine (PENTRA_LOCAL_MODELS=1).
    # $0 and no provider content filter, but slow and much weaker than hosted models.
    LlmModelInfo(model_id="ollama_chat/pentra-qwen3:4b", display_name="Qwen3 4B Instruct · Local (Ollama)", provider="ollama", tier="local", context_k=64, cost_per_1m_input=0, cost_per_1m_output=0, description="Runs on this machine through Ollama. Free and private, but slow and far less capable — for demos only.", requires_key=False),
    LlmModelInfo(model_id="gemini/gemini-flash-latest", display_name="Gemini Flash (Free tier)", provider="google", tier="free", context_k=1000, cost_per_1m_input=0, cost_per_1m_output=0, description="Google AI Studio free tier — large context. Model IDs rotate; this alias tracks the current Flash. Get a key at aistudio.google.com.", requires_key=True),
]

# ── Secret sealing ────────────────────────────────────────────────────────────
# AES-256-GCM via control_plane.crypto (key from SECRET_ENC_KEY). The worker
# decrypts with the same helper, so both sides must share SECRET_ENC_KEY.

from ..crypto import decrypt as _dev_decrypt  # noqa: E402  (name kept for callers)
from ..crypto import encrypt as _dev_encrypt  # noqa: E402
from ..crypto import SecretStorageNotConfigured  # noqa: E402

# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_or_create_config(org: Org, db: Session) -> LlmConfig:
    cfg = db.query(LlmConfig).filter(LlmConfig.org_id == org.id).first()
    if cfg is None:
        cfg = LlmConfig(org_id=org.id)
        db.add(cfg)
        db.flush()
    _adopt_legacy_key(cfg, db)
    return cfg

_DEFAULT_MODEL = {
    LlmProvider.openrouter: "openrouter/z-ai/glm-5.3",
    LlmProvider.anthropic: "anthropic/claude-sonnet-5-5",
    LlmProvider.openai: "openai/gpt-4o-mini",
    LlmProvider.google: "gemini/gemini-2.5-flash",
    LlmProvider.groq: "groq/openai/gpt-oss-20b",
    LlmProvider.ollama: "ollama_chat/pentra-qwen3:4b",
}

# litellm model-id prefix -> provider whose key the model needs.
_PREFIX_PROVIDER = {
    "openrouter/": LlmProvider.openrouter,
    "anthropic/": LlmProvider.anthropic,
    "openai/": LlmProvider.openai,
    "gemini/": LlmProvider.google,
    "groq/": LlmProvider.groq,
    "ollama_chat/": LlmProvider.ollama,
    "ollama/": LlmProvider.ollama,
}


def _model_provider(model_id: str) -> LlmProvider | None:
    for prefix, provider in _PREFIX_PROVIDER.items():
        if model_id.startswith(prefix):
            return provider
    return None


def _key_kind(provider: LlmProvider | str) -> str:
    return f"llm_key:{LlmProvider(provider).value}"


def _provider_secret(db: Session, org: Org, provider: LlmProvider | str) -> Secret | None:
    return (
        db.query(Secret)
        .filter(Secret.org_id == org.id, Secret.kind == _key_kind(provider))
        .first()
    )


def _adopt_legacy_key(cfg: LlmConfig, db: Session) -> None:
    """Older rows stored one unlabelled 'llm_key'; label it with its provider."""
    if cfg.key_secret_id and cfg.provider != LlmProvider.platform:
        sec = db.get(Secret, cfg.key_secret_id)
        if sec is not None and sec.kind == "llm_key":
            sec.kind = _key_kind(cfg.provider)
            db.flush()


def _mask(key: str) -> str:
    # Enough to recognise which key is saved; never enough to use it.
    return "••••••••" + key[-4:] if len(key) >= 16 else "••••••••"


def resolve_run_model(db: Session, org: Org, requested: str | None) -> None:
    """Refuse a per-run model the org's configuration does not pay for.

    The worker prefers a run's model over the org's configured one, and falls
    back to the platform's own provider keys when the org has none for that
    provider. So a requested model must belong to the org's active provider
    (whose key the worker injects), or be a free model on the platform tier.
    """
    cfg = db.query(LlmConfig).filter(LlmConfig.org_id == org.id).first()
    if requested is None and cfg is None:
        return  # worker uses the operator's STRIX_LLM default
    # The model the worker will actually run.
    model = requested or cfg.model_id
    provider = LlmProvider(cfg.provider) if cfg is not None else LlmProvider.platform
    if provider == LlmProvider.ollama or _model_provider(model) == LlmProvider.ollama:
        if not local_models_enabled():
            raise HTTPException(422, "Local models are disabled on this deployment.")
        if provider != LlmProvider.ollama or _model_provider(model) != LlmProvider.ollama:
            raise HTTPException(
                422,
                f"Model '{model}' is not served by your active provider '{provider.value}'. "
                "Pick one of its models, or switch provider in Settings.",
            )
        return
    has_own_key = provider != LlmProvider.platform and cfg.key_secret_id is not None
    if not has_own_key:
        if not model.startswith(PLATFORM_FREE_PREFIXES):
            raise HTTPException(
                422,
                "This organization has no saved provider key, so it can only run the "
                "platform's free models. Save a provider key in Settings to use other models.",
            )
        return
    if _model_provider(model) != provider:
        raise HTTPException(
            422,
            f"Model '{model}' is not served by your active provider '{provider.value}'. "
            "Pick one of its models, or switch provider in Settings.",
        )

def _config_out(cfg: LlmConfig, db: Session) -> LlmConfigOut:
    has_key = cfg.key_secret_id is not None
    preview = None
    if has_key:
        sec = db.get(Secret, cfg.key_secret_id)
        if sec:
            preview = _mask(_dev_decrypt(sec.ciphertext))
    saved = sorted(
        kind.split(":", 1)[1]
        for (kind,) in db.query(Secret.kind)
        .filter(Secret.org_id == cfg.org_id, Secret.kind.like("llm_key:%"))
        .all()
    )
    return LlmConfigOut(provider=cfg.provider, model_id=cfg.model_id, has_key=has_key,
                        key_preview=preview, saved_key_providers=saved)

# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/config", response_model=LlmConfigOut)
def get_config(db: Session = Depends(get_db), org: Org = Depends(current_org)) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    db.commit()
    return _config_out(cfg, db)


@router.put("/config", response_model=LlmConfigOut)
def update_config(body: UpdateLlmConfigIn, db: Session = Depends(get_db), org: Org = Depends(require_role(Role.member))) -> LlmConfigOut:
    cfg = _get_or_create_config(org, db)
    if body.provider == LlmProvider.ollama and not local_models_enabled():
        raise HTTPException(422, "Local models are disabled on this deployment.")
    if body.provider != LlmProvider.platform:
        needed = _model_provider(body.model_id)
        if needed is not None and needed != body.provider:
            raise HTTPException(422, f"Model '{body.model_id}' belongs to provider '{needed.value}', not '{body.provider.value}'.")
    cfg.provider = body.provider
    cfg.model_id = body.model_id
    if body.provider == LlmProvider.platform:
        cfg.key_secret_id = None
    else:
        sec = _provider_secret(db, org, body.provider)
        cfg.key_secret_id = sec.id if sec else None
    db.commit()
    db.refresh(cfg)
    return _config_out(cfg, db)


@router.post("/config/key", response_model=LlmConfigOut)
def save_key(body: SaveKeyIn, request: Request, db: Session = Depends(get_db), org: Org = Depends(require_role(Role.member))) -> LlmConfigOut:
    if body.provider == LlmProvider.platform:
        raise HTTPException(422, "The platform tier has no key to save.")
    cfg = _get_or_create_config(org, db)
    try:
        ciphertext = _dev_encrypt(body.api_key.strip())
    except SecretStorageNotConfigured as exc:
        logger.error("Refusing to store an LLM key: SECRET_ENC_KEY is not set")
        raise HTTPException(503, "Key storage is not configured on this server.") from exc

    sec = _provider_secret(db, org, body.provider)
    if sec is None:
        sec = Secret(org_id=org.id, kind=_key_kind(body.provider), ciphertext=ciphertext)
        db.add(sec)
        db.flush()
    else:
        sec.ciphertext = ciphertext

    cfg.provider = body.provider
    cfg.key_secret_id = sec.id
    if _model_provider(cfg.model_id) != body.provider:
        cfg.model_id = _DEFAULT_MODEL[body.provider]
    db.commit()
    audit("llm_key.save", org, request, provider=body.provider.value)
    db.refresh(cfg)
    return _config_out(cfg, db)


@router.post("/config/test")
def test_key(db: Session = Depends(get_db), org: Org = Depends(require_role(Role.member))) -> dict[str, Any]:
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
            reply = _ping_openrouter(api_key, cfg.model_id)
        elif provider == LlmProvider.anthropic:
            reply = _ping_anthropic(api_key)
        elif provider == LlmProvider.openai:
            reply = _ping_openai(api_key)
        elif provider == LlmProvider.google:
            reply = _ping_google(api_key)
        elif provider == LlmProvider.groq:
            reply = _ping_groq(api_key)
        else:
            raise HTTPException(400, "Platform tier has no stored key to test.")
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        # Never echo the exception text: it carries the request URL.
        logger.warning("LLM key test failed: provider=%s status=%s", provider, exc.response.status_code)
        raise HTTPException(502, f"Provider test failed (HTTP {exc.response.status_code}).") from exc
    except Exception as exc:
        logger.warning("LLM key test failed: provider=%s error=%s", provider, type(exc).__name__)
        raise HTTPException(502, "Provider test failed: the provider could not be reached.") from exc

    return {"ok": True, "provider": provider, "model_id": cfg.model_id,
            "response_ms": int((time.monotonic() - t0) * 1000), "reply": reply}


@router.delete("/config/key", response_model=LlmConfigOut)
def remove_key(
    request: Request,
    provider: LlmProvider | None = None,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> LlmConfigOut:
    """Delete one provider's stored key (default: the active provider's).

    Removing the active provider's key reverts the org to the platform tier;
    removing an inactive provider's key leaves the active setup untouched.
    """
    cfg = _get_or_create_config(org, db)
    target = provider or (LlmProvider(cfg.provider) if cfg.provider != LlmProvider.platform else None)
    if target is None or target == LlmProvider.platform:
        raise HTTPException(422, "The platform tier has no stored key.")

    sec = _provider_secret(db, org, target)
    if sec is None:
        raise HTTPException(404, f"No {target.value} key is saved.")
    if cfg.key_secret_id == sec.id:
        cfg.key_secret_id = None
        cfg.provider = LlmProvider.platform
        cfg.model_id = "openrouter/z-ai/glm-5.3"
        db.flush()
    db.delete(sec)
    db.commit()
    audit("llm_key.remove", org, request, provider=target.value)
    db.refresh(cfg)
    return _config_out(cfg, db)


class BalanceOut(BaseModel):
    provider: str
    supported: bool
    total_credits_usd: float | None = None
    total_usage_usd: float | None = None
    remaining_usd: float | None = None
    is_free_tier: bool | None = None
    note: str | None = None


@router.get("/balance", response_model=BalanceOut)
def provider_balance(
    provider: LlmProvider,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> BalanceOut:
    """Account balance for a provider's saved key, where the provider exposes one.

    Only OpenRouter offers a balance endpoint to ordinary API keys; Anthropic,
    OpenAI and Google do not, so those report supported=False.
    """
    if provider != LlmProvider.openrouter:
        return BalanceOut(provider=provider.value, supported=False,
                          note="This provider doesn't expose account balance to API keys. Check its billing console.")
    sec = _provider_secret(db, org, provider)
    if sec is None:
        raise HTTPException(404, "No OpenRouter key is saved.")
    api_key = _dev_decrypt(sec.ciphertext)
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        credits_resp = httpx.get("https://openrouter.ai/api/v1/credits", headers=headers, timeout=15)
        key_info = httpx.get("https://openrouter.ai/api/v1/key", headers=headers, timeout=15)
    except httpx.HTTPError as exc:
        logger.warning("OpenRouter balance lookup failed: %s", type(exc).__name__)
        raise HTTPException(502, "Could not reach OpenRouter.") from exc
    if credits_resp.status_code == 401 or key_info.status_code == 401:
        raise HTTPException(401, "OpenRouter key invalid or expired.")
    if credits_resp.status_code != 200:
        raise HTTPException(502, f"OpenRouter balance lookup failed ({credits_resp.status_code}).")
    data = credits_resp.json().get("data", {})
    total = float(data.get("total_credits") or 0)
    used = float(data.get("total_usage") or 0)
    free = key_info.json().get("data", {}).get("is_free_tier") if key_info.status_code == 200 else None
    return BalanceOut(provider="openrouter", supported=True, total_credits_usd=round(total, 4),
                      total_usage_usd=round(used, 4), remaining_usd=round(total - used, 4), is_free_tier=free)


@router.get("/models", response_model=list[LlmModelInfo])
def list_models(_org: Org = Depends(current_org)) -> list[LlmModelInfo]:
    if local_models_enabled():
        return _CATALOGUE
    return [m for m in _CATALOGUE if m.provider != LlmProvider.ollama.value]


# ── Provider ping helpers ─────────────────────────────────────────────────────

_PING = "Reply with exactly the word: pong"

def _ping_openrouter(api_key: str, model_id: str) -> str:
    # model_id is litellm-style ("openrouter/z-ai/glm-5.3"); OpenRouter's own API
    # expects it without the routing prefix ("z-ai/glm-5.3").
    model = model_id.removeprefix("openrouter/")
    r = httpx.post("https://openrouter.ai/api/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"model": model,
              "messages": [{"role": "user", "content": _PING}], "max_tokens": 5},
        timeout=15)
    if r.status_code == 401: raise HTTPException(401, "OpenRouter key invalid or expired.")
    if r.status_code == 402: raise HTTPException(402, "OpenRouter credits exhausted.")
    r.raise_for_status()
    # Reasoning models can spend the tiny token budget thinking and return
    # content=null; a 200 already proves the key and model work.
    return (r.json()["choices"][0]["message"].get("content") or "").strip()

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
            raise HTTPException(402, "Anthropic account has no credits. Top up at console.anthropic.com → Plans & Billing.")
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
    # Key goes in a header, never the URL: httpx error messages include the
    # full request URL, and URLs end up in proxy and server logs.
    r = httpx.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent",
        headers={"x-goog-api-key": api_key},
        json={"contents": [{"parts": [{"text": _PING}]}], "generationConfig": {"maxOutputTokens": 5}},
        timeout=15)
    if r.status_code == 400: raise HTTPException(401, "Google AI key invalid.")
    r.raise_for_status()
    return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()

def _ping_groq(api_key: str) -> str:
    # Groq exposes an OpenAI-compatible endpoint.
    r = httpx.post("https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"model": "openai/gpt-oss-20b",
              "messages": [{"role": "user", "content": _PING}], "max_tokens": 5},
        timeout=15)
    if r.status_code == 401: raise HTTPException(401, "Groq key invalid.")
    if r.status_code == 429: raise HTTPException(429, "Groq free-tier rate limit hit. Wait a moment and retry.")
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"].strip()


# ── Compatibility alias ───────────────────────────────────────────────────────
# api.ts calls PUT /v1/llm/key — map it to save_key logic.

class PutKeyIn(BaseModel):
    provider: str
    key: str = Field(min_length=10, max_length=512)


@router.put("/key", response_model=LlmConfigOut)
def put_key_alias(body: PutKeyIn, request: Request, db: Session = Depends(get_db), org: Org = Depends(require_role(Role.member))) -> LlmConfigOut:
    """Shorthand alias consumed by the frontend Settings page."""
    try:
        provider_enum = LlmProvider(body.provider)
    except ValueError as exc:
        raise HTTPException(400, f"Unknown provider '{body.provider}'.") from exc
    return save_key(SaveKeyIn(provider=provider_enum, api_key=body.key), request=request, db=db, org=org)
