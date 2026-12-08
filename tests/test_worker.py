from __future__ import annotations

from types import SimpleNamespace

import pytest

from worker.tasks import _inject_byok_creds, _targets_for


def test_targets_for_reads_persisted_params():
    assert _targets_for(SimpleNamespace(params={"targets": ["https://example.test"]})) == [
        "https://example.test"
    ]


def test_targets_for_rejects_empty_params():
    with pytest.raises(ValueError, match="no targets"):
        _targets_for(SimpleNamespace(params={}))


def test_inject_byok_creds_uses_saved_model_and_key(monkeypatch):
    config = SimpleNamespace(model_id="anthropic/example", key_secret_id="secret-1")
    secret = SimpleNamespace(ciphertext="c2stYW50LXRlc3Qta2V5")

    class Query:
        def filter(self, *_args):
            return self

        def first(self):
            return config

    db = SimpleNamespace(query=lambda _model: Query(), get=lambda _model, _id: secret)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("STRIX_LLM", raising=False)

    assert _inject_byok_creds(db, "org-1") == "anthropic/example"
    assert __import__("os").environ["LLM_API_KEY"] == "sk-ant-test-key"
    assert __import__("os").environ["STRIX_LLM"] == "anthropic/example"


def test_inject_byok_creds_without_stored_key_uses_provider_key(monkeypatch):
    """A saved model with no stored key must not reuse another provider's key."""
    config = SimpleNamespace(model_id="openrouter/qwen/example", key_secret_id=None)

    class Query:
        def filter(self, *_args):
            return self

        def first(self):
            return config

    db = SimpleNamespace(query=lambda _model: Query(), get=lambda _model, _id: None)
    monkeypatch.setenv("LLM_API_KEY", "sk-proj-openai-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-openrouter-key")
    monkeypatch.delenv("STRIX_LLM", raising=False)

    assert _inject_byok_creds(db, "org-1") == "openrouter/qwen/example"
    assert __import__("os").environ["LLM_API_KEY"] == "sk-or-openrouter-key"
