import json
from types import SimpleNamespace

import httpx
import pytest

from backend.app.config import settings
from backend.app.core.ai.provider import (
    FallbackAIProvider,
    GeminiFreeProvider,
    LocalAIProvider,
    get_ai_provider,
)


def test_ai_provider_selection_respects_explicit_setting(monkeypatch):
    monkeypatch.setattr(settings, "AI_PROVIDER", "local")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "AIzaSyMockKey123456")
    assert isinstance(get_ai_provider(), LocalAIProvider)

    monkeypatch.setattr(settings, "AI_PROVIDER", "fallback")
    assert isinstance(get_ai_provider(), FallbackAIProvider)

    monkeypatch.setattr(settings, "AI_PROVIDER", "gemini")
    assert isinstance(get_ai_provider(), GeminiFreeProvider)

    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
    assert isinstance(get_ai_provider(), FallbackAIProvider)


@pytest.mark.asyncio
async def test_gemini_uses_header_auth_retries_transient_503_and_handles_malformed(monkeypatch):
    secret_key = "AIzaSySecretTestKey999"
    provider = GeminiFreeProvider(api_key=secret_key, model="gemini-1.5-flash")
    assert "?key=" not in provider.endpoint

    calls = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None, headers=None):
            calls.append((url, headers))
            if len(calls) == 1:
                return SimpleNamespace(status_code=503, text="Service Unavailable")
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "candidates": [{"content": {"parts": [{"text": "### VERIFIED FACTS\nMocked Gemini analysis."}]}}],
                    "usageMetadata": {"totalTokenCount": 42},
                },
            )

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    res = await provider.generate("Analyze event", "System prompt")
    assert res["status"] == "success"
    assert res["tokens_used"] == 42
    assert len(calls) == 2
    assert calls[0][1]["x-goog-api-key"] == secret_key
    assert secret_key not in calls[0][0]

    # Invalid API key (401) -> no retry, no secret leakage
    class AuthFailClient(FakeClient):
        async def post(self, url, json=None, headers=None):
            return SimpleNamespace(status_code=401, text=f"bad key {secret_key}")

    monkeypatch.setattr(httpx, "AsyncClient", AuthFailClient)
    fail_res = await provider.generate("Analyze event", "System prompt")
    assert fail_res["status"] == "unavailable"
    assert secret_key not in fail_res["content"]

    # Quota exhausted (429)
    class QuotaClient(FakeClient):
        async def post(self, url, json=None, headers=None):
            return SimpleNamespace(status_code=429, text="Quota exceeded")

    monkeypatch.setattr(httpx, "AsyncClient", QuotaClient)
    q_res = await provider.generate("Analyze event", "System prompt")
    assert q_res["status"] == "quota_exhausted"

    # Malformed JSON response
    class MalformedClient(FakeClient):
        async def post(self, url, json=None, headers=None):
            def _bad_json():
                raise ValueError("Invalid JSON")
            return SimpleNamespace(status_code=200, json=_bad_json)

    monkeypatch.setattr(httpx, "AsyncClient", MalformedClient)
    m_res = await provider.generate("Analyze event", "System prompt")
    assert m_res["status"] == "unavailable"

    # Timeout
    class TimeoutClient(FakeClient):
        async def post(self, url, json=None, headers=None):
            raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(httpx, "AsyncClient", TimeoutClient)
    t_res = await provider.generate("Analyze event", "System prompt")
    assert t_res["status"] == "unavailable"


@pytest.mark.asyncio
async def test_local_ai_handles_malformed_and_unreachable_and_fallback(monkeypatch):
    local = LocalAIProvider(base_url="http://127.0.0.1:11434/v1", model="llama3.2")

    class MalformedLocal:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None):
            return SimpleNamespace(status_code=200, json=lambda: {"choices": []})

    monkeypatch.setattr(httpx, "AsyncClient", MalformedLocal)
    res = await local.generate("hi", "sys")
    assert res["status"] == "unavailable"
    assert "malformed" in res["content"].lower()

    fb = FallbackAIProvider()
    fb_res = await fb.generate("hi", "sys")
    assert fb_res["provider"] == "fallback"
    assert fb_res["status"] == "disabled"
