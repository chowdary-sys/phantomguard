"""
PhantomGuard - LLM provider adapters.

The user brings their own key. PhantomGuard never ships one, never proxies
through a server of ours, and only ever talks to the provider the user chose.

Everything here uses urllib from the standard library — an assistant feature
should not drag an HTTP stack into a security tool's dependency list.

Most providers speak the OpenAI chat format, so they share one adapter and
differ only by base URL. Anthropic and Gemini have their own shapes.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Iterator

TIMEOUT = 120

# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------
PROVIDERS: dict[str, dict[str, Any]] = {
    "openai": {
        "label": "OpenAI",
        "kind": "openai",
        "base": "https://api.openai.com/v1",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"],
        "default_model": "gpt-4o-mini",
        "key_hint": "starts with sk-",
        "get_key": "https://platform.openai.com/api-keys",
        "needs_key": True,
    },
    "anthropic": {
        "label": "Anthropic (Claude)",
        "kind": "anthropic",
        "base": "https://api.anthropic.com/v1",
        "models": ["claude-3-5-haiku-latest", "claude-sonnet-4-5", "claude-opus-4-1"],
        "default_model": "claude-3-5-haiku-latest",
        "key_hint": "starts with sk-ant-",
        "get_key": "https://console.anthropic.com/settings/keys",
        "needs_key": True,
    },
    "gemini": {
        "label": "Google Gemini",
        "kind": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta",
        "models": ["gemini-2.0-flash", "gemini-2.5-flash", "gemini-2.5-pro"],
        "default_model": "gemini-2.0-flash",
        "key_hint": "from Google AI Studio",
        "get_key": "https://aistudio.google.com/apikey",
        "needs_key": True,
    },
    "groq": {
        "label": "Groq",
        "kind": "openai",
        "base": "https://api.groq.com/openai/v1",
        "models": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
        "default_model": "llama-3.3-70b-versatile",
        "key_hint": "starts with gsk_",
        "get_key": "https://console.groq.com/keys",
        "needs_key": True,
    },
    "openrouter": {
        "label": "OpenRouter",
        "kind": "openai",
        "base": "https://openrouter.ai/api/v1",
        "models": ["openai/gpt-4o-mini", "anthropic/claude-3.5-haiku",
                   "meta-llama/llama-3.3-70b-instruct"],
        "default_model": "openai/gpt-4o-mini",
        "key_hint": "starts with sk-or-",
        "get_key": "https://openrouter.ai/keys",
        "needs_key": True,
    },
    "ollama": {
        "label": "Ollama (local)",
        "kind": "openai",
        "base": "http://localhost:11434/v1",
        "models": ["llama3.2", "qwen2.5", "mistral"],
        "default_model": "llama3.2",
        "key_hint": "no key needed — runs on this machine",
        "get_key": "https://ollama.com/download",
        "needs_key": False,
    },
}


class ProviderError(Exception):
    """Carries a message that is safe to show the user."""


def describe() -> list[dict]:
    return [
        {"id": pid, "label": p["label"], "models": p["models"],
         "default_model": p["default_model"], "key_hint": p["key_hint"],
         "get_key": p["get_key"], "needs_key": p["needs_key"],
         "local": pid == "ollama"}
        for pid, p in PROVIDERS.items()
    ]


def resolve(provider: str) -> dict:
    p = PROVIDERS.get(provider)
    if p is None:
        raise ProviderError(f"Unknown provider '{provider}'.")
    return p


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------
def _post(url: str, payload: dict, headers: dict, stream: bool = False):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    try:
        return urllib.request.urlopen(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        raise ProviderError(_explain_http(exc)) from exc
    except urllib.error.URLError as exc:
        raise ProviderError(
            f"Could not reach the provider: {getattr(exc, 'reason', exc)}. "
            "Check your internet connection, or that Ollama is running if you "
            "selected the local provider."
        ) from exc


def _explain_http(exc: urllib.error.HTTPError) -> str:
    """Turn a provider error into something a user can act on, without leaking
    the request body (which contains their key)."""
    try:
        detail = json.loads(exc.read().decode("utf-8", "replace"))
        msg = (detail.get("error", {}) or {}).get("message") \
            or detail.get("message") or detail.get("detail") or ""
    except Exception:
        msg = ""
    if exc.code in (401, 403):
        return f"The provider rejected this API key ({exc.code}). " + (msg or
               "Check that the key is correct and still active.")
    if exc.code == 404:
        return f"Model not found (404). {msg or 'Pick a different model.'}"
    if exc.code == 429:
        return f"Rate limit or quota reached (429). {msg or 'Try again shortly.'}"
    if exc.code >= 500:
        return f"The provider had a server error ({exc.code}). Try again shortly."
    return f"Provider error {exc.code}. {msg}".strip()


def _sse_lines(resp) -> Iterator[str]:
    for raw in resp:
        line = raw.decode("utf-8", "replace").strip()
        if line.startswith("data:"):
            yield line[5:].strip()


# ---------------------------------------------------------------------------
# adapters
# ---------------------------------------------------------------------------
def _openai_payload(model: str, system: str, messages: list[dict],
                    max_tokens: int, stream: bool) -> dict:
    return {
        "model": model,
        "messages": [{"role": "system", "content": system}] + messages,
        "max_tokens": max_tokens,
        "temperature": 0.3,
        "stream": stream,
    }


def stream_openai(base: str, key: str, model: str, system: str,
                  messages: list[dict], max_tokens: int) -> Iterator[str]:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    resp = _post(f"{base}/chat/completions",
                 _openai_payload(model, system, messages, max_tokens, True), headers)
    for data in _sse_lines(resp):
        if data == "[DONE]":
            return
        try:
            delta = json.loads(data)["choices"][0].get("delta", {})
        except Exception:
            continue
        piece = delta.get("content")
        if piece:
            yield piece


def stream_anthropic(base: str, key: str, model: str, system: str,
                     messages: list[dict], max_tokens: int) -> Iterator[str]:
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
    payload = {"model": model, "system": system, "messages": messages,
               "max_tokens": max_tokens, "temperature": 0.3, "stream": True}
    resp = _post(f"{base}/messages", payload, headers)
    for data in _sse_lines(resp):
        try:
            event = json.loads(data)
        except Exception:
            continue
        if event.get("type") == "content_block_delta":
            piece = (event.get("delta") or {}).get("text")
            if piece:
                yield piece
        elif event.get("type") == "error":
            raise ProviderError((event.get("error") or {}).get("message", "Provider error"))


def stream_gemini(base: str, key: str, model: str, system: str,
                  messages: list[dict], max_tokens: int) -> Iterator[str]:
    contents = [
        {"role": "model" if m["role"] == "assistant" else "user",
         "parts": [{"text": m["content"]}]}
        for m in messages
    ]
    payload = {
        "contents": contents,
        "systemInstruction": {"parts": [{"text": system}]},
        "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.3},
    }
    url = f"{base}/models/{model}:streamGenerateContent?alt=sse&key={key}"
    resp = _post(url, payload, {})
    for data in _sse_lines(resp):
        try:
            cand = json.loads(data)["candidates"][0]
            for part in cand.get("content", {}).get("parts", []):
                if part.get("text"):
                    yield part["text"]
        except Exception:
            continue


STREAMERS = {"openai": stream_openai, "anthropic": stream_anthropic,
             "gemini": stream_gemini}


def stream_chat(provider: str, key: str, model: str | None, system: str,
                messages: list[dict], max_tokens: int = 1200) -> Iterator[str]:
    p = resolve(provider)
    if p["needs_key"] and not key:
        raise ProviderError(f"{p['label']} needs an API key.")
    return STREAMERS[p["kind"]](p["base"], key, model or p["default_model"],
                                system, messages, max_tokens)


def test_key(provider: str, key: str, model: str | None = None) -> dict:
    """One cheap round trip, so the user finds out the key is wrong here rather
    than in the middle of a conversation."""
    p = resolve(provider)
    model = model or p["default_model"]
    out = []
    try:
        for piece in stream_chat(provider, key, model, "Reply with the single word: ok.",
                                 [{"role": "user", "content": "ping"}], max_tokens=16):
            out.append(piece)
            if sum(len(x) for x in out) > 40:
                break
    except ProviderError as exc:
        return {"ok": False, "provider": provider, "model": model, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "provider": provider, "model": model,
                "error": f"Unexpected error: {exc}"}
    return {"ok": True, "provider": provider, "model": model,
            "reply": "".join(out).strip()[:60] or "(empty reply)"}
