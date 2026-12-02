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
import os
import time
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
        "models": ["gpt-4o-mini", "gpt-4.1-mini", "gpt-4o", "gpt-4.1"],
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
        "models": ["gemini-3.8-flash", "gemini-2.5-flash", "gemini-2.5-pro"],
        "default_model": "gemini-3.8-flash",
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


ENV_KEY_NAMES = {
    "openai": ("OPENAI_API_KEY", "PG_OPENAI_API_KEY"),
    "anthropic": ("ANTHROPIC_API_KEY", "PG_ANTHROPIC_API_KEY"),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY", "PG_GEMINI_API_KEY"),
    "groq": ("GROQ_API_KEY", "PG_GROQ_API_KEY"),
    "openrouter": ("OPENROUTER_API_KEY", "PG_OPENROUTER_API_KEY"),
}


def environment_keys() -> dict[str, str]:
    """Read standard provider variables and PhantomGuard-prefixed aliases.
    Exported shell variables take precedence in the host environment."""
    found: dict[str, str] = {}
    for provider, names in ENV_KEY_NAMES.items():
        for name in names:
            value = (os.environ.get(name) or "").strip()
            if value:
                found[provider] = value
                break
    return found


class ProviderError(Exception):
    """Carries a message that is safe to show the user."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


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


def clean_api_key(key: str) -> str:
    """Normalize common copy/paste formats without accepting header injection."""
    value = str(key or "").strip()
    if value[:7].lower() == "bearer ":
        value = value[7:].strip()
    if not value:
        raise ProviderError("Enter an API key.")
    if len(value) > 4096 or any(char.isspace() or ord(char) < 32 for char in value):
        raise ProviderError("The API key contains unsupported whitespace.")
    return value


def validate_key_format(provider: str, key: str) -> None:
    resolve(provider)
    value = clean_api_key(key)
    inferred = inferred_provider(value)
    if inferred and inferred != provider:
        expected = resolve(provider)["label"]
        actual = resolve(inferred)["label"]
        raise ProviderError(
            f"The key format looks like {actual}, but {expected} is selected. "
            "Choose the provider that issued this key."
        )


def detect_provider(key: str) -> list[str]:
    """Return likely providers for a key, strongest match first.
    Unknown formats require an explicit provider selection."""
    value = (key or "").strip()
    if value.startswith("sk-ant-"):
        return ["anthropic"]
    if value.startswith("sk-or-"):
        return ["openrouter", "openai", "groq", "anthropic", "gemini"]
    if value.startswith("gsk_"):
        return ["groq", "openrouter", "openai", "anthropic", "gemini"]
    if value.startswith("AIza") or value.startswith("AQ."):
        return ["gemini", "openrouter", "openai", "groq", "anthropic"]
    if value.startswith(("sk-", "sk-proj-")):
        if value.startswith("sk-proj-"):
            return ["openai"]
        return ["openai"]
    return []


def inferred_provider(key: str) -> str | None:
    """An unambiguous key prefix wins over stale or missing provider values."""
    value = (key or "").strip()
    if value.startswith("sk-ant-"):
        return "anthropic"
    if value.startswith("sk-or-"):
        return "openrouter"
    if value.startswith("gsk_"):
        return "groq"
    if value.startswith("AIza") or value.startswith("AQ."):
        return "gemini"
    if value.startswith("sk-proj-") or value.startswith("sk-"):
        return "openai"
    return None


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------
def _post(url: str, payload: dict, headers: dict, stream: bool = False):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    for attempt in range(3):
        try:
            return urllib.request.urlopen(req, timeout=TIMEOUT)
        except urllib.error.HTTPError as exc:
            if exc.code in (502, 503, 504) and attempt < 2:
                exc.close()
                time.sleep(1 + attempt)
                continue
            raise ProviderError(_explain_http(exc), exc.code) from exc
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
    if exc.code == 401:
        return "The provider rejected the API key (401). " + (msg or
               "Check that the key is correct and still active.")
    if exc.code == 403:
        return ("The provider denied this request (403). Check the API key's "
                "permissions, model access, account status, or any IP restrictions. "
                + msg)
    if exc.code == 404:
        return f"Model not found (404). {msg or 'Pick a different model.'}"
    if exc.code == 429:
        lowered = msg.lower()
        if "credit" in lowered or "quota" in lowered or "balance" in lowered:
            return ("API quota unavailable (429). Add billing credits or use a "
                    "provider key with available free quota. " + msg)
        return f"Rate limit reached (429). {msg or 'Try again shortly.'}"
    if exc.code in (502, 503, 504):
        return ("The provider is temporarily overloaded or unavailable "
                f"({exc.code}). Retrying another available model.")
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
    headers = {"Authorization": "Bearer " + key} if key else {}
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
    candidates = [model, "gemini-2.5-flash", "gemini-2.5-pro", "gemini-3-flash"]
    seen: set[str] = set()
    last_error: ProviderError | None = None
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        url = f"{base}/models/{candidate}:streamGenerateContent?alt=sse"
        try:
            resp = _post(url, payload, {"x-goog-api-key": key})
        except ProviderError as exc:
            last_error = exc
            lowered = str(exc).lower()
            if ("temporarily overloaded" in lowered
                    or "server error" in lowered
                    or "model not found" in lowered):
                continue
            raise
        for data in _sse_lines(resp):
            try:
                cand = json.loads(data)["candidates"][0]
                for part in cand.get("content", {}).get("parts", []):
                    if part.get("text"):
                        yield part["text"]
            except Exception:
                continue
        return
    if last_error:
        raise last_error


STREAMERS = {"openai": stream_openai, "anthropic": stream_anthropic,
             "gemini": stream_gemini}


def stream_chat(provider: str, key: str, model: str | None, system: str,
                messages: list[dict], max_tokens: int = 1200) -> Iterator[str]:
    p = resolve(provider)
    if p["needs_key"] and not key:
        raise ProviderError(f"{p['label']} needs an API key.")
    chosen = model or p["default_model"]
    if provider == "openai" and model:
        chosen = model
    return STREAMERS[p["kind"]](p["base"], key, chosen,
                                system, messages, max_tokens)


def resolve_chat_model(provider: str, key: str, requested: str | None = None) -> str:
    """Pick a model this key can actually use when verifying a new connection."""
    p = resolve(provider)
    if requested:
        return requested
    available = discover_models(provider, key)
    if available:
        return _preferred_model(provider, available)
    return p["default_model"]


def _get_json(url: str, headers: dict[str, str]) -> dict:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raise ProviderError(_explain_http(exc), exc.code) from exc
    except urllib.error.URLError as exc:
        raise ProviderError(
            f"Could not reach the provider: {getattr(exc, 'reason', exc)}."
        ) from exc
    if not isinstance(data, dict):
        raise ProviderError("The provider returned an invalid model list.")
    return data


def discover_models(provider: str, key: str) -> list[str]:
    """List model IDs visible to this key; never put secrets in request URLs."""
    spec = resolve(provider)
    if provider == "ollama":
        return []
    if provider == "gemini":
        data = _get_json(f"{spec['base']}/models",
                         {"x-goog-api-key": key})
        return [
            str(item.get("name", "")).removeprefix("models/")
            for item in data.get("models", [])
            if isinstance(item, dict)
            and "generateContent" in item.get("supportedGenerationMethods", [])
        ]
    headers = (
        {"x-api-key": key, "anthropic-version": "2023-06-01"}
        if provider == "anthropic"
        else {"Authorization": "Bearer " + key}
    )
    data = _get_json(f"{spec['base']}/models", headers)
    items = data.get("data", [])
    if not isinstance(items, list):
        return []
    return [str(item.get("id", "")) for item in items
            if isinstance(item, dict) and item.get("id")]


def _preferred_model(provider: str, available: list[str]) -> str:
    models = set(available)
    spec = resolve(provider)
    if provider == "openrouter":
        free = sorted(model for model in models if model.endswith(":free"))
        if free:
            return free[0]
    for candidate in spec["models"]:
        if candidate in models:
            return candidate

    if provider == "anthropic":
        haiku = sorted(model for model in models
                       if model.startswith("claude-") and "haiku" in model)
        if haiku:
            return haiku[0]
        claude = sorted(model for model in models if model.startswith("claude-"))
        if claude:
            return claude[0]
    if provider == "gemini":
        flash = sorted(model for model in models
                       if model.startswith("gemini") and "flash" in model)
        if flash:
            return flash[0]
    if provider == "groq":
        chat_models = sorted(model for model in models
                             if not any(term in model.lower()
                                        for term in ("whisper", "guard", "embed")))
        if chat_models:
            return chat_models[0]
    if provider == "openai":
        chat_models = sorted(model for model in models if model.startswith("gpt-"))
        if chat_models:
            return chat_models[0]
    return sorted(models)[0] if models else spec["default_model"]


def is_invalid_key_error(result: dict[str, Any]) -> bool:
    """Only treat explicit authentication failures as a reason not to save."""
    if result.get("status_code") == 401:
        return True
    message = str(result.get("error") or "").lower()
    return any(phrase in message for phrase in (
        "invalid api key", "api key is invalid", "api key not valid",
        "api_key_invalid", "rejected the api key", "key has been revoked",
    ))


def test_key(provider: str, key: str, model: str | None = None) -> dict:
    """One cheap round trip, so the user finds out the key is wrong here rather
    than in the middle of a conversation."""
    p = resolve(provider)
    try:
        key = clean_api_key(key)
        validate_key_format(provider, key)
    except ProviderError as exc:
        return {"ok": False, "provider": provider, "model": model or p["default_model"],
                "error": str(exc)}
    try:
        available = discover_models(provider, key)
        model = (model if model in available else _preferred_model(provider, available))
    except ProviderError as exc:
        if exc.status_code == 401:
            return {"ok": False, "provider": provider,
                    "model": model or p["default_model"], "error": str(exc),
                    "status_code": exc.status_code}
        model = model or p["default_model"]
    model = model or resolve_chat_model(provider, key)
    out = []
    try:
        for piece in stream_chat(provider, key, model, "Reply with the single word: ok.",
                                 [{"role": "user", "content": "ping"}], max_tokens=16):
            out.append(piece)
            if sum(len(x) for x in out) > 40:
                break
    except ProviderError as exc:
        return {"ok": False, "provider": provider, "model": model,
                "error": str(exc), "status_code": exc.status_code}
    except Exception as exc:
        return {"ok": False, "provider": provider, "model": model,
                "error": f"Unexpected provider error ({type(exc).__name__})."}
    return {"ok": True, "provider": provider, "model": model,
            "reply": "".join(out).strip()[:60] or "(empty reply)"}
