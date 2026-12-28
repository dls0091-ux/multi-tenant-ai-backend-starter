"""Mock AI provider adapter -- no external network call, no paid API.

This starter only supports AI_MODE=mock. Every reply is deterministic, generated
locally and clearly labelled as MOCK.

Server-side key handling: a real provider adapter would read the key from the
process environment (AI_PROVIDER_API_KEY) and attach it to the upstream request
on the server only. Here the key never leaves this module: it is not logged, not
returned by any endpoint and not included in error messages. ``PROVIDER_KEY_FROM_ENV``
only says whether the variable was set.

Fault injection: ``simulate`` = ok | error | timeout | slow exists for tests
only (provider failure, provider timeout, a slow upstream response).
"""
import math
import os
import re
import secrets
import time

AI_MODE = (os.environ.get("AI_MODE") or "mock").strip().lower()
if AI_MODE != "mock":
    raise SystemExit(
        "AI_MODE must be 'mock': this starter makes no external or paid AI calls. "
        "Plug a real adapter into mock_ai.complete/stream_chunks instead."
    )

_ENV_KEY = os.environ.get("AI_PROVIDER_API_KEY") or ""
PROVIDER_KEY_FROM_ENV = bool(_ENV_KEY)
# Never expose this value; it only exists so the adapter has something to
# reference when no real key is configured.
PROVIDER_API_KEY = _ENV_KEY or ("mock-placeholder-" + secrets.token_hex(16))
del _ENV_KEY

MODEL = os.environ.get("MOCK_AI_MODEL", "mock-ai-v1")
CHUNK_DELAY_MS = int(os.environ.get("MOCK_AI_CHUNK_DELAY_MS", "10"))
SLOW_CHUNK_DELAY_MS = int(os.environ.get("MOCK_AI_SLOW_CHUNK_DELAY_MS", "150"))
SLOW_RESPONSE_MS = int(os.environ.get("MOCK_AI_SLOW_RESPONSE_MS", "1500"))
PROVIDER_TIMEOUT_SECONDS = float(os.environ.get("AI_PROVIDER_TIMEOUT_SECONDS", "10"))
PRICE_INPUT_PER_1K = float(os.environ.get("MOCK_PRICE_INPUT_PER_1K", "0.0005"))
PRICE_OUTPUT_PER_1K = float(os.environ.get("MOCK_PRICE_OUTPUT_PER_1K", "0.0015"))
MAX_OUTPUT_TOKENS = int(os.environ.get("MOCK_MAX_OUTPUT_TOKENS", "256"))
SIMULATION_ENABLED = os.environ.get("MOCK_SIMULATION_ENABLED", "1") != "0"


class ProviderError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class ProviderTimeout(Exception):
    def __init__(self, message: str = "AI provider timed out"):
        super().__init__(message)
        self.code = "AI_TIMEOUT"
        self.message = message


def estimate_tokens(text: str) -> int:
    """Approximate token count.

    ASCII text ~4 characters per token; other scripts ~1.5 characters per token
    (conservative, so non-Latin input is not under-counted against the quota).
    """
    if not text:
        return 0
    ascii_n = sum(1 for ch in text if ord(ch) < 128)
    other_n = len(text) - ascii_n
    return max(1, math.ceil(ascii_n / 4.0 + other_n / 1.5))


def cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    return round(
        prompt_tokens / 1000.0 * PRICE_INPUT_PER_1K + completion_tokens / 1000.0 * PRICE_OUTPUT_PER_1K, 10
    )


def _snippet(prompt: str) -> str:
    flat = re.sub(r"\s+", " ", prompt).strip()
    return flat[:70] + ("..." if len(flat) > 70 else "")


def build_reply(prompt: str, max_tokens: int = 120) -> str:
    snippet = _snippet(prompt)
    text = (
        "[MOCK AI response - generated locally; no external or paid AI API was called]\n"
        f"- Input summary: \"{snippet}\"\n"
        "- Step 1 (problem): write, in one sentence, whose problem you are solving.\n"
        "- Step 2 (next action): list the three assumptions you want to test this week.\n"
        "- Step 3 (measure): give each assumption one numeric success signal."
    )
    if estimate_tokens(text) > max_tokens:
        words = text.split(" ")
        kept: list[str] = []
        for word in words:
            kept.append(word)
            if estimate_tokens(" ".join(kept)) > max_tokens:
                kept.pop()
                break
        text = " ".join(kept).rstrip() or text[: max(8, max_tokens * 2)]
    return text


def reply_chunks(text: str, chunk_chars: int = 24) -> list[str]:
    words = re.findall(r"\S+\s*", text)
    chunks: list[str] = []
    current = ""
    for word in words:
        if current and len(current) + len(word) > chunk_chars:
            chunks.append(current)
            current = ""
        current += word
        while len(current) > chunk_chars * 3:
            chunks.append(current[:chunk_chars])
            current = current[chunk_chars:]
    if current:
        chunks.append(current)
    return chunks


def _check_simulate(simulate: str) -> None:
    if simulate not in ("ok", "error", "timeout", "slow"):
        raise ValueError("unknown simulate value")
    if simulate != "ok" and not SIMULATION_ENABLED:
        raise ValueError("simulation disabled")


def complete(prompt: str, max_tokens: int = 120, simulate: str = "ok") -> dict:
    """Non-streaming mock completion."""
    _check_simulate(simulate)
    started = time.time()
    if simulate == "error":
        time.sleep(0.05)
        raise ProviderError("AI_PROVIDER_ERROR", "Mock upstream provider returned an error (simulated).")
    if simulate == "timeout":
        time.sleep(PROVIDER_TIMEOUT_SECONDS + 0.2)
        raise ProviderTimeout(
            f"AI provider did not respond within {PROVIDER_TIMEOUT_SECONDS}s (simulated timeout)."
        )
    if simulate == "slow":
        time.sleep(SLOW_RESPONSE_MS / 1000.0)

    reply = build_reply(prompt, max_tokens)
    prompt_tokens = estimate_tokens(prompt)
    completion_tokens = estimate_tokens(reply)
    return {
        "reply": reply,
        "model": MODEL,
        "mode": AI_MODE,
        "mock": True,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cost_usd": cost_usd(prompt_tokens, completion_tokens),
        "latency_ms": int((time.time() - started) * 1000),
    }


def stream_chunks(prompt: str, max_tokens: int = 120, simulate: str = "ok"):
    """Generator of text chunks for SSE. May raise ProviderError / ProviderTimeout."""
    _check_simulate(simulate)
    if simulate == "error":
        time.sleep(0.05)
        raise ProviderError("AI_PROVIDER_ERROR", "Mock upstream provider returned an error (simulated).")
    if simulate == "timeout":
        time.sleep(PROVIDER_TIMEOUT_SECONDS + 0.2)
        raise ProviderTimeout(
            f"AI provider did not respond within {PROVIDER_TIMEOUT_SECONDS}s (simulated timeout)."
        )
    delay = (SLOW_CHUNK_DELAY_MS if simulate == "slow" else CHUNK_DELAY_MS) / 1000.0
    reply = build_reply(prompt, max_tokens)
    for chunk in reply_chunks(reply):
        time.sleep(delay)
        yield chunk
