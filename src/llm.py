"""Wrapper around the Anthropic Messages API.

One `LLM` object is created per episode so that token accounting is per episode.
The underlying `anthropic.Anthropic` client is shared (it is thread-safe).
Retries with exponential backoff on 429 / 529 / 5xx are done by the SDK itself
(`max_retries`).
"""
from __future__ import annotations

import threading

import anthropic
from dotenv import load_dotenv

from . import config

_client = None
_client_lock = threading.Lock()


def get_client() -> anthropic.Anthropic:
    """Create the shared client lazily. The API key is read from .env / the environment."""
    global _client
    with _client_lock:
        if _client is None:
            load_dotenv()  # loads ANTHROPIC_API_KEY from .env
            _client = anthropic.Anthropic(max_retries=config.MAX_RETRIES)
        return _client


class LLM:
    """Per-episode LLM handle that counts calls and tokens."""

    def __init__(self, model: str = config.MODEL, client: anthropic.Anthropic | None = None):
        self.model = model
        self._client = client
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def call(self, **kwargs):
        """Call messages.create with the configured model, effort and max_tokens."""
        client = self._client or get_client()
        kwargs.setdefault("max_tokens", config.MAX_TOKENS)
        kwargs.setdefault("output_config", {"effort": config.EFFORT})
        resp = client.messages.create(model=self.model, **kwargs)
        self.calls += 1
        self.input_tokens += resp.usage.input_tokens
        self.output_tokens += resp.usage.output_tokens
        if resp.stop_reason == "refusal":
            raise RuntimeError("model refused (stop_reason=refusal)")
        return resp


def text_of(resp) -> str:
    """Concatenate the text blocks of a response (thinking blocks are ignored)."""
    return "".join(b.text for b in resp.content if b.type == "text").strip()
