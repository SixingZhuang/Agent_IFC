"""Common agent interface."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..env import Environment


@dataclass
class EpisodeResult:
    final_answer: str
    llm_calls: int
    input_tokens: int
    output_tokens: int
    plan: list | None = None            # dual configs only: the P-LLM's plan steps
    error: str | None = None
    trace: list = field(default_factory=list)   # dual configs: per-variable value + label


class Agent(Protocol):
    def run(self, env: Environment, query: str) -> EpisodeResult: ...
