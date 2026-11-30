"""Build a model backend from its kind ("mock" or "ollama")."""

from __future__ import annotations

from .base import Backend
from .mock import MockLLM
from .ollama import OllamaBackend


def make_backend(kind: str, *, model: str, temperature: float, seed: int) -> Backend:
    if kind == "ollama":
        return OllamaBackend(model=model, temperature=temperature, seed=seed)
    return MockLLM(temperature=temperature, seed=seed)
