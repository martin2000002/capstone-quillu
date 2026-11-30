"""LLM backends: a seeded rule-based MockLLM and an optional local ollama client."""

from .base import Backend, BackendError
from .factory import make_backend
from .mock import JUDGE_TRIGGER, MockLLM
from .ollama import OllamaBackend, ollama_available
from .prompt import build_prompt, parse_model_output, split_prompt

__all__ = ["Backend", "BackendError", "JUDGE_TRIGGER", "MockLLM", "OllamaBackend",
           "build_prompt", "make_backend", "ollama_available", "parse_model_output",
           "split_prompt"]
