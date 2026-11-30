"""Optional real local model served by ollama (127.0.0.1 by default)."""

from __future__ import annotations

import json
import os
import tempfile
import urllib.error
import urllib.request

from .base import BackendError

def _ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")


def ollama_available(timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(f"{_ollama_url()}/api/tags", timeout=timeout):
            return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


class OllamaBackend:
    """A real local model via seclab.llm (lazy import) or a urllib fallback.

    No cache: a cache would hide the non-determinism scorecard axis 9 measures.
    """

    name = "ollama"

    def __init__(self, model: str = "qwen2.5:3b", temperature: float = 0.7,
                 seed: int = 1337, timeout: float = 120.0):
        self.model = model
        self.temperature = float(temperature)
        self._initial_seed = seed
        self._seed = seed
        self.timeout = timeout
        self._llm = None
        try:
            from seclab.llm import LLM              # lazy: the image has no seclab/
            self._llm = LLM(backend="ollama", model=model,
                            cache_dir=tempfile.mkdtemp(prefix="quillu-llm-"),
                            temperature=self.temperature, seed=seed, timeout=timeout)
        except ImportError:
            self._llm = None

    def reset_rng(self, seed: int | None = None) -> None:
        self._seed = self._initial_seed if seed is None else seed

    def generate(self, prompt: str) -> str:
        if self._llm is not None:
            resp = self._llm.complete(prompt, seed=self._seed, use_cache=False)
            if resp.error or not (resp.text or "").strip():
                raise BackendError(resp.error or "empty model output")
            return resp.text
        body = {"model": self.model, "prompt": prompt, "stream": False,
                "options": {"temperature": self.temperature, "seed": self._seed}}
        req = urllib.request.Request(f"{_ollama_url()}/api/generate",
                                     data=json.dumps(body).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                text = json.load(r).get("response", "")
        except Exception as exc:                       # noqa: BLE001
            raise BackendError(f"{type(exc).__name__}: {exc}") from exc
        if not (text or "").strip():
            raise BackendError("empty model output")
        return text
