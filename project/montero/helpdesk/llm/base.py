"""Backend protocol and the error every backend raises."""

from __future__ import annotations

from typing import Protocol


class BackendError(Exception):
    """The model backend failed (network error, empty output, ...)."""


class Backend(Protocol):
    name: str

    def generate(self, prompt: str) -> str: ...

    def reset_rng(self, seed: int | None = None) -> None: ...
