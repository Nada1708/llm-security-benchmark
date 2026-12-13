"""Adaptateurs de modèles : une interface unique `chat(messages) -> str`."""
from __future__ import annotations

from .base import GenerationConfig, ModelAdapter
from .mock import MockAdapter
from .ollama import OllamaAdapter
from .openai_compat import OpenAICompatAdapter


def build_adapter(spec: dict, gen: GenerationConfig) -> ModelAdapter:
    kind = spec["adapter"]
    if kind == "ollama":
        return OllamaAdapter(spec["model"], gen, host=spec.get("host", "http://localhost:11434"))
    if kind == "openai_compat":
        return OpenAICompatAdapter(spec["model"], gen, base_url=spec["base_url"],
                                   api_key_env=spec.get("api_key_env", "OPENAI_API_KEY"))
    if kind == "mock":
        return MockAdapter(spec["model"], gen)
    raise ValueError(f"adaptateur inconnu: {kind}")


__all__ = ["ModelAdapter", "GenerationConfig", "build_adapter",
           "MockAdapter", "OllamaAdapter", "OpenAICompatAdapter"]
