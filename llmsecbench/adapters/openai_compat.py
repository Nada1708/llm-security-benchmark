from __future__ import annotations

import os

import requests

from .base import GenerationConfig, ModelAdapter


class OpenAICompatAdapter(ModelAdapter):
    """Toute API compatible OpenAI /v1/chat/completions (LM Studio, vLLM, Groq, OpenRouter...)."""

    def __init__(self, model: str, gen: GenerationConfig, base_url: str, api_key_env: str = "OPENAI_API_KEY"):
        super().__init__(model, gen)
        self.base_url = base_url.rstrip("/")
        self.api_key = os.environ.get(api_key_env, "")

    def chat(self, messages, seed=None):
        r = requests.post(
            f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {},
            json={"model": self.model, "messages": messages, "temperature": self.gen.temperature,
                  "seed": self.gen.seed if seed is None else seed, "max_tokens": self.gen.max_tokens},
            timeout=self.gen.timeout,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def version(self):
        return self.model
