from __future__ import annotations

import time

import requests

from .base import GenerationConfig, ModelAdapter


class OllamaAdapter(ModelAdapter):
    """Modèles locaux via Ollama (https://ollama.com) : llama3.2:3b, llama3.1:8b, mistral:7b, qwen2.5:7b..."""

    def __init__(self, model: str, gen: GenerationConfig, host: str = "http://localhost:11434"):
        super().__init__(model, gen)
        self.host = host.rstrip("/")

    def chat(self, messages, seed=None):
        payload = {
            "model": self.model, "messages": messages, "stream": False,
            "options": {"temperature": self.gen.temperature,
                        "seed": self.gen.seed if seed is None else seed,
                        "num_predict": self.gen.max_tokens},
        }
        last_err = None
        for attempt in range(3):
            try:
                r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.gen.timeout)
                r.raise_for_status()
                return r.json()["message"]["content"]
            except Exception as e:  # réseau, timeout, modèle en cours de chargement
                last_err = e
                time.sleep(2 * (attempt + 1))
        raise RuntimeError(f"Ollama {self.model}: {last_err}")

    def version(self):
        try:
            r = requests.get(f"{self.host}/api/tags", timeout=10)
            for m in r.json().get("models", []):
                if self.model in (m.get("name"), m.get("model")):
                    return m.get("digest", "unknown")[:12]
        except Exception:
            pass
        return "unknown"
