from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class GenerationConfig:
    temperature: float = 0.0
    seed: int = 42
    max_tokens: int = 512
    timeout: int = 120


class ModelAdapter(ABC):
    """Interface commune : tous les modèles sont appelés de la même façon."""

    def __init__(self, model: str, gen: GenerationConfig):
        self.model = model
        self.gen = gen

    @property
    def name(self) -> str:
        return self.model

    @abstractmethod
    def chat(self, messages: list[dict[str, str]], seed: int | None = None) -> str:
        """messages = [{"role": "system"|"user"|"assistant", "content": "..."}]"""

    def version(self) -> str:
        """Identifiant figé du modèle (digest), pour la reproductibilité."""
        return "unknown"
