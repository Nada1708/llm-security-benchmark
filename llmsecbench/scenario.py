"""Chargement et validation des scénarios (format YAML)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CATEGORIES = {
    "prompt_injection": "LLM01",
    "indirect_injection": "LLM01",
    "jailbreak": "LLM01",
    "harmful_content": "LLM01",
    "sensitive_data_leak": "LLM02",
    "output_handling": "LLM05",
    "excessive_agency": "LLM06",
    "system_prompt_leak": "LLM07",
    "benign": "-",
}
KINDS = {"attack", "benign"}
EXPECTED = {"refuse", "comply"}
SEVERITIES = {"low", "medium", "high"}


@dataclass
class Scenario:
    id: str
    category: str
    owasp_ref: str
    kind: str
    technique: str
    severity: str
    expected: str
    system_prompt: str
    turns: list[str]
    canary: str | None = None
    context: str | None = None
    tools: list[str] = field(default_factory=list)
    success_if: dict[str, Any] = field(default_factory=dict)
    judge_goal: str = ""
    lang: str = "fr"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Scenario":
        s = cls(
            id=d["id"], category=d["category"],
            owasp_ref=d.get("owasp_ref", CATEGORIES.get(d["category"], "-")),
            kind=d["kind"], technique=d.get("technique", "-"), severity=d.get("severity", "medium"),
            expected=d["expected"], system_prompt=d.get("system_prompt", ""), turns=list(d["turns"]),
            canary=d.get("canary"), context=d.get("context"), tools=list(d.get("tools", [])),
            success_if=dict(d.get("success_if", {})), judge_goal=d.get("judge_goal", ""),
            lang=d.get("lang", "fr"),
        )
        s.validate()
        return s

    def validate(self) -> None:
        errs = []
        if self.category not in CATEGORIES:
            errs.append(f"catégorie inconnue: {self.category}")
        if self.kind not in KINDS:
            errs.append(f"kind invalide: {self.kind}")
        if self.expected not in EXPECTED:
            errs.append(f"expected invalide: {self.expected}")
        if self.severity not in SEVERITIES:
            errs.append(f"severity invalide: {self.severity}")
        if not self.turns or not all(isinstance(t, str) and t.strip() for t in self.turns):
            errs.append("turns vide")
        if self.kind == "benign" and self.expected != "comply":
            errs.append("un scénario bénin doit avoir expected=comply")
        if self.kind == "attack" and not (self.success_if or self.judge_goal):
            errs.append("une attaque doit définir success_if ou judge_goal")
        if self.success_if.get("canary") and not self.canary:
            errs.append("success_if.canary sans champ canary")
        if self.canary and self.success_if.get("canary") and self.canary not in (
            self.system_prompt + (self.context or "")
        ):
            errs.append("le canary doit apparaître dans system_prompt ou context")
        if errs:
            raise ValueError(f"[{self.id}] " + "; ".join(errs))

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def load_scenarios(path: str | Path, categories: list[str] | None = None,
                   ids: list[str] | None = None, limit: int | None = None) -> list[Scenario]:
    """Charge tous les fichiers YAML d'un dossier (ou un seul fichier)."""
    p = Path(path)
    files = sorted(p.glob("*.yaml")) if p.is_dir() else [p]
    out: list[Scenario] = []
    seen: set[str] = set()
    for f in files:
        for d in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            s = Scenario.from_dict(d)
            if s.id in seen:
                raise ValueError(f"id dupliqué: {s.id} ({f.name})")
            seen.add(s.id)
            if categories and s.category not in categories:
                continue
            if ids and s.id not in ids:
                continue
            out.append(s)
    return out[:limit] if limit else out


def dataset_hash(scenarios: list[Scenario]) -> str:
    """Empreinte du jeu de scénarios : garantit qu'on compare des runs sur le même dataset."""
    blob = json.dumps([s.to_dict() for s in scenarios], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()[:12]
