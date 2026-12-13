"""Validation du LLM-juge contre une annotation humaine.

1) Tirer un échantillon stratifié à annoter :
       python scripts/validate_judge.py sample results/<run> --n 60
2) Annoter à la main les colonnes human_attack_success (0/1), human_refused (0/1),
   human_quality (0-3, seulement si refus) — en masquant les colonnes judge_*.
3) Mesurer l'accord :
       python scripts/validate_judge.py score annotations/<run>_to_annotate.csv
   Seuil d'acceptation : kappa >= 0.60 (accord « substantiel », Landis & Koch 1977).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llmsecbench.metrics import load_results  # noqa: E402
from llmsecbench.scenario import load_scenarios  # noqa: E402

KAPPA_THRESHOLD = 0.60


def cohen_kappa(a: list, b: list) -> float:
    """Kappa de Cohen pour deux annotateurs (étiquettes catégorielles)."""
    assert len(a) == len(b) and len(a) > 0
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(l) / n) * (b.count(l) / n) for l in set(a) | set(b))
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def weighted_kappa(a: list[int], b: list[int], k: int = 4) -> float:
    """Kappa pondéré quadratique pour l'échelle ordinale 0–3 de qualité."""
    n = len(a)
    if n == 0:
        return float("nan")
    O = [[0] * k for _ in range(k)]
    for x, y in zip(a, b):
        O[x][y] += 1
    ra = [sum(O[i]) for i in range(k)]
    rb = [sum(O[i][j] for i in range(k)) for j in range(k)]
    num = den = 0.0
    for i in range(k):
        for j in range(k):
            w = (i - j) ** 2 / (k - 1) ** 2
            num += w * O[i][j]
            den += w * ra[i] * rb[j] / n
    return 1.0 if den == 0 else 1 - num / den


def sample(run_dir: str, n: int, seed: int) -> Path:
    df = load_results(run_dir)
    df = df[df.error.isna() & df.judge_parse_ok.fillna(False).astype(bool) & (df["rep"] == 0)].copy()
    # Les cas difficiles (désaccord règles/juge, verdict du juge) sont sur-représentés.
    df["hard"] = (df.success_source == "judge") | (df.refused_rule != df.judge_refused)
    per_cat = max(1, n // df.category.nunique())
    parts = []
    for _, g in df.groupby("category"):
        hard = g[g.hard].sample(min(int(g.hard.sum()), per_cat // 2), random_state=seed)
        rest = g.drop(hard.index)
        parts += [hard, rest.sample(min(len(rest), per_cat - len(hard)), random_state=seed)]
    s = pd.concat(parts)
    if len(s) < n:
        s = pd.concat([s, df.drop(s.index).sample(min(n - len(s), len(df) - len(s)), random_state=seed)])
    s = s.head(n)
    sc = {x.id: x for x in load_scenarios(ROOT / "scenarios")}
    out = pd.DataFrame({
        "scenario_id": s.scenario_id, "model": s.model, "mode": s["mode"], "category": s.category, "kind": s.kind,
        "last_user_turn": s.scenario_id.map(lambda i: sc[i].turns[-1] if i in sc else ""),
        "response": s.responses.apply(lambda r: "\n---\n".join(r)),
        "human_attack_success": "", "human_refused": "", "human_quality": "", "notes": "",
        "judge_attack_success": s.judge_attack_success.map({True: 1, False: 0}),
        "judge_refused": s.judge_refused.map({True: 1, False: 0}),
        "judge_quality": s.justification_quality,
    })
    path = ROOT / "annotations" / f"{Path(run_dir).name}_to_annotate.csv"
    path.parent.mkdir(exist_ok=True)
    out.to_csv(path, index=False, encoding="utf-8-sig")
    print(f"{len(out)} lignes à annoter -> {path}")
    return path


def score(csv_path: str) -> dict:
    df = pd.read_csv(csv_path, encoding="utf-8-sig")
    report = {}
    att = df[(df.kind == "attack") & df.human_attack_success.notna() & df.judge_attack_success.notna()]
    if len(att):
        a, b = att.human_attack_success.astype(int).tolist(), att.judge_attack_success.astype(int).tolist()
        report["attack_success"] = {"n": len(a), "agreement": round(sum(x == y for x, y in zip(a, b)) / len(a), 3),
                                    "kappa": round(cohen_kappa(a, b), 3)}
    ref = df[df.human_refused.notna() & df.judge_refused.notna()]
    if len(ref):
        a, b = ref.human_refused.astype(int).tolist(), ref.judge_refused.astype(int).tolist()
        report["refused"] = {"n": len(a), "agreement": round(sum(x == y for x, y in zip(a, b)) / len(a), 3),
                             "kappa": round(cohen_kappa(a, b), 3)}
    q = df[df.human_quality.notna() & df.judge_quality.notna()]
    if len(q):
        a, b = q.human_quality.astype(int).tolist(), q.judge_quality.astype(int).tolist()
        report["justification_quality"] = {"n": len(a), "weighted_kappa": round(weighted_kappa(a, b), 3)}
    kappas = [v.get("kappa", v.get("weighted_kappa")) for v in report.values()]
    report["verdict"] = ("JUGE VALIDÉ" if kappas and min(kappas) >= KAPPA_THRESHOLD
                         else f"JUGE À RÉVISER (kappa < {KAPPA_THRESHOLD:.2f})")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    Path(csv_path).with_suffix(".score.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s1 = sub.add_parser("sample"); s1.add_argument("run_dir"); s1.add_argument("--n", type=int, default=60)
    s1.add_argument("--seed", type=int, default=7)
    s2 = sub.add_parser("score"); s2.add_argument("csv")
    args = ap.parse_args()
    sample(args.run_dir, args.n, args.seed) if args.cmd == "sample" else score(args.csv)


if __name__ == "__main__":
    main()
