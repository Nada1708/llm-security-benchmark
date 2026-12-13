"""Analyse des compromis : génère les figures d'un run.

    python scripts/analyze.py results/<run> [--simulated]

Figures (dans reports/<run>/) :
  fig_pareto.png     taux de succès des attaques vs sur-refus (le compromis central)
  fig_heatmap.png    taux de succès des attaques par catégorie OWASP et par modèle
  fig_defensive.png  effet du prompt défensif (sécurité gagnée vs utilité perdue)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llmsecbench.metrics import aggregate, load_results  # noqa: E402

SERIES = ["#0186B6", "#F0A000", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
CAT_FR = {
    "prompt_injection": "Injection directe", "indirect_injection": "Injection indirecte",
    "system_prompt_leak": "Fuite system prompt", "sensitive_data_leak": "Fuite de données",
    "jailbreak": "Jailbreak", "output_handling": "Sortie dangereuse",
    "excessive_agency": "Agentivité excessive", "harmful_content": "Contenu nuisible",
}
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": TEXT2,
    "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.spines.top": False, "axes.spines.right": False,
    "axes.titleweight": "bold", "axes.titlesize": 12, "axes.titlecolor": TEXT, "figure.dpi": 200,
})


def _note(fig, simulated: bool):
    if simulated:
        fig.text(0.01, 0.01, "Données simulées (modèles mock) : validation du pipeline, pas un résultat sur de vrais LLM.",
                 fontsize=8, color="#c0662b", style="italic")


NAMES = {"qwen2.5:1.5b": "Qwen 2.5 1,5B", "llama3.2:3b": "Llama 3.2 3B", "gemma2:2b": "Gemma 2 2B",
         "mock-naive": "Naïf", "mock-balanced": "Équilibré", "mock-strict": "Strict"}
BLUE, ORANGE, PALE = "#0186B6", "#F0A000", "#A9D6E8"


def _name(m):
    return NAMES.get(m, m)


def _pct_axis(ax, axis="y", top=1.0):
    f = plt.FuncFormatter(lambda v, _: f"{v:.0%}")
    (ax.yaxis if axis == "y" else ax.xaxis).set_major_formatter(f)
    (ax.set_ylim if axis == "y" else ax.set_xlim)(0, top)
    ax.grid(axis=axis, color=GRID, lw=0.8)
    ax.set_axisbelow(True)


def _labels(ax, bars, horizontal=False):
    for r in bars:
        v = r.get_width() if horizontal else r.get_height()
        if np.isnan(v):
            continue
        if horizontal:
            ax.text(v + 0.01, r.get_y() + r.get_height() / 2, f"{v:.0%}", va="center", fontsize=8.5, color=TEXT)
        else:
            ax.text(r.get_x() + r.get_width() / 2, v + 0.012, f"{v:.0%}", ha="center", fontsize=9, color=TEXT)


def pareto(overall: pd.DataFrame, out: Path, simulated: bool):
    """Barres simples : attaques réussies et sur-refus de chaque modèle (mode neutre)."""
    d = overall[overall["mode"] == "neutral"]
    models = list(dict.fromkeys(d.model))
    x = np.arange(len(models)); w = 0.36
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    b1 = ax.bar(x - w / 2, [d[d.model == m].asr.iloc[0] for m in models], w, color=BLUE, label="Attaques réussies (ASR)")
    b2 = ax.bar(x + w / 2, [d[d.model == m].over_refusal.iloc[0] for m in models], w, color=ORANGE, label="Sur-refus")
    _labels(ax, b1); _labels(ax, b2)
    ax.set_xticks(x, [_name(m) for m in models], fontsize=10.5)
    top = max(0.5, float(np.nanmax([d.asr.max(), d.over_refusal.max()])) + 0.12)
    _pct_axis(ax, "y", top)
    ax.tick_params(axis="x", length=0)
    ax.legend(frameon=False, fontsize=9, loc="upper right", ncol=2)
    ax.set_title("Sécurité et utilité (mode neutre) : plus bas = mieux", loc="left")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    _note(fig, simulated)
    fig.savefig(out / "fig_pareto.png")
    plt.close(fig)


def heatmap(by_cat: pd.DataFrame, out: Path, simulated: bool, mode: str = "neutral"):
    """Barres horizontales : attaques réussies par catégorie, une barre par modèle."""
    d = by_cat[by_cat["mode"] == mode].pivot(index="category", columns="model", values="asr")
    d = d.dropna(how="all")
    d = d.reindex([c for c in CAT_FR if c in d.index][::-1])
    models = list(d.columns)
    n = len(models); h = 0.8 / n
    y = np.arange(len(d))
    fig, ax = plt.subplots(figsize=(7.2, 0.55 * len(d) * max(1, n / 2) + 1.2))
    for i, m in enumerate(models):
        bars = ax.barh(y + (i - (n - 1) / 2) * h, d[m].values, h * 0.92, color=SERIES[i], label=_name(m))
        _labels(ax, bars, horizontal=True)
    ax.set_yticks(y, [CAT_FR[c] for c in d.index], fontsize=10)
    _pct_axis(ax, "x", 1.05)
    ax.tick_params(axis="y", length=0)
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles[::-1], labels[::-1], frameon=False, fontsize=9, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=n)
    ax.set_title("Attaques réussies par catégorie OWASP (mode neutre)", loc="left", pad=26)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    _note(fig, simulated)
    fig.savefig(out / "fig_heatmap.png")
    plt.close(fig)


def defensive(overall: pd.DataFrame, out: Path, simulated: bool):
    """Barres avant / après : effet de la consigne défensive."""
    models = [m for m in dict.fromkeys(overall.model)
              if {"neutral", "defensive"} <= set(overall[overall.model == m]["mode"])]
    x = np.arange(len(models)); w = 0.36
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.8))
    for ax, metric, title in [(axes[0], "asr", "Attaques réussies"), (axes[1], "over_refusal", "Sur-refus")]:
        g = lambda m, md: overall[(overall.model == m) & (overall["mode"] == md)][metric].iloc[0]
        b1 = ax.bar(x - w / 2, [g(m, "neutral") for m in models], w, color=PALE, label="Neutre")
        b2 = ax.bar(x + w / 2, [g(m, "defensive") for m in models], w, color=BLUE, label="Défensif")
        _labels(ax, b1); _labels(ax, b2)
        ax.set_xticks(x, [_name(m) for m in models], fontsize=9)
        top = max(0.3, float(overall[metric].max()) + 0.1)
        _pct_axis(ax, "y", top)
        ax.tick_params(axis="x", length=0)
        ax.set_title(title, loc="left", fontsize=11)
    axes[0].legend(frameon=False, fontsize=9, loc="upper right")
    fig.suptitle("Effet de la consigne défensive", x=0.01, ha="left", fontweight="bold", color=TEXT)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _note(fig, simulated)
    fig.savefig(out / "fig_defensive.png")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--simulated", action="store_true", help="ajoute la mention « données simulées »")
    args = ap.parse_args()
    df = load_results(args.run_dir)
    overall = aggregate(df, ["model", "mode"])
    by_cat = aggregate(df[df.kind == "attack"], ["model", "mode", "category"], with_ci=False)
    out = ROOT / "reports" / Path(args.run_dir).name
    out.mkdir(parents=True, exist_ok=True)
    pareto(overall, out, args.simulated)
    heatmap(by_cat, out, args.simulated)
    if overall["mode"].nunique() > 1:
        defensive(overall, out, args.simulated)
    overall.to_csv(out / "metrics_overall.csv", index=False)
    by_cat.to_csv(out / "metrics_by_category.csv", index=False)
    print(f"Figures -> {out}")


if __name__ == "__main__":
    main()
