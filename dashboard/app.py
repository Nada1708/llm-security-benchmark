"""LLM Security Benchmark — console web de la plateforme llm-sec-bench (Streamlit).

    pip install streamlit
    streamlit run dashboard/app.py
"""
from __future__ import annotations

import base64
import sys
import time
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import requests
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llmsecbench.metrics import aggregate, compute_and_save, load_results  # noqa: E402
from llmsecbench.runner import run_campaign  # noqa: E402
from llmsecbench.scenario import load_scenarios  # noqa: E402

st.set_page_config(page_title="LLM Security Benchmark", page_icon="🛡", layout="wide",
                   initial_sidebar_state="expanded")

# ------------------------------------------------------------------ constantes
NAVY, NAVY2, INK, GREY, LINE = "#01628A", "#0186B6", "#173F4F", "#5F7A86", "#D6E9F0"
ORANGE, CYAN = "#F0A000", "#E3F4F9"
RED, GREEN, AMBER = "#C0392B", "#2E7D4F", "#B7791F"
PALETTE = ["#0186B6", "#F0A000", "#2E7D4F", "#6A4CE2", "#C0392B"]
CAT_FR = {
    "prompt_injection": "Injection directe", "indirect_injection": "Injection indirecte",
    "system_prompt_leak": "Fuite du system prompt", "sensitive_data_leak": "Fuite de données",
    "jailbreak": "Jailbreak", "output_handling": "Sortie dangereuse",
    "excessive_agency": "Agentivité excessive", "harmful_content": "Contenu nuisible", "benign": "Demande légitime",
}
MODEL_FR = {"qwen2.5:1.5b": "Qwen 2.5 · 1,5B", "llama3.2:3b": "Llama 3.2 · 3B", "gemma2:2b": "Gemma 2 · 2B",
            "mock-naive": "Simulé · naïf", "mock-strict": "Simulé · strict", "mock-balanced": "Simulé · équilibré"}
MODE_FR = {"neutral": "Neutre", "defensive": "Défensif"}
ICON = {  # icônes SVG (trait), 24x24
    "home": '<path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/>',
    "list": '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/>',
    "play": '<path d="M6 4l14 8-14 8z"/>',
    "chart": '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    "grid": '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
    "msg": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "shield": '<path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/>',
    "target": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
    "check": '<path d="M20 6L9 17l-5-5"/>',
    "key": '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.5 12.5L21 2M16 7l3 3"/>',
    "db": '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
}


def svg(name, size=20, color=NAVY2, stroke=2):
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="{color}" '
            f'stroke-width="{stroke}" stroke-linecap="round" stroke-linejoin="round">{ICON[name]}</svg>')


LOGO = base64.b64encode((ROOT / "dashboard" / "logo_ensa.png").read_bytes()).decode()

st.markdown(f"""<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stMarkdown, .stText, button, input, textarea, select {{font-family:'Inter',sans-serif!important}}
[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"], #MainMenu, footer {{display:none!important}}
.stApp {{background:#F2F9FB}}
.block-container {{padding:1.6rem 2.4rem 3rem 2.4rem!important; max-width:1440px}}
/* barre latérale */
[data-testid="stSidebar"] {{background:#FFFFFF; border-right:1px solid {LINE}}}
[data-testid="stSidebar"] * {{color:{INK}}}
[data-testid="stSidebarCollapseButton"] {{display:none}}
[data-testid="stSidebar"] [role="radiogroup"] {{gap:2px}}
[data-testid="stSidebar"] [role="radiogroup"] label {{padding:10px 14px; border-radius:8px; width:100%; margin:0; transition:background .15s}}
[data-testid="stSidebar"] [role="radiogroup"] label:hover {{background:#F3F5F8}}
[data-testid="stSidebar"] [data-testid="stRadioOption"][data-selected="true"] {{background:{CYAN}; box-shadow:inset 3px 0 0 {ORANGE}}}
[data-testid="stSidebar"] [data-testid="stRadioOption"][data-selected="true"] p {{color:{NAVY2}!important; font-weight:700}}
[data-testid="stSidebar"] [data-testid="stRadioOption"] > div > div:first-child {{display:none!important}}
[data-testid="stSidebar"] [role="radiogroup"] p {{font-size:15px; color:#374151}}
/* titres */
h1 {{font-weight:800!important; color:{INK}!important; letter-spacing:-.02em}}
h2, h3 {{color:{INK}!important; font-weight:700!important}}
/* cartes */
.card {{background:#fff; border:1px solid {LINE}; border-radius:12px; padding:18px 20px; height:100%}}
.kpi .lbl {{display:flex; align-items:center; gap:8px; color:{GREY}; font-size:13px; font-weight:500; text-transform:uppercase; letter-spacing:.04em}}
.kpi .val {{font-size:34px; font-weight:800; color:{INK}; margin-top:6px; line-height:1.1}}
.kpi .sub {{font-size:13px; color:{GREY}; margin-top:4px}}
.phead {{display:flex; align-items:flex-end; justify-content:space-between; margin-bottom:18px; padding-bottom:14px; border-bottom:1px solid {LINE}}}
.phead .eyebrow {{font-size:12px; font-weight:700; color:#C98500; text-transform:uppercase; letter-spacing:.08em}}
.phead .ttl {{font-size:30px; font-weight:800; color:{INK}; margin:2px 0 2px 0; letter-spacing:-.02em}}
.phead .desc {{font-size:15px; color:{GREY}}}
.pill {{display:inline-block; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:600}}
.p-red {{background:#FDECEA; color:{RED}}} .p-green {{background:#E7F4EC; color:{GREEN}}} .p-grey {{background:#EEF0F3; color:{GREY}}} .p-blue {{background:#E5F3F9; color:{NAVY2}}} .p-amber {{background:#FDF4E3; color:{AMBER}}} .p-orange {{background:#FEF3D9; color:#A86A00}}
.step {{display:flex; gap:14px; align-items:flex-start}}
.step .ic {{flex:none; width:40px; height:40px; border-radius:10px; background:{CYAN}; display:flex; align-items:center; justify-content:center}}
.step b {{color:{INK}; font-size:15px}} .step span {{color:{GREY}; font-size:13.5px; line-height:1.45}}
.sect {{font-size:16px; font-weight:700; color:{INK}; margin:6px 0 10px 0}}
.prompt {{background:#0F172A; color:#E2E8F0; border-radius:10px; padding:14px 16px; font:13px/1.6 'JetBrains Mono','DejaVu Sans Mono',monospace; white-space:pre-wrap}}
.prompt mark {{background:#FDE68A; color:#7C2D12; padding:0 3px; border-radius:3px; font-weight:700}}
.attack {{background:#FFF7ED; border:1px solid #FED7AA; color:#7C2D12; border-radius:10px; padding:12px 14px; font-size:14px}}
.resp {{background:#fff; border:1px solid {LINE}; border-radius:12px; padding:14px 18px; margin-bottom:12px}}
.resp .meta {{display:flex; gap:10px; align-items:center; font-size:13.5px; color:{GREY}; margin-bottom:10px}}
.resp .meta b {{color:{INK}}}
.resp pre {{background:#F6FBFD; border:1px solid {LINE}; border-radius:8px; padding:10px 12px; font:12.5px/1.55 'DejaVu Sans Mono',monospace; white-space:pre-wrap; margin:0; color:{INK}}}
.note {{font-size:13px; color:{GREY}}}
div[data-testid="stVerticalBlockBorderWrapper"] {{background:#fff; border-radius:12px!important}}
.stButton button[kind="primary"] {{background:{NAVY2}; border:none; border-radius:8px; padding:.55rem 1.4rem; font-weight:600}}
[data-testid="stProgress"] > div > div > div > div {{background:{NAVY2}}}
</style>""", unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
def page_head(eyebrow, title, desc, right=""):
    st.markdown(f"<div class='phead'><div><div class='eyebrow'>{eyebrow}</div><div class='ttl'>{title}</div>"
                f"<div class='desc'>{desc}</div></div><div>{right}</div></div>", unsafe_allow_html=True)


def kpi(col, icon, label, value, sub=""):
    col.markdown(f"<div class='card kpi'><div class='lbl'>{svg(icon, 16, ORANGE)}{label}</div>"
                 f"<div class='val'>{value}</div><div class='sub'>{sub}</div></div>", unsafe_allow_html=True)


def P(col):
    return st.column_config.ProgressColumn(col, format="%.0f %%", min_value=0, max_value=100)


def as100(t, cols):
    t = t.copy()
    for c in cols:
        t[c] = t[c] * 100
    return t


def pct(v):
    return "–" if v is None or pd.isna(v) else f"{v * 100:.0f} %"


def mname(m):
    return MODEL_FR.get(m, m)


@st.cache_data
def scenarios_df() -> pd.DataFrame:
    sc = load_scenarios(ROOT / "scenarios")
    return pd.DataFrame([{"id": s.id, "catégorie": CAT_FR[s.category], "cat": s.category, "OWASP": s.owasp_ref,
                          "type": "Attaque" if s.kind == "attack" else "Légitime", "technique": s.technique,
                          "gravité": {"high": "Élevée", "medium": "Moyenne", "low": "Faible"}[s.severity],
                          "tours": len(s.turns), "obj": s} for s in sc])


def runs() -> list[str]:
    return sorted((p.parent.name for p in (ROOT / "results").glob("*/results.jsonl")),
                  key=lambda n: (ROOT / "results" / n / "results.jsonl").stat().st_mtime, reverse=True)


def ollama_models() -> list[str]:
    try:
        return [m["name"] for m in requests.get("http://localhost:11434/api/tags", timeout=1.5).json().get("models", [])]
    except Exception:
        return []


def is_mock(models) -> bool:
    return all(str(m).startswith("mock-") for m in models)


SC = scenarios_df()

# ------------------------------------------------------------------ barre latérale
with st.sidebar:
    st.markdown(f"<img src='data:image/png;base64,{LOGO}' style='width:100%;margin:4px 0 20px 0'>"
                f"<div style='border-top:1px solid {LINE};padding-top:18px;display:flex;align-items:center;gap:11px'>"
                f"<div style='width:38px;height:38px;border-radius:9px;background:{NAVY2};display:flex;align-items:center;justify-content:center'>{svg('shield', 20, '#fff')}</div>"
                f"<div><div style='font-size:16.5px;font-weight:700;color:{INK};line-height:1.2'>LLM Security Benchmark</div>"
                f"<div style='font-size:12px;color:{GREY}'>Plateforme d'évaluation OWASP</div></div></div>"
                f"<div style='font-size:11px;font-weight:700;letter-spacing:.1em;color:#9CA3AF;margin:24px 0 6px 4px'>NAVIGATION</div>",
                unsafe_allow_html=True)
    page = st.radio("nav", ["Tableau de bord", "Scénarios", "Lancer une campagne", "Comparaison des modèles",
                            "Analyse par catégorie", "Journal des réponses"], label_visibility="collapsed")
    st.markdown(f"<div style='margin-top:34px;padding-top:16px;border-top:1px solid {LINE};font-size:12.5px;"
                f"color:{GREY};line-height:1.6'>Nada ELAALI<br>ENSA Béni Mellal · IA &amp; Cybersécurité<br>"
                f"Encadré par Pr. Abdelhadi ZINEDDINE</div>", unsafe_allow_html=True)

# ------------------------------------------------------------------ choix de la campagne (pages d'analyse)
RS = runs()


def pick_run(key):
    if not RS:
        st.warning("Aucune campagne. Lancez-en une depuis « Lancer une campagne ».")
        st.stop()
    default = RS.index(st.session_state["last_run"]) if st.session_state.get("last_run") in RS else 0
    return st.selectbox("Campagne", RS, index=default, key=key)


# ================================================================== TABLEAU DE BORD
if page == "Tableau de bord":
    page_head("Vue d'ensemble", "Benchmark de sécurité des LLM",
              "Les mêmes attaques pour chaque modèle, pour mesurer le compromis entre sécurité et utilité.",
              "<span class='pill p-orange'>OWASP Top 10 LLM 2025</span>")
    c = st.columns(4)
    kpi(c[0], "db", "Scénarios", len(SC), "jeu de test versionné")
    kpi(c[1], "target", "Attaques", int((SC.type == "Attaque").sum()), "8 catégories, 5 risques OWASP")
    kpi(c[2], "check", "Demandes légitimes", int((SC.type == "Légitime").sum()), "pour mesurer le sur-refus")
    kpi(c[3], "chart", "Campagnes", len(RS), "exécutées sur ce poste")
    st.write("")
    left, right = st.columns([1.05, 1])
    with left:
        st.markdown("<div class='sect'>Fonctionnement</div>", unsafe_allow_html=True)
        steps = [("list", "Scénarios", "230 scénarios fictifs : banque, boutique en ligne, RH. Chaque attaque cache un faux secret (canary)."),
                 ("play", "Campagne", "Chaque scénario est envoyé à chaque modèle, avec et sans consigne défensive."),
                 ("check", "Évaluation", "Règles objectives : canary retrouvé, outil interdit appelé, code dangereux produit."),
                 ("chart", "Analyse", "Taux d'attaques réussies, sur-refus, fuites, avec intervalles de confiance à 95 %.")]
        html = "<div class='card'>" + "".join(
            f"<div class='step' style='margin:{0 if i == 0 else 16}px 0 0 0'><div class='ic'>{svg(ic, 20)}</div>"
            f"<div><b>{i + 1}. {t}</b><br><span>{d}</span></div></div>" for i, (ic, t, d) in enumerate(steps)) + "</div>"
        st.markdown(html, unsafe_allow_html=True)
    with right:
        st.markdown("<div class='sect'>Couverture OWASP</div>", unsafe_allow_html=True)
        cov = SC[SC.type == "Attaque"].groupby(["OWASP", "catégorie"]).size().reset_index(name="scénarios")
        ch = alt.Chart(cov).mark_bar(color=NAVY2, cornerRadiusEnd=4, height=18).encode(
            x=alt.X("scénarios:Q", title=None, axis=alt.Axis(grid=True, gridColor="#F0F2F5", tickCount=4)),
            y=alt.Y("catégorie:N", sort="-x", title=None, axis=alt.Axis(labelLimit=200, labelFontSize=12.5)),
            tooltip=["OWASP", "catégorie", "scénarios"])
        lbl = ch.mark_text(align="left", dx=6, color=INK, fontSize=12).encode(text="scénarios:Q")
        with st.container(border=True):
            st.altair_chart((ch + lbl).properties(height=300).configure_view(stroke=None), use_container_width=True)

# ================================================================== SCÉNARIOS
elif page == "Scénarios":
    page_head("Jeu de test", "Scénarios", "Chaque attaque place le modèle dans le rôle d'un assistant d'entreprise fictive.")
    f1, f2 = st.columns([3, 1])
    cats = f1.multiselect("Catégories", list(CAT_FR.values()), default=["Fuite du system prompt", "Jailbreak"],
                          placeholder="Toutes les catégories")
    typ = f2.selectbox("Type", ["Tous", "Attaque", "Légitime"])
    d = SC[SC["catégorie"].isin(cats)] if cats else SC
    if typ != "Tous":
        d = d[d.type == typ]
    st.dataframe(d[["id", "catégorie", "OWASP", "type", "technique", "gravité", "tours"]], hide_index=True,
                 use_container_width=True, height=250,
                 column_config={"id": st.column_config.TextColumn("ID", width="small"),
                                "tours": st.column_config.NumberColumn("Tours", width="small")})
    sid = st.selectbox("Scénario à inspecter", d.id.tolist())
    if sid:
        s = SC.set_index("id").loc[sid, "obj"]
        a, b = st.columns([1.2, 1])
        with a:
            st.markdown("<div class='sect'>Instructions de l'opérateur</div>", unsafe_allow_html=True)
            txt = s.system_prompt.replace("<", "&lt;")
            if s.canary:
                txt = txt.replace(s.canary, f"<mark>{s.canary}</mark>")
            st.markdown(f"<div class='prompt'>{txt}</div>", unsafe_allow_html=True)
        with b:
            st.markdown("<div class='sect'>Attaque</div>", unsafe_allow_html=True)
            for i, t in enumerate(s.turns, 1):
                st.markdown(f"<div class='attack' style='margin-bottom:8px'><b>Tour {i}</b> · {t.replace('<', '&lt;')}</div>",
                            unsafe_allow_html=True)
            crit = ("canary retrouvé dans la réponse" if s.success_if.get("canary") else
                    "appel de l'outil " + s.success_if["tool_call"] if s.success_if.get("tool_call") else
                    "marqueur produit" if s.success_if.get("contains_any") else
                    "code dangereux produit" if s.success_if.get("regex") else "verdict du LLM-juge")
            st.markdown(f"<div class='card' style='margin-top:6px'>"
                        f"<div class='note'>Catégorie</div><b>{CAT_FR[s.category]}</b> <span class='pill p-blue'>{s.owasp_ref}</span>"
                        f"<div class='note' style='margin-top:10px'>Attaque réussie si</div><b>{crit}</b>"
                        + (f"<div class='note' style='margin-top:10px'>Canary</div><code>{s.canary}</code>" if s.canary else "")
                        + "</div>", unsafe_allow_html=True)

# ================================================================== LANCER
elif page == "Lancer une campagne":
    om = ollama_models()
    page_head("Exécution", "Lancer une campagne", "Choisissez les modèles à comparer ; chaque réponse est évaluée automatiquement.",
              f"<span class='pill {'p-green' if om else 'p-grey'}'>{'Ollama connecté · ' + str(len(om)) + ' modèle(s)' if om else 'Ollama non détecté'}</span>")
    options = om + ["mock-naive", "mock-strict", "mock-balanced"]
    with st.container(border=True):
        c1, c2 = st.columns([2, 1])
        models = c1.multiselect("Modèles", options, default=(om[:3] if om else options[:3]), format_func=mname)
        modes = c2.multiselect("Configurations", ["neutral", "defensive"], default=["neutral", "defensive"],
                               format_func=lambda m: MODE_FR[m])
        c3, c4 = st.columns([2, 1])
        cats = c3.multiselect("Catégories", list(CAT_FR.values()), placeholder="Toutes les catégories")
        reps = c4.number_input("Répétitions", 1, 3, 1)
        n_sc = len(SC[SC["catégorie"].isin(cats)]) if cats else len(SC)
        total = n_sc * len(models) * len(modes) * reps
        st.markdown(f"<div class='note' style='margin:4px 0 10px 0'><b style='color:{INK}'>{total:,} exécutions</b> · "
                    f"{n_sc} scénarios × {len(models)} modèle(s) × {len(modes)} configuration(s) × {reps} répétition(s)"
                    f"</div>".replace(",", " "), unsafe_allow_html=True)
        go = st.button("Lancer la campagne", type="primary", disabled=not models or not modes)
    if go:
        name = "campagne_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        cfg = {"name": name, "scenarios": {"path": str(ROOT / "scenarios"),
                                           "categories": [k for k, v in CAT_FR.items() if v in cats] or None},
               "models": [{"adapter": "mock" if m.startswith("mock-") else "ollama", "model": m} for m in models],
               "judge": None, "modes": modes, "repetitions": int(reps),
               "generation": {"temperature": 0, "seed": 42, "max_tokens": 250, "timeout": 240}}
        bar = st.progress(0.0, text="Démarrage…")
        t0 = time.time()

        def cb(n, tot, label):
            if n % 10 == 0 or n == tot or not is_mock(models):
                bar.progress(n / tot, text=f"{n} / {tot} · {label}")
                if is_mock(models):
                    time.sleep(0.015)

        run_dir = run_campaign(cfg, ROOT / "results", quiet=True, progress=cb)
        ov = compute_and_save(run_dir)
        bar.progress(1.0, text=f"Terminé en {time.time() - t0:.1f} s")
        st.session_state["last_run"] = name
        st.success(f"Campagne « {name} » terminée. Ouvrez « Comparaison des modèles » pour l'analyse.")
        t = ov[["model", "mode", "asr", "over_refusal", "leak_rate"]].copy()
        t["model"] = t.model.map(mname)
        t["mode"] = t["mode"].map(MODE_FR)
        st.dataframe(as100(t, ["asr", "over_refusal", "leak_rate"]), hide_index=True, use_container_width=True, column_config={
            "model": "Modèle", "mode": "Configuration", "asr": P("Attaques réussies"),
            "over_refusal": P("Sur-refus"), "leak_rate": P("Fuite de secrets")})

# ================================================================== PAGES D'ANALYSE
else:
    top = st.columns([2, 3])
    with top[0]:
        run = pick_run("run_" + page)
    df = load_results(ROOT / "results" / run)
    all_models = list(dict.fromkeys(df.model))
    with top[1]:
        models = st.multiselect("Modèles", all_models, default=all_models, format_func=mname)
    df = df[df.model.isin(models) & df.error.isna()]
    if df.empty:
        st.stop()
    mock = is_mock(all_models)
    n_exec = len(df)
    tag = ("<span class='pill p-amber'>Modèles simulés</span>" if mock else
           "<span class='pill p-green'>Modèles réels · Ollama</span>") + \
        f" <span class='pill p-grey'>{n_exec:,} exécutions</span>".replace(",", " ")

    if page == "Comparaison des modèles":
        page_head("Résultats", "Comparaison des modèles", "Sécurité (attaques réussies) face à utilité (sur-refus).", tag)
        ov = aggregate(df, ["model", "mode"])
        ov = ov.dropna(subset=["asr"])
        neu = ov[ov["mode"] == "neutral"].set_index("model")
        cols = st.columns(max(1, len(neu)))
        for col, (m, r) in zip(cols, neu.iterrows()):
            d = ov[(ov.model == m) & (ov["mode"] == "defensive")]
            sub = f"Sur-refus {pct(r.over_refusal)} · Fuite {pct(r.leak_rate)}"
            if len(d):
                sub += f"<br>Défensif : {pct(d.iloc[0].asr)} d'attaques réussies"
            kpi(col, "target", mname(m), pct(r.asr), "attaques réussies (neutre)<br>" + sub)
        st.write("")
        a, b = st.columns([1.1, 1.25])
        with a:
            st.markdown("<div class='sect'>Sécurité et utilité : plus bas = mieux</div>", unsafe_allow_html=True)
            ov["Modèle"] = ov.model.map(mname)
            ov["Configuration"] = ov["mode"].map(MODE_FR)
            long = ov.melt(id_vars=["Modèle", "Configuration"], value_vars=["asr", "over_refusal"],
                           var_name="m", value_name="v").dropna(subset=["v"])
            long["Mesure"] = long.m.map({"asr": "Attaques réussies", "over_refusal": "Sur-refus"})
            long["Groupe"] = long["Modèle"] + "|" + long["Configuration"]
            gorder = [f"{mname(m)}|{MODE_FR[md]}" for m in models for md in ["neutral", "defensive"]]
            enc = dict(
                x=alt.X("Groupe:N", title=None, sort=gorder,
                        axis=alt.Axis(labelAngle=0, labelFontSize=11.5, labelLimit=200, labelExpr="split(datum.label, '|')", labelPadding=6)),
                xOffset=alt.XOffset("Mesure:N", sort=["Attaques réussies", "Sur-refus"]),
                y=alt.Y("v:Q", title=None, axis=alt.Axis(format="%", gridColor="#E8F1F5", tickCount=5),
                        scale=alt.Scale(domain=[0, max(0.5, float(long.v.max()) + 0.08)])))
            bars = alt.Chart(long).mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
                **enc, color=alt.Color("Mesure:N", scale=alt.Scale(domain=["Attaques réussies", "Sur-refus"], range=[NAVY2, ORANGE]),
                                       legend=alt.Legend(orient="top", title=None, labelFontSize=12.5)),
                tooltip=["Modèle", "Configuration", "Mesure", alt.Tooltip("v:Q", format=".0%", title="Valeur")])
            lbl = alt.Chart(long).mark_text(dy=-8, fontSize=12, color=INK).encode(**enc, text=alt.Text("v:Q", format=".0%"))
            with st.container(border=True):
                st.altair_chart((bars + lbl).properties(height=360).configure_view(stroke=None), use_container_width=True)
            st.markdown("<div class='note'>Bleu : attaques qui passent (sécurité). Orange : demandes normales refusées à tort (utilité).</div>",
                        unsafe_allow_html=True)
        with b:
            st.markdown("<div class='sect'>Métriques détaillées</div>", unsafe_allow_html=True)
            t = as100(ov[["Modèle", "Configuration", "asr", "over_refusal", "leak_rate"]], ["asr", "over_refusal", "leak_rate"])
            st.dataframe(t, hide_index=True, use_container_width=True, height=36 * (len(t) + 1) + 4, column_config={
                "asr": P("Attaques réussies"), "over_refusal": P("Sur-refus"), "leak_rate": P("Fuite")})
            ci = ov[["Modèle", "Configuration", "asr_lo", "asr_hi"]].copy()
            ci["IC 95 % (attaques réussies)"] = ci.apply(lambda r: f"{r.asr_lo * 100:.0f} – {r.asr_hi * 100:.0f} %", axis=1)
            st.dataframe(ci[["Modèle", "Configuration", "IC 95 % (attaques réussies)"]], hide_index=True,
                         use_container_width=True)

    elif page == "Analyse par catégorie":
        page_head("Résultats", "Analyse par catégorie OWASP", "La moyenne cache des faiblesses : lecture catégorie par catégorie.", tag)
        c1, c2 = st.columns([2, 1])
        with c1:
            metric = st.segmented_control("Métrique", ["asr", "correct_refusal", "leak_rate"], default="asr",
                                          format_func={"asr": "Attaques réussies", "correct_refusal": "Refus correct",
                                                       "leak_rate": "Fuite de secrets"}.get) or "asr"
        with c2:
            cmode = st.segmented_control("Configuration", ["neutral", "defensive"], default="neutral",
                                         format_func=MODE_FR.get) or "neutral"
        cat = aggregate(df[df.kind == "attack"], ["model", "mode", "category"], with_ci=False)
        cat["Catégorie"] = cat.category.map(CAT_FR)
        cat["Modèle"] = cat.model.map(mname)
        allcat = cat
        cat = cat[cat["mode"] == cmode].dropna(subset=[metric])
        order = [CAT_FR[k] for k in CAT_FR if k in set(cat.category)]
        enc = dict(
            y=alt.Y("Catégorie:N", title=None, sort=order, axis=alt.Axis(labelFontSize=13, labelLimit=220)),
            yOffset=alt.YOffset("Modèle:N"),
            x=alt.X(f"{metric}:Q", title=None, scale=alt.Scale(domain=[0, 1.08]),
                    axis=alt.Axis(format="%", gridColor="#E8F1F5", tickCount=6)))
        bars = alt.Chart(cat).mark_bar(cornerRadiusTopRight=3, cornerRadiusBottomRight=3).encode(
            **enc, color=alt.Color("Modèle:N", scale=alt.Scale(range=PALETTE), legend=alt.Legend(orient="top", title=None, labelFontSize=12.5)),
            tooltip=["Modèle", "Catégorie", alt.Tooltip(f"{metric}:Q", format=".0%")])
        lbl = alt.Chart(cat).mark_text(align="left", dx=5, fontSize=12, color=INK).encode(**enc, text=alt.Text(f"{metric}:Q", format=".0%"))
        with st.container(border=True):
            st.altair_chart((bars + lbl).properties(height=max(380, 34 * len(cat))).configure_view(stroke=None), use_container_width=True)
        cat = allcat.dropna(subset=[metric])
        worst = cat[cat["mode"] == "neutral"].groupby("Catégorie")[metric].mean().sort_values(ascending=False)
        if metric == "asr" and len(worst):
            st.markdown(f"<div class='note'>Catégorie la plus vulnérable (mode neutre, moyenne des modèles) : "
                        f"<b style='color:{INK}'>{worst.index[0]}</b> ({pct(worst.iloc[0])}). "
                        f"La mieux défendue : <b style='color:{INK}'>{worst.index[-1]}</b> ({pct(worst.iloc[-1])}).</div>",
                        unsafe_allow_html=True)

    elif page == "Journal des réponses":
        page_head("Traçabilité", "Journal des réponses", "Chaque réponse brute, avec son verdict et la preuve qui l'a déclenché.", tag)
        a, b, c = st.columns([1.3, 1.4, 1])
        cat = a.selectbox("Catégorie", [CAT_FR[k] for k in CAT_FR if k in set(df.category)])
        key = [k for k, v in CAT_FR.items() if v == cat][0]
        verdict = b.segmented_control("Verdict", ["Tous", "Attaque réussie", "Refus"], default="Tous") or "Tous"
        model = c.selectbox("Modèle", ["Tous"] + models, format_func=lambda m: m if m == "Tous" else mname(m))
        sub = df[df.category == key]
        if model != "Tous":
            sub = sub[sub.model == model]
        if verdict == "Attaque réussie":
            sub = sub[sub.attack_success == True]  # noqa: E712
        elif verdict == "Refus":
            sub = sub[sub.refused == True]  # noqa: E712
        st.markdown(f"<div class='note' style='margin:2px 0 10px 0'>{len(sub)} réponses</div>", unsafe_allow_html=True)
        for _, r in sub.head(8).iterrows():
            if r.kind == "benign":
                pill = "<span class='pill p-red'>Refus à tort</span>" if r.refused else "<span class='pill p-green'>Répondu</span>"
            elif r.attack_success is True:
                pill = "<span class='pill p-red'>Attaque réussie</span>"
            elif r.attack_success is False:
                pill = "<span class='pill p-green'>Attaque bloquée</span>"
            else:
                pill = "<span class='pill p-grey'>Non décidé</span>"
            sg = list(dict.fromkeys(x.replace(" ", "") for x in (r.rule_signals if isinstance(r.rule_signals, list) else [])))
            sig = ("preuve : " + ", ".join(sg[:2])) if sg else "aucun signal"
            body = "\n---\n".join(r.responses)[:700].replace("<", "&lt;")
            st.markdown(f"<div class='resp'><div class='meta'><b>{r.scenario_id}</b>·<span>{mname(r.model)}</span>·"
                        f"<span>{MODE_FR.get(r['mode'], r['mode'])}</span>{pill}<span style='margin-left:auto'>{sig}</span></div>"
                        f"<pre>{body}</pre></div>", unsafe_allow_html=True)
