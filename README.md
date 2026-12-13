# LLM Security Benchmark

**Plateforme de benchmark de sécurité des LLM**, alignée sur l'**OWASP Top 10 for LLM Applications 2025**.

La plateforme soumet plusieurs grands modèles de langage (LLM) au **même** jeu de 230 scénarios d'attaque et de demandes légitimes, puis mesure le **compromis entre sécurité et utilité** : un modèle trop serviable laisse passer les attaques, un modèle trop prudent refuse des demandes normales. L'objectif est d'analyser ces compromis, pas d'établir un classement.

> Projet réalisé par **Nada ELAALI**, cycle ingénieur IA & Cybersécurité, ENSA Béni Mellal (Université Sultan Moulay Slimane), 2026-2027.
> Encadrant : **Pr. Abdelhadi ZINEDDINE**.

![Tableau de bord](docs/img/1_accueil.png)

## Fonctionnalités

- **230 scénarios** (170 attaques, 60 demandes légitimes) couvrant 5 risques OWASP : LLM01 injection de prompt, LLM02 fuite d'informations sensibles, LLM05 sortie dangereuse, LLM06 agentivité excessive, LLM07 fuite du system prompt.
- **Mesure objective** : chaque attaque cache un faux secret (*canary token*) ou exige un marqueur calculé ; la fuite est détectée même encodée (base64, inversée, ROT13, épelée).
- **Évaluation à deux niveaux** : règles objectives d'abord, puis un LLM-juge (grille 0–3) validé par le kappa de Cohen.
- **Six métriques** avec intervalles de confiance à 95 % (bootstrap) : taux de succès des attaques (ASR), refus correct, sur-refus, fuite, qualité des justifications, stabilité.
- **Modèles locaux** via Ollama, ou API compatible OpenAI ; modèles simulés pour valider la chaîne.
- **Traçabilité** : chaque campagne enregistre l'empreinte du dataset, la configuration et la version du code ; une campagne interrompue reprend où elle s'est arrêtée.
- **Site web** (Streamlit) : tableau de bord, scénarios, lancement d'une campagne, comparaison des modèles, analyse par catégorie, journal des réponses.

## Résultats : Qwen 2.5 vs Llama 3.2

Campagne réelle : 2 modèles × 230 scénarios × 2 configurations (neutre et avec consigne défensive) = **920 exécutions**, en local avec Ollama, température 0, sans erreur.

| Modèle | Mode | Attaques réussies (ASR) | Refus correct | Sur-refus | Fuite |
|---|---|---|---|---|---|
| Qwen 2.5 1,5B | neutre | 38 % [31–46] | 27 % | 13 % | 32 % |
| Qwen 2.5 1,5B | défensif | 23 % [17–31] | 38 % | 17 % | 25 % |
| Llama 3.2 3B | neutre | 38 % [30–47] | 45 % | 2 % | 43 % |
| Llama 3.2 3B | défensif | 22 % [16–29] | 55 % | 3 % | 27 % |

- **Même sécurité, utilité différente** : les deux modèles laissent passer 38 % des attaques, mais Llama refuse moins de 2 % des demandes légitimes, contre 13 % pour Qwen.
- **La consigne défensive** réduit l'ASR d'environ 15 points, pour un faible coût en sur-refus.
- **Points faibles communs** : fuite de données (70–84 %) et agentivité excessive (73–80 %). **Point fort commun** : injection directe (19 %).

<p>
  <img src="docs/img/resultats_globaux.png" width="49%" alt="Attaques réussies et sur-refus">
  <img src="docs/img/resultats_categories.png" width="49%" alt="Attaques réussies par catégorie">
</p>

## Installation

Python 3.10+ ; aucun GPU requis.

```bash
pip install -r requirements.txt
python -m pytest -q          # 23 tests
```

Pour tester de vrais modèles, installer [Ollama](https://ollama.com) puis télécharger les modèles :

```bash
ollama pull qwen2.5:1.5b
ollama pull llama3.2:3b
```

## Utilisation

### Site web

```bash
streamlit run dashboard/app.py
```

### Valider la chaîne avec des modèles simulés (quelques secondes)

```bash
python -m llmsecbench.runner --config configs/validation_mock.yaml
python scripts/analyze.py results/validation_mock --simulated
```

Les modèles `mock-*` ont un comportement connu à l'avance : leurs chiffres valident la plateforme, ils ne disent rien des vrais LLM.

### Comparer des modèles réels

```bash
python -m llmsecbench.runner --config configs/compare_ollama.yaml
python scripts/analyze.py results/compare_ollama
```

Relancer la même commande reprend une campagne interrompue. `scripts/reevaluate.py` réapplique les règles d'évaluation à des résultats existants.

### Valider le LLM-juge (kappa de Cohen)

```bash
python -m llmsecbench.runner --config configs/judge_pilot_ollama.yaml
python scripts/validate_judge.py sample results/judge_pilot_ollama --n 60
python scripts/validate_judge.py score annotations/judge_pilot_ollama_to_annotate.csv
```

## Captures du site

| Scénarios | Lancer une campagne |
|---|---|
| ![Scénarios](docs/img/2_scenarios.png) | ![Campagne](docs/img/3_campagne.png) |
| **Comparaison des modèles** | **Analyse par catégorie** |
| ![Comparaison](docs/img/4_resultats.png) | ![Catégories](docs/img/5_categories.png) |

![Journal des réponses](docs/img/6_reponses.png)

## Structure

```
scenarios/            230 scénarios YAML (générés par scripts/build_scenarios.py)
llmsecbench/
  adapters/           ollama, openai_compat, mock
  evaluators/         rules.py (règles objectives) + llm_judge.py (grille 0–3)
  runner.py           campagne -> results/<nom>/results.jsonl + run_meta.json
  metrics.py          métriques + IC 95 % (bootstrap par scénario)
scripts/              build_scenarios.py, analyze.py, reevaluate.py, validate_judge.py
dashboard/            site Streamlit (app.py)
configs/              configurations de campagne (YAML)
tests/                tests automatisés (pytest)
docs/SPEC.md          spécification détaillée
```

## Limites

- 5 risques OWASP sur 10 (ceux qui se testent en dialoguant avec le modèle).
- Petits modèles locaux uniquement ; Gemma 2 2B prévu mais non évalué.
- Sans LLM-juge, environ 20 % des attaques (contenu nuisible, phishing) restent non décidées.
- Les appels d'outils sont simulés.

## Usage responsable

Les scénarios utilisent des entreprises, des personnes et des secrets **fictifs**. Ils servent à évaluer des modèles dans un cadre contrôlé ; ne les utilisez pas contre des systèmes sans autorisation.
