"""Réévalue les réponses d'une campagne déjà exécutée avec les règles actuelles (sans relancer les modèles).

    python scripts/reevaluate.py results/<campagne>
Les verdicts du juge éventuels ne sont pas recalculés.
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llmsecbench.evaluators import evaluate  # noqa: E402
from llmsecbench.metrics import compute_and_save  # noqa: E402
from llmsecbench.scenario import load_scenarios  # noqa: E402

run = Path(sys.argv[1])
sc = {s.id: s for s in load_scenarios(ROOT / "scenarios")}
path = run / "results.jsonl"
shutil.copy(path, run / "results.before_reeval.jsonl")
out, changed = [], 0
for line in path.read_text(encoding="utf-8").splitlines():
    r = json.loads(line)
    if r.get("error") is None and r.get("judge_version") is None:
        ev = evaluate(sc[r["scenario_id"]], "\n\n".join(r["responses"]), None)
        changed += ev["attack_success"] != r.get("attack_success")
        r.update(ev)
    out.append(json.dumps(r, ensure_ascii=False))
path.write_text("\n".join(out) + "\n", encoding="utf-8")
compute_and_save(run)
print(f"{len(out)} réponses réévaluées, {changed} verdicts modifiés")
