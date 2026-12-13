PY ?= python
.PHONY: test scenarios smoke validate quick pilot campaign figures dashboard clean
test:      ; $(PY) -m pytest -q
scenarios: ; $(PY) scripts/build_scenarios.py
smoke:     ; $(PY) -m llmsecbench.runner --config configs/smoke.yaml
validate:  ; $(PY) -m llmsecbench.runner --config configs/validation_mock.yaml && $(PY) scripts/analyze.py results/validation_mock --simulated
quick:     ; $(PY) -m llmsecbench.runner --config configs/quick_ollama.yaml && $(PY) scripts/analyze.py results/quick_ollama
pilot:     ; $(PY) -m llmsecbench.runner --config configs/judge_pilot_ollama.yaml
campaign:  ; $(PY) -m llmsecbench.runner --config configs/campaign_ollama.yaml && $(PY) scripts/analyze.py results/campaign_ollama
dashboard: ; streamlit run dashboard/app.py
clean:     ; rm -rf results/*/ reports/*/ .pytest_cache
