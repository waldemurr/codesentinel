.PHONY: install test bench bench-tools bench-deps baseline tools demo
install:        ; pip install -e '.[dev]'
test:           ; pytest -q
bench:          ## offline suites (B3-B6, B11, B14) with the builtin scanner + gates
	python bench/run_bench.py planted --scanner builtin && python bench/run_bench.py canary --scanner builtin && python bench/run_bench.py injection --scanner builtin && python bench/run_bench.py hostile && python bench/run_bench.py latency --scanner builtin && python bench/check_gates.py
bench-tools:    ## same suites with a real scanner: make bench-tools SCANNER=betterleaks
	for s in planted canary injection; do python bench/run_bench.py $$s --scanner $(SCANNER); done; python bench/check_gates.py
bench-deps:     ## B8: needs osv-scanner on PATH
	python bench/run_bench.py deps && python bench/check_gates.py
baseline:       ## copy current results to baselines; commit with a Baseline-Signed-By trailer
	cp bench/results/*.json bench/baselines/ && echo "now commit with: Baseline-Signed-By: <you>"
tools:          ; python scripts/fetch_tools.py
demo:           ; python bench/gen_planted.py /tmp/planted && sentinel scan /tmp/planted --scanner builtin --out /tmp/sentinel-out; echo open /tmp/sentinel-out/report.html
