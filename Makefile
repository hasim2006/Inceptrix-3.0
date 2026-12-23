.PHONY: install test lint run monitor benchmark ebpf reset-demo clean

PYTHON ?= python

install:
	$(PYTHON) -m pip install --no-build-isolation --no-deps -e .

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m flake8 src tests --max-line-length=100 --ignore=E203,W503

run:
	$(PYTHON) -m airlock serve --host 127.0.0.1 --port 8080

monitor:
	$(PYTHON) -m airlock monitor --url http://127.0.0.1:8080

benchmark:
	$(PYTHON) -m airlock benchmark --iterations 500

ebpf:
	$(MAKE) -C isolation/ebpf

reset-demo:
	$(PYTHON) scripts/reset_demo_state.py

clean:
	rm -rf .pytest_cache logs/*.jsonl isolation/ebpf/*.o
