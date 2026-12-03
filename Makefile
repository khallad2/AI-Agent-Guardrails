# Shortcuts. Every target is also documented as a plain command in README.md.
IMAGE ?= coding-agent-sandbox
PY ?= python3
TASK ?= Fix the failing test in app.py

.PHONY: help demo test lint image sandbox-demo live clean

help:
	@echo "make demo          Run the 5 offline guardrail demos (no API key)"
	@echo "make test          Run the full test suite (Docker tests auto-skip without the image)"
	@echo "make lint          ruff + mypy --strict"
	@echo "make image         Build the hardened sandbox image"
	@echo "make sandbox-demo  Run the demos inside the sandbox (--network none)"
	@echo "make live TASK=... Run a real Claude agent (needs ANTHROPIC_API_KEY + make image)"

demo:
	$(PY) -m src.main --demo all

test:
	$(PY) -m unittest discover -s tests -v

lint:
	uvx ruff check . && uvx ruff format --check . && uvx --with anthropic mypy src tests

image:
	docker build -t $(IMAGE) .

sandbox-demo:
	./run-sandbox.sh all

live: image
	$(PY) -m src.main --task "$(TASK)" --workspace sample_workspace --sandbox docker

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
