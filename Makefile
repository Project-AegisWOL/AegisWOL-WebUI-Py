.PHONY: setup dev test lint typecheck check version version-check

PYTHON := .venv/bin/python
PYTEST := $(PYTHON) -m pytest
RUFF := $(PYTHON) -m ruff
MYPY := $(PYTHON) -m mypy

setup:
	python3 -m venv .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -e ".[dev]"

dev:
	$(PYTHON) -m aegiswol_webui serve

test:
	$(PYTEST)

lint:
	$(RUFF) check src tests
	$(RUFF) format --check src tests

typecheck:
	$(MYPY) src

check: lint typecheck test

# Usage: make version V=0.2.0
version:
	@sh scripts/bump-version.sh $(V)

version-check:
	@$(PYTHON) scripts/check-version.py
