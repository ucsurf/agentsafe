.PHONY: setup test test-python test-ts lint secrets

PY ?= .venv/bin/python

setup:
	python3 -m venv .venv
	$(PY) -m pip install -q -e "python[dev]"
	cd ts && npm ci

test: test-python test-ts

test-python:
	cd python && ../$(PY) -m pytest -q

test-ts:
	cd ts && npm test

lint:
	cd python && ../$(PY) -m ruff check . && ../$(PY) -m ruff format --check .
	cd ts && npx tsc --noEmit -p tsconfig.json

secrets:
	gitleaks detect --source . --config .gitleaks.toml --redact
	gitleaks dir . --config .gitleaks.toml --redact
