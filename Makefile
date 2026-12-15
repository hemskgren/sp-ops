.PHONY: help setup test lint

help:
	@echo "setup  Sync the local Python environment from uv.lock"
	@echo "test   Check repository safeguards and example files locally"
	@echo "lint   Lint the example inventories and collection manifest"

setup:
	uv sync --locked

test:
	.venv/bin/python -m pytest -q

lint: export PATH := $(CURDIR)/.venv/bin:$(PATH)
lint:
	.venv/bin/yamllint inventories/examples requirements.yml
	.venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml
