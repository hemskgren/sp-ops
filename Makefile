.PHONY: help setup test lint validate

unexport ENV INSTALLATION TARGET CAPABILITIES

help:
	@echo "setup  Sync the local Python environment from uv.lock"
	@echo "test   Check repository safeguards and example files locally"
	@echo "lint   Lint the example inventories and collection manifest"
	@echo "validate  Check external config and one target without connecting"

setup:
	uv sync --locked

test:
	.venv/bin/python -m pytest -q

lint: export PATH := $(CURDIR)/.venv/bin:$(PATH)
lint:
	.venv/bin/yamllint inventories/examples playbooks/validate.yml requirements.yml
	.venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml playbooks/validate.yml

validate: export SP_OPS_ENV := $(value ENV)
validate: export SP_OPS_INSTALLATION := $(value INSTALLATION)
validate: export SP_OPS_TARGET := $(value TARGET)
validate: export SP_OPS_CAPABILITIES := $(value CAPABILITIES)
validate:
	.venv/bin/ansible-playbook -i localhost, playbooks/validate.yml
