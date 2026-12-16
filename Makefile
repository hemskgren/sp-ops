.PHONY: help setup test lint validate validate-ssh preflight preflight-interactive

unexport ENV INSTALLATION TARGET CAPABILITIES

help:
	@echo "setup  Sync the local Python environment from uv.lock"
	@echo "test   Check repository safeguards and example files locally"
	@echo "lint   Lint the example inventories and collection manifest"
	@echo "validate  Check external config and one target without connecting"
	@echo "validate-ssh  Check the installation's SSH pins and client policy locally"
	@echo "preflight  Inspect one approved prepared host over SSH"
	@echo "preflight-interactive  Inspect one approved host and prompt for its sudo password"

setup:
	uv sync --locked

test:
	.venv/bin/python -m pytest -q

lint: export PATH := $(CURDIR)/.venv/bin:$(PATH)
lint:
	.venv/bin/yamllint inventories/examples playbooks/validate.yml requirements.yml
	.venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml playbooks/validate.yml

validate validate-ssh preflight preflight-interactive: export SP_OPS_ENV := $(value ENV)
validate validate-ssh preflight preflight-interactive: export SP_OPS_INSTALLATION := $(value INSTALLATION)
validate validate-ssh preflight preflight-interactive: export SP_OPS_TARGET := $(value TARGET)
validate validate-ssh preflight preflight-interactive: export SP_OPS_CAPABILITIES := $(value CAPABILITIES)
validate: export SP_OPS_VALIDATE_SSH := 0
validate-ssh preflight preflight-interactive: export SP_OPS_VALIDATE_SSH := 1
validate validate-ssh: export SP_OPS_PREFLIGHT := 0
preflight preflight-interactive: export SP_OPS_PREFLIGHT := 1
validate validate-ssh preflight preflight-interactive:
	/bin/sh playbooks/validate-local.sh $(if $(filter preflight-interactive,$@),--ask-become-pass)
