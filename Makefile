.PHONY: help setup test lint validate validate-ssh preflight preflight-interactive provision qualify-dns

unexport ENV INSTALLATION TARGET CAPABILITIES CHECK ASK_BECOME_PASS TIME_ACTION

help:
	@echo "setup  Sync the local Python environment from uv.lock"
	@echo "test   Check repository safeguards and example files locally"
	@echo "lint   Lint the example inventories and collection manifest"
	@echo "validate  Check external config and one target without connecting"
	@echo "validate-ssh  Check the installation's SSH pins and client policy locally"
	@echo "preflight  Inspect one approved prepared host over SSH"
	@echo "preflight-interactive  Inspect one approved host and prompt for its sudo password"
	@echo "provision  Apply one approved capability to one host (CHECK=1 previews; ASK_BECOME_PASS=1 prompts)"
	@echo "qualify-dns  Run isolated systemd-resolved DNS qualification with interactive sudo"

setup:
	uv sync --locked

test:
	.venv/bin/python -m pytest -q

lint: export PATH := $(CURDIR)/.venv/bin:$(PATH)
lint:
	.venv/bin/yamllint inventories/examples playbooks/*.yml playbooks/roles requirements.yml
	.venv/bin/ansible-lint --offline requirements.yml inventories/examples/*/*.yml inventories/examples/*/*/*.yml playbooks/*.yml playbooks/roles

validate validate-ssh preflight preflight-interactive provision qualify-dns: export SP_OPS_ENV := $(value ENV)
validate validate-ssh preflight preflight-interactive provision qualify-dns: export SP_OPS_INSTALLATION := $(value INSTALLATION)
validate validate-ssh preflight preflight-interactive provision qualify-dns: export SP_OPS_TARGET := $(value TARGET)
validate validate-ssh preflight preflight-interactive provision qualify-dns: export SP_OPS_CAPABILITIES := $(value CAPABILITIES)
validate: export SP_OPS_VALIDATE_SSH := 0
validate-ssh preflight preflight-interactive: export SP_OPS_VALIDATE_SSH := 1
validate validate-ssh: export SP_OPS_PREFLIGHT := 0
preflight preflight-interactive: export SP_OPS_PREFLIGHT := 1
validate validate-ssh preflight preflight-interactive:
	/bin/sh playbooks/validate-local.sh $(if $(filter preflight-interactive,$@),--ask-become-pass)

provision: export SP_OPS_CHECK := $(value CHECK)
provision: export SP_OPS_ASK_BECOME_PASS := $(value ASK_BECOME_PASS)
provision: export SP_OPS_TIME_ACTION := $(value TIME_ACTION)
provision:
	case "$$SP_OPS_CHECK:$$SP_OPS_ASK_BECOME_PASS" in \
	    [01]:[01]|[01]:|:[01]|:) ;; \
	    *) printf '%s\n' 'CHECK and ASK_BECOME_PASS accept only 0 or 1.' >&2; exit 2 ;; \
	esac; \
	set -- provision; \
	if [ "$$SP_OPS_CHECK" = 1 ]; then set -- "$$@" --check; fi; \
	if [ "$$SP_OPS_ASK_BECOME_PASS" = 1 ]; then set -- "$$@" --ask-become-pass; fi; \
	/bin/sh playbooks/validate-local.sh "$$@"

qualify-dns: export SP_OPS_ASK_BECOME_PASS := $(value ASK_BECOME_PASS)
qualify-dns: export SP_OPS_CHECK := $(value CHECK)
qualify-dns: export SP_OPS_TIME_ACTION := $(value TIME_ACTION)
qualify-dns:
	test "$$SP_OPS_ASK_BECOME_PASS" = 1 || { \
	    printf '%s\n' 'qualify-dns requires ASK_BECOME_PASS=1 from a terminal.' >&2; exit 2; \
	}; \
	test "$$SP_OPS_CAPABILITIES" = dns_caching || { \
	    printf '%s\n' 'qualify-dns requires CAPABILITIES=dns_caching.' >&2; exit 2; \
	}; \
	test -z "$$SP_OPS_CHECK" || { \
	    printf '%s\n' 'qualify-dns does not support CHECK or check mode.' >&2; exit 2; \
	}; \
	test -z "$$SP_OPS_TIME_ACTION" || { \
	    printf '%s\n' 'qualify-dns does not support TIME_ACTION.' >&2; exit 2; \
	}; \
	set -- qualify-dns; \
	if [ "$$SP_OPS_ASK_BECOME_PASS" = 1 ]; then set -- "$$@" --ask-become-pass; fi; \
	/bin/sh playbooks/validate-local.sh "$$@"
