.DEFAULT_GOAL := help
.PHONY: help setup test lint validate validate-ssh preflight preflight-interactive provision qualify-dns

unexport ENV INSTALLATION TARGET CAPABILITIES CHECK ASK_BECOME_PASS VAULT_BECOME TIME_ACTION BACKUP_ID

override selection_example := ENV=lab INSTALLATION=example-a TARGET=node-01
override provision_example := $(selection_example) CAPABILITIES=base CHECK=1
override dns_example := $(selection_example) CAPABILITIES=dns_caching ASK_BECOME_PASS=1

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
	@printf '\n'; printf '%s\n' 'Usage and examples' \
	    '  make validate $(selection_example)' \
	    '  make validate-ssh $(selection_example)' \
	    '  make preflight $(selection_example)' \
	    '  make preflight-interactive $(selection_example)' \
	    '  make provision $(provision_example)' \
	    '  make qualify-dns $(dns_example)' \
	    'TARGET is required. Validation and preflight accept ENV and INSTALLATION defaults from .env.' \
	    'External root: ~/github/sp-ops-local (override SP_OPS_LOCAL in the environment or .env).' \
	    'Provision and qualify-dns require explicit ENV, INSTALLATION, TARGET and CAPABILITIES.' \
	    'Provision: CHECK=0|1, ASK_BECOME_PASS=0|1; TIME_ACTION=stage|activate|verify with time_sync.' \
	    'Unattended backup: VAULT_BECOME=1 with the selected installation Vault and systemd credential.' \
	    'Application operations: git, application_checkout, application_initialize, application_certificates, application_deploy.' \
	    'Backup operations: backup_create, backup_store, backup_restore (require BACKUP_ID=...). ' \
	    'Validation accepts an optional comma-separated CAPABILITIES list.' \
	    'Preflight requires one exact host; validation and SSH readiness accept named groups.'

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
validate validate-ssh preflight preflight-interactive: export SP_OPS_CHECK := $(value CHECK)
validate validate-ssh preflight preflight-interactive: export SP_OPS_ASK_BECOME_PASS := $(value ASK_BECOME_PASS)
validate validate-ssh preflight preflight-interactive: export SP_OPS_TIME_ACTION := $(value TIME_ACTION)
validate validate-ssh preflight preflight-interactive:
	@test -n "$$SP_OPS_TARGET" || { \
	    printf '%s\n' 'TARGET is required.' 'Usage: make $@ [ENV=...] [INSTALLATION=...] TARGET=...' \
	        'Example: make $@ $(selection_example)'; exit 2; \
	}
	@test -z "$$SP_OPS_CHECK$$SP_OPS_ASK_BECOME_PASS$$SP_OPS_TIME_ACTION" || { \
	    printf '%s\n' 'CHECK, ASK_BECOME_PASS and TIME_ACTION are provision options. Use preflight-interactive for a sudo prompt.'; exit 2; \
	}
	@test "$$SP_OPS_PREFLIGHT" != 1 || test -z "$$SP_OPS_CAPABILITIES" || { \
	    printf '%s\n' 'Preflight does not accept CAPABILITIES.'; exit 2; \
	}
	/bin/sh playbooks/validate-local.sh $(if $(filter preflight-interactive,$@),--ask-become-pass)

provision: export SP_OPS_CHECK := $(value CHECK)
provision: export SP_OPS_ASK_BECOME_PASS := $(value ASK_BECOME_PASS)
provision: export SP_OPS_VAULT_BECOME := $(value VAULT_BECOME)
provision: export SP_OPS_TIME_ACTION := $(value TIME_ACTION)
provision: export SP_OPS_BACKUP_ID := $(value BACKUP_ID)
provision:
	@test -n "$$SP_OPS_ENV" && test -n "$$SP_OPS_INSTALLATION" && \
	    test -n "$$SP_OPS_TARGET" && test -n "$$SP_OPS_CAPABILITIES" || { \
	    printf '%s\n' 'Provisioning requires explicit ENV, INSTALLATION, TARGET and CAPABILITIES.' \
	        'Usage: make provision ENV=... INSTALLATION=... TARGET=... CAPABILITIES=...' \
	        'Example: make provision $(provision_example)'; exit 2; \
	}
	@case "$$SP_OPS_CAPABILITIES:$$SP_OPS_BACKUP_ID" in \
	    backup_create:|backup_store:|backup_restore:) \
	        printf '%s\n' 'BACKUP_ID is required for backup operations.' \
	            'Example: make provision $(selection_example) CAPABILITIES=backup_create BACKUP_ID=20260101t020000z CHECK=1'; exit 2 ;; \
	    backup_create:*|backup_store:*|backup_restore:*|*:) ;; \
	    *) printf '%s\n' 'BACKUP_ID is only used for backup operations.'; exit 2 ;; \
	esac
	@case "$$SP_OPS_TIME_ACTION:$$SP_OPS_CAPABILITIES" in \
	    :*|stage:time_sync|activate:time_sync|verify:time_sync) ;; \
	    *) printf '%s\n' 'TIME_ACTION accepts stage, activate or verify with CAPABILITIES=time_sync.' >&2; exit 2 ;; \
	esac
	@case "$$SP_OPS_CHECK:$$SP_OPS_ASK_BECOME_PASS" in \
	    [01]:[01]|[01]:|:[01]|:) ;; \
	    *) printf '%s\n' 'CHECK and ASK_BECOME_PASS accept only 0 or 1.' >&2; exit 2 ;; \
	esac; \
	case "$$SP_OPS_VAULT_BECOME:$$SP_OPS_ASK_BECOME_PASS" in \
	    :*|0:*|1:|1:0) ;; \
	    *) printf '%s\n' 'VAULT_BECOME accepts 0 or 1 and cannot be combined with ASK_BECOME_PASS=1.' >&2; exit 2 ;; \
	esac; \
	set -- provision; \
	if [ "$$SP_OPS_CHECK" = 1 ]; then set -- "$$@" --check; fi; \
	if [ "$$SP_OPS_ASK_BECOME_PASS" = 1 ]; then set -- "$$@" --ask-become-pass; fi; \
	if [ "$$SP_OPS_VAULT_BECOME" = 1 ]; then set -- "$$@" --vault-become; fi; \
	/bin/sh playbooks/validate-local.sh "$$@"

qualify-dns: export SP_OPS_ASK_BECOME_PASS := $(value ASK_BECOME_PASS)
qualify-dns: export SP_OPS_CHECK := $(value CHECK)
qualify-dns: export SP_OPS_TIME_ACTION := $(value TIME_ACTION)
qualify-dns:
	@test -n "$$SP_OPS_ENV" && test -n "$$SP_OPS_INSTALLATION" && \
	    test -n "$$SP_OPS_TARGET" && test -n "$$SP_OPS_CAPABILITIES" && \
	    test -n "$$SP_OPS_ASK_BECOME_PASS" || { \
	    printf '%s\n' 'qualify-dns requires explicit ENV, INSTALLATION, TARGET and CAPABILITIES; requires ASK_BECOME_PASS=1.' \
	        'Usage: make qualify-dns ENV=... INSTALLATION=... TARGET=... CAPABILITIES=dns_caching ASK_BECOME_PASS=1' \
	        'Example: make qualify-dns $(dns_example)' >&2; exit 2; \
	}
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
