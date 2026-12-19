#!/bin/sh
# Start the native play without ambient Ansible config or plugin settings.
set -eu
umask 077
operation=validate
if [ "${1-}" = provision ]; then
    operation=provision
    shift
elif [ "${1-}" = qualify-dns ]; then
    operation=qualify_dns
    shift
fi
for option; do
    case "$option:$operation:${SP_OPS_PREFLIGHT-}" in
        --check:provision:*) ;;
        --ask-become-pass:provision:*|--ask-become-pass:qualify_dns:*|--ask-become-pass:validate:1)
            if ! [ -t 0 ] || ! ( : </dev/tty ) 2>/dev/null; then
                printf '%s\n' 'Run from a terminal to enter the sudo password privately.' >&2
                exit 2
            fi ;;
        *) printf '%s\n' 'Unsupported launcher argument. Use provision --check or an approved interactive prompt.' >&2; exit 2 ;;
    esac
done
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
checkout=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
scratch=$(mktemp -d)
scratch=$(CDPATH= cd -- "$scratch" && pwd -P)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' HUP INT TERM
cd "$scratch"
# Only show the executable and validated arguments, never the environment.
printf 'Ansible command:'
for argument in "$checkout/.venv/bin/ansible-playbook" -i localhost, "$checkout/playbooks/$operation.yml" "$@"; do
    printf " '%s'" "$(printf '%s' "$argument" | sed "s/'/'\\\\''/g")"
done
printf '\n'
env -i "PATH=$PATH" LC_ALL=C.UTF-8 "PYTHONPATH=$checkout" \
    "HOME=${HOME-}" \
    "SP_OPS_LOCAL=${SP_OPS_LOCAL-}" "SP_OPS_ENV=${SP_OPS_ENV-}" \
    "SP_OPS_INSTALLATION=${SP_OPS_INSTALLATION-}" "SP_OPS_TARGET=${SP_OPS_TARGET-}" \
    "SP_OPS_CAPABILITIES=${SP_OPS_CAPABILITIES-}" \
    "SP_OPS_VALIDATE_SSH=${SP_OPS_VALIDATE_SSH-}" \
    "SP_OPS_PREFLIGHT=${SP_OPS_PREFLIGHT-}" "SSH_AUTH_SOCK=${SSH_AUTH_SOCK-}" \
    "SP_OPS_RUN_DIR=$scratch" "SP_OPS_OPERATION=$operation" \
    "SP_OPS_TIME_ACTION=${SP_OPS_TIME_ACTION-}" \
    "SP_OPS_BACKUP_ID=${SP_OPS_BACKUP_ID-}" \
    "ANSIBLE_CONFIG=$checkout/playbooks/validation.cfg" "ANSIBLE_HOME=$scratch/ansible" \
    "$checkout/.venv/bin/ansible-playbook" -i localhost, "$checkout/playbooks/$operation.yml" "$@"
