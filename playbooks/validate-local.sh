#!/bin/sh
# Start the native play without ambient Ansible config or plugin settings.
set -eu
umask 077
if [ "$#" -ne 0 ]; then
    if [ "$#" -ne 1 ] || [ "$1" != "--ask-become-pass" ] || [ "${SP_OPS_PREFLIGHT-}" != 1 ]; then
        printf '%s\n' 'The only supported launcher option is --ask-become-pass for preflight.' >&2
        exit 2
    fi
    if ! [ -t 0 ] || ! ( : </dev/tty ) 2>/dev/null; then
        printf '%s\n' 'Run interactive preflight from a terminal to enter the sudo password privately.' >&2
        exit 2
    fi
fi
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
checkout=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
scratch=$(mktemp -d)
scratch=$(CDPATH= cd -- "$scratch" && pwd -P)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' HUP INT TERM
cd "$scratch"
env -i "PATH=$PATH" LC_ALL=C.UTF-8 \
    "HOME=${HOME-}" "XDG_CONFIG_HOME=${XDG_CONFIG_HOME-}" \
    "SP_OPS_LOCAL=${SP_OPS_LOCAL-}" "SP_OPS_ENV=${SP_OPS_ENV-}" \
    "SP_OPS_INSTALLATION=${SP_OPS_INSTALLATION-}" "SP_OPS_TARGET=${SP_OPS_TARGET-}" \
    "SP_OPS_CAPABILITIES=${SP_OPS_CAPABILITIES-}" \
    "SP_OPS_VALIDATE_SSH=${SP_OPS_VALIDATE_SSH-}" \
    "SP_OPS_PREFLIGHT=${SP_OPS_PREFLIGHT-}" "SSH_AUTH_SOCK=${SSH_AUTH_SOCK-}" \
    "ANSIBLE_CONFIG=$checkout/playbooks/validation.cfg" "ANSIBLE_HOME=$scratch/ansible" \
    "$checkout/.venv/bin/ansible-playbook" -i localhost, "$checkout/playbooks/validate.yml" "$@"
