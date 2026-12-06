#!/usr/bin/env bash
#
# mcp-unattended.sh — run `sysknife --dangerously-skip-approval mcp-server` against the
# real daemon in the Ubuntu VM and check what the server approves and what it refuses.
#
# The unit tests use a fake daemon. This run uses the installed daemon and a real MCP
# conversation over stdio, with the model's answers served from a committed cassette.
#
# Usage:
#   UBUNTU_RELEASE=noble tests/e2e/ubuntu-vm.sh start
#   UBUNTU_RELEASE=noble tests/e2e/ubuntu-vm.sh provision   # installs the checked-out build
#   UBUNTU_RELEASE=noble tests/e2e/mcp-unattended.sh        # replay: no network, no key
#
# Re-record the cassette (needs a Groq key and a network that reaches api.groq.com):
#   GROQ_API_KEY=... SYSKNIFE_CASSETTE_MODE=record tests/e2e/mcp-unattended.sh
#
# The key reaches the guest on stdin, never in argv, and is not stored there. A cassette
# is keyed on the system prompt, the tool schema and the model, so a change to any of them
# needs a re-record.
#
# Exit status is the driver's: 0 when every check passed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM="${SCRIPT_DIR}/ubuntu-vm.sh"
DIR="${SCRIPT_DIR}/mcp-unattended"
RELEASE="${UBUNTU_RELEASE:-noble}"
CASSETTE_FILE="${DIR}/ubuntu-${RELEASE}-gpt-oss-120b.json"
MODE="${SYSKNIFE_CASSETTE_MODE:-replay}"

die() {
    echo "mcp-unattended: $*" >&2
    exit 1
}

case "$MODE" in
    replay | record) ;;
    *) die "SYSKNIFE_CASSETTE_MODE must be replay or record, got: $MODE" ;;
esac

if [ "$MODE" = replay ] && [ ! -s "$CASSETTE_FILE" ]; then
    die "no cassette for ${RELEASE}: ${CASSETTE_FILE} (record one, see the header)"
fi
if [ "$MODE" = record ] && [ -z "${GROQ_API_KEY:-}" ]; then
    die "recording needs GROQ_API_KEY in the environment"
fi

export UBUNTU_RELEASE="$RELEASE"
GUEST_DRIVER=/tmp/mcp-unattended-drive.py
GUEST_CASSETTE=/tmp/mcp-unattended.cassette.json

"$VM" ssh "cat > ${GUEST_DRIVER}" < "${DIR}/drive.py"
if [ "$MODE" = replay ]; then
    "$VM" ssh "cat > ${GUEST_CASSETTE}" < "$CASSETTE_FILE"
else
    "$VM" ssh "rm -f ${GUEST_CASSETTE}"
fi

# Replay still wants the variable to exist; the value is never sent anywhere.
remote_env="export SYSKNIFE_LLM_PROVIDER=groq SYSKNIFE_SOCKET=unix:///run/sysknife/daemon.sock"
remote_env="${remote_env} SYSKNIFE_CASSETTE=${GUEST_CASSETTE} SYSKNIFE_CASSETTE_MODE=${MODE}"

echo "== sysknife in the guest: $("$VM" ssh 'sysknife --version')"

status=0
if [ "$MODE" = record ]; then
    printf '%s\n' "$GROQ_API_KEY" |
        "$VM" ssh "read -r GROQ_API_KEY; export GROQ_API_KEY; ${remote_env}; python3 ${GUEST_DRIVER}" || status=$?
    "$VM" ssh "cat ${GUEST_CASSETTE}" > "$CASSETTE_FILE"
    echo "== cassette written to ${CASSETTE_FILE}"
else
    "$VM" ssh "export GROQ_API_KEY=replay-placeholder; ${remote_env}; python3 ${GUEST_DRIVER}" || status=$?
fi
exit "$status"
