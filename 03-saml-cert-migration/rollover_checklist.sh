#!/usr/bin/env bash
# Track a dual-key SAML certificate rollover across relying parties (SPs).
# Maintains a simple state file so re-runs show progress, not just a static checklist.
#
# Usage:
#   ./rollover_checklist.sh add sp-name.example.com
#   ./rollover_checklist.sh confirm sp-name.example.com
#   ./rollover_checklist.sh status

set -euo pipefail

STATE_FILE="${STATE_FILE:-./rollover_state.tsv}"
touch "${STATE_FILE}"

ACTION="${1:-status}"
SP="${2:-}"

case "${ACTION}" in
  add)
    [ -z "${SP}" ] && { echo "Usage: $0 add <sp-hostname>"; exit 1; }
    if grep -q "^${SP}	" "${STATE_FILE}"; then
      echo "SP already tracked: ${SP}"
    else
      printf "%s\tpending\n" "${SP}" >> "${STATE_FILE}"
      echo "Added ${SP} — pending SP metadata update to trust the new PQC cert"
    fi
    ;;
  confirm)
    [ -z "${SP}" ] && { echo "Usage: $0 confirm <sp-hostname>"; exit 1; }
    sed -i.bak "s/^${SP}\tpending/${SP}\tconfirmed/" "${STATE_FILE}" && rm -f "${STATE_FILE}.bak"
    echo "Confirmed ${SP} validates PQC-signed assertions"
    ;;
  status)
    TOTAL=$(wc -l < "${STATE_FILE}" | tr -d ' ')
    CONFIRMED=$(grep -c "confirmed$" "${STATE_FILE}" || true)
    echo "SAML PQC cert rollover: ${CONFIRMED}/${TOTAL} SPs confirmed"
    echo
    column -t "${STATE_FILE}" 2>/dev/null || cat "${STATE_FILE}"
    if [ "${TOTAL}" -gt 0 ] && [ "${CONFIRMED}" = "${TOTAL}" ]; then
      echo
      echo "✓ All tracked SPs confirmed. Safe to remove the RSA signing certificate."
    fi
    ;;
  *)
    echo "Unknown action: ${ACTION} (expected add|confirm|status)"
    exit 1
    ;;
esac
