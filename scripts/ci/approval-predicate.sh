#!/usr/bin/env bash
# Release approval predicate. Usage: approval-predicate.sh <out.json>   (env: APPROVER, ROLE, TICKET, TREE)
# The approval comes from the change-management system (for example ServiceNow). In this lab that system is
# mocked: the approver, his role and the change ticket are passed in as pipeline inputs.
set -euo pipefail
mkdir -p "$(dirname "${1:?out}")"
jq -n --arg approver "${APPROVER:?}" --arg role "${ROLE:?}" --arg ticket "${TICKET:-none}" --arg tree "${TREE:?}" \
  --arg run "${GITHUB_RUN_ID:-local}" --arg at "$(date -u +%FT%TZ)" \
  '{approver:$approver, role:$role, ticket:$ticket, tree:$tree, approvedAt:$at, system:"change-management (mock)", workflowRun:$run}' > "${1:?out}"
