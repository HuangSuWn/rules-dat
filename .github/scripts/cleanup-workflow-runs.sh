#!/usr/bin/env bash
set -Eeuo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
: "${CURRENT_RUN_ID:?CURRENT_RUN_ID is required}"
: "${GH_TOKEN:?GH_TOKEN is required}"

workflow_file="singbox-rules.yml"
workflow_id="$(gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/${workflow_file}" --jq '.id')"
old_run_ids="$(gh api --paginate "repos/${GITHUB_REPOSITORY}/actions/workflows/${workflow_id}/runs?per_page=100" \
  --jq '.workflow_runs[] | select(.status == "completed" and .id != (env.CURRENT_RUN_ID | tonumber)) | .id')"

while IFS= read -r run_id; do
  [ -n "$run_id" ] || continue
  echo "Deleting previous Rules Build & Publish run: $run_id"
  gh api --method DELETE "repos/${GITHUB_REPOSITORY}/actions/runs/$run_id"
done <<< "$old_run_ids"
