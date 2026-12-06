#!/usr/bin/env bash
# Run headless MyIRTeam investigations for the end-to-end validation.
#
# Usage: run_e2e.sh <first_run> <last_run>
# Environment:
#   E2E_WORKTREE    clean checkout to run in (a worktree of main without validation keys)
#   E2E_MCP_CONFIG  MCP config with only the offline servers and evidence roots set to the
#                   triage folder; launch each <server>-mcp/server.py directly (see README)
#   E2E_PROMPT      prompt file (default: szechuan-prompt.txt next to this script)
#   E2E_OUT         output folder for run-N.json
#   E2E_MODEL       model id (default: claude-opus-5-5)
#   CLAUDE_CODE_GIT_BASH_PATH  set when Git is not under Program Files, so the project's
#                   hooks run in Git Bash instead of PowerShell
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${E2E_WORKTREE:?set E2E_WORKTREE}" "${E2E_MCP_CONFIG:?set E2E_MCP_CONFIG}" "${E2E_OUT:?set E2E_OUT}"
PROMPT_FILE="${E2E_PROMPT:-$HERE/szechuan-prompt.txt}"
MODEL="${E2E_MODEL:-claude-opus-5-5}"
mkdir -p "$E2E_OUT"
cd "$E2E_WORKTREE"
for i in $(seq "$1" "$2"); do
  echo "run $i start $(date -u +%FT%TZ)"
  claude -p "$(cat "$PROMPT_FILE")" \
    --mcp-config "$E2E_MCP_CONFIG" --strict-mcp-config \
    --model "$MODEL" \
    --allowedTools "mcp__myirteam-core" "mcp__ir-collect" "mcp__artifact-forensic" \
    --disallowedTools Read Grep Glob Bash PowerShell Edit Write NotebookEdit WebFetch WebSearch Agent \
    --output-format json --no-session-persistence \
    > "$E2E_OUT/run-$i.json" 2> "$E2E_OUT/run-$i.stderr" || echo "run $i exit $?"
  echo "run $i end $(date -u +%FT%TZ)"
done
