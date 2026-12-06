#!/usr/bin/env bash
# Run headless MyIRTeam investigations for the end-to-end validation.
#
# Usage: run_e2e.sh <first_run> <last_run>
# Environment:
#   E2E_WORKTREE    clean checkout to run in: a worktree of main with validation/ deleted
#   E2E_MCP_CONFIG  MCP config with only myirteam-core, ir-collect and artifact-forensic,
#                   evidence roots set to the triage folder, and each server started
#                   directly (core-mcp/server.py, ir-collect-mcp/server.py,
#                   artifact-forensic-mcp/server.py); see validation/README.md
#   E2E_PROMPT      prompt file (default: szechuan-prompt.txt next to this script; it names
#                   the triage ZIP paths, so edit a copy for another location)
#   E2E_OUT         output folder for run-N.json
#   E2E_MODEL       model id (default: claude-opus-5-5)
#   CLAUDE_CODE_GIT_BASH_PATH  set when Git is not under Program Files, so the project's
#                   hooks run in Git Bash instead of PowerShell
# Exits non-zero when any run fails.
set -euo pipefail
[[ $# -eq 2 && $1 =~ ^[0-9]+$ && $2 =~ ^[0-9]+$ && $1 -le $2 ]] || {
  echo "usage: $0 <first_run> <last_run>" >&2
  exit 2
}
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${E2E_WORKTREE:?set E2E_WORKTREE}" "${E2E_MCP_CONFIG:?set E2E_MCP_CONFIG}" "${E2E_OUT:?set E2E_OUT}"
# Resolve every path before changing directory.
mkdir -p "$E2E_OUT"
OUT="$(cd "$E2E_OUT" && pwd)"
CONFIG="$(cd "$(dirname "$E2E_MCP_CONFIG")" && pwd)/$(basename "$E2E_MCP_CONFIG")"
PROMPT_FILE="${E2E_PROMPT:-$HERE/szechuan-prompt.txt}"
PROMPT_FILE="$(cd "$(dirname "$PROMPT_FILE")" && pwd)/$(basename "$PROMPT_FILE")"
MODEL="${E2E_MODEL:-claude-opus-5-5}"
[[ -r "$CONFIG" ]] || { echo "MCP config not readable: $CONFIG" >&2; exit 2; }
PROMPT="$(cat "$PROMPT_FILE")"
[[ -n "${PROMPT//[[:space:]]/}" ]] || { echo "prompt is empty: $PROMPT_FILE" >&2; exit 2; }
cd "$E2E_WORKTREE"
failed=0
for i in $(seq "$1" "$2"); do
  echo "run $i start $(date -u +%FT%TZ)"
  status=0
  claude -p "$PROMPT" \
    --mcp-config "$CONFIG" --strict-mcp-config \
    --model "$MODEL" \
    --allowedTools "mcp__myirteam-core" "mcp__ir-collect" "mcp__artifact-forensic" \
    --disallowedTools mcp__ir-collect__collect_triage_package Read Grep Glob Bash PowerShell \
      Edit MultiEdit Write NotebookEdit WebFetch WebSearch Agent Task \
    --output-format json --no-session-persistence \
    > "$OUT/run-$i.json" 2> "$OUT/run-$i.stderr" || status=$?
  echo "run $i end $(date -u +%FT%TZ) exit $status"
  [[ $status -eq 0 ]] || failed=1
done
exit "$failed"
