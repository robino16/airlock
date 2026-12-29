#!/usr/bin/env bash
# Quick local check before you open a pull request. The PR pipeline is the gate; this is not it.
# Usage: run-checks.sh [all|backend|frontend]
# Runs only tools already installed from the lock files: no Docker, no downloads at run time.
# Formats files in place. Known malware fails; other vulnerabilities only warn.
set -uo pipefail

BACKEND_DIR="<BACKEND_DIR>"
FRONTEND_DIR="<FRONTEND_DIR>"

root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel) || exit 1
failed=()

check() {
  local name=$1
  shift
  printf '\n== %s\n' "$name"
  "$@" || { failed+=("$name"); return 1; }
}

warn() {
  local name=$1
  shift
  printf '\n== %s (does not block)\n' "$name"
  "$@" || echo "WARNING: $name"
}

backend() {
  cd "$root/$BACKEND_DIR" || exit 1
  check "Install from uv.lock" uv sync --locked || return # fails if uv.lock is out of date
  check "Package conflicts" uv pip check
  check "Ruff format" uv run --no-sync ruff format .
  check "Ruff lint" uv run --no-sync ruff check .
  check "Pyright" uv run --no-sync pyright
  check "Python tests" uv run --no-sync pytest
  # uv audit is a preview feature.
  warn "Python vulnerabilities" uv audit --preview-features audit-command --locked
}

# CWE-506 is embedded malicious code
no_malware() {
  [[ $(bun audit --json) != *CWE-506* ]]
}

frontend() {
  cd "$root/$FRONTEND_DIR" || exit 1
  check "Install from bun.lock" bun ci || return # fails if bun.lock is out of date
  check "Format" bun fmt
  check "Lint" bun lint
  check "Types" bun check
  check "Frontend tests" bun test
  check "Build" bun run build
  check "Known malware in packages" no_malware
  warn "Frontend vulnerabilities" bun audit
}

case "${1:-all}" in
  all) backend; frontend ;;
  backend) backend ;;
  frontend) frontend ;;
  *) echo "Usage: $0 [all|backend|frontend]" >&2; exit 2 ;;
esac

if ((${#failed[@]})); then
  printf '\nFAILED:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
printf '\nAll checks passed.\n'
