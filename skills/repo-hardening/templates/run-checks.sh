#!/usr/bin/env bash
# Runs the PR checks. The pipeline calls this script too.
# Usage: run-checks.sh [all|backend|frontend|secrets] [<base commit>]
#        run-checks.sh [audit|staged|image <name>]
# With a base commit, the secret scan reads only the commits after it, else the full history.
# Known vulnerabilities in production packages fail "audit" (the scheduled scan). In the other
# checks they fail only if dependency files differ from the base commit, and warn otherwise.
# Known malware always fails, also in dev packages: it runs on your machine and in the pipeline.
set -uo pipefail

BACKEND_DIR="<BACKEND_DIR>"
FRONTEND_DIR="<FRONTEND_DIR>"
GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:<VERSION>@sha256:<DIGEST>"
TRIVY_IMAGE="ghcr.io/aquasecurity/trivy:<VERSION>@sha256:<DIGEST>"

root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel) || exit 1
failed=()
base= # the PR pipeline passes the target branch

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
  "$@" && return
  if [[ ${GITHUB_ACTIONS:-} ]]; then echo "::warning::$name: see the log"
  elif [[ ${TF_BUILD:-} ]]; then echo "##vso[task.logissue type=warning]$name: see the log"
  else echo "WARNING: $name"; fi
}

# Lock files count too: an update can change only those. If git cannot compare, this blocks.
check_if_changed() {
  if git -C "$root" diff --quiet "${base:-HEAD}" -- '*package.json' '*pyproject.toml' '*.lock' '*package-lock.json'; then
    warn "$@"
  else
    check "$@"
  fi
}

# uv audit is a preview feature. The pipelines pin uv, so it changes only when you upgrade uv.
audit_python() {
  uv audit --preview-features audit-command --locked "$@"
}

# To keep pip-audit instead, use this body (a pinned dev dependency):
#   local requirements status
#   requirements=$(mktemp)
#   uv export --quiet --locked "$@" --no-emit-project --output-file "$requirements" &&
#     uv run --locked pip-audit --require-hashes --disable-pip -r "$requirements"
#   status=$?
#   rm -f "$requirements"
#   return "$status"

# $1 is check or check_if_changed
audit_backend() {
  cd "$root/$BACKEND_DIR" || exit 1
  "$1" "Python vulnerabilities, production" audit_python --no-default-groups
  warn "Python vulnerabilities, with dev packages" audit_python # default groups, dev included
}

# CWE-506 is embedded malicious code
no_malware() {
  [[ $(bun audit --json) != *CWE-506* ]]
}

audit_frontend() {
  cd "$root/$FRONTEND_DIR" || exit 1
  check "Known malware in packages" no_malware
  "$1" "Frontend vulnerabilities, production" bun audit --production
  warn "Frontend vulnerabilities, with dev packages" bun audit
}

backend() {
  cd "$root/$BACKEND_DIR" || exit 1
  check "Install from uv.lock" uv sync --locked || return # fails if uv.lock is out of date
  check "Package conflicts" uv pip check
  check "Ruff lint" uv run --no-sync ruff check .
  check "Ruff format" uv run --no-sync ruff format --check .
  check "Pyright" uv run --no-sync pyright
  # From the root: bandit passes silently on a missing folder. [tool.bandit] exclude_dirs keeps .venv out.
  check "Bandit" uv run --no-sync bandit --quiet -c pyproject.toml -r .
  check "Python tests" uv run --no-sync pytest
  audit_backend check_if_changed
}

frontend() {
  cd "$root/$FRONTEND_DIR" || exit 1
  check "Install from bun.lock" bun ci || return # fails if bun.lock is out of date
  check "Lint" bun lint
  check "Format" bun fmt --check
  check "Types" bun check
  check "Frontend tests" bun test
  check "Build" bun run build
  audit_frontend check_if_changed
}

# Same path inside the container, so that the index git gives to a commit hook is found.
gitleaks() {
  docker run --rm -v "$root:$root:ro" -w "$root" -e GIT_INDEX_FILE "$GITLEAKS_IMAGE" git --redact --verbose "$@" .
}

scan_secrets() {
  if [[ $(git -C "$root" rev-parse --is-shallow-repository) == true ]]; then
    echo "Shallow clone: fetch the full history, or secrets in older commits are missed." >&2
    return 1
  fi
  if [[ $base ]]; then
    git -C "$root" rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "Unknown commit: $base" >&2; return 1; }
    gitleaks --log-opts="$base..HEAD"
  else
    gitleaks
  fi
}

staged_python() {
  git diff --cached --name-only --relative --diff-filter=ACMR -z -- '*.py' |
    xargs -0 -r uv run --no-sync ruff "$@" --force-exclude
}

# Quick checks for the commit hook.
# shortcut: Ruff reads the file on disk, which differs from the commit if it is only partly staged. The PR check covers that.
staged() {
  check "Secrets in staged changes" gitleaks --pre-commit --staged
  cd "$root/$BACKEND_DIR" || exit 1
  check "Ruff lint" staged_python check
  check "Ruff format" staged_python format --check
  cd "$root/$FRONTEND_DIR" || exit 1
  check "Lint" bun lint --staged
  check "Format" bun fmt --staged # formats the files and stages them again
}

# Scans a saved archive, so that Trivy never gets access to the Docker socket.
scan_image() {
  local dir status
  dir=$(mktemp -d)
  if [[ -f $root/.trivyignore ]]; then cp "$root/.trivyignore" "$dir/"; else : >"$dir/.trivyignore"; fi
  docker save "$1" -o "$dir/image.tar" &&
    docker run --rm -v "$dir:/scan:ro" "$TRIVY_IMAGE" image --input /scan/image.tar \
      --scanners vuln --ignore-unfixed --ignorefile /scan/.trivyignore --exit-code 1
  status=$?
  rm -rf "$dir"
  return "$status"
}

case "${1:-all}" in all | backend | frontend | secrets) base=${2:-} ;; esac

case "${1:-all}" in
  all) check "Secrets" scan_secrets; backend; frontend ;;
  backend) backend ;;
  frontend) frontend ;;
  audit) audit_backend check; audit_frontend check ;;
  secrets) check "Secrets" scan_secrets ;;
  staged) staged ;;
  image) check "Trivy" scan_image "${2:?image name is required}" ;;
  *) echo "Usage: $0 [all|backend|frontend|secrets] [<base commit>] | [audit|staged|image <name>]" >&2; exit 2 ;;
esac

if ((${#failed[@]})); then
  printf '\nFAILED:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
printf '\nAll checks passed.\n'
