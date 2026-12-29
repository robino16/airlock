# Secret scanning and git hooks

## Scanner

The templates use **Gitleaks**: widely used, but only gets security patches now. Alternatives:

- **Betterleaks:** the successor by the same author, started in February 2026
- **TruffleHog:** can test whether a secret still works by contacting the service
- **Trivy:** also finds secrets inside images (`--scanners vuln,secret`)
- **GitHub or Azure DevOps scanning:** nothing to install, but may need a paid plan

**Where to scan:**

- **Full history once, when you add the scanner.** Old secrets still work until they are revoked.
- **Pull request:** only its own commits, and it blocks. Not just the final diff: a secret that was added and removed again stays in the history.
- **Schedule:** the full history, which also catches commits pushed straight to `main`.
- **Commit hook:** staged changes, only if the user wants it. Ask: "Should I add Gitleaks (or another scanner) as a commit hook? It stops a secret before it is committed; the PR pipeline scans again." Hooks can be skipped, so it does not replace the pull request check.
- **Never in the local check script:** that script stays fast and runs no Docker.

**When one is found:** have the user revoke it first. Ask before rewriting history, or before adding a fingerprint to `.gitleaksignore` with a reason.

## Hooks

Keep them fast; tests and audits belong in the pipeline. The [pre-commit](../templates/pre-commit) template runs only the secret scan.

- **No hook tool yet:** copy [pre-commit](../templates/pre-commit) to `.githooks/`, make it executable, and add `git config core.hooksPath .githooks` to the README setup (once per clone). If anyone uses Windows, add `*.sh text eol=lf` and `.githooks/* text eol=lf` to `.gitattributes`.
- **pre-commit or Husky in use:** extend it, because `core.hooksPath` would switch it off. Pin `rev` to a full commit SHA.
