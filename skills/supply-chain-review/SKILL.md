---
name: supply-chain-review
description: Airlock security review of a repository - supply chain, secrets, CI/CD and release control, Docker images, and missing unit tests for critical code such as auth, permissions, encryption and privacy. Writes AIRLOCK_REVIEW.md. Use when the user asks for an Airlock, supply chain or pipeline security review, or whether critical code is tested.
---

# Airlock review

Write only `AIRLOCK_REVIEW.md`; fixing is a separate step. Leave out coding style and architecture.

- Recorded Airlock choices are not findings. Keep "Accepted risks" from an earlier report.
- Use the project's own tools, `bun audit`, `uv audit`, and `package_info.py` from `airlock:dependency-security`. Install nothing.
- Every finding needs evidence: `path:line` or command output. Mark what is unconfirmed.
- Never open real env files, and never copy a secret into the report.

## Check

1. **Dependencies:** lock files, pins, release age, expired exemptions, ignores without a reason, trusted install scripts, known vulnerabilities, git or URL sources, private names that could be claimed publicly, unpinned MCP servers and plugins, no update routine
2. **Secrets:** scanner results with history, env files in git or unprotected, `.env.example` incomplete or with real values, secrets in Dockerfiles, pipelines, and logs
3. **CI/CD:** unpinned actions, images, and tools; broad tokens; pull request code running with secrets; stored cloud keys; checks that cannot fail (a warning-only vulnerability audit is fine if a scheduled scan alerts someone); no scheduled scan for an app in production
4. **Releases:** gaps against [release.md](../repo-hardening/references/release.md)
5. **Docker:** unpinned base images, root user, secrets in layers, stale `.trivyignore` entries
6. **Critical code without unit tests:** auth, permissions and tenant separation, encryption and keys, personal data, and anything else serious here, such as payments. Read the tests: they count only if they fail when the protection breaks (wrong user, expired token, missing role, tampered data). Ignore coverage percentages.

List settings you cannot see, such as branch protection and approvals, for the user to confirm.

## Report

```markdown
# Airlock review

<date> · <commit> · <scope>

## Summary

## Findings
### 1. [Critical|High|Medium|Low] <title>
- **Where:**
- **Problem:** <and what could happen>
- **Fix:** <smallest change>

## Critical code
| Component | Code | Tests | Missing cases |
|---|---|---|---|

## Not checked

## Accepted risks
```

Do not invent findings; say when an area is fine. Then give the user the top findings, offer to fix them, and warn against committing the report to a public repository.
