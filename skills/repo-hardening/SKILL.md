---
name: repo-hardening
description: Airlock setup. Puts the safety base and rules in a repository, picks the next recommendation as the project grows, and adds one part at a time when the user wants it - outbound request wrappers with a host allow-list and request log, security headers, rate limiting, npm to Bun or pnpm and pip to uv migration, PR pipelines (GitHub Actions or Azure DevOps), check scripts, vulnerability and secret scanning, git hooks, .env protection, pinned Docker images and controlled releases. Use when the user asks to set up, secure or harden a repository, to migrate to Bun, pnpm or uv, or to create or change a PR pipeline, Dockerfile or deployment.
---

# Set up Airlock in a repository

Setup puts the safety base in place and nothing else. Tools, pipelines, and migrations are recommendations: the user picks them one at a time, now or later. Extend existing files rather than adding new ones.

**Existing code:** follow its patterns and make the smallest change that adds the safety. Extend an existing pipeline, script, or hook step by step; never rewrite it or reshape it to match a template.

**Templates and code in the guides are references:** examples and defaults for a project that has nothing yet. They show what a check must do, not how to structure, name, or format it. In existing code, write it the project's way and take only the steps that are needed.

If the user asked for one part, such as a PR pipeline or deployment, go straight to "Add a part".

## 1. Inspect (change nothing)

- Languages, manifests, lock files, frontend and backend folders, runtimes, Azure Function Apps (`host.json`), managed platforms such as Fabric, Databricks, or Synapse (notebooks, a wheel built for Spark)
- Team standards: linter, formatter, `.editorconfig`, `.vscode/`, line endings, architecture, ADRs (`adr/`, `docs/adr/`, `docs/decisions/`)
- Editors in use (`.vscode/`, `.zed/`, `.idea/`, `*.sln`)
- Solo or team; Windows, Linux, or macOS
- Git host, pipelines, Dockerfiles, hooks, scripts, how releases reach production
- Tests, and whether critical code has any (auth, permissions, encryption, personal data)
- Outbound requests: a wrapper or client, a host allow-list, https checks, request logging, or direct `requests`/`fetch` calls; rate limiting on endpoints others can reach
- Security headers, and what responses reveal: `Server` and `X-Powered-By` headers, debug mode, public API docs
- MCP servers and plugins in the project (`.mcp.json`, `.claude/settings.json`), and whether they are pinned
- Env files by name only, and whether git tracks any
- Recorded Airlock choices, installed `uv`/`bun`/`cargo` versions, uncommitted changes (ask before going on)

Summarise your conclusions so the user can correct them.

**Empty folder** (no files, or not a git repository yet): skip the summary and questions 2 and 3. Ask only question 1, then create `AGENTS.md` with the instructions from step 4 and the size, leaving out the lines that have nothing to record yet, and `.copilotignore` ([env-files.md](references/env-files.md)). Do not run `git init` unless asked. Add the release age and pins with the first manifest.

## 2. Safety base

- Release age of 7 days and exact pins, for the package managers in use (`airlock:dependency-security` skill). For Bun, also `"trustedDependencies": []`, so that no install scripts run without approval
- Lock files committed
- `.env` protection ([env-files.md](references/env-files.md)), including `.copilotignore` unless the user declines it
- The instructions from step 4

Do not add tools, scripts, or pipelines here, and do not migrate anything.

## 3. Ask

One round of `AskUserQuestion`, in plain words:

1. **"This looks like a <side project | production app | enterprise app>. Is that right?"** It decides what to recommend later, not what to install now. In an enterprise app, every new package needs approval.
2. **"Can I add the safety base?"** List the files it changes and what could break, such as a lock file that has to be resolved again.
3. **"Do you want to start on one of these?"** The two or three recommendations that matter most for this project now, each with its reason, and "Not now" as an option.

Apply the base after the yes. Then do what was picked in question 3, one part at a time, as in "Add a part".

## 4. Record the choices

In `AGENTS.md`, which every agent reads (Claude Code, Copilot, opencode). Create it if there is none; never create a `CLAUDE.md`. Use `CLAUDE.md` only when it exists and does not import `@AGENTS.md`, because Claude Code then skips `AGENTS.md`:

```markdown
## Airlock

- Don't reinvent the wheel, and don't add a package for a few lines: use the standard library when it does the job, write short, clear code yourself; use an official SDK or well-known package when your own version would mean rebuilding it. Never write your own crypto or auth. Packages over 7 days old, with at least 1 million downloads a week and a first release over a year ago, may be added; look these up first. Ask about all others. <Enterprise: "Ask about every new package." instead>
- Minimum release age: 7 days. Pin exact versions. Never delete or regenerate a lock file without asking.
- Never read `.env` files; keep `.env.example` complete.
- Follow the project's existing patterns. Airlock changes stay small; anything beyond packages and outbound requests is a recommendation, asked about first.
- Send HTTP requests only through <wrapper>, which checks the host and https and logs each request. <none yet: "Add one with the first request.">
- Recommend the next Airlock check when its moment comes, one at a time, and ask before adding it. For a PR pipeline, Dockerfile, or deployment, use the `airlock:repo-hardening` skill.

Size: production app
Standards: <linter, formatter, architecture, operating systems, editors>
In place: safety base, ruff
Outbound: app/outbound.py (ALLOWED_HOSTS from env)
Declined: move to Bun (<date>, <reason>)
```

Write the size as `Size: side project`, `Size: production app`, or `Size: enterprise`; the guard reads that line.

End with a short summary: what changed, what to do by hand, and what comes later. Setup stays inside the repository, so do not offer to change the user's global instructions.

**Only if the user asks for these rules in all their projects,** show this text and merge it into `~/.claude/CLAUDE.md` (`$CLAUDE_CONFIG_DIR` if set), without project choices such as the enterprise rule:

```markdown
## Airlock

- Never add a package version released less than 7 days ago.
- Look up release date and downloads before adding a package. Ask me first if it has under 1 million downloads a week, was first released less than a year ago, is from an unknown publisher, or the facts are missing.
- Don't reinvent the wheel, and don't add a package for a few lines. Prefer the standard library, then official packages (Google, Microsoft, Anthropic) and popular ones. Verify the publisher; a familiar name proves nothing.
```

# Add a part

For one recommendation or request at a time, now or months later. If the safety base is missing, offer it first.

1. Read only the guide for this part, and only ask what it leaves open:
   - [recommendations.md](references/recommendations.md): which part to offer next, as the project grows
   - Languages, linters, audits, type checks, and migrations: [javascript.md](references/javascript.md), [python.md](references/python.md), [rust.md](references/rust.md), [azure-functions.md](references/azure-functions.md), [managed-platforms.md](references/managed-platforms.md) (Fabric, Databricks, Spark: preinstalled packages, validating a wheel)
   - [editors.md](references/editors.md), [secrets-and-hooks.md](references/secrets-and-hooks.md), [docker.md](references/docker.md), [updates.md](references/updates.md) (scans, updates, registry proxy or malware firewall, package inventory), [release.md](references/release.md) (environments, approvals, agent sandbox)
   - [outbound-requests.md](references/outbound-requests.md) (host allow-list, https, request log), [rate-limiting.md](references/rate-limiting.md), [error-handling.md](references/error-handling.md), [security-headers.md](references/security-headers.md) (headers, and hiding server and runtime details), [encryption.md](references/encryption.md) (envelope encryption of user data)
2. Show the plan: files, packages with version and publish date, and what could break. Wait for a yes. Commit only if asked.
3. Run the existing tests before and after, to tell old failures from new ones. List findings in existing code and ask what to fix; do not hide or mass-fix them.
4. Update the README commands and the recorded choices, and add an ADR if the project keeps them. Report what was not run and what the user must do by hand.

**Migrations** are always their own part. Offer "Migrate now", "Write a plan only" (`MIGRATION_PLAN.md`, no other change), or "Keep". Recommend one, with the reason: "Migrate now" for a small project with few packages and no pipelines, Dockerfiles, or hosts tied to the old tool, such as pip to uv in a few scripts; "Write a plan only" or "Keep" when much depends on the old tool.

## Scripts and pipelines

Templates: [run-checks.sh](templates/run-checks.sh), [RunChecks.ps1](templates/RunChecks.ps1), [github-pr.yml](templates/github-pr.yml), [azure-pr.yml](templates/azure-pr.yml), [github-scheduled-vuln-scan.yml](templates/github-scheduled-vuln-scan.yml), [azure-scheduled-vuln-scan.yml](templates/azure-scheduled-vuln-scan.yml), [RunTrivyScan.ps1](templates/RunTrivyScan.ps1). When and where to scan: [updates.md](references/updates.md).

Two different jobs:

- **The PR pipeline is the gate.** It decides what reaches `main`: secret scan of the pull request's commits, install from the lock file, lint, format check, types, security linter, tests, build, and the audits. It runs its own steps and never calls the local check script.
- **The check script is a quick local check** before a pull request: install from the lock file, format, lint, types, unit tests, build, audit. Keep it small and fast. Only tools already installed from the lock files; nothing that downloads at run time, and no Docker. Secret scans, image scans, and other slow checks stay in the pipeline. It does not have to run every pipeline step.
- **Secret scan as a commit hook:** ask, as its own question; never add it to the check script ([secrets-and-hooks.md](references/secrets-and-hooks.md)).

Then:

- Include only checks the project has. Recommend a missing one separately, and add it when accepted: to the pipeline, and to the script only if it is fast.
- Bash or PowerShell by operating system, both for a mixed team.
- Use the existing scripts folder. If there is none, ask: `scripts/` · Repository root · No local script.

**Protect `main`:** the pipeline only blocks a merge when the host requires it. Recommend this with the PR pipeline, for production and enterprise apps above all. It is a host setting, not a file, so give the user the steps, or ask before setting it through the host's API:

- Require a pull request to merge, with the PR pipeline's jobs as required checks
- Block force pushes and deleting the branch, with no bypass for admins
- At least one approval when there is a second contributor. Not for one person, who cannot approve their own pull request
- GitHub: branch protection or rulesets work on public repositories with the Free plan; private repositories need Pro, Team, or Enterprise. Without them, say that the checks are advice only. Azure Repos: Branch policies, on every plan

Look up every `<PLACEHOLDER>`, never from memory: newest stable release past the minimum age.

- Action SHA: `git ls-remote https://github.com/<owner>/<repo> 'refs/tags/<tag>*'`, preferring the `^{}` line
- Image digest: `docker buildx imagetools inspect <image>:<tag>`

Traps:

- GitHub: a required check skipped by a `paths` filter blocks the merge.
- Azure Repos ignores `pr:` in YAML. The user must add the pipeline under Branch policies > Build validation.
- Never use `pull_request_target` to run pull request code.
