# Vulnerability scans and updates

## When to scan

Recommend this, and let the user choose something stricter or looser:

| Where | Packages (`uv audit`, `bun audit`) | Image (Trivy) | Secrets (Gitleaks) |
|---|---|---|---|
| Pull request, no dependency files changed | Warn | No | Its own commits, blocks |
| Pull request, manifest or lock file changed | Production packages block, dev packages warn | No | Its own commits, blocks |
| Release | No | No | No |
| Schedule, on `main` | Production packages fail and alert, dev packages warn | Fails and alerts if a fix exists | Full history, fails and alerts |

Why: a finding in unchanged packages is usually in production already. Blocking a bug fix does not remove it, and Trivy is slow. The exceptions are the first release, where nothing is live yet, and a new base image: run the scheduled scan by hand for those.

- **Known malware always blocks,** also in dev packages and unchanged code, because it runs on developer machines and in the pipeline. `bun audit` marks it as CWE-506. The template does not check Python for this: PyPI removes malicious releases, and `pip-audit` does not label them. `uv audit` also reports "adverse project statuses" (PEP 792, such as a quarantined project); check whether that output should block before relying on it.
- **Without a scheduled scan, warnings are all there is.** If the user declines it, say so.
- **Alerts must reach someone.** The GitHub template opens an issue. In Azure DevOps the user adds a notification subscription. Ask who should get them.
- The schedule runs only from the default branch, so it starts after the merge. GitHub pauses schedules in public repositories after 60 days without activity.
- **Fixing a finding** is a change of its own: a normal upgrade, or the fast lane in `airlock:dependency-security` if the fix is too new.
- `bun audit` does not say whether a fix exists, so package audits report every finding. If there is no fix, ignore that ID with a reason and date (`airlock:dependency-security`).
- **Trivy on every pull request or release:** only if the user asks. Call `run-checks.sh image <name>` after the build.

## Updates

**GitHub**, `.github/dependabot.yml`, one entry per ecosystem in use (`bun`, `npm`, `uv`, `pip`, `cargo`, `docker`, `docker-compose`, `github-actions`):

```yaml
version: 2
updates:
  - package-ecosystem: bun
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
```

Security updates skip the cooldown. Treat them as the fast lane: a person reviews each one. Never auto-merge.

**Azure DevOps:** Renovate, with `"minimumReleaseAge": "7 days"` in `renovate.json`. It is third-party code with write access to the repository, so ask first, pin it, and give it a narrow token. Setup: <https://docs.renovatebot.com/modules/platform/azure/>.

## Package inventory

A recommendation for enterprise apps, or when audits ask what was shipped. The lock files and git history already hold every version; the inventory makes them readable. A sorted list shows each new transitive package in the pull request diff, covers all package managers in one place, and answers "what did we ship on that date?" with one `git show`.

- **One sorted CSV,** such as `docs/packages.csv`: `ecosystem,name,version,direct,first_seen`, plus `license` where the tools report it. Sort by ecosystem, name, and version.
- **Generated, never edited by hand.** Add an `inventory` target to the check script that reads the lock files with the tools already in use, without new packages: `bun pm ls --all`, `pnpm ls --depth Infinity --json`, `npm ls --all --json`, `uv export --locked --no-hashes`, `cargo metadata --locked --format-version 1`.
- **Keep `first_seen`** for rows that are already there, and give new rows today's date. Rewriting every date on each run would change the whole file.
- **Check it in the PR pipeline:** run the target, then `git diff --exit-code docs/packages.csv`. It fails only when a lock file changed without the inventory, so it never holds up a fix that changes no packages.
- **SBOM:** if customers or auditors want a standard format (CycloneDX or SPDX), generate it from the release build as well. The generator is a package or tool of its own, so rule 1 applies.
