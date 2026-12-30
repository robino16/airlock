---
name: dependency-security
description: Supply chain security for npm, PyPI and crates.io packages with Bun, pnpm, npm, uv and Cargo. Use BEFORE adding, upgrading or one-off running any package, starting a Python, JavaScript/TypeScript or Rust project, editing a dependency manifest or lock file, handling a vulnerability finding, adding an MCP server, plugin or extension, or setting up minimum release age.
---

# Dependency security

Examples use the default release age of 7 days. Use 3 if the project recorded that.

## Adding or upgrading a package

1. Use the standard library or platform when it does the job. Write it yourself when the code is short and clear. Use a well-known package (an official SDK, or millions of weekly downloads) when your own version would mean rebuilding it: `azure-cosmos`, not raw HTTPS calls to Cosmos DB. Never write your own crypto, auth protocol, or client for a service that has an official SDK. Propose the package when it fits.
2. Look it up with the script in this skill's folder (`npm`, `pypi`, or `cargo`). It shows the newest version that is old enough, downloads, install scripts, source, and known advisories from OSV.dev. A `MAL-` advisory means known malware: never install it, and tell the user. Check the name for typosquatting and that the publisher is genuine.

   ```bash
   python3 scripts/package_info.py npm zod --days 7
   ```

   **Without Python** (the session start says "basic guard"), do not install one. Read the same facts from the registry APIs with `curl -s` or a web fetch, and never guess:

   | Registry | Publish dates, deprecated or yanked, install scripts | Downloads |
   |---|---|---|
   | npm | `npm view <pkg> time deprecated scripts --json`, or `https://registry.npmjs.org/<pkg>` | `https://api.npmjs.org/downloads/point/last-week/<pkg>` |
   | PyPI | `https://pypi.org/pypi/<pkg>/json` (check that the version has a wheel) | `https://pypistats.org/api/packages/<pkg>/recent` |
   | crates.io | `https://crates.io/api/v1/crates/<pkg>` (send a `User-Agent`) | `recent_downloads` there is for 90 days: divide by 13 |
   | Advisories, all three | `curl -s -X POST https://api.osv.dev/v1/query -d '{"package":{"name":"<pkg>","ecosystem":"npm"},"version":"<version>"}'` (`PyPI`, `crates.io`) | |

   With AIRLOCK_GUARD=on, the basic guard asks the user about every package command, so give them the facts in the question.

3. Over 7 days old, at least 1 million downloads a week, first released over a year ago, no advisory, nothing flagged, and not an enterprise project: add it and tell the user. Otherwise ask first, with version, publish date, downloads, the warning, and what it adds over a built-in. Advise against rarely used packages unless there is a strong reason.
4. Make sure the release age is configured (see Config), because the check above does not cover transitive packages. Then add that version: `bun add --exact <pkg>@1.2.3`, `uv add '<pkg>==1.2.3'`, or `cargo add <pkg>@=1.2.3`. Run it as a command of its own, so the user can read it: the Airlock guard, when package questions are on, repeats the check and asks about anything it cannot read.
5. Review the lock file diff and report the transitive packages that came in.

## Starting a project from a template

Starters create a new folder without a release age limit, so never let them install:

1. Create it without installing, with the starter's exact version from `package_info.py`:
   - Vite: `bunx --minimum-release-age 604800 create-vite@<VERSION> <dir> --template react-ts --no-interactive --no-immediate`
   - Next.js: `bunx --minimum-release-age 604800 create-next-app@<VERSION> <dir> --ts --yes --skip-install`
2. Add `bunfig.toml` with the release age to the new folder.
3. Run `bun install`, then pin the ranges in `package.json` to the versions in `bun.lock`.

Do not use `create-react-app`: it is no longer maintained. Use Vite.

## MCP servers, plugins, skills, and extensions

Always ask, and say what it can access. Prefer the vendor's own. Never start one with an open version: pin it, as in `bunx --minimum-release-age 604800 <pkg>@1.2.3` or `uvx <pkg>==1.2.3`, and pin plugins to a commit SHA. Read skills and hooks before installing them.

## Security fix fast lane

Only when a version in use has a known vulnerability and the version fixing it is too new.

1. Confirm that the advisory names that version as the fix.
2. Ask, with advisory ID, severity, whether the project is affected, and the age of the fix: take it now · wait · work around it.
3. Exempt that version only, commented `# GHSA-xxxx: remove after <date>`:
   - **Bun:** `minimumReleaseAgeExcludes = ["pkg@1.2.3"]`
   - **uv:** `exclude-newer-package = { pkg = "<UTC time just after the upload>" }`. Not `false`, which lets in every later version.
   - **Cargo:** `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update <pkg> --precise 1.2.3`. This also ungates what it pulls in; check those dates.
   - **pnpm:** `minimumReleaseAgeExclude: ["pkg@1.2.3"]` in `pnpm-workspace.yaml`.
   - **npm:** `min-release-age-exclude[]=pkg`. Covers every version; remove right after installing.
4. Remove the exemption when the version is old enough.

## Ignoring a vulnerability

Prefer, in order: upgrade, override the version (for a transitive package), patch or work around it, and only then ignore. Ignore only when there is no fix, the project is not affected, or the fix cannot be installed, such as a package a managed platform like Fabric or Databricks ships and the app cannot replace.

Ask first. One ID at a time, with a reason and a date to look again: `uv audit --ignore-until-fixed <ID>` (or `--ignore`), `pip-audit --ignore-vuln <ID>`, `bun audit --ignore=<ID>`, `cargo audit --ignore <ID>`, or `.trivyignore`.

Record every ignored ID in one place: `KNOWN_VULNERABILITIES.md` at the root, or where the project already keeps accepted risks, such as its ADRs. The ignore's comment points there.

```markdown
# Known vulnerabilities

| ID | Package and version | Why it stays | Affected? | Mitigation | Look again |
|---|---|---|---|---|---|
| GHSA-xxxx-xxxx-xxxx | cryptography 41.0.7 | Shipped by Fabric runtime 1.3; replacing it breaks Spark | No: the app does not use the affected API | None needed | Next runtime, or 2027-03-01 |
```

Remove the row and the ignore together when the fix is in.

## Config

**Bun**, `bunfig.toml`:

```toml
[install]
minimumReleaseAge = 604800 # seconds: 7 days (3 days = 259200)
exact = true
```

- Applies when resolving, also to exact versions. Versions already in `bun.lock` are not rechecked.
- `bunx` ignored the project's limit when tried on 1.5.0. Pass it: `bunx --minimum-release-age 604800 <pkg>@1.2.3`.
- `bun install` does not freeze the lock file in CI by itself; use `bun ci`.
- Bun runs install scripts for a built-in list of popular packages. Turn that off in `package.json` with `"trustedDependencies": []`, and ask before adding a name to it. The guard does not flag install scripts for `bun add`, because of this setting.

**uv**, `pyproject.toml`:

```toml
[tool.uv]
required-version = ">=0.9.17" # first version with relative durations
exclude-newer = "7 days"
```

- Applies when resolving. Files without an upload time count as unavailable, which can affect private indexes.
- Adding this to an existing project may re-resolve `uv.lock`: show `uv lock --dry-run` and ask first.
- A `uv.toml` in the same folder makes uv ignore `[tool.uv]`.

**Cargo**, `.cargo/config.toml`, Rust 1.100 or later:

```toml
[registry]
global-min-publish-age = "7 days"
```

- Applies when resolving; versions in `Cargo.lock` stay. `"1.2.3"` means `^1.2.3`, so applications pin `"=1.2.3"`.

**pnpm**, `pnpm-workspace.yaml`, pnpm 10.16 or later:

```yaml
minimumReleaseAge: 10080 # minutes: 7 days (3 days = 4320)
```

- Pin with `pnpm add --save-exact <pkg>@1.2.3`, and install in CI with `pnpm install --frozen-lockfile`.
- pnpm 10 and later skip the install scripts of dependencies until they are approved. Ask before `pnpm approve-builds` or adding a name to the allow list.

**npm**, if the project keeps it, `.npmrc`, npm 11.10.0 or later:

```ini
min-release-age=7
save-exact=true
```

With an older tool version, nothing enforces the age: say so and check dates by hand, transitive packages included.

## Global setup

Protects the user when no agent is involved. Edit home folder files only if asked, and merge into what is there.

- **uv:** `~/.config/uv/uv.toml` (Windows: `%APPDATA%\uv\uv.toml`), same keys without the `[tool.uv]` header
- **Bun:** `~/.bunfig.toml`, or `$XDG_CONFIG_HOME/.bunfig.toml` if that is set
- **Cargo:** `~/.cargo/config.toml`

Project config overrides these, so a project can be looser. `uv tool` reads only the global file. Teammates and CI do not have it, so set the limit in the project too.
