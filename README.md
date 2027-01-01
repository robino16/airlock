<h1 align="center"><img src="assets/logo.svg" alt="Airlock" width="800"></h1>

<p align="center"><em>Packages wait in the airlock before they get into your project.</em></p>

Airlock gives coding agents a secure baseline. It keeps supply chain attacks out, and helps a project get ready for production, from first commit to release. It works with Bun, pnpm, npm, uv, and Cargo, adapts to your team's tools and standards, and has no dependencies.

It is built as a Claude Code plugin: the agent follows the rules and skills, and a guard enforces the riskiest ones. The guard is on by default, and you can turn it off. The rules and skills are plain Markdown and work with any coding agent, such as OpenCode, GitHub Copilot, or Codex: see [Other coding agents](#other-coding-agents).

- **Checks packages before they are added:** at least 7 days old, widely used, no known advisory, and pinned to an exact version. Known malware is refused. You decide on anything unusual.
- **Protects** lock files, `.env` files, and credentials such as SSH keys and cloud tokens from being read by agents.
- **Asks before anything that runs code by itself is changed:** agent hooks, MCP configs, editor tasks, git hooks, and CI workflows. The review skill checks these in a repository before you trust it.
- **Checks what the app sends out:** its HTTP requests go through one wrapper that allows only listed hosts, requires https, and logs each request with secrets masked. Logs carry no secrets or personal data, and error responses carry only messages written for the caller, plus a ref to the log entry. Responses send security headers and do not reveal the server, runtime, or versions. The agent's own web searches are not limited.
- **Follows your code:** changes stay small and in your project's patterns. Beyond packages and outbound requests, it only recommends and asks.
- **Recommends the next step when it fits,** one at a time: a linter with the first code, PR checks when others join, scheduled vulnerability scans that do not slow down releases, and release control with the first deployment.

## Install

You need:

- Claude Code 2.1.324 or later
- Git for Windows, if you use Windows

**Python is optional, but recommended.** With Python 3.8 or later, the agent looks packages up with a script, and the guard adds common, old-enough ones without asking. The guard needs it too. Without Python, the agent looks packages up with `curl`, and the guard is off. It uses the Python on your PATH, or one from uv (`uv python install`), so you do not need a global Python and never write any. If the guard is off, Airlock says so when a session starts.

Airlock is installed per repository. In your project folder:

1. Install the latest release, [v0.4.0](https://github.com/robino16/airlock/tree/v0.4.0):

   ```bash
   claude plugin marketplace add "robino16/airlock#f6ac046a45bb8983f03ca39bc9a4f879b00043c14ab6691baabd8b8af1c2aebf" --scope project
   claude plugin install airlock@robino16 --scope project
   ```

   The full commit SHA pins it, so Airlock cannot change without your approval. [`CHANGELOG.md`](CHANGELOG.md) says what each version changes for you. To use another version, put its full SHA from the [commit list](https://github.com/robino16/airlock/commits/main) in the command.

2. Commit the `.claude/settings.json` that this creates or changes, so that your team gets the same version.

3. Start Claude Code in the project and run:

   ```text
   /airlock:repo-hardening
   ```

   It inspects the project, asks up to three questions, and adds the safety base after your yes: release age, exact pins, lock files, `.env` protection (also a `.copilotignore` for GitHub Copilot), and rules for agents. It adds no tools and does not migrate anything.

**Teammates** open the project in Claude Code, trust the folder, and run this once per clone:

```bash
claude plugin install airlock@robino16 --scope project
```

**Try it first** without installing, for one session:

```bash
git clone https://github.com/robino16/airlock.git
claude --plugin-dir ./airlock
```

**Update:** read what changes in [`CHANGELOG.md`](CHANGELOG.md), change `ref` in `.claude/settings.json` to the SHA in the install command above, and run:

```bash
claude plugin marketplace update robino16
claude plugin update airlock@robino16 --scope project
```

**Remove:**

```bash
claude plugin uninstall airlock@robino16 --scope project
```

The Airlock section in your `AGENTS.md` or `CLAUDE.md`, and settings such as the release age, stay until you delete them.

### The guard

The guard is a Claude Code hook: one Python file, [`hooks/guard.py`](hooks/guard.py), with the lists of what it looks for at the top. It reads the tool call, writes nothing, and only goes online to look up the packages you add. It is on by default.

- Refused: reading `.env` and credential files, and installing a version known to be malware.
- Asked: package commands, and edits to manifests, lock files, and release-age config; changes to agent settings, hooks, MCP servers, editor tasks, and CI workflows; skipping git hooks; scripts piped from the internet; overriding the release age; overwriting a `.env` file.
- Added without a question: an exact version of a common, old-enough package (see [below](#which-packages-need-your-approval)).

To turn it off, set this in `~/.claude/settings.json` for yourself, or in the project's `.claude/settings.json` for the team, then restart Claude Code:

```json
{ "env": { "AIRLOCK_GUARD": "off" } }
```

Then the guard does not start at all, and the rules and skills still work. Airlock says the guard is off when a session starts. Changing these settings files is always asked about, so an agent cannot switch it off quietly.

Each question starts with what it is about, such as `Package change:`, and ends with the part of the command that triggered it. The guard reads command text, so a package added inside a longer script gets a general question instead of a looked-up answer. The rules tell the agent to run each package change as one plain command, so most questions stay short.

### Other coding agents

1. Merge [`RULES.md`](RULES.md) into your project's `AGENTS.md`, which most agents read.
2. Copy the [`skills`](skills) folder to where your agent loads skills (`SKILL.md` folders). If it has no skills, the rules still work, and the agent can read a skill file when the rules name it.
3. Set the release age on each machine ([below](#set-the-release-age-on-your-machine)). Without a guard, nothing stops an agent that ignores the rules, but the package managers themselves still refuse versions that are too new.

The skill names are distinct, so they do not clash with built-in commands such as `/init` and `/review`. Where the rules name a Claude Code tool, such as `AskUserQuestion`, the agent uses its own way to ask.

## Use

Work as usual. The rules load in every session, and the agent picks the right skill for the task. You can also call them yourself:

| Skill | What it does |
|---|---|
| [`/airlock:repo-hardening`](skills/repo-hardening/SKILL.md) | Sets up the safety base, or adds one part, such as a linter, PR pipeline, or migration to Bun or uv |
| [`/airlock:dependency-security`](skills/dependency-security/SKILL.md) | Chooses, adds, and pins packages, and handles urgent security fixes |
| [`/airlock:supply-chain-review`](skills/supply-chain-review/SKILL.md) | Reviews the security of the repository and writes `AIRLOCK_REVIEW.md` |

## Which packages need your approval

| Package | What happens |
|---|---|
| Known malware (a `MAL-` advisory on [OSV.dev](https://osv.dev)) | Refused |
| Exact version, over 7 days old, at least 1 million downloads a week, first released over a year ago, no known advisory | Added, and you are told |
| Any new package in a project marked `Size: enterprise` | You decide |
| Fewer downloads, too new, deprecated, a known vulnerability, or the lookup failed | You decide |
| MCP servers, plugins, git or URL sources, other registries, `npm install`, `uvx` | You decide |

The limits are at the top of [`package_info.py`](skills/dependency-security/scripts/package_info.py). The lookup sends the package name and version to the registry and to OSV.dev, never your code.

## What blocks a pull request

Recommended when you ask for a pipeline. You can choose stricter or looser:

| Finding | Pull request | Daily scan of `main` |
|---|---|---|
| Secret | Blocks (only its own commits are scanned) | Fails and alerts (full history) |
| Known malware (npm packages) | Blocks | Fails and alerts |
| Vulnerable production package | Blocks if the pull request changes dependency files, else warns | Fails and alerts |
| Vulnerable dev package | Warns | Warns |
| Vulnerable Docker image (Trivy) | Not scanned | Fails and alerts if a fix exists |

Releases do not wait for a vulnerability scan: what it finds is usually in production already, and a bug fix should get out.

## Set the release age on your machine

Recommended once per machine, even if you decide not to install Airlock. It protects every project, also when no agent is involved. Merge into existing files:

```toml
# ~/.config/uv/uv.toml (Windows: %APPDATA%\uv\uv.toml), uv 0.9.17+
required-version = ">=0.9.17"
exclude-newer = "7 days"
```

```toml
# ~/.bunfig.toml
[install]
minimumReleaseAge = 604800 # seconds: 7 days
exact = true
```

```toml
# ~/.cargo/config.toml, Rust 1.100+
[registry]
global-min-publish-age = "7 days"
```

## Limits

- Airlock lowers the risk. It does not replace a security review, and a release age does not prove that a package is safe.
- Malware is known only once someone reports it, and the guard checks only the packages you add, not the ones they bring in. The release age and the audits cover most of that gap; for more, see the proxies under [Similar projects](#similar-projects).
- A cloned repository's hooks and editor tasks can run as soon as you trust the folder, before any guard. Run `/airlock:supply-chain-review` or read them first.
- Rules are text the agent follows, not a boundary. A sandbox or container is the only hard limit on what an agent can reach.
- The [guard](hooks/guard.py) reads command text. Packages fetched inside a script, and searches through a whole folder, can get past it.
- The guard looks up only the packages you add. The release age settings cover the ones they bring in.
- The guards know npm, pnpm, Yarn, Bun, uv, pip, Poetry, PDM, Pipenv, conda, and Cargo. Docker images, CI actions, and other package managers are covered by the rules only.
- Without Python, or with `AIRLOCK_GUARD=off`, there is no guard: only the rules.
- In `bypassPermissions` mode the guard refuses instead of asking.

## Similar projects

Airlock is one layer. These do things it does not, and some work well next to it (as of December 2026):

| Project | What it does | Compared with Airlock |
|---|---|---|
| [Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) | Local proxy behind npm, pnpm, Bun, pip, uv, and Poetry that blocks known malware and new versions (48 hours by default) | Blocks known malware for every agent and for people, also in CI, using Aikido's own feed. Changes your shell profile |
| [Socket Firewall Free](https://docs.socket.dev/docs/socket-firewall-free) | `sfw` prefix for npm, pip, uv, and Cargo that blocks confirmed malware | Malware data, but only when the prefix is used. Telemetry cannot be turned off |
| [trustdex](https://github.com/grigent/trustdex) | Hooks for Claude Code, Codex, Gemini CLI, and Cursor; checks packages, MCP servers, skills, and credential reads | Enforces in more agents. Early stage |
| [bouncer](https://github.com/burnoutscript/bouncer) | Claude Code hook that scans package archives, skills, and MCP tool descriptions, and can run packages in a sandbox | Looks inside packages. Early stage |
| [pkgsentry](https://github.com/shiwng/pkgsentry) | Claude Code hook with OSV malware data and look-alike name checks | Scores look-alike names; Airlock asks about any package that is not widely used instead. Early stage |
| [eyesecurity skills](https://github.com/eyesecurity/skills) | Skills that audit release-age settings, lock files, and GitHub Actions | Audits only, without a guard |

Airlock does not compete on malware research, and it depends on no vendor, account, or closed tool: it uses the package managers' own protections (release age, lock files, audits, no install scripts) and the open OSV.dev data that `uv audit` also uses. Its focus is the project: strict defaults (7 days, widely used, exact pins), lock files, secrets, and code that runs by itself, and growing a project's checks step by step up to release control. When a better tool for one of these appears, Airlock should recommend it rather than copy it.

## Security

Found a way past the guard that is not listed under Limits? Please report it privately under **Security > Report a vulnerability** on GitHub.

## Development

```bash
python3 hooks/test_guard.py
python3 skills/dependency-security/scripts/test_package_info.py
python3 skills/repo-hardening/test_templates.py
python3 skills/repo-hardening/test_outbound.py
claude plugin validate .
```

Raise `version` in [`plugin.json`](.claude-plugin/plugin.json) with every release. Without a new version, users who update keep the old copy.

## License

[MIT](LICENSE)
