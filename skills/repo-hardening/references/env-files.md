# Env files

Merge into existing files.

**`.gitignore`**, also `.dockerignore` if images are built, and `.cursorignore` or `.geminiignore` if those tools are used:

```gitignore
.env
.env.*
!.env.example
```

If `git ls-files` shows a real env file, have the user revoke its secrets, and ask before `git rm --cached`. Some frameworks commit files with public defaults, such as `.env.development`; ask, and add a `!` line for those.

**`.claude/settings.json`**, committed. Name the files: deny rules win over allow rules, and `!` exceptions are not documented, so `Read(.env.*)` would also block `.env.example`. Add the names the project uses; the guard covers the rest:

```json
{
  "permissions": {
    "deny": [
      "Read(.env)", "Read(.env.local)", "Read(.env.*.local)", "Read(.env.development)",
      "Read(.env.production)", "Read(.env.staging)", "Read(.env.test)", "Read(.envrc)", "Read(local.settings.json)"
    ]
  }
}
```

These rules work without Python. Claude Code also applies them to files named in shell commands, so never add a wildcard such as `Read(.env.*)` or `Read(./.env.*)`: it blocks `cat .env.example` too. If an agent cannot read `.env.example`, look for such a rule in `.claude/settings.local.json` and `~/.claude/settings.json`.

**`.copilotignore`**, always, with the same lines, even if the user only uses Claude Code and even in an empty folder: teammates and editors often run GitHub Copilot. Skip it only if the user says they do not want it. Tell the user that GitHub does not document this file. The documented way is content exclusion under the repository's Settings > Copilot (Business or Enterprise, organization-owned repositories):

```yaml
- ".env"
- ".env.local"
- ".env.*.local"
```

**`.env.example`** lists every variable needed to run locally. Collect the names from code and config, never from a real env file. Comment what each is for and where to get it, use safe local defaults, and leave secrets empty. Add `cp .env.example .env` to the README.

**Azure Functions:** treat `local.settings.json` the same way, with a `local.settings.example.json`.

This stops accidents only: scripts and searches through a whole folder can still reach the files.
