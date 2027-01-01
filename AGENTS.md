# Working on Airlock

This repository is the Airlock plugin. [`RULES.md`](RULES.md) is the product: the rules every Airlock user gets in every session. This file is for working on Airlock itself.

## Follow the rules while building them

Read and follow [`RULES.md`](RULES.md) here too. Airlock should pass its own checks.

## The product

- `RULES.md`: loaded into every session by `hooks/hooks.json`. Keep it under 10,000 characters, because Claude Code cuts hook output off there (a test checks this). Every line here ships to every user, so notes for contributors go in this file instead.
- `skills/`: the three skills and their references. Plain Markdown, so other agents can use them too.
- `hooks/guard.py`: the guard. `hooks/guard-status.sh` says when it is off. `AIRLOCK_GUARD=off` stops it from starting.
- `.claude-plugin/plugin.json`: bump the version with each change users will notice, and add what changes for them to `CHANGELOG.md`.

## Releasing

Users install a pinned commit SHA from the README, so the README always shows the latest release, never `main`.

1. Commit the version bump in `plugin.json` and its `CHANGELOG.md` entry.
2. Tag that commit `vX.Y.Z` and push it with the tag.
3. In a second commit, put the tag's full SHA (`git rev-parse "vX.Y.Z^{commit}"`) and the version in the install command in `README.md`. A commit cannot hold its own SHA, so this needs its own commit.

Always pin the full SHA, never the tag: a tag can be moved.

## The guard must be readable

People decide whether to install Airlock by reading the guard. If they cannot tell what it does, they will not install it, and they are right not to.

- What it looks for is in plain lists at the top, one entry per line. Change the lists before you change the logic.
- One named function per rule. No regexes built out of other regexes; a regex only where a short one is clearer than code.
- Only the Python standard library. The header says what it reads, what it writes, and which hosts it contacts; keep that true.
- No second copy of the guard in another language.
- Each new case it catches, or must let through, gets a line in `hooks/test_guard.py`.

Run the tests before each commit:

```bash
python hooks/test_guard.py
```

## Design decisions

- **Enforce only what comes in and what goes out:** packages, tools, images, CI actions, and plugins coming in; requests, logs, and responses going out. Everything else is a recommendation the user decides on. Airlock is never the reason a project's code, scripts, or pipelines get restructured.
- **Built-ins and open data, no vendors:** protect through the package managers' own features (release age, lock files, audits, no install scripts) and OSV.dev. Vendor tools, such as registry proxies or malware firewalls, are only offered to enterprise projects, never required, and named as untested by Airlock.
- **The PR pipeline is the gate; the local check script is a quick sanity check.** The pipeline does not call the script, and the script downloads nothing and runs no Docker or secret scanner.
