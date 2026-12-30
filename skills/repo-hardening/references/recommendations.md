# Recommendations as the project grows

Read after a task, to find the one recommendation to offer next. How to offer it is in Airlock's `AGENTS.md`.

| Moment | Recommend |
|---|---|
| First code | Linter, formatter, and type checker (built into Bun 1.5.0 and later, so recommend upgrading an older Bun) |
| First dependencies | Vulnerability audit (`bun audit`, `uv audit`, `cargo audit`) |
| Auth, personal data, or other critical code | Unit tests, including what must be refused; a security linter (`bandit` for Python). If existing critical code has no tests, say so |
| First API or backend | Error handling that logs each error once with its cause ([error-handling.md](error-handling.md)) |
| First private user data (files, chats, documents) | Envelope encryption: a data key per user or group, wrapped by a master key in a key vault, so a database leak exposes only ciphertext |
| First endpoint others can reach | Rate limiting per user ID, or per IP for anonymous callers; caching where it cuts load |
| Same checks run by hand again and again | One small local check script (not the PR pipeline); ask separately about a secret scan commit hook |
| Shared git host or a second contributor | Protection for `main`, so changes reach it only through a pull request that passes the checks; a PR pipeline with those checks, a scan of its commits for secrets, and an audit that blocks only when dependency files changed |
| First Dockerfile | Scheduled Trivy scan, not one per PR or release; if Docker is installed, a local `RunTrivyScan.ps1` ([docker.md](docker.md)) |
| First deployment | One vulnerability scan before going live; separate test and production environments, and a person approves what reaches production |
| Running in production | Scheduled vulnerability scan of `main` that alerts the maintainers, dependency updates, `airlock:supply-chain-review`, agents working in a sandbox or dev container without production credentials, and the Airlock package questions (`AIRLOCK_GUARD=on`) |
| Enterprise app, or audits that ask what was shipped | A package inventory generated from the lock files, committed and checked in CI; a registry proxy or malware firewall only if the team wants one |

Side projects rarely need the last five rows; mention them only if asked. Enterprise apps need them all, but still one at a time. **Vulnerability scans must not hold up a fix.** What they find is usually in production already, so a PR that changes no packages gets a warning, and a release does not wait for Trivy. The scheduled scan is the one that fails and alerts people. Known malware and new secrets always block.
