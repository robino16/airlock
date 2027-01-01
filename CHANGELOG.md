# Changelog

What each version changes for you. Earlier versions are in the [git tags](https://github.com/robino16/airlock/tags).

## 0.4.0

- **The guard is on by default, package questions included.** You no longer need `AIRLOCK_GUARD=on`. `AIRLOCK_GUARD=off` now turns the whole guard off, so it does not start at all.
- **Without Python 3.8 or later, the guard is off.** The bash fallback guard is removed. The session start tells you when the guard is off, and why.
- **The guard is rewritten so people can read it.** [`hooks/guard.py`](hooks/guard.py) lists what it looks for at the top, has one function per rule, and says in its header what it reads, writes, and contacts. It catches the same things, and asks in two more cases: a download and a shell in one command line (`curl -o x && bash x`), and writing to a credential file.
- **The rules moved from `AGENTS.md` to [`RULES.md`](RULES.md).** If you copied them into another agent's setup, take them from `RULES.md` from now on. They now start with the four checkpoints: what comes into the project, what reaches `main`, what reaches production, and what the app lets out.
