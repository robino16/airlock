"""PreToolUse hook: refuse known malware and reading secrets; ask before changes to code that runs by itself
(agent settings, hooks, MCP servers, CI), skipped git hooks, scripts from the internet and release-age overrides.

Package commands and package file edits ask only when the guard is on: AIRLOCK_GUARD=on (settings.json "env"),
or "Size: enterprise" in the project's Airlock section unless AIRLOCK_GUARD=off.
Adding an exact version of a common package that is old enough needs no question, unless the project is enterprise.

shortcut: matches command text, so scripts, aliases, inline script dependencies and
searches of a whole folder get past it. Use a sandbox if you need a hard boundary.
"""

import json
import os
import pathlib
import re
import shlex
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "skills/dependency-security/scripts"))
from package_info import MALWARE, problems

FILES = (
    r"(?:package\.json|bun\.lockb?|uv\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|pnpm-workspace\.yaml"
    r"|pyproject\.toml|Cargo\.(?:toml|lock)|\.?bunfig\.toml|uv\.toml|\.npmrc|\.trivyignore(?:\.ya?ml)?|\.gitleaksignore|requirements[\w.-]*\.txt)"
)
ARGS = r"\b[^;&|\n]*?\s"  # anything up to a later word of the same command

# Files with real values; .env.example and the like are meant to be read.
ENV = r"(?:\.env(?:\.(?!(?:example|sample|template)\b)[\w.-]+)?|\.envrc|local\.settings\.json)"
# Credentials that stealers look for. Public keys, known_hosts and ssh config hold no secrets.
CREDENTIALS = (
    r"(?:\.ssh[/\\](?!known_hosts|config\b|[^\s/\\'\"]*\.pub\b)[^\s/\\'\";|&)<>]+|\.aws[/\\]credentials"
    r"|\.azure[/\\][^\s'\";|&)<>]*token[^\s'\";|&)<>]*|\.kube[/\\]config|\.docker[/\\]config\.json|\.git-credentials"
    r"|\.pypirc|[._]netrc|gh[/\\]hosts\.yml|gcloud[/\\](?:credentials|access_tokens)\.db"
    r"|gcloud[/\\]application_default_credentials\.json|\.cargo[/\\]credentials(?:\.toml)?)"
)
ENV_WORD = rf"(?<![\w.*-])(?:{ENV}|{CREDENTIALS})(?=[\s'\";|&)<>]|$)"
# These run code by themselves: when a session or folder opens, on a git command, or in CI
AUTORUN = (
    r"(?:\.claude[/\\]settings(?:\.local)?\.json|\.vscode[/\\]tasks\.json|\.cursor[/\\](?:hooks|mcp)\.json"
    r"|\.gemini[/\\]settings\.json|\.codex[/\\](?:config\.toml|hooks\.json)|\.git[/\\]hooks[/\\]|\.github[/\\]workflows[/\\]|\.?mcp\.json)"
)
AUTORUNS = (
    "This changes agent settings, editor tasks, git hooks or CI workflows, which run code by themselves."
    " Check for commands nobody asked for, and for changes to Airlock itself."
)
READS_ENV = re.compile(
    rf"\b(?:cat|bat|less|more|head|tail|tac|nl|cut|sort|uniq|diff|strings|xxd|od|base64|jq|paste|tee|vim?|nano"
    rf"|git\s+(?:show|diff|add|cat-file|blame))\b[^;&|\n]*{ENV_WORD}"
    # for these, the first argument is a pattern or script and not a file
    rf"|\b(?:[ef]?grep|rg|sed|awk)\s+(?:-\S+\s+)*(?:'[^']*'|\"[^\"]*\"|[^-\s'\"]\S*)\s[^;&|\n]*{ENV_WORD}"
    # copying an env file to somewhere else, but not creating one
    rf"|\b(?:cp|mv|scp|rsync)\s+(?:-\S+\s+)*[^\s;&|]*{ENV_WORD}['\"]?\s+[^\s;&|]"
    # PowerShell
    rf"|(?i:\b(?:Get-Content|gc|type|ReadAll(?:Text|Lines|Bytes)|ReadLines)\b[^;&|\n]*{ENV_WORD}"
    rf"|\b(?:Select-String|sls)\s[^;&|\n]*(?:-Path\s+|\s)[^\s;&|]*{ENV_WORD}(?!['\"]?\s+[^\s-])"
    rf"|\b(?:Copy-Item|Move-Item|copy|move)\s+(?:-\S+\s+)*[^\s;&|]*{ENV_WORD}['\"]?\s+[^\s;&|])"
    rf"|(?<!<)<\s*[^\s;&|<]*{ENV_WORD}|@[^\s;&|]*{ENV_WORD}"
)

PACKAGE = "Package change: "  # questions with this prefix are asked only when the guard is on
FETCHES = PACKAGE + "This can fetch third-party packages. Approve only if you agreed to this exact package and version."
CHANGES = PACKAGE + "This changes a dependency manifest, lock file, release-age config or ignore list."
CHECKS = [
    (
        "This overrides the minimum release age or trusts install scripts.",
        rf"UV_EXCLUDE_NEWER|UV_NO_CONFIG|UV_CONFIG_FILE|--exclude-newer|--minimum-release-age(?![= ]604800(?:\s|$))|INCOMPATIBLE_PUBLISH_AGE|MIN_PUBLISH_AGE|min-publish-age|incompatible-publish-age"
        rf"|\buv{ARGS}--(?:no-config|config-file)|\bbun{ARGS}(?:--trust|pm\s+trust)\b|\bpnpm{ARGS}approve-builds\b|--config\.minimum-?release-?age",
    ),
    (
        "This runs a script straight from the internet.",
        r"\b(?:curl|wget)\b[^;&\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|sh\s+<\(\s*(?:curl|wget)\b"
        r"|(?i:\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b.*\|\s*(?:iex|Invoke-Expression)\b"
        r"|\b(?:iex|Invoke-Expression)\b.*\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b)",
    ),
    (
        "This adds third-party code that runs with your permissions: an MCP server, plugin or extension.",
        rf"\b(?:claude|codex|gemini){ARGS}(?:mcp\s+add|(?:plugins?|extensions?)\s+(?:install|i|update|marketplace\s+(?:add|update)))\b"
        rf"|\b(?:code|cursor){ARGS}--(?:install-extension|add-mcp)\b",
    ),
    (
        "This skips or replaces the git hooks.",
        rf"\bgit{ARGS}(?:--no-verify\b|commit\s+(?:[^;&|\n]*\s)?-[a-z]*n[a-z]*(?=\s|$)|-c\s+core\.hooksPath|config\s[^;&|\n]*core\.hooksPath\s+\S)",
    ),
    (
        AUTORUNS,  # checked on the whole command, like CHANGES
        rf"\b(?:rm|mv|cp|tee|truncate|unlink|ln|chmod|git\s+(?:rm|checkout|restore)|sed\s[^;&|\n]*-i)\b[^;&|\n]*{AUTORUN}"
        rf"|(?i:\b(?:Remove-Item|del|erase|Move-Item|Copy-Item|Set-Content|Add-Content|Clear-Content|Out-File|New-Item)\b)[^;&|\n]*{AUTORUN}"
        rf"|>\s*[^\s;&|]*{AUTORUN}",
    ),
    (
        FETCHES,
        rf"(?<![\w-])(?:(?:npx|pnpx|bunx|uvx|pipx)(?:\.(?:cmd|exe|ps1))?\s"
        rf"|bun\s+(?:a|x)\s|bun{ARGS}(?:add|update|upgrade|create|audit\s+fix)\b"
        rf"|bun\s+(?:install|i)\s+(?:-\S+\s+)*(?!\d?>)[^-\s;&|)]"
        rf"|uv{ARGS}(?:add\b|tool\s+(?:install|run|upgrade)\b|pip\s+(?:install|sync)\b|--with|--upgrade|-[UP]\b)"
        rf"|(?:npm|pnpm|yarn){ARGS}(?:install|i|add|update|upgrade|up|exec|dlx|x|create|init)\b"
        rf"|cargo{ARGS}(?:add|install|update|upgrade|generate-lockfile)\b"
        rf"|yarn\s*(?:$|[;&|\n])"
        rf"|(?:pip[\d.]*|poetry|pdm|pipenv|conda){ARGS}(?:install|add|update|sync)\b|pip-audit{ARGS}--fix\b)",
    ),
    (
        CHANGES,  # checked on the whole command, because echo and cat can write files
        rf"\b(?:rm|mv|cp|tee|truncate|unlink|git\s+(?:rm|checkout|restore)|sed\s[^;&|\n]*-i)\b[^;&|\n]*{FILES}"
        rf"|(?i:\b(?:Remove-Item|del|erase|Move-Item|Copy-Item|Set-Content|Add-Content|Clear-Content|Out-File)\b)[^;&|\n]*{FILES}"
        rf"|>\s*[^\s;&|]*{FILES}",
    ),
]


QUOTED = r"""'[^']*'|"(?:\\.|[^"\\])*\""""
SEGMENT = re.compile(rf"(?:{QUOTED}|\\.|[^'\"\\;&|\n])+")
# These only search or print, so a package manager named in their arguments is just text
READERS = {"grep", "egrep", "fgrep", "rg", "sed", "cat", "head", "tail", "wc", "ls", "echo", "printf", "which", "type"}
RUNS_TEXT = {"sh", "bash", "zsh", "xargs", "parallel", "eval", "source", "iex", "pwsh", "powershell"}


def without_text(command):
    """The command without the parts that only search or print, and without git's quoted messages."""
    segments = [segment.strip() for segment in SEGMENT.findall(command)]
    heads = [pathlib.PurePath(segment.split()[0]).name if segment else "" for segment in segments]
    leftover = SEGMENT.sub("", command)
    if RUNS_TEXT & set(heads) or re.search(r"\$\(|`|[<>]\(", command) or re.search(r"['\"\\]", leftover):
        return command  # the text may be run after all
    kept = (re.sub(QUOTED, "''", s) if head == "git" else s for s, head in zip(segments, heads) if head not in READERS)
    return "\n".join(kept)


# How each tool names an exact version
EXACT = {
    "npm": re.compile(r"((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)@(\d+\.\d+\.\d+)"),
    "pypi": re.compile(r"([A-Za-z0-9][\w.-]*)(?:\[[\w,.-]+\])?==(\d+(?:\.\d+)*)"),
    "cargo": re.compile(r"([A-Za-z0-9][\w-]*)@=(\d+\.\d+\.\d+)"),
}
ADD = {("bun", "add"): "npm", ("uv", "add"): "pypi", ("cargo", "add"): "cargo"}
FLAGS = {"--exact", "-E", "--dev", "-d", "-D"}
FLAGS_WITH_VALUE = {"--features", "-F", "--group"}
BUNX = ["bunx", "--minimum-release-age", "604800"]


def packages_to_check(command):
    """The (registry, name, version) list of one plain add command, or None if anything in it is unusual."""
    if re.search(r"[;&|`$<>(){}\n\\]", command):
        return None
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if words[:3] == BUNX and len(words) > 3:  # what follows are arguments to the tool itself
        registry, specs = "npm", words[3:4]
    elif tuple(words[:2]) in ADD:
        registry, specs, rest = ADD[tuple(words[:2])], [], iter(words[2:])
        for word in rest:
            if word in FLAGS_WITH_VALUE:
                next(rest, None)
            elif word not in FLAGS:
                specs.append(word)
    else:
        return None
    matches = [EXACT[registry].fullmatch(spec) for spec in specs]
    return [(registry, *match.groups()) for match in matches] if matches and all(matches) else None


def is_enterprise():
    root = pathlib.Path(os.environ.get("CLAUDE_PROJECT_DIR") or ".")
    files = (root / name for name in ("CLAUDE.md", ".claude/CLAUDE.md", "AGENTS.md"))
    return any(re.search(r"(?im)^\W*size:\W*enterprise", file.read_text("utf-8", "replace")) for file in files if file.is_file())


def guard_on():
    switch = os.environ.get("AIRLOCK_GUARD", "").lower()
    return switch == "on" or (switch != "off" and is_enterprise())


def fetch_reason(command):
    """None if every package is common and old enough, otherwise why the user must decide."""
    packages = packages_to_check(command)
    if packages is None:
        return FETCHES
    found = [f"{name} {version}: {', '.join(why)}" for registry, name, version in packages if (why := problems(registry, name, version))]
    if is_enterprise() and not any(MALWARE in f for f in found):
        return PACKAGE + "Enterprise project: every new package is your decision."
    return f"{PACKAGE}Unusual package, so you decide. {'; '.join(found)}." if found else None


def reads_env(tool, tool_input):
    if "command" in tool_input:  # Bash, PowerShell, Monitor
        return bool(READS_ENV.search(tool_input["command"].replace("\\\n", " ")))
    if tool in ("Read", "Grep"):
        targets = [tool_input.get(key) or "" for key in ("file_path", "path", "glob")]
        return any(
            re.fullmatch(ENV, re.split(r"[/\\]", target)[-1]) or re.search(rf"(?:^|[/\\]){CREDENTIALS}$", target)
            for target in targets
        )
    return False


def reason(tool, tool_input):
    if tool in ("Read", "Grep"):
        return None
    if "command" not in tool_input:
        parts = re.split(r"[/\\]", tool_input.get("file_path") or "")
        name = parts[-1]
        if parts[-2:] == [".cargo", "config.toml"]:
            return PACKAGE + "Cargo config: check for release-age or registry changes."
        if re.search(AUTORUN, "/".join(parts)):
            return AUTORUNS
        if re.fullmatch(ENV, name):
            return f"{name}: this can overwrite your local secrets."
        return f"{PACKAGE}{name}: check for dependency, pin, release-age or ignore-list changes." if re.fullmatch(FILES, name) else None
    command = tool_input["command"].replace("\\\n", " ")
    runs = without_text(command)
    for why, pattern in CHECKS:
        if match := re.search(pattern, command if why in (CHANGES, AUTORUNS) else runs):
            if why == FETCHES:
                why = fetch_reason(command.strip())
            # Name the part that matched, so a long script is not a guessing game
            return why and f"{why} Triggered by: `{' '.join(match.group(0).split())[:80]}`"
    return None


def main():
    event = json.load(sys.stdin)
    call = event["tool_name"], event["tool_input"]
    decision = "ask"
    why = reason(*call)
    if reads_env(*call):
        decision = "deny"
        why = "Env and credential files hold real secrets and are never read by agents. Use .env.example, or ask the user."
    elif why and MALWARE in why:
        decision = "deny"
        why += " Never install it; tell the user."
    elif not why or (why.startswith(PACKAGE) and not guard_on()):
        return
    elif event.get("permission_mode") == "bypassPermissions":
        # The docs do not promise that "ask" prompts in this mode, so refuse instead.
        decision = "deny"
        why += " Refused in bypassPermissions mode: ask the user to run it or to change mode."
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": f"[airlock] {why}",
    }}))


if __name__ == "__main__":
    main()
