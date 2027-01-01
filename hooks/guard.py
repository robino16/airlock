"""Airlock guard: a Claude Code hook that runs before each Bash, PowerShell, Read, Grep, Write and Edit call.

Claude Code sends the tool call as JSON on stdin. The guard answers in one of three ways:
    nothing   the call goes ahead as usual
    "ask"     Claude Code asks you first, and shows you the reason
    "deny"    the call is refused, and the agent sees the reason

Refused:  reading .env and credential files, and installing a package version known to be malware.
Asked:    installing packages, changing package or lock files, changing files that run code by themselves
          (agent settings, git hooks, CI workflows, MCP configs), skipping git hooks, running a script from the
          internet, overriding the minimum release age, and installing plugins, MCP servers or extensions.

What it touches:
    reads     the tool call on stdin, and the project's CLAUDE.md or AGENTS.md, to look for "Size: enterprise"
    writes    nothing
    network   only for a plain "bun add", "uv add" or "cargo add" of exact versions: package_info.py looks them up
              on registry.npmjs.org, api.npmjs.org, pypi.org, pypistats.org, crates.io and api.osv.dev

Turn it off with AIRLOCK_GUARD=off in settings.json "env". hooks.json then does not start this file at all.

shortcut: reads the command text, so code inside scripts, aliases, inline script dependencies and
searches of a whole folder get past it. Use a sandbox if you need a hard boundary.
"""

import json
import os
import pathlib
import re
import shlex
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "skills/dependency-security/scripts"))
from package_info import MALWARE, problems


# ---------------------------------------------------------------------------------------------------------------
# What the guard looks for. Program names are lowercase, without .exe, .cmd or .ps1.
# ---------------------------------------------------------------------------------------------------------------

# Files with real secrets, by name. Samples such as .env.example are meant to be read.
SECRET_FILE_NAMES = {".env", ".envrc", "local.settings.json", ".git-credentials", ".pypirc", ".netrc", "_netrc"}
SAMPLE_ENDINGS = {"example", "sample", "template"}  # .env.example, .env.sample, .env.template

# Credential files that stealers look for, by the end of their path.
SECRET_PATHS = [
    ".aws/credentials",
    ".kube/config",
    ".docker/config.json",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    "gh/hosts.yml",
    "gcloud/credentials.db",
    "gcloud/access_tokens.db",
    "gcloud/application_default_credentials.json",
]
# Everything in .ssh is treated as a private key, except these and *.pub files.
SSH_FILES_WITHOUT_SECRETS = {"known_hosts", "config"}

# Programs that print, copy or open the files they are given.
READ_PROGRAMS = {
    "cat", "bat", "less", "more", "head", "tail", "tac", "nl", "cut", "sort", "uniq", "diff", "strings", "xxd",
    "od", "base64", "jq", "paste", "tee", "vi", "vim", "nano",
    "get-content", "gc", "type", "readalltext", "readalllines", "readallbytes", "readlines",  # PowerShell and .NET
}
# Programs whose first plain argument is a search pattern, not a file.
SEARCH_PROGRAMS = {"grep", "egrep", "fgrep", "rg", "sed", "awk", "select-string", "sls"}
PATTERN_FLAGS = {"-e", "--regexp", "-pattern"}  # the pattern given as a flag instead
# Programs that copy their first file somewhere else.
COPY_PROGRAMS = {"cp", "mv", "scp", "rsync", "copy-item", "move-item", "copy", "move"}
GIT_READS = {"show", "diff", "add", "cat-file", "blame"}

# Programs that change, move or delete the files they are given. sed only with -i, git only with these subcommands.
WRITE_PROGRAMS = {
    "rm", "mv", "cp", "tee", "truncate", "unlink", "ln", "chmod",
    "remove-item", "del", "erase", "move-item", "copy-item", "set-content", "add-content", "clear-content",
    "out-file", "new-item",
}
GIT_WRITES = {"rm", "checkout", "restore"}

# Files that run code by themselves: when a session or folder opens, on a git command, or in CI.
AUTORUN_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".vscode/tasks.json",
    ".cursor/hooks.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    "mcp.json",
    ".mcp.json",
]
AUTORUN_FOLDERS = [".git/hooks/", ".github/workflows/"]

# Files that decide which packages get installed, how old they must be, and which findings are ignored.
PACKAGE_FILES = {
    "package.json", "package-lock.json", "bun.lock", "bun.lockb", "bunfig.toml", ".bunfig.toml", ".npmrc",
    "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml",
    "pyproject.toml", "uv.lock", "uv.toml",
    "Cargo.toml", "Cargo.lock",
    ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", ".gitleaksignore",
}  # and requirements*.txt

# Programs that always fetch a package.
PACKAGE_RUNNERS = {"npx", "pnpx", "bunx", "uvx", "pipx"}
# After a package manager's name, these words fetch packages, such as "npm install" or "uv pip install".
NODE_FETCHES = ["install", "i", "add", "update", "upgrade", "up", "exec", "dlx", "x", "create", "init"]
PYTHON_FETCHES = ["install", "add", "update", "sync"]
PACKAGE_FETCHES = {
    "npm": NODE_FETCHES,
    "pnpm": NODE_FETCHES,
    "yarn": NODE_FETCHES,
    "bun": ["add", "a", "x", "update", "upgrade", "create", "audit fix"],  # and "bun install <name>", below
    "uv": [
        "add", "pip install", "pip sync", "tool install", "tool run", "tool upgrade",
        "--with", "--with-editable", "--with-requirements", "--upgrade", "--upgrade-package", "-U", "-P",
    ],
    "cargo": ["add", "install", "binstall", "update", "upgrade", "generate-lockfile"],
    "pip": PYTHON_FETCHES,
    "poetry": PYTHON_FETCHES,
    "pdm": PYTHON_FETCHES,
    "pipenv": PYTHON_FETCHES,
    "conda": PYTHON_FETCHES,
    "mamba": PYTHON_FETCHES,
    "pip-audit": ["--fix"],
}

# After these names, these words add third-party code that runs with your permissions.
PLUGIN_INSTALLS = {
    "claude": ["mcp add", "plugin install", "plugin i", "plugin update", "plugin marketplace add", "plugin marketplace update",
               "plugins install", "plugins update"],
    "codex": ["mcp add", "plugin install", "plugins install"],
    "gemini": ["mcp add", "extensions install", "extensions update", "extension install"],
    "code": ["--install-extension", "--add-mcp"],
    "cursor": ["--install-extension", "--add-mcp"],
}

# Settings that switch off or loosen the minimum release age, or trust install scripts.
RELEASE_AGE_SETTINGS = [
    "UV_EXCLUDE_NEWER", "UV_NO_CONFIG", "UV_CONFIG_FILE", "--exclude-newer",
    "INCOMPATIBLE_PUBLISH_AGE", "MIN_PUBLISH_AGE", "min-publish-age", "incompatible-publish-age",
    "--config.minimum-release-age", "--config.minimumReleaseAge",
]
RELEASE_AGE_FLAG, RELEASE_AGE_SECONDS = "--minimum-release-age", "604800"  # 7 days; any other value asks
INSTALL_SCRIPT_TRUST = {
    "uv": ["--no-config", "--config-file"],
    "bun": ["--trust", "pm trust"],
    "pnpm": ["approve-builds"],
}

# A download and a shell in one command line: "curl ... | sh", "bash <(curl ...)", "irm ... | iex".
DOWNLOADERS = {"curl", "wget", "irm", "iwr", "invoke-restmethod", "invoke-webrequest", "downloadstring"}
SHELLS = {"sh", "bash", "zsh", "iex", "invoke-expression"}

# These run text as a command, so text in quotes is checked as commands too.
RUNS_TEXT = {"sh", "bash", "zsh", "eval", "source", "iex", "invoke-expression", "pwsh", "powershell", "xargs", "parallel"}
RUNS_TEXT_SIGNS = ["$(", "`", "<(", ">("]

# These only search or print, so a package manager or setting named in their arguments is just text.
PRINT_PROGRAMS = {"grep", "egrep", "fgrep", "rg", "sed", "cat", "head", "tail", "wc", "ls", "echo", "printf", "which", "type"}


# ---------------------------------------------------------------------------------------------------------------
# What the user sees
# ---------------------------------------------------------------------------------------------------------------

NOT_SECRETS = "Env and credential files hold real secrets and are never read by agents. Use .env.example, or ask the user."
AUTORUNS = (
    "This changes agent settings, editor tasks, git hooks or CI workflows, which run code by themselves."
    " Check for commands nobody asked for, and for changes to Airlock itself."
)
FETCHES = "Package change: This can fetch third-party packages. Approve only if you agreed to this exact package and version."
CHANGES = "Package change: This changes a dependency manifest, lock file, release-age config or ignore list."
RELEASE_AGE = "This overrides the minimum release age or trusts install scripts."
INTERNET_SCRIPT = "This runs a script straight from the internet."
PLUGIN = "This adds third-party code that runs with your permissions: an MCP server, plugin or extension."
GIT_HOOKS = "This skips or replaces the git hooks."


# ---------------------------------------------------------------------------------------------------------------
# Reading a command line
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class Command:
    """One command of a command line, such as `npm install zod` in `cd app && npm install zod > log.txt`."""

    words: list = field(default_factory=list)
    reads_from: list = field(default_factory=list)  # files after <
    writes_to: list = field(default_factory=list)  # files after > or >>

    @property
    def program(self):
        """The first word that is not a variable, such as npm in `CI=1 npm install`."""
        plain = [word for word in self.words if not re.match(r"\w+=", word)]
        return program_name(plain[0]) if plain else ""

    @property
    def args(self):
        plain = [word for word in self.words if not re.match(r"\w+=", word)]
        return plain[1:]


def program_name(word):
    """C:\\tools\\npx.cmd -> npx, pip3.12 -> pip, [IO.File]::ReadAllText -> readalltext"""
    name = re.split(r"[/\\]|::", word)[-1].lower()
    name = re.sub(r"\.(exe|cmd|ps1|bat)$", "", name)
    return "pip" if re.fullmatch(r"pip[\d.]*", name) else name


def split_commands(text):
    """The commands in a command line, split at ; && || | & and new lines. Quotes are removed, backslashes kept."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars="();<>|&\n")
    lexer.whitespace_split = True
    lexer.whitespace = " \t\r"
    lexer.escape = ""  # keep backslashes, for Windows paths
    try:
        tokens = list(lexer)
    except ValueError:  # unbalanced quotes: read it again without them
        return split_commands(without_quotes(text))

    commands, current, redirect = [], Command(), None
    for token in tokens:
        is_operator = set(token) <= set("();<>|&\n")
        if redirect is not None and not is_operator:
            redirect.append(token)
            redirect = None
        elif is_operator and ("<" in token or ">" in token):
            if current.words and current.words[-1].isdigit():
                current.words.pop()  # the 2 in 2>&1
            redirect = current.reads_from if "<" in token and "<<" not in token else current.writes_to
        elif is_operator and set(token) & set(";|&\n"):
            commands.append(current)
            current, redirect = Command(), None
        elif not is_operator:
            current.words.append(token)
        # a token of only ( and ) is left out, so (cd app && npm install) reads as two commands
    commands.append(current)
    return [command for command in commands if command.words or command.reads_from or command.writes_to]


def without_quotes(text):
    """The line with quotes and $( ) turned into command breaks, so `bash -c "npm install x"` shows npm install."""
    return re.sub(r"\$\(|[\"'`()]", " ; ", text)


def commands_in(text):
    """Every command in a command line. Text in quotes counts too if something in the line may run it."""
    text = text.replace("\\\n", " ")
    commands = split_commands(text)
    runs_text = any(command.program in RUNS_TEXT for command in commands) or any(sign in text for sign in RUNS_TEXT_SIGNS)
    return commands + split_commands(without_quotes(text)) if runs_text else commands


def words_after(words, start, phrases):
    """The first phrase, such as "pip install", that appears in the words after position start, or None."""
    later = " " + " ".join(word.split("=")[0] if word.startswith("-") else word for word in words[start + 1:]) + " "
    return next((phrase for phrase in phrases if f" {phrase} " in later), None)


def find_phrase(command, table):
    """"npm install" if the command has npm followed later by install, from a table like PACKAGE_FETCHES."""
    if command.program in PRINT_PROGRAMS:
        return None
    for position, word in enumerate(command.words):
        name = program_name(word)
        phrase = words_after(command.words, position, table.get(name, []))
        if phrase:
            return f"{name} {phrase}"
    return None


# ---------------------------------------------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------------------------------------------

def path_parts(path):
    return [part for part in re.split(r"[/\\]", path.strip("'\"")) if part]


def is_secret_file(path):
    parts = path_parts(path)
    if not parts:
        return False
    name = parts[-1].split(":")[-1]  # git show HEAD:.env
    joined = "/" + "/".join(parts)
    if name in SECRET_FILE_NAMES:
        return True
    if name.startswith(".env.") and name.split(".")[2] not in SAMPLE_ENDINGS:
        return True
    if any(joined.endswith("/" + secret) for secret in SECRET_PATHS):
        return True
    if len(parts) > 1 and parts[-2] == ".ssh":
        return name not in SSH_FILES_WITHOUT_SECRETS and not name.endswith(".pub")
    return len(parts) > 1 and parts[-2] == ".azure" and "token" in name


def is_autorun_file(path):
    joined = "/" + "/".join(path_parts(path))
    return any(joined.endswith("/" + name) for name in AUTORUN_FILES) or any("/" + folder in joined for folder in AUTORUN_FOLDERS)


def is_package_file(path):
    name = (path_parts(path) or [""])[-1]
    return name in PACKAGE_FILES or (name.startswith("requirements") and name.endswith(".txt"))


def files_read(command):
    """The files a command prints or copies, as far as its words show."""
    program, args = command.program, command.args
    files = command.reads_from + [word[1:] for word in command.words if word.startswith("@")]  # curl -d @.env
    plain = [word for word in args if not word.startswith("-")]
    if program in READ_PROGRAMS:
        files += args
    elif program in SEARCH_PROGRAMS:
        lowered = [word.lower() for word in args]
        flag = next((f for f in PATTERN_FLAGS if f in lowered), None)
        if flag:  # grep -e KEY .env: drop the flag and its pattern
            index = lowered.index(flag)
            files += args[:index] + args[index + 2:]
        else:  # grep KEY .env: the first plain word is the pattern
            files += plain[1:]
    elif program in COPY_PROGRAMS:
        files += plain[:1]
    elif program == "git" and args and args[0] in GIT_READS:
        files += args[1:]
    return files


def files_changed(command):
    """The files a command writes, moves or deletes, as far as its words show."""
    program, args = command.program, command.args
    files = list(command.writes_to)
    if (
        program in WRITE_PROGRAMS
        or (program == "sed" and any(word.startswith("-i") or word == "--in-place" for word in args))
        or (program == "git" and args and args[0] in GIT_WRITES)
    ):
        files += args
    return files


# ---------------------------------------------------------------------------------------------------------------
# Checks. Each one returns the part of the command that triggered it, or None.
# ---------------------------------------------------------------------------------------------------------------

def overrides_release_age(command):
    if command.program in PRINT_PROGRAMS:
        return None
    for position, word in enumerate(command.words):
        setting = next((s for s in RELEASE_AGE_SETTINGS if s in word), None)
        if setting:
            return setting
        if word.split("=")[0] == RELEASE_AGE_FLAG:
            value = word.split("=")[1] if "=" in word else (command.words[position + 1:] or [""])[0]
            if value != RELEASE_AGE_SECONDS:
                return word
    return find_phrase(command, INSTALL_SCRIPT_TRUST)


def installs_plugin(command):
    return find_phrase(command, PLUGIN_INSTALLS)


def skips_git_hooks(command):
    if command.program != "git":
        return None
    args = command.args
    for position, word in enumerate(args):
        if word == "--no-verify":
            return "git --no-verify"
        if word.lower().startswith("core.hookspath="):
            return "git -c core.hooksPath"
        if word.lower() == "core.hookspath" and args[position + 1:] and not args[position + 1].startswith("-"):
            return "git config core.hooksPath"  # setting it, not reading it with --get
    if args and args[0] == "commit" and any(re.fullmatch(r"-[a-z]*n[a-z]*", word) for word in args):
        return "git commit -n"
    return None


def changes_autorun_file(command):
    return next((path for path in files_changed(command) if is_autorun_file(path)), None)


def fetches_package(command):
    found = find_phrase(command, PACKAGE_FETCHES)
    if found:
        return found
    words = [program_name(word) for word in command.words]
    if command.program not in PRINT_PROGRAMS and PACKAGE_RUNNERS & set(words):
        return next(word for word in words if word in PACKAGE_RUNNERS)
    if command.program == "yarn" and not command.args:
        return "yarn"  # yarn on its own installs
    if command.program == "bun" and command.args[:1] in (["install"], ["i"]):
        names = [word for word in command.args[1:] if not word.startswith("-")]
        return f"bun install {names[0]}" if names else None  # plain bun install uses the lock file
    return None


def changes_package_file(command):
    return next((path for path in files_changed(command) if is_package_file(path)), None)


def runs_internet_script(commands):
    words = {program_name(word) for command in commands if command.program not in PRINT_PROGRAMS for word in command.words}
    downloader, shell = DOWNLOADERS & words, SHELLS & words
    return f"{min(downloader)} ... {min(shell)}" if downloader and shell else None


# ---------------------------------------------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------------------------------------------

# Checked in this order, and the first one that matches decides.
COMMAND_CHECKS = [
    (RELEASE_AGE, overrides_release_age),
    (PLUGIN, installs_plugin),
    (GIT_HOOKS, skips_git_hooks),
    (AUTORUNS, changes_autorun_file),
    (FETCHES, fetches_package),
    (CHANGES, changes_package_file),
]

# How each tool names an exact version
EXACT = {
    "npm": re.compile(r"((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)@(\d+\.\d+\.\d+)"),  # zod@4.0.0, @types/node@26.6.12
    "pypi": re.compile(r"([A-Za-z0-9][\w.-]*)(?:\[[\w,.-]+\])?==(\d+(?:\.\d+)*)"),  # httpx==0.28.1, httpx[http2]==0.28.1
    "cargo": re.compile(r"([A-Za-z0-9][\w-]*)@=(\d+\.\d+\.\d+)"),  # serde@=1.0.230
}
ADD = {("bun", "add"): "npm", ("uv", "add"): "pypi", ("cargo", "add"): "cargo"}
FLAGS = {"--exact", "-E", "--dev", "-d", "-D"}
FLAGS_WITH_VALUE = {"--features", "-F", "--group"}
BUNX = ["bunx", "--minimum-release-age", RELEASE_AGE_SECONDS]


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
    """True if the project's CLAUDE.md or AGENTS.md has a line like "Size: enterprise"."""
    root = pathlib.Path(os.environ.get("CLAUDE_PROJECT_DIR") or ".")
    files = (root / name for name in ("CLAUDE.md", ".claude/CLAUDE.md", "AGENTS.md"))
    return any(re.search(r"(?im)^\W*size:\W*enterprise", file.read_text("utf-8", "replace")) for file in files if file.is_file())


def fetch_reason(command):
    """None if every package is common and old enough, otherwise why the user must decide."""
    packages = packages_to_check(command)
    if packages is None:
        return FETCHES
    found = [f"{name} {version}: {', '.join(why)}" for registry, name, version in packages if (why := problems(registry, name, version))]
    if is_enterprise() and not any(MALWARE in f for f in found):
        return "Package change: Enterprise project: every new package is your decision."
    return f"Package change: Unusual package, so you decide. {'; '.join(found)}." if found else None


def reads_env(tool, tool_input):
    """True if the call reads an env or credential file."""
    if "command" in tool_input:  # Bash, PowerShell, Monitor
        return any(is_secret_file(path) for command in commands_in(tool_input["command"]) for path in files_read(command))
    if tool in ("Read", "Grep"):
        return any(is_secret_file(tool_input.get(key) or "") for key in ("file_path", "path", "glob"))
    return False


def file_reason(path):
    """Why a Write or Edit of this file needs a question, or None."""
    parts = path_parts(path)
    if parts[-2:] == [".cargo", "config.toml"]:
        return "Package change: Cargo config: check for release-age or registry changes."
    if is_autorun_file(path):
        return AUTORUNS
    if is_secret_file(path):
        return f"{parts[-1]}: this can overwrite your local secrets."
    if is_package_file(path):
        return f"Package change: {parts[-1]}: check for dependency, pin, release-age or ignore-list changes."
    return None


def reason(tool, tool_input):
    """Why this call needs a question, or None."""
    if tool in ("Read", "Grep"):
        return None
    if "command" not in tool_input:
        return file_reason(tool_input.get("file_path") or "")
    commands = commands_in(tool_input["command"])
    found = runs_internet_script(commands)
    if found:
        return f"{INTERNET_SCRIPT} Triggered by: `{found}`"
    for why, check in COMMAND_CHECKS:
        for command in commands:
            found = check(command)
            if found:
                if why == FETCHES:
                    why = fetch_reason(tool_input["command"].strip())
                # Name the part that matched, so a long script is not a guessing game
                return why and f"{why} Triggered by: `{found[:80]}`"
    return None


def main():
    event = json.load(sys.stdin)
    call = event["tool_name"], event["tool_input"]
    decision = "ask"
    why = reason(*call)
    if reads_env(*call):
        decision = "deny"
        why = NOT_SECRETS
    elif why and MALWARE in why:
        decision = "deny"
        why += " Never install it; tell the user."
    elif not why:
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
