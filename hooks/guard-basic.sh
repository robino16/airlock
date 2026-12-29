# PreToolUse guard for machines without Python, run by hooks.json with bash 3.2 or later.
# It cannot look packages up, so it asks about every command that can fetch one, and it
# matches more loosely than guard.py: it may ask more often, but should never ask less.
# Uses only bash built-ins, so it works with an empty PATH.
# shortcut: matches the raw event text, like guard.py; install Python 3.8+ for the full guard.

IFS= read -r -d '' event
shopt -s nocasematch

field() { # the string value of "$1" in the event, with the common JSON escapes undone
  local re='"'"$1"'"[[:space:]]*:[[:space:]]*"(([^"\\]|\\.)*)"' value
  [[ $event =~ $re ]] || return 1
  value=${BASH_REMATCH[1]}
  value=${value//\\\"/\"}
  value=${value//\\n/$'\n'}
  value=${value//\\t/ }
  value=${value//\\\\/\\}
  printf '%s' "${value//\\$'\n'/ }"
}

guard_on() { # AIRLOCK_GUARD=on, or "Size: enterprise" in the project's Airlock section unless AIRLOCK_GUARD=off
  [[ $AIRLOCK_GUARD == on ]] && return 0
  [[ $AIRLOCK_GUARD == off ]] && return 1
  local file root=${CLAUDE_PROJECT_DIR:-.} nl=$'\n'
  local re="(^|$nl)[^[:alnum:]$nl]*size:[^[:alnum:]$nl]*enterprise"
  for file in "$root/CLAUDE.md" "$root/.claude/CLAUDE.md" "$root/AGENTS.md"; do
    [[ -f $file && $(<"$file") =~ $re ]] && return 0
  done
  return 1
}

decide() { # "package" asks only when the guard is on
  local decision=$1 why=$2
  if [[ $decision == package ]]; then
    guard_on || exit 0
    decision=ask why="Package change: $why"
  fi
  if [[ $decision == ask && $(field permission_mode) == bypassPermissions ]]; then
    decision=deny
    why="$why Refused in bypassPermissions mode: ask the user to run it or to change mode."
  fi
  printf '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "%s", "permissionDecisionReason": "[airlock basic] %s"}}\n' "$decision" "$why"
  exit 0
}

B='(^|[^[:alnum:]_.-])' # start of a word
END='([[:space:]]|$)'
FILES='(package\.json|bun\.lockb?|uv\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|pnpm-workspace\.yaml|pyproject\.toml|cargo\.(toml|lock)|\.?bunfig\.toml|uv\.toml|\.npmrc|\.trivyignore|\.gitleaksignore|requirements[[:alnum:]_.-]*\.txt)'
# Credentials that stealers look for; NOT_SECRET is taken out of the text first
CRED='(\.ssh[/\\][^[:space:]/\\;|&)<>]+|\.aws[/\\]credentials|\.azure[/\\][^[:space:];|&)<>]*token[^[:space:];|&)<>]*|\.kube[/\\]config|\.docker[/\\]config\.json|\.git-credentials|\.pypirc|[._]netrc|gh[/\\]hosts\.yml|gcloud[/\\](credentials|access_tokens)\.db|gcloud[/\\]application_default_credentials\.json|\.cargo[/\\]credentials(\.toml)?)'
NOT_SECRET='\.ssh[/\\](known_hosts|config|[^[:space:]/\\]*\.pub)([^[:alnum:]_.-]|$)|\.env\.(example|sample|template)'
# These run code by themselves: when a session or folder opens, on a git command, or in CI
AUTORUN='(\.claude[/\\]settings(\.local)?\.json|\.vscode[/\\]tasks\.json|\.cursor[/\\](hooks|mcp)\.json|\.gemini[/\\]settings\.json|\.codex[/\\](config\.toml|hooks\.json)|\.git[/\\]hooks[/\\]|\.github[/\\]workflows[/\\]|\.?mcp\.json)'
AUTORUNS="This changes agent settings, editor tasks, git hooks or CI workflows, which run code by themselves. Check for commands nobody asked for, and for changes to Airlock itself."
ENV_NAME="(\.env(\.[[:alnum:]_.-]+)?|\.envrc|local\.settings\.json|$CRED)"
ENV_TAIL="$ENV_NAME([[:space:]'\";|&)<>]|$)"
ENV_WORD="(^|[^[:alnum:]_.*-])$ENV_TAIL"
ENV_ARG="['\"]?([^[:space:];&|]*[/\\\\:'\"])?$ENV_TAIL" # one argument that names an env file
SAMPLE='\.env\.(example|sample|template)'
NOT_ENV="Env and credential files hold real secrets and are never read by agents. Use .env.example, or ask the user."

without_samples() { # $1 without the files that hold no secrets
  local text=$1
  while [[ $text =~ $NOT_SECRET ]]; do text=${text/${BASH_REMATCH[0]}/}; done
  printf '%s' "$text"
}
NO_PYTHON="Without Python, Airlock cannot look packages up, so it asks about every package command."

tool=$(field tool_name)

if [[ $tool == Read || $tool == Grep ]]; then
  for key in file_path path glob; do
    path=$(field "$key") || continue
    name=${path##*[/\\]}
    [[ $name =~ ^$ENV_NAME$ && ! $name =~ ^$SAMPLE ]] && decide deny "$NOT_ENV"
    [[ $(without_samples "$path") =~ (^|[/\\])$CRED$ ]] && decide deny "$NOT_ENV"
  done
  exit 0
fi

if [[ $tool == Write || $tool == Edit ]]; then
  path=$(field file_path) || exit 0
  name=${path##*[/\\]}
  dir=${path%[/\\]*}
  dir=${dir##*[/\\]}
  if [[ $path =~ $AUTORUN ]]; then
    decide ask "$AUTORUNS"
  elif [[ $dir == .cargo && $name == config.toml ]]; then
    decide package "Cargo config: check for release-age or registry changes."
  elif [[ $name =~ ^$ENV_NAME$ && ! $name =~ ^$SAMPLE ]]; then
    decide ask "$name: this can overwrite your local secrets."
  elif [[ $name =~ ^$FILES$ ]]; then
    decide package "$name: check for dependency, pin, release-age or ignore-list changes."
  fi
  exit 0
fi

command=$(field command) || exit 0

# Env and credential files, with the sample files and public keys taken out first
text=$(without_samples "$command")
for pattern in \
  "$B(cat|bat|less|more|head|tail|tac|nl|cut|sort|uniq|diff|strings|xxd|od|base64|jq|paste|tee|vim?|nano|source|git[[:space:]]+(show|diff|add|cat-file|blame)|get-content|gc|type|readall(text|lines|bytes)|readlines)[^;&|]*$ENV_WORD" \
  "$B(e|f)?(grep|rg|sed|awk)[[:space:]]+(-[^[:space:]]+[[:space:]]+)*('[^']*'|\"[^\"]*\"|[^-[:space:]'\"][^[:space:]]*)([[:space:]]+[^;&|[:space:]]+)*[[:space:]]+$ENV_ARG" \
  "$B(cp|mv|scp|rsync|copy-item|move-item|copy|move)[[:space:]]+(-[^[:space:]]+[[:space:]]+)*$ENV_ARG[[:space:]]*[^[:space:];&|]" \
  "$B(select-string|sls)[[:space:]][^;&|]*(-path[[:space:]]+$ENV_ARG|[[:space:]]$ENV_ARG[[:space:]]*($|[;&|)]))" \
  "(^|[^<])<[[:space:]]*$ENV_ARG|@$ENV_ARG"; do
  [[ $text =~ $pattern ]] && decide deny "$NOT_ENV"
done

pattern="uv_exclude_newer|uv_no_config|uv_config_file|--exclude-newer|minimum-?release-?age|min-release-age|publish[-_]age|$B(uv|bun)[^;&|]*(--no-config|--config-file|--trust|pm[[:space:]]+trust)|${B}pnpm[^;&|]*approve-builds"
[[ $command =~ $pattern ]] && decide ask "This overrides the minimum release age or trusts install scripts."

pattern="$B(curl|wget)[^;&]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z)?sh$END|<\([[:space:]]*(curl|wget)|$B(irm|iwr|invoke-restmethod|invoke-webrequest)[^[:alnum:]].*\|[[:space:]]*(iex|invoke-expression)|$B(iex|invoke-expression)[^[:alnum:]].*(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring)"
[[ $command =~ $pattern ]] && decide ask "This runs a script straight from the internet."

pattern="$B(claude|codex|gemini)[^;&|]*(mcp[[:space:]]+add|plugins?[[:space:]]+(install|i|update|marketplace)|extensions?[[:space:]]+(install|update))|$B(code|cursor)[^;&|]*--(install-extension|add-mcp)"
[[ $command =~ $pattern ]] && decide ask "This adds third-party code that runs with your permissions: an MCP server, plugin or extension."

pattern="--no-verify|core\.hookspath([[:space:]]+[^-[:space:]]|=)|${B}git[^;&|]*commit[^;&|]*[[:space:]]-[a-z]*n[a-z]*$END"
[[ $command =~ $pattern ]] && decide ask "This skips or replaces the git hooks."

pattern="$B(rm|mv|cp|tee|truncate|unlink|ln|chmod|sed|git[[:space:]]+(rm|checkout|restore)|remove-item|del|erase|move-item|copy-item|set-content|add-content|clear-content|out-file|new-item)[^[:alnum:]_-][^;&|]*$AUTORUN|>[[:space:]]*[^[:space:];&|]*$AUTORUN"
[[ $command =~ $pattern ]] && decide ask "$AUTORUNS"

# Package questions last, so they never hide one that always asks
for pattern in \
  "$B(npx|pnpx|bunx|uvx|pipx)(\.(cmd|exe|ps1))?$END" \
  "${B}bun[^;&|]*[[:space:]](add|a|x|update|upgrade|create|audit[[:space:]]+fix)$END" \
  "${B}bun[[:space:]]+(install|i)([[:space:]]+-[^[:space:]]+)*[[:space:]]+[^-[:space:];&|>0-9]" \
  "${B}uv[^;&|]*[[:space:]](add|pip[[:space:]]+(install|sync)|tool[[:space:]]+(install|run|upgrade)|--with[^[:space:]]*|--upgrade[^[:space:]]*|-u)$END" \
  "$B(npm|pnpm|yarn)[^;&|]*[[:space:]](install|i|add|update|upgrade|up|exec|dlx|x|create|init)$END" \
  "${B}yarn[[:space:]]*($|[;&|])" \
  "${B}cargo[^;&|]*[[:space:]](add|install|binstall|update|upgrade|generate-lockfile)$END" \
  "$B(pip[0-9.]*|poetry|pdm|pipenv|conda|mamba)[^;&|]*[[:space:]](install|add|update|sync)$END" \
  "${B}pip-audit[^;&|]*--fix"; do
  [[ $command =~ $pattern ]] && decide package "This can fetch third-party packages. Approve only if you agreed to this exact package and version. $NO_PYTHON"
done

pattern="$B(rm|mv|cp|tee|truncate|unlink|sed|git[[:space:]]+(rm|checkout|restore)|remove-item|del|erase|move-item|copy-item|set-content|add-content|clear-content|out-file)[^[:alnum:]_-][^;&|]*$FILES|>[[:space:]]*[^[:space:];&|]*$FILES"
[[ $command =~ $pattern ]] && decide package "This changes a dependency manifest, lock file, release-age config or ignore list."

exit 0
