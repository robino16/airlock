# Runs at session start. Says so when the guard is off, so nobody thinks they are protected when they are not.
# Prints nothing when the guard is on.

if [ "$AIRLOCK_GUARD" = off ]; then
  why="AIRLOCK_GUARD is off"
elif ! (. "$CLAUDE_PLUGIN_ROOT/hooks/find-python.sh") >/dev/null; then
  why="no Python 3.8 or later was found. Install Python, or run: uv python install"
else
  exit 0
fi

printf '{"systemMessage": "Airlock guard is off: %s.", "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "The Airlock guard is off: %s. Nothing blocks package commands or reads of secret files, so follow the Airlock rules yourself. Without Python, look packages up through the registry APIs in the airlock:dependency-security skill."}}\n' "$why" "$why"
