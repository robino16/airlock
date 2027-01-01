# Prints a Python 3.8+ from PATH or uv, or exits 1. Never downloads one. Used by hooks.json and guard-status.sh.
for p in python3 python "$(uv python find --system --no-project --no-config --no-python-downloads '>=3.8' 2>/dev/null)"; do
  "$p" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1 </dev/null && printf '%s\n' "$p" && exit 0
done
exit 1
