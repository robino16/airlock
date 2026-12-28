# Python

**Install uv.** Give the user the command, with a version from <https://github.com/astral-sh/uv/releases>:

- Linux and macOS: `curl -LsSf https://astral.sh/uv/<VERSION>/install.sh | sh`
- Windows: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/<VERSION>/install.ps1 | iex"`

## Migrate to uv

1. Add the release age to `pyproject.toml` before the first lock.
2. Import and keep today's versions: `uv add -r requirements.in -c requirements.txt`, with `--dev` for development files. If nothing is fully pinned, ask for a `pip freeze` from a working environment to use with `-c`. For Poetry, move the metadata to `[project]` and take versions from `poetry.lock`.
3. Report version differences.
4. Replace the old commands everywhere: README, pipelines, Dockerfiles, hooks, editor settings.
5. When tests pass, ask before deleting the old files. If the host still needs `requirements.txt`, generate it with `uv export --locked`.

## Checks

Pinned dev dependencies, each recommended on its own when it fits:

- `ruff`: ask before removing black, flake8, or isort.
- `uv audit`: the default, built into uv, no package to add. It is a preview feature, so the templates pass `--preview-features audit-command`, and the pinned uv in the pipelines keeps it from changing until uv is upgraded. It has no `--all-groups`, so the dev warning covers only the default groups; add other groups to `default-groups` in `[tool.uv]` if they matter. Keep `pip-audit` if the project already uses it or the user prefers it (the commented body in the templates), and with pip: `pip-audit -r requirements.txt`.
- `bandit`: needs a `[tool.bandit]` section with `exclude_dirs = [".venv", "tests"]`, since the templates scan from the project root. Without it, bandit scans every installed package; with a narrower `-r` path, a wrong folder passes silently. Skip findings per line, with a reason.
- `pyright`: pin the exact version wherever it runs. If the repository has a `package.json`, add `pyright` there as an exact dev dependency, so the lock file and release age cover it, and run it from that folder with `bun x --no-install pyright -p <backend dir>`. Otherwise pin the PyPI `pyright` package: it downloads the npm package of the same version on first run, outside `uv.lock` and its hashes. Say so first. Without Node it also downloads Node; `pyright[nodejs]` uses a wheel instead.

## Type hints

```toml
[tool.ruff.lint]
extend-select = ["ANN"] # missing hints, and Any (ANN401)

[tool.ruff.lint.per-file-ignores]
"tests/**" = ["ANN"]

[tool.pyright]
typeCheckingMode = "strict" # existing projects: start with "standard"
```

In an existing project, show the number of findings first and let the user choose between fixing them and covering new code only.

## Code that runs on install

A package without a wheel runs its `setup.py` on your machine when uv builds it. Offer `no-build = true` under `[tool.uv]`: uv then installs wheels only. Packages that ship only source fail to install; allow those one at a time with `no-build-package`, after asking. A wheel can still contain a `.pth` file, which Python runs at every start, so the release age, the advisory check, and the vulnerability audit stay necessary.

## Keeping pip

Pin with hashes and use `pip install --require-hashes`. Check publish dates by hand.
