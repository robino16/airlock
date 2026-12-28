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
- `pip-audit`: uv's built-in `uv audit` is an alternative with one package fewer.
- `bandit`: needs a `[tool.bandit]` section. Skip findings per line, with a reason.
- `pyright`: the PyPI package downloads code from npm when it runs, outside uv's release age. Say so first. If the repository uses Bun, install it there instead.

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

## Keeping pip

Pin with hashes and use `pip install --require-hashes`. Check publish dates by hand.
