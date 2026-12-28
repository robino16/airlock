# Editors

Make each editor in use apply the project's own linter, formatter, and type checker. The check script stays the authority. Shared settings only, merged into existing files; personal ones, such as themes, stay out of the repository.

- **All:** `.editorconfig` for indentation and line endings.
- **VS Code:** `.vscode/settings.json` and `extensions.json`. Extensions are third-party code: recommend only official ones, such as `charliermarsh.ruff` and `ms-python.python`, and ask first.
- **Zed:** `.zed/settings.json`. Ruff and basedpyright work without extensions. basedpyright reads `[tool.pyright]`.
- **JetBrains:** share only code style and run configurations from `.idea/`.

For `bun lint` and `bun fmt`, check the current docs for editor support. If there is none, use an external formatter or task (`bun fmt --stdin-filepath`) and the commit hook.
