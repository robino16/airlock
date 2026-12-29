# JavaScript and TypeScript

**Install Bun** (1.5.0+ for `lint`, `fmt`, `check`). Give the user the command:

- Linux and macOS: `curl -fsSL https://bun.com/install | bash -s "bun-v1.5.0"`
- Windows: `iex "& {$(irm https://bun.com/install.ps1)} -Version 1.5.0"`

## Migrate to Bun

For a team that stays on Node, or already knows pnpm, offer pnpm as the smaller step: same release age and lock file control, and it skips dependency install scripts by default. Then follow "Keeping npm or pnpm".

1. Add `bunfig.toml` with the release age, and `"trustedDependencies": []` in `package.json`, before the first install.
2. Run `bun install` with the old lock file in place. Bun converts it and keeps the versions. It cannot convert an npm lock file with `lockfileVersion` 1: stop and ask, because everything would be resolved again.
3. Report version differences between the two lock files.
4. Replace the old commands everywhere: package scripts, README, pipelines, Dockerfiles, hooks, editor tasks, `packageManager`/`engines`. `npm test` becomes `bun run test`; `bun test` is Bun's own runner.
5. When build and tests pass, ask before deleting the old lock file.

**Runtime,** only if chosen. It depends on where the app runs:

- **Container** (Azure Container Apps, Kubernetes, Cloud Run): Bun fits well. The pinned `oven/bun` base image is the whole runtime ([docker.md](docker.md)).
- **Platform that supplies the runtime** (App Service built-in stacks, Azure Functions, most serverless hosts): check that it offers Bun; usually keep Node there. Bun can still install packages and run tests locally.

Either way, check native addons and `node:` modules against <https://bun.com/docs/runtime/nodejs-compat>.

## Bun's own tools

Bun 1.5.0 or later is recommended, not required: `bun lint`, `bun fmt`, and `bun check` can replace ESLint, Prettier, and their plugins, which means fewer packages to trust. On an older Bun, keep the current tools and recommend the upgrade once.

- Upgrade with the install command above and an exact version. `bun upgrade` takes the newest release, whatever its age. Update the version in pipelines, Dockerfiles, and `packageManager` too.
- `bun lint` reads ESLint and oxlint config, `bun fmt` reads Prettier config; keep those files. `--doctor` on either lists the packages you can remove.
- `bun check` replaces `tsc --noEmit`.
- `bun test` runs most Jest suites. Keep the old runner until the same number of tests pass.
- Compare with the old tool first, and keep a mass reformat in its own commit.

## TypeScript

- New projects: `"strict": true` in `tsconfig.json`. `bun lint` warns about `any` by default; make `@typescript-eslint/no-explicit-any` an error.
- Existing JavaScript: set `allowJs`, then convert file by file, starting with critical code. Do not silence errors with `any` or `@ts-ignore`; list what is left.

## Keeping npm or pnpm

**pnpm:** use the `pnpm-workspace.yaml` from `airlock:dependency-security`. The pipeline and check script use `pnpm install --frozen-lockfile`, the project's scripts, and `pnpm audit` (`--prod` for production). The template's malware check reads `bun audit`; with pnpm, rely on the release age and the scheduled scan, and say so.

**npm:** use the `.npmrc` from `airlock:dependency-security`. Offer `ignore-scripts=true`, which also skips the project's own pre and post scripts. The pipeline and check script use `npm ci`, the project's scripts, and `npm audit` (`--omit=dev` for production). Its `--json` output marks known malware with CWE-506 too.
