# Python Azure Functions

The platform installs from `requirements.txt` with pip, not uv.

**Ask:** "I see this is a function app. Do you want to use uv locally, and compile a locked requirements.txt during deployment?" Yes, in the pipeline · Yes, but commit the file · Keep pip

```bash
uv export --locked --no-dev --no-emit-project --output-file requirements.txt
```

This pins everything with hashes, which pip then enforces.

- **In the pipeline:** run it before packaging. Ignore the file in git, and check that `.funcignore` does not exclude it. Publishing from a laptop needs the same command; put it in the README.
- **Committed:** in the PR checks, run the export and then `git diff --exit-code requirements.txt`.

**Build:** Azure's default remote build installs after your checks and stops after 60 seconds. For controlled releases, turn it off and install in the pipeline, on Linux with the app's Python version, so that the tested zip is the deployed one:

```bash
uv pip install --require-hashes --target .python_packages/lib/site-packages -r requirements.txt
```
