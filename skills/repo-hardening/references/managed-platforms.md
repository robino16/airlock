# Managed platforms: Fabric, Databricks, Synapse, Spark

The runtime comes with packages installed, such as `pyspark`, `pandas`, `pyarrow`, and `cryptography`. Overriding them can break the platform's own code. The app, usually a wheel, has to fit around them.

## Which packages to override

- **Platform packages** the runtime depends on: do not override. In `pyproject.toml`, give the wheel a lower bound that the runtime meets (`cryptography>=41.0`), not an exact pin. A wheel is a library, so a bounded range is allowed (rule 4). The lock file stays exact for development and tests.
- **Packages only the app uses:** pin and upgrade them as usual, also when the runtime has an older copy, as long as the runtime does not depend on that package.
- If you are unsure which is which, ask; the platform's runtime page lists what it ships.

## Vulnerabilities in platform packages

The fix belongs to the platform. Prefer, in order: a newer runtime version that has the fix, an override that the validation below shows is safe, and only then an accepted risk. Record it in `KNOWN_VULNERABILITIES.md` (format in `airlock:dependency-security`), ignore that one ID in the audit, and look again when the runtime is updated.

## Validate the wheel against the runtime

1. **Capture the runtime's versions** once per runtime version, from a notebook on that runtime: `%pip freeze`. Save it as `platform/<runtime>-<version>.txt` and commit it. Remove lines that point to local files (`pkg @ file:///...`).
2. **Install the wheel with those versions as constraints**, in a container with the runtime's Python version and the image pinned by digest:

   ```bash
   # validate-wheel.sh: run after building the wheel into dist/
   set -euo pipefail
   docker run --rm -v "$PWD:/src:ro" -w /src python:<PYTHON_VERSION>@sha256:<DIGEST> sh -c '
     pip install --quiet --only-binary :all: --constraint platform/<RUNTIME>.txt dist/*.whl &&
     pip check &&
     python -c "import <your_package>"'
   ```

   It fails when the wheel needs a version the runtime does not have, or when it would replace a platform package. A PowerShell version is the same `docker run` line.
3. Run it in the PR checks once the project has them. Update the constraints file when the platform moves to a new runtime.

This checks install and import, not the platform's behaviour. A run on the real runtime before release is still needed.
