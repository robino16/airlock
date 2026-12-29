# Docker

Pin every `FROM`, `COPY --from`, and compose image by its multi-platform digest, and keep the tag for readers:

```dockerfile
FROM oven/bun:1.5.0-slim@sha256:<DIGEST>
```

Copy `bunfig.toml` with the lock file, install from the lock file, and run as non-root.

## Trivy

Scan on a schedule, not in pull requests or releases, unless the user wants that ([updates.md](updates.md)). The scan is the `image` job in the scheduled scan templates.

- **Digest only, and no `trivy-action`:** attackers replaced Trivy releases and most action tags with malware in March 2026 ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
- **No Docker socket:** the template scans a saved archive instead.
- It fails only when a patch exists (`--ignore-unfixed`). Offer `--severity HIGH,CRITICAL` if that is too strict.
- If production runs another version than `main`, pull and scan the digest that runs there.

For each finding, propose in this order:

1. A newer base image.
2. For an application package, a normal upgrade, or the fast lane.
3. For a system package, upgrade only that one until the base image has the fix (Alpine: `apk upgrade --no-cache <pkg>`):

   ```dockerfile
   # CVE-2026-12345: remove when the base image includes the fix
   RUN apt-get update && apt-get install -y --only-upgrade libssl3 && rm -rf /var/lib/apt/lists/*
   ```

`.trivyignore` is for findings that cannot be fixed or do not apply, never for patched ones. Ask first, and add a reason and expiry:

```text
# won't fix upstream; the tool is never run in this image
CVE-2026-12345 exp:2027-06-30
```
