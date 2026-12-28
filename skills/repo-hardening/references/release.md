# Releases

Production is where real users and real data are, so the code that runs there must be quality controlled. Compare the existing setup with this list, show the gaps, and change only what the user chooses. Airlock does not ship a release pipeline: the platform and its limits decide how it is built.

Package control (release age, pins, lock files) applies to every project, side projects too. The rest is for production apps and enterprise apps.

## Environments

- **Keep test and production separate** in a production app. The team decides how many more (dev, staging) and whether a branch such as `main` deploys to them automatically.
- **Test uses test data.** Do not copy production personal data into test unless it is anonymized. Test and production get their own secrets and identities.
- A side project may have production only; mention separate environments when it gets real users.

## Promotion to production

- **A person approves what reaches production,** one of two ways, and the user picks:
  - An approval gate before the deploy: a GitHub environment with reviewers, or an Azure DevOps environment with an approval check. The user sets this in the web interface.
  - For continuous deployment: a required review on a protected branch that deploys, with the PR checks as required status checks. Nobody can push to it directly or skip the review.

  Advise against any path that deploys unreviewed code to production, also for security fixes: the fast lane makes a fix quicker, not unreviewed.
- **Give every build a unique ID,** such as the build number or commit SHA, and deploy by digest or SHA-256, never by a tag such as `latest`.
- **Promote the artifact that was tested,** when the setup allows: copy the image by digest from the test registry to the production one. Where it does not, such as one registry per environment in separate networks, recommend the closest option and let the user choose: an approved import step that copies by digest, or a rebuild from the same commit and lock files, with the build ID recorded on both. Do not force it.
- Do not make releases wait for a vulnerability scan; the scheduled scan covers it ([updates.md](updates.md)). Scan once before the first release. Offer a blocking scan only if the user wants one.

## Agents near production

- **Let agents work in a sandbox or dev container,** such as Claude Code's sandbox or a `.devcontainer`, once the app runs in production. A package or repository that gets past every check then finds no SSH keys, cloud tokens, or production access to steal. Recommend it; the user decides how.
- **No production credentials on the machine where an agent works.** Deploys use the pipeline's short-lived identity (below), not a developer's keys.

## Also

- Keep the last good digest for rollback.
- Protect version tags.
- Use OIDC or workload identity instead of stored keys, only in the deploy job, separate from the build.
