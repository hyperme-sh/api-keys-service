# API keys service

Standing engineering, deployment, tagging, and AI workflow rules live in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Product design, architecture, and the feature roadmap live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Do not restate those rules here.

## Local development

Read `README.md`. Preserve tenant, subject, and key-purpose authorization boundaries, smoke-session restrictions, and fail-closed revocation. Run `bash scripts/check-package.sh` with read access to pinned dependencies. Do not exercise live key/provider operations.

This service publishes container images to GHCR (`runtime`). Main-merge CI qualifies and pushes immutable `sha-<revision>` tags; it updates `:latest` only when the build still matches `main`. Version tags (`vX.Y.Z`) and Azure registry mirroring use the workflows documented in `README.md` and `docs/releasing.md`.