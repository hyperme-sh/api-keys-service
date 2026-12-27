# API keys service

Standing engineering, deployment, tagging, and AI workflow rules live in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Product design, architecture, and the feature roadmap live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Do not restate those rules here.

## Local development

Read `README.md`. Preserve tenant, subject, and key-purpose authorization boundaries, smoke-session restrictions, and fail-closed revocation. Run `bash scripts/check-package.sh` with read access to pinned dependencies. Do not exercise live key/provider operations.

See README.md for automatic version publication.
