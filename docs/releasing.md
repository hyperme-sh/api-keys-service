# Publishing runtime images
Each push to `main` builds the runtime and allocates the next Git patch tag
on the major.minor line declared in `pyproject.toml`. CI publishes that version
to `ghcr.io/hyperme-sh/api-keys-service/runtime` and `acrfybereus2cg47.azurecr.io/api-keys-service`. Only the current main revision advances `latest`.
Retries reuse the Git tag and copy a missing version from the other registry.
Registry write failures fail the run. Publication never depends on matching
image digests. Infra polls for TEST updates and manages production separately.
