# Releasing api-keys-service

Releases for this service are OCI container images. There is no Python package, wheel, or prepared-snapshot distribution.

- **Main merge** publishes an immutable `sha-<git revision>` tag and, when the build still matches `main`, updates `:latest` in GHCR.
- **Authorized version tags** (`vX.Y.Z`) identify promoted builds. The `Publish the qualified runtime version to Azure` workflow mirrors a qualified digest to the release registry under that version tag. See `README.md` for verification steps.

This repository does not publish `:test` or `:prod` channel aliases. Deployment selects images by semver tag or `:latest`, per [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md) (R10–R12).

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

The owner version policy runs on tag pushes and checks the tag against the candidate version and artifact digest. Package CI verifies that digest against the wheel it tested.