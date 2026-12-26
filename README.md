# API keys service

The service is a [stateless compatibility proxy](docs/features/api-keys.md)
for Plane organization keys. Set PLANE_SERVICE_URL and run the image on port
8000. GET /api/v1/health/ checks origin configuration. GET /version reports
the installed distribution and build environment.

CI runs scripts/check-package.sh against source, the wheel and a rebuilt
source archive. Tests use an in-memory HTTP transport. Image qualification
checks the isolated runtime and verifies that no SQL drivers are installed.
See [Releasing](docs/releasing.md) and [release policy](docs/release-policy.md).
