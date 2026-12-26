# Stateless API keys compatibility proxy

[Plane owns key authority and persistence](https://github.com/hyperme-sh/plane/blob/main/docs/features/api-keys.md).
[Startup consumers](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)
use organization sessions and Gateway ticket scope. Existing callers may use this
proxy during migration. Edge and Gateway can also use Plane directly.

Configure PLANE_SERVICE_URL as an HTTPS origin or the private Compose origin
http://plane:8000. The proxy never supplies its own credentials. It forwards
the bearer on GET/POST /api/v1/api-keys and PATCH/DELETE /api/v1/api-keys/{id}.
Only POST /api/v1/internal/validate and /api/v1/internal/touch forward
X-Internal-Token. X-Tenant-ID and Idempotency-Key are preserved. The proxy
rejects duplicate credential headers, redirects and unrelated paths.

Plane must be deployed first. This package no longer issues deployment,
Squad or oracle credentials, processes account closures or grants statement
scopes. Do not replace an installation serving those operations until its
consumers have separate owner contracts. There is no database fallback.
