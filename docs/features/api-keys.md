# Stateless API keys compatibility proxy

[Plane owns key authority and persistence](https://github.com/hyperme-sh/plane/blob/main/docs/features/api-keys.md).
[Startup consumers](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)
use organization sessions and Gateway ticket scope. Existing callers may use this
proxy during migration. Edge and Gateway can also use Plane directly.

On the existing image set API_KEYS_PLANE_PROXY_ONLY=1 for TEST only. This
selects the proxy before loading the full app or its persistence dependencies.
The image still packages those dependencies for existing deployments.

Configure PLANE_SERVICE_URL as an HTTPS origin or the private Compose origin
http://plane:8000. The proxy never supplies its own credentials. It forwards
the bearer on GET/POST /api/v1/api-keys and PATCH/DELETE /api/v1/api-keys/{id}.
Only POST /api/v1/internal/validate and /api/v1/internal/touch forward
X-Internal-Token. X-Tenant-ID and Idempotency-Key are preserved. The proxy
rejects duplicate credential headers, redirects and unrelated paths.

Plane must be deployed first. Keep the default full service for deployments
that issue deployment, Squad or oracle credentials, process account closures
or grant statement scopes. Those operations still need Plane owner contracts
before completing #105. The TEST proxy has no database fallback.

Plane #286 adds the account coordinator operations. Under
`/api/v1/api-keys/internal/` the proxy accepts POST for `account-status`,
`owner-inventory`, `close-owner` and `purge-owner`. Only the account
coordinator header carries authority. Plane verifies the credential and
closure permit. No new shared secret is needed.
