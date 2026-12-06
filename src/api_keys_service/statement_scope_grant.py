"""Apply the owner-declared scope to one existing TEST statement service key."""

import os
import re
import uuid

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api_keys_service import authority
from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service.crypto import verify_service_key
from controlplane_db.models import ApiKey


OWNER_CHAIN_SCOPE = "acl:statements:resolve-owner-chain"
TEST_TENANT = uuid.UUID("afee9b29-1706-5590-bbbf-e58df8945ac0")
TEST_OWNER = "5d47f239-d9ba-5784-a722-205fa9766d89"
STATEMENT_SCOPES = frozenset({"acl:statements:read", "acl:statements:write", "storage:replays:consume"})


class StatementScopeGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: SecretStr


async def grant_owner_chain_scope(
    session: AsyncSession, tenant: uuid.UUID, key_id: uuid.UUID, subject: str,
    claims: dict | None, credential: str,
) -> list[str]:
    if (not authority.enabled() or tenant != TEST_TENANT
            or str(key_id) != os.environ.get("API_KEYS_TEST_OWNER_CHAIN_GRANT_KEY_ID")):
        raise HTTPException(404, "TEST statement scope grant unavailable")
    selection = authority.selected(claims, tenant, subject)
    if (selection.subject != TEST_OWNER or selection.scope_kind != "network"
            or selection.network_id != "s3r.ch" or selection.organization_id is not None
            or selection != authority.configured_selection({
                "tenant_id": tenant, "scope_kind": "network", "network_id": "s3r.ch",
                "organization_id": None, "owner_sub": TEST_OWNER,
            })):
        raise HTTPException(403, "TEST statement owner scope required")
    if not re.fullmatch(r"[a-f0-9]{16}\.[A-Za-z0-9_-]{43}", credential):
        raise HTTPException(400, "TEST statement credential format refused")

    await require_owner_open(session, tenant, subject)
    row = (await session.execute(select(ApiKey).where(
        ApiKey.tenant_id == tenant, ApiKey.id == key_id,
    ).with_for_update())).scalar_one_or_none()
    if (row is None or row.revoked_at is not None or row.created_by_sub != subject or row.purpose != "service"
            or not re.fullmatch(r"s3rch-test-service-credential-[a-f0-9]{32}", row.name)):
        raise HTTPException(409, "TEST statement key differs from the owner declaration")
    binding = await authority.key_binding(session, row)
    scopes = list(row.scopes or [])
    if (not binding or binding["scope_kind"] != "network" or binding["network_id"] != "s3r.ch"
            or binding["organization_id"] is not None or not STATEMENT_SCOPES.issubset(scopes)):
        raise HTTPException(409, "TEST statement key binding differs")
    if (row.key_prefix != credential.split(".", 1)[0]
            or not await verify_service_key(tenant, key_id, credential, row.secret_hash)):
        raise HTTPException(409, "TEST statement credential differs")

    await authority.authorize(selection, "manage", purpose="service", scopes=scopes)
    granted = scopes if OWNER_CHAIN_SCOPE in scopes else [*scopes, OWNER_CHAIN_SCOPE]
    await authority.authorize(selection, "use", purpose="service", scopes=granted)
    if granted != scopes:
        row.scopes = granted
        await session.flush()
    return granted
