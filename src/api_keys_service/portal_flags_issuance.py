"""Issue and retire the two isolated Portal TEST experiment key slots."""

import asyncio
from datetime import UTC, datetime
import os
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from api.infrastructure.persistence.db_session import get_db_session
from api_keys_service import authority
from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service.crypto import hash_secret, verify_secret
from api_keys_service.deployment_credentials import CREDENTIAL, Candidate
from api_keys_service.fingerprint import renter_key_fingerprint
from api_keys_service.oracles_issuance import ProductionWorkload
from api_keys_service.squad_issuance import verify_deployment_token
from controlplane_db.models import ApiKey

TENANT = uuid.uuid5(uuid.UUID("8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"), "portal-flags-isolation")
SUBJECT = str(uuid.uuid5(TENANT, "portal-flags-credential-owner"))
WORKLOAD = ProductionWorkload(
    audience="spanopticon:portal-flags-issuance:test",
    workflow_ref="FyberLabs/infra/.github/workflows/prepare-portal-flags-test.yml@refs/heads/main",
    environment="test",
)
SCOPES = {
    "cache": ("storage:experiments:portal:cache:read",),
    "outbox": ("storage:experiments:portal:outbox:read", "storage:experiments:portal:outbox:write"),
}
router = APIRouter(prefix="/internal/portal-flags-test", include_in_schema=False)


def slot_id(slot: str, rotation: uuid.UUID) -> uuid.UUID:
    if slot not in SCOPES or rotation.int == 0:
        raise HTTPException(400, "Portal Flags credential slot refused")
    return uuid.uuid5(TENANT, f"{slot}:{rotation}")


async def verify_workload(request: Request, authorization: str | None):
    if (os.environ.get("API_KEYS_TEST_PORTAL_FLAGS_ISSUANCE") != "1"
            or os.environ.get("API_KEYS_AUTHORITY_GENERATION") != "test-reset-v1"
            or os.environ.get("API_KEYS_USER_AUTHORITY_URL") != "https://api.test.hyperme.sh"
            or not authority.enabled()):
        raise HTTPException(404, "Portal Flags TEST issuance unavailable")
    if request.state.tenant_id != TENANT:
        raise HTTPException(403, "Portal Flags TEST tenant refused")
    if not authorization or len(authorization) > 16384 or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Portal Flags TEST workload token required")
    await asyncio.to_thread(
        verify_deployment_token, authorization[7:], WORKLOAD, allowed_events=("workflow_dispatch",),
    )


async def change_key(session, slot, rotation, *, credential=None, revoke=False):
    key_id = slot_id(slot, rotation)
    scopes = SCOPES[slot]
    name = f"portal-flags-test-{slot}"
    selection = authority.configured_selection({
        "tenant_id": TENANT, "organization_id": None, "network_id": "hyperme.sh",
        "scope_kind": "network", "owner_sub": SUBJECT,
    })
    await authority.authorize(selection, "manage" if revoke else "mint", purpose="service", scopes=scopes)
    await require_owner_open(session, TENANT, SUBJECT)
    # Serialize by slot so two rotations cannot concurrently create two active keys.
    slot_lock = uuid.uuid5(TENANT, name)
    await session.execute(text("SELECT pg_advisory_xact_lock(:key)"),
                          {"key": int.from_bytes(slot_lock.bytes[:8], "big", signed=True)})
    result = await session.execute(select(ApiKey).where(ApiKey.tenant_id == TENANT, ApiKey.id == key_id)
                                   .with_for_update())
    row = result.scalar_one_or_none()
    if row is None:
        if credential is None:
            return {"state": "absent", "key_id": None}
        active = await session.scalar(select(ApiKey.id).where(
            ApiKey.tenant_id == TENANT, ApiKey.created_by_sub == SUBJECT,
            ApiKey.name == name, ApiKey.revoked_at.is_(None),
        ).limit(1))
        if active is not None:
            raise HTTPException(409, "Portal Flags TEST slot already has an active credential")
        prefix, secret = credential.split(".", 1)
        row = ApiKey(id=key_id, tenant_id=TENANT, key_prefix=prefix, secret_hash=hash_secret(secret),
                     name=name, scopes=list(scopes), created_by_sub=SUBJECT,
                     purpose="service", key_fingerprint=renter_key_fingerprint(credential))
        session.add(row)
        try:
            await session.flush()
            await authority.bind(session, row, selection)
        except Exception:
            await session.rollback()
            raise
    else:
        bound = await authority.key_binding(session, row)
        if (row.created_by_sub != SUBJECT or row.name != name or row.purpose != "service" or tuple(row.scopes or ()) != scopes
                or not bound or bound["network_id"] != "hyperme.sh" or bound["scope_kind"] != "network"
                or bound["organization_id"] is not None or bound.get("deployment_operation") is not None):
            raise HTTPException(409, "Portal Flags TEST credential ownership differs")
        if credential is not None:
            prefix, secret = credential.split(".", 1)
            if row.key_prefix != prefix or not verify_secret(secret, row.secret_hash):
                raise HTTPException(409, "Portal Flags TEST candidate differs")
        if revoke and row.revoked_at is None:
            row.revoked_at = datetime.now(UTC)
            await session.flush()
    return {"state": "revoked" if row.revoked_at else "active", "key_id": str(key_id)}


@router.put("/{slot}/{rotation}")
async def issue_credential(slot: str, rotation: uuid.UUID, request: Request, candidate: Candidate,
                           authorization: str | None = Header(None),
                           session: AsyncSession = Depends(get_db_session)):
    await verify_workload(request, authorization)
    credential = candidate.credential.get_secret_value() if candidate.credential is not None else None
    if credential is not None and not CREDENTIAL.fullmatch(credential):
        raise HTTPException(400, "Portal Flags TEST candidate format refused")
    result = await change_key(session, slot, rotation, credential=credential)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.delete("/{slot}/{rotation}")
async def revoke_credential(slot: str, rotation: uuid.UUID, request: Request,
                            authorization: str | None = Header(None),
                            session: AsyncSession = Depends(get_db_session)):
    await verify_workload(request, authorization)
    result = await change_key(session, slot, rotation, revoke=True)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})
