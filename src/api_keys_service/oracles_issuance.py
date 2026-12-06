"""Reconcile the s3r.ch production Oracles key under Infra workload authority."""

import asyncio
from dataclasses import dataclass
import os
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import and_, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from api.infrastructure.persistence.db_session import get_db_session
from api_keys_service import authority
from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service.crypto import hash_secret, verify_secret
from api_keys_service.deployment_credentials import CREDENTIAL, Candidate
from api_keys_service.fingerprint import renter_key_fingerprint
from api_keys_service.squad_issuance import verify_deployment_token
from controlplane_db.models import ApiKey


# The production Spanopticon catalog's s3r.ch network tenant.
TENANT = uuid.UUID("ab07a33b-a618-4db5-bb4a-a35475459fc0")
SCOPES = ("oracles:attest",)
KEY_NAME = "s3rch-production-oracles"
# The key ID remains stable when its display name changes.
KEY_ID = uuid.uuid5(uuid.NAMESPACE_URL, f"https://s3r.ch/production/{TENANT}/oracles:attest")
LOCK_ID = int.from_bytes(KEY_ID.bytes[:8], "big", signed=True)


@dataclass(frozen=True)
class OraclesWorkload:
    audience: str = "spanopticon:oracles-issuance:production"
    environment: str = "production"
    workflow_ref: str = "FyberLabs/infra/.github/workflows/terraform-production-site-backends.yml@refs/heads/main"
    repository_id: str = "1170063982"
    owner_id: str = "6407916"
    job_workflow_ref: str | None = None


WORKLOAD = OraclesWorkload()
router = APIRouter(include_in_schema=False)


def requires_workload_issuance(tenant: uuid.UUID, scopes: list[str] | None) -> bool:
    return tenant == TENANT and SCOPES[0] in (scopes or ())


def configured_subject() -> str:
    subject = os.environ.get("API_KEYS_ORACLES_DEPLOYMENT_SUBJECT")
    if subject is None or not authority.enabled():
        raise HTTPException(404, "Oracles deployment issuance unavailable")
    try:
        parsed = uuid.UUID(subject)
        if not parsed.int or str(parsed) != subject:
            raise ValueError()
    except ValueError:
        raise HTTPException(503, "Oracles deployment subject invalid") from None
    return subject


async def reconcile(session: AsyncSession, subject: str, credential: str | None) -> dict:
    selection = authority.configured_selection({
        "tenant_id": TENANT, "organization_id": None, "network_id": "s3r.ch",
        "scope_kind": "network", "owner_sub": subject,
    })
    await authority.authorize(selection, "mint", purpose="service", scopes=SCOPES)
    await require_owner_open(session, TENANT, subject)

    await session.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": LOCK_ID})
    result = await session.execute(select(ApiKey).where(
        ApiKey.tenant_id == TENANT,
        or_(ApiKey.id == KEY_ID, and_(
            ApiKey.revoked_at.is_(None),
            ApiKey.purpose == "service",
            ApiKey.scopes.contains(list(SCOPES)),
        )),
    ).limit(2).with_for_update())
    rows = list(result.scalars())
    if len(rows) > 1 or (rows and rows[0].id != KEY_ID):
        raise HTTPException(409, "Existing Oracles credential requires reconciliation")
    if rows:
        row = rows[0]
        if row.revoked_at is not None:
            raise HTTPException(409, "Oracles deployment credential revoked")
        binding = await authority.key_binding(session, row)
        if (row.created_by_sub != subject or row.purpose != "service"
                or tuple(row.scopes or ()) != SCOPES or not binding
                or binding["network_id"] != "s3r.ch" or binding["scope_kind"] != "network"
                or binding["organization_id"] is not None):
            raise HTTPException(409, "Oracles deployment credential ownership differs")
        if credential is not None:
            prefix, secret = credential.split(".", 1)
            if row.key_prefix != prefix or not verify_secret(secret, row.secret_hash):
                raise HTTPException(409, "Oracles deployment credential value differs")
        return {"state": "active", "key_id": str(KEY_ID)}
    if credential is None:
        return {"state": "absent", "key_id": None}

    prefix, secret = credential.split(".", 1)
    row = ApiKey(
        id=KEY_ID, tenant_id=TENANT, key_prefix=prefix, secret_hash=hash_secret(secret),
        name=KEY_NAME, scopes=list(SCOPES), created_by_sub=subject, purpose="service",
        key_fingerprint=renter_key_fingerprint(credential),
    )
    session.add(row)
    await session.flush()
    await authority.bind(session, row, selection)
    return {"state": "active", "key_id": str(KEY_ID)}


@router.put("/internal/oracles-credential")
async def reconcile_oracles_credential(
    request: Request,
    candidate: Candidate,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db_session),
):
    subject = configured_subject()
    if request.state.tenant_id != TENANT:
        raise HTTPException(403, "Oracles deployment tenant refused")
    if not authorization or len(authorization) > 16384 or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Oracles deployment workload token required")
    await asyncio.to_thread(
        verify_deployment_token, authorization[7:], WORKLOAD, allowed_events=("workflow_dispatch",)
    )
    credential = candidate.credential.get_secret_value() if candidate.credential is not None else None
    if credential is not None and not CREDENTIAL.fullmatch(credential):
        raise HTTPException(400, "Oracles deployment credential format refused")
    result = await reconcile(session, subject, credential)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})
