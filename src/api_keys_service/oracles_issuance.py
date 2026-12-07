"""Reconcile fixed s3r.ch production keys under Infra workload authority."""

import asyncio
from dataclasses import dataclass
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import and_, cast, or_, select, text
from sqlalchemy.dialects.postgresql import JSONB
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
SITE_SCOPES = ("oracles:attest", "payments:access", "turn:allocate")


@dataclass(frozen=True)
class ProductionWorkload:
    audience: str
    workflow_ref: str
    environment: str = "production"
    repository_id: str = "1170063982"
    owner_id: str = "6407916"
    job_workflow_ref: str | None = None


@dataclass(frozen=True)
class CredentialProfile:
    label: str
    name: str
    scopes: tuple[str, ...]
    key_id: uuid.UUID
    workload: ProductionWorkload
    deployment_operation: str | None = None


def deployment_workload(audience: str, workflow: str) -> ProductionWorkload:
    return ProductionWorkload(
        audience, f"FyberLabs/infra/.github/workflows/{workflow}.yml@refs/heads/main",
    )


ORACLES = CredentialProfile(
    "Oracles", "s3rch-production-oracles", SCOPES,
    uuid.uuid5(uuid.NAMESPACE_URL, f"https://s3r.ch/production/{TENANT}/oracles:attest"),
    deployment_workload("spanopticon:oracles-issuance:production", "terraform-production-site-backends"),
)
SITE = CredentialProfile(
    "Edge/site", "s3rch-production-site", SITE_SCOPES,
    uuid.uuid5(uuid.NAMESPACE_URL, f"https://s3r.ch/production/{TENANT}/edge-site"),
    deployment_workload("spanopticon:s3rch-site-issuance:production", "register-s3rch-production-site-key"),
    deployment_operation="s3rch-site",
)
KEY_ID = ORACLES.key_id
router = APIRouter(include_in_schema=False)


def requires_workload_issuance(tenant: uuid.UUID, scopes: list[str] | None) -> bool:
    return tenant == TENANT and bool(set(SITE_SCOPES).intersection(scopes or ()))


async def reconcile(
    session: AsyncSession, subject: str, credential: str | None, profile: CredentialProfile,
) -> dict:
    selection = authority.configured_selection({
        "tenant_id": TENANT, "organization_id": None, "network_id": "s3r.ch",
        "scope_kind": "network", "owner_sub": subject,
    })
    await authority.authorize(
        selection, "mint", purpose="service", scopes=profile.scopes,
        deployment_operation=profile.deployment_operation,
    )
    await require_owner_open(session, TENANT, subject)

    lock_id = int.from_bytes(profile.key_id.bytes[:8], "big", signed=True)
    await session.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": lock_id})
    # The two deliberate profiles share the attestation scope and may coexist.
    sibling_id = SITE.key_id if profile is ORACLES else ORACLES.key_id
    result = await session.execute(select(ApiKey).where(
        ApiKey.tenant_id == TENANT,
        or_(ApiKey.id == profile.key_id, and_(
            ApiKey.id != sibling_id,
            ApiKey.revoked_at.is_(None),
            ApiKey.purpose == "service",
            cast(ApiKey.scopes, JSONB).contains(list(profile.scopes)),
        )),
    ).limit(2).with_for_update())
    rows = list(result.scalars())
    if len(rows) > 1 or (rows and rows[0].id != profile.key_id):
        raise HTTPException(409, f"Existing {profile.label} credential requires reconciliation")
    if rows:
        row = rows[0]
        if row.revoked_at is not None:
            raise HTTPException(409, f"{profile.label} deployment credential revoked")
        binding = await authority.key_binding(session, row)
        if (row.created_by_sub != subject or row.purpose != "service"
                or tuple(row.scopes or ()) != profile.scopes or not binding
                or binding["network_id"] != "s3r.ch" or binding["scope_kind"] != "network"
                or binding["organization_id"] is not None):
            raise HTTPException(409, f"{profile.label} deployment credential ownership differs")
        if credential is not None:
            prefix, secret = credential.split(".", 1)
            if row.key_prefix != prefix or not verify_secret(secret, row.secret_hash):
                raise HTTPException(409, f"{profile.label} deployment credential value differs")
        return {"state": "active", "key_id": str(profile.key_id)}
    if credential is None:
        return {"state": "absent", "key_id": None}

    prefix, secret = credential.split(".", 1)
    row = ApiKey(
        id=profile.key_id, tenant_id=TENANT, key_prefix=prefix, secret_hash=hash_secret(secret),
        name=profile.name, scopes=list(profile.scopes), created_by_sub=subject, purpose="service",
        key_fingerprint=renter_key_fingerprint(credential),
    )
    session.add(row)
    await session.flush()
    await authority.bind(session, row, selection)
    return {"state": "active", "key_id": str(profile.key_id)}


async def reconcile_credential(request, candidate, authorization, owner_subject, session, profile):
    if not authority.enabled():
        raise HTTPException(404, f"{profile.label} deployment issuance unavailable")
    if request.state.tenant_id != TENANT:
        raise HTTPException(403, f"{profile.label} deployment tenant refused")
    if not authorization or len(authorization) > 16384 or not authorization.startswith("Bearer "):
        raise HTTPException(401, f"{profile.label} deployment workload token required")
    await asyncio.to_thread(
        verify_deployment_token, authorization[7:], profile.workload, allowed_events=("workflow_dispatch",)
    )
    if owner_subject is None:
        raise HTTPException(400, f"{profile.label} deployment request requires an owner subject")
    credential = candidate.credential.get_secret_value() if candidate.credential is not None else None
    if credential is not None and not CREDENTIAL.fullmatch(credential):
        raise HTTPException(400, f"{profile.label} deployment credential format refused")
    result = await reconcile(session, owner_subject, credential, profile)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.put("/internal/oracles-credential")
async def reconcile_oracles_credential(
    request: Request,
    candidate: Candidate,
    authorization: str | None = Header(None),
    x_api_keys_owner_subject: str | None = Header(None, min_length=1, max_length=512),
    session: AsyncSession = Depends(get_db_session),
):
    return await reconcile_credential(request, candidate, authorization, x_api_keys_owner_subject, session, ORACLES)


@router.put("/internal/s3rch-site-credential")
async def reconcile_site_credential(
    request: Request,
    candidate: Candidate,
    authorization: str | None = Header(None),
    x_api_keys_owner_subject: str | None = Header(None, min_length=1, max_length=512),
    session: AsyncSession = Depends(get_db_session),
):
    return await reconcile_credential(request, candidate, authorization, x_api_keys_owner_subject, session, SITE)
