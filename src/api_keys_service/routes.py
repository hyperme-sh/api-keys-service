from __future__ import annotations

import asyncio
import secrets
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api_keys_service.internal_auth import caller_token_matches
from controlplane_api.config import settings
from api.infrastructure.persistence.db_session import get_db_session
from api.infrastructure.persistence.tenant_guc import set_current_tenant_id_guc
from auth_service.deps import CurrentUser, get_access_token_claims, get_current_tenant
from controlplane_db.models import ApiKey

from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service import authority
from api_keys_service.statement_scope_grant import (
    OWNER_CHAIN_SCOPE,
    StatementScopeGrant,
    grant_owner_chain_scope,
)

from api_keys_service.allowlist import (
    IR_MINT_REFUSED,
    MINT_REFUSED,
    actor_controls,
    is_smoke_session,
    network_attestation_key_allowed,
    smoke_may_mint,
    smoke_owns_key,
)
from api_keys_service.crypto import hash_secret, verify_secret, verify_service_key
from api_keys_service.fingerprint import (
    FingerprintRevokeError,
    FingerprintPublishError,
    fetch_mapped_lease,
    publish_renter_key_fingerprint,
    renter_key_fingerprint,
    revoke_renter_key_fingerprint,
)
from api_keys_service.schemas import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyMappedLease,
    ApiKeyRenameRequest,
    ApiKeyResponse,
    InternalTouchRequest,
    InternalValidateRequest,
    InternalValidateResponse,
)

router = APIRouter(tags=["api-keys"])


async def require_matched_tenant(
    request: Request,
    tenant: uuid.UUID = Depends(get_current_tenant),
) -> uuid.UUID:
    raw = request.headers.get("X-Tenant-ID")
    if not raw:
        raise HTTPException(status_code=400, detail="X-Tenant-ID header is required")
    try:
        hdr = uuid.UUID(str(raw))
    except ValueError as e:
        raise HTTPException(status_code=400, detail="Invalid X-Tenant-ID") from e
    if hdr != tenant:
        raise HTTPException(status_code=403, detail="X-Tenant-ID must match tenant in access token")
    return tenant


def _scopes_list(raw: list | None) -> list[str]:
    if not raw:
        return []
    return [str(x) for x in raw]


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _key_response(row: ApiKey, mapped: ApiKeyMappedLease | None) -> ApiKeyResponse:
    lease = None if row.revoked_at is not None else mapped
    return ApiKeyResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        key_prefix=row.key_prefix,
        name=row.name,
        scopes=_scopes_list(row.scopes),
        created_at=row.created_at.isoformat(),
        revoked_at=_iso(row.revoked_at),
        purpose=getattr(row, "purpose", None) or "renter",
        last_used_at=_iso(getattr(row, "last_used_at", None)),
        mapped_lease=lease,
    )


async def _mapped_lease(request: Request, tenant_id: uuid.UUID) -> ApiKeyMappedLease | None:
    hook = getattr(getattr(request.app, "state", None), "mapped_lease_lookup", None)
    raw = await hook(tenant_id) if hook is not None else await fetch_mapped_lease(tenant_id)
    if not raw or not raw.get("lease_id"):
        return None
    return ApiKeyMappedLease(
        lease_id=uuid.UUID(str(raw["lease_id"])),
        catalog_id=raw.get("catalog_id"),
    )


@router.post("/api-keys", response_model=ApiKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    request: Request,
    user: CurrentUser,
    body: ApiKeyCreateRequest,
    _: uuid.UUID = Depends(require_matched_tenant),
    session: AsyncSession = Depends(get_db_session),
    claims: dict | None = Depends(get_access_token_claims),
) -> ApiKeyCreatedResponse:
    tid = request.state.tenant_id
    if tid is None:
        raise HTTPException(status_code=400, detail="X-Tenant-ID required")
    if OWNER_CHAIN_SCOPE in (body.scopes or []):
        raise HTTPException(status_code=403, detail="TEST statement scope requires an existing key grant")
    if not smoke_may_mint(claims, body.purpose, body.scopes or []):
        raise HTTPException(
            status_code=403,
            detail="smoke session may only mint a renter key",
        )
    selection = None
    if authority.enabled():
        selection = await authority.authorize(
            authority.selected(claims, tid, str(user.sub)), 'mint',
            purpose=body.purpose, scopes=body.scopes or [],
        )
    else:
        controls = await actor_controls(session, tid, user)
        if body.purpose == "ir":
            if not controls.can_use_ir_door:
                raise HTTPException(status_code=403, detail=IR_MINT_REFUSED)
        elif not controls.can_mint_keys and not network_attestation_key_allowed(
            claims, tid, getattr(user, "sub", None), body.purpose, body.scopes
        ):
            raise HTTPException(status_code=403, detail=MINT_REFUSED)
    await require_owner_open(session, tid, str(user.sub))
    prefix = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    full = f"{prefix}.{secret}"
    row = ApiKey(
        tenant_id=tid,
        key_prefix=prefix,
        secret_hash=hash_secret(secret),
        name=body.name,
        scopes=body.scopes or [],
        created_by_sub=str(user.sub),
        purpose=body.purpose,
        key_fingerprint=renter_key_fingerprint(full),
    )
    session.add(row)
    await session.flush()
    await session.refresh(row)
    if selection is not None:
        await authority.bind(session,row,selection)
    publisher = getattr(getattr(request, "app", None), "state", None)
    hook = getattr(publisher, "renter_key_fingerprint_publisher", None) if publisher else None
    try:
        if selection is None or selection.scope_kind=='organization':
            await publish_renter_key_fingerprint(
                tid, renter_key_fingerprint(full), publisher=hook,
                purpose=body.purpose, required=selection is not None,
            )
    except FingerprintPublishError:
        await session.rollback()
        raise HTTPException(502, 'Could not publish the API key') from None
    return ApiKeyCreatedResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        key_prefix=row.key_prefix,
        name=row.name,
        scopes=_scopes_list(row.scopes),
        created_at=row.created_at.isoformat(),
        revoked_at=None,
        secret_plaintext=secret,
        api_key=full,
        purpose=row.purpose or "renter",
        organization_id=selection.organization_id if selection else None,
    )


@router.get("/api-keys", response_model=list[ApiKeyResponse])
async def list_api_keys(
    request: Request,
    user: CurrentUser,
    _: uuid.UUID = Depends(require_matched_tenant),
    session: AsyncSession = Depends(get_db_session),
    claims: dict | None = Depends(get_access_token_claims),
) -> list[ApiKeyResponse]:
    tid = request.state.tenant_id
    if tid is None:
        raise HTTPException(status_code=400, detail="X-Tenant-ID required")
    selection = None
    statement = select(ApiKey).where(ApiKey.tenant_id == tid).order_by(ApiKey.created_at.desc())
    if authority.enabled():
        selection = await authority.authorize(authority.selected(claims,tid,str(user.sub)), 'read')
        ids = await authority.key_ids(session,selection)
        if not ids:return []
        statement = statement.where(ApiKey.id.in_(ids))
    q = await session.execute(statement)
    rows = q.scalars().all()
    if is_smoke_session(claims):
        rows = [
            row
            for row in rows
            if smoke_owns_key(claims, getattr(row, "created_by_sub", None), user.email)
        ]
    mapped = None if selection else await _mapped_lease(request, tid)
    results = [_key_response(row,mapped) for row in rows]
    if selection:
        for item in results:item.organization_id=selection.organization_id
    return results


async def _key_for_mutation(
    key_id: uuid.UUID,
    tenant_id: uuid.UUID,
    user: CurrentUser,
    session: AsyncSession,
    claims: dict | None,
    *, request: Request | None = None,
) -> ApiKey:
    result = await session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant_id)
    )
    row = result.scalar_one_or_none()
    if row is None or not smoke_owns_key(
        claims, getattr(row, "created_by_sub", None), user.email
    ):
        raise HTTPException(status_code=404, detail="API key not found")
    if authority.enabled():
        selection = await authority.authorize(
            authority.selected(claims,tenant_id,str(user.sub)), 'manage',
            purpose=row.purpose or 'renter',scopes=row.scopes or [],
        )
        if row.id not in await authority.key_ids(session,selection,key_id):
            raise HTTPException(404,'API key not found')
        row._api_keys_organization_id=selection.organization_id
        row._api_keys_scope_kind=selection.scope_kind
        row._api_keys_skip_fingerprint=(selection.scope_kind=='network' and await authority.key_binding(session,row) is not None)
        return row
    controls = await actor_controls(session, tenant_id, user)
    purpose = getattr(row, "purpose", None) or "renter"
    if purpose == "ir":
        if is_smoke_session(claims) or not controls.can_use_ir_door:
            raise HTTPException(status_code=403, detail=IR_MINT_REFUSED)
        if not controls.org_admin and (
            not user.sub or getattr(row, "created_by_sub", None) != str(user.sub)
        ):
            raise HTTPException(status_code=404, detail="API key not found")
    elif purpose not in ("renter", "service") or not (
        controls.can_mint_keys or network_attestation_key_allowed(
            claims, tenant_id, row.created_by_sub, purpose, row.scopes
        )
    ):
        raise HTTPException(status_code=403, detail=MINT_REFUSED)
    return row


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    user: CurrentUser,
    _: uuid.UUID = Depends(require_matched_tenant),
    session: AsyncSession = Depends(get_db_session),
    claims: dict | None = Depends(get_access_token_claims),
) -> None:
    tid = request.state.tenant_id
    if tid is None:
        raise HTTPException(status_code=400, detail="X-Tenant-ID required")
    row = await _key_for_mutation(key_id, tid, user, session, claims, request=request)
    fingerprint = getattr(row, "key_fingerprint", None)
    purpose = getattr(row, "purpose", None) or "renter"
    if fingerprint and not getattr(row,'_api_keys_skip_fingerprint',False):
        publisher = getattr(getattr(request, "app", None), "state", None)
        hook = getattr(publisher, "renter_key_fingerprint_revoker", None) if publisher else None
        try:
            await revoke_renter_key_fingerprint(
                tid, fingerprint, purpose=purpose, publisher=hook
            )
        except FingerprintRevokeError as exc:
            raise HTTPException(
                status_code=502,
                detail="Could not unpublish the API key",
            ) from exc
    row.revoked_at = datetime.now(UTC)
    await session.flush()


@router.patch("/api-keys/{key_id}", response_model=ApiKeyResponse)
async def rename_api_key(
    key_id: uuid.UUID,
    request: Request,
    user: CurrentUser,
    body: ApiKeyRenameRequest,
    _: uuid.UUID = Depends(require_matched_tenant),
    session: AsyncSession = Depends(get_db_session),
    claims: dict | None = Depends(get_access_token_claims),
) -> ApiKeyResponse:
    tid = request.state.tenant_id
    if tid is None:
        raise HTTPException(status_code=400, detail="X-Tenant-ID required")
    row = await _key_for_mutation(key_id, tid, user, session, claims, request=request)
    row.name = body.name
    await session.flush()
    response = _key_response(row, None if authority.enabled() else await _mapped_lease(request, tid))
    response.organization_id = getattr(row,'_api_keys_organization_id',None)
    return response


@router.put("/api-keys/{key_id}/test-statement-owner-chain-scope", include_in_schema=False)
async def grant_test_statement_owner_chain_scope(
    key_id: uuid.UUID,
    request: Request,
    response: Response,
    user: CurrentUser,
    body: StatementScopeGrant,
    _: uuid.UUID = Depends(require_matched_tenant),
    session: AsyncSession = Depends(get_db_session),
    claims: dict | None = Depends(get_access_token_claims),
):
    tenant = request.state.tenant_id
    if tenant is None:
        raise HTTPException(400, "X-Tenant-ID required")
    scopes = await grant_owner_chain_scope(
        session, tenant, key_id, str(user.sub), claims, body.credential.get_secret_value(),
    )
    response.headers["Cache-Control"] = "no-store"
    return {"key_id": key_id, "scopes": scopes}


@router.post("/internal/touch", status_code=status.HTTP_204_NO_CONTENT)
async def internal_touch(
    body: InternalTouchRequest,
    x_internal_token: str | None = Header(None, alias="X-Internal-Token"),
    session: AsyncSession = Depends(get_db_session),
    x_tenant_id: str | None = Header(None, alias="X-Tenant-ID"),
) -> None:
    """Stamp last_used_at. The gateway throttles this to one write per minute."""

    if not caller_token_matches(x_internal_token, settings):
        raise HTTPException(status_code=401, detail="Invalid internal token")
    statement = select(ApiKey).where(ApiKey.id == body.key_id)
    if authority.enabled() or isinstance(x_tenant_id,str):
        try:tenant = uuid.UUID(x_tenant_id)
        except (ValueError,TypeError,AttributeError):raise HTTPException(400,'X-Tenant-ID required') from None
        await set_current_tenant_id_guc(session,tenant)
        statement = statement.where(ApiKey.tenant_id == tenant)
    q = await session.execute(statement)
    row = q.scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        return
    row.last_used_at = datetime.now(UTC)
    await session.flush()


@router.post("/internal/validate", response_model=InternalValidateResponse)
async def internal_validate(
    body: InternalValidateRequest,
    x_internal_token: str | None = Header(None, alias="X-Internal-Token"),
    session: AsyncSession = Depends(get_db_session),
) -> InternalValidateResponse:
    if not caller_token_matches(x_internal_token, settings):
        raise HTTPException(status_code=401, detail="Invalid internal token")

    raw = body.api_key.strip()
    if "." not in raw:
        return InternalValidateResponse(valid=False)
    prefix, secret = raw.split(".", 1)
    if not prefix or not secret:
        return InternalValidateResponse(valid=False)

    # The authenticated edge sends the tenant in the validation body.
    await set_current_tenant_id_guc(session, body.tenant_id)
    q = await session.execute(select(ApiKey).where(ApiKey.key_prefix == prefix, ApiKey.tenant_id == body.tenant_id))
    row = q.scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        return InternalValidateResponse(valid=False)
    if row.tenant_id != body.tenant_id:
        return InternalValidateResponse(valid=False)
    purpose = getattr(row, "purpose", None) or "renter"
    if purpose == "service":
        verified = await verify_service_key(row.tenant_id, row.id, raw, row.secret_hash)
    else:
        verified = await asyncio.to_thread(verify_secret, secret, row.secret_hash)
    if not verified:
        return InternalValidateResponse(valid=False)

    if authority.enabled() and not await authority.key_use(session,row):
        return InternalValidateResponse(valid=False)
    if row.created_by_sub:
        from jwt import InvalidTokenError
        from controlplane_identity.account_lifecycle import require_open_account
        try:
            await asyncio.to_thread(require_open_account, {
                "sub": row.created_by_sub, "tenant_id": str(row.tenant_id),
            })
        except InvalidTokenError:
            return InternalValidateResponse(valid=False)

    # Edge exchanges use validation without the Gateway's separate touch call.
    # Record usage only after every credential and owner check succeeds.
    row.last_used_at = datetime.now(UTC)
    await session.flush()

    return InternalValidateResponse(
        valid=True,
        organization_id=getattr(row,'_api_keys_organization_id',None),
        scope_kind=getattr(row,'_api_keys_scope_kind',None),
        key_id=row.id,
        tenant_id=row.tenant_id,
        scopes=_scopes_list(row.scopes),
        purpose=purpose,
    )
