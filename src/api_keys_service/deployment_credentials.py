"""Rotate fixed s3r.ch credentials using the configured deploy workload."""

import asyncio
from dataclasses import dataclass
from datetime import timedelta
import json
import os
import re
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from api.infrastructure.persistence.db_session import get_db_session
from api_keys_service import authority
from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service.crypto import hash_secret, verify_secret
from api_keys_service.fingerprint import renter_key_fingerprint
from api_keys_service.squad_issuance import WORKFLOW_REF, verify_deployment_token
from api_keys_service.statement_scope_grant import BINDING as TEST_OWNER_CHAIN_GRANT
from api_keys_service.statement_scope_grant import OWNER_CHAIN_SCOPE, ROSTER_SCOPES, broker_name
from controlplane_db.models import ApiKey

Operation = Literal["contacts", "squad-roster"]
SCOPES = {
    "contacts": ("acl:contacts:read", "acl:contacts:write"),
    "squad-roster": (
        "acl:statements:read", "acl:statements:write",
        "storage:replays:consume", "acl:delegations:read", "acl:delegations:write",
        "storage:records:read", "storage:records:write", "storage:records:delete",
    ),
}
VALIDITY = timedelta(hours=168)
RENEWAL_WINDOW = timedelta(hours=156)
CREDENTIAL = re.compile(r"[a-f0-9]{16}\.[A-Za-z0-9_-]{43}")


def is_managed_scope(scopes):
    requested = set(scopes or ())
    return bool(requested.intersection(SCOPES["contacts"])) or requested.issuperset(SCOPES["squad-roster"])


@dataclass(frozen=True)
class DeploymentBinding:
    operation: Operation
    environment: str
    tenant: uuid.UUID
    subject: str
    workflow_ref: str
    repository_id: str
    owner_id: str
    job_workflow_ref: str | None = None
    legacy_key_id: uuid.UUID | None = None

    @property
    def audience(self) -> str:
        return f"spanopticon:{self.operation}-issuance:{self.environment}"

    @property
    def scopes(self) -> tuple[str, ...]:
        return SCOPES[self.operation]


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential: SecretStr | None = None


def configured_binding(operation: Operation) -> DeploymentBinding:
    raw = os.environ.get("API_KEYS_DEPLOYMENT_CREDENTIAL_BINDINGS")
    if not raw or not authority.enabled():
        raise HTTPException(404, "Deployment credential operation unavailable")
    try:
        bindings = json.loads(raw)
        if not isinstance(bindings, dict) or not bindings.keys() <= SCOPES.keys():
            raise ValueError()
        if operation not in bindings:
            raise HTTPException(404, "Deployment credential operation unavailable")
        if not isinstance(bindings[operation], dict):
            raise ValueError()
        config = bindings[operation].copy()
        config["tenant"] = uuid.UUID(config["tenant"])
        if "legacy_key_id" in config:
            config["legacy_key_id"] = uuid.UUID(config["legacy_key_id"])
        binding = DeploymentBinding(operation=operation, **config)
        if (binding.environment not in {"test", "production"} or not binding.tenant.int
                or str(uuid.UUID(binding.subject)) != binding.subject or not uuid.UUID(binding.subject).int
                or not WORKFLOW_REF.fullmatch(binding.workflow_ref)
                or (binding.job_workflow_ref is not None and not WORKFLOW_REF.fullmatch(binding.job_workflow_ref))
                or not all(re.fullmatch(r"[1-9][0-9]{0,19}", val)
                           for val in (binding.repository_id, binding.owner_id))
                or (binding.legacy_key_id is not None and not binding.legacy_key_id.int)):
            raise ValueError()
        return binding
    except (KeyError, TypeError, ValueError, AttributeError):
        raise HTTPException(503, "Deployment credential binding unavailable") from None


OWNER_KEYS = """
      FROM api_keys AS k
      JOIN api_key_authority_bindings AS b ON b.key_id = k.id AND b.tenant_id = k.tenant_id
     WHERE k.tenant_id = :tenant AND k.created_by_sub = :owner AND k.purpose = 'service'
       AND b.owner_sub = :owner AND b.network_id = 's3r.ch' AND b.scope_kind = 'network'
       AND b.organization_id IS NULL
       AND (
           (k.scopes::jsonb @> CAST(:scopes AS jsonb) AND k.scopes::jsonb <@ CAST(:scopes AS jsonb))
           OR (k.id = :legacy AND b.deployment_operation IS NULL
               AND (
                   (k.scopes::jsonb @> CAST(:legacy_scopes AS jsonb)
                    AND k.scopes::jsonb <@ CAST(:legacy_scopes AS jsonb))
                   OR (k.name = :legacy_owner_chain_name
                       AND k.scopes::jsonb @> CAST(:legacy_owner_chain_scopes AS jsonb)
                       AND k.scopes::jsonb <@ CAST(:legacy_owner_chain_scopes AS jsonb))
               ))
       )
"""


KEY_ROWS = """
    SELECT k.id, k.key_prefix, k.secret_hash, k.revoked_at,
           b.deployment_operation, b.deployment_expires_at, b.deployment_predecessor_id
""" + OWNER_KEYS


async def prepare_operation(session, binding, action):
    schema_ready = await session.scalar(text("""
        SELECT EXISTS (
            SELECT FROM pg_attribute
            WHERE attrelid = to_regclass('api_key_authority_bindings')
              AND attname = 'deployment_predecessor_id' AND attnum > 0 AND NOT attisdropped
        )
    """))
    if not schema_ready:
        raise HTTPException(503, "User deployment credential schema unavailable")
    selected = authority.configured_selection({
        "tenant_id": binding.tenant, "organization_id": None, "network_id": "s3r.ch",
        "scope_kind": "network", "owner_sub": binding.subject,
    })
    await authority.authorize(
        selected, action, purpose="service", scopes=binding.scopes, deployment_operation=binding.operation
    )
    await require_owner_open(session, binding.tenant, binding.subject)
    legacy_scopes = binding.scopes
    legacy_owner_chain_name = None
    legacy_owner_chain_scopes = None
    if binding.operation == "squad-roster":
        legacy_scopes = ROSTER_SCOPES
        if (binding.environment == TEST_OWNER_CHAIN_GRANT.environment
                and binding.tenant == TEST_OWNER_CHAIN_GRANT.tenant
                and binding.subject == TEST_OWNER_CHAIN_GRANT.subject):
            # The existing TEST broker can carry the atomic floor grant.
            legacy_owner_chain_name = broker_name("squad-roster:v4")
            legacy_owner_chain_scopes = json.dumps((*ROSTER_SCOPES, OWNER_CHAIN_SCOPE))
    params = {"tenant": binding.tenant, "owner": binding.subject, "operation": binding.operation,
              "scopes": json.dumps(binding.scopes), "legacy": binding.legacy_key_id,
              "legacy_scopes": json.dumps(legacy_scopes), "legacy_owner_chain_name": legacy_owner_chain_name,
              "legacy_owner_chain_scopes": legacy_owner_chain_scopes}
    await session.execute(text(
        "SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"
    ), {"scope": f"api-key-deployment:{binding.tenant}:{binding.subject}:{binding.operation}"})
    now = await session.scalar(text("SELECT clock_timestamp()"))
    return selected, params | {"now": now}


async def find_rotation(session, params, rotation_id, *, lock=False):
    result = await session.execute(text(KEY_ROWS + """
        AND b.deployment_operation = :operation AND b.deployment_rotation_id = :rotation
    """ + (" FOR UPDATE OF k" if lock else "")), params | {"rotation": rotation_id})
    return result.mappings().one_or_none()


def metadata(row, now):
    if row is None:
        return {"key_id": None, "expires_at": None, "state": "absent"}
    expires_at = row["deployment_expires_at"]
    state = "revoked" if row["revoked_at"] else "expired" if expires_at <= now else "active"
    return {"key_id": str(row["id"]), "expires_at": expires_at.isoformat(), "state": state}


async def reconcile(session, binding, rotation_id, credential):
    selection, params = await prepare_operation(session, binding, "mint")
    now = params["now"]
    prior = await find_rotation(session, params, rotation_id)
    if credential is None:
        return metadata(prior, now)
    prefix, secret = credential.split(".", 1)
    if prior is not None:
        if prior["key_prefix"] != prefix or not verify_secret(secret, prior["secret_hash"]):
            raise HTTPException(409, "Deployment credential differs for this rotation")
        return metadata(prior, now)

    result = await session.execute(text(KEY_ROWS + """
        AND k.revoked_at IS NULL
        AND (b.deployment_operation IS NULL OR
             (b.deployment_operation = :operation AND b.deployment_expires_at > :now))
        LIMIT 3 FOR UPDATE OF k
    """), params)
    active = result.mappings().all()
    if any(row["deployment_operation"] is None and row["id"] != binding.legacy_key_id for row in active):
        raise HTTPException(409, "An existing deployment predecessor must be declared")
    if len(active) > 1:
        raise HTTPException(409, "Confirm adoption before issuing another successor")
    predecessor = active[0] if active else None
    if predecessor is not None:
        expiry = predecessor["deployment_expires_at"]
        if expiry is not None and expiry - now > RENEWAL_WINDOW:
            raise HTTPException(409, "Deployment renewal window has not opened")

    row = ApiKey(tenant_id=binding.tenant, key_prefix=prefix, secret_hash=hash_secret(secret),
                 name=f"s3rch-{binding.operation}-{rotation_id.hex}", scopes=list(binding.scopes),
                 created_by_sub=binding.subject, purpose="service",
                 key_fingerprint=renter_key_fingerprint(credential))
    session.add(row)
    await session.flush()
    expires_at = now + VALIDITY
    await authority.bind_deployment(
        session, row, selection, operation=binding.operation, rotation_id=rotation_id,
        issued_at=now, expires_at=expires_at, predecessor_id=predecessor["id"] if predecessor else None,
    )
    return metadata({"id": row.id, "deployment_expires_at": expires_at, "revoked_at": None}, now)


async def acknowledge_adoption(session, binding, rotation_id):
    _, params = await prepare_operation(session, binding, "manage")
    now = params["now"]
    current = await find_rotation(session, params, rotation_id, lock=True)
    result = metadata(current, now)
    if result["state"] != "active":
        raise HTTPException(409, "Only a current successor can replace its predecessor")
    if current["deployment_predecessor_id"] is not None:
        await session.execute(text("""
            UPDATE api_keys SET revoked_at = :now
            WHERE id IN (SELECT k.id
        """ + OWNER_KEYS + """
                AND k.id = :predecessor AND k.revoked_at IS NULL
                AND (b.deployment_operation = :operation OR
                     (b.deployment_operation IS NULL AND k.id = :legacy))
            )
        """), params | {"predecessor": current["deployment_predecessor_id"]})
    return result


async def authenticated_binding(operation, request, authorization):
    binding = configured_binding(operation)
    if request.state.tenant_id != binding.tenant:
        raise HTTPException(403, "Deployment credential tenant refused")
    if not authorization or len(authorization) > 16384 or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Deployment workload token required")
    await asyncio.to_thread(
        verify_deployment_token, authorization[7:], binding, allowed_events=("workflow_dispatch", "schedule")
    )
    return binding


router = APIRouter(prefix="/internal/deployment-credentials", include_in_schema=False)


@router.put("/{operation}/{rotation_id}")
async def reconcile_credential(
    operation: Operation, rotation_id: uuid.UUID, request: Request, candidate: Candidate,
    authorization: str | None = Header(None), session: AsyncSession = Depends(get_db_session),
):
    binding = await authenticated_binding(operation, request, authorization)
    if rotation_id.int == 0:
        raise HTTPException(400, "Deployment rotation ID refused")
    credential = candidate.credential.get_secret_value() if candidate.credential is not None else None
    if credential is not None and not CREDENTIAL.fullmatch(credential):
        raise HTTPException(400, "Deployment candidate format refused")
    result = await reconcile(session, binding, rotation_id, credential)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.post("/{operation}/{rotation_id}/adopt")
async def adopt_credential(
    operation: Operation, rotation_id: uuid.UUID, request: Request,
    authorization: str | None = Header(None), session: AsyncSession = Depends(get_db_session),
):
    binding = await authenticated_binding(operation, request, authorization)
    result = await acknowledge_adoption(session, binding, rotation_id)
    return JSONResponse(result, headers={"Cache-Control": "no-store"})
