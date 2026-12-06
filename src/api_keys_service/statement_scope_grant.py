"""Apply the dedicated atomic floor grant from the TEST deployment workflow."""

import asyncio
import hashlib
import json
import os
import re
import sys
import uuid

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from api.infrastructure.persistence.tenant_guc import set_current_tenant_id_guc
from api_keys_service import authority
from api_keys_service.account_lifecycle import require_owner_open
from api_keys_service.crypto import verify_service_key
from api_keys_service.database import runtime_engine
from api_keys_service.squad_issuance import SCOPES, SquadBinding, verify_deployment_token
from controlplane_db.models import ApiKey


OWNER_CHAIN_SCOPE = "acl:statements:resolve-owner-chain"
SERVICE_CREDENTIAL = re.compile(r"[a-f0-9]{16}\.[A-Za-z0-9_-]{43}")
SIGNUP_SCOPES = (*SCOPES, "acl:statements:test-signup", "storage:replays:consume")
ROSTER_SCOPES = (*SIGNUP_SCOPES, "acl:delegations:read", "acl:delegations:write",
                 "storage:records:read", "storage:records:write", "storage:records:delete")
KEY_SLOT = "s3rch-test-service-credential"


def broker_name(operation: str) -> str:
    suffix = hashlib.sha256(f"{KEY_SLOT}:{operation}".encode()).hexdigest()[:32]
    return f"{KEY_SLOT}-{suffix}"


BROKER_SCOPES = {
    broker_name("signup:v3"): frozenset(SIGNUP_SCOPES),
    broker_name("squad-roster:v4"): frozenset(ROSTER_SCOPES),
}


class OwnerChainGrantBinding(SquadBinding):
    @property
    def audience(self) -> str:
        return "spanopticon:s3rch-owner-chain-scope:test"


# Infra declares the s3r-network-admin fixture and owns this dispatch.
BINDING = OwnerChainGrantBinding(
    environment="test",
    tenant=uuid.UUID("afee9b29-1706-5590-bbbf-e58df8945ac0"),
    subject="5d47f239-d9ba-5784-a722-205fa9766d89",
    workflow_ref="FyberLabs/infra/.github/workflows/grant-s3rch-test-owner-chain-scope.yml@refs/heads/main",
    repository_id="1170063982",
    owner_id="6407916",
    operation="resolve-owner-chain",
)


async def grant_scope(session, key_id: uuid.UUID, credential: str) -> None:
    await require_owner_open(session, BINDING.tenant, BINDING.subject)
    result = await session.execute(select(ApiKey).where(
        ApiKey.id == key_id, ApiKey.tenant_id == BINDING.tenant,
    ).with_for_update())
    row = result.scalar_one_or_none()
    if (row is None or row.id != key_id or row.tenant_id != BINDING.tenant
            or row.created_by_sub != BINDING.subject or row.purpose != "service"
            or row.revoked_at is not None):
        raise HTTPException(403, "TEST statement broker binding refused")

    if (not SERVICE_CREDENTIAL.fullmatch(credential)
            or row.key_prefix != credential.partition(".")[0]
            or not await verify_service_key(BINDING.tenant, key_id, credential, row.secret_hash)):
        raise HTTPException(403, "TEST statement broker credential refused")

    owner = await authority.key_binding(session, row)
    if (not owner or owner["network_id"] != "s3r.ch" or owner["scope_kind"] != "network"
            or owner["organization_id"] is not None):
        raise HTTPException(403, "TEST statement broker owner refused")

    before = list(row.scopes or [])
    expected = BROKER_SCOPES.get(row.name)
    current = frozenset(before)
    if expected is None or len(current) != len(before) or current not in (expected, expected | {OWNER_CHAIN_SCOPE}):
        raise HTTPException(403, "TEST statement broker scope set refused")

    after = before if OWNER_CHAIN_SCOPE in current else [*before, OWNER_CHAIN_SCOPE]
    selection = authority.configured_selection(owner)
    await authority.authorize(selection, "manage", purpose="service", scopes=after)
    if after != before:
        row.scopes = after
        await session.flush()


async def run(token: str, key_id: uuid.UUID, credential: str) -> None:
    if (not authority.enabled() or os.environ.get("API_KEYS_AUTHORITY_GENERATION") != "test-reset-v1"
            or os.environ.get("API_KEYS_USER_AUTHORITY_URL") != "https://api.test.hyperme.sh"
            or not os.environ.get("API_KEYS_SQUAD_TEST_ISSUER_JWKS")):
        raise ValueError("Canonical TEST key authority required")
    await asyncio.to_thread(verify_deployment_token, token, BINDING)
    engine = runtime_engine(os.environ["DATABASE_URL"])
    try:
        async with async_sessionmaker(engine, expire_on_commit=False).begin() as session:
            identity = (await session.execute(text(
                "SELECT current_user,current_database(),rolsuper,rolbypassrls "
                "FROM pg_roles WHERE rolname=current_user"
            ))).one()
            if tuple(identity) != ("reset_v1_api_keys_runtime", "controlplane_test_v1", False, False):
                raise ValueError("Canonical TEST database role required")
            await set_current_tenant_id_guc(session, BINDING.tenant)
            await grant_scope(session, key_id, credential)
    finally:
        await engine.dispose()


def main() -> None:
    try:
        raw = sys.stdin.buffer.read(16501)
        if len(raw) > 16500:
            raise ValueError()
        request = json.loads(raw)
        if (set(request) != {"token", "key_id", "credential"}
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,16000}", request["token"])
                or not SERVICE_CREDENTIAL.fullmatch(request["credential"])):
            raise ValueError()
        key_id = uuid.UUID(request["key_id"])
        if not key_id.int or str(key_id) != request["key_id"]:
            raise ValueError()
        asyncio.run(run(request["token"], key_id, request["credential"]))
    except Exception:
        raise SystemExit("TEST atomic floor scope grant refused") from None
    print('{"scope_granted":true}')


if __name__ == "__main__":
    main()
