from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import uuid

from fastapi import HTTPException
import pytest

from api_keys_service import statement_scope_grant as grant
from api_keys_service.squad_issuance import require_deployment_claims

PREFIX = "a" * 16
CREDENTIAL = PREFIX + "." + "b" * 43


@pytest.fixture
def broker(monkeypatch):
    row = SimpleNamespace(
        id=uuid.uuid4(), tenant_id=grant.BINDING.tenant, created_by_sub=grant.BINDING.subject,
        purpose="service", revoked_at=None, name=grant.broker_name("signup:v3"),
        scopes=list(grant.SIGNUP_SCOPES), secret_hash="unchanged", key_prefix=PREFIX,
    )
    owner = {"network_id": "s3r.ch", "scope_kind": "network", "organization_id": None}
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: row)),
        flush=AsyncMock(),
    )
    monkeypatch.setattr(grant, "require_owner_open", AsyncMock())
    monkeypatch.setattr(grant, "verify_service_key", AsyncMock(return_value=True))
    monkeypatch.setattr(grant.authority, "key_binding", AsyncMock(return_value=owner))
    monkeypatch.setattr(grant.authority, "configured_selection", Mock(return_value=owner))
    monkeypatch.setattr(grant.authority, "authorize", AsyncMock())
    return session, row, owner


@pytest.mark.parametrize("profile,scopes", [
    ("signup:v3", grant.SIGNUP_SCOPES), ("squad-roster:v4", grant.ROSTER_SCOPES),
])
async def test_grant_is_idempotent_and_preserves_existing_credential(broker, profile, scopes):
    session, row, owner = broker
    row.name = grant.broker_name(profile)
    row.scopes = list(scopes)
    key_id = row.id
    await grant.grant_scope(session, key_id, CREDENTIAL)
    await grant.grant_scope(session, key_id, CREDENTIAL)
    assert row.scopes == [*scopes, grant.OWNER_CHAIN_SCOPE]
    assert (row.id, row.secret_hash, row.key_prefix) == (key_id, "unchanged", PREFIX)
    grant.verify_service_key.assert_awaited_with(grant.BINDING.tenant, key_id, CREDENTIAL, row.secret_hash)
    session.flush.assert_awaited_once()
    grant.authority.authorize.assert_awaited_with(owner, "manage", purpose="service", scopes=row.scopes)
    assert grant.authority.authorize.await_count == 2


@pytest.mark.parametrize("changes", [
    {"tenant_id": uuid.uuid4()}, {"created_by_sub": "other"}, {"purpose": "renter"},
    {"revoked_at": object()}, {"name": "other"}, {"scopes": ["acl:statements:write"]},
    {"scopes": [*grant.SIGNUP_SCOPES, "storage:media:read"]},
    {"scopes": [*grant.SIGNUP_SCOPES, grant.SIGNUP_SCOPES[0]]},
])
async def test_grant_refuses_other_records_and_scope_sets(broker, changes):
    session, row, _ = broker
    for name, value in changes.items():
        setattr(row, name, value)
    with pytest.raises(HTTPException) as failure:
        await grant.grant_scope(session, row.id, CREDENTIAL)
    assert failure.value.status_code == 403
    session.flush.assert_not_awaited()


async def test_scope_changes_require_current_owner_authorization(broker):
    session, row, owner = broker
    owner["network_id"] = "hyperme.sh"
    with pytest.raises(HTTPException):
        await grant.grant_scope(session, row.id, CREDENTIAL)
    owner["network_id"] = "s3r.ch"
    grant.authority.authorize.side_effect = HTTPException(403)
    with pytest.raises(HTTPException):
        await grant.grant_scope(session, row.id, CREDENTIAL)
    session.flush.assert_not_awaited()
    assert row.scopes == list(grant.SIGNUP_SCOPES)


async def test_scope_changes_require_the_existing_credential(broker):
    session, row, _ = broker
    with pytest.raises(HTTPException):
        await grant.grant_scope(session, row.id, "c" * 16 + "." + "b" * 43)
    grant.verify_service_key.assert_not_awaited()
    grant.verify_service_key.return_value = False
    with pytest.raises(HTTPException):
        await grant.grant_scope(session, row.id, CREDENTIAL)
    session.flush.assert_not_awaited()


async def test_owner_closure_refuses_before_locking_the_key(broker):
    session, row, _ = broker
    grant.require_owner_open.side_effect = HTTPException(403)
    with pytest.raises(HTTPException):
        await grant.grant_scope(session, row.id, CREDENTIAL)
    session.execute.assert_not_awaited()


def test_only_the_dedicated_infra_test_workflow_has_deployment_authority():
    binding = grant.BINDING
    claims = {
        "aud": binding.audience, "repository": "FyberLabs/infra",
        "repository_id": binding.repository_id, "repository_owner_id": binding.owner_id,
        "environment": "test", "sub": "repo:FyberLabs/infra:environment:test",
        "ref": "refs/heads/main", "workflow_ref": binding.workflow_ref,
    }
    require_deployment_claims(claims, binding)
    for field in ("aud", "repository_id", "repository_owner_id", "environment", "sub", "ref", "workflow_ref"):
        with pytest.raises(HTTPException):
            require_deployment_claims(claims | {field: "other"}, binding)
