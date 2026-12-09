"""Contract tests for exact TEST workload and key-slot scoping."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from api_keys_service import portal_flags_issuance as portal
from api_keys_service.squad_issuance import require_deployment_claims


def test_two_fixed_scopes_are_separate():
    rotation = UUID("e360eee0-2c88-46c1-b153-053f50740fa9")
    assert portal.slot_id("cache", rotation) != portal.slot_id("outbox", rotation)
    assert portal.slot_id("cache", rotation) == UUID("bb379835-9636-5184-8b70-781f028cfa76")
    for slot, value in (("contacts", rotation), ("cache", UUID(int=0))):
        with pytest.raises(HTTPException):
            portal.slot_id(slot, value)


def test_workload_claims_refuse_other_workflows_and_environments():
    binding = portal.WORKLOAD
    claims = {
        "aud": binding.audience, "repository": "FyberLabs/infra", "repository_id": binding.repository_id,
        "repository_owner_id": binding.owner_id, "environment": "test", "ref": "refs/heads/main",
        "workflow_ref": binding.workflow_ref, "sub": "repo:FyberLabs/infra:environment:test",
        "event_name": "workflow_dispatch",
    }
    require_deployment_claims(claims, binding, allowed_events=("workflow_dispatch",))
    for change in ({"environment": "production"}, {"workflow_ref": "other"}, {"event_name": "pull_request"},
                   {"sub": "human"}, {"ref": "refs/heads/topic"}):
        with pytest.raises(HTTPException):
            require_deployment_claims(claims | change, binding, allowed_events=("workflow_dispatch",))


@pytest.mark.asyncio
async def test_workload_requires_explicit_test_configuration(monkeypatch):
    monkeypatch.setattr(portal.authority, "enabled", lambda: True)
    verify = Mock()
    monkeypatch.setattr(portal, "verify_deployment_token", verify)
    request = SimpleNamespace(state=SimpleNamespace(tenant_id=portal.TENANT))
    with pytest.raises(HTTPException) as disabled:
        await portal.verify_workload(request, "Bearer token")
    assert disabled.value.status_code == 404
    monkeypatch.setenv("API_KEYS_TEST_PORTAL_FLAGS_ISSUANCE", "1")
    monkeypatch.setenv("API_KEYS_AUTHORITY_GENERATION", "test-reset-v1")
    monkeypatch.setenv("API_KEYS_USER_AUTHORITY_URL", "https://api.test.hyperme.sh")
    with pytest.raises(HTTPException) as foreign:
        await portal.verify_workload(SimpleNamespace(state=SimpleNamespace(tenant_id=uuid4())), "Bearer token")
    assert foreign.value.status_code == 403
    await portal.verify_workload(request, "Bearer token")
    verify.assert_called_once_with("token", portal.WORKLOAD, allowed_events=("workflow_dispatch",))


@pytest.mark.asyncio
async def test_revoke_touches_only_the_exact_existing_owned_slot(monkeypatch):
    rotation = uuid4()
    row = SimpleNamespace(created_by_sub=portal.SUBJECT, purpose="service", name="portal-flags-test-cache",
                          scopes=list(portal.SCOPES["cache"]), revoked_at=None)
    session = SimpleNamespace(execute=AsyncMock(return_value=Mock(scalar_one_or_none=Mock(return_value=row))),
                              flush=AsyncMock())
    monkeypatch.setattr(portal.authority, "configured_selection", lambda binding: binding)
    monkeypatch.setattr(portal.authority, "authorize", AsyncMock())
    monkeypatch.setattr(portal, "require_owner_open", AsyncMock())
    binding = dict(network_id="hyperme.sh", scope_kind="network", organization_id=None)
    monkeypatch.setattr(portal.authority, "key_binding", AsyncMock(return_value=binding))
    result = await portal.change_key(session, "cache", rotation, revoke=True)
    assert result == {"state": "revoked", "key_id": str(portal.slot_id("cache", rotation))}
    assert row.revoked_at is not None
    session.flush.assert_awaited_once()
    await portal.change_key(session, "cache", rotation, revoke=True)
    session.flush.assert_awaited_once()
    row.created_by_sub = str(uuid4())
    with pytest.raises(HTTPException):
        await portal.change_key(session, "cache", rotation, revoke=True)


@pytest.mark.asyncio
async def test_second_active_rotation_cannot_create_an_extra_slot_key(monkeypatch):
    session = SimpleNamespace(execute=AsyncMock(return_value=Mock(scalar_one_or_none=Mock(return_value=None))),
                              scalar=AsyncMock(return_value=uuid4()), add=Mock())
    monkeypatch.setattr(portal.authority, "configured_selection", lambda value: value)
    monkeypatch.setattr(portal.authority, "authorize", AsyncMock())
    monkeypatch.setattr(portal, "require_owner_open", AsyncMock())
    with pytest.raises(HTTPException) as conflict:
        await portal.change_key(session, "cache", uuid4(), credential="a"*16 + "." + "b"*43)
    assert conflict.value.status_code == 409
    session.add.assert_not_called()
