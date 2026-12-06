from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import uuid

from fastapi import HTTPException
import pytest

from api_keys_service import authority
from api_keys_service import deployment_credentials as deployment
from api_keys_service.squad_issuance import require_deployment_claims

NOW = datetime(2026, 11, 20, tzinfo=UTC)
ROTATION = uuid.UUID(int=3)
LEGACY = uuid.UUID(int=4)
SUCCESSOR = uuid.UUID(int=5)
SECRET = "f" * 16 + "." + "a" * 43


def configured(operation="contacts", environment="test"):
    return deployment.DeploymentBinding(
        operation=operation, environment=environment, tenant=uuid.UUID(int=1),
        subject=str(uuid.UUID(int=2)), workflow_ref="FyberLabs/infra/.github/workflows/test-owner.yml@refs/heads/main",
        repository_id="123", owner_id="456", legacy_key_id=LEGACY,
    )


def claims(binding):
    return {
        "aud": binding.audience, "repository": "FyberLabs/infra",
        "repository_id": binding.repository_id, "repository_owner_id": binding.owner_id,
        "environment": binding.environment, "sub": f"repo:FyberLabs/infra:environment:{binding.environment}",
        "ref": "refs/heads/main", "workflow_ref": binding.workflow_ref, "event_name": "workflow_dispatch",
    }


@pytest.mark.parametrize("operation", ["contacts", "squad-roster"])
def test_scope_and_operation_are_environment_generic(monkeypatch, operation):
    monkeypatch.setattr(authority, "enabled", lambda: True)
    for environment in ("test", "production"):
        binding = configured(operation, environment)
        assert "acl:statements:test-signup" not in binding.scopes
        raw = {name: str(value) if isinstance(value, uuid.UUID) else value
               for name, value in vars(binding).items() if name != "operation"}
        monkeypatch.setenv("API_KEYS_DEPLOYMENT_CREDENTIAL_BINDINGS", json.dumps({operation: raw}))
        assert deployment.configured_binding(operation) == binding
        require_deployment_claims(claims(binding), binding, allowed_events=("workflow_dispatch", "schedule"))
        wrong_operation = "squad-roster" if operation == "contacts" else "contacts"
        with pytest.raises(HTTPException, match="deployment identity refused"):
            require_deployment_claims(claims(binding), replace(binding, operation=wrong_operation))
        with pytest.raises(HTTPException, match="deployment identity refused"):
            require_deployment_claims(claims(binding) | {"event_name": "pull_request_target"}, binding,
                                      allowed_events=("workflow_dispatch", "schedule"))


@pytest.fixture
def isolated(monkeypatch):
    params = {"tenant": configured().tenant, "owner": configured().subject, "operation": "contacts", "now": NOW}
    db = SimpleNamespace(execute=AsyncMock(), add=Mock(), flush=AsyncMock())
    monkeypatch.setattr(deployment, "prepare_operation", AsyncMock(return_value=("owner", params)))
    monkeypatch.setattr(deployment, "find_rotation", AsyncMock(return_value=None))
    monkeypatch.setattr(authority, "bind_deployment", AsyncMock())
    monkeypatch.setattr(deployment, "ApiKey", lambda **values: SimpleNamespace(id=SUCCESSOR, **values))
    monkeypatch.setattr(deployment, "hash_secret", Mock(return_value="unit hash"))
    return db


def report_rows(*rows):
    return SimpleNamespace(mappings=lambda: SimpleNamespace(all=lambda: list(rows)))


async def test_legacy_contact_overlaps_until_explicit_adoption(isolated):
    isolated.execute.return_value = report_rows({
        "id": LEGACY, "deployment_operation": None, "deployment_expires_at": None
    })
    result = await deployment.reconcile(isolated, configured(), ROTATION, SECRET)
    expiry = NOW + timedelta(hours=168)
    assert result == {"key_id": str(SUCCESSOR), "expires_at": expiry.isoformat(), "state": "active"}
    assert authority.bind_deployment.await_args.kwargs["predecessor_id"] == LEGACY
    assert authority.bind_deployment.await_args.kwargs["expires_at"] == expiry
    assert not any("UPDATE api_keys" in str(call.args[0]) for call in isolated.execute.await_args_list)

    deployment.find_rotation.return_value = {
        "id": SUCCESSOR, "deployment_expires_at": expiry, "revoked_at": None,
        "deployment_predecessor_id": LEGACY,
    }
    assert await deployment.acknowledge_adoption(isolated, configured(), ROTATION) == result
    assert isolated.execute.await_args.args[1]["predecessor"] == LEGACY


async def test_rotation_rejects_unknown_predecessor_and_early_or_excessive_renewal(isolated):
    active = {"id": SUCCESSOR, "deployment_operation": "contacts",
              "deployment_expires_at": NOW + timedelta(hours=157)}
    for rows, error in (([{"id": SUCCESSOR, "deployment_operation": None}], "predecessor"),
                        ([active, active], "Confirm adoption"),
                        ([active], "window has not opened")):
        isolated.execute.return_value = report_rows(*rows)
        with pytest.raises(HTTPException, match=error):
            await deployment.reconcile(isolated, configured(), ROTATION, SECRET)
    isolated.add.assert_not_called()


async def test_rotation_replay_does_not_resurrect_an_expired_successor(isolated, monkeypatch):
    deployment.find_rotation.return_value = {
        "id": SUCCESSOR, "deployment_expires_at": NOW, "revoked_at": None,
        "key_prefix": SECRET.split(".")[0], "secret_hash": "fixture",
    }
    monkeypatch.setattr(deployment, "verify_secret", Mock(return_value=True))
    result = await deployment.reconcile(isolated, configured(), ROTATION, SECRET)
    assert result == {"key_id": str(SUCCESSOR), "expires_at": NOW.isoformat(), "state": "expired"}
    with pytest.raises(HTTPException, match="current successor"):
        await deployment.acknowledge_adoption(isolated, configured(), ROTATION)
    isolated.add.assert_not_called()


async def test_usage_refuses_expired_deployment_key_before_external_authority(monkeypatch):
    monkeypatch.setattr(authority, "key_binding", AsyncMock(return_value={
        "deployment_operation": "contacts", "deployment_expires_at": NOW
    }))
    authorize = AsyncMock()
    monkeypatch.setattr(authority, "authorize", authorize)
    assert not await authority.key_use(None, SimpleNamespace(created_by_sub="owner"))
    authorize.assert_not_awaited()
