import json
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from fastapi import HTTPException
import pytest

from api_keys_service import squad_issuance as squad


def binding(environment="test"):
    return squad.SquadBinding(
        environment, uuid.UUID(int=1), str(uuid.UUID(int=2)),
        "FyberLabs/infra/.github/workflows/squad-credential.yml@refs/heads/main",
        "123", "456", "a" * 32,
    )


@pytest.fixture
def claims():
    return {
        "aud": "spanopticon:squad-statement-issuance:test",
        "repository": "FyberLabs/infra",
        "repository_id": "123",
        "repository_owner_id": "456",
        "environment": "test",
        "sub": "repo:FyberLabs/infra:environment:test",
        "ref": "refs/heads/main",
        "workflow_ref": binding().workflow_ref,
    }


@pytest.mark.parametrize("claim,value", [
    ("repository_id", "124"), ("repository_owner_id", "457"),
    ("ref", "refs/pull/1/merge"), ("environment", "production"),
    ("job_workflow_ref", "another-workflow"), ("workflow_ref", "another-workflow"),
    ("aud", "spanopticon:squad-statement-issuance:production"),
])
def test_refuses_wrong_workload_binding(claims, claim, value):
    squad.require_deployment_claims(claims, binding())
    with pytest.raises(HTTPException, match="deployment identity refused"):
        squad.require_deployment_claims({**claims, claim: value}, binding())


async def test_reuses_only_the_existing_matching_credential(monkeypatch):
    configured = binding()
    row = SimpleNamespace(
        id=uuid.UUID(int=3), created_by_sub=configured.subject,
        purpose="service", scopes=squad.SCOPES, revoked_at=None, key_prefix="a" * 16, secret_hash="fixture",
    )
    db = SimpleNamespace(execute=AsyncMock(return_value=Mock(scalars=lambda: [row])), add=Mock())
    authorize = AsyncMock()
    monkeypatch.setattr(squad.authority, "configured_selection", Mock())
    monkeypatch.setattr(squad.authority, "authorize", authorize)
    monkeypatch.setattr(squad, "require_owner_open", AsyncMock())
    monkeypatch.setattr(squad.authority, "key_binding", AsyncMock(return_value={
        "network_id": "s3r.ch", "scope_kind": "network", "organization_id": None,
    }))
    verify = Mock(return_value=True)
    monkeypatch.setattr(squad, "verify_secret", verify)
    credential = "a" * 16 + "." + "b" * 43
    assert await squad.reconcile(db, configured, credential) == {
        "state": "active", "key_id": str(row.id),
    }
    assert authorize.await_args.kwargs == {"purpose": "service", "scopes": squad.SCOPES}
    verify.return_value = False
    with pytest.raises(HTTPException, match="credential value differs"):
        await squad.reconcile(db, configured, credential)
    row.revoked_at = object()
    with pytest.raises(HTTPException, match="operation retired"):
        await squad.reconcile(db, configured, credential)
    db.add.assert_not_called()



def test_test_owner_can_verify_with_its_configured_issuer_key(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(squad.jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    jwk.update(kid="fixture", use="sig", alg="RS256")
    monkeypatch.setenv("API_KEYS_SQUAD_TEST_ISSUER_JWKS", json.dumps({"keys": [jwk]}))
    token = squad.jwt.encode({"sub": "fixture"}, private, algorithm="RS256", headers={"kid": "fixture"})
    key = squad.deployment_signing_key(token, binding())
    assert squad.jwt.decode(token, key, algorithms=["RS256"]) == {"sub": "fixture"}
    remote = Mock()
    monkeypatch.setattr(squad, "_github_keys", remote)
    squad.deployment_signing_key(token, binding("production"))
    remote.get_signing_key_from_jwt.assert_called_once_with(token)


def test_contacts_requires_its_own_test_tenant_and_audience(monkeypatch, claims):
    monkeypatch.setattr(squad.authority, "enabled", lambda: True)
    config = {
        "environment": "test", "tenant": str(squad.CONTACTS_TENANT),
        "subject": binding().subject, "workflow_ref": binding().workflow_ref,
        "repository_id": "123", "owner_id": "456", "operation": "a" * 32,
    }
    monkeypatch.setenv("API_KEYS_SQUAD_DEPLOYMENT_BINDING", json.dumps(config))
    with pytest.raises(HTTPException) as absent:
        squad.configured_binding(contacts=True)
    assert absent.value.status_code == 404
    monkeypatch.setenv("API_KEYS_CONTACTS_TEST_DEPLOYMENT_BINDING", json.dumps(config))
    contacts = squad.configured_binding(contacts=True)
    assert contacts.scopes == ("acl:contacts:read", "acl:contacts:write")
    assert contacts.name != squad.configured_binding().name
    with pytest.raises(HTTPException, match="deployment identity refused"):
        squad.require_deployment_claims(claims, contacts)
    squad.require_deployment_claims({**claims, "aud": contacts.audience}, contacts)
    for invalid in ({"environment": "production"}, {"tenant": str(uuid.UUID(int=1))}):
        monkeypatch.setenv("API_KEYS_CONTACTS_TEST_DEPLOYMENT_BINDING", json.dumps({**config, **invalid}))
        with pytest.raises(HTTPException) as refused:
            squad.configured_binding(contacts=True)
        assert refused.value.status_code == 503



def test_contacts_reusable_job_requires_both_exact_workflow_claims(monkeypatch, claims):
    monkeypatch.setattr(squad.authority, "enabled", lambda: True)
    config = {
        "environment": "test", "tenant": str(squad.CONTACTS_TENANT),
        "subject": binding().subject,
        "workflow_ref": "FyberLabs/infra/.github/workflows/nightly-integration.yml@refs/heads/main",
        "job_workflow_ref": "FyberLabs/infra/.github/workflows/nightly-batch.yml@refs/heads/main",
        "repository_id": "123", "owner_id": "456", "operation": "a" * 32,
    }
    setting = "API_KEYS_CONTACTS_TEST_DEPLOYMENT_BINDING"
    monkeypatch.setenv(setting, json.dumps(config))
    contacts = squad.configured_binding(contacts=True)
    expected = {**claims, "aud": contacts.audience, "workflow_ref": config["workflow_ref"],
                "job_workflow_ref": config["job_workflow_ref"]}
    squad.require_deployment_claims(expected, contacts)
    mismatches = [
        {key: value for key, value in expected.items() if key != "job_workflow_ref"},
        {**expected, "job_workflow_ref": config["workflow_ref"]},
        {**expected, "workflow_ref": config["job_workflow_ref"]},
    ]
    for mismatch in mismatches:
        with pytest.raises(HTTPException, match="deployment identity refused"):
            squad.require_deployment_claims(mismatch, contacts)

    for invalid in (None, config["job_workflow_ref"].replace("heads/main", "tags/test")):
        monkeypatch.setenv(setting, json.dumps({**config, "job_workflow_ref": invalid}))
        with pytest.raises(HTTPException, match="deployment binding invalid"):
            squad.configured_binding(contacts=True)

    monkeypatch.setenv("API_KEYS_SQUAD_DEPLOYMENT_BINDING", json.dumps(config))
    with pytest.raises(HTTPException, match="deployment binding invalid"):
        squad.configured_binding()


def test_owner_chain_grant_requires_its_test_workload_audience_and_job(monkeypatch, claims):
    monkeypatch.setattr(squad.authority, "enabled", lambda: True)
    config = {
        "environment": "test", "tenant": str(squad.CONTACTS_TENANT),
        "subject": binding().subject, "repository_id": "123", "owner_id": "456", "operation": "a" * 32,
        "workflow_ref": "FyberLabs/infra/.github/workflows/nightly-integration.yml@refs/heads/main",
        "job_workflow_ref": "FyberLabs/infra/.github/workflows/nightly-batch.yml@refs/heads/main",
    }
    setting = "API_KEYS_OWNER_CHAIN_TEST_DEPLOYMENT_BINDING"
    monkeypatch.setenv(setting, json.dumps(config))
    grant = squad.configured_binding(owner_chain_grant=True)
    expected = {**claims, "aud": grant.audience, "workflow_ref": config["workflow_ref"],
                "job_workflow_ref": config["job_workflow_ref"]}
    squad.require_deployment_claims(expected, grant)
    for changes in ({"aud": binding().audience}, {"job_workflow_ref": config["workflow_ref"]},
                    {"sub": "fixture-person"}, {"environment": "production"}):
        with pytest.raises(HTTPException, match="deployment identity refused"):
            squad.require_deployment_claims({**expected, **changes}, grant)

    del config["job_workflow_ref"]
    monkeypatch.setenv(setting, json.dumps(config))
    with pytest.raises(HTTPException, match="deployment binding invalid"):
        squad.configured_binding(owner_chain_grant=True)
