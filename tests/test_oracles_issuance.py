import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import jwt
import pytest

from api_keys_service import oracles_issuance as oracles, routes, squad_issuance


SUBJECT = str(uuid.UUID(int=10))
OTHER_SUBJECT = str(uuid.UUID(int=11))
CREDENTIAL = "a" * 16 + "." + "b" * 43


@pytest.fixture
def token_factory(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(
        squad_issuance, "_github_keys",
        Mock(get_signing_key_from_jwt=Mock(return_value=SimpleNamespace(key=key.public_key()))),
    )

    def token(**changes):
        now = int(time.time())
        claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "aud": "spanopticon:oracles-issuance:production",
            "repository": "FyberLabs/infra",
            "repository_id": "1170063982",
            "repository_owner_id": "6407916",
            "environment": "production",
            "sub": "repo:FyberLabs/infra:environment:production",
            "ref": "refs/heads/main",
            "workflow_ref": (
                "FyberLabs/infra/.github/workflows/terraform-production-site-backends.yml@refs/heads/main"
            ),
            "event_name": "workflow_dispatch",
        }
        return "Bearer " + jwt.encode(claims | changes, key, algorithm="RS256")

    return token


@pytest.fixture
def endpoint(monkeypatch):
    monkeypatch.setenv("API_KEYS_SCOPED_AUTHORITY_REQUIRED", "1")
    app = FastAPI()
    app.include_router(oracles.router, prefix="/api/v1")
    app.dependency_overrides[oracles.get_db_session] = lambda: None

    @app.middleware("http")
    async def tenant(request, call_next):
        request.state.tenant_id = uuid.UUID(request.headers["X-Tenant-ID"])
        return await call_next(request)

    reconcile = AsyncMock(return_value={"state": "active", "key_id": str(oracles.KEY_ID)})
    monkeypatch.setattr(oracles, "reconcile", reconcile)

    def call(token, *, tenant_id=oracles.TENANT, body=None, subject=SUBJECT, path="oracles-credential"):
        headers = {"X-Tenant-ID": str(tenant_id), "Authorization": token}
        if subject is not None:
            headers["X-API-Keys-Owner-Subject"] = subject
        with TestClient(app) as client:
            return client.put(
                f"/api/v1/internal/{path}",
                headers=headers,
                json={"credential": CREDENTIAL} if body is None else body,
            )

    return call, reconcile


@pytest.mark.parametrize("subject", [SUBJECT, OTHER_SUBJECT])
def test_production_workload_passes_requested_owner_to_reconciliation(endpoint, token_factory, subject):
    call, reconcile = endpoint
    response = call(token_factory(), subject=subject)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {"state": "active", "key_id": str(oracles.KEY_ID)}
    reconcile.assert_awaited_once_with(None, subject, CREDENTIAL, oracles.ORACLES)


@pytest.mark.parametrize("claims,status", [
    ({"iss": "https://login.example.invalid"}, 401),
    ({"aud": "api://AzureADTokenExchange"}, 401),
    ({"repository": "another/infra"}, 403),
    ({"repository_id": "9"}, 403),
    ({"repository_owner_id": "9"}, 403),
    ({"environment": "test", "sub": "repo:FyberLabs/infra:environment:test"}, 403),
    ({"sub": SUBJECT}, 403),
    ({"ref": "refs/heads/experiment"}, 403),
    ({"workflow_ref": "FyberLabs/infra/.github/workflows/other.yml@refs/heads/main"}, 403),
    ({"job_workflow_ref": "FyberLabs/infra/.github/workflows/other.yml@refs/heads/main"}, 403),
    ({"event_name": "pull_request_target"}, 403),
])
def test_different_workload_is_refused(endpoint, token_factory, claims, status):
    call, reconcile = endpoint
    assert call(token_factory(**claims)).status_code == status
    reconcile.assert_not_awaited()


def test_tenant_and_scope_cannot_be_overridden(endpoint, token_factory):
    call, reconcile = endpoint
    token = token_factory()
    assert call(token, tenant_id=uuid.UUID(int=1)).status_code == 403
    assert call(token, body={"credential": CREDENTIAL, "scopes": ["other:write"]}).status_code == 422
    assert call(token, body={"credential": "bad format"}).status_code == 400
    reconcile.assert_not_awaited()


def test_workload_must_supply_an_owner_for_mint_and_status(endpoint, token_factory):
    call, reconcile = endpoint
    token = token_factory()
    assert call(token, subject=None).status_code == 400
    assert call(token, subject=None, body={}).status_code == 400
    assert call(token, subject="").status_code == 422
    assert call(token, subject="a" * 513).status_code == 422
    reconcile.assert_not_awaited()


def test_route_requires_scoped_authority(endpoint, token_factory, monkeypatch):
    call, reconcile = endpoint
    token = token_factory()
    monkeypatch.delenv("API_KEYS_SCOPED_AUTHORITY_REQUIRED")
    assert call(token).status_code == 404
    reconcile.assert_not_awaited()


@pytest.fixture
def inventory(monkeypatch):
    rows = []
    names = SimpleNamespace(
        configured_selection=Mock(return_value=object()),
        authorize=AsyncMock(),
        key_binding=AsyncMock(return_value={
            "network_id": "s3r.ch", "scope_kind": "network", "organization_id": None,
        }),
        bind=AsyncMock(),
    )
    for name, value in vars(names).items():
        monkeypatch.setattr(oracles.authority, name, value)
    monkeypatch.setattr(oracles, "require_owner_open", AsyncMock())
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalars=lambda: rows)),
        add=Mock(side_effect=rows.append),
        flush=AsyncMock(),
    )
    return session, rows, names


async def test_lost_response_reuses_same_key_and_keeps_revocation(inventory):
    session, rows, owner = inventory
    assert await oracles.reconcile(session, SUBJECT, None, oracles.ORACLES) == {"state": "absent", "key_id": None}
    first = await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    row, = rows
    assert tuple(row.scopes) == ("oracles:attest",)
    assert row.purpose == "service" and row.created_by_sub == SUBJECT and row.tenant_id == oracles.TENANT
    assert row.secret_hash != CREDENTIAL.split(".")[1]
    assert owner.authorize.await_args.kwargs == {
        "purpose": "service", "scopes": ("oracles:attest",), "deployment_operation": None,
    }
    owner.bind.assert_awaited_once_with(session, row, owner.configured_selection.return_value)

    row.name = "renamed by existing owner"
    assert await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES) == first
    with pytest.raises(HTTPException, match="credential value differs"):
        await oracles.reconcile(session, SUBJECT, "a" * 16 + "." + "c" * 43, oracles.ORACLES)
    row.revoked_at = object()
    with pytest.raises(HTTPException, match="credential revoked"):
        await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    session.add.assert_called_once()


async def test_refuses_to_adopt_a_different_existing_key(inventory):
    session, rows, _ = inventory
    rows.append(SimpleNamespace(id=uuid.UUID(int=20)))
    with pytest.raises(HTTPException, match="Existing Oracles credential"):
        await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    session.add.assert_not_called()


async def test_user_authority_denial_prevents_issuance(inventory):
    session, _, owner = inventory
    owner.authorize.side_effect = HTTPException(403, "Current key authority refused")
    with pytest.raises(HTTPException, match="Current key authority refused"):
        await oracles.reconcile(session, OTHER_SUBJECT, CREDENTIAL, oracles.ORACLES)
    owner.configured_selection.assert_called_once_with({
        "tenant_id": oracles.TENANT,
        "organization_id": None,
        "network_id": "s3r.ch",
        "scope_kind": "network",
        "owner_sub": OTHER_SUBJECT,
    })
    session.execute.assert_not_awaited()
    session.add.assert_not_called()


async def test_user_authority_is_rechecked_before_reconciling_an_existing_key(inventory):
    session, rows, owner = inventory
    await oracles.reconcile(session, OTHER_SUBJECT, CREDENTIAL, oracles.ORACLES)
    assert rows[0].created_by_sub == OTHER_SUBJECT

    owner.authorize.side_effect = HTTPException(403, "Current key authority refused")
    session.execute.reset_mock()
    for candidate in (None, CREDENTIAL):
        with pytest.raises(HTTPException, match="Current key authority refused"):
            await oracles.reconcile(session, OTHER_SUBJECT, candidate, oracles.ORACLES)
    assert owner.authorize.await_count == 3
    session.execute.assert_not_awaited()
    session.add.assert_called_once()


async def test_existing_id_does_not_override_ownership_and_scope(inventory):
    session, rows, _ = inventory
    await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    row, = rows
    row.scopes = ["oracles:attest", "other:write"]
    with pytest.raises(HTTPException, match="credential ownership differs"):
        await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    row.scopes = ["oracles:attest"]
    row.created_by_sub = str(uuid.UUID(int=11))
    with pytest.raises(HTTPException, match="credential ownership differs"):
        await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.ORACLES)
    session.add.assert_called_once()


@pytest.mark.parametrize("scopes", [
    ["oracles:attest"], ["oracles:attest", "other:write"], ["payments:access"], ["turn:allocate"],
    ["oracles:attest", "payments:access", "turn:allocate"],
])
async def test_production_oracles_scope_is_refused_on_user_mint(scopes):
    with pytest.raises(HTTPException, match="require deployment credential issuance"):
        await routes.create_api_key(
            SimpleNamespace(state=SimpleNamespace(tenant_id=oracles.TENANT)),
            SimpleNamespace(sub=SUBJECT),
            SimpleNamespace(purpose="service", scopes=scopes), oracles.TENANT, None, {},
        )


def test_site_endpoint_requires_its_own_main_workflow_and_audience(endpoint, token_factory):
    call, reconcile = endpoint
    path = "s3rch-site-credential"
    audience = oracles.SITE.workload.audience
    workflow = oracles.SITE.workload.workflow_ref
    assert call(token_factory(), path=path).status_code == 401
    assert call(token_factory(aud=audience), path=path).status_code == 403
    assert call(token_factory(aud=audience, workflow_ref=workflow, event_name="push"), path=path).status_code == 403
    token = token_factory(aud=audience, workflow_ref=workflow)
    assert call(token, path=path, tenant_id=uuid.UUID(int=1)).status_code == 403
    assert call(token, path=path, body={"scopes": ["turn:allocate"]}).status_code == 422
    assert call(token, path=path, subject=None).status_code == 400
    assert call(token).status_code == 401
    reconcile.assert_not_awaited()

    assert call(token, path=path).status_code == 200
    reconcile.assert_awaited_once_with(None, SUBJECT, CREDENTIAL, oracles.SITE)


async def test_site_retries_preserve_fixed_scopes_and_current_authority(inventory):
    session, rows, owner = inventory
    first = await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.SITE)
    row, = rows
    assert first == {"state": "active", "key_id": str(oracles.SITE.key_id)}
    assert oracles.SITE.key_id != oracles.ORACLES.key_id
    assert row.scopes == ["oracles:attest", "payments:access", "turn:allocate"]
    assert owner.authorize.await_args.kwargs == {
        "purpose": "service", "scopes": tuple(row.scopes), "deployment_operation": "s3rch-site",
    }
    assert await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.SITE) == first
    owner.authorize.side_effect = HTTPException(403, "Current key authority refused")
    with pytest.raises(HTTPException, match="Current key authority refused"):
        await oracles.reconcile(session, SUBJECT, CREDENTIAL, oracles.SITE)
    session.add.assert_called_once()
