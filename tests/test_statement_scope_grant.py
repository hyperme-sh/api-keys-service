import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from api_keys_service import statement_scope_grant as grant


KEY_ID = uuid.UUID(int=1)
CREDENTIAL = "a" * 16 + "." + "b" * 43


@pytest.fixture
def current_key(monkeypatch):
    monkeypatch.setenv("API_KEYS_TEST_OWNER_CHAIN_GRANT_KEY_ID", str(KEY_ID))
    monkeypatch.setenv("API_KEYS_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("API_KEYS_AUTHORITY_GENERATION", "test-reset-v1")
    monkeypatch.setenv("API_KEYS_AUTHORITY_MANIFEST_SHA256", "a" * 64)
    monkeypatch.setattr(grant.authority, "authorize", AsyncMock())
    monkeypatch.setattr(grant.authority, "key_binding", AsyncMock(return_value={
        "network_id": "s3r.ch", "scope_kind": "network", "organization_id": None,
    }))
    monkeypatch.setattr(grant, "require_owner_open", AsyncMock())
    monkeypatch.setattr(grant, "verify_service_key", AsyncMock(return_value=True))
    row = SimpleNamespace(
        id=KEY_ID, purpose="service", created_by_sub=grant.TEST_OWNER, revoked_at=None,
        name="s3rch-test-service-credential-" + "c" * 32, key_prefix="a" * 16,
        secret_hash="fixture", scopes=sorted(grant.STATEMENT_SCOPES) + ["acl:statements:test-signup"],
    )
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: row)),
        flush=AsyncMock(),
    )
    claims = {
        "iss": grant.authority.ISSUER, "spanopticon_auth": grant.authority.SPANOPTICON_AUTH,
        "scope_version": 1, "sub": grant.TEST_OWNER, "tenant_id": str(grant.TEST_TENANT),
        "scope_kind": "network", "network_id": "s3r.ch", "organization_id": None,
        "scope_generation": "test-reset-v1", "scope_manifest_sha256": "a" * 64,
    }
    return row, session, claims


async def test_appends_only_one_scope_to_the_existing_key(current_key):
    row, session, claims = current_key
    before = vars(row).copy()
    expected = [*row.scopes, grant.OWNER_CHAIN_SCOPE]
    for _ in range(2):
        assert await grant.grant_owner_chain_scope(
            session, grant.TEST_TENANT, KEY_ID, grant.TEST_OWNER, claims, CREDENTIAL,
        ) == expected
    assert vars(row) == {**before, "scopes": expected}
    session.flush.assert_awaited_once()
    assert "FOR UPDATE" in str(session.execute.await_args.args[0])


@pytest.mark.parametrize("mismatch", ["key", "tenant", "subject", "generation", "credential", "revoked", "policy"])
async def test_refuses_before_updating_an_unconfirmed_key(current_key, mismatch):
    row, session, claims = current_key
    tenant, key_id, subject = grant.TEST_TENANT, KEY_ID, grant.TEST_OWNER
    if mismatch == "key":
        key_id = uuid.UUID(int=2)
    if mismatch == "tenant":
        tenant = uuid.UUID(int=2)
    if mismatch == "subject":
        claims["sub"] = subject = str(uuid.UUID(int=2))
    if mismatch == "generation":
        claims["scope_generation"] = "stale"
    if mismatch == "credential":
        grant.verify_service_key.return_value = False
    if mismatch == "revoked":
        row.revoked_at = object()
    if mismatch == "policy":
        grant.authority.authorize.side_effect = [None, HTTPException(403, "Current key authority refused")]
    before = row.scopes.copy()
    with pytest.raises(HTTPException):
        await grant.grant_owner_chain_scope(session, tenant, key_id, subject, claims, CREDENTIAL)
    assert row.scopes == before
    session.flush.assert_not_awaited()
