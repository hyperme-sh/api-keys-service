from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import uuid

import pytest
from jwt import InvalidTokenError

from api_keys_service import crypto, routes


@pytest.mark.parametrize('warm', [False, True], ids=['cold', 'warm'])
@pytest.mark.parametrize('failure', [None, 'missing', 'revoked', 'tenant', 'secret', 'verifier', 'authority', 'closed'])
async def test_validation_records_only_authorized_usage(monkeypatch, failure, warm):
    tenant = uuid.uuid4()
    previous = datetime(2020, 1, 1, tzinfo=UTC)
    row = SimpleNamespace(id=uuid.uuid4(), tenant_id=tenant, secret_hash='fixture-hash',
                          revoked_at=None, created_by_sub='fixture-owner',
                          purpose='service', scopes=['oracles:attest'], last_used_at=previous)
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: row)),
        flush=AsyncMock(),
    )
    monkeypatch.setattr(type(routes.settings), 'usable_api_keys_internal_token', lambda self: 'fixture-internal')
    monkeypatch.setattr(routes, 'set_current_tenant_id_guc', AsyncMock())
    verify = Mock(side_effect=lambda secret, hashed: (secret, hashed) == ('secret', 'fixture-hash'))
    monkeypatch.setattr(crypto, 'verify_secret', verify)
    monkeypatch.setattr(routes.authority, 'enabled', lambda: True)
    authority_check = AsyncMock(return_value=True)
    monkeypatch.setattr(routes.authority, 'key_use', authority_check)
    account_check = Mock()
    monkeypatch.setattr('controlplane_identity.account_lifecycle.require_open_account', account_check)
    request = routes.InternalValidateRequest(api_key='fixture.secret', tenant_id=tenant)

    if warm:
        first = await routes.internal_validate(request, 'fixture-internal', session)
        assert first.valid
        verify.assert_called_once_with('secret', 'fixture-hash')
        verify.reset_mock()
        session.execute.reset_mock()
        session.flush.reset_mock()
        authority_check.reset_mock()
        account_check.reset_mock()
        row.last_used_at = previous

    if failure == 'missing':
        session.execute.return_value = SimpleNamespace(scalar_one_or_none=lambda: None)
    if failure == 'revoked':
        row.revoked_at = previous
    if failure == 'tenant':
        row.tenant_id = uuid.uuid4()
    if failure == 'secret':
        request = routes.InternalValidateRequest(api_key='fixture.wrong', tenant_id=tenant)
    if failure == 'verifier':
        row.secret_hash = 'changed-hash'
    if failure == 'authority':
        authority_check.return_value = False
    if failure == 'closed':
        account_check.side_effect = InvalidTokenError('fixture account closed')

    result = await routes.internal_validate(request, 'fixture-internal', session)
    session.execute.assert_awaited_once()
    if failure in {'missing', 'revoked', 'tenant'} or (warm and failure not in {'secret', 'verifier'}):
        verify.assert_not_called()
    else:
        verify.assert_called_once()
    if failure in {None, 'authority', 'closed'}:
        authority_check.assert_awaited_once_with(session, row)
    if failure in {None, 'closed'}:
        account_check.assert_called_once_with({'sub': 'fixture-owner', 'tenant_id': str(tenant)})
    assert result.valid is (failure is None)
    if failure:
        assert row.last_used_at == previous
        session.flush.assert_not_awaited()
    else:
        assert row.last_used_at > previous
        assert result.key_id == row.id
        session.flush.assert_awaited_once()
