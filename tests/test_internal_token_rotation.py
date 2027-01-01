from types import SimpleNamespace
from unittest.mock import AsyncMock
import uuid

import pytest
from fastapi import HTTPException
from controlplane_api.config import Settings

from api_keys_service import routes
from api_keys_service.internal_auth import caller_token_matches

CURRENT='a'*48
PREVIOUS='b'*48


def configured(current=CURRENT):
    return SimpleNamespace(usable_api_keys_internal_token=lambda: current,
                           api_keys_internal_token_previous=PREVIOUS)


@pytest.mark.parametrize("presented", [CURRENT, PREVIOUS, "wrong", "", None])
def test_only_current_token_accepted(presented):
    assert caller_token_matches(presented, configured()) is (presented == CURRENT)
    assert not caller_token_matches(presented, configured(None))


async def test_current_token_reaches_validate_and_touch(monkeypatch):
    presented = CURRENT
    monkeypatch.setattr(routes,'settings',configured())
    session=SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda:None)),flush=AsyncMock())
    monkeypatch.setattr(routes.authority,'enabled',lambda:False)
    result=await routes.internal_validate(routes.InternalValidateRequest(api_key='malformed',tenant_id=uuid.uuid4()),presented,session)
    assert not result.valid
    session.execute.assert_not_awaited()
    await routes.internal_touch(routes.InternalTouchRequest(key_id=uuid.uuid4()),presented,session,None)
    session.execute.assert_awaited_once()


@pytest.mark.parametrize('endpoint',['validate','touch'])
@pytest.mark.parametrize("legacy_setting", [True, False])
async def test_retired_token_rejected_before_database(monkeypatch, endpoint, legacy_setting):
    settings = configured()
    if not legacy_setting:
        del settings.api_keys_internal_token_previous
    monkeypatch.setenv("API_KEYS_INTERNAL_TOKEN_PREVIOUS", PREVIOUS)
    monkeypatch.setattr(routes, "settings", settings)
    session=SimpleNamespace(execute=AsyncMock())
    with pytest.raises(HTTPException) as error:
        if endpoint=='validate':
            await routes.internal_validate(routes.InternalValidateRequest(api_key='malformed',tenant_id=uuid.uuid4()),PREVIOUS,session)
        else:
            await routes.internal_touch(routes.InternalTouchRequest(key_id=uuid.uuid4()),PREVIOUS,session,None)
    assert error.value.status_code==401
    session.execute.assert_not_awaited()

@pytest.mark.parametrize("value", [None, "", "dev-api-keys-internal-token"])
def test_unusable_current_token_logs_only_setting(monkeypatch, caplog, value):
    monkeypatch.delenv("API_KEYS_INTERNAL_TOKEN", raising=False)
    overrides = {} if value is None else {"API_KEYS_INTERNAL_TOKEN": value}
    settings = Settings(_env_file=None, **overrides)
    assert not caller_token_matches(PREVIOUS, settings)
    assert "API_KEYS_INTERNAL_TOKEN" in caplog.text
    assert PREVIOUS not in caplog.text
    assert "dev-api-keys-internal-token" not in caplog.text
