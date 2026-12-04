from unittest.mock import AsyncMock, Mock

import pytest

import api_keys_service.app as service
import api_keys_service.database as database
from api_keys_service.database import runtime_engine


@pytest.mark.asyncio
@pytest.mark.parametrize(("size", "overflow"), [(None, None), ("1", "1")])
async def test_startup_and_requests_share_the_bounded_pool(monkeypatch, size, overflow):
    for name, value in (("API_KEYS_DB_POOL_SIZE", size), ("API_KEYS_DB_MAX_OVERFLOW", overflow)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    verify = AsyncMock()
    sessions = Mock()
    create = Mock(wraps=database.create_async_engine)
    monkeypatch.setattr(database, "create_async_engine", create)
    monkeypatch.setattr(service, "verify_runtime", verify)
    monkeypatch.setattr(service, "configure_session_maker", sessions)
    app = service.create_app()

    async with app.router.lifespan_context(app):
        engine = app.state.async_engine
        verify.assert_awaited_once_with(engine)
        assert sessions.call_args.args[0].kw["bind"] is engine
        assert engine.pool.size() == (int(size) if size is not None else 2)
        assert create.call_args.kwargs["max_overflow"] == (int(overflow) if overflow is not None else 0)
        assert create.call_args.kwargs["pool_pre_ping"] is True


@pytest.mark.parametrize(("size", "overflow"), [("0", "0"), ("3", "0"), ("2", "1"), ("1", "-1"), ("invalid", "0")])
def test_runtime_refuses_invalid_or_unbounded_pool_config(monkeypatch, size, overflow):
    monkeypatch.setenv("API_KEYS_DB_POOL_SIZE", size)
    monkeypatch.setenv("API_KEYS_DB_MAX_OVERFLOW", overflow)

    with pytest.raises(ValueError, match="API Keys database pool"):
        runtime_engine("postgresql://fixture@127.0.0.1/postgres")
