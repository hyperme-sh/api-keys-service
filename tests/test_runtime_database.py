from unittest.mock import AsyncMock, Mock

import pytest

import api_keys_service.app as service
import api_keys_service.database as database


@pytest.mark.asyncio
async def test_startup_and_requests_share_the_pool(monkeypatch):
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
        assert create.call_args.kwargs["pool_pre_ping"] is True
