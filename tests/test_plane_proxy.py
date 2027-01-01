from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from api_keys_service.plane_proxy import create_app


@pytest.fixture
def proxy(monkeypatch):
    monkeypatch.setenv("PLANE_SERVICE_URL", "http://plane:8000")
    app = create_app()
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(201, json={"id":"key"}, headers={"Set-Cookie":"ignored"})

    app.state.transport = httpx.MockTransport(handle)
    with TestClient(app) as client:
        yield client, calls


@pytest.mark.parametrize("method,path", [
    ("POST","api-keys"), ("GET","api-keys"), ("PATCH","api-keys/00000000-0000-4000-8000-000000000001"),
    ("DELETE","api-keys/00000000-0000-4000-8000-000000000001"), ("POST","internal/validate"), ("POST","internal/touch")
])
def test_exact_plane_contract(proxy, method, path):
    client, calls = proxy
    headers = {"Authorization":"Bearer session","X-Tenant-ID":str(uuid4()),
               "X-Internal-Token":"gateway","Cookie":"ignored", "Idempotency-Key":str(uuid4())}
    response = client.request(method,"/api/v1/"+path, headers=headers, json={"name":"test"})
    assert response.status_code == 201 and response.json() == {"id":"key"}
    assert response.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in response.headers
    request, = calls
    assert str(request.url) == "http://plane:8000/api/v1/"+path and request.method == method
    assert request.headers["X-Tenant-ID"] == headers["X-Tenant-ID"]
    assert request.headers["Idempotency-Key"] == headers["Idempotency-Key"]
    assert "Cookie" not in request.headers
    assert ("X-Internal-Token" in request.headers) == path.startswith("internal/")
    assert ("Authorization" in request.headers) == path.startswith("api-keys")


def test_refuses_missing_or_ambiguous_auth_and_unrelated_routes(proxy):
    client, calls = proxy
    assert client.get("/api/v1/api-keys").status_code == 401
    assert client.post("/api/v1/internal/validate", headers={"Authorization":"Bearer person"}).status_code == 401
    assert client.post("/api/v1/internal/other").status_code == 404
    assert client.get("/api/v1/api-keys", headers=[("Authorization","a"),("Authorization","b")]).status_code == 400
    assert not calls


@pytest.mark.parametrize("url", ["","http://other","https://name:secret@plane","https://plane/path"])
def test_invalid_configuration(proxy, monkeypatch, url):
    client, calls = proxy
    monkeypatch.setenv("PLANE_SERVICE_URL",url)
    assert client.get("/api/v1/api-keys",headers={"Authorization":"Bearer person"}).status_code == 503
    assert not calls


@pytest.mark.parametrize("status,expected",[(307,502),(403,403),(409,409),(422,422),(503,503)])
def test_no_redirect_or_sensitive_diagnostics(proxy,status,expected):
    client,_ = proxy
    client.app.state.transport = httpx.MockTransport(lambda request: httpx.Response(
        status, text="sensitive", headers={"Location":"https://other.invalid"}))
    response = client.get("/api/v1/api-keys",headers={"Authorization":"Bearer session"})
    assert response.status_code == expected and "sensitive" not in response.text and "location" not in response.headers


def test_proxy_entrypoint_skips_sql_configuration(monkeypatch):
    import subprocess
    import sys
    import os

    environment = dict(os.environ, API_KEYS_PLANE_PROXY_ONLY="1", PLANE_SERVICE_URL="http://plane:8000")
    environment.pop("DATABASE_URL", None)
    subprocess.run([sys.executable, "-I", "-c", """
import sys
from unittest.mock import patch
from api_keys_service.main import main
with patch("uvicorn.run") as run:
    main()
    assert run.call_args.args[0] == "api_keys_service.plane_proxy:app"
from api_keys_service.plane_proxy import app
assert "/api/v1/api-keys" in app.openapi()["paths"]
assert not {"api_keys_service.database", "sqlalchemy", "asyncpg", "psycopg"} & sys.modules.keys()
"""], env=environment, check=True, timeout=30)


@pytest.mark.parametrize("operation", ["account-status", "owner-inventory", "close-owner", "purge-owner"])
def test_closure_only_forwards_coordinator_credential(proxy, operation):
    client, calls = proxy
    path = "/api/v1/api-keys/internal/" + operation
    headers = {"Authorization": "Bearer session", "X-Internal-Token": "gateway"}
    assert client.post(path, headers=headers).status_code == 401
    token = "X-Account-Lifecycle-Token"
    assert client.post(path, headers=[(token, "a"), (token, "b")]).status_code == 400
    response = client.post(path, headers={**headers, token: "coordinator"}, json={"subject": "owner"})
    assert response.status_code == 201
    request, = calls
    assert request.url.path == path and request.headers[token] == "coordinator"
    assert not any(name in request.headers for name in headers)
