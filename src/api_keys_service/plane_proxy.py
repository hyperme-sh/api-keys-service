"""Compatibility transport for Plane's organization key API."""
from importlib.metadata import version
import os
from urllib.parse import urlsplit
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request, Response
import httpx


def origin():
    url = os.environ.get("PLANE_SERVICE_URL", "").rstrip("/")
    try:
        parts = urlsplit(url)
        if (parts.hostname and not parts.path and not parts.query and not parts.fragment
                and parts.username is None and parts.password is None
                and (parts.scheme == "https" or url == "http://plane:8000")):
            return url
    except ValueError:
        raise HTTPException(503, "Plane origin unavailable") from None
    raise HTTPException(503, "Plane origin unavailable")


async def forward(request, path, *, required="Authorization"):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    for name in (required, "X-Tenant-ID", "Idempotency-Key"):
        values = request.headers.getlist(name)
        if len(values) > 1:
            raise HTTPException(400, "Ambiguous request")
        if values:
            headers[name] = values[0]
    if not headers.get(required):
        raise HTTPException(401, "Credential required")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "Request too large")
        body.extend(chunk)
    try:
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=10,
                                     transport=getattr(request.app.state, "transport", None)) as client:
            result = await client.request(request.method, httpx.URL(origin()).copy_with(path="/api/v1/" + path),
                                          headers=headers, content=bytes(body))
    except (httpx.HTTPError, httpx.InvalidURL):
        raise HTTPException(503, "Plane unavailable") from None
    if 300 <= result.status_code < 400:
        raise HTTPException(502, "Unexpected Plane redirect")
    # Never echo validation input or diagnostics that might contain a key.
    if result.status_code >= 400:
        raise HTTPException(result.status_code, "Plane refused key request")
    if result.status_code != 204 and result.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(502, "Unexpected Plane response")
    return Response(content=result.content, status_code=result.status_code, media_type="application/json",
                    headers={"Cache-Control": "no-store"})


def create_app():
    app = FastAPI(title="API keys compatibility proxy", redirect_slashes=False)

    @app.get("/api/v1/health/")
    def health():
        origin()
        return {"status":"Ok"}

    @app.get("/version")
    def identity():
        return {"version":version("api-keys-service"), "git_sha":os.getenv("GIT_SHA"),
                "built_at":os.getenv("BUILT_AT"), "service":os.getenv("SERVICE_NAME","api-keys-service")}

    @app.get("/api/v1/api-keys")
    @app.post("/api/v1/api-keys")
    async def collection(request: Request):
        return await forward(request, "api-keys")

    @app.patch("/api/v1/api-keys/{key_id}")
    @app.delete("/api/v1/api-keys/{key_id}")
    async def item(request: Request, key_id: UUID):
        return await forward(request, f"api-keys/{key_id}")

    @app.post("/api/v1/internal/validate")
    async def validate(request: Request):
        return await forward(request, "internal/validate", required="X-Internal-Token")

    @app.post("/api/v1/internal/touch")
    async def touch(request: Request):
        return await forward(request, "internal/touch", required="X-Internal-Token")

    @app.post("/api/v1/api-keys/internal/{operation}", include_in_schema=False)
    async def closure(request: Request, operation: Literal[
        "account-status", "owner-inventory", "close-owner", "purge-owner",
    ]):
        return await forward(request, f"api-keys/internal/{operation}", required="X-Account-Lifecycle-Token")

    return app


app = create_app()
