import os

import uvicorn


def main() -> None:
    proxy = os.environ.get("API_KEYS_PLANE_PROXY_ONLY") == "1"
    if not proxy:
        from controlplane_api.metrics import start_metrics_server
        start_metrics_server()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(
        "api_keys_service.plane_proxy:app" if proxy else "api_keys_service.app:app",
        host=host,
        port=port,
        workers=1,  # Each worker would have its own database pool.
        factory=False,
    )


if __name__ == "__main__":
    main()
