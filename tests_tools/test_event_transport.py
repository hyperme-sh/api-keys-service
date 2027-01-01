"""The runtime image and its frozen dependencies omit the retired event client."""

from pathlib import Path
import re
import tomllib

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("path", [
    "Dockerfile",
    "scripts/prepare_runtime_context.py",
    ".github/workflows/preparation.yml",
    ".github/workflows/publish-azure-runtime-image.yml",
])
def test_build_has_no_service_bus_option(path):
    source = (ROOT / path).read_text(encoding="utf-8").lower()
    assert "controlplane_servicebus" not in source
    assert not re.search(r"azure[-_.]+servicebus", source)


def test_frozen_dependencies_omit_service_bus():
    with (ROOT / "uv.lock").open("rb") as lock:
        packages = tomllib.load(lock)["package"]
    names = {re.sub(r"[-_.]+", "-", package["name"].lower()) for package in packages}
    assert "azure-servicebus" not in names
