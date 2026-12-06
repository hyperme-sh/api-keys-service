import importlib.util
import json
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "release_compatibility", Path(__file__).resolve().parents[1] / "scripts/check-release-compatibility.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def fixture(stable, *, digest="c" * 64, resolved_revision="a" * 40):
    repository = "hyperme-sh/component"
    tag = "v0.1.2"
    revision = "a" * 40
    old_revision = "b" * 40

    def fetch(path, *options):
        if "/commits/" in path:
            return json.dumps({"sha": resolved_revision if path.endswith(tag) else old_revision}).encode()
        if "/releases?" in path:
            return json.dumps([stable]).encode()
        previous = path.endswith(old_revision)
        assert "/release.json?" in path
        artifact_hash = "d" * 64 if previous else digest
        return json.dumps({
            "schema_version": 1,
            "line": "0.1",
            "components": {"component": {
                "version": "0.1.1" if previous else "0.1.2",
                "artifact": {"kind": "package", "uri": f"urn:sha256:{artifact_hash}", "sha256": artifact_hash},
            }},
        }).encode()

    return repository, tag, revision, fetch


def test_first_release_uses_qualified_candidate():
    policy.verify(*fixture([]))


def test_patch_can_have_a_new_artifact_digest():
    stable = [{"tag_name": "v0.1.1", "immutable": True, "prerelease": False, "draft": False}]
    policy.verify(*fixture(stable))


def test_mutable_release_cannot_be_the_baseline():
    stable = [{"tag_name": "v0.1.1", "immutable": False, "prerelease": False, "draft": False}]
    with pytest.raises(ValueError, match="immutable"):
        policy.verify(*fixture(stable))


def test_invalid_artifact_digest_is_refused():
    with pytest.raises(ValueError, match="Invalid owner package declaration"):
        policy.verify(*fixture([], digest="invalid"))


def test_moved_tag_is_refused():
    with pytest.raises(ValueError, match="Tag moved"):
        policy.verify(*fixture([], resolved_revision="b" * 40))
