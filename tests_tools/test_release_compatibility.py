import importlib.util
import json
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "release_compatibility", Path(__file__).resolve().parents[1] / "scripts/check-release-compatibility.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def fixture(stable, *, version="0.1.2", resolved_revision="a" * 40):
    repository = "hyperme-sh/component"
    tag = "v0.1.2"
    revision = "a" * 40
    old_revision = "b" * 40

    def fetch(path, *options):
        if "/commits/" in path:
            return json.dumps({"sha": resolved_revision if path.endswith(tag) else old_revision}).encode()
        if "/releases?" in path:
            return json.dumps([stable]).encode()
        assert path == f"repos/{repository}/contents/pyproject.toml?ref={revision}"
        return f'[project]\nversion = "{version}"\n'.encode()

    return repository, tag, revision, fetch


def test_first_release_checks_tagged_source():
    policy.verify(*fixture([]))


def test_later_patch_follows_immutable_baseline():
    stable = [{"tag_name": "v0.1.1", "immutable": True, "prerelease": False, "draft": False}]
    policy.verify(*fixture(stable))


def test_mutable_release_cannot_be_the_baseline():
    stable = [{"tag_name": "v0.1.1", "immutable": False, "prerelease": False, "draft": False}]
    with pytest.raises(ValueError, match="immutable"):
        policy.verify(*fixture(stable))


def test_tag_must_match_source_version():
    with pytest.raises(ValueError, match="Tag does not match"):
        policy.verify(*fixture([], version="0.1.3"))


def test_moved_tag_is_refused():
    with pytest.raises(ValueError, match="Tag moved"):
        policy.verify(*fixture([], resolved_revision="b" * 40))


def test_older_version_is_refused():
    stable = [{"tag_name": "v0.2.0", "immutable": True, "prerelease": False, "draft": False}]
    with pytest.raises(ValueError, match="precede"):
        policy.verify(*fixture(stable))
