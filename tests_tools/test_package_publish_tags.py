from pathlib import Path

WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/package.yml").read_text()


def test_main_publish_updates_latest_not_channel_aliases():
    publish = WORKFLOW.split("      - name: Publish qualified runtime to GHCR\n", 1)[1]
    publish = publish.split("      - name: Recover interrupted", 1)[0]
    assert ":test" not in publish
    assert ":prod" not in publish
    assert 'imagetools create --prefer-index=false --tag "$repo:latest"' in publish