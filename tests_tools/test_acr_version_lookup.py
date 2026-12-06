import re
import subprocess
from pathlib import Path
from textwrap import dedent


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish-azure-runtime-image.yml"
DIGEST = "sha256:" + "a" * 64


def check_tag(tags, *, found_digest=DIGEST, lookup_status=0):
    step = re.search(
        r"^ {10}ensure_acr_version\(\) \{\n.*?^ {10}\}", WORKFLOW.read_text(), re.MULTILINE | re.DOTALL,
    )
    assert step is not None
    stubs = """
    az() {
      case "$3" in
        show-tags) printf '%s\n' "$TAGS"; return "$LOOKUP_STATUS" ;;
        show) jq -n --arg digest "$FOUND_DIGEST" '{digest: $digest}' ;;
        *) return 99 ;;
      esac
    }
    skopeo() {
      printf 'copy %s\n' "${@: -1}"
    }
    """
    return subprocess.run(
        ["bash", "-c", "set -euo pipefail\n" + dedent(stubs) + dedent(step.group()) + "\nensure_acr_version"],
        env={
            "PATH": "/usr/bin:/bin",
            "TAGS": tags,
            "FOUND_DIGEST": found_digest,
            "LOOKUP_STATUS": str(lookup_status),
            "VERSION_TAG": "v0.1.3",
            "DIGEST": DIGEST,
            "registry": "acrfybercg47",
            "target": "acrfybercg47.azurecr.io/api-keys-service:v0.1.3",
            "snapshot": "/verified",
            "DOCKER_CONFIG": "/docker",
        },
        text=True,
        capture_output=True,
        check=False,
    )


def test_copies_only_when_registry_confirms_tag_absence():
    result = check_tag('["v0.1.2","v0.1.30"]')
    assert result.returncode == 0, result.stderr
    assert result.stdout == "copy docker://acrfybercg47.azurecr.io/api-keys-service:v0.1.3\n"


def test_reuses_exact_tag_and_refuses_conflicting_digest():
    result = check_tag('["v0.1.3"]')
    assert (result.returncode, result.stdout) == (0, "")
    result = check_tag('["v0.1.3"]', found_digest="sha256:" + "b" * 64)
    assert result.returncode != 0
    assert result.stdout == ""


def test_refuses_failed_or_ambiguous_tag_queries():
    for tags, status in (("[]", 1), ("null", 0), ('["v0.1.3", "v0.1.3"]', 0), ("", 0)):
        result = check_tag(tags, lookup_status=status)
        assert result.returncode != 0
        assert result.stdout == ""
