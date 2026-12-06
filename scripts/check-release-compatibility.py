"""Verify the owner tag, artifact digest, and immutable stable release history."""
import json
import os
import re
import subprocess
import sys


VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(tag):
    match = VERSION.fullmatch(tag)
    require(match, f"Invalid stable version tag: {tag}")
    return tuple(map(int, match.groups()))


def api(path, *options):
    return subprocess.check_output(["gh", "api", *options, path], timeout=90)


def declaration(repository, revision, tag, fetch):
    prefix = f"repos/{repository}/contents/releases/candidate"
    header = ("-H", "Accept: application/vnd.github.raw+json")
    manifest = json.loads(fetch(f"{prefix}/release.json?ref={revision}", *header))
    owner = repository.split("/", 1)[1]
    require(manifest.get("schema_version") == 1 and manifest.get("line") == tag[1:].rsplit(".", 1)[0]
            and set(manifest["components"]) == {owner}, "Malformed owner release declaration")
    component = manifest["components"][owner]
    require(component["version"] == tag[1:], "Release declaration does not match its version tag")
    artifact = component["artifact"]
    require(artifact["kind"] == "package" and DIGEST.fullmatch(artifact["sha256"])
            and artifact["uri"] == f"urn:sha256:{artifact['sha256']}", "Invalid owner package declaration")
    return artifact["sha256"]


def verify(repository, tag, revision, fetch=api):
    requested = number(tag)
    require(SHA.fullmatch(revision), "Missing exact tag revision")
    require(json.loads(fetch(f"repos/{repository}/commits/{tag}"))["sha"] == revision,
            "Tag moved or differs from the workflow revision")
    digest = declaration(repository, revision, tag, fetch)
    pages = json.loads(fetch(f"repos/{repository}/releases?per_page=100", "--paginate", "--slurp"))
    require(isinstance(pages, list) and pages and all(isinstance(page, list) for page in pages),
            "Could not classify stable release history")
    stable = [release for page in pages for release in page if release["prerelease"] is False
              and release["draft"] is False]
    if not stable:
        return

    latest = max(stable, key=lambda release: number(release["tag_name"]))
    previous_tag = latest["tag_name"]
    previous = number(previous_tag)
    require(previous <= requested and latest.get("immutable") is True,
            "Stable baseline must precede the candidate and be immutable")
    previous_revision = json.loads(fetch(f"repos/{repository}/commits/{previous_tag}"))["sha"]
    require(SHA.fullmatch(previous_revision), "Stable baseline has no exact revision")
    baseline_digest = declaration(repository, previous_revision, previous_tag, fetch)
    if requested == previous:
        require(revision == previous_revision and digest == baseline_digest,
                "An existing stable version is immutable")


if __name__ == "__main__":
    verify(os.environ["GITHUB_REPOSITORY"], sys.argv[1], os.environ["GITHUB_SHA"])
