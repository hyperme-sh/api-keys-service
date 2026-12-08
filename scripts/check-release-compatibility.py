"""Verify the owner version tag, tagged package version, and immutable stable history."""
import json
import os
import re
import subprocess
import sys
import tomllib


VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(tag):
    match = VERSION.fullmatch(tag)
    require(match, f"Invalid stable version tag: {tag}")
    return tuple(map(int, match.groups()))


def api(path, *options):
    return subprocess.check_output(["gh", "api", *options, path], timeout=90)


def verify(repository, tag, revision, fetch=api):
    requested = number(tag)
    require(SHA.fullmatch(revision), "Missing exact tag revision")
    require(json.loads(fetch(f"repos/{repository}/commits/{tag}"))["sha"] == revision,
            "Tag moved or differs from the workflow revision")
    project = fetch(f"repos/{repository}/contents/pyproject.toml?ref={revision}",
                    "-H", "Accept: application/vnd.github.raw+json")
    require(tomllib.loads(project.decode())["project"]["version"] == tag[1:],
            "Tag does not match the source package version")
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
    if requested == previous:
        require(revision == previous_revision, "An existing stable version is immutable")


if __name__ == "__main__":
    verify(os.environ["GITHUB_REPOSITORY"], sys.argv[1], os.environ["GITHUB_SHA"])
