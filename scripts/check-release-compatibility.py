"""Verify the exact owner tag against its most recent immutable stable contract."""
import hashlib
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
    require(component["version"] == tag[1:] and component["contract"] == "contract.json",
            "Release declaration does not match its version tag")
    contract = fetch(f"{prefix}/contract.json?ref={revision}", *header)
    require(hashlib.sha256(contract).hexdigest() == component["contract_sha256"],
            "Owner contract bytes do not match the declaration")
    artifact = component["artifact"]
    require(artifact["kind"] == "package" and DIGEST.fullmatch(artifact["sha256"])
            and artifact["uri"] == f"urn:sha256:{artifact['sha256']}", "Invalid owner package declaration")
    return json.loads(contract), artifact


def verify(repository, tag, revision, fetch=api):
    requested = number(tag)
    require(SHA.fullmatch(revision), "Missing exact tag revision")
    require(json.loads(fetch(f"repos/{repository}/commits/{tag}"))["sha"] == revision,
            "Tag moved or differs from the workflow revision")
    candidate, artifact = declaration(repository, revision, tag, fetch)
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
    baseline, baseline_artifact = declaration(repository, previous_revision, previous_tag, fetch)
    if requested == previous:
        require(revision == previous_revision and artifact == baseline_artifact,
                "An existing stable version is immutable")
    if requested[:2] == previous[:2]:
        require(candidate == baseline, "Patch changed the accepted owner contract")
    elif requested[0] == previous[0]:
        require(candidate == baseline or additive_python_modules(baseline, candidate),
                "Minor release changed the accepted owner contract")


def additive_python_modules(old, new):
    """Accept only extra ordinary modules in already-existing Python packages.

    Complete byte manifests remain authoritative: no existing runtime byte,
    package initializer, coverage declaration or manifest field may change.
    Consumer tests are still required; this is not semantic/provider acceptance.
    """
    fields = {'schema_version', 'coverage', 'packaged_file_sha256'}
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    if set(old) != fields or set(new) != fields or old['schema_version'] != 1 or new['schema_version'] != 1:
        return False
    if old['coverage'] != new['coverage'] or not isinstance(old['coverage'], str):
        return False
    before, after = old['packaged_file_sha256'], new['packaged_file_sha256']
    if not isinstance(before, dict) or not before or not isinstance(after, dict):
        return False
    for files in (before, after):
        for name, digest in files.items():
            if not isinstance(name, str) or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
                return False
            parts = name.split('/')
            if len(parts) < 2 or any(not part.isidentifier() or not part.isascii() for part in parts[:-1]):
                return False
            if parts[-1] in {'', '.', '..'} or '\\' in name:
                return False
    if any(after.get(name) != digest for name, digest in before.items()):
        return False
    added = set(after) - set(before)
    if not added or len({name.casefold() for name in after}) != len(after):
        return False
    for name in added:
        parent, leaf = name.rsplit('/', 1)
        stem = leaf.removesuffix('.py')
        if not leaf.endswith('.py') or not stem.isidentifier() or not stem.isascii() or stem.startswith('__'):
            return False
        if parent + '/__init__.py' not in before:
            return False
        if any(existing.startswith(parent + '/' + stem + '/') for existing in before):
            return False
    return True


if __name__ == "__main__":
    verify(os.environ["GITHUB_REPOSITORY"], sys.argv[1], os.environ["GITHUB_SHA"])
