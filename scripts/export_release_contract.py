"""Inspect complete api-keys-service wheel contents without importing candidate code."""
import argparse
import email.parser
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tomllib
import zipfile


def snapshot(wheel):
    raw = Path(wheel).read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or any('..' in PurePosixPath(n).parts or n.startswith('/') for n in names):
            raise ValueError('Duplicate or unsafe wheel paths')
        metadata_files = [n for n in names if re.fullmatch(r'api_keys_service-[^/]+\.dist-info/METADATA', n)]
        if len(metadata_files) != 1:
            raise ValueError('Expected one api-keys-service distribution')
        prefix = metadata_files[0].removesuffix('METADATA')
        runtime = [n for n in names if not n.startswith(prefix)]
        if not runtime or any(not n.startswith('api_keys_service/') for n in runtime):
            raise ValueError('Unexpected distribution contents')
        metadata = email.parser.BytesParser().parsebytes(archive.read(metadata_files[0]))
        versions = metadata.get_all('Version', [])
        if metadata.get_all('Name') != ['api-keys-service'] or len(versions) != 1:
            raise ValueError('Wrong or ambiguous distribution identity')
        ver = versions[0]
        if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', ver) or prefix != f'api_keys_service-{ver}.dist-info/':
            raise ValueError('Invalid package version')
        contents = {n: archive.read(n) for n in sorted(runtime)}
    root = contents.get('api_keys_service/__init__.py')
    if root is None:
        raise ValueError('Missing api-keys-service package exports')
    contract = {'schema_version': 1,
                'coverage': 'conservative complete packaged api-keys-service runtime and resources',
                'packaged_file_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in contents.items()}}
    encoded = (json.dumps(contract, sort_keys=True, indent=2)+'\n').encode()
    evidence = {'schema_version': 1, 'distribution': 'api-keys-service', 'version': ver,
                'wheel_sha256': hashlib.sha256(raw).hexdigest(), 'wheel_size': len(raw),
                'contract_sha256': hashlib.sha256(encoded).hexdigest(),
                'qualification': 'artifact inspection; semantic/provider qualification is separate'}
    return encoded, evidence


def release_candidate(root, contract, metadata):
    """Bind the release declaration to the tested wheel and its source version."""
    policy = json.loads((root / 'release-policy.json').read_text())
    project = tomllib.loads((root / 'pyproject.toml').read_text())['project']
    version = metadata['version']
    if version != project['version'] or version.rsplit('.', 1)[0] != policy['line']:
        raise ValueError('Wheel version does not match its package version and release line')

    wheel_sha256 = metadata['wheel_sha256']
    manifest = {
        'schema_version': 1,
        'line': policy['line'],
        'components': {
            policy['component']: {
                'version': version,
                'contract': 'contract.json',
                'contract_sha256': metadata['contract_sha256'],
                'artifact': {
                    'kind': 'package',
                    'uri': f'urn:sha256:{wheel_sha256}',
                    'sha256': wheel_sha256,
                },
            },
        },
    }

    candidate = root / 'releases/candidate'
    declaration = candidate / 'release.json'
    checked_in_contract = candidate / 'contract.json'
    if declaration.exists() or checked_in_contract.exists():
        if not declaration.is_file() or not checked_in_contract.is_file():
            raise ValueError('Commit release.json and contract.json together')
        committed_manifest = json.dumps(json.loads(declaration.read_text()), sort_keys=True)
        if (committed_manifest != json.dumps(manifest, sort_keys=True)
                or checked_in_contract.read_bytes() != contract):
            raise ValueError('Committed release declaration differs from the tested wheel')

    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('wheel', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--release-candidate', action='store_true',
                        help='write the declaration and check any committed candidate')
    args = parser.parse_args()
    contract, evidence = snapshot(args.wheel)
    manifest = None
    if args.release_candidate:
        manifest = release_candidate(Path(__file__).resolve().parents[1], contract, evidence)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output/'contract.json').write_bytes(contract)
    (args.output/'evidence.json').write_text(json.dumps(evidence, indent=2, sort_keys=True)+'\n')
    if manifest is not None:
        (args.output / 'release.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
