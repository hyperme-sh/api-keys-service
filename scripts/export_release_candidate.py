"""Verify the API Keys candidate version and the digest of its tested wheel."""
import argparse
import email.parser
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tomllib
import zipfile


def snapshot(raw):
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
        if 'api_keys_service/__init__.py' not in runtime:
            raise ValueError('Missing api-keys-service package exports')
    return {'version': ver, 'wheel_sha256': hashlib.sha256(raw).hexdigest()}


def release_candidate(root, metadata, *, verify_declaration=True):
    """Bind the release declaration to the tested wheel and its source version."""
    project = tomllib.loads((root / 'pyproject.toml').read_text())['project']
    version = metadata['version']
    if version != project['version']:
        raise ValueError('Wheel version does not match its package version')

    wheel_sha256 = metadata['wheel_sha256']
    manifest = {
        'schema_version': 1,
        'line': version.rsplit('.', 1)[0],
        'components': {
            'api-keys-service': {
                'version': version,
                'artifact': {
                    'kind': 'package',
                    'uri': f'urn:sha256:{wheel_sha256}',
                    'sha256': wheel_sha256,
                },
            },
        },
    }

    declaration = root / 'releases/candidate/release.json'
    if verify_declaration and json.loads(declaration.read_text()) != manifest:
        raise ValueError('Committed release declaration differs from the tested wheel')

    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", action="store_true",
                        help="Export the tested development wheel without requiring a stable declaration")
    arguments = parser.parse_args()
    manifest = release_candidate(
        Path(__file__).resolve().parents[1], snapshot(sys.stdin.buffer.read()),
        verify_declaration=not arguments.development,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
