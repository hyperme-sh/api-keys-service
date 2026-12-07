import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile
import pytest

spec = importlib.util.spec_from_file_location(
    'candidate_export', Path(__file__).resolve().parents[1] / 'scripts/export_release_candidate.py',
)
exporter = importlib.util.module_from_spec(spec);spec.loader.exec_module(exporter)


def wheel(tmp_path, version='0.2.0', change=None):
    files = {'api_keys_service/__init__.py': b'__all__ = ["Model"]\n', 'api_keys_service/model.py': b'class Model: pass\n',
             f'api_keys_service-{version}.dist-info/METADATA': f'Name: api-keys-service\nVersion: {version}\n'.encode()}
    if change: change(files)
    path = tmp_path/'test.whl'
    with zipfile.ZipFile(path,'w') as z:
        for name,data in files.items():z.writestr(name,data)
    return path


def test_snapshot_has_only_version_and_wheel_digest(tmp_path):
    package = wheel(tmp_path, '0.24.0')
    raw = package.read_bytes()
    assert exporter.snapshot(raw) == {
        'version': '0.24.0',
        'wheel_sha256': hashlib.sha256(raw).hexdigest(),
    }


def test_runtime_change_is_detected_without_execution(tmp_path):
    first = exporter.snapshot(wheel(tmp_path).read_bytes())
    def change(f):f['api_keys_service/model.py']=b'raise RuntimeError("do not import")\n'
    second = exporter.snapshot(wheel(tmp_path, change=change).read_bytes())
    assert first['version'] == second['version']
    assert first['wheel_sha256'] != second['wheel_sha256']


@pytest.mark.parametrize('change',[
    lambda f:f.pop('api_keys_service/__init__.py'),
    lambda f:f.update({'other.py':b'unknown surface'}),
    lambda f:f.update({'api_keys_service/../escape.py':b'escape'}),
    lambda f:f.update({'api_keys_service-0.2.0.dist-info/METADATA':b'Name: other\nVersion: 0.2.0\n'}),
])
def test_invalid_inventory_or_identity_rejected(tmp_path,change):
    with pytest.raises(ValueError):
        exporter.snapshot(wheel(tmp_path, change=change).read_bytes())


def test_candidate_is_bound_to_the_tested_wheel(tmp_path):
    package = wheel(tmp_path, '0.1.1')
    metadata = exporter.snapshot(package.read_bytes())
    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "0.1.1"\n')

    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    component = {
        'version': '0.1.1',
        'artifact': {'kind': 'package', 'uri': f'urn:sha256:{digest}', 'sha256': digest},
    }
    manifest = {
        'schema_version': 1,
        'line': '0.1',
        'components': {'api-keys-service': component},
    }

    candidate = tmp_path / 'releases/candidate'
    candidate.mkdir(parents=True)
    (candidate / 'release.json').write_text(json.dumps(manifest))
    assert exporter.release_candidate(tmp_path, metadata) == manifest

    component['artifact']['sha256'] = '0' * 64
    (candidate / 'release.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='differs from the tested wheel'):
        exporter.release_candidate(tmp_path, metadata)

    component['artifact']['sha256'] = digest
    (candidate / 'release.json').write_text(json.dumps(manifest))
    component['extra'] = 'unrecognized identity field'
    (candidate / 'release.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='differs from the tested wheel'):
        exporter.release_candidate(tmp_path, metadata)

    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "0.1.2"\n')
    with pytest.raises(ValueError, match='does not match its package version'):
        exporter.release_candidate(tmp_path, metadata)


def test_development_export_uses_the_current_wheel_without_rewriting_stable_declaration(tmp_path):
    package = wheel(tmp_path)
    metadata = exporter.snapshot(package.read_bytes())
    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "0.2.0"\n')
    candidate = tmp_path / 'releases/candidate'
    candidate.mkdir(parents=True)
    declaration = candidate / 'release.json'
    previous = '{"version":"prior-wheel"}'
    declaration.write_text(previous)

    with pytest.raises(ValueError, match='differs from the tested wheel'):
        exporter.release_candidate(tmp_path, metadata)
    result = exporter.release_candidate(tmp_path, metadata, verify_declaration=False)
    assert result['components']['api-keys-service']['artifact']['sha256'] == metadata['wheel_sha256']
    assert declaration.read_text() == previous
