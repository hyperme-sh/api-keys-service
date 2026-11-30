import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile
import pytest

spec = importlib.util.spec_from_file_location('model_export', Path(__file__).resolve().parents[1]/'scripts/export_release_contract.py')
exporter = importlib.util.module_from_spec(spec);spec.loader.exec_module(exporter)


def wheel(tmp_path, version='0.2.0', change=None):
    files = {'api_keys_service/__init__.py': b'__all__ = ["Model"]\n', 'api_keys_service/model.py': b'class Model: pass\n',
             f'api_keys_service-{version}.dist-info/METADATA': f'Name: api-keys-service\nVersion: {version}\n'.encode()}
    if change: change(files)
    path = tmp_path/'test.whl'
    with zipfile.ZipFile(path,'w') as z:
        for name,data in files.items():z.writestr(name,data)
    return path


def test_metadata_change_preserves_complete_runtime_contract(tmp_path):
    a,_ = exporter.snapshot(wheel(tmp_path));b,e = exporter.snapshot(wheel(tmp_path,'0.24.0'))
    assert a == b
    assert e['version'] == '0.24.0'
    assert e['wheel_sha256'] == hashlib.sha256((tmp_path/'test.whl').read_bytes()).hexdigest()


def test_runtime_change_is_detected_without_execution(tmp_path):
    first,_=exporter.snapshot(wheel(tmp_path))
    def change(f):f['api_keys_service/model.py']=b'raise RuntimeError("do not import")\n'
    second,_=exporter.snapshot(wheel(tmp_path,change=change))
    assert first != second


@pytest.mark.parametrize('change',[
    lambda f:f.pop('api_keys_service/__init__.py'),
    lambda f:f.update({'other.py':b'unknown surface'}),
    lambda f:f.update({'api_keys_service/../escape.py':b'escape'}),
    lambda f:f.update({'api_keys_service-0.2.0.dist-info/METADATA':b'Name: other\nVersion: 0.2.0\n'}),
])
def test_invalid_inventory_or_identity_rejected(tmp_path,change):
    with pytest.raises(ValueError):exporter.snapshot(wheel(tmp_path,change=change))


def test_candidate_is_bound_to_the_tested_wheel(tmp_path):
    package = wheel(tmp_path, '0.1.1')
    contract, metadata = exporter.snapshot(package)
    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "0.1.1"\n')
    (tmp_path / 'release-policy.json').write_text('{"component":"fixture-owner","line":"0.1"}')

    manifest = exporter.release_candidate(tmp_path, contract, metadata)
    component = manifest['components']['fixture-owner']
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    assert component['version'] == '0.1.1'
    assert component['contract_sha256'] == hashlib.sha256(contract).hexdigest()
    assert component['artifact'] == {
        'kind': 'package', 'uri': f'urn:sha256:{digest}', 'sha256': digest,
    }

    candidate = tmp_path / 'releases/candidate'
    candidate.mkdir(parents=True)
    (candidate / 'release.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='Commit release.json and contract.json together'):
        exporter.release_candidate(tmp_path, contract, metadata)

    (candidate / 'contract.json').write_bytes(contract)
    assert exporter.release_candidate(tmp_path, contract, metadata) == manifest

    component['artifact']['sha256'] = '0' * 64
    (candidate / 'release.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='differs from the tested wheel'):
        exporter.release_candidate(tmp_path, contract, metadata)

    component['artifact']['sha256'] = digest
    (candidate / 'release.json').write_text(json.dumps(manifest))
    (candidate / 'contract.json').write_bytes(b'{}\n')
    with pytest.raises(ValueError, match='differs from the tested wheel'):
        exporter.release_candidate(tmp_path, contract, metadata)

    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "0.1.2"\n')
    with pytest.raises(ValueError, match='does not match its package version'):
        exporter.release_candidate(tmp_path, contract, metadata)
