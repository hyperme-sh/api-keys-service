import hashlib
import importlib.util
from pathlib import Path
import zipfile
import pytest

spec = importlib.util.spec_from_file_location(
    'candidate_export', Path(__file__).resolve().parents[1] / 'scripts/inspect_tested_wheel.py',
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


def test_evidence_requires_matching_source_version(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.2.0"\n')
    metadata = exporter.snapshot(wheel(tmp_path).read_bytes())
    assert exporter.wheel_evidence(tmp_path, metadata) == metadata
    with pytest.raises(ValueError, match="Wheel version"):
        exporter.wheel_evidence(tmp_path, {**metadata, "version": "0.2.1"})
