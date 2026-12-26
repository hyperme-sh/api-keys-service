"""The runtime fixture must not touch arbitrary containers or bypass provenance."""
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch
import pytest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('runtime_fixture',ROOT/'scripts/qualify_runtime.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


def test_rejects_other_runtime_before_creating_any_fixture():
    with patch.object(m,'call',return_value=json.dumps([{'Config':{'Labels':{},'User':'0'},'Id':'other'}])) as call:
        with pytest.raises(ValueError):m.qualify('candidate')
        call.assert_called_once_with(['docker', 'image', 'inspect', '--', 'candidate'])


@pytest.mark.parametrize('image', ['-unexpected', 'invalid reference'])
def test_rejects_invalid_image_reference_before_docker(image):
    with patch.object(m, 'call') as call:
        with pytest.raises(ValueError, match='image reference'):
            m.qualify(image)
        call.assert_not_called()


def test_refuses_noncanonical_inspected_image_before_fixture_creation():
    metadata = {'Id': 'mutable-tag', 'Config': {'User': '65532:65532', 'Labels': {
        'org.opencontainers.image.source': 'https://github.com/hyperme-sh/api-keys-service',
        'org.opencontainers.image.revision': 'a' * 40,
    }}}
    with patch.object(m, 'call', return_value=json.dumps([metadata])) as call:
        with pytest.raises(ValueError, match='exact image ID'):
            m.qualify('candidate')
        call.assert_called_once_with(['docker', 'image', 'inspect', '--', 'candidate'])


def test_failed_start_cleans_only_random_owned_postgres():
    calls=[]
    image={'Id':'sha256:'+'a'*64,'Config':{'User':'65532:65532','Labels':{
        'org.opencontainers.image.source':'https://github.com/hyperme-sh/api-keys-service',
        'org.opencontainers.image.revision':'b'*40}}}
    def execute(args,**kwargs):
        calls.append(args)
        if args[:3]==['docker','image','inspect']:return json.dumps([image])
        if 'run' in args:raise RuntimeError('fixture startup failed')
        if 'ps' in args:return 'owned-id'
        return ''
    with patch.object(m,'call',side_effect=execute):
        with pytest.raises(RuntimeError):m.qualify('candidate')
    start=next(a for a in calls if 'run' in a);name=start[start.index('--name')+1]
    assert name.startswith('api-keys-runtime-') and name.endswith('-postgres')
    assert start[start.index('--network')+1]=='none'
    assert '--publish' not in start and '--privileged' not in start
    assert ['docker','rm','--force','--volumes',name] in calls
    assert not any('prune' in a for a in calls)


def test_sigterm_unwinds_and_removes_owned_containers(tmp_path):
    """A real signal must unwind a detached fixture rather than exit abruptly."""
    import subprocess
    import sys
    program=r'''
import importlib.util,json,os,signal,sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('fixture',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
calls=[]
def call(args,**kwargs):
    calls.append(args)
    if args[:3]==['docker','image','inspect']:
        return json.dumps([{'Id':'sha256:'+'a'*64,'Config':{'User':'65532:65532','Labels':{
            'org.opencontainers.image.source':'https://github.com/hyperme-sh/api-keys-service',
            'org.opencontainers.image.revision':'a'*40}}}])
    if 'run' in args and args[args.index('--name')+1].endswith('-app'):
        os.kill(os.getpid(),signal.SIGTERM)
    if 'ps' in args:return 'owned'
    return ''
try:
    with (patch.object(m, 'call', side_effect=call),
          patch.object(m.subprocess, 'run', return_value=SimpleNamespace(returncode=0)),
          patch.object(m, 'schema_checkout', return_value=nullcontext(Path('/fixture-schema')))):
        m.qualify('local',Path(sys.argv[2]))
finally:
    print(json.dumps(calls))
'''
    record=tmp_path/'owner'
    result=subprocess.run([sys.executable,'-c',program,str(ROOT/'scripts/qualify_runtime.py'),str(record)], cwd=tmp_path,
                          text=True,capture_output=True,timeout=10)
    assert result.returncode==143
    calls=json.loads(result.stdout)
    bootstrap = next(args for args in calls if 'run' in args and args[args.index('--name')+1].endswith('-bootstrap'))
    app = next(args for args in calls if 'run' in args and args[args.index('--name')+1].endswith('-app'))
    assert 'type=bind,src=/fixture-schema,dst=/db-schema,readonly' in bootstrap
    assert not any('/db-schema' in arg for arg in app)
    removed=[args[-1] for args in calls if args[:4]==['docker','rm','--force','--volumes']]
    assert len(removed)==3 and len({name.rsplit('-',1)[0] for name in removed})==1
    assert not record.exists()


def test_cleanup_attempts_every_owned_container_after_one_removal_fails():
    prefix='api-keys-runtime-'+'a'*32
    calls=[]
    def call(args,**kwargs):
        calls.append(args)
        if 'ps' in args:
            assert 'label=api-keys.qualifier.owner='+prefix in args
            return 'owned'
        if args[-1].endswith('-app'):raise RuntimeError('daemon refused')
        return ''
    with patch.object(m,'call',side_effect=call):
        with pytest.raises(RuntimeError,match='cleanup incomplete'):m.cleanup(prefix)
    assert [args[-1] for args in calls if 'rm' in args]==[
        prefix+'-app',prefix+'-bootstrap',prefix+'-postgres']


def test_recovery_rejects_arbitrary_owner_before_docker():
    with patch.object(m,'call') as call:
        with pytest.raises(ValueError):m.cleanup('someone-elses-database')
        call.assert_not_called()


def test_refuses_ownership_path_outside_workspace(tmp_path, monkeypatch):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (workspace / 'linked').symlink_to(outside, target_is_directory=True)

    with patch.object(m, 'call') as call:
        with pytest.raises(ValueError, match='inside the workspace'):
            m.qualify('candidate', workspace / 'linked/owner')
        call.assert_not_called()
    assert not list(outside.iterdir())


def test_recovery_allows_a_regular_record_in_runner_temp(tmp_path, monkeypatch):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('GITHUB_ACTIONS', 'true')
    monkeypatch.setenv('RUNNER_TEMP', str(tmp_path))
    record = tmp_path / 'fixture.owner'
    prefix = 'api-keys-runtime-' + 'a' * 32
    record.write_text(prefix)

    with patch.object(m, 'cleanup') as cleanup:
        m.recover(record)
        cleanup.assert_called_once_with(prefix)
    assert not record.exists()


def test_recovery_rejects_linked_record_in_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    actual = tmp_path / 'record'
    actual.write_text('api-keys-runtime-' + 'a' * 32)
    link = tmp_path / 'linked'
    link.symlink_to(actual)

    with patch.object(m, 'cleanup') as cleanup:
        with pytest.raises(OSError):
            m.recover(link)
        cleanup.assert_not_called()
    assert actual.is_file()


def test_workflow_uses_one_runner_owned_record(tmp_path, monkeypatch):
    monkeypatch.setenv('GITHUB_ACTIONS', 'true')
    monkeypatch.setenv('RUNNER_TEMP', str(tmp_path))
    monkeypatch.setenv('GITHUB_RUN_ID', '123')
    monkeypatch.setenv('GITHUB_RUN_ATTEMPT', '2')
    assert m.runner_ownership_file() == tmp_path / 'api-keys-runtime-123-2.owner'

    monkeypatch.setenv('GITHUB_RUN_ATTEMPT', 'not-an-attempt')
    with pytest.raises(ValueError, match='runner context'):
        m.runner_ownership_file()
