"""Own an isolated PostgreSQL/PgBouncer fixture with no host ports or live inputs.

Both containers share the PostgreSQL container's network-none namespace. Only
loopback is available. Generated credentials stay in process environments;
cleanup removes only job-owned containers, volumes and the fixture image.
"""
import argparse
from contextlib import ExitStack, contextmanager, suppress
import json
import os
from pathlib import Path
import re
import runpy
import signal
import stat
import subprocess
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
SCHEMA_ADAPTER = ROOT / 'scripts/runtime/db_schema.py'
schema_checkout = runpy.run_path(str(SCHEMA_ADAPTER))['checkout']


def call(args,*,env=None,timeout=180,input=None):
    result=subprocess.run(args,env=env,capture_output=True,text=True,timeout=timeout,input=input)
    if result.returncode:
        # Fixture diagnostics contain only exception types and code locations.
        lines=result.stderr.splitlines()
        try:
            failure=json.loads(lines[-1])
            detail=failure.get('exception_type','unknown')
            if not re.fullmatch('[A-Za-z]{1,64}',detail):detail='unknown'
            frames=failure.get('frames',[])
            locations=','.join(x for x in frames if re.fullmatch('[0-9]+:[A-Za-z_<>]{1,64}',x))
        except (ValueError,IndexError,AttributeError,TypeError):detail='unknown';locations=''
        raise RuntimeError('Isolated runtime command refused: '+detail+' '+locations)
    return result.stdout.strip()


def cleanup(prefix):
    if not re.fullmatch('api-keys-runtime-[a-f0-9]{32}', prefix):
        raise ValueError('Invalid fixture ownership record')
    errors=[]
    for suffix in ('app','bootstrap','postgres'):
        name=prefix+'-'+suffix
        try:
            if call(['docker','ps','-aq','--filter','name=^/'+name+'$',
                     '--filter','label=api-keys.qualifier.owner='+prefix]):
                call(['docker','rm','--force','--volumes',name])
        except Exception as error:errors.append(error)
    fixture_image = prefix + ':postgres'
    try:
        if call(['docker','images','-q','--filter','reference='+fixture_image,
                 '--filter','label=api-keys.qualifier.owner='+prefix]):
            call(['docker','image','rm',fixture_image])
    except Exception as error:errors.append(error)
    if errors:raise RuntimeError('Owned fixture cleanup incomplete') from None


def interrupted(signum, frame):
    raise SystemExit(128+signum)


@contextmanager
def ownership_location(value):
    path = Path(value)
    workspace = Path.cwd()
    if not path.name or '..' in path.parts:
        raise ValueError('Ownership file must stay inside the workspace or runner temp directory')
    parent = (workspace / path).parent.resolve(strict=True)
    runner_temp = os.environ.get('RUNNER_TEMP') if os.environ.get('GITHUB_ACTIONS') == 'true' else None
    if not parent.is_relative_to(workspace) and (
        not runner_temp or not parent.is_relative_to(Path(runner_temp).resolve(strict=True))
    ):
        raise ValueError('Ownership file must stay inside the workspace or runner temp directory')
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield directory, path.name
    finally:
        os.close(directory)


def recover(value):
    with ownership_location(value) as (directory, name):
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return
        with os.fdopen(fd, encoding='ascii') as record:
            if not stat.S_ISREG(os.fstat(record.fileno()).st_mode):
                raise ValueError('Ownership record must be a regular file')
            prefix = record.read(len('api-keys-runtime-') + 33)
        cleanup(prefix)
        os.unlink(name, dir_fd=directory)


def qualify(image, ownership_file=None):
    previous=signal.signal(signal.SIGTERM, interrupted)
    try:
        with ExitStack() as stack:
            ownership = None
            if ownership_file is not None:
                ownership = stack.enter_context(ownership_location(ownership_file))
            return _qualify(image, ownership)
    finally:
        signal.signal(signal.SIGTERM, previous)


def _qualify(image, ownership):
    reference = re.fullmatch(r'[A-Za-z0-9\[][A-Za-z0-9.:/@_+\[\]-]*', image)
    if reference is None:
        raise ValueError('An image reference is required')
    [metadata] = json.loads(call(['docker', 'image', 'inspect', '--', reference[0]]))
    source=metadata['Config'].get('Labels') or {}
    if (source.get('org.opencontainers.image.source')!='https://github.com/hyperme-sh/api-keys-service'
            or not re.fullmatch('[a-f0-9]{40}',source.get('org.opencontainers.image.revision',''))
            or metadata['Config'].get('User')!='65532:65532'):
        raise ValueError('Exact local standalone API keys runtime required')
    binary = metadata.get('Id')
    if not isinstance(binary, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', binary):
        raise ValueError('Docker did not return one exact image ID')
    prefix='api-keys-runtime-'+uuid.uuid4().hex
    pg,app,bootstrap_name=prefix+'-postgres',prefix+'-app',prefix+'-bootstrap'
    environment=dict(os.environ,POSTGRES_PASSWORD=uuid.uuid4().hex,RUNTIME_DB_PASSWORD=uuid.uuid4().hex,
        POOL_PASSWORD=uuid.uuid4().hex,ROTATED_POOL_PASSWORD=uuid.uuid4().hex,POOL_ADMIN_PASSWORD=uuid.uuid4().hex,
        FIXTURE_TENANT=str(uuid.uuid4()),FIXTURE_OTHER_TENANT=str(uuid.uuid4()),
        API_KEYS_INTERNAL_TOKEN=uuid.uuid4().hex,HYPERMESH_INTERNAL_TOKEN=uuid.uuid4().hex,
        API_KEY_EXCHANGE_JWT_SECRET=uuid.uuid4().hex+uuid.uuid4().hex,
        HYPERMESH_CONTROL_PLANE_URL='http://127.0.0.1:18081',
        ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED='false',HOST='127.0.0.1',PORT='8000')
    environment['DATABASE_URL']='postgresql+asyncpg://api_keys_fixture_runtime:'+environment['RUNTIME_DB_PASSWORD']+'@127.0.0.1:5432/postgres'
    names=('DATABASE_URL','FIXTURE_TENANT','FIXTURE_OTHER_TENANT','API_KEYS_INTERNAL_TOKEN','HYPERMESH_INTERNAL_TOKEN',
           'API_KEY_EXCHANGE_JWT_SECRET','HYPERMESH_CONTROL_PLANE_URL','ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED','HOST','PORT')
    if ownership is not None:
        # Names only, never credentials. Exclusive creation prevents replacing a
        # previous interrupted run's recovery record.
        owner_directory, owner_name = ownership
        fd = os.open(owner_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=owner_directory)
        with os.fdopen(fd, 'w', encoding='ascii') as record:
            record.write(prefix)
    try:
        fixture_image = prefix + ':postgres'
        call(['docker','build','--tag',fixture_image,'--label','api-keys.qualifier.owner='+prefix,'-'],
             input='FROM postgres:17.12-alpine@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428\n'
                   'RUN apk add --no-cache pgbouncer openssl\n')
        call(['docker','run','--detach','--name',pg,'--label','api-keys.qualifier.owner='+prefix,'--network','none','--env','POSTGRES_PASSWORD',fixture_image],env=environment)
        deadline=time.monotonic()+60
        while True:
            result=subprocess.run(['docker','exec',pg,'pg_isready','-h','127.0.0.1','-U','postgres'],capture_output=True,timeout=10)
            if result.returncode==0:break
            if time.monotonic()>deadline:raise RuntimeError('Owned PostgreSQL TCP readiness timed out')
            time.sleep(.2)
        bootstrap=['docker','run','--rm','--name',bootstrap_name,'--label','api-keys.qualifier.owner='+prefix,'--tmpfs','/tmp:rw,nosuid,nodev,size=64m','--network','container:'+pg,'--read-only','--cap-drop','ALL',
                   '--security-opt','no-new-privileges:true','--entrypoint','python']
        for name in ('POSTGRES_PASSWORD','RUNTIME_DB_PASSWORD','FIXTURE_TENANT','FIXTURE_OTHER_TENANT'):
            bootstrap+=['--env',name]
        bootstrap+=['--mount','type=bind,src='+str(ROOT/'scripts/runtime/bootstrap.py')+',dst=/fixture.py,readonly']
        with schema_checkout(ROOT / 'uv.lock') as schema_source:
            schema_mounts = [
                '--mount', f'type=bind,src={SCHEMA_ADAPTER},dst=/db_schema.py,readonly',
                '--mount', f'type=bind,src={schema_source},dst=/db-schema,readonly',
            ]
            call([*bootstrap, *schema_mounts, '--', binary, '-I', '/fixture.py'], env=environment)
        broker = (ROOT/'scripts/runtime/pgbouncer.sh').read_text()
        broker_exec = ['docker','exec','-i','--user','postgres']
        for name in ('RUNTIME_DB_PASSWORD','POOL_PASSWORD','POOL_ADMIN_PASSWORD','ROTATED_POOL_PASSWORD'):
            broker_exec+=['--env',name]
        call([*broker_exec,pg,'sh','-s'],env=environment,input=broker)
        cert=call([*broker_exec,pg,'sh','-s','--','cert'],input=broker,env=environment)
        command=['docker','run','--detach','--name',app,'--label','api-keys.qualifier.owner='+prefix,'--network','container:'+pg,
                 '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--tmpfs','/tmp:rw,nosuid,nodev,size=64m']
        for name in names:
            if name!='DATABASE_URL':command+=['--env',name]
        command+=['--env','POOL_PASSWORD','--env','POOL_CERT','--entrypoint','python',
                  '--tmpfs','/run/api-keys-fixture:rw,nosuid,nodev,noexec,mode=0700,uid=65532,gid=65532',
                  '--mount','type=bind,src='+str(ROOT/'scripts/runtime/passfile_entrypoint.py')+',dst=/passfile_entrypoint.py,readonly']
        app_environment=dict(environment,POOL_CERT=cert)
        call([*command, '--', binary, '-I', '/passfile_entrypoint.py'], env=app_environment)
        probe=['docker','exec']
        for name in (*names,'POOL_PASSWORD','POOL_ADMIN_PASSWORD','POSTGRES_PASSWORD','ROTATED_POOL_PASSWORD'):
            probe+=['--env',name]
        probe_script=(ROOT/'scripts/runtime/probe.py').read_text()
        # The fixture code is read on stdin rather than added to the product image.
        observed=run_probe([*probe,'-i',app,'python','-I','-'],probe_script,environment)
        call([*broker_exec,pg,'sh','-s','--','rotate'],env=environment,input=broker)
        observed.update(run_probe([*probe,'-i',app,'python','-I','-','rotate'],probe_script,environment))
    finally:
        cleanup(prefix)
        if ownership is not None:
            with suppress(FileNotFoundError):
                os.unlink(owner_name, dir_fd=owner_directory)
    if call(['docker','ps','-aq','--filter','label=api-keys.qualifier.owner='+prefix]):
        raise RuntimeError('Owned fixture cleanup incomplete')
    return {'image_id':binary,'source_sha':source['org.opencontainers.image.revision'],
            **observed,'fixture_cleanup_verified':True}


def run_probe(command, script, environment):
    result=subprocess.run(command,input=script,env=environment,capture_output=True,text=True,timeout=120)
    if result.returncode:
        # Only bounded diagnostic identifiers are safe to surface.
        try:
            failure=json.loads(result.stderr.splitlines()[-1])
            stage=failure.get('failure_stage','unknown')
            status=failure.get('http_status')
            kind=failure.get('exception_type','unknown')
        except (ValueError,IndexError,AttributeError):stage='unknown';status=None;kind='unknown'
        if not re.fullmatch('[a-z-]{1,64}',stage):stage='unknown'
        if not isinstance(kind,str) or not re.fullmatch('[A-Za-z]{1,64}',kind):kind='unknown'
        raise RuntimeError('Isolated runtime HTTP contract refused at '+stage+' ('+kind+', HTTP '+str(status if isinstance(status,int) else 'unknown')+')')
    return json.loads(result.stdout)


def runner_ownership_file():
    runner_temp = os.environ.get('RUNNER_TEMP')
    run_id = os.environ.get('GITHUB_RUN_ID', '')
    attempt = os.environ.get('GITHUB_RUN_ATTEMPT', '')
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or not runner_temp
            or not re.fullmatch(r'[0-9]+', run_id) or not re.fullmatch(r'[0-9]+', attempt)):
        raise ValueError('Ownership recovery requires the GitHub Actions runner context')
    return Path(runner_temp) / f'api-keys-runtime-{run_id}-{attempt}.owner'


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image')
    parser.add_argument('--record-ownership', action='store_true')
    parser.add_argument('--cleanup', action='store_true')
    args=parser.parse_args()
    if args.cleanup:
        if args.image or args.record_ownership:parser.error('Cleanup is a separate operation')
        recover(runner_ownership_file())
    else:
        if not args.image:parser.error('--image is required')
        ownership_file = runner_ownership_file() if args.record_ownership else None
        print(json.dumps(qualify(args.image, ownership_file),sort_keys=True))
