"""Verify the installed proxy image in an isolated container."""
import argparse
from contextlib import ExitStack, contextmanager, suppress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import uuid

ROOT=Path(__file__).resolve().parents[1]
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
    for suffix in ('app',):
        name=prefix+'-'+suffix
        try:
            if call(['docker','ps','-aq','--filter','name=^/'+name+'$',
                     '--filter','label=api-keys.qualifier.owner='+prefix]):
                call(['docker','rm','--force','--volumes',name])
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
    if ownership is not None:
        # Names only, never credentials. Exclusive creation prevents replacing a
        # previous interrupted run's recovery record.
        owner_directory, owner_name = ownership
        fd = os.open(owner_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=owner_directory)
        with os.fdopen(fd, 'w', encoding='ascii') as record:
            record.write(prefix)
    try:
        call(["docker", "run", "--network", "none", "--name", prefix+"-app",
              "--label", "api-keys.qualifier.owner="+prefix, "--read-only",
              "--entrypoint", "python", binary, "-I", "-c",
              ("from importlib.util import find_spec; from api_keys_service.app import app; "
              "assert all(find_spec(name) is None for name in ('asyncpg','psycopg','sqlalchemy')); "
              "assert '/api/v1/api-keys' in app.openapi()['paths']")])
    finally:
        cleanup(prefix)
        if ownership is not None:
            with suppress(FileNotFoundError):
                os.unlink(owner_name, dir_fd=owner_directory)
    if call(['docker','ps','-aq','--filter','label=api-keys.qualifier.owner='+prefix]):
        raise RuntimeError('Owned fixture cleanup incomplete')
    return {'image_id':binary,'source_sha':source['org.opencontainers.image.revision'],
            'stateless':True,'fixture_cleanup_verified':True}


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
