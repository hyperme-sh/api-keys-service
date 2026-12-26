"""Exercise the actual runtime over loopback HTTP; print no keys or JWTs."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
import runpy
import sys
import threading
import time
import uuid

import httpx
import asyncpg
import psycopg
from psycopg.rows import dict_row
from sqlalchemy import create_engine,text
from controlplane_api.config import settings
from controlplane_identity.configuration import configure_identity
from controlplane_identity.api_keys_client import validate_api_key_remote

configure_identity(settings)
from auth_service.session_store import issue

TENANT=uuid.UUID(os.environ['FIXTURE_TENANT']);OTHER=uuid.UUID(os.environ['FIXTURE_OTHER_TENANT'])
OWNER=str(uuid.uuid4());FOREIGN=str(uuid.uuid4())
BASE='http://127.0.0.1:8000'
CERT='/run/api-keys-fixture/pool.pem'
state={'revoke_status':204,'calls':[]};stage='runtime-role'


class Plane(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        self.send_response(404);self.end_headers()
    def do_POST(self):
        if self.headers.get('X-Internal-Token')!=os.environ['HYPERMESH_INTERNAL_TOKEN']:
            self.send_response(401);self.end_headers();return
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert self.headers.get('X-Tenant-ID')==str(TENANT)
        state['calls'].append((self.path,body['fingerprint']))
        status=state['revoke_status'] if self.path.endswith('/revoke') else 201
        self.send_response(status)
        if 300<=status<400:self.send_header('Location','http://127.0.0.1:1/never-follow')
        self.end_headers()


def token(subject=OWNER, tenant=TENANT, role='renter'):
    session, _ = issue(
        "renter",
        claims={"sub": subject, "email": "fixture@example.invalid"},
        tenant_id=tenant,
        extra_roles=[role],
    )
    return session


def pool_admin():
    return psycopg.connect(host="127.0.0.1", port=6432, dbname="pgbouncer", user="pool_admin",
                           password=os.environ["POOL_ADMIN_PASSWORD"], sslmode="verify-full",
                           sslrootcert=CERT, autocommit=True, row_factory=dict_row, connect_timeout=5,
                           cursor_factory=psycopg.ClientCursor, prepare_threshold=None)


def app_clients(broker):
    return [row for row in broker.execute("SHOW CLIENTS")
            if row["database"] == "postgres" and row["user"] == "api_keys_fixture_runtime"]


def verify_client_limit(headers):
    """Make requests queue on a stuck transaction and count physical clients at PgBouncer."""
    with pool_admin() as broker, psycopg.connect(
        host="127.0.0.1", port=5432, dbname="postgres", user="postgres",
        password=os.environ["POSTGRES_PASSWORD"], sslmode="verify-full", sslrootcert=CERT, connect_timeout=5,
    ) as blocker, ThreadPoolExecutor(max_workers=4) as workers:
        blocker.execute("LOCK TABLE api_keys IN ACCESS EXCLUSIVE MODE")
        start = threading.Barrier(4, timeout=5)

        def request():
            start.wait()
            return httpx.get(BASE + "/api/v1/api-keys", headers=headers, timeout=10, trust_env=False).status_code

        requests = [workers.submit(request) for _ in range(4)]
        try:
            deadline = time.monotonic() + 6
            saturated_since = None
            while time.monotonic() < deadline:
                clients = app_clients(broker)
                assert len(clients) <= 2, "Too many API Keys clients at PgBouncer"
                assert not any(request.done() for request in requests)
                waiting, = blocker.execute(
                    "SELECT count(*) FROM pg_locks WHERE relation = 'api_keys'::regclass AND NOT granted"
                ).fetchone()
                if waiting == 2:
                    assert len(clients) == 2 and all(row["tls"] for row in clients)
                    saturated_since = saturated_since or time.monotonic()
                    if time.monotonic() - saturated_since >= 0.5:
                        break
                time.sleep(0.05)
            else:
                raise AssertionError("Two TLS clients did not hold concurrent requests")
        finally:
            blocker.rollback()
        assert [request.result() for request in requests] == [200] * 4


async def refuse_old_password():
    os.environ["PGSSLROOTCERT"] = CERT
    try:
        connection = await asyncpg.connect(
            host="127.0.0.1", port=6432, database="postgres", user="api_keys_fixture_runtime",
            password=os.environ["POOL_PASSWORD"], ssl="verify-full", timeout=5,
        )
    except asyncpg.InvalidPasswordError:
        return
    except asyncpg.ProtocolViolationError as error:
        # PgBouncer reports rejected SCRAM credentials with SQLSTATE 08P01.
        if error.message != "SASL authentication failed":
            raise
        return
    await connection.close()
    raise AssertionError("Retired fixture password still authenticates")


def verify_passfile_rotation():
    global stage
    stage = "pgbouncer-replace-passfile"
    replace = runpy.run_path("/passfile_entrypoint.py")["replace_passfile"]
    replace(os.environ["ROTATED_POOL_PASSWORD"])
    stage = "pgbouncer-drop-retired-connections"
    with pool_admin() as broker:
        assert len(app_clients(broker)) == 2
        broker.execute("RELOAD")
        broker.execute("KILL postgres")
        # KILL requires RESUME before clients can log in again.
        broker.execute("RESUME postgres")
        assert not app_clients(broker)
        stage = "pgbouncer-refuse-retired-password"
        asyncio.run(refuse_old_password())
        stage = "pgbouncer-reconnect-with-rotated-passfile"
        with httpx.Client(base_url=BASE, timeout=5, trust_env=False) as client:
            assert client.get("/api/v1/health/").status_code == 200
        assert len(app_clients(broker)) == 1
    return {"passfile_rotation_reconnect": True}


def check():
    global stage
    assert os.geteuid()!=0
    engine=create_engine(os.environ['DATABASE_URL'].replace('postgresql+asyncpg://','postgresql+psycopg://'),
                         connect_args={"sslmode": "verify-full", "sslrootcert": CERT})
    with engine.connect() as connection:
        flags=connection.execute(text('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).one()
        assert not any(flags)
    engine.dispose()
    plane=ThreadingHTTPServer(('127.0.0.1',18081),Plane)
    worker=threading.Thread(target=plane.serve_forever,daemon=True);worker.start()
    try:
        with httpx.Client(base_url=BASE,timeout=5,trust_env=False) as client:
            stage='health';deadline=time.monotonic()+60
            while True:
                try:
                    response=client.get('/api/v1/health/')
                    if response.status_code==200:break
                except httpx.HTTPError:pass
                if time.monotonic()>deadline:raise RuntimeError('Actual runtime did not become healthy')
                time.sleep(.2)
            assert response.json()=={'status':'Ok'}
            assert client.get('/version').status_code==200
            def headers(subject=OWNER,tenant=TENANT,role='renter'):
                return {'Authorization':'Bearer '+token(subject,tenant,role),'X-Tenant-ID':str(tenant)}
            def mint(purpose='renter'):
                response=client.post('/api/v1/api-keys',headers=headers(role='ir' if purpose=='ir' else 'renter'),
                                     json={'name':'isolated-runtime','purpose':purpose,'scopes':[]})
                state['failure_status']=response.status_code
                assert response.status_code==201,'Runtime mint refused'
                return response.json()
            stage='mint-renter';renter=mint();stage='mint-ir';ir=mint('ir')
            async def validate(key,tenant=TENANT):
                return await validate_api_key_remote(base_url=BASE,api_key=key,tenant_id=tenant)
            stage='rls-unscoped-visibility'
            with engine.connect() as connection:
                assert connection.scalar(text('SELECT count(*) FROM groups')) == 0
                stage='rls-owner-visibility'
                connection.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {'tenant':str(TENANT)})
                assert connection.scalar(text('SELECT count(*) FROM groups')) == 1
                stage='rls-other-visibility'
                connection.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {'tenant':str(OTHER)})
                assert connection.scalar(text('SELECT count(*) FROM groups')) == 1
                assert connection.scalar(text("SELECT count(*) FROM groups WHERE tenant_id=:tenant"),{'tenant':str(TENANT)}) == 0
                # Keys use explicit owner predicates; do not invent a fixture-only policy.
                assert connection.scalar(text("SELECT relrowsecurity FROM pg_class WHERE oid='api_keys'::regclass")) is False
            stage='sdk-validation' 
            assert asyncio.run(validate(renter['api_key']))['key_id']==renter['id']
            assert asyncio.run(validate(renter['api_key'],OTHER)) is None
            assert asyncio.run(validate('invalid.secret')) is None
            assert client.post('/api/v1/internal/validate',headers={'X-Internal-Token':'wrong'},
                               json={'api_key':renter['api_key'],'tenant_id':str(TENANT)}).status_code==401
            stage='tenant-touch'
            # The callback uses the tenant already established by key validation.
            assert client.post('/api/v1/internal/touch',headers={'X-Internal-Token':os.environ['API_KEYS_INTERNAL_TOKEN'],
                'X-Tenant-ID':str(TENANT)},json={'key_id':renter['id']}).status_code==204
            listed=client.get('/api/v1/api-keys',headers=headers()).json()
            assert next(r for r in listed if r['id']==renter['id'])['last_used_at'] is not None
            stage='ir-mutation';path='/api/v1/api-keys/'+ir['id']
            assert client.patch(path,headers=headers(role='ir'),json={'name':'renamed'}).status_code==200
            assert client.patch(path,headers=headers(subject=FOREIGN,role='ir'),json={'name':'foreign'}).status_code==404
            assert client.delete(path,headers=headers(tenant=OTHER,role='admin')).status_code==404
            mismatch=headers(tenant=OTHER,role='admin');mismatch['X-Tenant-ID']=str(TENANT)
            assert client.delete(path,headers=mismatch).status_code==403
            stage='fingerprint-revocation';state['revoke_status']=302
            assert client.delete(path,headers=headers(role='ir')).status_code==502
            assert asyncio.run(validate(ir['api_key'])) is not None
            state['revoke_status']=204
            assert client.delete(path,headers=headers(role='ir')).status_code==204
            assert asyncio.run(validate(ir['api_key'])) is None
            expected=hashlib.sha256(ir['api_key'].encode()).hexdigest()
            assert ('/api/v1/hypermesh/internal/ir-key-fingerprints/revoke',expected) in state['calls']
            assert ('/api/v1/hypermesh/internal/renter-key-fingerprints/revoke',expected) in state['calls']
            stage="pgbouncer-client-limit"
            verify_client_limit(headers())
        return {'actual_http':True,'runtime_non_superuser':True,'membership_rls_enforced':True,'api_keys_rls_enabled':False,
                'sdk_validation':True,'tenant_isolation':True,'purpose_ownership':True,
                'fingerprint_acknowledgement':True,'touch_with_tenant_context':True,'live_keys_used':False,
                'pgbouncer_transaction_tls':True,'concurrent_runtime_clients':2}
    finally:
        plane.shutdown();plane.server_close();worker.join(timeout=5)


if __name__=='__main__':
    try:
        if sys.argv[1:] == ["rotate"]:
            stage = "pgbouncer-passfile-rotation"
            result = verify_passfile_rotation()
        else:
            result = check()
        print(json.dumps(result,sort_keys=True))
    except Exception as error:
        print(json.dumps({'failure_stage':stage,'exception_type':type(error).__name__,'http_status':state.get('failure_status')}),file=sys.stderr)
        raise SystemExit(1) from None
