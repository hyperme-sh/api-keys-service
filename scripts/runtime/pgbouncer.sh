#!/bin/sh
# Runs as postgres inside the network-none CI database container.
set -eu
umask 077
directory="$PGDATA/api-keys-pgbouncer"
if [ "${1:-}" = cert ]; then
    cat "$directory/cert.pem"
    exit
fi
if [ "${1:-}" = rotate ]; then
    printf '"api_keys_fixture_runtime" "%s"\n"pool_admin" "%s"\n' \
        "$ROTATED_POOL_PASSWORD" "$POOL_ADMIN_PASSWORD" > "$directory/users.next"
    mv "$directory/users.next" "$directory/users"
    exit
fi

mkdir "$directory"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
    -addext 'subjectAltName=IP:127.0.0.1' \
    -keyout "$directory/key.pem" -out "$directory/cert.pem" 2>/dev/null
psql -U postgres -d postgres -v ON_ERROR_STOP=1 <<EOF
ALTER SYSTEM SET ssl_cert_file TO '$directory/cert.pem';
ALTER SYSTEM SET ssl_key_file TO '$directory/key.pem';
ALTER SYSTEM SET ssl TO 'on';
SELECT pg_reload_conf();
EOF
printf '"api_keys_fixture_runtime" "%s"\n"pool_admin" "%s"\n' \
    "$POOL_PASSWORD" "$POOL_ADMIN_PASSWORD" > "$directory/users"
cat > "$directory/pool.ini" <<EOF
[databases]
postgres = host=127.0.0.1 port=5432 dbname=postgres user=api_keys_fixture_runtime password=$RUNTIME_DB_PASSWORD

[pgbouncer]
listen_addr = 127.0.0.1
listen_port = 6432
unix_socket_dir =
auth_type = scram-sha-256
auth_file = $directory/users
admin_users = pool_admin
pool_mode = transaction
default_pool_size = 2
max_prepared_statements = 200
client_tls_sslmode = require
client_tls_key_file = $directory/key.pem
client_tls_cert_file = $directory/cert.pem
server_tls_sslmode = verify-full
server_tls_ca_file = $directory/cert.pem
pidfile = $directory/pool.pid
logfile = $directory/pool.log
EOF
pgbouncer -d "$directory/pool.ini"
