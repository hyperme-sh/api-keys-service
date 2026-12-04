"""Supply the CI credential and trust files before invoking the normal runtime."""

import os
from pathlib import Path
import sys


def replace_passfile(password):
    dest = Path("/tmp/api-keys.pgpass")
    temp = dest.with_suffix(".next")
    with open(temp, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
        output.write(f"127.0.0.1:6432:postgres:api_keys_fixture_runtime:{password}\n")
    os.replace(temp, dest)


if __name__ == "__main__":
    replace_passfile(os.environ.pop("POOL_PASSWORD"))
    Path("/tmp/api-keys-pool.pem").write_text(os.environ.pop("POOL_CERT") + "\n")
    os.environ.update(
        PGPASSFILE="/tmp/api-keys.pgpass",
        PGSSLMODE="verify-full",
        PGSSLROOTCERT="/tmp/api-keys-pool.pem",
    )
    os.execv(sys.executable, [sys.executable, "-Im", "api_keys_service.main"])
