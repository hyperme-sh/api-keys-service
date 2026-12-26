"""Supply the CI credential and trust files before invoking the normal runtime."""

import os
from pathlib import Path
import sys
import tempfile

from sqlalchemy.engine import URL


FIXTURE_DIR = Path("/run/api-keys-fixture")
PASSFILE = FIXTURE_DIR / "pgpass"
CERT = FIXTURE_DIR / "pool.pem"

def replace_passfile(password):
    with tempfile.NamedTemporaryFile(mode="w", dir=FIXTURE_DIR, delete=False) as output:
        output.write(f"127.0.0.1:6432:postgres:api_keys_fixture_runtime:{password}\n")
    temp = Path(output.name)
    try:
        os.replace(temp, PASSFILE)
    finally:
        temp.unlink(missing_ok=True)


if __name__ == "__main__":
    replace_passfile(os.environ.pop("POOL_PASSWORD"))
    CERT.write_text(os.environ.pop("POOL_CERT") + "\n")
    os.environ.update(
        DATABASE_URL=URL.create(
            "postgresql+asyncpg", username="api_keys_fixture_runtime",
            host="127.0.0.1", port=6432, database="postgres",
        ).render_as_string(),
        PGPASSFILE=str(PASSFILE),
        PGSSLMODE="verify-full",
        PGSSLROOTCERT=str(CERT),
    )
    os.execv(sys.executable, [sys.executable, "-Im", "api_keys_service.main"])
