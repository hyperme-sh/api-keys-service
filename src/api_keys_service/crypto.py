from __future__ import annotations

import asyncio
from collections import OrderedDict
import hmac
from uuid import UUID

import bcrypt

from api_keys_service.fingerprint import renter_key_fingerprint


_MAX_SERVICE_KEY_PROOFS = 256
_service_key_proofs: OrderedDict[tuple[UUID, UUID], tuple[str, str]] = OrderedDict()


def hash_secret(plaintext: str) -> str:
    return bcrypt.hashpw(plaintext.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def verify_secret(plaintext: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(
            plaintext.encode("utf-8"),
            hashed.encode("ascii"),
        )
    except ValueError:
        return False


async def verify_service_key(tenant: UUID, key_id: UUID, raw_key: str, hashed: str) -> bool:
    """Reuse a successful bcrypt check against the verifier read for this request."""
    key = (tenant, key_id)
    proof = renter_key_fingerprint(raw_key)
    previous = _service_key_proofs.get(key)
    if previous and previous[0] == hashed and hmac.compare_digest(previous[1], proof):
        _service_key_proofs.move_to_end(key)
        return True

    if not await asyncio.to_thread(verify_secret, raw_key.partition(".")[2], hashed):
        return False
    _service_key_proofs[key] = (hashed, proof)
    _service_key_proofs.move_to_end(key)
    if len(_service_key_proofs) > _MAX_SERVICE_KEY_PROOFS:
        _service_key_proofs.popitem(last=False)
    return True
