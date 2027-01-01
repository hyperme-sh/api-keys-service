"""Internal caller verification against the current credential."""

import logging

from api.common.internal_token import internal_token_matches


logger = logging.getLogger(__name__)


def caller_token_matches(presented, settings):
    current = settings.usable_api_keys_internal_token()
    if not current:
        logger.error("API_KEYS_INTERNAL_TOKEN is missing, empty or set to a published default")
        return False
    return internal_token_matches(presented, current)
