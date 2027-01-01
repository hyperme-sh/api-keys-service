"""Internal caller verification against the current credential."""

from api.common.internal_token import internal_token_matches


def caller_token_matches(presented, settings):
    current = settings.usable_api_keys_internal_token()
    return bool(current) and internal_token_matches(presented, current)
