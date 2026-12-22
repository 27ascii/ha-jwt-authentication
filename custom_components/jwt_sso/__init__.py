"""JWT SSO integration.

Validates a JWT sent in a configurable header (e.g. injected by a reverse
proxy or gateway) against the OAuth provider's JWKS and exchanges it for
Home Assistant auth tokens via /api/jwt_sso/login.
"""

from __future__ import annotations

import logging

import probatio

from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv

from .const import (
    CONF_ALLOWED_ALGORITHMS,
    CONF_EMAIL_CLAIM,
    CONF_HEADER_NAME,
    CONF_ISSUER,
    CONF_JWKS_CACHE_SECONDS,
    CONF_JWKS_URI,
    DATA_VALIDATOR,
    DEFAULT_ALLOWED_ALGORITHMS,
    DEFAULT_EMAIL_CLAIM,
    DEFAULT_HEADER_NAME,
    DEFAULT_ISSUER,
    DEFAULT_JWKS_CACHE_SECONDS,
    DOMAIN,
)
from .validator import JwtValidator
from .views import JwtSsoLoginView

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = probatio.Schema(
    {
        probatio.Required(DOMAIN): probatio.Schema(
            {
                probatio.Optional(CONF_JWKS_URI): cv.string,
                probatio.Optional(
                    CONF_HEADER_NAME, default=DEFAULT_HEADER_NAME
                ): cv.string,
                probatio.Optional(CONF_ISSUER, default=DEFAULT_ISSUER): cv.string,
                probatio.Optional(
                    CONF_EMAIL_CLAIM, default=DEFAULT_EMAIL_CLAIM
                ): cv.string,
                probatio.Optional(
                    CONF_ALLOWED_ALGORITHMS,
                    default=list(DEFAULT_ALLOWED_ALGORITHMS),
                ): probatio.All(probatio.EnsureList(), [cv.string]),
                probatio.Optional(
                    CONF_JWKS_CACHE_SECONDS,
                    default=DEFAULT_JWKS_CACHE_SECONDS,
                ): cv.positive_int,
            },
            extra=probatio.PREVENT_EXTRA,
        )
    },
    extra=probatio.ALLOW_EXTRA,
)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Set up the JWT SSO integration."""
    conf = config[DOMAIN]

    validator = JwtValidator(
        hass,
        jwks_uri=conf.get(CONF_JWKS_URI),
        issuer=conf.get(CONF_ISSUER),
        email_claim=conf[CONF_EMAIL_CLAIM],
        header_name=conf[CONF_HEADER_NAME],
        allowed_algorithms=conf[CONF_ALLOWED_ALGORITHMS],
        cache_seconds=conf[CONF_JWKS_CACHE_SECONDS],
    )
    hass.data[DATA_VALIDATOR] = validator

    hass.http.register_view(JwtSsoLoginView())
    _LOGGER.info(
        "JWT SSO ready: header %r, jwks %s",
        conf[CONF_HEADER_NAME],
        conf.get(CONF_JWKS_URI) or "auto (OIDC discovery)",
    )
    return True
