"""JWT SSO integration.

Validates a JWT sent in a configurable header (e.g. injected by a reverse
proxy or gateway) against the OAuth provider's JWKS and exchanges it for
Home Assistant auth tokens via /api/jwt_sso/login.
"""

from __future__ import annotations

import logging
from typing import Any

import probatio

from homeassistant.config_entries import SOURCE_IMPORT, ConfigEntry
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
    FRONTEND_JS_URL,
    VIEWS_REGISTERED,
)
from .validator import JwtValidator
from .views import JwtSsoAppJsView, JwtSsoLoginView

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = probatio.Schema(
    {
        probatio.Optional(DOMAIN): probatio.Schema(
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


def _build_validator(hass: HomeAssistant, conf: dict[str, Any]) -> JwtValidator:
    """Create a JwtValidator from entry data or YAML config."""
    return JwtValidator(
        hass,
        jwks_uri=conf.get(CONF_JWKS_URI),
        issuer=conf.get(CONF_ISSUER, DEFAULT_ISSUER),
        email_claim=conf.get(CONF_EMAIL_CLAIM, DEFAULT_EMAIL_CLAIM),
        header_name=conf.get(CONF_HEADER_NAME, DEFAULT_HEADER_NAME),
        allowed_algorithms=conf.get(
            CONF_ALLOWED_ALGORITHMS, list(DEFAULT_ALLOWED_ALGORITHMS)
        ),
        cache_seconds=conf.get(CONF_JWKS_CACHE_SECONDS, DEFAULT_JWKS_CACHE_SECONDS),
    )


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Import YAML config into a config entry."""
    if DOMAIN in config:
        hass.async_create_task(
            hass.config_entries.flow.async_init(
                DOMAIN,
                context={"source": SOURCE_IMPORT},
                data=config[DOMAIN],
            )
        )
    return True


def _register_views(hass: HomeAssistant) -> None:
    """Register HTTP views once."""
    if hass.data.get(VIEWS_REGISTERED):
        return
    hass.data[VIEWS_REGISTERED] = True
    hass.http.register_view(JwtSsoLoginView())
    hass.http.register_view(JwtSsoAppJsView())


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up JWT SSO from a config entry."""
    validator = _build_validator(hass, entry.data)
    hass.data[DATA_VALIDATOR] = validator

    _register_views(hass)

    from homeassistant.components import frontend

    frontend.add_extra_js_url(hass, FRONTEND_JS_URL)
    entry.async_on_unload(
        lambda: frontend.remove_extra_js_url(hass, FRONTEND_JS_URL)
    )

    _LOGGER.info(
        "JWT SSO ready: header %r, jwks %s",
        validator.header_name,
        validator.jwks_uri or "auto (OIDC discovery)",
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    hass.data.pop(DATA_VALIDATOR, None)
    return True
