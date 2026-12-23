"""Config flow for JWT SSO."""

from __future__ import annotations

from typing import Any

import probatio

from homeassistant.config_entries import ConfigFlow
from homeassistant.data_entry_flow import FlowResult

from .const import (
    CONF_EMAIL_CLAIM,
    CONF_HEADER_NAME,
    CONF_ISSUER,
    CONF_JWKS_URI,
    DEFAULT_EMAIL_CLAIM,
    DEFAULT_HEADER_NAME,
    DEFAULT_ISSUER,
    DOMAIN,
)

DATA_SCHEMA = probatio.Schema(
    {
        probatio.Required(CONF_ISSUER, default=DEFAULT_ISSUER): str,
        probatio.Optional(CONF_HEADER_NAME, default=DEFAULT_HEADER_NAME): str,
        probatio.Optional(CONF_JWKS_URI): str,
        probatio.Optional(CONF_EMAIL_CLAIM, default=DEFAULT_EMAIL_CLAIM): str,
    }
)


class JwtSsoConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for JWT SSO."""

    VERSION = 1

    @staticmethod
    def _normalize_input(user_input: dict[str, Any]) -> dict[str, Any]:
        """Normalize user input into entry data."""
        data = dict(user_input)
        if not data.get(CONF_JWKS_URI):
            data.pop(CONF_JWKS_URI, None)
        return data

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step."""
        if user_input is not None:
            await self.async_set_unique_id(DOMAIN)
            self._abort_if_unique_id_configured()
            return self.async_create_entry(
                title="JWT SSO", data=self._normalize_input(user_input)
            )

        return self.async_show_form(step_id="user", data_schema=DATA_SCHEMA)

    async def async_step_import(self, import_data: dict[str, Any]) -> FlowResult:
        """Import a config entry from configuration.yaml."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        return self.async_create_entry(
            title="JWT SSO", data=self._normalize_input(import_data)
        )
