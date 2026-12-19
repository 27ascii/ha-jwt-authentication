"""Config flow for Cloudflare Access Auth."""

from typing import Any
from urllib.parse import urlparse

import probatio

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback

from .const import (
    CONF_ALLOWED_EMAILS,
    CONF_AUD,
    CONF_HEADER,
    CONF_TEAM_DOMAIN,
    DEFAULT_HEADER,
    DOMAIN,
)

TEAM_DOMAIN_ERROR = "invalid_team_domain"


def _normalize_team_domain(value: str) -> str | None:
    """Normalize the team domain to an https base URL."""
    value = value.strip().rstrip("/")
    if not value:
        return None
    if "://" not in value:
        value = f"https://{value}.cloudflareaccess.com"
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    return f"https://{parsed.netloc}"


def _schema(
    *,
    team_domain: str | None = None,
    aud: str | None = None,
    header: str = DEFAULT_HEADER,
    allowed_emails: str = "",
) -> probatio.Schema:
    """Return the config flow form schema."""
    team_domain_field: Any = (
        probatio.Required(CONF_TEAM_DOMAIN, default=team_domain)
        if team_domain is not None
        else probatio.Required(CONF_TEAM_DOMAIN)
    )
    aud_field: Any = (
        probatio.Required(CONF_AUD, default=aud)
        if aud is not None
        else probatio.Required(CONF_AUD)
    )
    return probatio.Schema(
        {
            team_domain_field: str,
            aud_field: str,
            probatio.Optional(CONF_HEADER, default=header): str,
            probatio.Optional(CONF_ALLOWED_EMAILS, default=allowed_emails): str,
        }
    )


def _options_from_input(user_input: dict[str, Any]) -> dict[str, Any]:
    """Build the config entry options from validated form input."""
    team_domain = _normalize_team_domain(user_input[CONF_TEAM_DOMAIN])
    assert team_domain is not None
    return {
        CONF_TEAM_DOMAIN: team_domain,
        CONF_AUD: user_input[CONF_AUD].strip(),
        CONF_HEADER: user_input.get(CONF_HEADER) or DEFAULT_HEADER,
        CONF_ALLOWED_EMAILS: user_input.get(CONF_ALLOWED_EMAILS) or "",
    }


class CloudflareAccessAuthConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Cloudflare Access Auth."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if _normalize_team_domain(user_input[CONF_TEAM_DOMAIN]) is None:
                errors[CONF_TEAM_DOMAIN] = TEAM_DOMAIN_ERROR
            elif not user_input[CONF_AUD].strip():
                errors[CONF_AUD] = "required"
            else:
                options = _options_from_input(user_input)
                await self.async_set_unique_id(options[CONF_TEAM_DOMAIN])
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=options[CONF_TEAM_DOMAIN],
                    data={},
                    options=options,
                )

        return self.async_show_form(
            step_id="user",
            data_schema=_schema(),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: Any) -> OptionsFlow:
        """Get the options flow for this handler."""
        return CloudflareAccessAuthOptionsFlow()


class CloudflareAccessAuthOptionsFlow(OptionsFlow):
    """Handle the options flow for an existing config entry."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle options init."""
        options = self.config_entry.options
        errors: dict[str, str] = {}
        if user_input is not None:
            if _normalize_team_domain(user_input[CONF_TEAM_DOMAIN]) is None:
                errors[CONF_TEAM_DOMAIN] = TEAM_DOMAIN_ERROR
            elif not user_input[CONF_AUD].strip():
                errors[CONF_AUD] = "required"
            else:
                return self.async_create_entry(
                    title=None,
                    data={},
                    options=_options_from_input(user_input),
                )

        return self.async_show_form(
            step_id="init",
            data_schema=_schema(
                team_domain=options[CONF_TEAM_DOMAIN],
                aud=options[CONF_AUD],
                header=options.get(CONF_HEADER, DEFAULT_HEADER),
                allowed_emails=options.get(CONF_ALLOWED_EMAILS, ""),
            ),
            errors=errors,
        )
