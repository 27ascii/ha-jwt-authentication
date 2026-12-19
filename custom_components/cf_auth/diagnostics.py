"""Diagnostics for Cloudflare Access Auth."""

from __future__ import annotations

from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import DATA_CLOUDFLARE_ACCESS_AUTH


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    auth = hass.data.get(DATA_CLOUDFLARE_ACCESS_AUTH, {}).get(entry.entry_id)
    return {
        "options": {
            **{key: value for key, value in entry.options.items() if key != "aud"},
            "aud": "<redacted>",
        },
        "jwks_cached": auth is not None and auth.jwks_cached,
        "user_mapping_cache_size": (
            auth.user_mapping_cache_size if auth is not None else 0
        ),
    }
