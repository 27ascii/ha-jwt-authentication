"""Cloudflare Access Auth integration.

Authenticates HTTP requests carrying a Cloudflare Access JWT
(``Cf-Access-Jwt-Assertion`` header) by mapping the ``email`` claim to the
Home Assistant user whose ``homeassistant`` auth provider credential username
matches. Requests without a valid JWT fall through to the regular Home
Assistant authentication.
"""

from __future__ import annotations

import logging

from aiohttp import web
from aiohttp.typedefs import Middleware

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .auth import CloudflareAccessAuth, create_middleware
from .const import DATA_CLOUDFLARE_ACCESS_AUTH

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Cloudflare Access Auth from a config entry."""
    if hass.http is None:
        return False

    auth = CloudflareAccessAuth(hass, entry)
    await auth.async_setup()

    middleware = create_middleware(auth)
    _inject_middleware(hass.http.app, middleware)

    hass.data.setdefault(DATA_CLOUDFLARE_ACCESS_AUTH, {})[entry.entry_id] = auth

    async def _async_unload() -> None:
        await auth.async_unload()
        hass.data[DATA_CLOUDFLARE_ACCESS_AUTH].pop(entry.entry_id)
        _remove_middleware(hass.http.app, middleware)

    entry.async_on_unload(_async_unload)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    return True


def _clear_middleware_cache() -> None:
    """Drop aiohttp's cached middleware chains so the new middleware applies."""
    try:
        from aiohttp.web_app import _cached_build_middleware  # noqa: PLC2701
    except ImportError:
        _LOGGER.warning(
            "Cannot refresh aiohttp middleware cache; "
            "the Cloudflare Access middleware may not take effect"
        )
        return
    _cached_build_middleware.cache_clear()


def _refreeze_middleware_list(app: web.Application) -> None:
    """Refreeze the middleware list and rebuild the handler chain."""
    app.middlewares._frozen = True  # noqa: SLF001
    # _middlewares_handlers was computed at freeze time and must be rebuilt
    # for an added or removed middleware to take effect.
    app._middlewares_handlers = tuple(app._prepare_middleware())  # noqa: SLF001
    app._has_legacy_middlewares = any(  # noqa: SLF001
        not new_style for _, new_style in app._middlewares_handlers
    )
    _clear_middleware_cache()


def _inject_middleware(app: web.Application, middleware: Middleware) -> None:
    """Append a middleware, working around aiohttp's post-freeze immutability."""
    if not app.pre_frozen:
        app.middlewares.append(middleware)
        return

    middlewares = app.middlewares
    middlewares._frozen = False  # noqa: SLF001
    try:
        middlewares.append(middleware)
    finally:
        _refreeze_middleware_list(app)


def _remove_middleware(app: web.Application, middleware: Middleware) -> None:
    """Remove a previously injected middleware."""
    if not app.pre_frozen:
        try:
            app.middlewares.remove(middleware)
        except (AttributeError, RuntimeError, ValueError):
            pass
        return

    middlewares = app.middlewares
    middlewares._frozen = False  # noqa: SLF001
    try:
        middlewares.remove(middleware)
    except (AttributeError, RuntimeError, ValueError):
        pass
    finally:
        _refreeze_middleware_list(app)
