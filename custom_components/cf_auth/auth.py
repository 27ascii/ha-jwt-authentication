"""Validate the Cloudflare Access JWT and map it to a Home Assistant user."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import aiohttp
import jwt
from aiohttp import web
from aiohttp.typedefs import Handler, Middleware
from jwt import PyJWK, PyJWKSet

from homeassistant.auth import (
    EVENT_USER_ADDED,
    EVENT_USER_REMOVED,
    EVENT_USER_UPDATED,
)
from homeassistant.auth.providers.homeassistant import async_get_provider
from homeassistant.components.http.auth_util import async_user_not_allowed_do_auth
from homeassistant.components.http.const import KEY_HASS_USER
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.http import KEY_AUTHENTICATED

from .const import (
    CONF_ALLOWED_EMAILS,
    CONF_AUD,
    CONF_HEADER,
    CONF_TEAM_DOMAIN,
    DEFAULT_HEADER,
    JWKS_CACHE_TTL,
    JWKS_PATH,
)

if TYPE_CHECKING:
    from homeassistant.auth.models import User
    from homeassistant.config_entries import ConfigEntry

_LOGGER = logging.getLogger(__name__)

JWT_ALGORITHMS = ["RS256"]
JWT_REQUIRED_CLAIMS = ["exp", "iat", "aud", "iss", "email"]


class CloudflareAccessAuth:
    """Validate Cloudflare Access JWTs and resolve them to HA users."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Initialize the auth helper."""
        self.hass = hass
        self.entry = entry
        self.enabled = True
        self._jwks: PyJWKSet | None = None
        self._jwks_fetched_at = 0.0
        self._jwks_lock = asyncio.Lock()
        self._user_cache: dict[str, str | None] = {}
        self._warned_missing_provider = False
        self._unsub_events: list[Callable[[], None]] = []

    @property
    def issuer(self) -> str:
        """Return the issuer URL of the Cloudflare Access team."""
        return str(self.entry.options[CONF_TEAM_DOMAIN])

    @property
    def audience(self) -> str:
        """Return the expected audience (AUD tag) of the Access application."""
        return str(self.entry.options[CONF_AUD])

    @property
    def header_name(self) -> str:
        """Return the request header carrying the JWT."""
        return str(self.entry.options.get(CONF_HEADER) or DEFAULT_HEADER)

    @property
    def jwks_cached(self) -> bool:
        """Return if a JWKS has been fetched."""
        return self._jwks is not None

    @property
    def user_mapping_cache_size(self) -> int:
        """Return the number of cached email to user-id mappings."""
        return len(self._user_cache)

    @property
    def allowed_emails(self) -> set[str] | None:
        """Return the optional allowlist of emails, normalized."""
        raw = self.entry.options.get(CONF_ALLOWED_EMAILS)
        if not raw:
            return None
        return {
            email.strip().casefold() for email in str(raw).split(",") if email.strip()
        }

    async def async_setup(self) -> None:
        """Set up listeners and prefetch the JWKS."""
        for event in (EVENT_USER_ADDED, EVENT_USER_UPDATED, EVENT_USER_REMOVED):
            self._unsub_events.append(
                self.hass.bus.async_listen(event, self._async_invalidate_user_cache)
            )
        try:
            await self._async_get_jwks(force=True)
        except (aiohttp.ClientError, jwt.PyJWTError, ValueError) as err:
            # Do not fail setup: the JWKS is refetched lazily per request.
            _LOGGER.warning("Unable to fetch Cloudflare Access JWKS: %s", err)

    async def async_unload(self) -> None:
        """Disable the middleware and drop listeners."""
        self.enabled = False
        for unsub in self._unsub_events:
            unsub()
        self._unsub_events.clear()

    @callback
    def _async_invalidate_user_cache(self, _event: Any = None) -> None:
        """Clear the cached email to user-id mapping."""
        self._user_cache.clear()

    async def _async_fetch_jwks(self) -> PyJWKSet:
        """Fetch the JWKS from the Cloudflare Access team domain."""
        url = f"{self.issuer}{JWKS_PATH}"
        session = async_get_clientsession(self.hass)
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            resp.raise_for_status()
            jwks = await resp.json()
        return PyJWKSet.from_dict(jwks)

    async def _async_get_jwks(self, *, force: bool = False) -> PyJWKSet:
        """Return the cached JWKS, refetching when stale or forced."""
        async with self._jwks_lock:
            if (
                not force
                and self._jwks is not None
                and time.monotonic() - self._jwks_fetched_at
                < JWKS_CACHE_TTL.total_seconds()
            ):
                return self._jwks
            self._jwks = await self._async_fetch_jwks()
            self._jwks_fetched_at = time.monotonic()
            return self._jwks

    @staticmethod
    def _find_jwk(jwks: PyJWKSet, kid: str | None) -> PyJWK | None:
        """Find the JWK matching the token's key id."""
        for jwk in jwks.keys:
            if jwk.key_id == kid:
                return jwk
        return None

    async def async_validate_token(self, token: str) -> dict[str, Any] | None:
        """Validate the JWT and return its claims, or None on any failure."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return None

        kid = header.get("kid")
        try:
            jwks = await self._async_get_jwks()
        except (aiohttp.ClientError, jwt.PyJWTError, ValueError) as err:
            _LOGGER.warning("Unable to fetch Cloudflare Access JWKS: %s", err)
            return None
        jwk = self._find_jwk(jwks, kid)
        if jwk is None:
            # The key may have been rotated; refetch the JWKS once.
            try:
                jwks = await self._async_get_jwks(force=True)
            except (aiohttp.ClientError, jwt.PyJWTError, ValueError) as err:
                _LOGGER.warning("Unable to refresh Cloudflare Access JWKS: %s", err)
                return None
            jwk = self._find_jwk(jwks, kid)
            if jwk is None:
                return None

        try:
            claims = jwt.decode(
                token,
                key=jwk.key,
                algorithms=JWT_ALGORITHMS,
                audience=self.audience,
                issuer=self.issuer,
                options={"require": JWT_REQUIRED_CLAIMS},
            )
        except jwt.PyJWTError as err:
            _LOGGER.debug("Cloudflare Access JWT validation failed: %s", err)
            return None

        email = claims.get("email")
        if not isinstance(email, str) or not email:
            return None
        if (allowed := self.allowed_emails) is not None and (
            email.strip().casefold() not in allowed
        ):
            return None
        return claims

    async def _async_lookup_user_id(self, email: str) -> str | None:
        """Find the HA user whose homeassistant credential username matches."""
        try:
            provider = async_get_provider(self.hass)
        except RuntimeError:
            if not self._warned_missing_provider:
                _LOGGER.warning(
                    "No 'homeassistant' auth provider found; "
                    "cannot map Cloudflare Access emails to users"
                )
                self._warned_missing_provider = True
            return None

        for user in await self.hass.auth.async_get_users():
            if user.system_generated or not user.is_active:
                continue
            username = provider.async_get_username(user)
            if username is not None and username.strip().casefold() == email:
                return user.id
        return None

    async def async_get_user_for_email(self, email: str) -> User | None:
        """Return the HA user matching the email claim, or None."""
        normalized = email.strip().casefold()
        if normalized not in self._user_cache:
            self._user_cache[normalized] = await self._async_lookup_user_id(normalized)
        if (user_id := self._user_cache[normalized]) is None:
            return None
        return await self.hass.auth.async_get_user(user_id)


def create_middleware(auth: CloudflareAccessAuth) -> Middleware:
    """Create the aiohttp middleware authenticating requests via Cloudflare JWT."""

    @web.middleware
    async def cloudflare_access_auth_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        """Authenticate the request if it carries a valid Cloudflare Access JWT."""
        if (
            not auth.enabled
            or request.get(KEY_AUTHENTICATED)
            or (token := request.headers.get(auth.header_name)) is None
        ):
            return await handler(request)

        claims = await auth.async_validate_token(token)
        if claims is None:
            return await handler(request)

        user = await auth.async_get_user_for_email(str(claims["email"]))
        if (
            user is None
            or not user.is_active
            or async_user_not_allowed_do_auth(auth.hass, user, request)
        ):
            return await handler(request)

        request[KEY_AUTHENTICATED] = True
        request[KEY_HASS_USER] = user
        return await handler(request)

    return cloudflare_access_auth_middleware
