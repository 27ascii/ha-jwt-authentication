"""JWT validation against an OIDC provider JWKS endpoint."""

from __future__ import annotations

import logging
import time
from typing import Any

import aiohttp
import jwt
from jwt import PyJWK

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)


class JwtValidationError(Exception):
    """Raised when a JWT fails validation."""


class JwtValidator:
    """Validate JWTs against a remote JWKS document."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        jwks_uri: str | None,
        issuer: str | None,
        email_claim: str,
        header_name: str,
        allowed_algorithms: list[str],
        cache_seconds: int,
    ) -> None:
        """Initialize the validator."""
        self.hass = hass
        self.jwks_uri = jwks_uri
        self.issuer = issuer
        self.email_claim = email_claim
        self.header_name = header_name
        self.allowed_algorithms = allowed_algorithms
        self.cache_seconds = cache_seconds
        self._jwks: dict[str, Any] | None = None
        self._jwks_fetched_at = 0.0
        self._discovery: dict[str, Any] | None = None
        self._discovery_fetched_at = 0.0

    async def _async_jwks_uri(self) -> str:
        """Return the JWKS URI, resolving it via OIDC discovery if needed."""
        if self.jwks_uri:
            return self.jwks_uri
        if self.issuer is None:
            raise JwtValidationError(
                "no jwks_uri configured and no issuer for discovery"
            )

        now = time.monotonic()
        if (
            self._discovery is None
            or now - self._discovery_fetched_at >= self.cache_seconds
        ):
            session = async_get_clientsession(self.hass)
            url = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
            _LOGGER.debug("JWT SSO: OIDC discovery via %s", url)
            try:
                async with session.get(url) as resp:
                    resp.raise_for_status()
                    self._discovery = await resp.json()
            except aiohttp.ClientError as err:
                raise JwtValidationError(
                    f"OIDC discovery failed: {err}"
                ) from err
            self._discovery_fetched_at = now

        jwks_uri = self._discovery.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise JwtValidationError("discovery document has no jwks_uri")
        return jwks_uri

    async def _async_get_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Return the JWKS document, using the cache when fresh."""
        if (
            not force_refresh
            and self._jwks is not None
            and time.monotonic() - self._jwks_fetched_at < self.cache_seconds
        ):
            return self._jwks

        session = async_get_clientsession(self.hass)
        try:
            async with session.get(await self._async_jwks_uri()) as resp:
                resp.raise_for_status()
                self._jwks = await resp.json()
        except aiohttp.ClientError as err:
            raise JwtValidationError(f"JWKS fetch failed: {err}") from err
        self._jwks_fetched_at = time.monotonic()
        return self._jwks

    @staticmethod
    def _find_jwk(jwks: dict[str, Any], kid: str | None) -> dict[str, Any] | None:
        """Find a JWK by kid, falling back to the first key when kid is absent."""
        keys = jwks.get("keys", [])
        if kid is not None:
            for key in keys:
                if key.get("kid") == kid:
                    return key
            return None
        return keys[0] if keys else None

    async def validate(self, token: str) -> dict[str, Any]:
        """Validate a JWT and return its claims.

        Raises JwtValidationError on any failure.
        """
        _LOGGER.debug("JWT SSO: validating token (%d chars)", len(token))
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as err:
            raise JwtValidationError("malformed token") from err

        alg = header.get("alg")
        kid = header.get("kid")
        _LOGGER.debug("JWT SSO: token header alg=%r kid=%r", alg, kid)
        if alg not in self.allowed_algorithms:
            raise JwtValidationError(f"algorithm {alg!r} not allowed")

        jwks_uri = await self._async_jwks_uri()
        _LOGGER.debug("JWT SSO: jwks_uri=%s", jwks_uri)
        jwks = await self._async_get_jwks()
        _LOGGER.debug(
            "JWT SSO: JWKS has %d keys: %s",
            len(jwks.get("keys", [])),
            [k.get("kid") for k in jwks.get("keys", [])],
        )
        jwk = self._find_jwk(jwks, kid)
        if jwk is None:
            # Key rotation: refresh once before giving up.
            _LOGGER.debug("JWT SSO: kid %r not found, refreshing JWKS", kid)
            jwks = await self._async_get_jwks(force_refresh=True)
            jwk = self._find_jwk(jwks, kid)
        if jwk is None:
            raise JwtValidationError("no matching key in JWKS")
        _LOGGER.debug("JWT SSO: using JWK kty=%s", jwk.get("kty"))

        try:
            key = PyJWK(jwk).key
        except jwt.PyJWKError as err:
            raise JwtValidationError("unable to load JWK") from err

        kwargs: dict[str, Any] = {
            "algorithms": [alg],
            "options": {"verify_aud": False},
        }
        if self.issuer:
            kwargs["issuer"] = self.issuer
            _LOGGER.debug("JWT SSO: expecting issuer %r", self.issuer)

        try:
            claims: dict[str, Any] = jwt.decode(token, key=key, **kwargs)
        except jwt.InvalidTokenError as err:
            _LOGGER.debug("JWT SSO: decode failed: %s", err)
            raise JwtValidationError(str(err)) from err

        _LOGGER.debug(
            "JWT SSO: claims iss=%r aud=%r exp=%r email=%r",
            claims.get("iss"),
            claims.get("aud"),
            claims.get("exp"),
            claims.get(self.email_claim),
        )
        return claims
