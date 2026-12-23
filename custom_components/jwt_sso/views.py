"""HTTP view that turns a valid Cf-Access-Jwt-Assertion JWT into HA tokens."""

from __future__ import annotations

from http import HTTPStatus
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from aiohttp import web

from homeassistant.auth import InvalidAuthError
from homeassistant.auth.models import Credentials, User
from homeassistant.components.http import KEY_HASS, HomeAssistantView
from homeassistant.components.http.auth_util import async_user_not_allowed_do_auth

from .const import DATA_VALIDATOR
from .validator import JwtValidator, JwtValidationError

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)

TOKEN_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class JwtSsoLoginView(HomeAssistantView):
    """Exchange a JWT from the auth header for Home Assistant tokens."""

    url = "/api/jwt_sso/login"
    name = "api:jwt_sso:login"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        """Handle GET requests (simplifies curl testing)."""
        return await self._async_login(request)

    async def post(self, request: web.Request) -> web.Response:
        """Handle POST requests."""
        return await self._async_login(request)

    async def _async_login(self, request: web.Request) -> web.Response:
        hass = request.app[KEY_HASS]
        validator = hass.data.get(DATA_VALIDATOR)
        if validator is None:
            return self.json(
                {"error": "sso_not_configured"},
                status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            )

        token = request.headers.get(validator.header_name)
        if not token:
            _LOGGER.debug(
                "JWT SSO: request without %r header (headers: %s)",
                validator.header_name,
                sorted(request.headers.keys()),
            )
            return self.json(
                {"error": "no_token"}, status_code=HTTPStatus.UNAUTHORIZED
            )
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        try:
            claims = await validator.validate(token)
        except JwtValidationError as err:
            _LOGGER.info("JWT SSO: rejected token: %s", err)
            return self.json(
                {"error": "invalid_token"}, status_code=HTTPStatus.UNAUTHORIZED
            )

        email = claims.get(validator.email_claim)
        if not isinstance(email, str) or not email:
            return self.json(
                {"error": "no_email_claim"}, status_code=HTTPStatus.UNAUTHORIZED
            )

        _LOGGER.debug("JWT SSO: email claim %r", email)
        user, credential = await self._async_find_user(hass, email)
        if user is None or credential is None:
            _LOGGER.info("JWT SSO: no HA user for email %s", email)
            return self.json(
                {"error": "unknown_user"}, status_code=HTTPStatus.FORBIDDEN
            )
        _LOGGER.debug("JWT SSO: mapped to user %s (%s)", user.name, user.id)

        if user_error := async_user_not_allowed_do_auth(hass, user, request):
            return self.json(
                {"error": "user_not_allowed", "message": user_error},
                status_code=HTTPStatus.FORBIDDEN,
            )

        client_id = f"{request.scheme}://{request.host}/"
        refresh_token = await hass.auth.async_create_refresh_token(
            user, client_id, credential=credential
        )
        try:
            access_token = hass.auth.async_create_access_token(
                refresh_token, request.remote
            )
        except InvalidAuthError as err:
            return self.json(
                {"error": "access_denied", "error_description": str(err)},
                status_code=HTTPStatus.FORBIDDEN,
            )

        return self.json(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "refresh_token": refresh_token.token,
                "expires_in": int(
                    refresh_token.access_token_expiration.total_seconds()
                ),
                "ha_auth_provider": credential.auth_provider_type,
                "client_id": client_id,
            },
            headers=TOKEN_HEADERS,
        )

    @staticmethod
    async def _async_find_user(
        hass: HomeAssistant, email: str
    ) -> tuple[User | None, Credentials | None]:
        """Find the active user whose homeassistant credential username matches."""
        email_folded = email.casefold()
        for user in await hass.auth.async_get_users():
            if user.system_generated or not user.is_active:
                continue
            for credential in user.credentials:
                if (
                    credential.auth_provider_type == "homeassistant"
                    and str(credential.data.get("username", "")).casefold()
                    == email_folded
                ):
                    return user, credential
        return None, None


def _load_script() -> str:
    """Read the frontend script from disk."""
    return Path(__file__).with_name("frontend.js").read_text(encoding="utf-8")


class JwtSsoAppJsView(HomeAssistantView):
    """Serve the auto-login frontend script."""

    url = "/api/jwt_sso/app.js"
    name = "api:jwt_sso:app.js"
    requires_auth = False

    def __init__(self) -> None:
        """Initialize the view."""
        self._script: str | None = None

    async def get(self, request: web.Request) -> web.Response:
        """Serve the JavaScript file."""
        if self._script is None:
            self._script = await request.app[KEY_HASS].async_add_executor_job(
                _load_script
            )
        return web.Response(
            text=self._script,
            content_type="text/javascript",
            headers={"Cache-Control": "public, max-age=3600"},
        )
