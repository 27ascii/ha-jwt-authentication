"""Constants for the JWT SSO integration."""

DOMAIN = "jwt_sso"

CONF_JWKS_URI = "jwks_uri"
CONF_HEADER_NAME = "header_name"
CONF_ISSUER = "issuer"
CONF_EMAIL_CLAIM = "email_claim"
CONF_ALLOWED_ALGORITHMS = "allowed_algorithms"
CONF_JWKS_CACHE_SECONDS = "jwks_cache_seconds"

DEFAULT_HEADER_NAME = "Cf-Access-Jwt-Assertion"
DEFAULT_EMAIL_CLAIM = "email"
DEFAULT_JWKS_CACHE_SECONDS = 300
DEFAULT_ISSUER = "https://fox-trott.cloudflareaccess.com"

# Only asymmetric algorithms are allowed; symmetric (HS*) and "none" are rejected.
DEFAULT_ALLOWED_ALGORITHMS = [
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
]

DATA_VALIDATOR = "jwt_sso_validator"
VIEWS_REGISTERED = "jwt_sso_views_registered"

LOGIN_URL = "/api/jwt_sso/login"
FRONTEND_JS_URL = "/api/jwt_sso/app.js"
