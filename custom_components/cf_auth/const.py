"""Constants for the Cloudflare Access Auth integration."""

from datetime import timedelta

DOMAIN = "cf_auth"

CONF_TEAM_DOMAIN = "team_domain"
CONF_AUD = "aud"
CONF_HEADER = "header"
CONF_ALLOWED_EMAILS = "allowed_emails"

DEFAULT_HEADER = "Cf-Access-Jwt-Assertion"
DEFAULT_TEAM_DOMAIN = "https://<team>.cloudflareaccess.com"

JWKS_PATH = "/cdn-cgi/access/certs"
JWKS_CACHE_TTL = timedelta(hours=1)

DATA_CLOUDFLARE_ACCESS_AUTH = "cloudflare_access_auth"
