# Cloudflare Access Auth für Home Assistant

Custom Integration, die den Cloudflare-Access-JWT (`Cf-Access-Jwt-Assertion`)
bei jedem HTTP-Request validiert und den HA-User anhand der `email`-Claim
auf den `homeassistant`-Provider-Username abbildet.

## Funktionsweise

- Liest das JWT aus dem konfigurierten Header (Default `Cf-Access-Jwt-Assertion`).
- Validiert Signatur (RS256) gegen die JWKS des Teams
  (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`), inkl. `aud`/`iss`/`exp`.
- Mappt `email` case-insensitive auf `credential.data["username"]` eines
  `homeassistant`-Provider-Credentials.
- Setzt `ha_authenticated` + `hass_user` auf dem Request → alle
  `requires_auth`-HTTP-Views (REST-API, Frontend-HTTP-Endpoints) sind
  authentifiziert.
- **Fallback:** Ohne Header, mit ungültigem JWT oder unbekannter E-Mail läuft
  der Request normal weiter → HA-Login (lokaler Provider, Login-Seite,
  Bearer-Tokens) funktioniert unverändert.

## Installation

`custom_components/cf_auth/` in dein HA-Config-Verzeichnis kopieren
(z. B. als Symlink), HA neu starten, dann unter
**Einstellungen → Geräte & Dienste → Integration hinzufügen**
„Cloudflare Access Auth" einrichten.

## Cloudflare-Konfiguration

1. In Cloudflare Zero Trust → **Access → Applications** eine Self-hosted
   Application für die HA-URL anlegen.
2. Die **Application Audience (AUD)**-Tag-ID kopieren → Feld „AUD tag".
3. Team-Name eintragen (z. B. `myteam`) oder die volle URL
   `https://myteam.cloudflareaccess.com`.
4. Access-Policy so konfigurieren, dass authentifizierte Browser-Sessions
   das JWT auf jedem Request mitschicken (Standard für Access-Apps).

## User-Mapping

Die E-Mail im JWT muss dem **Username** entsprechen, mit dem sich der
HA-User über den `homeassistant`-Provider anmeldet (Meistens die E-Mail).
Optional kann unter „Allowed emails" eine Allowlist gepflegt werden.

## Einschränkungen

- Der HA-**Frontend-Websocket** verlangt weiterhin ein HA-Access-Token; die
  Integration authentifiziert HTTP-Requests (REST-API etc.). Für vollständiges
  UI-SSO wäre ein Core-Auth-Provider nötig.
- `Cf-Access-Authenticated-User-Email` ist unsigniert und wird nicht
  verwendet — nur das JWT.
