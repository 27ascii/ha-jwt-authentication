# JWT SSO für Home Assistant

Custom Integration, die ein JWT aus einem per Reverse Proxy/Gateway
injizierten HTTP-Header gegen die JWKS eines OAuth/OIDC-Providers
validiert und den passenden Home-Assistant-User per `email`-Claim
einloggt.

Getestet mit Home Assistant 2026.12.x. Der OIDC-Flow selbst läuft extern
(z. B. Cloudflare Access, Authentik, Keycloak oder ein API-Gateway) –
diese Integration prüft nur das Token und baut die HA-Session auf.

## Funktionsweise

1. `GET|POST /api/jwt_sso/login` (`requires_auth=False`) liest den
   konfigurierten Header (Default `Cf-Access-Jwt-Assertion`, z. B.
   Cloudflare-Access-Style).
2. Der JWT wird gegen die JWKS des Providers validiert (PyJWT, Cache,
   nur asymmetrische Algorithmen: RS*/PS*/ES*/EdDSA). `exp` wird geprüft,
   falls vorhanden; `iss` nur wenn konfiguriert.
3. Der `email`-Claim wird case-insensitive auf den `username` eines
   `homeassistant`-Provider-Credentials abgebildet.
4. Refresh- und Access-Token werden über `hass.auth` erzeugt – exakt wie
   beim normalen `/auth/token`-Flow. Der Refresh läuft danach automatisch
   weiter.
5. `www/jwt_sso.js` (via `frontend.extra_module_url`) ruft den Endpoint
   beim Laden auf, wenn keine HA-Session existiert, schreibt die Tokens
   in `localStorage.hassTokens` und lädt neu → Auto-Login.
   Ohne gültiges Token bleibt alles beim normalen HA-Login.

## Installation

1. `custom_components/jwt_sso/` in das HA-Config-Verzeichnis kopieren
   (bzw. HACS/Custom Repository).
2. `www/jwt_sso.js` nach `config/www/jwt_sso.js` kopieren.
3. In `configuration.yaml`:

   ```yaml
   frontend:
     extra_module_url: /local/jwt_sso.js

   jwt_sso:
     # jwks_uri: https://<provider>/jwks  # optional; Default: wird aus {issuer}/.well-known/openid-configuration ermittelt
     header_name: Cf-Access-Jwt-Assertion     # optional, das ist der Default
     issuer: https://<issuer>                 # Default: https://fox-trott.cloudflareaccess.com; muss zum iss-Claim passen
     email_claim: email                       # optional, das ist der Default
     # allowed_algorithms: [...]              # optional
     # jwks_cache_seconds: 300                # optional
   ```

4. HA neu starten.

## User-Mapping

Die E-Mail im JWT muss dem **Username** entsprechen, mit dem sich der
User in HA einloggt (ausgelagert in den `homeassistant`-Credentials,
`data.username`). Die Zuordnung ist case-insensitive. Unbekannte oder
inaktive User erhalten `403`.

## Testen

```bash
# Token erzeugen (Mock) bzw. aus dem Gateway beziehen
JWT=...

# Direkt gegen HA (Header manuell gesetzt)
curl -H "Cf-Access-Jwt-Assertion: $JWT" http://<ha>:8123/api/jwt_sso/login

# Erwartung: JSON mit access_token, refresh_token, expires_in, client_id
```


## Hinweise

- **Logout:** Solange der Header auf jedem Request ankommt, loggt das
  Frontend-JS beim nächsten Laden automatisch wieder per SSO ein.
  `?sso=off` in der URL umgeht das pro Browser-Tab.
- **Apps:** Die HA-Apps (iOS/Android) können den Header nicht senden →
  dort läuft der normale Login.
