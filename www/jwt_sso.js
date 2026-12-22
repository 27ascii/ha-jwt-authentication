/* JWT SSO auto-login for Home Assistant.
 *
 * When no HA session exists, calls /api/jwt_sso/login which validates the
 * Cf-Access-Jwt-Assertion header injected by the reverse proxy/gateway and
 * returns HA auth tokens. Stores them in localStorage["hassTokens"] (same
 * shape the frontend expects) and reloads.
 *
 * Opt-out for a tab: open HA with ?sso=off
 */
(() => {
  const KEY = "hassTokens";
  const OFF_KEY = "jwt_sso_off";

  try {
    const params = new URLSearchParams(window.location.search);
    if (params.get("sso") === "off") {
      window.sessionStorage.setItem(OFF_KEY, "1");
      return;
    }
    if (window.sessionStorage.getItem(OFF_KEY)) return;

    const raw = window.localStorage.getItem(KEY);
    if (raw) {
      try {
        const tokens = JSON.parse(raw);
        if (tokens && tokens.refresh_token) return;
      } catch (_err) {
        // Corrupted entry -> fall through and try SSO.
      }
    }

    fetch("/api/jwt_sso/login", {
      method: "POST",
      credentials: "same-origin",
    })
      .then((resp) => (resp.ok ? resp.json() : null))
      .then((data) => {
        if (!data || !data.access_token || !data.refresh_token) return;
        window.localStorage.setItem(
          KEY,
          JSON.stringify({
            access_token: data.access_token,
            refresh_token: data.refresh_token,
            expires_in: data.expires_in,
            expires: Date.now() + data.expires_in * 1000,
            hassUrl: window.location.origin,
            clientId: data.client_id || `${window.location.origin}/`,
          })
        );
        window.location.reload();
      })
      .catch(() => {});
  } catch (_err) {
    // Never break the frontend because of SSO.
  }
})();
