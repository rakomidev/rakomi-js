/**
 * Whether `raw` is an endpoint the SDK may send a token to: an absolute https URL with a host, or
 * plain http on `localhost` / `127.0.0.1` (local development). Shared by sign-out (the discovery
 * document's revocation and end-session endpoints) and the browser sign-in (its token endpoint and
 * the revocation of a refused sign-in's refresh token).
 */
export function isHttpsOrLocalhost(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:') return url.hostname !== '';
    return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}
