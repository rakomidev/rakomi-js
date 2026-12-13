/**
 * Browser-safe OAuth state parameter generation.
 * Uses crypto.getRandomValues() — NEVER Math.random().
 *
 * State is stored in sessionStorage (single-use, single-tab) and validated
 * on callback to prevent CSRF attacks.
 */

/**
 * Generate a random OAuth state parameter.
 * Returns 32 random bytes encoded as a 64-char hex string.
 */
export function generateState(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generate an OpenID Connect `nonce` (OIDC Core §3.1.2.1): 32 random bytes from
 * crypto.getRandomValues(), base64url without padding (43 characters).
 */
export function generateNonce(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const base64 = btoa(String.fromCharCode(...bytes));
  let end = base64.length;
  while (end > 0 && base64[end - 1] === '=') end--;
  return base64.slice(0, end).replaceAll('+', '-').replaceAll('/', '_');
}
