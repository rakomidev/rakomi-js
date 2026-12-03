/**
 * Redirect URI shape check, applied before a `redirect_uri` or `post_logout_redirect_uri` the app
 * supplies is put on the wire. The rules are the ones the authorization server applies when the
 * URI is registered on an OAuth client, so a value it would refuse fails here, at the call site,
 * with the reason, instead of as an opaque error page in the browser:
 *
 * - `https:` with a host;
 * - `http:` only on a loopback literal (`127.0.0.1`, `[::1]`, `localhost`; RFC 8252 §7.3, §8.3);
 * - a private-use scheme in reverse-DNS form (RFC 8252 §7.1, e.g. `com.example.app:/callback`)
 *   with a host or a path beyond `/`, outside the script and local-resource schemes;
 * - never a fragment (RFC 6749 §3.1.2) and never a `*`.
 *
 * Pure: no I/O.
 */

import { validateRedirectUriShape } from '../_inlined-symbols.js';

/** Thrown when a redirect URI does not have a shape an OAuth client can register. */
export class InvalidRedirectUriError extends Error {
  readonly code = 'INVALID_REDIRECT_URI' as const;
  /** Why the URI is refused. */
  readonly reason: string;

  constructor(uri: string, reason: string) {
    super(`Redirect URI "${uri}" cannot be registered on an OAuth client: ${reason}`);
    this.name = 'InvalidRedirectUriError';
    this.reason = reason;
  }
}

/**
 * The reason `uri` is refused as a redirect URI, or `undefined` when its shape is registrable.
 * Whether a client registered this exact URI is decided by the server.
 */
export function redirectUriShapeError(uri: string): string | undefined {
  const verdict = validateRedirectUriShape(uri);
  return verdict.valid ? undefined : (verdict.reason ?? 'Invalid redirect URI');
}

/** Throws {@link InvalidRedirectUriError} unless `uri` has a registrable redirect URI shape. */
export function assertRedirectUriShape(uri: string): void {
  const reason = redirectUriShapeError(uri);
  if (reason !== undefined) throw new InvalidRedirectUriError(uri, reason);
}
