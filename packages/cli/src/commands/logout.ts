// SPDX-License-Identifier: MIT

import type { HttpDeps } from '../http.js';
import type { SessionStore } from '../session.js';
import { revokeSessionToken } from '../token-refresh.js';

export interface LogoutDeps extends Pick<HttpDeps, 'fetchImpl' | 'timeoutMs'> {
  readonly session: SessionStore;
  readonly stdout: { write(s: string): void };
}

/**
 * Ends the session on this device, then on the server: the stored session is cleared first (a failure of the server
 * end never leaves it behind), then its refresh token (ending it ends the server session) and its access token are
 * revoked (RFC 7009) at the revocation endpoint the session names, both at once (one timeout, not two). A session
 * that cannot be read (a keychain error, a damaged file) is cleared all the same, with nothing to revoke. Idempotent —
 * logging out with no active session is a success, not an error (scripting-friendly); a server end that cannot be
 * confirmed is reported, the exit stays 0.
 */
export async function runLogout(deps: LogoutDeps): Promise<void> {
  let stored: ReturnType<SessionStore['read']>;
  try {
    stored = deps.session.read();
  } catch {
    deps.session.clear();
    deps.stdout.write('Logged out on this device. The stored session could not be read, so it was not ended on the server; it lives until it expires.\n');
    return;
  }
  deps.session.clear();
  if (stored === null) {
    deps.stdout.write('Logged out.\n');
    return;
  }
  const revokes: Promise<'ended' | 'not_confirmed' | 'no_endpoint'>[] = [];
  if (stored.refresh_token) revokes.push(revokeSessionToken(deps, stored, stored.refresh_token, 'refresh_token'));
  if (stored.access_token) revokes.push(revokeSessionToken(deps, stored, stored.access_token, 'access_token'));
  const ends = await Promise.all(revokes);
  if (ends.every((end) => end === 'ended')) {
    deps.stdout.write('Logged out.\n');
  } else if (ends.includes('no_endpoint')) {
    deps.stdout.write('Logged out on this device. The session names no revocation endpoint, so the server session lives until it expires.\n');
  } else {
    deps.stdout.write('Logged out on this device. The server did not confirm the end of the session; it lives until it expires or is ended elsewhere.\n');
  }
}
