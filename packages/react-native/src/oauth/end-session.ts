/**
 * Sign-out outcome and the RP-initiated logout of the browser login (OpenID Connect RP-Initiated
 * Logout 1.0), the same contract as the Swift and Flutter SDKs.
 *
 * A browser that is not ephemeral keeps the hosted login's cookie: revoking the refresh token ends the
 * app's session, but the next browser sign-in would complete without a prompt. Sign-out then opens
 * the issuer's `end_session_endpoint` in the same browser session, with `client_id`, `id_token_hint` (when the
 * session holds an ID token), `post_logout_redirect_uri` and a fresh `state`. Without an ID token (a refresh that
 * returned none, a session stored before one was kept) `client_id` alone names the client whose registered
 * post-logout URI the server returns to (OpenID Connect RP-Initiated Logout 1.0 §2).
 */

import { type AuthError, base64url, timingSafeStringEqual } from '@rakomi/sdk-core';

import { isHttpsRedirect } from '../native/https-callback.js';
import type { NativeAuthAdapter } from '../native/types.js';
import { redirectMatches } from './native-redirect.js';

/** What `signOut()` achieved beyond the local session, which ends in every outcome. */
export interface SignOutResult {
  /**
   * The server session. `ended`: the RFC 7009 revocation (or the first-party logout) answered with
   * success. `not_confirmed`: the SDK could not confirm the end after its retries (offline, no
   * published revocation endpoint, a 429 or 5xx that did not clear, or a refusal); `serverError`
   * says why, and the server session lives until it expires. `none`: no stored session.
   */
  serverSession: 'ended' | 'not_confirmed' | 'none';
  serverError?: AuthError;
  /**
   * The browser login. `ended`: the logout page returned to the app with the `state` sent.
   * `not_requested`: `endBrowserSession: false`. `not_needed`: the sign-in browser was ephemeral.
   * `not_ended`: the browser may still remember the user; `browserReason` says why
   * (`redirect_uri_https_unsupported_os`, `discovery_unavailable`,
   * `end_session_endpoint_missing`, `cancelled`, `timed_out`, `callback_mismatch`, or `storage_unavailable`:
   * the storage did not say whether the session came from the browser).
   */
  browserSession: 'ended' | 'not_requested' | 'not_needed' | 'not_ended';
  browserReason?: string;
}

/** Options of `signOut()`. */
export interface SignOutOptions {
  /** End the hosted login in the system browser too (only with a persistent browser). Default true. */
  endBrowserSession?: boolean;
}

export interface EndBrowserLoginInput {
  adapter: NativeAuthAdapter;
  endSessionEndpoint: string;
  /** `null`: no ID token is kept; the logout page is opened without `id_token_hint`. */
  idToken: string | null;
  clientId: string;
  postLogoutRedirectUri: string;
  timeoutMs: number;
}

/**
 * Open the logout page and wait for it to return to `postLogoutRedirectUri`. `undefined` when it
 * returned with the `state` sent; otherwise why the browser login was not ended.
 */
export async function endBrowserLogin(input: EndBrowserLoginInput): Promise<string | undefined> {
  const { adapter } = input;
  if (isHttpsRedirect(input.postLogoutRedirectUri) && !(await adapter.browser.supportsHttpsCallback())) {
    return 'redirect_uri_https_unsupported_os';
  }
  const state = base64url(await adapter.crypto.getRandomBytes(32));
  const url = new URL(input.endSessionEndpoint);
  if (input.idToken !== null) url.searchParams.set('id_token_hint', input.idToken);
  url.searchParams.set('client_id', input.clientId);
  url.searchParams.set('post_logout_redirect_uri', input.postLogoutRedirectUri);
  url.searchParams.set('state', state);

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<'timed_out'>((resolve) => {
    timer = setTimeout(() => resolve('timed_out'), input.timeoutMs);
  });
  let result: Awaited<ReturnType<typeof adapter.browser.openAuthSession>> | 'timed_out';
  try {
    result = await Promise.race([
      adapter.browser.openAuthSession(url.toString(), input.postLogoutRedirectUri, { preferEphemeralSession: false }),
      timedOut,
    ]);
  } catch {
    return 'cancelled';
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  if (result === 'timed_out') {
    await adapter.browser.dismissAuthSession?.().catch(() => undefined);
    return 'timed_out';
  }
  if (result.type !== 'success') return 'cancelled';
  if (!redirectMatches(result.url, input.postLogoutRedirectUri)) return 'callback_mismatch';
  const query = result.url.indexOf('?');
  const returned = query < 0 ? null : new URLSearchParams(result.url.slice(query + 1).split('#')[0]).get('state');
  if (returned === null || !timingSafeStringEqual(returned, state)) return 'callback_mismatch';
  return undefined;
}
