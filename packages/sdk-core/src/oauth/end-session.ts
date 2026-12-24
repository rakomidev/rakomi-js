/**
 * OpenID Connect RP-Initiated Logout 1.0 §2 request URL. Pure — no I/O, no platform deps.
 */

import { InvalidAuthorizationParameterError } from './authorize.js';

export interface BuildEndSessionUrlInput {
  /** The `end_session_endpoint` of the issuer's discovery document. */
  endSessionEndpoint: string;
  clientId: string;
  /** The ID token the user signed in with (`id_token_hint`); sent when given. */
  idTokenHint?: string;
  /** Where the issuer returns the browser; must be registered for the client. */
  postLogoutRedirectUri?: string;
  /** Opaque value the issuer returns on `postLogoutRedirectUri`; sent only together with it. */
  state?: string;
}

/**
 * The logout URL: `client_id` always, `id_token_hint`, `post_logout_redirect_uri` and `state` when set.
 * The query of `endSessionEndpoint` is kept. Throws {@link InvalidAuthorizationParameterError} for an
 * endpoint that is not an absolute `https` URL (or `http` on a loopback host) or has a fragment, for an
 * empty `clientId`, for an empty `idTokenHint`, for a `postLogoutRedirectUri` that is not an absolute
 * URL without a fragment, and for a `state` without a `postLogoutRedirectUri`.
 *
 * The URL carries the ID token as `id_token_hint`: do not log it, do not send it in a header or to
 * an analytics tool, and answer the page that navigates to it with `Referrer-Policy: no-referrer`
 * (or `same-origin`) so the next page does not receive it.
 */
export function buildEndSessionUrl(input: BuildEndSessionUrlInput): string {
  let url: URL;
  try {
    url = new URL(input.endSessionEndpoint);
  } catch {
    throw new InvalidAuthorizationParameterError('endSessionEndpoint', 'must be an absolute URL');
  }
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new InvalidAuthorizationParameterError('endSessionEndpoint', 'must be https (http only on a loopback host)');
  }
  if (url.hash !== '' || input.endSessionEndpoint.includes('#')) {
    throw new InvalidAuthorizationParameterError('endSessionEndpoint', 'must not have a fragment');
  }
  if (typeof input.clientId !== 'string' || input.clientId === '') {
    throw new InvalidAuthorizationParameterError('client_id', 'must not be empty');
  }
  if (input.idTokenHint !== undefined && input.idTokenHint === '') {
    throw new InvalidAuthorizationParameterError('id_token_hint', 'must not be empty');
  }
  if (input.postLogoutRedirectUri !== undefined) {
    let target: URL;
    try {
      target = new URL(input.postLogoutRedirectUri);
    } catch {
      throw new InvalidAuthorizationParameterError('post_logout_redirect_uri', 'must be an absolute URL');
    }
    if (target.hash !== '' || input.postLogoutRedirectUri.includes('#')) {
      throw new InvalidAuthorizationParameterError('post_logout_redirect_uri', 'must not have a fragment');
    }
  } else if (input.state !== undefined) {
    throw new InvalidAuthorizationParameterError('state', 'needs a postLogoutRedirectUri');
  }
  if (input.idTokenHint !== undefined) url.searchParams.set('id_token_hint', input.idTokenHint);
  url.searchParams.set('client_id', input.clientId);
  if (input.postLogoutRedirectUri !== undefined) url.searchParams.set('post_logout_redirect_uri', input.postLogoutRedirectUri);
  if (input.state !== undefined) url.searchParams.set('state', input.state);
  return url.toString();
}
