/**
 * Build an OAuth /authorize URL.
 * Pure function — no crypto, no fetch, no side effects. The URL itself comes from
 * `@rakomi/sdk-core`'s `buildAuthorizationUrl`, the builder the Rakomi JS SDKs share.
 */

import { type AuthenticationRequestOptions, buildAuthorizationUrl } from '@rakomi/sdk-core';

const DEFAULT_SCOPE = 'openid profile email';

export interface AuthorizeUrlOptions extends AuthenticationRequestOptions {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scope?: string | string[];
  /**
   * Full authorization-endpoint URL to navigate the browser to: the `authorization_endpoint` of the
   * issuer's verified discovery document. Never built from an API base URL.
   */
  authorizationEndpoint: string;
  /**
   * OpenID Connect `nonce` (OIDC Core §3.1.2.1). The ID token must carry it back; `RakomiProvider`'s
   * `signIn()` generates, sends and checks one on every redirect sign-in.
   */
  nonce?: string;
  /**
   * RFC 8707 resource indicator: the API the access token is for (an absolute `https` URI without a
   * fragment, query or user information). Throws `InvalidAuthorizationParameterError` otherwise.
   */
  resource?: string;
}

/**
 * Build the full authorize URL with all required parameters, plus `acr_values`, `prompt` and
 * `max_age` when set (an `acrValues` array is sent space-separated; unset or empty values are left
 * out).
 *
 * Throws `InvalidRedirectUriError` when `redirectUri` does not have a shape an OAuth client can
 * register (https; http only on a loopback host; no fragment, no wildcard), and
 * `InvalidAuthorizationParameterError` when `maxAge` is not a non-negative integer, or when `nonce`
 * is empty or sent without the `openid` scope.
 */
export function buildAuthorizeUrl(options: AuthorizeUrlOptions): string {
  const scope = Array.isArray(options.scope)
    ? options.scope.join(' ')
    : (options.scope ?? DEFAULT_SCOPE);
  return buildAuthorizationUrl({
    authorizationEndpoint: options.authorizationEndpoint,
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    state: options.state,
    codeChallenge: options.codeChallenge,
    codeChallengeMethod: 'S256',
    scope,
    acrValues: options.acrValues,
    prompt: options.prompt,
    maxAge: options.maxAge,
    ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
    ...(options.resource !== undefined ? { resource: options.resource } : {}),
  });
}
