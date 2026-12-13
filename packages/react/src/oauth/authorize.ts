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
  baseUrl?: string;
  /**
   * Full authorization-endpoint URL to navigate the browser to (e.g. resolved via OIDC
   * discovery's `authorization_endpoint`). When supplied, this exact URL is used as the base and
   * `baseUrl`/`/oauth/authorize` is NOT applied. Omit to keep the previous `${baseUrl}/oauth/authorize`
   * behavior unchanged.
   */
  authorizationEndpoint?: string;
  /**
   * OpenID Connect `nonce` (OIDC Core §3.1.2.1). The ID token must carry it back; `RakomiProvider`'s
   * `signIn()` generates, sends and checks one on every redirect sign-in.
   */
  nonce?: string;
}

/**
 * Build the full authorize URL with all required parameters, plus `acr_values`, `prompt` and
 * `max_age` when set (an `acrValues` array is sent space-separated; unset or empty values are left
 * out).
 *
 * Defaults to `${baseUrl}/oauth/authorize` when no `authorizationEndpoint` override is given —
 * unchanged from previous versions. Callers driving a real top-level browser navigation (a "Sign
 * in" button) should resolve `authorizationEndpoint` via discovery first; see `RakomiProvider`'s
 * own `signIn()`, which does exactly that.
 *
 * Throws `InvalidRedirectUriError` when `redirectUri` does not have a shape an OAuth client can
 * register (https; http only on a loopback host; no fragment, no wildcard), and
 * `InvalidAuthorizationParameterError` when `maxAge` is not a non-negative integer, or when `nonce`
 * is empty or sent without the `openid` scope.
 */
export function buildAuthorizeUrl(options: AuthorizeUrlOptions): string {
  const baseUrl = options.baseUrl ?? 'https://api.rakomi.com';
  const scope = Array.isArray(options.scope)
    ? options.scope.join(' ')
    : (options.scope ?? DEFAULT_SCOPE);
  return buildAuthorizationUrl({
    authorizationEndpoint:
      options.authorizationEndpoint ?? new URL('/oauth/authorize', baseUrl).toString(),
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
  });
}
