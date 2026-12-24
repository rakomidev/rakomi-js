/**
 * OAuth authorization-URL builder. Pure — no I/O, no platform deps.
 */

import { assertRedirectUriShape } from './redirect-uri.js';
import { canonicalResourceIndicator, RESOURCE_INDICATOR_REFUSAL } from './resource.js';

/**
 * Optional OpenID Connect request parameters a sign-in can carry (OIDC Core §3.1.2.1).
 */
export interface AuthenticationRequestOptions {
  /**
   * Requested Authentication Context Class References, e.g. `'aal2'` or `['aal2']`. An array is
   * sent space-separated; empty entries are dropped. Rakomi publishes the values it accepts in
   * discovery's `acr_values_supported`.
   */
  acrValues?: string | readonly string[] | null;
  /**
   * `prompt`, e.g. `'login'` to make the user authenticate again; several values are
   * space-separated. `none` cannot be combined with another value (OIDC Core §3.1.2.1): that
   * throws {@link InvalidAuthorizationParameterError}. Empty or `null` is not sent.
   */
  prompt?: string | null;
  /**
   * `max_age` in seconds: the longest time since the user last authenticated. A non-negative safe
   * integer (at most 2^53 - 1); any other value throws {@link InvalidAuthorizationParameterError}.
   * Rakomi treats `0` like `prompt=login`: the user must sign in during this request; a recent session no longer counts. `max_age` needs the `openid` scope, since the `auth_time` it is checked
   * against comes in the ID token: {@link buildAuthorizationUrl} throws without it. `null` is not
   * sent.
   */
  maxAge?: number | null;
}

/** Thrown for an authorization-request option that cannot be sent (e.g. a negative `maxAge`). */
export class InvalidAuthorizationParameterError extends Error {
  constructor(
    readonly parameter: string,
    reason: string,
  ) {
    super(`Invalid authorization request parameter ${parameter}: ${reason}`);
    this.name = 'InvalidAuthorizationParameterError';
  }
}

/**
 * The wire parameters (`acr_values`, `prompt`, `max_age`) for `options`, validated. Unset,
 * `null` and empty options (and `null` entries of an `acrValues` array) are left out. Throws
 * {@link InvalidAuthorizationParameterError} for a `maxAge` that is not a non-negative integer and
 * for a `prompt` that combines `none` with another value.
 */
export function authenticationRequestParameters(options: AuthenticationRequestOptions): Record<string, string> {
  const out: Record<string, string> = {};
  if (options.acrValues != null) {
    const list: readonly unknown[] = typeof options.acrValues === 'string' ? [options.acrValues] : options.acrValues;
    const acr = list
      .flatMap((v) => (typeof v === 'string' ? v.split(/\s+/) : []))
      .filter((v) => v.length > 0);
    if (acr.length > 0) out.acr_values = acr.join(' ');
  }
  if (options.prompt != null) {
    const prompt = options.prompt.split(/\s+/).filter((v) => v.length > 0);
    if (prompt.includes('none') && prompt.length > 1) {
      throw new InvalidAuthorizationParameterError('prompt', 'none cannot be combined with other values');
    }
    if (prompt.length > 0) out.prompt = prompt.join(' ');
  }
  if (options.maxAge != null) {
    if (!Number.isSafeInteger(options.maxAge) || options.maxAge < 0) {
      throw new InvalidAuthorizationParameterError('max_age', 'must be a non-negative integer number of seconds');
    }
    out.max_age = String(options.maxAge);
  }
  return out;
}

export interface BuildAuthorizationUrlInput extends AuthenticationRequestOptions {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  scope?: string;
  /** Provider hint, e.g. `provider=google`. Server routes to the correct social provider. */
  provider?: string;
  /**
   * OpenID Connect `nonce` (OIDC Core §3.1.2.1), e.g. from {@link generateNonce}. The ID token must
   * carry it back: check its `nonce` claim with {@link idTokenNonceMatches}. Needs the `openid` scope;
   * an empty value throws {@link InvalidAuthorizationParameterError}.
   */
  nonce?: string;
  /**
   * Resource indicator (RFC 8707 §2): the API the access token is for. The token's `aud` is the exact
   * string sent, so the builder sends the canonical form ({@link canonicalResourceIndicator}) and the
   * token carries that. Anything {@link canonicalResourceIndicator} refuses (not an absolute `https`
   * URI, or one with a fragment, query or user information) throws
   * {@link InvalidAuthorizationParameterError}. Repeat it in the token request (`exchangeAuthCode`).
   */
  resource?: string;
  /** RFC 9396 Rich Authorization Requests (forward-compat). */
  authorizationDetails?: Record<string, unknown>;
  /**
   * Further authorization-request parameters (for example `login_hint` or `ui_locales`). A
   * reserved parameter ({@link RESERVED_AUTHORIZATION_PARAMETERS}: one the builder sets, one with a
   * typed option such as `scope`, `provider`, `acr_values`, `prompt` or `max_age`, or one that
   * would replace or redirect the request) throws {@link InvalidAuthorizationParameterError}. A set
   * `authorizationDetails` replaces an `authorization_details` entry here.
   */
  extra?: Record<string, string>;
}

/**
 * Authorization-request parameters a caller can never pass as an extra parameter (compared
 * case-insensitively); the same list in every Rakomi SDK. The SDK sets them itself (`state`, PKCE,
 * `redirect_uri`, ...), they have a typed option (`scope`, `provider`, `acr_values`, `prompt`,
 * `max_age`: a `max_age` passed any other way would escape the `auth_time` check), they decide the
 * token's audience (`resource`, `audience`), would replace or redirect the whole request
 * (`request`, `request_uri`, `response_mode`), or belong to the ID token the SDK verifies
 * (`nonce`, `id_token_hint`).
 */
export const RESERVED_AUTHORIZATION_PARAMETERS: readonly string[] = [
  'response_type',
  'client_id',
  'redirect_uri',
  'state',
  'code_challenge',
  'code_challenge_method',
  'scope',
  'resource',
  'provider',
  'request',
  'request_uri',
  'response_mode',
  'audience',
  'nonce',
  'id_token_hint',
  'acr_values',
  'prompt',
  'max_age',
];

/**
 * Builds the authorization request URL. The query of `authorizationEndpoint` is kept (RFC 6749
 * §3.1); a parameter of the same name is replaced. Throws `InvalidRedirectUriError` when
 * `redirectUri` does not have a shape an OAuth client can register (see `assertRedirectUriShape`),
 * and `InvalidAuthorizationParameterError` for an invalid `maxAge`, a `maxAge` or `nonce` without the
 * `openid` scope, an empty `nonce`, an `extra` entry naming a
 * reserved parameter, or an `authorizationEndpoint` that is not an absolute URL or has a fragment
 * (RFC 6749 §3.1 forbids one).
 */
export function buildAuthorizationUrl(input: BuildAuthorizationUrlInput): string {
  assertRedirectUriShape(input.redirectUri);
  const authentication = authenticationRequestParameters(input);
  let url: URL;
  try {
    url = new URL(input.authorizationEndpoint);
  } catch {
    throw new InvalidAuthorizationParameterError('authorizationEndpoint', 'must be an absolute URL');
  }
  if (url.hash !== '' || input.authorizationEndpoint.includes('#')) {
    throw new InvalidAuthorizationParameterError('authorizationEndpoint', 'must not have a fragment (RFC 6749 §3.1)');
  }
  if (authentication.max_age !== undefined && !(input.scope ?? '').split(/\s+/).includes('openid')) {
    throw new InvalidAuthorizationParameterError('max_age', 'requires the openid scope (auth_time comes in the ID token)');
  }
  if (input.nonce !== undefined) {
    if (input.nonce.length === 0) throw new InvalidAuthorizationParameterError('nonce', 'must not be empty');
    if (!(input.scope ?? '').split(/\s+/).includes('openid')) {
      throw new InvalidAuthorizationParameterError('nonce', 'requires the openid scope (it comes back in the ID token)');
    }
  }
  const resource = input.resource === undefined ? undefined : canonicalResourceIndicator(input.resource);
  if (input.resource !== undefined && resource === undefined) {
    throw new InvalidAuthorizationParameterError('resource', RESOURCE_INDICATOR_REFUSAL);
  }
  const typed: Record<string, string> = {};
  if (resource !== undefined) typed.resource = resource;
  if (input.scope) typed.scope = input.scope;
  if (input.nonce !== undefined) typed.nonce = input.nonce;
  if (input.provider) typed.provider = input.provider;
  Object.assign(typed, authentication);
  if (input.authorizationDetails) typed.authorization_details = JSON.stringify(input.authorizationDetails);
  const params: [string, string][] = [
    ['response_type', 'code'],
    ['client_id', input.clientId],
    ['redirect_uri', input.redirectUri],
    ['state', input.state],
    ['code_challenge', input.codeChallenge],
    ['code_challenge_method', input.codeChallengeMethod],
  ];
  for (const [k, v] of Object.entries(input.extra ?? {})) {
    const name = k.toLowerCase();
    if (RESERVED_AUTHORIZATION_PARAMETERS.includes(name)) {
      throw new InvalidAuthorizationParameterError(k, 'is reserved and cannot be passed in extra');
    }
    if (Object.keys(typed).some((t) => t === name)) continue;
    params.push([k, v]);
  }
  params.push(...Object.entries(typed));
  for (const [k, v] of params) url.searchParams.set(k, v);
  return url.toString();
}
