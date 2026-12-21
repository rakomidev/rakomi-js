/**
 * Sign-out beyond the browser tab: the server session (RFC 7009 token revocation, or the
 * first-party logout) and the hosted login (OpenID Connect RP-Initiated Logout 1.0). The same
 * contract as the React Native, Swift and Flutter SDKs.
 *
 * Every endpoint comes from the configured issuer's discovery document: its `issuer` must equal the
 * configured one, and the revocation and end-session endpoints it names must be https (plain http
 * only on localhost), or the document is refused whole. No endpoint is ever guessed.
 */

import { type AuthError, boundRequest, discoveryOriginFor, getErrorMessage, issuerDiscoveryUrls } from '@rakomi/sdk-core';

import type { SdkFetchFn } from '../lib/fetch-client.js';

/** What `signOut()` achieved beyond the local session, which ends in every outcome. */
export interface SignOutResult {
  /**
   * The server session. `ended`: the revocation (a hosted-login session) or the first-party logout
   * (any other sign-in) answered with success. `not_confirmed`: the SDK could not confirm the end
   * after its retries (offline, no published revocation endpoint, a 429 or 5xx that did not clear,
   * a refusal) or could not attempt it (a first-party session without an access token in memory);
   * `serverError` says why, and the server session lives until it expires. A session stored without
   * a recorded kind tries both ends and is `ended` when either confirms. `none`: no session.
   */
  serverSession: 'ended' | 'not_confirmed' | 'none';
  serverError?: AuthError;
  /**
   * The hosted login kept by the browser. `redirecting`: the page is navigating to the issuer's
   * logout page; when it returns to `postLogoutRedirectUrl` with the `state` sent, the provider
   * emits a `signed_out` event whose `metadata.browserSession` is `ended` (otherwise `not_ended`).
   * `not_requested`: `endBrowserSession: false`. `not_needed`: the session did not come from the
   * hosted login. `not_ended`: the hosted login may still remember the user; `browserReason` says
   * why (`discovery_unavailable`, `discovery_untrusted`,
   * `end_session_endpoint_missing` or `post_logout_redirect_url_missing`).
   */
  browserSession: 'redirecting' | 'ended' | 'not_requested' | 'not_needed' | 'not_ended';
  browserReason?: string;
}

/** Options of `signOut()`. */
export interface SignOutOptions {
  /** End the hosted login kept by the browser too (navigates to the issuer's logout page). Default true. */
  endBrowserSession?: boolean;
}

/** The endpoints of the issuer's discovery document the SDK calls. */
export interface IssuerMetadata {
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  revocationEndpoint?: string;
  endSessionEndpoint?: string;
}

/**
 * How a session ends on the server, recorded at sign-in: a hosted-login session is issued to the
 * OAuth client and ends by the RFC 7009 revocation of its refresh token; a first-party session
 * (password, magic link, code, passkey, anonymous) only by `POST /v1/auth/logout` with its access
 * token, since the revocation endpoint ends only sessions of the client that presents the token.
 */
export type SessionKind = 'client' | 'first_party';

/** The server side of a sign-out. */
export type ServerSignOutOutcome =
  | { serverSession: 'ended' }
  | { serverSession: 'not_confirmed'; serverError: AuthError }
  | { serverSession: 'none' };

/** Delays between attempts after a transient failure (offline, 429, 5xx): two retries. */
export const SIGN_OUT_BACKOFF_MS: readonly number[] = [500, 2000];

/** Upper bound on a server-supplied `Retry-After` honoured during sign-out. */
const SIGN_OUT_MAX_RETRY_AFTER_MS = 5000;

export class SignOutAttemptError extends Error {
  constructor(readonly authError: AuthError, readonly retryable: boolean) {
    super(getErrorMessage(authError));
  }
}

function isHttpsOrLocalhost(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:') return url.hostname !== '';
    return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

function isTransientStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 408;
}

/** `Retry-After` delta-seconds in ms (an HTTP-date or nothing yields `undefined`). */
function retryAfterMsOf(header: string | null): number | undefined {
  if (header === null) return undefined;
  const value = header.trim();
  if (value.length === 0 || value.length > 9) return undefined;
  for (const ch of value) if (ch < '0' || ch > '9') return undefined;
  return Number(value) * 1000;
}

export interface IssuerMetadataSource {
  /** The issuer's discovery document; throws `SignOutAttemptError`. Read once, then cached. */
  get(): Promise<IssuerMetadata>;
  /**
   * Whether an authorization response must carry `iss` (RFC 9207 §2.4): the document announces
   * `authorization_response_iss_parameter_supported`, or it cannot be read or names another issuer
   * (fail closed). An endpoint that is not https does not change it. Never rejects.
   */
  issParameterRequired(): Promise<boolean>;
}

/** An endpoint of the issuer's discovery document, or why there is none. Never a guessed URL. */
export type IssuerEndpointResult = { ok: true; url: string } | { ok: false; error: AuthError };

/**
 * The `authorization_endpoint` or `token_endpoint` of the issuer's discovery document. A document
 * that cannot be read is `NETWORK_ERROR` (`discovery_unavailable`); one of another issuer or with an
 * insecure endpoint `INVALID_CONFIG` (`discovery_untrusted`); one without the endpoint
 * `INVALID_CONFIG` (`authorization_endpoint_missing`, `token_endpoint_missing`).
 */
export async function issuerEndpoint(
  metadata: IssuerMetadataSource,
  field: 'authorizationEndpoint' | 'tokenEndpoint',
): Promise<IssuerEndpointResult> {
  let doc: IssuerMetadata;
  try {
    doc = await metadata.get();
  } catch (err) {
    return {
      ok: false,
      error: err instanceof SignOutAttemptError ? err.authError : { code: 'NETWORK_ERROR', message: 'discovery_unavailable' },
    };
  }
  const url = doc[field];
  if (url === undefined) {
    const message = field === 'tokenEndpoint' ? 'token_endpoint_missing' : 'authorization_endpoint_missing';
    return { ok: false, error: { code: 'INVALID_CONFIG', message } };
  }
  return { ok: true, url };
}

/**
 * The configured issuer's discovery document, tried in the RFC 8414 then the OpenID Connect form.
 * A transport failure or an error status is an outage (retryable); a document that names another
 * issuer or a non-https endpoint is refused (`discovery_untrusted`, not retried).
 */
export function createIssuerMetadataSource(options: {
  issuer: string;
  baseUrl: string;
  fetch: SdkFetchFn;
}): IssuerMetadataSource {
  let cachedDocument: Record<string, unknown> | null = null;
  let documentOrigin: string | undefined;
  /** The discovery document naming the configured issuer; throws `SignOutAttemptError`. */
  async function document(): Promise<Record<string, unknown>> {
    if (cachedDocument) return cachedDocument;
    const issuer = options.issuer;
    let lastError: unknown = null;
    for (const url of issuerDiscoveryUrls(issuer, discoveryOriginFor(issuer, options.baseUrl))) {
      let response: Response;
      try {
        response = await options.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
      } catch (err) {
        lastError = err;
        continue;
      }
      if (response.status === 404) continue;
      if (!response.ok) {
        lastError = new SignOutAttemptError({ code: 'NETWORK_ERROR', message: 'discovery_unavailable' }, true);
        continue;
      }
      const doc = ((await response.json().catch(() => null)) ?? {}) as Record<string, unknown>;
      if (typeof doc['issuer'] !== 'string' || doc['issuer'] !== issuer) {
        throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'discovery_untrusted' }, false);
      }
      cachedDocument = doc;
      documentOrigin = new URL(url).origin;
      return doc;
    }
    if (lastError instanceof SignOutAttemptError) throw lastError;
    throw new SignOutAttemptError(
      { code: lastError === null ? 'INVALID_CONFIG' : 'NETWORK_ERROR', message: 'discovery_unavailable' },
      lastError !== null,
    );
  }
  return {
    async get(): Promise<IssuerMetadata> {
      const doc = await document();
      const metadata: IssuerMetadata = {};
      for (const [name, field] of [
        ['authorization_endpoint', 'authorizationEndpoint'],
        ['token_endpoint', 'tokenEndpoint'],
        ['revocation_endpoint', 'revocationEndpoint'],
        ['end_session_endpoint', 'endSessionEndpoint'],
      ] as const) {
        const value = doc[name];
        if (value === undefined || value === null || (name === 'revocation_endpoint' && value === '')) continue;
        if (!isHttpsOrLocalhost(value)) {
          throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'discovery_untrusted' }, false);
        }
        if ((field === 'tokenEndpoint' || field === 'revocationEndpoint') && documentOrigin !== undefined && new URL(value).origin !== documentOrigin) {
          throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'discovery_untrusted' }, false);
        }
        metadata[field] = value;
      }
      return metadata;
    },
    async issParameterRequired(): Promise<boolean> {
      try {
        return (await document())['authorization_response_iss_parameter_supported'] === true;
      } catch {
        return true;
      }
    },
  };
}

export interface EndServerSessionInput {
  /** The kind recorded at sign-in (`null`: none recorded). */
  kind: SessionKind | null;
  /** The stored refresh token (a client session: revoked at the issuer's `revocation_endpoint`). */
  refreshToken: string | null;
  /** The access token held in memory (a first-party session: logged out with it). */
  accessToken: string | null;
  /**
   * A client session without a refresh token: revoke the access token instead (RFC 7009,
   * `token_type_hint=access_token`). Set for tokens a refused sign-in will not keep.
   */
  revokeAccessTokenWithoutRefreshToken?: boolean;
  /**
   * A client session's tokens that will not be kept: after the refresh token, the access token is
   * revoked too (RFC 7009, `token_type_hint=access_token`). The outcome is the refresh token's.
   */
  alsoRevokeAccessToken?: boolean;
  /** The stored refresh token could not be read: whether a session is stored is unknown. */
  unreadable?: boolean;
  clientId: string;
  /** `POST` with the access token as Bearer; ends a first-party session. */
  logoutEndpoint: string;
  metadata: IssuerMetadataSource;
  fetch: SdkFetchFn;
  backoffMs?: readonly number[];
  sleep?: (ms: number) => Promise<void>;
}

/**
 * End a session on the server, by its recorded kind: a client session by the revocation of its
 * refresh token (RFC 7009 at the issuer's `revocation_endpoint`, `client_id` in the body), a
 * first-party session by the logout with its access token. A transport failure, a 429 or a 5xx is
 * retried twice (a `Retry-After` up to five seconds is honoured); the outcome says whether the
 * server confirmed the end. A session that cannot be ended is `not_confirmed`, never `none`.
 */
export async function endServerSession(input: EndServerSessionInput): Promise<ServerSignOutOutcome> {
  const backoffMs = input.backoffMs ?? SIGN_OUT_BACKOFF_MS;
  const sleep = input.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  const boundedFetch = async (url: string, init: Parameters<SdkFetchFn>[1]): Promise<Response> => {
    const bound = boundRequest();
    try {
      return await bound.guard(input.fetch(url, { ...init, signal: bound.signal }));
    } finally {
      bound.dispose();
    }
  };

  const revokeOnce = async (token: string, tokenTypeHint: 'refresh_token' | 'access_token'): Promise<Response> => {
    let metadata: IssuerMetadata;
    try {
      metadata = await input.metadata.get();
    } catch (err) {
      if (err instanceof SignOutAttemptError) throw err;
      throw new SignOutAttemptError({ code: 'NETWORK_ERROR', message: 'discovery_unavailable' }, true);
    }
    if (metadata.revocationEndpoint === undefined) {
      throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'revocation_endpoint_missing' }, false);
    }
    return boundedFetch(metadata.revocationEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ token, token_type_hint: tokenTypeHint, client_id: input.clientId }),
    });
  };

  const logoutOnce = (accessToken: string): Promise<Response> =>
    boundedFetch(input.logoutEndpoint, {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
    });

  const withRetry = async (attempt: () => Promise<Response>): Promise<ServerSignOutOutcome> => {
    for (let index = 0; ; index++) {
      let error: AuthError;
      let retryable: boolean;
      let wait: number | undefined;
      try {
        const response = await attempt();
        if (response.status >= 200 && response.status < 300) return { serverSession: 'ended' };
        retryable = isTransientStatus(response.status);
        wait = retryable ? retryAfterMsOf(response.headers.get('retry-after')) : undefined;
        error = retryable
          ? { code: 'NETWORK_ERROR', message: `sign_out_http_${response.status}` }
          : { code: 'PROVIDER_ERROR', message: `sign_out_http_${response.status}` };
      } catch (err) {
        if (err instanceof SignOutAttemptError) {
          error = err.authError;
          retryable = err.retryable;
        } else {
          error = { code: 'NETWORK_ERROR', message: 'sign_out_network_failure' };
          retryable = true;
        }
      }
      const backoff = backoffMs[index];
      if (!retryable || backoff === undefined) return { serverSession: 'not_confirmed', serverError: error };
      await sleep(Math.min(wait ?? backoff, SIGN_OUT_MAX_RETRY_AFTER_MS));
    }
  };

  const { kind, refreshToken, accessToken } = input;
  const notConfirmed = (message: string): ServerSignOutOutcome => ({
    serverSession: 'not_confirmed',
    serverError: { code: 'INVALID_CONFIG', message },
  });
  if (input.unreadable === true && refreshToken === null && (kind === 'client' || accessToken === null)) {
    return { serverSession: 'not_confirmed', serverError: { code: 'PROVIDER_ERROR', message: 'refresh_token_unreadable' } };
  }
  if (refreshToken === null && accessToken === null) return { serverSession: 'none' };
  if (kind === 'client') {
    if (refreshToken === null) {
      if (input.revokeAccessTokenWithoutRefreshToken === true && accessToken !== null) {
        return withRetry(() => revokeOnce(accessToken, 'access_token'));
      }
      return notConfirmed('sign_out_refresh_token_missing');
    }
    const outcome = await withRetry(() => revokeOnce(refreshToken, 'refresh_token'));
    if (input.alsoRevokeAccessToken === true && accessToken !== null) await withRetry(() => revokeOnce(accessToken, 'access_token'));
    return outcome;
  }
  if (kind === 'first_party') {
    if (accessToken === null) return notConfirmed('sign_out_access_token_missing');
    return withRetry(() => logoutOnce(accessToken));
  }
  const revoked = refreshToken === null ? null : await endServerSession({ ...input, kind: 'client' });
  const loggedOut = accessToken === null ? null : await endServerSession({ ...input, kind: 'first_party' });
  if (revoked?.serverSession === 'ended' || loggedOut?.serverSession === 'ended') return { serverSession: 'ended' };
  return loggedOut ?? revoked ?? { serverSession: 'none' };
}

/**
 * `value` without its trailing `=` padding, by a linear scan: the regex `/=+$/` backtracks in
 * polynomial time on a long run of `=` followed by another character (js/polynomial-redos).
 */
function withoutPadding(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 61) end--;
  return value.slice(0, end);
}

/** 32 random bytes, base64url: the `state` of an RP-initiated logout. */
export function generateLogoutState(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return withoutPadding(btoa(binary)).replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * The logout page URL (OpenID Connect RP-Initiated Logout 1.0 §2): `client_id` always, `id_token_hint` only when the
 * session holds an ID token (`null`: a refresh that returned none, a session stored before one was kept).
 */
export function buildEndSessionUrl(
  endSessionEndpoint: string,
  params: { idToken: string | null; clientId: string; postLogoutRedirectUri: string; state: string },
): string {
  const url = new URL(endSessionEndpoint);
  if (params.idToken !== null) url.searchParams.set('id_token_hint', params.idToken);
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('post_logout_redirect_uri', params.postLogoutRedirectUri);
  url.searchParams.set('state', params.state);
  return url.toString();
}
