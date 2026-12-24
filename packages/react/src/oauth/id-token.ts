/**
 * Verification of the tokens a sign-in returns, against the configured issuer's signing keys.
 *
 * The ID token of a hosted-login sign-in (OpenID Connect Core §3.1.3.7) is kept only as the
 * `id_token_hint` of an RP-initiated logout, and only once verified. The access token (RFC 9068 §4,
 * RFC 7519 §4.1) is verified before any of its claims name the signed-in user or session.
 */

import { jwtVerify } from 'jose';

import { isCanonicalCompactJws } from '@rakomi/sdk-core';
import {
  ALLOWED_SIGNING_ALGORITHMS,
  createIssuerJwksUriResolver,
  createJwksCache,
  discoveryOriginFor,
  type JwksCache,
  type JwksDocument,
  JwksUnavailableError,
} from '@rakomi/sdk-core';

import type { SdkFetchFn } from '../lib/fetch-client.js';

/**
 * Clock tolerance on `exp` / `nbf` of the ID token and the access token, in seconds: the device clock
 * may be off from the issuer's by up to five minutes, the bound the native SDKs accept.
 */
export const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 300;

/**
 * `verified`; `refused` (the token fails a check); `keys_unavailable` (the issuer's discovery document
 * or key set could not be fetched: no answer or a non-2xx one), which refuses nothing.
 */
export type IdTokenVerdict = 'verified' | 'refused' | 'keys_unavailable';

/**
 * The verdict on an access token: `verified` with its payload, `refused` (a check failed), or
 * `keys_unavailable` (the issuer's discovery document or key set could not be fetched), which
 * refuses nothing.
 */
export type AccessTokenVerdict =
  | { verdict: 'verified'; payload: Record<string, unknown> }
  | { verdict: 'refused' }
  | { verdict: 'keys_unavailable' };

export type AccessTokenVerifier = (accessToken: string) => Promise<AccessTokenVerdict>;

/** The `typ` header of a JWT access token (RFC 9068 §2.1). */
export const ACCESS_TOKEN_JWT_TYP = 'at+jwt';

export type IdTokenVerifier = (idToken: string, userId: string) => Promise<IdTokenVerdict>;

/** The discovery document or the key set could not be fetched. */
class KeysUnavailableError extends Error {}

/** `fetch` of a signing-key document: a transport failure is `KeysUnavailableError`. */
async function fetchKeyDocument(fetchFn: SdkFetchFn, url: string): Promise<Response> {
  try {
    return await fetchFn(url, { method: 'GET', headers: { Accept: 'application/json' } });
  } catch {
    throw new KeysUnavailableError('keys_unavailable');
  }
}

/**
 * The issuer's signing keys, fetched through its discovery document's `jwks_uri` and kept in one
 * cache. Pass the same one to every verifier of the issuer.
 */
export function createIssuerKeys(options: { issuer: string; baseUrl: string; fetch: SdkFetchFn }): () => JwksCache {
  const resolver = createIssuerJwksUriResolver({
    fetchDiscoveryDocument: async (url) => {
      const response = await fetchKeyDocument(options.fetch, url);
      if (response.status === 404) return null;
      if (!response.ok) {
        throw new KeysUnavailableError(`discovery fetch failed: HTTP ${response.status}`);
      }
      return response.json();
    },
  });
  let cache: JwksCache | null = null;
  return (): JwksCache => {
    cache ??= createJwksCache({
      fetchJwks: async () => {
        const uri = await resolver.resolve(options.issuer, discoveryOriginFor(options.issuer, options.baseUrl));
        const response = await fetchKeyDocument(options.fetch, uri);
        if (!response.ok) {
          throw new KeysUnavailableError(`JWKS fetch failed: HTTP ${response.status}`);
        }
        return (await response.json()) as JwksDocument;
      },
    });
    return cache;
  };
}

/**
 * A verifier of ID tokens against the configured issuer's signing keys (the `jwks_uri` of its
 * discovery document): signature with an allowed algorithm pinned to the key, `iss` = the issuer, `aud`
 * contains this client, `azp` = this client when present or when there are several audiences,
 * `exp` present and not past (with the tolerance above), `sub` = the signed-in user.
 */
export function createIdTokenVerifier(options: {
  issuer: string;
  baseUrl: string;
  clientId: string;
  fetch: SdkFetchFn;
  /** The issuer's key cache, shared with the other verifiers; its own when absent. */
  keys?: () => JwksCache;
  /** Current time; injected for tests. */
  currentDate?: () => Date;
}): IdTokenVerifier {
  const jwks = options.keys ?? createIssuerKeys(options);

  return async (idToken: string, userId: string): Promise<IdTokenVerdict> => {
    if (!isCanonicalCompactJws(idToken)) return 'refused';
    try {
      const { payload } = await jwks().withKeyRotationRetry((keySet) =>
        jwtVerify(idToken, keySet, {
          issuer: options.issuer,
          audience: options.clientId,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
          requiredClaims: ['exp', 'sub'],
          clockTolerance: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
          ...(options.currentDate ? { currentDate: options.currentDate() } : {}),
        }),
      );
      const azp = payload['azp'];
      if ((Array.isArray(payload.aud) && payload.aud.length > 1) || azp !== undefined) {
        if (azp !== options.clientId) return 'refused';
      }
      return typeof payload.sub === 'string' && payload.sub !== '' && payload.sub === userId ? 'verified' : 'refused';
    } catch (err) {
      return err instanceof KeysUnavailableError || err instanceof JwksUnavailableError ? 'keys_unavailable' : 'refused';
    }
  };
}

/**
 * A verifier of access tokens against the configured issuer's signing keys: signature with an
 * allowed algorithm pinned to the key, `iss` = the issuer, `aud` names the configured audience,
 * `exp` present and not past (with the tolerance above), and the header `typ` is `at+jwt` (RFC 9068 §4), so an ID token or
 * any other JWT of the same issuer is never taken for an access token.
 */
export function createAccessTokenVerifier(options: {
  issuer: string;
  baseUrl: string;
  audience: string;
  fetch: SdkFetchFn;
  /** The issuer's key cache, shared with the other verifiers; its own when absent. */
  keys?: () => JwksCache;
  /** Current time; injected for tests. */
  currentDate?: () => Date;
}): AccessTokenVerifier {
  const jwks = options.keys ?? createIssuerKeys(options);

  return async (accessToken: string): Promise<AccessTokenVerdict> => {
    if (!isCanonicalCompactJws(accessToken)) return { verdict: 'refused' };
    try {
      const { payload } = await jwks().withKeyRotationRetry((keySet) =>
        jwtVerify(accessToken, keySet, {
          issuer: options.issuer,
          audience: options.audience,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
          requiredClaims: ['exp'],
          typ: ACCESS_TOKEN_JWT_TYP,
          clockTolerance: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
          ...(options.currentDate ? { currentDate: options.currentDate() } : {}),
        }),
      );
      return { verdict: 'verified', payload: payload as Record<string, unknown> };
    } catch (err) {
      return err instanceof KeysUnavailableError || err instanceof JwksUnavailableError
        ? { verdict: 'keys_unavailable' }
        : { verdict: 'refused' };
    }
  };
}
