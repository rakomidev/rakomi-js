/**
 * Verification of the ID token a hosted-login sign-in returns (OpenID Connect Core §3.1.3.7). The
 * SDK keeps it only as the `id_token_hint` of an RP-initiated logout, and only once verified.
 */

import { jwtVerify } from 'jose';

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
 * Clock tolerance on `exp` / `nbf`, in seconds: the device clock may be off from the issuer's by up to
 * five minutes, the bound the native SDKs accept.
 */
export const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 300;

/**
 * `verified`; `refused` (the token fails a check); `keys_unavailable` (the issuer's discovery document
 * or key set could not be fetched: no answer or a non-2xx one), which refuses nothing.
 */
export type IdTokenVerdict = 'verified' | 'refused' | 'keys_unavailable';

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
 * A verifier against the configured issuer's signing keys (the `jwks_uri` of its discovery
 * document): signature with an allowed algorithm pinned to the key, `iss` = the issuer, `aud`
 * contains this client, `azp` = this client when present or when there are several audiences,
 * `exp` present and not past (with the tolerance above), `sub` = the signed-in user.
 */
export function createIdTokenVerifier(options: {
  issuer: string;
  baseUrl: string;
  clientId: string;
  fetch: SdkFetchFn;
  /** Current time; injected for tests. */
  currentDate?: () => Date;
}): IdTokenVerifier {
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
  const jwks = (): JwksCache => {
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

  return async (idToken: string, userId: string): Promise<IdTokenVerdict> => {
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
