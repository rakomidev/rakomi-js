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
} from '@rakomi/sdk-core';

import type { SdkFetchFn } from '../lib/fetch-client.js';

/**
 * Clock tolerance on `exp` / `nbf`, in seconds: the device clock may be off from the issuer's by up to
 * five minutes, the bound the native SDKs accept.
 */
export const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 300;

export type IdTokenVerifier = (idToken: string, userId: string) => Promise<boolean>;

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
      const response = await options.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
      if (response.status === 404) return null;
      if (!response.ok) {
        throw new Error(`discovery fetch failed: HTTP ${response.status}`);
      }
      return response.json();
    },
  });
  let cache: JwksCache | null = null;
  const jwks = (): JwksCache => {
    cache ??= createJwksCache({
      fetchJwks: async () => {
        const uri = await resolver.resolve(options.issuer, discoveryOriginFor(options.issuer, options.baseUrl));
        const response = await options.fetch(uri, { method: 'GET', headers: { Accept: 'application/json' } });
        if (!response.ok) {
          throw new Error(`JWKS fetch failed: HTTP ${response.status}`);
        }
        return (await response.json()) as JwksDocument;
      },
    });
    return cache;
  };

  return async (idToken: string, userId: string): Promise<boolean> => {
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
        if (azp !== options.clientId) return false;
      }
      return typeof payload.sub === 'string' && payload.sub !== '' && payload.sub === userId;
    } catch {
      return false;
    }
  };
}
