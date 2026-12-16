
import type { HttpClient, HttpClientInit } from '@rakomi/sdk-core';
import { base64url, type CryptoProvider, type TokenPresenter } from '@rakomi/sdk-core';

import type { DpopSession, IssuanceHandle } from './dpop-session.js';

/** First-party routes that issue tokens and accept a `DPoP` header. */
const SIGN_IN_PATHS: ReadonlySet<string> = new Set([
  '/v1/auth/login',
  '/v1/auth/anonymous',
  '/v1/auth/mfa/verify-login',
  '/v1/auth/email-otp/verify',
  '/v1/auth/sms-otp/verify',
  '/v1/auth/magic-link/verify',
  '/v1/passkeys/assert-finish',
]);

function pathOf(url: string): string | undefined {
  try {
    return new URL(url, 'http://relative.invalid').pathname.replace(/\/+$/, '');
  } catch {
    return undefined;
  }
}

function hasDpopHeader(init: HttpClientInit | undefined): boolean {
  return Object.keys(init?.headers ?? {}).some((name) => name.toLowerCase() === 'dpop');
}

/** `issuance` is the handle of the one sign-in this client serves (see `DpopSession.beginIssuance`). */
export function withSignInProofs(http: HttpClient, session: DpopSession, issuance: IssuanceHandle): HttpClient {
  return {
    async fetch(url, init) {
      const path = pathOf(url);
      if (init?.method !== 'POST' || path === undefined || !SIGN_IN_PATHS.has(path) || hasDpopHeader(init)) {
        return http.fetch(url, init);
      }
      session.noteProofFailure(issuance, false);
      let proof: string | undefined;
      try {
        proof = await session.resolveProof('POST', url);
      } catch {
        proof = undefined;
      }
      if (!proof) {
        session.noteProofFailure(issuance, true);
        throw new Error('dpop_prover_unavailable');
      }
      const response = await http.fetch(url, { ...init, headers: { ...init.headers, DPoP: proof } });
      if (response.ok) {
        let tokenType: string | undefined;
        let accessToken: string | undefined;
        try {
          const body = (await response.clone().json()) as { access_token?: unknown; token_type?: unknown } | null;
          accessToken = typeof body?.access_token === 'string' ? body.access_token : undefined;
          tokenType = typeof body?.token_type === 'string' ? body.token_type : undefined;
        } catch {
        }
        if (accessToken !== undefined) {
          await session.observeIssuance(issuance, accessToken, tokenType, true);
        }
      }
      return response;
    },
  };
}

export function withDpopNonceRetry(http: HttpClient, session: DpopSession): HttpClient {
  return {
    async fetch(url, init) {
      const response = await http.fetch(url, init);
      if (response.status !== 400 || !hasDpopHeader(init)) return response;
      const nonce = response.headers.get('DPoP-Nonce');
      if (nonce === null || nonce === '') return response;
      let error: unknown;
      try {
        error = ((await response.clone().json()) as { error?: unknown } | null)?.error;
      } catch {
        return response;
      }
      if (error !== 'use_dpop_nonce') return response;
      const proof = await session.resolveProof(init?.method ?? 'POST', url, { nonce });
      if (!proof) {
        throw new Error('DPoP prover returned an empty proof on nonce retry');
      }
      const headers = Object.fromEntries(Object.entries(init?.headers ?? {}).filter(([name]) => name.toLowerCase() !== 'dpop'));
      return http.fetch(url, { ...init, headers: { ...headers, DPoP: proof } });
    },
  };
}

/**
 * Presents the access token of a sign-in the SDK then refuses to keep (so it was never stored and
 * `getToken` cannot serve it) on its logout: a session whose last sign-in answer was DPoP-bound gets
 * `Authorization: DPoP` and a proof for that request with the token's `ath` (RFC 9449 section 4.2);
 * any other gets `Bearer`. A bound token whose proof cannot be built rejects: it is never sent as Bearer.
 */
export function presentIssuedToken(session: DpopSession | undefined, crypto: Pick<CryptoProvider, 'digestSha256'>): TokenPresenter {
  return async (accessToken, method, url): Promise<Record<string, string>> => {
    if (session?.issuedBound(accessToken) !== true) return { Authorization: `Bearer ${accessToken}` };
    const ath = base64url(await crypto.digestSha256(new TextEncoder().encode(accessToken)));
    const proof = await session.resolveProof(method, url, { ath });
    if (!proof) {
      throw new Error('dpop_prover_unavailable');
    }
    return { Authorization: `DPoP ${accessToken}`, DPoP: proof };
  };
}
