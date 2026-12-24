// SPDX-License-Identifier: MIT
// Copyright (c) CRE8EVE Sp. z o.o.

import { timingSafeEqual } from 'node:crypto';

import { decodeProtectedHeader, errors as joseErrors, jwtVerify } from 'jose';

import {
  CONFIG_INVALID_OPTION,
  CONFIG_MISSING_ISSUER,
  ID_TOKEN_AUTH_TIME_REFUSED,
  ID_TOKEN_AZP_MISMATCH,
  ID_TOKEN_NONCE_MISMATCH,
  OAUTH_INVALID_REQUEST,
  TOKEN_EXPIRED,
  TOKEN_INVALID_ALGORITHM,
  TOKEN_INVALID_AUDIENCE,
  TOKEN_INVALID_ISSUER,
  TOKEN_INVALID_SIGNATURE,
  TOKEN_MALFORMED,
  TOKEN_MISSING_CLAIMS,
  TOKEN_NOT_YET_VALID,
} from './errors.js';
import { authTimeMaxAgeFailure, isEpochSeconds } from './internal/auth-time.js';
import { isCanonicalCompactJws } from './internal/compact-jws.js';
import { isAllowedSigningAlgorithm } from './internal/signing-algorithms.js';
import { JwksCache } from './jwks-cache.js';
import type { IdTokenPayload, SdkError, VerifyIdTokenOptions, VerifyResult } from './types.js';

const DEFAULT_CLOCK_TOLERANCE = 30;
const MAX_CLOCK_TOLERANCE = 120;

const ID_TOKEN_TYP = 'jwt';

const MAX_JWKS_MEMO_ENTRIES = 8;
const jwksMemo = new Map<string, JwksCache>();

function getMemoizedJwksCache(jwksUrl: string | undefined, issuer: string): JwksCache {
  const memoKey = jwksUrl !== undefined ? `url:${jwksUrl}` : `issuer:${issuer}`;
  const existing = jwksMemo.get(memoKey);
  if (existing) {
    jwksMemo.delete(memoKey);
    jwksMemo.set(memoKey, existing);
    return existing;
  }
  const created = jwksUrl !== undefined ? JwksCache.fromJwksUrl(jwksUrl) : JwksCache.forIssuer(issuer);
  if (jwksMemo.size >= MAX_JWKS_MEMO_ENTRIES) {
    const oldest = jwksMemo.keys().next().value;
    if (oldest !== undefined) jwksMemo.delete(oldest);
  }
  jwksMemo.set(memoKey, created);
  return created;
}

export function __resetIdTokenJwksMemoForTesting(): void {
  jwksMemo.clear();
}

function isHttpsUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

/** Constant-time equality of two strings (a length difference returns early; lengths are not secret). */
function nonceEquals(claim: unknown, expected: string): boolean {
  if (typeof claim !== 'string') return false;
  const a = Buffer.from(claim, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Verify the ID token of an authorization code flow (OpenID Connect Core §3.1.3.7). NEVER throws —
 * every failure is a `{ ok: false, error }` result, and the sign-in must then be refused.
 *
 * Checks the signature with the issuer's keys (RS256, PS256 or ES256, bound to the key; `none` and
 * HMAC are refused), `typ` `JWT`, `iss` (exact), `aud` (your `clientId`, exactly), `azp` (when present
 * or when `aud` names more than one party), `exp` and `iat`, the `nonce` claim against the nonce your
 * authorization request sent (step 11; compared in constant time, a missing claim is a mismatch), and,
 * with `maxAge`, `auth_time` within it, counted from `authorizationRequestedAt` (a 60 s tolerance both ways; `maxAge` 0
 * requires a sign-in made after your authorization request started, so a user who takes minutes to sign in still passes).
 * `maxAge` requires `authorizationRequestedAt`.
 */
export async function verifyIdToken(
  idToken: string,
  options: VerifyIdTokenOptions,
): Promise<VerifyResult<IdTokenPayload>> {
  try {
    const { issuer, jwksUrl, clientId, nonce, maxAge, authorizationRequestedAt } = options ?? ({} as VerifyIdTokenOptions);
    if (issuer === undefined || issuer === null) return { ok: false, error: CONFIG_MISSING_ISSUER() };
    if (!isHttpsUrl(issuer)) return { ok: false, error: TOKEN_INVALID_ISSUER() };
    if (jwksUrl !== undefined && !isHttpsUrl(jwksUrl)) return { ok: false, error: TOKEN_MALFORMED() };
    if (typeof clientId !== 'string' || clientId.trim() === '') {
      return { ok: false, error: CONFIG_INVALID_OPTION('clientId') };
    }
    if (typeof nonce !== 'string' || nonce.length === 0) {
      return { ok: false, error: CONFIG_INVALID_OPTION('nonce') };
    }
    if (maxAge !== undefined && (!Number.isSafeInteger(maxAge) || maxAge < 0)) {
      return { ok: false, error: OAUTH_INVALID_REQUEST('maxAge must be a non-negative integer number of seconds') };
    }
    if (maxAge !== undefined && !isEpochSeconds(authorizationRequestedAt)) {
      return {
        ok: false,
        error: OAUTH_INVALID_REQUEST('authorizationRequestedAt (epoch seconds) is required with maxAge'),
      };
    }

    const rawTolerance =
      typeof options.clockTolerance === 'number' && Number.isFinite(options.clockTolerance)
        ? options.clockTolerance
        : DEFAULT_CLOCK_TOLERANCE;
    const clockTolerance = Math.min(Math.max(0, rawTolerance), MAX_CLOCK_TOLERANCE);

    let kid: string | undefined;
    let headerAlg: string | undefined;
    try {
      if (!isCanonicalCompactJws(idToken)) return { ok: false, error: TOKEN_MALFORMED() };
      const header = decodeProtectedHeader(idToken);
      if (!isAllowedSigningAlgorithm(header.alg)) return { ok: false, error: TOKEN_INVALID_ALGORITHM() };
      headerAlg = header.alg;
      const typ = typeof header.typ === 'string' ? header.typ.toLowerCase() : '';
      if (typ !== ID_TOKEN_TYP) return { ok: false, error: TOKEN_MALFORMED() };
      kid = header.kid;
    } catch {
      return { ok: false, error: TOKEN_MALFORMED() };
    }
    if (!kid) return { ok: false, error: TOKEN_MALFORMED() };

    const keyResult = await getMemoizedJwksCache(jwksUrl, issuer).getKey(kid);
    if (!keyResult.ok) return keyResult;
    if (headerAlg !== keyResult.data.alg) return { ok: false, error: TOKEN_INVALID_ALGORITHM() };

    const { payload } = await jwtVerify(idToken, keyResult.data.key, {
      algorithms: [keyResult.data.alg],
      issuer,
      audience: clientId,
      clockTolerance,
      requiredClaims: ['sub', 'exp', 'iat'],
    });

    if ((Array.isArray(payload.aud) && payload.aud.length > 1) || payload.azp !== undefined) {
      if (payload.azp !== clientId) return { ok: false, error: ID_TOKEN_AZP_MISMATCH() };
    }
    if (typeof payload.sub !== 'string' || payload.sub.length === 0) return { ok: false, error: TOKEN_MISSING_CLAIMS() };

    if (!nonceEquals(payload.nonce, nonce)) return { ok: false, error: ID_TOKEN_NONCE_MISMATCH() };

    if (maxAge !== undefined) {
      const failure = authTimeMaxAgeFailure(
        payload.auth_time,
        maxAge,
        authorizationRequestedAt as number,
        Math.floor(Date.now() / 1000),
      );
      if (failure !== undefined) return { ok: false, error: ID_TOKEN_AUTH_TIME_REFUSED(failure) };
    }

    return { ok: true, data: { ...payload, aud: clientId } as IdTokenPayload };
  } catch (err) {
    return { ok: false, error: mapIdTokenJoseError(err) };
  }
}

function mapIdTokenJoseError(err: unknown): SdkError {
  if (err instanceof joseErrors.JWTExpired) return TOKEN_EXPIRED();
  if (err instanceof joseErrors.JWSSignatureVerificationFailed) return TOKEN_INVALID_SIGNATURE();
  if (err instanceof joseErrors.JWTClaimValidationFailed) {
    if (err.claim === 'iss') return TOKEN_INVALID_ISSUER();
    if (err.claim === 'aud') return TOKEN_INVALID_AUDIENCE();
    if (err.claim === 'nbf' || err.claim === 'iat') return TOKEN_NOT_YET_VALID();
    return TOKEN_MISSING_CLAIMS();
  }
  return TOKEN_MALFORMED();
}
