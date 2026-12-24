import { decodeProtectedHeader, errors as joseErrors, jwtVerify } from 'jose';

import {
  guardAcr,
  guardAmr,
  guardOrgId,
  guardOrgMemberships,
  guardOrgRole,
  guardPermissions,
  guardPublicMetadata,
  guardRoles,
  guardSubscription,
} from './claim-guards.js';
import {
  AUTH_ENVIRONMENT_MISMATCH,
  TOKEN_CLIENT_ID_CONFLICT,
  TOKEN_CLIENT_MISMATCH,
  TOKEN_EXPIRED,
  TOKEN_INVALID_ALGORITHM,
  TOKEN_INVALID_AUDIENCE,
  TOKEN_INVALID_ISSUER,
  TOKEN_INVALID_SIGNATURE,
  TOKEN_INVALID_TYPE,
  TOKEN_MALFORMED,
  TOKEN_MISSING_CLAIMS,
  TOKEN_NOT_YET_VALID,
  TOKEN_REVOKED,
  TOKEN_TENANT_MISMATCH,
} from './errors.js';
import { isCanonicalCompactJws } from './internal/compact-jws.js';
import { isAllowedSigningAlgorithm } from './internal/signing-algorithms.js';
import type { JwksCache } from './jwks-cache.js';
import type {
  DpopVerifyOptions,
  M2MTokenPayload,
  SessionMetadata,
  TokenMetadata,
  TokenPayload,
  TokenPayloadBase,
  UserTokenPayload,
  VerifyResult,
} from './types.js';
import { enforceDpopBinding } from './verify-dpop-binding.js';

const AUDIENCE = 'https://api.rakomi.com';

const REQUIRED_CLAIMS = ['sub', 'tenant_id', 'iss', 'aud', 'exp', 'iat', 'jti'];
const USER_REQUIRED_CLAIMS = ['sid'];
const NON_GUEST_USER_REQUIRED_CLAIMS = ['email'];

function isDevMode(): boolean {
  const g = globalThis as unknown as { process?: { env?: Record<string, string | undefined> } };
  return g.process?.env?.['NODE_ENV'] !== 'production';
}

function describeClaimType(value: unknown): string {
  if (Array.isArray(value)) return 'array';
  if (value === null) return 'null';
  return typeof value;
}

const warnedClaimNames = new Set<string>();
function warnMalformedClaim(claimName: string, expected: string, actualType: string): void {
  if (!isDevMode()) return;
  if (warnedClaimNames.has(claimName)) return;
  warnedClaimNames.add(claimName);
  console.warn(
    `[@rakomi/node] Malformed JWT claim "${claimName}": expected ${expected}, got ${actualType}. Claim omitted.`,
  );
}

function warnIfArrayDropped(claimName: string, raw: unknown, guarded: unknown[] | undefined, expected: string): void {
  if (raw === undefined || raw === null) return;
  if (!Array.isArray(raw)) {
    warnMalformedClaim(claimName, expected, describeClaimType(raw));
    return;
  }
  if ((guarded ?? []).length !== raw.length) {
    warnMalformedClaim(claimName, expected, 'array with one or more malformed entries');
  }
}

function warnIfScalarDropped(claimName: string, raw: unknown, guarded: unknown, expected: string): void {
  if (raw === undefined || raw === null) return;
  if (guarded === undefined) {
    warnMalformedClaim(claimName, expected, describeClaimType(raw));
  }
}

/**
 * Options for the shared verification core. Module-internal — consumed by
 * `verifyToken()` (frozen platform constants) and by the standalone
 * resource-server verify path (caller-supplied expected values + pins).
 * All jose calls stay inside this module: one migration point if jose majors.
 */
export interface VerifyTokenCoreOptions {
  issuer: string;
  audience: string;
  clockTolerance: number;
  sdkEnvironment?: 'live' | 'test';
  /**
   * When true, the JWT header `typ` must identify an OAuth access token
   * (`at+jwt` / `application/at+jwt`, RFC 9068 §2.1/§4, case-insensitive).
   * Blocks cross-JWT confusion: an id_token (`typ: JWT`) presented as a
   * bearer access token is rejected before any claim is trusted.
   */
  requireAccessTokenTyp?: boolean;
  /** Reject unless the token's `tenant_id` claim equals this value (absent claim ⇒ reject). */
  requiredTenantId?: string;
  /** Reject unless the token's client id (`client_id`, else `azp`) equals this value (no client id ⇒ reject). */
  requiredClientId?: string;
  /**
   * Request context for a DPoP-bound token (`cnf.jkt`). A token carrying `cnf` is rejected with
   * `token/invalid_dpop_proof` unless this is present and its proof verifies (RFC 9449 §7.1).
   */
  dpop?: DpopVerifyOptions;
}

/**
 * Verify a Rakomi access token against `audience` (default: the platform audience) and the configured `issuer` (matched
 * exactly; there is no default). Only a JWT typed as an access token (`typ` `at+jwt` or
 * `application/at+jwt`, RFC 9068 §4) is accepted: an ID token, logout token or SET signed by the same
 * issuer is rejected with `token/invalid_type` before any claim is read. A DPoP-bound token (`cnf.jkt`)
 * additionally needs `dpop` — the request's proof, method and URL — or it is rejected with
 * `token/invalid_dpop_proof`.
 */
export async function verifyToken<T extends TokenPayload = TokenPayload>(
  token: string,
  jwksCache: JwksCache,
  clockTolerance: number,
  issuer: string,
  sdkEnvironment?: 'live' | 'test',
  dpop?: DpopVerifyOptions,
  audience: string = AUDIENCE,
): Promise<VerifyResult<T>> {
  return verifyTokenWithOptions<T>(token, jwksCache, {
    issuer,
    audience,
    clockTolerance,
    sdkEnvironment,
    requireAccessTokenTyp: true,
    dpop,
  });
}

/**
 * Shared verification core. Not exported from the package root — the public
 * entry points are `verifyToken()` (via `RakomiClient`) and
 * `verifyRakomiToken()` (standalone resource-server helper).
 */
export async function verifyTokenWithOptions<T extends TokenPayload = TokenPayload>(
  token: string,
  jwksCache: JwksCache,
  options: VerifyTokenCoreOptions,
): Promise<VerifyResult<T>> {
  const { issuer, audience, clockTolerance, sdkEnvironment } = options;

  let kid: string | undefined;
  let headerAlg: string | undefined;
  try {
    if (!isCanonicalCompactJws(token)) return { ok: false, error: TOKEN_MALFORMED() };
    const header = decodeProtectedHeader(token);
    if (!isAllowedSigningAlgorithm(header.alg)) {
      return { ok: false, error: TOKEN_INVALID_ALGORITHM() };
    }
    headerAlg = header.alg;
    if (options.requireAccessTokenTyp) {
      const typ = typeof header.typ === 'string' ? header.typ.toLowerCase() : '';
      if (typ !== 'at+jwt' && typ !== 'application/at+jwt') {
        return { ok: false, error: TOKEN_INVALID_TYPE() };
      }
    }
    kid = header.kid;
  } catch {
    return { ok: false, error: TOKEN_MALFORMED() };
  }

  if (!kid) {
    return { ok: false, error: TOKEN_MALFORMED() };
  }

  const keyResult = await jwksCache.getKey(kid);
  if (!keyResult.ok) {
    return keyResult;
  }
  if (headerAlg !== keyResult.data.alg) {
    return { ok: false, error: TOKEN_INVALID_ALGORITHM() };
  }

  try {
    const { payload } = await jwtVerify(token, keyResult.data.key, {
      algorithms: [keyResult.data.alg],
      issuer,
      audience,
      clockTolerance,
      maxTokenAge: '3660s',
    });

    if (Array.isArray(payload.aud)) {
      return { ok: false, error: TOKEN_INVALID_AUDIENCE() };
    }

    const clientIdResult = resolveTokenClientId(payload.client_id, payload.azp);
    if (!clientIdResult.ok) {
      return clientIdResult;
    }
    const tokenClientId = clientIdResult.data;

    if (options.requiredTenantId !== undefined && payload.tenant_id !== options.requiredTenantId) {
      return { ok: false, error: TOKEN_TENANT_MISMATCH() };
    }
    if (options.requiredClientId !== undefined && tokenClientId !== options.requiredClientId) {
      return { ok: false, error: TOKEN_CLIENT_MISMATCH() };
    }

    for (const claim of REQUIRED_CLAIMS) {
      if (payload[claim] === undefined || payload[claim] === null) {
        return { ok: false, error: TOKEN_MISSING_CLAIMS() };
      }
    }

    const isM2MToken = payload.m2m === true;
    if (isM2MToken && tokenClientId === undefined) {
      return { ok: false, error: TOKEN_MISSING_CLAIMS() };
    }
    if (!isM2MToken) {
      const userRequired =
        payload.is_anonymous === true ? USER_REQUIRED_CLAIMS : [...USER_REQUIRED_CLAIMS, ...NON_GUEST_USER_REQUIRED_CLAIMS];
      for (const claim of userRequired) {
        if (payload[claim] === undefined || payload[claim] === null) {
          return { ok: false, error: TOKEN_MISSING_CLAIMS() };
        }
      }
      if (payload.is_anonymous !== true && (typeof payload.email !== 'string' || payload.email === '')) {
        return { ok: false, error: TOKEN_MISSING_CLAIMS() };
      }
    }

    const epoch = jwksCache.getRevocationEpoch();
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (epoch && epoch > 0 && epoch <= nowSeconds) {
      if (payload.iat === undefined || payload.iat < epoch) {
        return { ok: false, error: TOKEN_REVOKED() };
      }
    }

    const tokenEnv = payload.rkm_env;
    if (typeof tokenEnv !== 'string' || tokenEnv.length === 0) {
      return { ok: false, error: AUTH_ENVIRONMENT_MISMATCH() };
    }
    if (sdkEnvironment && (sdkEnvironment === 'live') !== (tokenEnv === 'live')) {
      return { ok: false, error: AUTH_ENVIRONMENT_MISMATCH() };
    }

    const dpopError = await enforceDpopBinding(token, payload, options.dpop);
    if (dpopError) {
      return { ok: false, error: dpopError };
    }

    const guardedRoles = guardRoles(payload.roles);
    warnIfArrayDropped('roles', payload.roles, guardedRoles, 'array of strings');
    const guardedPermissions = guardPermissions(payload.permissions);
    warnIfArrayDropped('permissions', payload.permissions, guardedPermissions, 'array of strings');
    const guardedAmr = guardAmr(payload.amr);
    warnIfArrayDropped('amr', payload.amr, guardedAmr, 'array of strings');
    const guardedAcr = payload.acr ? guardAcr(payload.acr) : undefined;
    warnIfScalarDropped('acr', payload.acr, guardAcr(payload.acr), 'string');
    const guardedPublicMetadata = payload.public_metadata ? guardPublicMetadata(payload.public_metadata) : undefined;
    warnIfScalarDropped('publicMetadata', payload.public_metadata, guardPublicMetadata(payload.public_metadata), 'plain object');
    const guardedSubscription = payload.subscription ? guardSubscription(payload.subscription) : undefined;
    warnIfScalarDropped(
      'subscription',
      payload.subscription,
      guardSubscription(payload.subscription),
      'object with plan_id/plan_name/status/current_period_end',
    );
    const guardedOrgId = guardOrgId(payload.org_id);
    warnIfScalarDropped('org_id', payload.org_id, guardedOrgId, 'string or null');
    const guardedOrgRole = guardOrgRole(payload.org_role);
    warnIfScalarDropped('org_role', payload.org_role, guardedOrgRole, 'string or null');
    const guardedOrgMemberships = guardOrgMemberships(payload.org_memberships);
    warnIfArrayDropped(
      'org_memberships',
      payload.org_memberships,
      guardedOrgMemberships,
      'array of org membership objects',
    );

    const scopes = typeof payload.scope === 'string' ? payload.scope.split(' ').filter(Boolean) : [];
    const base: TokenPayloadBase = {
      tenantId: payload.tenant_id as string,
      iss: payload.iss as string,
      aud: (Array.isArray(payload.aud) ? payload.aud[0] : payload.aud) as string,
      exp: payload.exp as number,
      iat: payload.iat as number,
      jti: payload.jti as string,
      ...(guardedAmr !== undefined ? { amr: guardedAmr } : {}),
      ...(guardedAcr !== undefined ? { acr: guardedAcr } : {}),
      ...(payload.auth_time != null ? { authTime: payload.auth_time as number } : {}),
      roles: guardedRoles ?? [],
      permissions: guardedPermissions ?? [],
      environment: tokenEnv,
      ...(scopes.length > 0 ? { scopes } : {}),
    };

    if (isM2MToken) {
      const m2m: M2MTokenPayload = { ...base, isM2M: true, clientId: tokenClientId as string };
      return { ok: true, data: m2m as T };
    }

    const mapped: UserTokenPayload = {
      ...base,
      userId: payload.sub as string,
      ...(tokenClientId !== undefined ? { clientId: tokenClientId } : {}),
      ...(payload.email ? { email: payload.email as string } : {}),
      ...(payload.sid ? { sessionId: payload.sid as string } : {}),
      ...(payload.mfa_verified === true ? {
        mfaVerified: true,
        mfaVerifiedAt: payload.mfa_verified_at as string | undefined,
      } : {}),
      ...(guardedPublicMetadata !== undefined ? { publicMetadata: guardedPublicMetadata } : {}),
      ...(payload.is_anonymous === true ? { isAnonymous: true } : {}),
      ...(typeof payload.is_minor === 'boolean' ? { isMinor: payload.is_minor } : {}),
      ...(guardedSubscription !== undefined ? { subscription: guardedSubscription } : {}),
      ...(guardedOrgId !== undefined ? { org_id: guardedOrgId } : {}),
      ...(guardedOrgRole !== undefined ? { org_role: guardedOrgRole } : {}),
      ...(guardedOrgMemberships !== undefined ? { org_memberships: guardedOrgMemberships } : {}),
    };

    const actClaim = payload.act as { sub?: unknown } | undefined | null;
    if (actClaim && typeof actClaim === 'object' && typeof actClaim.sub === 'string') {
      mapped.isAgentToken = true;
      mapped.agent = { clientId: actClaim.sub, scopes };
    }

    const nowSecondsForMeta = Math.floor(Date.now() / 1000);
    const expiresIn = Math.max(0, (payload.exp as number) - nowSecondsForMeta);

    const tokenMeta: TokenMetadata = { expiresIn };

    const session: SessionMetadata = {
      expiresAt: new Date((payload.exp as number) * 1000).toISOString(),
      isExpiringSoon: false,
    };

    if (typeof payload.session_max_lifetime_exp === 'number') {
      session.maxLifetimeExpiresAt = new Date(payload.session_max_lifetime_exp * 1000).toISOString();
    }

    const maxLifeRemaining = typeof payload.session_max_lifetime_exp === 'number'
      ? Math.max(0, payload.session_max_lifetime_exp - nowSecondsForMeta)
      : Infinity;
    session.isExpiringSoon = Math.min(tokenMeta.expiresIn, maxLifeRemaining) < 300;

    mapped.session = session;
    mapped.token = tokenMeta;

    return { ok: true, data: mapped as T };
  } catch (err) {
    return { ok: false, error: mapJoseError(err) };
  }
}

/**
 * The token's client id: `client_id`, else `azp`. Each claim is either absent or a non-empty
 * string; when both are there they must be equal.
 */
function resolveTokenClientId(clientId: unknown, azp: unknown): VerifyResult<string | undefined> {
  const isUsable = (value: unknown): value is string => typeof value === 'string' && value !== '';
  if ((clientId !== undefined && !isUsable(clientId)) || (azp !== undefined && !isUsable(azp))) {
    return { ok: false, error: TOKEN_MISSING_CLAIMS() };
  }
  if (clientId !== undefined && azp !== undefined && clientId !== azp) {
    return { ok: false, error: TOKEN_CLIENT_ID_CONFLICT() };
  }
  return { ok: true, data: clientId ?? azp };
}

function mapJoseError(err: unknown) {
  if (err instanceof joseErrors.JWTExpired) {
    return TOKEN_EXPIRED();
  }
  if (err instanceof joseErrors.JWSSignatureVerificationFailed) {
    return TOKEN_INVALID_SIGNATURE();
  }
  if (err instanceof joseErrors.JWTClaimValidationFailed) {
    if (err.claim === 'iss') {
      return TOKEN_INVALID_ISSUER();
    }
    if (err.claim === 'aud') {
      return TOKEN_INVALID_AUDIENCE();
    }
    if (err.claim === 'nbf') {
      return TOKEN_NOT_YET_VALID();
    }
    if (err.claim === 'iat' && err.reason === 'check_failed') {
      return TOKEN_NOT_YET_VALID();
    }
    return TOKEN_MISSING_CLAIMS();
  }
  if (err instanceof joseErrors.JOSEError) {
    return TOKEN_MALFORMED();
  }
  return TOKEN_MALFORMED();
}
