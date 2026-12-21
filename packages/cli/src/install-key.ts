// SPDX-License-Identifier: MIT

import { createPrivateKey, generateKeyPairSync, randomUUID, sign as cryptoSign } from 'node:crypto';

import { CI_FEDERATION_SESSION_CLIENT_ID, isCimdClientId, TENANT_ADMIN_CLIENT_ID } from './env.js';
import { type HttpDeps, request } from './http.js';
import type { KeyStore, StoredSession } from './session.js';

const INSTALL_KEY_NAME = 'install-key';

/** RFC 7523 §3 client-assertion lifetime — comfortably under the server's floor
 * (`CIMD_CLIENT_ASSERTION_MAX_LIFETIME_SEC`, min 30s, default 120s) and the shared
 * `CLIENT_ASSERTION_MAX_LIFETIME_SEC` (120s) both bound against. */
const ASSERTION_LIFETIME_SEC = 60;

export interface StoredInstallKey {
  readonly clientId: string;
  readonly privateKeyPem: string;
  readonly publicJwk: Record<string, unknown>;
  /** `true` IFF a PRIOR `bindInstallKey()` call confirmed THIS key is the one bound on the server's row. */
  readonly confirmedBound: boolean;
}

function isStoredInstallKey(v: unknown): v is StoredInstallKey {
  if (typeof v !== 'object' || v === null) return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.clientId === 'string' &&
    typeof r.privateKeyPem === 'string' &&
    typeof r.publicJwk === 'object' &&
    r.publicJwk !== null &&
    typeof r.confirmedBound === 'boolean'
  );
}

function generateKeyPair(clientId: string): StoredInstallKey {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicJwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  return { clientId, privateKeyPem, publicJwk, confirmedBound: false };
}

/** Read-only: the ALREADY-PERSISTED install keypair for `clientId`, or `undefined` when absent,
 * corrupted, or bound to a DIFFERENT `clientId`. Never generates and never writes — a caller that
 * must not touch disk until some later condition holds (`runLoginCi` — see below) peeks first and
 * defers `persistInstallKey()` until that condition is met. `getOrCreateInstallKey()` is the
 * ordinary generate-and-persist-immediately convenience built on top of this. */
export function peekInstallKey(keys: KeyStore, clientId: string): StoredInstallKey | undefined {
  const raw = keys.get(INSTALL_KEY_NAME);
  if (raw === null) return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (isStoredInstallKey(parsed) && parsed.clientId === clientId) return parsed;
  } catch {
  }
  return undefined;
}

/** Persist `key` under the one install-key `KeyStore` slot. */
export function persistInstallKey(keys: KeyStore, key: StoredInstallKey): void {
  keys.set(INSTALL_KEY_NAME, JSON.stringify(key));
}

/** Read the install keypair for `clientId` from `keys`, generating and persisting a fresh one if
 * absent, corrupted, or bound to a DIFFERENT `clientId` (e.g. `RAKOMI_CLIENT_ID` changed — the old
 * key's confirmation, if any, does not carry over to an unrelated client identity). */
export function getOrCreateInstallKey(keys: KeyStore, clientId: string): StoredInstallKey {
  const existing = peekInstallKey(keys, clientId);
  if (existing) return existing;
  const fresh = generateKeyPair(clientId);
  persistInstallKey(keys, fresh);
  return fresh;
}

function base64url(buf: Buffer): string {
  return buf.toString('base64url');
}

/**
 * RFC 7523 §2.2 `private_key_jwt` client-assertion, signed with the install's OWN local key.
 * `iss === sub === clientId` (the CIMD URL); `aud` is the authorization server's issuer, the sole audience value (draft-ietf-oauth-rfc7523bis §4). Every field
 * mirrors what `client-assertion.ts`'s `verifyClientAssertion` requires server-side — this is a
 * from-scratch compact-JWS builder, not a copy of any server code (the CLI ships zero runtime deps).
 */
export function signClientAssertion(
  key: StoredInstallKey,
  opts: { readonly clientId: string; readonly audience: string; readonly nowSec?: number },
): string {
  const privateKey = createPrivateKey(key.privateKeyPem);
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const header = { alg: 'ES256', typ: 'JWT' };
  const payload = {
    iss: opts.clientId,
    sub: opts.clientId,
    aud: opts.audience,
    jti: randomUUID(),
    iat: now,
    exp: now + ASSERTION_LIFETIME_SEC,
  };
  const h64 = base64url(Buffer.from(JSON.stringify(header)));
  const p64 = base64url(Buffer.from(JSON.stringify(payload)));
  const signingInput = `${h64}.${p64}`;
  const signature = cryptoSign('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${signingInput}.${base64url(signature)}`;
}

export interface BindInstallKeyResult {
  readonly attempted: boolean;
  readonly bound: boolean;
}

/**
 * Best-effort: submit `key.publicJwk` to the server's TOFU bind endpoint and persist the outcome.
 * NEVER throws — a network hiccup, a server that does not yet have this route deployed (rolling
 * upgrade), or any other failure degrades to `{ attempted: false, bound: false }` and the CLI
 * proceeds exactly as it did before this story (PKCE-only `rakomi login`). Idempotent: calling this
 * again after a CONFIRMED bind is a cheap no-op read-through (the server-side TOFU check is itself
 * idempotent), so callers do not need to remember whether they already bound.
 *
 * `opts.dpopBound` — `true` IFF the access token this call is
 * authenticating with was itself minted `token_type:'DPoP'` (the login that just happened sent a DPoP
 * proof and the server bound it). When true, this call MUST also present a DPoP proof from the SAME
 * key — a DPoP-bound token requires proof-of-possession on every authenticated request, resource
 * routes included.
 */
export async function bindInstallKey(
  deps: HttpDeps,
  keys: KeyStore,
  opts: { readonly apiBaseUrl: string; readonly clientId: string; readonly accessToken: string; readonly dpopBound?: boolean },
  key: StoredInstallKey,
): Promise<BindInstallKeyResult> {
  try {
    const result = await request<{ bound: boolean }>(deps, {
      method: 'POST',
      url: `${opts.apiBaseUrl}/v1/oauth-clients/install-key`,
      headers: opts.dpopBound ? undefined : { authorization: `Bearer ${opts.accessToken}` },
      body: { client_id: opts.clientId, jwk: key.publicJwk },
      dpop: opts.dpopBound ? { key, accessToken: opts.accessToken } : undefined,
    });
    if (result.status !== 200) return { attempted: true, bound: false };
    const bound = result.body.bound === true;
    if (bound !== key.confirmedBound) {
      keys.set(INSTALL_KEY_NAME, JSON.stringify({ ...key, confirmedBound: bound }));
    }
    return { attempted: true, bound };
  } catch {
    return { attempted: false, bound: false };
  }
}

/**
 * The install key to use for DPoP proof-of-possession on an AUTHENTICATED call, or `undefined` when
 * this session cannot get one — an ordinary `Bearer` session, or a non-CIMD `--client` (DPoP is
 * only ever active for the CLI's own first-party CIMD identity — `dpop_mode` stays `'off'` for
 * every other materialized client server-side). Reads the SAME `KeyStore` entry
 * `getOrCreateInstallKey()` already generated/loaded at login (keyed by `session.client_id`) —
 * never a fresh key, or the server's `cnf.jkt` binding would not match.
 *
 * **`rakomi login --ci` sessions — Story rakomi-cli-ci-session-per-request-dpop-wiring.** That
 * flow's `client_id` is the sentinel `CI_FEDERATION_SESSION_CLIENT_ID` (not a CIMD URL), so it is
 * checked EXPLICITLY alongside `isCimdClientId`. `runLoginCi()` (`commands/login.ts`) hands
 * `exchangeOidcSubjectToken()` a key it can persist under this SAME `KeyStore` slot once the
 * exchange succeeds, so the token's `cnf.jkt` is bound to the key this function goes on to resolve
 * here, in a later, separate process. This key is durable for the remainder of the CI job's own
 * filesystem (the SAME `--no-keychain` file fallback that already durable-stores the job's access
 * token — `CI=true` selects it automatically, `resolveStores()`), never longer: an ephemeral
 * runner's disk is torn down with the job, so this is not a NEW class of at-rest exposure, it
 * matches the exposure the access token itself already has. Previously this function
 * unconditionally returned `undefined` for a `--ci` session (the key was generated fresh and
 * discarded on every call), so a SECOND authenticated CLI call in the same job always failed —
 * that gap is now resolved.
 */
export function resolveDpopKey(keys: KeyStore, session: StoredSession): StoredInstallKey | undefined {
  if (session.token_type !== 'DPoP') return undefined;
  if (!isCimdClientId(session.client_id) && session.client_id !== CI_FEDERATION_SESSION_CLIENT_ID && session.client_id !== TENANT_ADMIN_CLIENT_ID) {
    return undefined;
  }
  return getOrCreateInstallKey(keys, session.client_id);
}
