// SPDX-License-Identifier: MIT

import { timingSafeEqual } from 'node:crypto';

import { CliError, EXIT } from './errors.js';
import { describeError, type HttpDeps, request } from './http.js';
import type { StoredInstallKey } from './install-key.js';
import type { PkcePair } from './pkce.js';

export interface AuthCodeTokenResult {
  readonly access_token: string;
  readonly refresh_token?: string;
  readonly token_type: string;
  readonly expires_in: number;
}

export function buildAuthorizeUrl(opts: {
  /** The issuer's `authorization_endpoint` (RFC 8414 metadata); its own query is kept. */
  readonly authorizationEndpoint: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly pkce: PkcePair;
  readonly scope: string;
  /**
   * Story rakomi-cli-login-identity-first-platform-tenant — the resolved "platform tenant"
   * (env.ts's `platformTenantId`/`--tenant-id`). Rides through UNCHANGED as `tenant_id`, the SAME
   * param the accounts app's `resolve-entry-tenant.ts` already honors ahead of any `client_id`
   * resolution for register/reset-password links — this is not a new mechanism, just a new caller
   * of an existing, already-reviewed one. Omitted entirely when absent (a non-CIMD `--client`
   * login never needs it — its tenant is resolved server-side from the client_id instead).
   */
  readonly tenantId?: string;
}): string {
  const url = new URL(opts.authorizationEndpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', opts.clientId);
  url.searchParams.set('redirect_uri', opts.redirectUri);
  url.searchParams.set('scope', opts.scope);
  url.searchParams.set('state', opts.pkce.state);
  if (opts.scope.split(/\s+/).includes('openid')) url.searchParams.set('nonce', opts.pkce.nonce);
  url.searchParams.set('code_challenge', opts.pkce.codeChallenge);
  url.searchParams.set('code_challenge_method', opts.pkce.codeChallengeMethod);
  if (opts.tenantId) url.searchParams.set('tenant_id', opts.tenantId);
  return url.toString();
}

export async function exchangeAuthorizationCode(
  deps: HttpDeps,
  opts: {
    /** The issuer's `token_endpoint` (RFC 8414 metadata). */
    readonly tokenEndpoint: string;
    readonly clientId: string;
    readonly redirectUri: string;
    readonly code: string;
    readonly codeVerifier: string;
    /**
     * Story rakomi-cli-cimd-per-install-key-binding — an RFC 7523 §2.2 `private_key_jwt`
     * client-assertion, signed with THIS install's own local key, sent ADDITIVELY alongside PKCE
     * (never instead of it — a public CIMD client's PKCE requirement is unaffected). Present ONLY
     * once a PRIOR bind call has confirmed this install's key is the one the server's row trusts
     * (`login.ts`) — never sent speculatively, since a present-but-wrong-key assertion is a hard
     * server-side reject, not a silent fallback.
     */
    readonly clientAssertion?: string;
    /**
     * Story rakomi-cli-dpop-token-binding — the install key, if this install has one (i.e. the CIMD
     * default client_id was used). Sent UNCONDITIONALLY on every token-endpoint call when present —
     * NOT gated on a prior TOFU-bind confirmation (unlike `clientAssertion` above, which answers "who
     * is this client" and would lock out a losing install if sent speculatively). DPoP proof-of-
     * possession answers a DIFFERENT question — "does the caller hold the key this token gets bound
     * to" — and every install's OWN key independently proves possession for whichever token THAT
     * install is issued, regardless of the client_assertion TOFU outcome (see `install-key.ts`'s
     * `resolveDpopKey()` doc). The server ignores the proof and mints an ordinary Bearer token
     * whenever `dpop_mode` is `'off'` for this client_id — strictly additive, never a downgrade risk.
     */
    readonly dpopKey?: StoredInstallKey;
    /**
     * The `nonce` the authorization request sent. An ID token in the response must carry it back
     * (OpenID Connect Core §3.1.3.7 step 11) and name this client; otherwise the sign-in fails and
     * the refresh and access tokens are revoked. The CLI does not use the ID token, so a response
     * without one is accepted.
     */
    readonly nonce?: string;
    /**
     * The issuer's `revocation_endpoint` (RFC 8414 metadata): where the tokens of a sign-in refused
     * for its ID token are ended. None advertised: they are not revoked, the sign-in is still refused.
     */
    readonly revocationEndpoint?: string;
  },
): Promise<AuthCodeTokenResult> {
  const result = await request<AuthCodeTokenResult & { error?: string }>(deps, {
    method: 'POST',
    url: opts.tokenEndpoint,
    noRedirects: true,
    form: {
      grant_type: 'authorization_code',
      code: opts.code,
      redirect_uri: opts.redirectUri,
      client_id: opts.clientId,
      code_verifier: opts.codeVerifier,
      ...(opts.clientAssertion
        ? {
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            client_assertion: opts.clientAssertion,
          }
        : {}),
    },
    dpop: opts.dpopKey ? { key: opts.dpopKey } : undefined,
  });
  if (result.status !== 200) {
    throw new CliError(`Could not complete sign-in: ${describeError(result.body, result.status)}`, EXIT.FAIL);
  }
  const idToken = (result.body as { id_token?: unknown }).id_token;
  if (opts.nonce === undefined) return result.body;
  if (idToken === undefined) {
    return result.body;
  }
  const failure = idTokenFailure(idToken, opts.clientId, opts.nonce);
  if (failure === undefined) return result.body;
  if (opts.revocationEndpoint !== undefined) {
    const body = result.body as { refresh_token?: unknown; access_token?: unknown };
    await revokeQuietly(deps, opts.revocationEndpoint, opts.clientId, body.refresh_token, 'refresh_token');
    await revokeQuietly(deps, opts.revocationEndpoint, opts.clientId, body.access_token, 'access_token');
  }
  throw new CliError(`Could not complete sign-in: the ID token was refused (${failure}).`, EXIT.FAIL);
}

/**
 * OpenID Connect Core §3.1.3.7 on an ID token received directly from the token endpoint over TLS
 * (item 6: TLS server validation stands in for the signature check): `aud` contains this client,
 * `azp` names it when present or when `aud` names several parties, and `nonce` equals the one sent
 * (step 11, constant-time). Returns the failure, or `undefined`.
 */
function idTokenFailure(idToken: unknown, clientId: string, nonce: string): string | undefined {
  if (typeof idToken !== 'string') return 'id_token_malformed';
  let claims: Record<string, unknown>;
  try {
    const payload = idToken.split('.')[1] ?? '';
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    return 'id_token_malformed';
  }
  if (typeof claims !== 'object' || claims === null) return 'id_token_malformed';
  const audiences = typeof claims.aud === 'string' ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : [];
  if (!audiences.includes(clientId)) return 'id_token_aud_mismatch';
  if ((audiences.length > 1 || 'azp' in claims) && claims.azp !== clientId) return 'id_token_azp_mismatch';
  const sent = Buffer.from(nonce, 'utf8');
  const got = Buffer.from(typeof claims.nonce === 'string' ? claims.nonce : '', 'utf8');
  if (got.length !== sent.length || !timingSafeEqual(got, sent)) return 'id_token_nonce_mismatch';
  return undefined;
}

/** Best-effort RFC 7009 revocation of a token of a refused sign-in, with its type hint. */
async function revokeQuietly(
  deps: HttpDeps,
  revocationEndpoint: string,
  clientId: string,
  token: unknown,
  hint: 'refresh_token' | 'access_token',
): Promise<void> {
  if (typeof token !== 'string' || token.length === 0) return;
  try {
    await request(deps, {
      method: 'POST',
      url: revocationEndpoint,
      noRedirects: true,
      form: { token, token_type_hint: hint, client_id: clientId },
    });
  } catch {
  }
}
