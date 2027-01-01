import { createHash, randomBytes } from 'node:crypto';

import { decodeJwt } from 'jose';

import type { DpopSession } from './dpop-session.js';
import {
  AUTH_DPOP_PROVER_UNAVAILABLE,
  AUTH_DPOP_ROTATION_DID_NOT_TAKE,
  AUTH_DPOP_ROTATION_NOOP,
  AUTH_INVALID_DPOP_PROOF,
  AUTH_INVALID_REFRESH_TOKEN,
  AUTH_REFRESH_OUTCOME_UNKNOWN,
  AUTH_REFRESH_SUPERSEDED_BY_ROTATION,
  CONFIG_MISSING_ISSUER,
  ID_TOKEN_MISSING,
  isTransientHttpStatus,
  OAUTH_INVALID_CLIENT,
  OAUTH_INVALID_GRANT,
  OAUTH_INVALID_REQUEST,
  OAUTH_MISSING_CLIENT_ID,
  OAUTH_MISSING_CLIENT_SECRET,
  OAUTH_NETWORK_ERROR,
  OAUTH_TEMPORARILY_UNAVAILABLE,
  OAUTH_UNSUPPORTED_GRANT_TYPE,
  OAUTH_UNSUPPORTED_TOKEN_TYPE,
  parseRetryAfterSeconds,
  RakomiError,
} from './errors.js';
import { isEpochSeconds } from './internal/auth-time.js';
import { AwaitedRequest, type RequestCallers } from './internal/awaited-request.js';
import { discoveryOriginFor } from './internal/issuer.js';
import { type DiscoveryRequestOptions, resolveIssuerEndpoint } from './internal/issuer-endpoints.js';
import { redirectUriShapeError } from './internal/redirect-uri.js';
import { isRefreshRetryOnceStatus, isRequestNeverSent, refreshWithOneImmediateRetry } from './internal/refresh-retry-once.js';
import {
  ISSUER_REQUEST_TIMEOUT_MS,
  REFRESH_REQUEST_TIMEOUT_MS,
  requestSignal,
  requestTimeoutMs,
} from './internal/request-timeout.js';
import { appendResources, resourceValues } from './internal/resource-indicator.js';
import type {
  AgentTokenRefreshOptions,
  AgentTokenRefreshResult,
  AuthorizeUrlOptions,
  ClientCredentialsOptions,
  EndSessionUrlOptions,
  OAuthExchangeOptions,
  OAuthRefreshOptions,
  OAuthRevokeOptions,
  OAuthRotateOptions,
  OAuthTokenResponse,
  PkceChallenge,
  RotationTokenResponse,
  SdkError,
  TokenEndpointRequestOptions,
  VerifyIdTokenOptions,
  VerifyResult,
} from './types.js';
import { verifyIdToken } from './verify-id-token.js';

const DEFAULT_BASE_URL = 'https://api.rakomi.com';
const DEFAULT_SCOPE = 'openid profile email';

/**
 * The ONE serialization choke point every refresh_token-consuming operation
 * (ordinary {@link refreshToken} AND key {@link rotateRefreshKey}) passes through,
 * keyed by the refresh_token VALUE, the client, its issuer and environment ({@link refreshTokenGateKey}).
 *
 * The server one-time-uses + rotates the refresh token on EVERY successful
 * `grant_type=refresh_token`, so two operations that both carry the same token
 * value can NEVER both spend it — neither concurrently NOR sequentially —
 * without tripping server refresh-reuse detection, which nuclear-revokes the
 * whole session. A single map is therefore the correct primitive
 * for BOTH operation kinds, not two independent latches.
 *
 * - **Same-kind** concurrency on one token COALESCES onto the single in-flight
 *   spend (preserves the refresh single-flight; the rotation single-flight
 *   = one keygen). Both callers receive the identical result.
 * - **Cross-kind** concurrency on one token FAILS-SAFE on the loser WITHOUT a
 *   second network call: the winner owns (and will spend) the token; the loser
 *   surfaces a distinct, retry-able signal ({@link AUTH_REFRESH_SUPERSEDED_BY_ROTATION}
 *   for a refresh that lost to a rotation; {@link AUTH_DPOP_ROTATION_DID_NOT_TAKE}
 *   for a rotation that lost to a refresh) — never a double-spend, never a nuclear
 *   logout.
 *
 * INVARIANT: any NEW SDK code path that POSTs `grant_type=refresh_token` MUST be
 * routed through {@link withRefreshTokenGate} — do not add a third un-coordinated
 * consumer.
 */
type RefreshOpKind = 'refresh' | 'rotation';
interface InflightRefreshOp {
  kind: RefreshOpKind;
  request: AwaitedRequest<OAuthTokenResponse>;
}
const inflightRefreshes = new Map<string, InflightRefreshOp>();
/**
 * The rotation in flight of each session. A session rotates its key once at a time (one new key, one swap). Ordinary
 * refreshes take no part: they use the old key and never make a second one.
 */
const inflightRotations = new WeakMap<DpopSession, AwaitedRequest<OAuthTokenResponse>>();

/**
 * The map serves every client of the process, and the server binds a refresh token to the client it was issued to
 * (RFC 6749 §10.4): a call that names another client or issuer sends its own request and gets the server's answer to
 * it, never the tokens of the first client. Every platform deployment has the same issuer, so for it the origin of
 * `baseUrl` takes part too; the origin alone, because two spellings of one base URL must not send the token twice.
 * The scope takes no part: the token is good for one request, whatever scope that request asks for.
 */
function refreshTokenGateKey(options: {
  refreshToken: string;
  clientId?: string;
  issuer?: string;
  baseUrl?: string;
}): string {
  const issuer = options.issuer ?? '';
  const platformBase = discoveryOriginFor(issuer, options.baseUrl ?? DEFAULT_BASE_URL);
  const environment = platformBase === undefined ? '' : new URL(platformBase).origin;
  return JSON.stringify([issuer, environment, options.clientId ?? '', options.refreshToken]);
}

/**
 * Run a refresh_token-consuming operation under the gate, keyed by {@link refreshTokenGateKey}. Same-kind
 * concurrency coalesces (each caller's `signal` ends its own wait only); cross-kind
 * concurrency fails-safe on the loser (no second
 * spend). The gate entry is registered SYNCHRONOUSLY before the first async
 * signing (TOCTOU pin) so a racing same-token operation observes it, never a gap.
 */
async function withRefreshTokenGate<T extends OAuthTokenResponse>(
  options: OAuthRefreshOptions | OAuthRotateOptions,
  kind: RefreshOpKind,
  crossKindFailSafe: () => SdkError,
  run: (callers: RequestCallers) => Promise<VerifyResult<T>>,
  session?: DpopSession,
): Promise<VerifyResult<T>> {
  const key = refreshTokenGateKey(options);
  const cancelled = (sent: boolean): { ok: false; error: SdkError } => ({
    ok: false,
    error: sent ? AUTH_REFRESH_OUTCOME_UNKNOWN('cancelled') : OAUTH_NETWORK_ERROR(CANCELLED_MESSAGE),
  });
  const existing = inflightRefreshes.get(key);
  if (existing && !existing.request.stopped()) {
    if (existing.kind === kind) {
      return (existing.request as unknown as AwaitedRequest<T>).wait(options.signal, cancelled);
    }
    return { ok: false, error: crossKindFailSafe() };
  }
  const rotating = session && inflightRotations.get(session);
  if (rotating && !rotating.stopped()) {
    return (rotating as unknown as AwaitedRequest<T>).wait(options.signal, () => cancelled(false));
  }
  const request = new AwaitedRequest<T>(options.signal !== undefined, (tokens) =>
    revokeAbandoned(options, options.clientId!, tokens),
  );
  const entry: InflightRefreshOp = { kind, request: request as unknown as AwaitedRequest<OAuthTokenResponse> };
  inflightRefreshes.set(key, entry);
  if (session) inflightRotations.set(session, entry.request);
  const forget = (): void => {
    if (inflightRefreshes.get(key) === entry) inflightRefreshes.delete(key);
    if (session && inflightRotations.get(session) === entry.request) inflightRotations.delete(session);
  };
  request.answer.then(forget, forget);
  const mine = request.wait(options.signal, cancelled);
  request.start(run);
  return mine;
}

/** Throws `oauth/invalid_request` for a redirect URI no OAuth client can register. */
function assertRedirectUri(redirectUri: string): void {
  const reason = redirectUriShapeError(redirectUri);
  if (reason !== undefined) {
    throw new RakomiError(
      OAUTH_INVALID_REQUEST(`Redirect URI "${redirectUri}" cannot be registered on an OAuth client: ${reason}`),
    );
  }
}

/**
 * Generate a PKCE code verifier and challenge pair.
 * Uses node:crypto for secure random generation.
 */
export function generatePKCE(): PkceChallenge {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  return { codeVerifier, codeChallenge, codeChallengeMethod: 'S256' };
}

/**
 * Generate a random state parameter for CSRF protection.
 * Returns 32 random bytes, hex-encoded.
 */
export function generateState(): string {
  return randomBytes(32).toString('hex');
}

/**
 * Build a full authorize URL with all required parameters.
 * Pure function — no config dependency, usable without RakomiClient instance.
 *
 * `authorizationEndpoint` is required: the `authorization_endpoint` of the issuer's discovery
 * document, from {@link resolveAuthorizationEndpoint}.
 *
 * Throws a `RakomiError` (`oauth/invalid_request`) when `authorizationEndpoint` is missing or not an
 * absolute URL, when `redirectUri` does not have a shape an
 * OAuth client can register (https; http only on a loopback host; a reverse-DNS private-use
 * scheme; no fragment, no wildcard), when `authorizationEndpoint` has a fragment (RFC 6749 §3.1),
 * when `maxAge` is not a non-negative integer, when `nonce` is empty or sent without the `openid`
 * scope, when `resource` (one value or a list) is empty or has a value `canonicalResourceIndicator`
 * refuses, and when `prompt` contains `none` together with
 * another value or with `offlineAccess` (which adds `consent`): OpenID Connect Core §3.1.2.1
 * makes `none` with any other value an error.
 */
export function buildAuthorizeUrl(options: AuthorizeUrlOptions): string {
  assertRedirectUri(options.redirectUri);
  let scope =
    Array.isArray(options.scope) ? options.scope.join(' ') : (options.scope ?? DEFAULT_SCOPE);
  if (options.offlineAccess === true && !scope.split(/\s+/).includes('offline_access')) {
    scope = `${scope} offline_access`;
  }

  if (typeof options.authorizationEndpoint !== 'string' || options.authorizationEndpoint.length === 0) {
    throw new RakomiError(
      OAUTH_INVALID_REQUEST('authorizationEndpoint is required: resolve it with resolveAuthorizationEndpoint()'),
    );
  }
  if (options.authorizationEndpoint.includes('#')) {
    throw new RakomiError(OAUTH_INVALID_REQUEST('authorizationEndpoint must not have a fragment'));
  }
  let url: URL;
  try {
    url = new URL(options.authorizationEndpoint);
  } catch {
    throw new RakomiError(OAUTH_INVALID_REQUEST('authorizationEndpoint must be an absolute URL'));
  }
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', options.clientId);
  url.searchParams.set('redirect_uri', options.redirectUri);
  url.searchParams.set('scope', scope);
  url.searchParams.set('state', options.state);
  url.searchParams.set('code_challenge', options.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (options.acrValues != null) {
    const list: readonly unknown[] = typeof options.acrValues === 'string' ? [options.acrValues] : options.acrValues;
    const acr = list.flatMap((v) => (typeof v === 'string' ? v.split(/\s+/) : [])).filter((v) => v.length > 0);
    if (acr.length > 0) url.searchParams.set('acr_values', acr.join(' '));
  }
  const prompt = (options.prompt ?? '').split(/\s+/).filter((v) => v.length > 0);
  if (options.offlineAccess === true && !prompt.includes('consent')) prompt.push('consent');
  if (prompt.includes('none') && prompt.length > 1) {
    throw new RakomiError(
      OAUTH_INVALID_REQUEST(
        options.offlineAccess === true
          ? 'prompt=none cannot be combined with offlineAccess, which asks for prompt=consent'
          : 'prompt=none cannot be combined with other prompt values',
      ),
    );
  }
  if (prompt.length > 0) url.searchParams.set('prompt', prompt.join(' '));
  if (options.maxAge != null) {
    if (!Number.isSafeInteger(options.maxAge) || options.maxAge < 0) {
      throw new RakomiError(OAUTH_INVALID_REQUEST('maxAge must be a non-negative integer number of seconds'));
    }
    url.searchParams.set('max_age', String(options.maxAge));
  }
  if (options.nonce !== undefined) {
    if (typeof options.nonce !== 'string' || options.nonce.length === 0) {
      throw new RakomiError(OAUTH_INVALID_REQUEST('nonce must be a non-empty string'));
    }
    if (!scope.split(/\s+/).includes('openid')) {
      throw new RakomiError(OAUTH_INVALID_REQUEST('nonce needs the openid scope: it comes back in the ID token'));
    }
    url.searchParams.set('nonce', options.nonce);
  }
  const resources = resourceValues(options.resource);
  if ('refusal' in resources) throw new RakomiError(OAUTH_INVALID_REQUEST(resources.refusal));
  appendResources(url.searchParams, resources.values);
  return url.toString();
}

/**
 * The logout URL of OpenID Connect RP-Initiated Logout 1.0 §2: `client_id` always, `id_token_hint`,
 * `post_logout_redirect_uri` and `state` when set; the endpoint's own query is kept. Throws
 * `oauth/invalid_request` for an endpoint that is not an absolute `https` URL (`http` only on a loopback
 * host) or has a fragment, an empty `clientId` or `idTokenHint`, a `postLogoutRedirectUri` that is not an
 * absolute URL without a fragment, and a `state` without a `postLogoutRedirectUri`.
 *
 * The URL carries the ID token as `id_token_hint`: do not log it, do not send it in a header or to an
 * analytics tool, and answer the page that redirects to it with `Referrer-Policy: no-referrer` (or
 * `same-origin`) so the next page does not receive it.
 */
export function buildEndSessionUrl(options: EndSessionUrlOptions): string {
  const fail = (detail: string): never => {
    throw new RakomiError(OAUTH_INVALID_REQUEST(detail));
  };
  if (!isAbsoluteUriWithoutFragment(options.endSessionEndpoint)) fail('endSessionEndpoint must be an absolute URL without a fragment');
  const url = new URL(options.endSessionEndpoint);
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    fail('endSessionEndpoint must be https (http only on a loopback host)');
  }
  if (typeof options.clientId !== 'string' || options.clientId === '') fail('clientId must not be empty');
  if (options.idTokenHint !== undefined && (typeof options.idTokenHint !== 'string' || options.idTokenHint === '')) {
    fail('idTokenHint must not be empty');
  }
  if (options.postLogoutRedirectUri !== undefined) {
    if (!isAbsoluteUriWithoutFragment(options.postLogoutRedirectUri)) {
      fail('postLogoutRedirectUri must be an absolute URI without a fragment');
    }
  } else if (options.state !== undefined) {
    fail('state needs a postLogoutRedirectUri');
  }
  if (options.idTokenHint !== undefined) url.searchParams.set('id_token_hint', options.idTokenHint);
  url.searchParams.set('client_id', options.clientId);
  if (options.postLogoutRedirectUri !== undefined) url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
  if (options.state !== undefined) url.searchParams.set('state', options.state);
  return url.toString();
}

function isAbsoluteUriWithoutFragment(value: unknown): boolean {
  if (typeof value !== 'string' || value.includes('#')) return false;
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Generate an OpenID Connect `nonce` for {@link buildAuthorizeUrl}: 32 random bytes from
 * node:crypto, base64url (43 characters). Store it with the sign-in, like `state`, and pass it to
 * {@link exchangeCode}.
 */
export function generateNonce(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * Exchange an authorization code for tokens at the `token_endpoint` of the issuer's discovery
 * document (`issuer` is required). Never throws — returns VerifyResult<OAuthTokenResponse>.
 *
 * With `nonce` (the one the authorization request sent) and `issuer`, the response must carry an ID
 * token that passes {@link verifyIdToken}, `nonce` and `maxAge` included; otherwise the result is an
 * error (`id_token/missing`, `id_token/nonce_mismatch`, `id_token/auth_time_refused` or a `token/*`
 * code), returned once the refresh and access tokens the response carried were revoked at the
 * issuer's `revocation_endpoint` (RFC 7009), or after 2 seconds at most (the revocations go on in
 * the background; a runtime frozen once the call returns, such as a serverless function, may stop
 * them, and those tokens then stay valid until they expire).
 * Nothing is revoked when the discovery document advertises no `revocation_endpoint`; a document
 * whose `revocation_endpoint` is on another origin than the document itself is refused.
 */
export async function exchangeCode(
  options: OAuthExchangeOptions,
): Promise<VerifyResult<OAuthTokenResponse>> {
  const request = new AwaitedRequest<OAuthTokenResponse>(options.signal !== undefined, (tokens) =>
    revokeAbandoned(options, options.clientId!, tokens),
  );
  const mine = request.wait(options.signal, () => ({ ok: false, error: OAUTH_NETWORK_ERROR(CANCELLED_MESSAGE) }));
  request.start((callers) => sendCodeExchange(options, callers));
  return mine;
}

async function sendCodeExchange(
  options: OAuthExchangeOptions,
  callers: RequestCallers,
): Promise<VerifyResult<OAuthTokenResponse>> {
  try {
    const clientId = options.clientId;
    const clientSecret = options.clientSecret;

    if (!clientId) {
      throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
    }
    assertRedirectUri(options.redirectUri);
    const idTokenCheck = idTokenCheckOf(options, clientId);

    const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
    const tokenEndpoint = await resolveIssuerEndpoint(options.issuer, baseUrl, 'token_endpoint', discoveryRequestOf(options, callers.signal));
    if (!tokenEndpoint.ok) return tokenEndpoint;
    const issuer = options.issuer!;
    const resources = resourceValues(options.resource);
    if ('refusal' in resources) throw new RakomiError(OAUTH_INVALID_REQUEST(resources.refusal));
    const transport = { ...transportOf(options, ISSUER_REQUEST_TIMEOUT_MS), callers };
    const params: Record<string, string> = {
      grant_type: 'authorization_code',
      code: options.code,
      redirect_uri: options.redirectUri,
      client_id: clientId,
      code_verifier: options.codeVerifier,
    };
    if (clientSecret) {
      params.client_secret = clientSecret;
    }
    const body = new URLSearchParams(params);
    appendResources(body, resources.values);

    const session = options.dpop;
    let dpopProof: string | undefined;
    if (session) {
      try {
        dpopProof = await session.resolveProof('POST', tokenEndpoint.data);
      } catch {
        return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
      }
      if (!dpopProof) {
        return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
      }
    }

    const outcome = await tokenRequest(transport, tokenEndpoint.data, body, dpopProof);
    endUnusableAnswer(issuer, baseUrl, outcome, clientId, clientSecret, transport.fetch);
    if (idTokenCheck !== undefined && outcome.result.ok) {
      const refusal = await refuseIdToken(outcome.result.data.id_token, idTokenCheck);
      if (refusal !== undefined) {
        await settledWithin(
          revokeAtIssuer(idTokenCheck.issuer, baseUrl, outcome.result.data, clientId, clientSecret, transport.fetch),
          REFUSED_SIGN_IN_REVOKE_WAIT_MS,
        );
        return { ok: false, error: refusal };
      }
    }
    if (session && outcome.result.ok) {
      await session.observeTokenType(outcome.result.data.token_type, dpopProof !== undefined);
    }
    return outcome.result;
  } catch (err) {
    if (err instanceof RakomiError) {
      return { ok: false, error: { code: err.code, message: err.message, suggestion: err.suggestion, docs_url: err.docs_url } };
    }
    const detail = err instanceof Error ? err.message : 'Unknown error';
    return { ok: false, error: OAUTH_NETWORK_ERROR(detail) };
  }
}

/**
 * Refresh an OAuth token at the `token_endpoint` of the issuer's discovery document (`issuer` is required).
 * Serializes concurrent calls of one client with the same refresh token to prevent nuclear revocation; when their
 * scopes differ, the first one's scope is asked for.
 * Never throws — returns VerifyResult<OAuthTokenResponse>.
 */
export async function refreshToken(
  options: OAuthRefreshOptions,
): Promise<VerifyResult<OAuthTokenResponse>> {
  try {
    if (!options.clientId) {
      throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
    }

    return await withRefreshTokenGate(
      options,
      'refresh',
      () => AUTH_REFRESH_SUPERSEDED_BY_ROTATION(),
      (callers) => executeRefresh(options, callers),
    );
  } catch (err) {
    if (err instanceof RakomiError) {
      return { ok: false, error: { code: err.code, message: err.message, suggestion: err.suggestion, docs_url: err.docs_url } };
    }
    const detail = err instanceof Error ? err.message : 'Unknown error';
    return { ok: false, error: OAUTH_NETWORK_ERROR(detail) };
  }
}

/**
 * Renew a background-agent grant: `grant_type=refresh_token` with the agent client's own
 * authentication in the request body (RFC 6749 §6), through the same single-flight gate and
 * lost-response retry as {@link refreshToken}. Never throws.
 *
 * The refresh token is SINGLE-USE. The result carries its successor, and the caller MUST store
 * it before using the new access token: presenting a consumed token ends the grant and every
 * session of the human. A response without a successor is reported as an error, never as success.
 */
export async function refreshAgentToken(
  options: AgentTokenRefreshOptions,
): Promise<VerifyResult<AgentTokenRefreshResult>> {
  if (!options.clientId) {
    return { ok: false, error: OAUTH_MISSING_CLIENT_ID() };
  }
  if (!options.clientSecret) {
    return { ok: false, error: OAUTH_MISSING_CLIENT_SECRET() };
  }
  const result = await refreshToken({
    refreshToken: options.refreshToken,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    ...(options.scope !== undefined ? { scope: options.scope } : {}),
    ...(options.baseUrl !== undefined ? { baseUrl: options.baseUrl } : {}),
    ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
    ...(options.dpop !== undefined ? { dpop: options.dpop } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.signal !== undefined ? { signal: options.signal } : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
  });
  if (!result.ok) return result;
  const { access_token, token_type, expires_in, refresh_token, scope } = result.data;
  if (typeof refresh_token !== 'string' || refresh_token.length === 0) {
    revokeAbandoned(options, options.clientId, { access_token });
    return { ok: false, error: AUTH_REFRESH_OUTCOME_UNKNOWN('unusable') };
  }
  return {
    ok: true,
    data: {
      accessToken: access_token,
      tokenType: token_type,
      expiresIn: expires_in,
      refreshToken: refresh_token,
      scope: scope ?? '',
    },
  };
}

/**
 * Perform an in-band DPoP refresh-key ROTATION at the issuer's `token_endpoint`
 * Co-presents the OLD-key proof (the
 * session's current key, on the primary `DPoP` header — backward-safe) and a
 * fresh NEW-key proof (on the `DPoP-Rotate` header) on ONE refresh request, then
 * atomically swaps the session's active prover to the new key ONLY after the
 * server confirms a 200 whose access-token `cnf.jkt` EQUALS the new key's `jkt`
 * (the master invariant). Any other outcome keeps the OLD key bound (fail-SAFE,
 * never a half-swap) and surfaces a distinct non-success signal.
 *
 * This is a DEDICATED ceremony, not a flag on {@link refreshToken}: the second
 * key is created only inside this call frame, so a `DPoP-Rotate` header is
 * structurally impossible to attach to an ordinary refresh. Single-flight
 * per session — a concurrent rotation coalesces. Never throws; always resolves to
 * a `VerifyResult`.
 *
 * @public — additive-only after the first public release.
 */
export async function rotateRefreshKey(
  options: OAuthRotateOptions,
): Promise<VerifyResult<RotationTokenResponse>> {
  try {
    if (!options.clientId) {
      throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
    }
    const session = options.dpop;
    if (session.isBound !== true) {
      return {
        ok: false,
        error: AUTH_INVALID_DPOP_PROOF(
          'Cannot rotate the key of a session that is not DPoP-bound. (Re)bind via exchangeCode first.',
        ),
      };
    }
    return await withRefreshTokenGate(
      options,
      'rotation',
      () =>
        AUTH_DPOP_ROTATION_DID_NOT_TAKE(
          'A concurrent ordinary refresh is consuming this refresh token; the rotation was not sent. Retry the rotation with the rotated refresh token.',
        ),
      (callers) => executeRotation(options, session, callers),
      session,
    );
  } catch (err) {
    if (err instanceof RakomiError) {
      return { ok: false, error: { code: err.code, message: err.message, suggestion: err.suggestion, docs_url: err.docs_url } };
    }
    const detail = err instanceof Error ? err.message : 'Unknown error';
    return { ok: false, error: OAUTH_NETWORK_ERROR(detail) };
  }
}

/** An access token is reused until this long before it ends (or half its life, for a shorter one). */
const CLIENT_CREDENTIALS_EXPIRY_MARGIN_MS = 30_000;
/** Cached tokens kept at most; the oldest entry goes first. */
const CLIENT_CREDENTIALS_CACHE_MAX_ENTRIES = 256;

interface CachedClientCredentialsToken {
  token: OAuthTokenResponse;
  /** `Date.now()` at which the token stops being served from the cache. */
  reuseUntil: number;
  /** `Date.now()` at which the token itself ends. */
  expiresAt: number;
}

const clientCredentialsCache = new Map<string, CachedClientCredentialsToken>();
const clientCredentialsInFlight = new Map<string, AwaitedRequest<OAuthTokenResponse>>();

function clientCredentialsKey(
  baseUrl: string,
  issuer: string,
  clientId: string,
  clientSecret: string,
  scope: string,
  resources: readonly string[],
): string {
  const secretDigest = createHash('sha256').update(clientSecret).digest('hex');
  return JSON.stringify([baseUrl, issuer, clientId, secretDigest, scope, resources]);
}

/**
 * Request an access token for the client itself (RFC 6749 §4.4 `client_credentials`; no user, no
 * refresh token), authenticating with `clientId` and `clientSecret` in the request body, like
 * {@link exchangeCode}. Server-side only.
 *
 * The token is cached per client, scope and `resource`, and served from the cache until 30 seconds
 * (or half of its life, for a token that lives less than a minute) before it ends; then the next
 * call asks for a new one. Concurrent calls for the same key share one request. A failed request is
 * never cached: the next call sends a new one. The first caller's `timeoutMs` and `fetch` govern a
 * shared request; a caller's `signal` ends that caller's wait only, and a request already sent goes on
 * for the others and for the cache. `expires_in` of a cached token is the time it has left.
 *
 * The request has a time limit (`timeoutMs`, default 10 000) and never throws: a failure is
 * `{ ok: false }` with `oauth/network_error` for a timeout or a transport failure.
 */
export async function clientCredentials(options: ClientCredentialsOptions): Promise<VerifyResult<OAuthTokenResponse>> {
  try {
    if (!options.clientId) throw new RakomiError(OAUTH_MISSING_CLIENT_ID());
    if (!options.clientSecret) throw new RakomiError(OAUTH_MISSING_CLIENT_SECRET());
    const clientId = options.clientId;
    const clientSecret = options.clientSecret;
    const resources = resourceValues(options.resource);
    if ('refusal' in resources) throw new RakomiError(OAUTH_INVALID_REQUEST(resources.refusal));
    const scope = (Array.isArray(options.scope) ? options.scope.join(' ') : (options.scope ?? '')).trim();
    const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
    const key = clientCredentialsKey(baseUrl, options.issuer ?? '', clientId, clientSecret, scope, resources.values);

    const now = Date.now();
    const cached = clientCredentialsCache.get(key);
    if (cached !== undefined) {
      if (now < cached.reuseUntil) {
        return { ok: true, data: { ...cached.token, expires_in: Math.max(1, Math.floor((cached.expiresAt - now) / 1000)) } };
      }
      clientCredentialsCache.delete(key);
    }
    const shared = clientCredentialsInFlight.get(key);
    const cancelled = (): { ok: false; error: SdkError } => ({ ok: false, error: OAUTH_NETWORK_ERROR(CANCELLED_MESSAGE) });
    if (shared !== undefined && !shared.stopped()) return await shared.wait(options.signal, cancelled);

    const request = new AwaitedRequest<OAuthTokenResponse>(options.signal !== undefined, () => undefined);
    clientCredentialsInFlight.set(key, request);
    const forget = (): void => {
      if (clientCredentialsInFlight.get(key) === request) clientCredentialsInFlight.delete(key);
    };
    request.answer.then(forget, forget);
    const mine = request.wait(options.signal, cancelled);
    request.start((callers) =>
      requestClientCredentials(options, clientId, clientSecret, scope, resources.values, baseUrl, key, callers),
    );
    return await mine;
  } catch (err) {
    if (err instanceof RakomiError) {
      return { ok: false, error: { code: err.code, message: err.message, suggestion: err.suggestion, docs_url: err.docs_url } };
    }
    const detail = err instanceof Error ? err.message : 'Unknown error';
    return { ok: false, error: OAUTH_NETWORK_ERROR(detail) };
  }
}

async function requestClientCredentials(
  options: ClientCredentialsOptions,
  clientId: string,
  clientSecret: string,
  scope: string,
  resources: readonly string[],
  baseUrl: string,
  key: string,
  callers: RequestCallers,
): Promise<VerifyResult<OAuthTokenResponse>> {
  try {
    const tokenEndpoint = await resolveIssuerEndpoint(options.issuer, baseUrl, 'token_endpoint', discoveryRequestOf(options, callers.signal));
    if (!tokenEndpoint.ok) return tokenEndpoint;
    const issuer = options.issuer!;
    const transport = { ...transportOf(options, ISSUER_REQUEST_TIMEOUT_MS), callers };
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret,
    });
    if (scope.length > 0) body.set('scope', scope);
    appendResources(body, resources);

    const sentAt = Date.now();
    const outcome = await tokenRequest(transport, tokenEndpoint.data, body);
    endUnusableAnswer(issuer, baseUrl, outcome, clientId, clientSecret, transport.fetch);
    if (outcome.result.ok) {
      const token = outcome.result.data;
      const lifeMs = token.expires_in * 1000;
      const margin = Math.min(CLIENT_CREDENTIALS_EXPIRY_MARGIN_MS, lifeMs / 2);
      if (clientCredentialsCache.size >= CLIENT_CREDENTIALS_CACHE_MAX_ENTRIES) {
        const oldest = clientCredentialsCache.keys().next();
        if (!oldest.done) clientCredentialsCache.delete(oldest.value);
      }
      clientCredentialsCache.set(key, { token, reuseUntil: sentAt + lifeMs - margin, expiresAt: sentAt + lifeMs });
    }
    return outcome.result;
  } catch (err) {
    if (err instanceof RakomiError) {
      return { ok: false, error: { code: err.code, message: err.message, suggestion: err.suggestion, docs_url: err.docs_url } };
    }
    return { ok: false, error: OAUTH_NETWORK_ERROR(err instanceof Error ? err.message : 'Unknown error') };
  }
}

/**
 * Run the rotation ceremony, one at a time per session. Builds both
 * proofs (call-scoped incoming prover), sends the dual-header request, does the
 * single bounded nonce retry REUSING the incoming prover (no second keygen), and
 * finalizes via the master invariant. Never throws.
 */
async function executeRotation(
  options: OAuthRotateOptions,
  session: DpopSession,
  callers: RequestCallers,
): Promise<VerifyResult<RotationTokenResponse>> {
  const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
  const tokenEndpoint = await resolveIssuerEndpoint(options.issuer, baseUrl, 'token_endpoint', discoveryRequestOf(options, callers.signal));
  if (!tokenEndpoint.ok) return tokenEndpoint;
  const issuer = options.issuer!;
  const transport = { ...transportOf(options, REFRESH_REQUEST_TIMEOUT_MS, REFRESH_REQUEST_TIMEOUT_MS), callers };
  const params: Record<string, string> = {
    grant_type: 'refresh_token',
    refresh_token: options.refreshToken,
    client_id: options.clientId!,
  };
  if (options.clientSecret) {
    params.client_secret = options.clientSecret;
  }
  const body = new URLSearchParams(params);

  let proofs;
  try {
    proofs = await session.resolveRotationProofs('POST', tokenEndpoint.data);
  } catch {
    return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
  }
  if (!proofs.oldProof || !proofs.newProof) {
    return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
  }

  let outcome = await tokenRequest(transport, tokenEndpoint.data, body, proofs.oldProof, proofs.newProof);

  if (outcome.nonceChallenge !== undefined) {
    let retry;
    try {
      retry = await session.resolveRotationProofs('POST', tokenEndpoint.data, {
        nonce: outcome.nonceChallenge,
        incoming: proofs.incoming,
      });
    } catch {
      return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
    }
    if (!retry.oldProof || !retry.newProof) {
      return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
    }
    outcome = await tokenRequest(transport, tokenEndpoint.data, body, retry.oldProof, retry.newProof);
  }

  endUnusableAnswer(issuer, baseUrl, outcome, options.clientId!, options.clientSecret, transport.fetch);
  return finalizeRotation(outcome, session, proofs.incoming, proofs.newJkt, (tokens) =>
    revokeAbandoned(options, options.clientId!, tokens),
  );
}

/**
 * The master invariant: a rotation succeeded ONLY when the response is a
 * 200 with `token_type:"DPoP"` AND an observed access-token `cnf.jkt` that EQUALS
 * the new key's `jkt`. EVERY other outcome keeps the OLD prover (fail-SAFE) and
 * surfaces a distinct non-success signal. The one positive check defends the
 * half-swap, the rotation-suppression (stripped/malformed `DPoP-Rotate`), and the
 * rotation-unaware-server 200-on-old-key cases simultaneously.
 */
async function finalizeRotation(
  outcome: TokenRequestOutcome,
  session: DpopSession,
  incoming: import('./dpop.js').DpopProver,
  newJkt: string,
  endTokens: (tokens: OAuthTokenResponse) => void,
): Promise<VerifyResult<RotationTokenResponse>> {
  if (!outcome.result.ok) {
    return mapRotationError(outcome);
  }
  const data = outcome.result.data;
  const observedJkt = decodeCnfJkt(data.access_token);
  if (data.token_type === 'DPoP' && observedJkt !== undefined && observedJkt === newJkt) {
    const committed = await session.commitRotation(incoming);
    if (committed) {
      return { ok: true, data: { ...data, rotated: true } };
    }
    endTokens(data);
    return { ok: false, error: AUTH_DPOP_ROTATION_DID_NOT_TAKE('Local bound-key invariant prevented the swap') };
  }
  await session.observeTokenType(data.token_type, true);
  return { ok: true, data: { ...data, rotated: false } };
}

/**
 * Map a non-200 rotation outcome to the SDK taxonomy. `rotation_noop` (the
 * server's `400 invalid_request` reason, read from the Rakomi API error
 * envelope's `details.reason`) becomes the distinct {@link AUTH_DPOP_ROTATION_NOOP}; the
 * OLD/NEW proof rejects (`401 invalid_dpop_proof` via `WWW-Authenticate`) are
 * already mapped to {@link AUTH_INVALID_DPOP_PROOF} by `tokenRequest`; everything
 * else (network, `invalid_grant`→refresh-token) flows through `remapRefreshError`.
 */
function mapRotationError(outcome: TokenRequestOutcome): { ok: false; error: SdkError } {
  if (outcome.errorReason === 'rotation_noop') {
    return { ok: false, error: AUTH_DPOP_ROTATION_NOOP() };
  }
  if (!outcome.result.ok) {
    const { error } = outcome.result;
    if (TRANSPORT_FAILURES.has(error)) return { ok: false, error: AUTH_REFRESH_OUTCOME_UNKNOWN('network') };
    if (error.code === 'oauth/temporarily_unavailable' && error.status !== undefined && isRefreshRetryOnceStatus(error.status)) {
      return { ok: false, error: AUTH_REFRESH_OUTCOME_UNKNOWN(error.status) };
    }
  }
  const mapped = remapRefreshError(outcome);
  return mapped.ok
    ? { ok: false, error: OAUTH_NETWORK_ERROR('Unexpected success on the rotation error path') }
    : mapped;
}

/**
 * Decode the RFC 7800 `cnf.jkt` confirmation claim from a DPoP-bound access
 * token. Reads the claim WITHOUT signature verification (the SDK is not the
 * token's audience — it only needs the server-asserted bound thumbprint to gate
 * the local prover swap). Returns `undefined` for a malformed token or an absent
 * `cnf.jkt` (treated as rotation-did-not-take by the caller).
 */
function decodeCnfJkt(accessToken: string): string | undefined {
  try {
    const claims = decodeJwt(accessToken) as { cnf?: { jkt?: unknown } };
    const jkt = claims.cnf?.jkt;
    return typeof jkt === 'string' && jkt.length > 0 ? jkt : undefined;
  } catch {
    return undefined;
  }
}

/**
 * One refresh with the 5xx policy: a 5xx other than 503 and 521–523 — after which the server may
 * already have rotated the token — or a transport failure (no response arrived; the answer may have
 * been lost after the rotation) is retried once, immediately, with a fresh proof from the same
 * DPoP key. A retry that is neither a success nor a definitive rejection leaves the outcome
 * unknown: `auth/refresh_outcome_unknown`, and the caller re-authenticates. Runs INSIDE the
 * single-flight critical section registered by `refreshToken`.
 */
async function executeRefresh(
  options: OAuthRefreshOptions,
  callers: RequestCallers,
): Promise<VerifyResult<OAuthTokenResponse>> {
  const outcome = await refreshWithOneImmediateRetry({
    send: () => executeRefreshOnce(options, callers),
    retryOnceTrigger: (r) => {
      if (r.ok) return undefined;
      if (TRANSPORT_FAILURES.has(r.error)) return 'network';
      return r.error.code === 'oauth/temporarily_unavailable' && typeof r.error.status === 'number' && isRefreshRetryOnceStatus(r.error.status)
        ? r.error.status
        : undefined;
    },
    isSettled: (r) => r.ok || r.error.code === 'auth/invalid_refresh_token' || r.error.code === 'auth/invalid_dpop_proof',
    cancelled: () => !callers.wanted(),
  });
  if (outcome.uncertainAfter !== undefined) {
    return { ok: false, error: AUTH_REFRESH_OUTCOME_UNKNOWN(outcome.uncertainAfter) };
  }
  return outcome.result;
}

/**
 * Build + send the refresh request, attaching a DPoP proof when the session is
 * bound, with a single bounded nonce-challenge retry. Never throws —
 * always resolves to a `VerifyResult`.
 */
async function executeRefreshOnce(
  options: OAuthRefreshOptions,
  callers: RequestCallers,
): Promise<VerifyResult<OAuthTokenResponse>> {
  const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
  const tokenEndpoint = await resolveIssuerEndpoint(options.issuer, baseUrl, 'token_endpoint', discoveryRequestOf(options, callers.signal));
  if (!tokenEndpoint.ok) return tokenEndpoint;
  const issuer = options.issuer!;
  const transport = { ...transportOf(options, REFRESH_REQUEST_TIMEOUT_MS, REFRESH_REQUEST_TIMEOUT_MS), callers };
  const session = options.dpop;
  const resources = resourceValues(options.resource);
  if ('refusal' in resources) return { ok: false, error: OAUTH_INVALID_REQUEST(resources.refusal) };
  const params: Record<string, string> = {
    grant_type: 'refresh_token',
    refresh_token: options.refreshToken,
    client_id: options.clientId!,
  };
  if (options.clientSecret) {
    params.client_secret = options.clientSecret;
  }
  if (options.scope !== undefined) {
    const scope = Array.isArray(options.scope) ? options.scope.join(' ') : options.scope;
    if (scope.length > 0) params.scope = scope;
  }
  const body = new URLSearchParams(params);
  appendResources(body, resources.values);

  const attachProof = session?.isBound === true;
  if (!attachProof) {
    const outcome = await tokenRequest(transport, tokenEndpoint.data, body);
    endUnusableAnswer(issuer, baseUrl, outcome, options.clientId!, options.clientSecret, transport.fetch);
    if (session && outcome.result.ok) {
      await session.observeTokenType(outcome.result.data.token_type, false);
    }
    return remapRefreshError(outcome);
  }

  const proof = await resolveRefreshProof(session!, tokenEndpoint.data);
  if (proof === null) {
    return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
  }
  const outcome = await tokenRequest(transport, tokenEndpoint.data, body, proof);

  if (outcome.nonceChallenge !== undefined) {
    const retryProof = await resolveRefreshProof(session!, tokenEndpoint.data, outcome.nonceChallenge);
    if (retryProof === null) {
      return { ok: false, error: AUTH_DPOP_PROVER_UNAVAILABLE() };
    }
    const retryOutcome = await tokenRequest(transport, tokenEndpoint.data, body, retryProof);
    endUnusableAnswer(issuer, baseUrl, retryOutcome, options.clientId!, options.clientSecret, transport.fetch);
    if (retryOutcome.result.ok) {
      await session!.observeTokenType(retryOutcome.result.data.token_type, true);
    }
    return remapRefreshError(retryOutcome);
  }

  endUnusableAnswer(issuer, baseUrl, outcome, options.clientId!, options.clientSecret, transport.fetch);
  if (outcome.result.ok) {
    await session!.observeTokenType(outcome.result.data.token_type, true);
  }
  return remapRefreshError(outcome);
}

/**
 * The ID token check of a code exchange that sent a `nonce`, validated before any request is made;
 * `undefined` when no nonce was sent. Throws `RakomiError` for an unusable option.
 */
function idTokenCheckOf(options: OAuthExchangeOptions, clientId: string): VerifyIdTokenOptions | undefined {
  if (options.nonce === undefined) {
    if (options.maxAge !== undefined) {
      throw new RakomiError(OAUTH_INVALID_REQUEST('maxAge is checked against the ID token: pass the nonce as well'));
    }
    return undefined;
  }
  if (typeof options.nonce !== 'string' || options.nonce.length === 0) {
    throw new RakomiError(OAUTH_INVALID_REQUEST('nonce must be a non-empty string'));
  }
  if (options.maxAge !== undefined && (!Number.isSafeInteger(options.maxAge) || options.maxAge < 0)) {
    throw new RakomiError(OAUTH_INVALID_REQUEST('maxAge must be a non-negative integer number of seconds'));
  }
  if (options.maxAge !== undefined && !isEpochSeconds(options.authorizationRequestedAt)) {
    throw new RakomiError(OAUTH_INVALID_REQUEST('authorizationRequestedAt (epoch seconds) is required with maxAge'));
  }
  if (options.issuer === undefined || options.issuer === '') throw new RakomiError(CONFIG_MISSING_ISSUER());
  return {
    issuer: options.issuer,
    clientId,
    nonce: options.nonce,
    ...(options.maxAge !== undefined
      ? { maxAge: options.maxAge, authorizationRequestedAt: options.authorizationRequestedAt }
      : {}),
    ...(options.jwksUrl !== undefined ? { jwksUrl: options.jwksUrl } : {}),
  };
}

/** Why the token response's ID token is refused, or `undefined` when it passes `check`. */
async function refuseIdToken(idToken: unknown, check: VerifyIdTokenOptions): Promise<SdkError | undefined> {
  if (typeof idToken !== 'string' || idToken.length === 0) return ID_TOKEN_MISSING();
  const verified = await verifyIdToken(idToken, check);
  return verified.ok ? undefined : verified.error;
}

const REFUSED_SIGN_IN_REVOKE_TIMEOUT_MS = 5000;
/** The longest a refused sign-in waits for its revocations before the refusal is returned (as the other SDKs). */
const REFUSED_SIGN_IN_REVOKE_WAIT_MS = 2000;

/** Resolves when `work` settles or after `ms`, whichever comes first; never rejects. */
async function settledWithin(work: Promise<unknown>, ms: number): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
  try {
    await Promise.race([work.then(() => undefined, () => undefined), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * RFC 7009 revocation of tokens the caller never receives (a sign-in refused for its ID token, an
 * unusable answer, a cancelled wait), at the issuer's
 * `revocation_endpoint` (RFC 8414 discovery, the document's `issuer` equal to `issuer`): the refresh
 * token, then the access token, each with its `token_type_hint` and the client's own authentication.
 * Never rejects. Nothing is revoked when the document cannot be read, names another issuer, names
 * no revocation endpoint, or a plain-http one (other than loopback); a document with a revocation
 * endpoint on another origin is refused as a whole: the tokens then stay valid until they expire.
 */
async function revokeAtIssuer(
  issuer: string,
  baseUrl: string,
  tokens: { refresh_token?: string; access_token?: string },
  clientId: string,
  clientSecret?: string,
  fetchImpl?: typeof globalThis.fetch,
): Promise<void> {
  const resolved = await resolveIssuerEndpoint(
    issuer,
    baseUrl,
    'revocation_endpoint',
    fetchImpl !== undefined ? { fetch: fetchImpl } : {},
  );
  if (!resolved.ok) return;
  const endpoint = resolved.data;
  for (const [token, hint] of [
    [tokens.refresh_token, 'refresh_token'],
    [tokens.access_token, 'access_token'],
  ] as const) {
    if (typeof token !== 'string' || token.length === 0) continue;
    await revocationRequest(
      { timeoutMs: REFUSED_SIGN_IN_REVOKE_TIMEOUT_MS, ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}) },
      endpoint,
      revocationBody(token, hint, clientId, clientSecret),
    );
  }
}

/** The RFC 7009 §2.1 form body, with the client's authentication in it (RFC 6749 §2.3.1; a public client: `client_id` only). */
function revocationBody(
  token: string,
  hint: 'refresh_token' | 'access_token',
  clientId: string,
  clientSecret: string | undefined,
): URLSearchParams {
  const params: Record<string, string> = { token, token_type_hint: hint, client_id: clientId };
  if (clientSecret) params.client_secret = clientSecret;
  return new URLSearchParams(params);
}

/**
 * One RFC 7009 request: any 2xx is success (RFC 7009 §2.2: an unknown or already revoked token too);
 * 5xx, 429, 408 `oauth/temporarily_unavailable`; an RFC 6749 §5.2 error `oauth/invalid_client`,
 * `oauth/unsupported_token_type` or `oauth/invalid_request`; no answer `oauth/network_error`. Never rejects.
 */
async function revocationRequest(
  transport: TokenTransport,
  endpoint: string,
  body: URLSearchParams,
): Promise<VerifyResult<void>> {
  const control = requestSignal(transport.signal, transport.timeoutMs);
  if (control.cancelledByCaller()) {
    return { ok: false, error: OAUTH_NETWORK_ERROR('The request was cancelled by the caller') };
  }
  const noAnswer = (err: unknown): VerifyResult<void> => ({
    ok: false,
    error: OAUTH_NETWORK_ERROR(
      control.cancelledByCaller()
        ? 'The request was cancelled by the caller'
        : control.timedOut()
          ? `The revocation endpoint did not answer within ${control.timeoutMs} ms`
          : err instanceof Error
            ? err.message
            : 'Network error',
    ),
  });
  let response: Response;
  try {
    response = await (transport.fetch ?? fetch)(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: control.signal,
    });
  } catch (err) {
    return noAnswer(err);
  }
  if (response.ok) {
    try {
      await response.body?.cancel();
    } catch {
    }
    return { ok: true, data: undefined };
  }
  let json: unknown;
  try {
    json = await response.json();
  } catch (err) {
    if (control.signal.aborted) return noAnswer(err);
    json = undefined;
  }
  const errorBody = typeof json === 'object' && json !== null ? (json as Record<string, unknown>) : {};
  const errorCode = typeof errorBody.error === 'string' ? errorBody.error : undefined;
  const detail = typeof errorBody.error_description === 'string' ? errorBody.error_description : undefined;
  if (isTransientHttpStatus(response.status)) {
    return {
      ok: false,
      error: OAUTH_TEMPORARILY_UNAVAILABLE(
        response.status,
        parseRetryAfterSeconds(response.headers.get('Retry-After')),
        detail ?? `The revocation endpoint is temporarily unavailable (HTTP ${response.status})`,
      ),
    };
  }
  const factory =
    errorCode === 'invalid_client' || (errorCode === undefined && response.status === 401)
      ? OAUTH_INVALID_CLIENT
      : errorCode === 'unsupported_token_type'
        ? OAUTH_UNSUPPORTED_TOKEN_TYPE
        : undefined;
  const error = factory
    ? factory(detail)
    : OAUTH_INVALID_REQUEST(detail ?? `Revocation endpoint error: ${errorCode ?? `HTTP ${response.status}`}`);
  return { ok: false, error: { ...error, status: response.status } };
}

/**
 * Revoke one token (RFC 7009) at the `revocation_endpoint` of the issuer's discovery document,
 * read and trusted as for {@link exchangeCode} (`issuer` is required; the endpoint must be on the
 * origin the document was read from). The client authenticates in the request body: `client_id`,
 * and `client_secret` for a confidential client (RFC 6749 §2.3.1). Never throws.
 *
 * `ok: true` when the server answered 2xx: the token is revoked, or it was unknown, expired or
 * already revoked (RFC 7009 §2.2 does not tell them apart), so there is nothing to retry. Revoking a
 * refresh token ends its session. Errors: `oauth/unsupported_token_type` (a client's own access token
 * with no user session; it stays valid until its `exp`), `oauth/invalid_client`,
 * `oauth/invalid_request`, `oauth/temporarily_unavailable` (retry with backoff),
 * `oauth/network_error` (no answer within `timeoutMs`, default 10 000, or cancelled by `signal`),
 * and the discovery errors of {@link resolveRevocationEndpoint} (nothing sent):
 * `config/missing_issuer`, `oauth/discovery_unavailable`, `oauth/discovery_untrusted`,
 * `oauth/endpoint_missing`.
 */
export async function revokeToken(options: OAuthRevokeOptions): Promise<VerifyResult<void>> {
  if (!options.clientId) return { ok: false, error: OAUTH_MISSING_CLIENT_ID() };
  if (typeof options.token !== 'string' || options.token.length === 0) {
    return { ok: false, error: OAUTH_INVALID_REQUEST('token is required') };
  }
  const hint = options.tokenTypeHint ?? 'refresh_token';
  if (hint !== 'refresh_token' && hint !== 'access_token') {
    return { ok: false, error: OAUTH_INVALID_REQUEST("tokenTypeHint must be 'refresh_token' or 'access_token'") };
  }
  const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
  const endpoint = await resolveIssuerEndpoint(options.issuer, baseUrl, 'revocation_endpoint', discoveryRequestOf(options));
  if (!endpoint.ok) return endpoint;
  return revocationRequest(
    transportOf(options, ISSUER_REQUEST_TIMEOUT_MS),
    endpoint.data,
    revocationBody(options.token, hint, options.clientId, options.clientSecret),
  );
}

/**
 * End, without waiting, the tokens of a 2xx answer this SDK reports as an error (no usable access
 * token, token_type or expires_in): the server issued or rotated to them, and the caller never sees
 * them, so left alone they would stay valid until they expire. RFC 7009 revocation of each (the
 * refresh token and the access token, each with its hint) at the issuer's `revocation_endpoint`,
 * with the client's own authentication (in the body, as on the token endpoint). An answer whose body
 * could not be read sends nothing, and so does an issuer whose document names no usable endpoint.
 */
function endUnusableAnswer(
  issuer: string,
  baseUrl: string,
  outcome: TokenRequestOutcome,
  clientId: string,
  clientSecret: string | undefined,
  fetchImpl: typeof globalThis.fetch | undefined,
): void {
  const tokens = {
    ...(outcome.unusableAnswerRefreshToken !== undefined ? { refresh_token: outcome.unusableAnswerRefreshToken } : {}),
    ...(outcome.unusableAnswerAccessToken !== undefined ? { access_token: outcome.unusableAnswerAccessToken } : {}),
  };
  if (tokens.refresh_token === undefined && tokens.access_token === undefined) return;
  void revokeAtIssuer(issuer, baseUrl, tokens, clientId, clientSecret, fetchImpl);
}

/**
 * End, without waiting, the tokens of an answer the caller does not get (every caller had cancelled, or the
 * SDK cannot use it): nobody else has them, so left alone they would stay valid until they expire.
 */
export function revokeAbandoned(
  options: { issuer?: string; baseUrl?: string; clientSecret?: string; fetch?: typeof globalThis.fetch },
  clientId: string,
  tokens: { refresh_token?: string; access_token?: string },
): void {
  void revokeAtIssuer(options.issuer!, options.baseUrl ?? DEFAULT_BASE_URL, tokens, clientId, options.clientSecret, options.fetch);
}

/**
 * Resolve a refresh proof string from the session prover. Returns `null` (NOT a
 * malformed/empty header) when the signer throws or yields a falsy value — the
 * caller maps that to `auth/dpop_prover_unavailable` (never a silent Bearer
 * downgrade). A fresh proof ⇒ a fresh `jti` per HTTP attempt.
 */
async function resolveRefreshProof(session: DpopSession, tokenEndpoint: string, nonce?: string): Promise<string | null> {
  try {
    const proof = await session.resolveProof('POST', tokenEndpoint, nonce !== undefined ? { nonce } : undefined);
    return proof || null;
  } catch {
    return null;
  }
}

/**
 * On the refresh operation, an RFC 6749 `invalid_grant` means the refresh token
 * itself is revoked/expired — surface the distinct `auth/invalid_refresh_token`
 * (class 3), keeping it separable from `auth/invalid_dpop_proof` (class 2) so
 * a caller can tell a recoverable proof problem from a genuine revocation.
 * exchangeCode keeps `oauth/invalid_grant`
 * (an invalid authorization code is a different failure).
 * A success the SDK cannot use has used the refresh token up: never `oauth/network_error`, which reads as
 * "send the same token again".
 */
function remapRefreshError({ result, unusableAnswer }: TokenRequestOutcome): VerifyResult<OAuthTokenResponse> {
  if (unusableAnswer) return { ok: false, error: AUTH_REFRESH_OUTCOME_UNKNOWN('unusable') };
  if (!result.ok && result.error.code === 'oauth/invalid_grant') {
    return { ok: false, error: AUTH_INVALID_REFRESH_TOKEN(result.error.message) };
  }
  return result;
}

const RFC6749_ERROR_MAP: Record<string, (detail?: string) => SdkError> = {
  invalid_grant: OAUTH_INVALID_GRANT,
  invalid_client: OAUTH_INVALID_CLIENT,
  invalid_request: OAUTH_INVALID_REQUEST,
  unsupported_grant_type: OAUTH_UNSUPPORTED_GRANT_TYPE,
};

/**
 * Result of a single token-endpoint attempt.
 *
 * `nonceChallenge` is set ONLY when the server responded with an RFC 9449 §8
 * `use_dpop_nonce` challenge carrying a `DPoP-Nonce` response header — the
 * caller (`executeRefresh`) does the single bounded retry. `result` already
 * carries the terminal `auth/invalid_dpop_proof` so that if the retry is not
 * taken the surfaced error is correct.
 */
interface TokenRequestOutcome {
  result: VerifyResult<OAuthTokenResponse>;
  nonceChallenge?: string;
  /**
   * The granular `details.reason` from a first-party Rakomi API error envelope
   * (e.g. `rotation_noop`), when present. Lets the rotation finalizer surface the
   * distinct `auth/dpop_rotation_noop` signal that the generic RFC 6749 mapping
   * would otherwise flatten to `invalid_request`.
   */
  errorReason?: string;
  /** A whole 2xx answer arrived and the SDK cannot use it. */
  unusableAnswer?: true;
  /**
   * The refresh token of a 2xx answer the SDK cannot use (no usable access token or `expires_in`):
   * the server issued or rotated to it, so it is ended (see {@link endUnusableAnswer}).
   */
  unusableAnswerRefreshToken?: string;
  /** The access token of such an answer, when it carries one: ended too. */
  unusableAnswerAccessToken?: string;
}

/**
 * Build the token-endpoint headers. Adds the `DPoP` header iff an OLD-key proof
 * is supplied, and the `DPoP-Rotate` header iff a NEW-key (rotation) proof is
 * supplied. Both are `set` (replace) semantics — a duplicated header would
 * comma-join server-side into a malformed proof → DEGRADE.
 */
function buildTokenHeaders(dpopProof?: string, dpopRotateProof?: string): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  if (dpopProof) {
    headers.DPoP = dpopProof;
  }
  if (dpopRotateProof) {
    headers['DPoP-Rotate'] = dpopRotateProof;
  }
  return headers;
}

/** Detect an RFC 9449 challenge value in a `WWW-Authenticate: DPoP …` header (case-insensitive on the keyword). */
function wwwAuthenticateHasError(headerValue: string | null, error: string): boolean {
  if (!headerValue) return false;
  return new RegExp(`error="${error}"`).test(headerValue);
}

/**
 * The `oauth/network_error` objects that stand for a transport failure (no response arrived), as
 * opposed to a response the SDK could not read — only the former gets the one immediate refresh
 * retry: an unreadable 2xx means the server already rotated the token. Identity, not a field, so the
 * public error shape is unchanged.
 */
const TRANSPORT_FAILURES = new WeakSet<object>();

const CANCELLED_MESSAGE = 'The request was cancelled by the caller';

/**
 * The caller's signal also cancels the discovery read before the request, and the caller's `fetch` sends
 * it (its time limit stays the discovery default).
 */
function discoveryRequestOf(
  options: TokenEndpointRequestOptions,
  signal: AbortSignal | undefined = options.signal,
): DiscoveryRequestOptions {
  return {
    ...(signal !== undefined ? { signal } : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
  };
}

/** How one token-endpoint request is sent: its time limit, the caller's signal, the `fetch` to use. */
interface TokenTransport {
  timeoutMs: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}

function transportOf(options: TokenEndpointRequestOptions, fallbackMs: number, maxMs?: number): TokenTransport {
  return {
    timeoutMs: requestTimeoutMs(options.timeoutMs, fallbackMs, maxMs),
    ...(options.signal !== undefined ? { signal: options.signal } : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
  };
}

/**
 * The error of a request that got no complete answer: timed out, or a transport failure. A timeout
 * or failure after the request left may have consumed a
 * refresh token, so it is marked for the one immediate retry.
 */
function noAnswerError(err: unknown, control: ReturnType<typeof requestSignal>): SdkError {
  if (control.timedOut()) {
    const error = OAUTH_NETWORK_ERROR(`The token endpoint did not answer within ${control.timeoutMs} ms`);
    TRANSPORT_FAILURES.add(error);
    return error;
  }
  const error = OAUTH_NETWORK_ERROR(err instanceof Error ? err.message : 'Network error');
  if (!isRequestNeverSent(err)) TRANSPORT_FAILURES.add(error);
  return error;
}

async function tokenRequest(
  transport: TokenTransport & { callers: RequestCallers },
  tokenEndpoint: string,
  body: URLSearchParams,
  dpopProof?: string,
  dpopRotateProof?: string,
): Promise<TokenRequestOutcome> {
  const fetchImpl = transport.fetch ?? fetch;
  if (!transport.callers.beforeSend()) {
    return { result: { ok: false, error: OAUTH_NETWORK_ERROR(CANCELLED_MESSAGE) } };
  }
  const control = requestSignal(undefined, transport.timeoutMs);
  let response: Response;
  try {
    response = await fetchImpl(tokenEndpoint, {
      method: 'POST',
      redirect: 'error',
      headers: buildTokenHeaders(dpopProof, dpopRotateProof),
      body,
      signal: control.signal,
    });
  } catch (err) {
    return { result: { ok: false, error: noAnswerError(err, control) } };
  }
  if (!response.ok && response.status < 500) transport.callers.refused();

  let json: unknown;
  try {
    json = await response.json();
  } catch (err) {
    if (control.signal.aborted) {
      if (!response.ok && response.status < 500) {
        return {
          result: { ok: false, error: OAUTH_NETWORK_ERROR(`The token endpoint did not answer within ${control.timeoutMs} ms`) },
        };
      }
      return { result: { ok: false, error: noAnswerError(err, control) } };
    }
    if (response.ok && (err as { name?: unknown } | null)?.name !== 'SyntaxError') {
      return { result: { ok: false, error: noAnswerError(err, control) } };
    }
    json = undefined;
  }

  if (isTransientHttpStatus(response.status)) {
    const body = typeof json === 'object' && json !== null ? (json as Record<string, unknown>) : {};
    const detail = typeof body.error_description === 'string' ? body.error_description : undefined;
    return {
      result: {
        ok: false,
        error: OAUTH_TEMPORARILY_UNAVAILABLE(response.status, parseRetryAfterSeconds(response.headers.get('Retry-After')), detail),
      },
    };
  }

  if (typeof json !== 'object' || json === null) {
    return {
      result: { ok: false, error: OAUTH_NETWORK_ERROR('Invalid JSON response from token endpoint') },
      ...(response.ok ? { unusableAnswer: true } : {}),
    };
  }

  if (!response.ok) {
    const errorBody = json as Record<string, unknown>;
    const errorObj =
      typeof errorBody.error === 'object' && errorBody.error !== null
        ? (errorBody.error as Record<string, unknown>)
        : undefined;
    const errorCode = typeof errorBody.error === 'string' ? errorBody.error : 'unknown';
    const errorDescription =
      typeof errorBody.error_description === 'string'
        ? errorBody.error_description
        : errorObj && typeof errorObj.message === 'string'
          ? errorObj.message
          : undefined;
    const details =
      errorObj && typeof errorObj.details === 'object' && errorObj.details !== null
        ? (errorObj.details as Record<string, unknown>)
        : undefined;
    const errorReason =
      typeof errorBody.error_reason === 'string'
        ? errorBody.error_reason
        : details && typeof details.reason === 'string'
          ? details.reason
          : undefined;
    const wwwAuth = response.headers.get('WWW-Authenticate');

    if (errorCode === 'use_dpop_nonce' || wwwAuthenticateHasError(wwwAuth, 'use_dpop_nonce')) {
      const nonce = response.headers.get('DPoP-Nonce');
      return {
        result: { ok: false, error: AUTH_INVALID_DPOP_PROOF(errorDescription) },
        ...(nonce !== null && nonce.length > 0 ? { nonceChallenge: nonce } : {}),
      };
    }

    if (errorCode === 'invalid_dpop_proof' || wwwAuthenticateHasError(wwwAuth, 'invalid_dpop_proof')) {
      return { result: { ok: false, error: AUTH_INVALID_DPOP_PROOF(errorDescription) } };
    }

    const factory = RFC6749_ERROR_MAP[errorCode];
    if (factory) {
      return { result: { ok: false, error: { ...factory(errorDescription), status: response.status } }, ...(errorReason !== undefined && { errorReason }) };
    }

    return {
      result: { ok: false, error: { ...OAUTH_INVALID_REQUEST(errorDescription || `Token endpoint error: ${errorCode}`), status: response.status } },
      ...(errorReason !== undefined && { errorReason }),
    };
  }

  const data = json as Record<string, unknown>;
  const unusable = {
    unusableAnswer: true as const,
    ...(typeof data.refresh_token === 'string' && data.refresh_token.length > 0 ? { unusableAnswerRefreshToken: data.refresh_token } : {}),
    ...(typeof data.access_token === 'string' && data.access_token.length > 0 ? { unusableAnswerAccessToken: data.access_token } : {}),
  };
  if (
    typeof data.access_token !== 'string' ||
    data.access_token.length === 0 ||
    data.access_token.length > 8192 ||
    typeof data.token_type !== 'string'
  ) {
    return {
      result: { ok: false, error: OAUTH_NETWORK_ERROR('Invalid token response: missing or oversized access_token or token_type') },
      ...unusable,
    };
  }
  if (typeof data.expires_in !== 'number' || !Number.isFinite(data.expires_in) || data.expires_in <= 0 || data.expires_in > 86400) {
    return {
      result: { ok: false, error: OAUTH_NETWORK_ERROR('Invalid token response: expires_in out of acceptable range [1, 86400]') },
      ...unusable,
    };
  }

  return { result: { ok: true, data: json as OAuthTokenResponse } };
}
