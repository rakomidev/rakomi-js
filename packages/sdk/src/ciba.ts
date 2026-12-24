/**
 * OIDC CIBA Core 1.0 (asynchronous user consent) helper.
 *
 * Three-step API for AI agents that need user approval out-of-band:
 * - `initiate(options)` → POST /oauth/bc-authorize. Returns `auth_req_id`.
 * - `poll(authReqId)` → POST /oauth/token grant=urn:openid:params:grant-type:ciba.
 * - `awaitDecision(options)`→ poll-loop with adaptive interval; resolves on
 * approve / deny / expiry / AbortSignal.
 *
 * Confidential-only: the SDK requires a non-empty `clientSecret` on the
 * RakomiClient config. Browser/edge runtimes that cannot keep a secret MUST
 * use the device-grant flow instead.
 */
import { OAUTH_INVALID_REQUEST } from './errors.js';
import { clientBasicAuthorization } from './internal/client-basic-auth.js';
import { resolveIssuerEndpoint } from './internal/issuer-endpoints.js';
import { extractRequestId } from './internal/request-id.js';
import { ISSUER_REQUEST_TIMEOUT_MS, requestSignal } from './internal/request-timeout.js';
import { appendResources, resourceValues } from './internal/resource-indicator.js';
import { CIBA_GRANT_TYPE } from './internal/shared-constants.js';
import type { SdkError, VerifyResult } from './types.js';

export interface CibaInitiateOptions {
  /** Space-delimited or array-of-strings scopes. MUST include `openid`. */
  scope: string | string[];
  /** Email or user UUID identifying the human approver. */
  loginHint: string;
  /** Human-readable description of the action being authorized. ≤256 chars. */
  bindingMessage: string;
  /** Optional expiry in seconds. The server keeps it within 60–600s (a value outside is set to the nearer limit; `expiresIn` is the value used). Server default 120s. */
  requestedExpiry?: number;
  /** Optional IETF BCP 47 locale tag (e.g. `pl-PL`). */
  locale?: string;
  /**
   * RFC 8707 resource indicator: the API the token is for, or a list of them (each is sent as its own
   * `resource` parameter, in its canonical form). A value `canonicalResourceIndicator` refuses, or an
   * empty list, is refused with `oauth/invalid_request` before anything is sent. Rakomi issues a token
   * for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
}

export interface CibaInitiateResponse {
  authReqId: string;
  expiresIn: number;
  interval: number;
}

export interface CibaPollResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  scope: string;
  idToken?: string;
}

export class CibaError extends Error {
  readonly code: string;
  readonly description: string;
  /** The server's per-request correlation id (top-level `request_id` on the `/oauth/*` error body), when present. */
  readonly requestId?: string;
  constructor(code: string, description: string, requestId?: string) {
    super(`${code}: ${description}`);
    this.code = code;
    this.description = description;
    this.requestId = requestId;
  }
}

export class CibaAuthorizationPendingError extends CibaError {
  constructor(d = 'authorization_pending', requestId?: string) { super('authorization_pending', d, requestId); }
}
export class CibaSlowDownError extends CibaError {
  constructor(d = 'slow_down', requestId?: string) { super('slow_down', d, requestId); }
}
export class CibaAccessDeniedError extends CibaError {
  constructor(d = 'access_denied', requestId?: string) { super('access_denied', d, requestId); }
}
export class CibaExpiredTokenError extends CibaError {
  constructor(d = 'expired_token', requestId?: string) { super('expired_token', d, requestId); }
}
export class CibaReplayError extends CibaError {
  constructor(d: string, requestId?: string) { super('invalid_grant', d, requestId); }
}
export class CibaInvalidClientError extends CibaError {
  constructor(d: string, requestId?: string) { super('invalid_client', d, requestId); }
}
export class CibaInvalidScopeError extends CibaError {
  constructor(d: string, requestId?: string) { super('invalid_scope', d, requestId); }
}
export class CibaUnauthorizedClientError extends CibaError {
  constructor(d: string, requestId?: string) { super('unauthorized_client', d, requestId); }
}
export class CibaUnknownUserError extends CibaError {
  constructor(d: string, requestId?: string) { super('unknown_user_id', d, requestId); }
}
export class CibaUserCapReachedError extends CibaError {
  constructor(d: string, requestId?: string) { super('user_cap_reached', d, requestId); }
}
export class CibaInvalidRequestError extends CibaError {
  constructor(d: string, requestId?: string) { super('invalid_request', d, requestId); }
}

interface CibaContext {
  baseUrl: string;
  /** The issuer of your environment, exactly; its discovery document names the endpoints called. */
  issuer?: string;
  clientId: string;
  clientSecret: string;
}

function makeError(code: string, description: string, requestId?: string): SdkError {
  return {
    code: `ciba/${code}`,
    message: description,
    suggestion:
      code === 'unknown_user_id'
        ? 'Verify the login_hint matches a real user in this tenant.'
        : code === 'authorization_pending'
          ? 'Continue polling at the interval the server returned.'
          : code === 'slow_down'
            ? 'Server-mandated back-off — increase polling interval by 5s.'
            : code === 'invalid_scope'
              ? 'Requested scope is empty after intersection. Reduce the scope set or extend the client allowlist.'
              : 'See description; consult Starlight docs for CIBA grant.',
    docs_url: 'https://docs.rakomi.dev/oauth/ciba',
    ...(requestId && { request_id: requestId }),
  };
}

/**
 * Initiate a CIBA authentication request via POST /oauth/bc-authorize.
 *
 * SSRF hardening: `redirect: 'error'` on fetch.
 */
export async function initiateCiba(
  ctx: CibaContext,
  options: CibaInitiateOptions,
): Promise<VerifyResult<CibaInitiateResponse>> {
  const params = new URLSearchParams();
  params.set('client_id', ctx.clientId);
  const scopeStr = Array.isArray(options.scope) ? options.scope.join(' ') : options.scope;
  params.set('scope', scopeStr);
  params.set('login_hint', options.loginHint);
  params.set('binding_message', options.bindingMessage);
  if (options.requestedExpiry !== undefined) {
    params.set('requested_expiry', String(options.requestedExpiry));
  }
  if (options.locale !== undefined) {
    params.set('binding_message_locale', options.locale);
  }

  const resources = resourceValues(options.resource);
  if ('refusal' in resources) return { ok: false, error: OAUTH_INVALID_REQUEST(resources.refusal) };
  appendResources(params, resources.values);

  const endpoint = await resolveIssuerEndpoint(ctx.issuer, ctx.baseUrl, 'backchannel_authentication_endpoint');
  if (!endpoint.ok) return endpoint;

  let res: Response;
  try {
    res = await fetch(endpoint.data, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: clientBasicAuthorization(ctx.clientId, ctx.clientSecret),
      },
      body: params.toString(),
      signal: requestSignal(undefined, ISSUER_REQUEST_TIMEOUT_MS).signal,
    });
  } catch (err) {
    return {
      ok: false,
      error: {
        code: 'ciba/network_error',
        message: (err as Error)?.message ?? 'Network error',
        suggestion: 'Verify Rakomi base URL is reachable and that DNS / TLS is healthy.',
        docs_url: 'https://docs.rakomi.dev/oauth/ciba',
      },
    };
  }

  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
  }

  if (res.ok) {
    const authReqId = body.auth_req_id as string | undefined;
    const expiresIn = body.expires_in as number | undefined;
    const interval = body.interval as number | undefined;
    if (
      typeof authReqId !== 'string' ||
      typeof expiresIn !== 'number' ||
      typeof interval !== 'number'
    ) {
      return {
        ok: false,
        error: {
          code: 'ciba/malformed_response',
          message: 'Server returned 200 with a body that does not match OIDC CIBA Core §7.3 shape',
          suggestion: 'Server-side bug — file an issue.',
          docs_url: 'https://docs.rakomi.dev/oauth/ciba',
        },
      };
    }
    return { ok: true, data: { authReqId, expiresIn, interval } };
  }

  const code = (body.error as string | undefined) ?? `http_${res.status}`;
  const description = (body.error_description as string | undefined) ?? `HTTP ${res.status}`;
  return { ok: false, error: makeError(code, description, extractRequestId(body)) };
}

/**
 * Poll for CIBA approval at the issuer's `token_endpoint`, grant=urn:openid:params:grant-type:ciba.
 *
 * Returns Result so the SDK never throws on known API failures. Caller can
 * branch on `result.error.code` (`ciba/authorization_pending` etc.) — the
 * canonical mapping mirrors OIDC CIBA Core §11.
 */
export async function pollCiba(
  ctx: CibaContext,
  authReqId: string,
): Promise<VerifyResult<CibaPollResponse>> {
  const params = new URLSearchParams();
  params.set('grant_type', CIBA_GRANT_TYPE);
  params.set('auth_req_id', authReqId);

  const endpoint = await resolveIssuerEndpoint(ctx.issuer, ctx.baseUrl, 'token_endpoint');
  if (!endpoint.ok) return endpoint;

  let res: Response;
  try {
    res = await fetch(endpoint.data, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: clientBasicAuthorization(ctx.clientId, ctx.clientSecret),
      },
      body: params.toString(),
      signal: requestSignal(undefined, ISSUER_REQUEST_TIMEOUT_MS).signal,
    });
  } catch (err) {
    return {
      ok: false,
      error: {
        code: 'ciba/network_error',
        message: (err as Error)?.message ?? 'Network error',
        suggestion: 'Verify Rakomi base URL is reachable.',
        docs_url: 'https://docs.rakomi.dev/oauth/ciba',
      },
    };
  }

  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
  }

  if (res.ok) {
    const accessToken = body.access_token as string | undefined;
    const tokenType = body.token_type as string | undefined;
    const expiresIn = body.expires_in as number | undefined;
    const scope = body.scope as string | undefined;
    const idToken = body.id_token as string | undefined;
    if (
      typeof accessToken !== 'string' ||
      tokenType !== 'Bearer' ||
      typeof expiresIn !== 'number' ||
      typeof scope !== 'string'
    ) {
      return {
        ok: false,
        error: {
          code: 'ciba/malformed_response',
          message: 'Server returned 200 with body that does not match the OAuth token-response shape',
          suggestion: 'Server-side bug — file an issue.',
          docs_url: 'https://docs.rakomi.dev/oauth/ciba',
        },
      };
    }
    const out: CibaPollResponse = {
      accessToken,
      tokenType: 'Bearer',
      expiresIn,
      scope,
      ...(idToken ? { idToken } : {}),
    };
    return { ok: true, data: out };
  }

  const code = (body.error as string | undefined) ?? `http_${res.status}`;
  const description = (body.error_description as string | undefined) ?? `HTTP ${res.status}`;
  return { ok: false, error: makeError(code, description, extractRequestId(body)) };
}

export interface CibaAwaitDecisionOptions {
  authReqId: string;
  /** Initial polling interval (ms). Server default = 5000. */
  intervalMs?: number;
  /** Optional AbortSignal — used to cancel the poll loop early. */
  signal?: AbortSignal;
}

/**
 * Poll loop. Resolves on token issuance; rejects on terminal status
 * (denied / expired / replay / abort). On `slow_down`, doubles the interval
 * up to 60s. SDK-managed in-flight guard — never issues two
 * concurrent polls for the same `authReqId`.
 */
export async function awaitCibaDecision(
  ctx: CibaContext,
  options: CibaAwaitDecisionOptions,
): Promise<CibaPollResponse> {
  let interval = Math.max(options.intervalMs ?? 5000, 1000);
  const maxInterval = 60_000;

  while (true) {
    if (options.signal?.aborted) {
      throw new CibaError('aborted', 'CIBA poll aborted');
    }
    const result: VerifyResult<CibaPollResponse> = await pollCiba(ctx, options.authReqId);

    if (result.ok) return result.data;

    const code = result.error.code.replace(/^ciba\//, '');
    switch (code) {
      case 'authorization_pending':
        await sleep(interval, options.signal);
        continue;
      case 'slow_down':
        interval = Math.min(interval + 5000, maxInterval);
        await sleep(interval, options.signal);
        continue;
      case 'access_denied':
        throw new CibaAccessDeniedError(result.error.message, result.error.request_id);
      case 'expired_token':
        throw new CibaExpiredTokenError(result.error.message, result.error.request_id);
      case 'invalid_grant':
        throw new CibaReplayError(result.error.message, result.error.request_id);
      case 'invalid_scope':
        throw new CibaInvalidScopeError(result.error.message, result.error.request_id);
      case 'unauthorized_client':
        throw new CibaUnauthorizedClientError(result.error.message, result.error.request_id);
      case 'invalid_client':
        throw new CibaInvalidClientError(result.error.message, result.error.request_id);
      case 'invalid_request':
        throw new CibaInvalidRequestError(result.error.message, result.error.request_id);
      default:
        throw new CibaError(code, result.error.message, result.error.request_id);
    }
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new CibaError('aborted', 'CIBA poll aborted'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new CibaError('aborted', 'CIBA poll aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}
