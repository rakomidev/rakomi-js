/**
 * RFC 8693 Token Exchange helper.
 *
 * Higher-level wrapper around POST /oauth/token with grant_type =
 * `urn:ietf:params:oauth:grant-type:token-exchange`. Authenticates with the
 * SDK client's pre-configured `clientId` + `clientSecret` (HTTP Basic) — the
 * agent client MUST be registered with `clientType: 'agent'` and
 * `grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange']`.
 *
 * Returns a typed Result (never throws on known API failures); error classes
 * map RFC 8693 / RFC 6749 §5.2 codes for ergonomic catch-handling.
 *
 * **Server-side only** agent client_secret MUST NEVER be embedded in browser
 * or mobile client code. Agents run server-side; if you need a browser-side
 * agent flow, use CIBA.
 */
import { OAUTH_INVALID_REQUEST } from './errors.js';
import { clientBasicAuthorization } from './internal/client-basic-auth.js';
import { resolveIssuerEndpoint } from './internal/issuer-endpoints.js';
import { ISSUER_REQUEST_TIMEOUT_MS, requestSignal } from './internal/request-timeout.js';
import { appendResources, resourceValues } from './internal/resource-indicator.js';
import {
  TOKEN_EXCHANGE_ACCESS_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from './internal/shared-constants.js';
import type { SdkError, VerifyResult } from './types.js';

export interface TokenExchangeOptions {
  /** A user's currently-valid Rakomi access token (RS256 JWT). */
  subjectToken: string;
  /** Optional space-delimited or array-of-strings narrowed scope set. */
  scope?: string | string[];
  /** Optional target audience for the agent token's `aud` claim. */
  audience?: string;
  /**
   * RFC 8707 resource indicator: the API the agent token is for, or a list of them (each is sent as its
   * own `resource` parameter, in its canonical form). A value `canonicalResourceIndicator` refuses, or
   * an empty list, is refused with `oauth/invalid_request` before anything is sent. Rakomi issues a
   * token for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
}

export interface TokenExchangeResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  scope: string;
  issuedTokenType: typeof TOKEN_EXCHANGE_ACCESS_TOKEN_TYPE;
}

export class TokenExchangeError extends Error {
  readonly code: string;
  readonly description: string;
  constructor(code: string, description: string) {
    super(`${code}: ${description}`);
    this.code = code;
    this.description = description;
  }
}
/** RFC 8693 §2.2.2: the subject token is invalid, expired, revoked or not acceptable for exchange. */
export class TokenExchangeInvalidRequestError extends TokenExchangeError {
  constructor(description: string) { super('invalid_request', description); }
}
/** The tenant's plan does not include token exchange (HTTP 403 `plan_upgrade_required`; `error_uri` is the plans page). */
export class TokenExchangePlanUpgradeRequiredError extends TokenExchangeError {
  constructor(description: string) { super('plan_upgrade_required', description); }
}
export class TokenExchangeInvalidGrantError extends TokenExchangeError {
  constructor(description: string) { super('invalid_grant', description); }
}
export class TokenExchangeUnauthorizedClientError extends TokenExchangeError {
  constructor(description: string) { super('unauthorized_client', description); }
}
export class TokenExchangeInvalidScopeError extends TokenExchangeError {
  constructor(description: string) { super('invalid_scope', description); }
}
export class TokenExchangeRateLimitedError extends TokenExchangeError {
  constructor(description: string) { super('rate_limited', description); }
}
export class TokenExchangeInvalidClientError extends TokenExchangeError {
  constructor(description: string) { super('invalid_client', description); }
}

interface ExchangeContext {
  baseUrl: string;
  /** The issuer of your environment, exactly; its discovery document names the endpoints called. */
  issuer?: string;
  clientId: string;
  clientSecret: string;
}

const SUGGESTIONS: Readonly<Record<string, string>> = {
  invalid_request:
    'The subject token is not exchangeable, or the request is malformed. Confirm it is a live user access token (not an M2M, anonymous, or revoked token) and that the token types are access_token.',
  plan_upgrade_required: 'Token exchange needs the Pro plan or higher; error_uri links to the plans page.',
  invalid_grant: 'The tenant of this token cannot issue tokens right now (suspended).',
  unauthorized_client:
    "Confirm the OAuth client was registered with clientType='agent' and grantTypes=['urn:ietf:params:oauth:grant-type:token-exchange'].",
  invalid_scope:
    'Requested scope is empty after intersection with the user grant and agent allowlist. Reduce requested scopes or extend the agent allowlist.',
  rate_limited: 'Per-agent_client / per-subject-token rate limit exceeded. Slow down or increase the limit on the dashboard.',
};

function makeError(code: string, description: string): SdkError {
  return {
    code: `token_exchange/${code}`,
    message: description,
    suggestion: Object.hasOwn(SUGGESTIONS, code) ? SUGGESTIONS[code]! : 'See description; consult Starlight docs for token-exchange grant.',
    docs_url: 'https://docs.rakomi.dev/oauth/token-exchange',
  };
}

export async function exchangeTokenViaApi(
  ctx: ExchangeContext,
  options: TokenExchangeOptions,
): Promise<VerifyResult<TokenExchangeResponse>> {
  const params = new URLSearchParams();
  params.set('grant_type', TOKEN_EXCHANGE_GRANT_TYPE);
  params.set('subject_token', options.subjectToken);
  params.set('subject_token_type', TOKEN_EXCHANGE_ACCESS_TOKEN_TYPE);
  if (options.scope !== undefined) {
    const scopeStr = Array.isArray(options.scope) ? options.scope.join(' ') : options.scope;
    if (scopeStr.length > 0) params.set('scope', scopeStr);
  }
  if (options.audience !== undefined && options.audience.length > 0) {
    params.set('audience', options.audience);
  }

  const resources = resourceValues(options.resource);
  if ('refusal' in resources) return { ok: false, error: OAUTH_INVALID_REQUEST(resources.refusal) };
  appendResources(params, resources.values);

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
        code: 'token_exchange/network_error',
        message: (err as Error)?.message ?? 'Network error',
        suggestion: 'Verify Rakomi base URL is reachable and that DNS / TLS is healthy.',
        docs_url: 'https://docs.rakomi.dev/oauth/token-exchange',
      },
    };
  }

  let body: Record<string, unknown> = {};
  try {
    body = await res.json() as Record<string, unknown>;
  } catch {
  }

  if (res.ok) {
    const accessToken = body.access_token as string | undefined;
    const issuedTokenType = body.issued_token_type as string | undefined;
    const expiresIn = body.expires_in as number | undefined;
    const tokenType = body.token_type as string | undefined;
    const scope = body.scope as string | undefined;
    if (
      typeof accessToken !== 'string' ||
      issuedTokenType !== TOKEN_EXCHANGE_ACCESS_TOKEN_TYPE ||
      tokenType !== 'Bearer' ||
      typeof expiresIn !== 'number' ||
      typeof scope !== 'string'
    ) {
      return {
        ok: false,
        error: {
          code: 'token_exchange/malformed_response',
          message: 'Server returned a 200 response that does not match RFC 8693 §2.2.1 shape',
          suggestion: 'This is a server-side bug — file an issue at https://github.com/rakomidev/rakomi-js.',
          docs_url: 'https://docs.rakomi.dev/oauth/token-exchange',
        },
      };
    }
    return {
      ok: true,
      data: {
        accessToken,
        issuedTokenType: TOKEN_EXCHANGE_ACCESS_TOKEN_TYPE,
        tokenType: 'Bearer',
        expiresIn,
        scope,
      },
    };
  }

  const rawCode = (body.error as string | undefined) ?? `http_${res.status}`;
  const code = res.status === 429 && rawCode === 'invalid_request' ? 'rate_limited' : rawCode;
  const description = (body.error_description as string | undefined) ?? `HTTP ${res.status}`;
  return { ok: false, error: makeError(code, description) };
}

/**
 * Throwing variant — used by `client.tokens.exchange` per (typed errors).
 * Maps the Result to `TokenExchange*Error` instances.
 */
export async function exchangeTokenOrThrow(
  ctx: ExchangeContext,
  options: TokenExchangeOptions,
): Promise<TokenExchangeResponse> {
  const result = await exchangeTokenViaApi(ctx, options);
  if (result.ok) return result.data;
  const code = result.error.code.replace(/^token_exchange\//, '');
  switch (code) {
    case 'invalid_request': throw new TokenExchangeInvalidRequestError(result.error.message);
    case 'plan_upgrade_required': throw new TokenExchangePlanUpgradeRequiredError(result.error.message);
    case 'invalid_grant': throw new TokenExchangeInvalidGrantError(result.error.message);
    case 'unauthorized_client': throw new TokenExchangeUnauthorizedClientError(result.error.message);
    case 'invalid_scope': throw new TokenExchangeInvalidScopeError(result.error.message);
    case 'rate_limited':
      throw new TokenExchangeRateLimitedError(result.error.message);
    case 'invalid_client':
      throw new TokenExchangeInvalidClientError(result.error.message);
    default:
      throw new TokenExchangeError(code, result.error.message);
  }
}
