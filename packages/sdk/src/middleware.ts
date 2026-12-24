import { decodeJwt } from 'jose';

import { CONFIG_INVALID_DPOP_ORIGIN, RakomiError, TOKEN_INVALID_DPOP_PROOF } from './errors.js';
import { createMemoryJtiStore } from './internal/memory-jti-store.js';
import type {
  DpopJtiHook,
  DpopVerifyOptions,
  MiddlewareOptions,
  SdkEnvironment,
  SdkError,
  TokenPayload,
  VerifyResult,
  VerifyTokenOptions,
} from './types.js';
import { DPOP_WWW_AUTHENTICATE } from './verify-dpop-binding.js';

export interface MiddlewareRequest {
  headers: Record<string, string | string[] | undefined>;
  /** HTTP method (Express/Node `req.method`). Needed to verify DPoP proofs. */
  method?: string;
  /** Request path + query as received (Express `req.originalUrl`); preferred over `url`. */
  originalUrl?: string;
  /** Request path + query (Node `req.url`). */
  url?: string;
}

export interface MiddlewareResponse {
  status(code: number): MiddlewareResponse;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
}

export type NextFunction = (error?: unknown) => void;

type VerifyTokenFn = (token: string, options?: VerifyTokenOptions) => Promise<VerifyResult<TokenPayload>>;

const BEARER_PREFIX = 'bearer ';
const DPOP_PREFIX = 'dpop ';

function headerValue(req: MiddlewareRequest, name: string): string | string[] | undefined {
  const direct = req.headers[name];
  if (direct !== undefined) return direct;
  for (const [key, value] of Object.entries(req.headers)) {
    if (key.toLowerCase() === name) return value;
  }
  return undefined;
}

/**
 * Validate `dpop.origin` once, when the middleware is built: an absolute `http:`/`https:` URL with
 * no credentials, query or fragment (a path prefix is allowed). Returns it without a trailing slash.
 * An invalid value throws `RakomiError` (`config/invalid_option`) at boot.
 */
function resolveDpopOrigin(origin: unknown): string | undefined {
  if (origin === undefined) return undefined;
  if (typeof origin !== 'string') throw new RakomiError(CONFIG_INVALID_DPOP_ORIGIN());
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    throw new RakomiError(CONFIG_INVALID_DPOP_ORIGIN());
  }
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== '' ||
    origin.includes('?') ||
    origin.includes('#')
  ) {
    throw new RakomiError(CONFIG_INVALID_DPOP_ORIGIN());
  }
  const base = `${url.origin}${url.pathname}`;
  return base.endsWith('/') ? base.slice(0, -1) : base;
}

/**
 * The absolute URL the client addressed (RFC 9449 §4.3): the configured `origin` plus the request
 * path. Never built from `Host` or `X-Forwarded-Host`, which the client chooses. Returns an empty
 * string when the path is missing — the DPoP check then fails closed (`request_context_missing`).
 */
function requestUrl(req: MiddlewareRequest, origin: string): string {
  const path = typeof req.originalUrl === 'string' ? req.originalUrl : req.url;
  if (typeof path !== 'string' || !path.startsWith('/')) return '';
  return `${origin}${path}`;
}

function hasConfirmationClaim(token: string): boolean {
  try {
    const cnf = decodeJwt(token).cnf;
    return cnf !== undefined && cnf !== null;
  } catch {
    return false;
  }
}

function formatWireError(
  sdkError: SdkError,
  verbose: boolean,
): { error: Record<string, string | undefined> } {
  if (verbose) {
    return {
      error: {
        code: sdkError.code,
        message: sdkError.message,
        docs_url: sdkError.docs_url,
        suggestion: sdkError.suggestion,
        fix_command: sdkError.fix_command,
      },
    };
  }
  return {
    error: {
      code: sdkError.code,
      message: sdkError.message,
      docs_url: sdkError.docs_url,
    },
  };
}

/**
 * Resolve whether to include verbose error details (suggestions, fix commands).
 * SECURITY: NEVER trust the Host header — a spoofed
 * `Host: localhost` in production would leak permission/role names.
 * Uses ONLY the `environmentOverride` config parameter set at SDK init time.
 * Safe default: production (non-verbose).
 */
export function resolveVerbose(_req: MiddlewareRequest, environmentOverride?: SdkEnvironment): boolean {
  if (environmentOverride) {
    return environmentOverride === 'development';
  }
  return false;
}

const BEARER_CHALLENGE = 'Bearer realm="rakomi"';
const BEARER_INVALID_TOKEN_CHALLENGE = 'Bearer realm="rakomi", error="invalid_token"';

/** `Retry-After` (seconds) on a 503 the middleware answers: the key set or the replay store was unavailable. */
const UNAVAILABLE_RETRY_AFTER_SECONDS = 5;

export function createMiddleware(
  verifyTokenFn: VerifyTokenFn,
  options?: MiddlewareOptions,
  environmentOverride?: SdkEnvironment,
): (req: MiddlewareRequest, res: MiddlewareResponse, next: NextFunction) => void {
  const dpopOrigin = resolveDpopOrigin(options?.dpop?.origin);
  const onJti: DpopJtiHook = options?.dpop?.onJti ?? createMemoryJtiStore();
  return (req, res, next) => {
    const verbose = resolveVerbose(req, environmentOverride);
    void (async () => {
      try {
        const authorization = headerValue(req, 'authorization');
        const authHeader = typeof authorization === 'string' ? authorization : undefined;
        const lowered = authHeader?.toLowerCase() ?? '';
        const isBearer = lowered.startsWith(BEARER_PREFIX);
        const isDpop = lowered.startsWith(DPOP_PREFIX);

        if (!authHeader || (!isBearer && !isDpop)) {
          const error: SdkError = {
            code: 'token/missing',
            message: 'Authorization header with Bearer token is required',
            suggestion: 'Include an Authorization header: Bearer <token>',
            docs_url: 'https://docs.rakomi.dev/sdk/errors#token-missing',
          };

          if (typeof res.setHeader === 'function') {
            res.setHeader('WWW-Authenticate', BEARER_CHALLENGE);
          }
          if (options?.onError) {
            options.onError(error, req, res);
            return;
          }

          res.status(401).json(formatWireError(error, verbose));
          return;
        }

        const token = authHeader.slice(isBearer ? BEARER_PREFIX.length : DPOP_PREFIX.length).trim();

        let dpop: DpopVerifyOptions | undefined;
        let result: VerifyResult<TokenPayload>;
        if (isDpop && dpopOrigin === undefined) {
          result = { ok: false, error: TOKEN_INVALID_DPOP_PROOF('origin_not_configured') };
        } else {
          if (isDpop && dpopOrigin !== undefined) {
            dpop = {
              proof: headerValue(req, 'dpop'),
              method: typeof req.method === 'string' ? req.method : '',
              url: requestUrl(req, dpopOrigin),
              onJti,
            };
          }
          result = await verifyTokenFn(token, dpop ? { dpop } : undefined);
        }

        if (!result.ok && isBearer && result.error.code === 'token/invalid_dpop_proof') {
          result = { ok: false, error: TOKEN_INVALID_DPOP_PROOF('scheme_downgrade') };
        }
        if (result.ok && isDpop && !hasConfirmationClaim(token)) {
          result = { ok: false, error: TOKEN_INVALID_DPOP_PROOF('scheme_mismatch') };
        }

        if (!result.ok) {
          const code = result.error.code;
          const replayStoreDown = code === 'token/invalid_dpop_proof'
            && (result.error as { details?: { reason?: string } }).details?.reason === 'replay_check_unavailable';
          const status = code === 'jwks/fetch_failed' || code === 'jwks/invalid_response' || replayStoreDown ? 503
            : code.startsWith('config/') ? 500
            : 401;
          if (status === 503 && typeof res.setHeader === 'function') {
            res.setHeader('Retry-After', String(UNAVAILABLE_RETRY_AFTER_SECONDS));
          }
          if (status === 401 && typeof res.setHeader === 'function') {
            res.setHeader(
              'WWW-Authenticate',
              code === 'token/invalid_dpop_proof' ? DPOP_WWW_AUTHENTICATE : BEARER_INVALID_TOKEN_CHALLENGE,
            );
          }
          if (options?.onError) {
            options.onError(result.error, req, res);
            return;
          }

          res.status(status).json(formatWireError(result.error, verbose));
          return;
        }

        (req as MiddlewareRequest & { auth: unknown }).auth = result.data;
        next();
      } catch {
        const error: SdkError = {
          code: 'token/internal_error',
          message: 'An internal error occurred during token verification',
          suggestion: 'This is unexpected. Please retry or contact support',
          docs_url: 'https://docs.rakomi.dev/sdk/errors#token-internal_error',
        };

        if (options?.onError) {
          options.onError(error, req, res);
          return;
        }

        res.status(500).json(formatWireError(error, verbose));
      }
    })();
  };
}
