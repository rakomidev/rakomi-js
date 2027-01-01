/**
 * Typed auth-error discriminated union.
 *
 * Single source of truth — both `@rakomi/react` and `@rakomi/react-native` re-export
 * this type so consumer code is portable across platforms.
 *
 * Forward-compatible additions:
 * - 'biometric_cancelled' | 'biometric_lockout' | 'biometric_not_enrolled' | 'biometric_unavailable'
 * are added to REFRESH_FAILED reasons via SdkError reasons in the platform shim, NOT here —
 * this type stays platform-neutral.
 *
 * Every variant carries an optional `requestId` — the server's per-request correlation id (same
 * id the API logs and returns via `X-Request-Id`), when the failed call's response body carried
 * one. Present on any error built from an actual HTTP response; absent for a purely local error
 * (a network failure, config validation, an OAuth redirect-callback error with no response body
 * to read). Never fabricated — a caller can hand it back to Rakomi support for log correlation.
 *
 * `REFRESH_FAILED` and `CODE_EXCHANGE_FAILED` built from a token-endpoint response also carry the
 * HTTP `status` and the RFC 6749 §5.2 `oauthError` code the server sent. For `REFRESH_FAILED`,
 * `reason` tells the app what happened to the session:
 * - `'expired'` / `'revoked'` — the session is over; the SDK has cleared it. This includes a 2xx
 *   refresh response the SDK cannot read (`status` is the 2xx): the server already rotated the
 *   refresh token, so the SDK never sends it again. It also includes a refresh whose outcome is
 *   unknown (`status` is a 5xx other than 503 and 521–523, or absent when no response arrived): the
 *   SDK retried once at once, the retry did not settle it, and the server may already have rotated
 *   the token.
 * - `'network'` — a failure the runtime may retry: a 503, 521–523, 429 or 408 (the session is kept;
 *   `retryAfterMs` is the server's `Retry-After` when it sent one), or, from a single request, a 5xx
 *   or no response, which the runtimes retry once at once before deciding.
 * - `'storage_unavailable'` (React Native) — the device's secure storage does not answer now. Nothing was
 *   sent or deleted, the session is kept and the runtime reads again later.
 */
export type AuthError =
  | {
      code: 'REFRESH_FAILED';
      reason: 'expired' | 'revoked' | 'network' | 'storage_unavailable';
      message: string;
      requestId?: string;
      /** HTTP status of the token-endpoint response, when the server answered. */
      status?: number;
      /** RFC 6749 §5.2 `error` code from the response body, when present. */
      oauthError?: string;
      /** Server `Retry-After` in milliseconds (RFC 9110 §10.2.3), when sent. */
      retryAfterMs?: number;
      /**
       * `true` when the request provably never left (offline before the send, connection refused, DNS failure):
       * the refresh token was not presented, the session is kept and the same token is retried later.
       */
      requestNotSent?: boolean;
      /**
       * `true` when the caller's own `signal` cancelled the request; never retried. Without `requestNotSent` the
       * request had been sent: the server may have rotated the refresh token, so the outcome is unknown and the
       * token must not be presented again (see `refreshWithOneImmediateRetry`). A 5xx `status` next to it does not
       * prove the token unused; a 4xx does. With `requestNotSent` nothing was sent and the session is kept.
       */
      cancelled?: boolean;
    }
  | { code: 'OAUTH_CALLBACK_ERROR'; oauthError: string; description: string; requestId?: string }
  | { code: 'TENANT_SUSPENDED'; reason: string; appealUrl?: string; requestId?: string }
  | { code: 'CSRF_MISMATCH'; message: string; requestId?: string }
  | {
      code: 'CODE_EXCHANGE_FAILED';
      message: string;
      requestId?: string;
      /** HTTP status of the token-endpoint response, when the server answered. */
      status?: number;
      /** RFC 6749 §5.2 `error` code from the response body, when present. */
      oauthError?: string;
    }
  | { code: 'SIGN_IN_FAILED'; message: string; requestId?: string }
  | {
      /**
       * The server answered 429: too many requests for this call (for a sign-in code or link, a new one
       * cannot be requested yet). `retryAfterMs` is how long to wait: the `Retry-After` header, else the
       * response body's `details.retryAfter` seconds; absent when the server gave neither. The answer does
       * not depend on whether the address has an account.
       */
      code: 'RATE_LIMITED';
      message: string;
      requestId?: string;
      retryAfterMs?: number;
      /**
       * `'resend_cooldown'` when a sign-in code was requested for the same address or number moments ago
       * (server code `ratelimit/resend_cooldown`): no new code was sent and the one already sent stays valid,
       * so ask the user to enter it; `retryAfterMs` is the time left before a new one can be requested.
       * Absent for any other 429.
       */
      reason?: 'resend_cooldown';
    }
  | {
      /**
       * The SDK's configuration is wrong. From a first-party refresh: the server refused the
       * publishable key (`invalid_api_key`, `api_key_over_plan_limit`, …); the session is kept and
       * the runtime does not retry the refresh on its own — the next `getToken()`, reconnect or
       * focus tries again.
       */
      code: 'INVALID_CONFIG';
      message: string;
      requestId?: string;
      /** HTTP status of the response, when a server answered. */
      status?: number;
      /** The error code the server sent (`invalid_api_key`, …), when it sent one. */
      oauthError?: string;
    }
  | {
      /**
       * A magic link was not used to sign in: `not_requested` — this device did not ask for it;
       * `request_expired` — it asked too long ago; `other_account` — the link is for another
       * address than the one asked for; `account_switch_declined` — it would replace a different
       * signed-in account and the app did not confirm. Ask for a new link.
       */
      code: 'MAGIC_LINK_REFUSED';
      reason: 'not_requested' | 'request_expired' | 'other_account' | 'account_switch_declined';
      message: string;
      requestId?: string;
      /**
       * Set when the session the link created was refused but its logout was NOT sent, because the
       * headers presenting its access token could not be built (a DPoP proof). The session then lives
       * until it expires. The value is the reason.
       */
      sessionNotEnded?: string;
    }
  | { code: 'NETWORK_ERROR'; message: string; requestId?: string }
  | { code: 'PROVIDER_ERROR'; message: string; requestId?: string }
  | {
      /**
       * The environment requires a bot challenge (Cloudflare Turnstile) on this call and refused it:
       * `missing` — no `turnstileToken` was sent; `invalid` — the token did not verify (expired,
       * already used, or solved for another site or action), solve a new one; `unavailable` — the
       * check cannot run right now, try again shortly.
       */
      code: 'BOT_CHALLENGE_FAILED';
      reason: 'missing' | 'invalid' | 'unavailable';
      message: string;
      requestId?: string;
    };

/** Extract a display-safe message from any AuthError variant. */
export function getErrorMessage(error: AuthError): string {
  if (error.code === 'OAUTH_CALLBACK_ERROR') return error.description;
  if (error.code === 'TENANT_SUSPENDED') return error.reason;
  if ('message' in error) return error.message;
  return 'An unexpected error occurred';
}
