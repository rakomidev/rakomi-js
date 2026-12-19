
import type { AuthError, HttpClient, OAuthTokenResponse } from '@rakomi/sdk-core';
import {
  isCancelledRefreshResult,
  refreshAccessToken,
  refreshOutcomeUnknownError,
  refreshRetryOnceTriggerOf,
  refreshWithOneImmediateRetry,
} from '@rakomi/sdk-core';

import type { DpopSession } from './dpop-session.js';

/**
 * RFC 9449 / three-class client-side refresh failure taxonomy (+ network).
 *
 * `network` is every transient failure — no connection, a 503, 521–523, 429 or 408 — and also
 * any rejection that is not definitive. (Another 5xx is retried once at once; see `refreshWithDpop`.) The session is kept and retried;
 * only `invalid_refresh_token` and `invalid_dpop_proof` end it.
 */
export type DpopRefreshErrorClass =
  | 'dpop_prover_unavailable'
  | 'invalid_dpop_proof'
  | 'invalid_refresh_token'
  | 'network';

export interface DpopRefreshError {
  /** Stable machine token for the failure class. */
  class: DpopRefreshErrorClass;
  /** Full `auth/<class>` code string — parity with `@rakomi/node`'s surfacing. */
  code: `auth/${DpopRefreshErrorClass}`;
  message: string;
  /** The underlying token-endpoint failure (HTTP status, OAuth `error`, `Retry-After`), when there was one. */
  cause?: AuthError;
  /** `true` when the request was sent, its answer was lost and one immediate retry did not settle it. */
  outcomeUnknown?: boolean;
}

export type DpopRefreshResult =
  | { ok: true; tokens: OAuthTokenResponse; attachedProof: boolean }
  /** `unusableAnswerRefreshToken`: the refresh token of a 2xx the SDK cannot use (see `refreshAccessToken`). */
  | { ok: false; error: DpopRefreshError; unusableAnswerRefreshToken?: string; unusableAnswerAccessToken?: string };

export interface RefreshWithDpopInput {
  http: HttpClient;
  tokenEndpoint: string;
  refreshToken: string;
  clientId: string;
  /**
   * A first-party session: `tokenEndpoint` is `POST /v1/auth/refresh` and this publishable key is
   * sent as `X-API-Key` (see `refreshAccessToken`). The proof's `htu` is that endpoint.
   */
  firstPartyApiKey?: string;
  /** When bound, a proof is attached; absent / unbound ⇒ a plain Bearer refresh. */
  dpopSession?: DpopSession;
  /** The connectivity flag read before the send (`true` = offline): a failed send is then a request that never left. */
  offline?: boolean;
}

function err(cls: DpopRefreshErrorClass, message: string, cause?: AuthError): { ok: false; error: DpopRefreshError } {
  return { ok: false, error: { class: cls, code: `auth/${cls}`, message, ...(cause && { cause }) } };
}

function proverUnavailable(message = 'DPoP prover unavailable'): { ok: false; error: DpopRefreshError } {
  return err('dpop_prover_unavailable', message);
}

/**
 * Refresh the access token, attaching a DPoP proof IFF the session is bound.
 * Performs the single bounded nonce retry and maps every failure into the
 * three-class taxonomy. On success, re-confirms bound-truth from `token_type`.
 *
 * A 5xx other than 503 and 521–523, or a transport failure (no response arrived), is
 * retried once, immediately, with a fresh proof from the same key: the server may have
 * rotated the token before failing or before its answer was lost, and hands the rotation
 * back to an identical retry within its window. If that retry is not a
 * success or a definitive rejection, the outcome is unknown and the result is
 * `invalid_refresh_token` (cause: `REFRESH_FAILED` / `revoked` with the first
 * status, none after a transport failure) — the session ends and the token is never presented later.
 */
export async function refreshWithDpop(input: RefreshWithDpopInput): Promise<DpopRefreshResult> {
  const outcome = await refreshWithOneImmediateRetry({
    send: () => refreshWithDpopOnce(input),
    retryOnceTrigger: (r) => (!r.ok && r.error.class === 'network' && r.error.cause ? refreshRetryOnceTriggerOf({ ok: false, error: r.error.cause }) : undefined),
    isSettled: (r) => r.ok || r.error.class === 'invalid_refresh_token' || r.error.class === 'invalid_dpop_proof',
    cancelled: (r) => !r.ok && r.error.cause !== undefined && isCancelledRefreshResult({ ok: false, error: r.error.cause }),
  });
  if (outcome.uncertainAfter !== undefined) {
    const cause = refreshOutcomeUnknownError(outcome.uncertainAfter);
    const unknown = err('invalid_refresh_token', cause.code === 'REFRESH_FAILED' ? cause.message : 'refresh outcome unknown', cause);
    return { ...unknown, error: { ...unknown.error, outcomeUnknown: true } };
  }
  return outcome.result;
}

async function refreshWithDpopOnce(input: RefreshWithDpopInput): Promise<DpopRefreshResult> {
  const session = input.dpopSession;
  const bound = session?.isBound === true;

  if (!bound || !session) {
    const result = await refreshAccessToken({
      http: input.http,
      tokenEndpoint: input.tokenEndpoint,
      refreshToken: input.refreshToken,
      clientId: input.clientId,
      ...(input.firstPartyApiKey !== undefined && { firstPartyApiKey: input.firstPartyApiKey }),
      ...(input.offline !== undefined && { offline: input.offline }),
    });
    if (result.ok) {
      await session?.observeTokenType(result.tokens.token_type, false);
      return { ok: true, tokens: result.tokens, attachedProof: false };
    }
    return mapFailure(result, false);
  }

  let proof: string;
  try {
    proof = await session.resolveProof('POST', input.tokenEndpoint);
  } catch (e) {
    return proverUnavailable(e instanceof Error ? e.message : 'DPoP prover threw');
  }
  if (!proof) return proverUnavailable('DPoP prover returned an empty proof');

  let result = await refreshAccessToken({
    http: input.http,
    tokenEndpoint: input.tokenEndpoint,
    refreshToken: input.refreshToken,
    clientId: input.clientId,
    ...(input.firstPartyApiKey !== undefined && { firstPartyApiKey: input.firstPartyApiKey }),
    ...(input.offline !== undefined && { offline: input.offline }),
    dpopProof: proof,
  });

  if (!result.ok && result.dpopNonce !== undefined) {
    let retryProof: string;
    try {
      retryProof = await session.resolveProof('POST', input.tokenEndpoint, { nonce: result.dpopNonce });
    } catch (e) {
      return proverUnavailable(e instanceof Error ? e.message : 'DPoP prover threw on nonce retry');
    }
    if (!retryProof) return proverUnavailable('DPoP prover returned an empty proof on nonce retry');
    result = await refreshAccessToken({
      http: input.http,
      tokenEndpoint: input.tokenEndpoint,
      refreshToken: input.refreshToken,
      clientId: input.clientId,
      ...(input.firstPartyApiKey !== undefined && { firstPartyApiKey: input.firstPartyApiKey }),
      ...(input.offline !== undefined && { offline: input.offline }),
      dpopProof: retryProof,
    });
  }

  if (result.ok) {
    await session.observeTokenType(result.tokens.token_type, true);
    return { ok: true, tokens: result.tokens, attachedProof: true };
  }
  return mapFailure(result, true);
}

/** Map a `refreshAccessToken` failure into the three-class taxonomy. */
function mapFailure(
  result: {
    ok: false;
    error: AuthError;
    dpopNonce?: string;
    dpopProofRejected?: boolean;
    unusableAnswerRefreshToken?: string;
    unusableAnswerAccessToken?: string;
  },
  attachedProof: boolean,
): { ok: false; error: DpopRefreshError; unusableAnswerRefreshToken?: string; unusableAnswerAccessToken?: string } {
  const message = 'message' in result.error ? result.error.message : 'refresh failed';
  if (attachedProof && (result.dpopProofRejected || result.dpopNonce !== undefined)) {
    return err('invalid_dpop_proof', message, result.error);
  }
  if (result.error.code === 'REFRESH_FAILED' && (result.error.reason === 'revoked' || result.error.reason === 'expired')) {
    const failure = err('invalid_refresh_token', message, result.error);
    return {
      ...failure,
      ...(result.unusableAnswerRefreshToken !== undefined ? { unusableAnswerRefreshToken: result.unusableAnswerRefreshToken } : {}),
      ...(result.unusableAnswerAccessToken !== undefined ? { unusableAnswerAccessToken: result.unusableAnswerAccessToken } : {}),
    };
  }
  return err('network', message, result.error);
}
