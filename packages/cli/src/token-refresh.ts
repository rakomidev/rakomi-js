// SPDX-License-Identifier: MIT

import { CliError, EXIT, TransportError, UnreadableSuccessError } from './errors.js';
import { type FetchLike, type HttpDeps, type HttpResult, request, requestIdFromError } from './http.js';
import { resolveDpopKey } from './install-key.js';
import type { RefreshLock } from './refresh-lock.js';
import type { KeyStore, SessionStore, StoredSession } from './session.js';

interface RefreshTokenResponse {
  readonly access_token: string;
  readonly refresh_token?: string;
  readonly token_type: string;
  readonly expires_in: number;
  readonly error?: string;
}

export interface RefreshDeps {
  readonly fetchImpl: FetchLike;
  readonly timeoutMs?: number;
  /**
   * Called once, before the refresh stops with a {@link RefreshStoreError}, when the session store could not be
   * written or did not read back what was written. An unattended caller uses it to raise an alert; the CLI itself
   * reports the failure through the error message. It must not throw.
   */
  readonly onStoreFailure?: (failure: RefreshStoreFailure) => void;
  /**
   * A cross-process single-flight lock (`refresh-lock.ts`). With it, a refresh re-reads the stored session under the
   * lock and uses a session another process rotated meanwhile, instead of presenting the same refresh token twice.
   */
  readonly lock?: RefreshLock;
}

/** Which write failed: `mark` — before the refresh token was sent; `persist` — after the rotated session arrived. */
export interface RefreshStoreFailure {
  readonly stage: 'mark' | 'persist';
  readonly reason: 'write_failed' | 'read_back_mismatch';
}

/**
 * The session store could not keep the session safely, so the refresh stopped. At `persist` the old refresh token
 * stays marked as sent and is never used again, and the new tokens are dropped; the user signs in again.
 */
export class RefreshStoreError extends CliError {
  readonly failure: RefreshStoreFailure;

  constructor(failure: RefreshStoreFailure, where: string) {
    super(
      failure.stage === 'mark'
        ? `Could not refresh your session: the session store at ${where} could not be written, so the refresh was not attempted. Run \`rakomi login\` again once the store is writable.`
        : `Your session was refreshed, but the session store at ${where} did not keep the new session. The new tokens were dropped and the old refresh token will not be used again. Run \`rakomi login\` again.`,
      EXIT.NOT_LOGGED_IN,
    );
    this.name = 'RefreshStoreError';
    this.failure = failure;
  }
}

/**
 * Writes `session` and reads it back; true only when the store now holds exactly the tokens and marker written. A
 * store that throws, or returns anything else, is a failed write.
 */
function writeAndConfirm(store: SessionStore, session: StoredSession): RefreshStoreFailure['reason'] | null {
  try {
    store.write(session);
  } catch {
    return 'write_failed';
  }
  let back: StoredSession | null;
  try {
    back = store.read();
  } catch {
    return 'read_back_mismatch';
  }
  if (
    back === null ||
    back.access_token !== session.access_token ||
    back.refresh_token !== session.refresh_token ||
    back.refresh_presented_at !== session.refresh_presented_at
  ) {
    return 'read_back_mismatch';
  }
  return null;
}

function stopOnStoreFailure(deps: RefreshDeps, store: SessionStore, failure: RefreshStoreFailure): never {
  try {
    deps.onStoreFailure?.(failure);
  } catch {
  }
  throw new RefreshStoreError(failure, store.describePath());
}

/** The session without the sent-marker — what a completed or abandoned refresh leaves in the store. */
function withoutMarker(session: StoredSession): StoredSession {
  const { refresh_presented_at: _marker, ...rest } = session;
  return rest;
}

/**
 * Attempts a silent `refresh_token` grant for `session`. On success, PERSISTS the rotated session
 * (new `access_token` + rotated `refresh_token` + recomputed `expires_at`) to `sessionStore` and
 * returns the new access token. Returns `undefined` when the session cannot be refreshed: no
 * `refresh_token` on the session (a `--client`/device-grant/`--ci` session may carry one or may
 * not, depending on what the server granted), a 4xx response (`invalid_grant` — the refresh token
 * itself is expired/revoked/reused), or a malformed response body. The caller (`http.ts`'s
 * `request()`, via the `onUnauthorized` hook built once in `index.ts`) treats `undefined` as "no
 * refresh available" and falls through to the pre-existing "session expired" 401 handling.
 *
 * A TRANSIENT failure is different: a 5xx, 429 or 408 from the token endpoint, or a network error or
 * timeout, says nothing about the session — telling the user it expired and to log in again would
 * hide the real cause. Those THROW a `CliError` naming the cause (with the server's `Retry-After`
 * and request id when present); the stored session is left untouched, so the next command works
 * once the API is back.
 *
 * Deliberately built on a BARE `RefreshDeps` (no `onUnauthorized` of its own) — passing the full
 * `HttpDeps` this module's own caller was given would let a second refresh attempt recurse into a
 * THIRD refresh attempt on a refresh-endpoint 401, which can never succeed (refreshing a refresh
 * fixes nothing) and would defeat the "exactly once" contract `http.ts`'s `request()` documents.
 */
export async function refreshSession(
  deps: RefreshDeps,
  session: StoredSession,
  keys: KeyStore,
  sessionStore: SessionStore,
  now: () => number,
): Promise<{ readonly accessToken: string } | undefined> {
  if (!session.refresh_token) return undefined;
  if (!deps.lock) return refreshUnlocked(deps, session, keys, sessionStore, now);
  return deps.lock.run(async () => {
    let current: StoredSession | null;
    try {
      current = sessionStore.read();
    } catch {
      current = null;
    }
    if (
      current !== null &&
      current.refresh_token !== session.refresh_token &&
      current.access_token !== session.access_token &&
      current.refresh_presented_at === undefined
    ) {
      return { accessToken: current.access_token };
    }
    return refreshUnlocked(deps, current ?? session, keys, sessionStore, now);
  });
}

/**
 * Where this session's refresh and revocation go: a browser sign-in's to the endpoints its verified
 * metadata named (none stored: nowhere, the user signs in again; no revocation endpoint: no
 * revocation), a device-grant or `--ci` session's to the API URL. A session that does not say how it
 * was signed in (an earlier version's) goes nowhere.
 */
export function sessionEndpoints(session: StoredSession): { readonly token: string; readonly revocation?: string } | undefined {
  switch (session.sign_in) {
    case 'browser':
      if (session.token_endpoint === undefined) return undefined;
      return session.revocation_endpoint === undefined
        ? { token: session.token_endpoint }
        : { token: session.token_endpoint, revocation: session.revocation_endpoint };
    case 'device':
    case 'ci':
      return { token: `${session.api_base_url}/oauth/token`, revocation: `${session.api_base_url}/oauth/revoke` };
    default:
      return undefined;
  }
}

async function refreshUnlocked(
  deps: RefreshDeps,
  session: StoredSession,
  keys: KeyStore,
  sessionStore: SessionStore,
  now: () => number,
): Promise<{ readonly accessToken: string } | undefined> {
  if (!session.refresh_token) return undefined;
  const endpoints = sessionEndpoints(session);
  if (endpoints === undefined) return undefined;
  if (session.refresh_presented_at !== undefined) return undefined;

  const marked: StoredSession = { ...session, refresh_presented_at: now() };
  const markFailure = writeAndConfirm(sessionStore, marked);
  if (markFailure) stopOnStoreFailure(deps, sessionStore, { stage: 'mark', reason: markFailure });
  const unmark = (): void => {
    writeAndConfirm(sessionStore, withoutMarker(marked));
  };

  const dpopKey = resolveDpopKey(keys, session);
  const refreshToken: string = session.refresh_token;
  const send = (): Promise<HttpResult<RefreshTokenResponse>> =>
    request<RefreshTokenResponse>(
      { fetchImpl: deps.fetchImpl, timeoutMs: deps.timeoutMs },
      {
        method: 'POST',
        url: endpoints.token,
        noRedirects: true,
        form: {
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
          client_id: session.client_id,
        },
        dpop: dpopKey ? { key: dpopKey } : undefined,
      },
    );

  const startedAt = Date.now();
  const startedMonotonic = performance.now();
  let result: HttpResult<RefreshTokenResponse> | undefined;
  try {
    result = await send();
  } catch (err) {
    if (err instanceof UnreadableSuccessError) return undefined;
    if (!(err instanceof TransportError)) {
      unmark();
      throw notSent(err);
    }
    if (err.requestNotSent) {
      unmark();
      throw new CliError(
        `Could not refresh your session: ${err.message} You are still logged in — try again in a moment.`,
        EXIT.FAIL,
      );
    }
    result = undefined;
  }
  if (result === undefined || isRefreshRetryOnceStatus(result.status)) {
    if (Math.max(Date.now() - startedAt, performance.now() - startedMonotonic) <= REFRESH_RETRY_ONCE_DEADLINE_MS) {
      try {
        result = await send();
      } catch (err) {
        if (err instanceof UnreadableSuccessError) return undefined;
        result = undefined;
      }
    }
    if (result === undefined || !isSettledAnswer(result.status)) throw refreshOutcomeUnknown();
  }

  if (isTransientStatus(result.status)) {
    unmark();
    const retryAfter = retryAfterSeconds(result.headers.get('retry-after'));
    const wait = retryAfter !== undefined ? `in ${retryAfter}s` : 'in a moment';
    const id = requestIdFromError(result.body);
    throw new CliError(
      `Could not refresh your session: the Rakomi API is temporarily unavailable (HTTP ${result.status}). ` +
        `You are still logged in — try again ${wait}.${id ? `\nRequest ID: ${id}` : ''}`,
      EXIT.FAIL,
    );
  }
  if (result.status !== 200) {
    unmark();
    return undefined;
  }

  const token = result.body;
  if (
    typeof token.access_token !== 'string' ||
    token.access_token.length === 0 ||
    typeof token.expires_in !== 'number' ||
    !Number.isFinite(token.expires_in)
  ) {
    const carried = token as { refresh_token?: unknown; access_token?: unknown };
    await revokeUnusedToken(deps, session, carried.refresh_token, 'refresh_token');
    await revokeUnusedToken(deps, session, carried.access_token, 'access_token');
    return undefined;
  }

  const updated: StoredSession = {
    ...withoutMarker(session),
    access_token: token.access_token,
    refresh_token: token.refresh_token ?? session.refresh_token,
    token_type: token.token_type === 'DPoP' ? 'DPoP' : 'Bearer',
    expires_at: now() + token.expires_in * 1000,
  };
  const persistFailure = writeAndConfirm(sessionStore, updated);
  if (persistFailure) stopOnStoreFailure(deps, sessionStore, { stage: 'persist', reason: persistFailure });
  return { accessToken: updated.access_token };
}

/**
 * RFC 7009 revocation of a token the server issued in an answer this module cannot use. Best effort: any failure is
 * ignored (the session is already marked and never refreshed again). A token that is not a non-empty string sends
 * nothing.
 */
async function revokeUnusedToken(
  deps: RefreshDeps,
  session: StoredSession,
  token: unknown,
  tokenTypeHint: 'refresh_token' | 'access_token',
): Promise<void> {
  if (typeof token !== 'string' || token.length === 0) return;
  await revokeSessionToken({ fetchImpl: deps.fetchImpl, timeoutMs: deps.timeoutMs }, session, token, tokenTypeHint);
}

/**
 * RFC 7009 revocation of one token of `session` at the revocation endpoint the session names (a browser sign-in's
 * from its verified metadata, the API URL's for a device or `--ci` session), with its type hint. Never throws.
 * Returns `ended` on a 200 answer, `not_confirmed` on any other answer or failure, and `no_endpoint` when the
 * session names no revocation endpoint (nothing is sent).
 */
export async function revokeSessionToken(
  deps: Pick<HttpDeps, 'fetchImpl' | 'timeoutMs'>,
  session: StoredSession,
  token: string,
  tokenTypeHint: 'refresh_token' | 'access_token',
): Promise<'ended' | 'not_confirmed' | 'no_endpoint'> {
  const revocation = sessionEndpoints(session)?.revocation;
  if (revocation === undefined) return 'no_endpoint';
  try {
    const result = await request(
      { fetchImpl: deps.fetchImpl, timeoutMs: deps.timeoutMs },
      {
        method: 'POST',
        url: revocation,
        noRedirects: true,
        form: { token, token_type_hint: tokenTypeHint, client_id: session.client_id },
      },
    );
    return result.status === 200 ? 'ended' : 'not_confirmed';
  } catch {
    return 'not_confirmed';
  }
}

/** How long after sending the first refresh a lost-answer retry is still inside the server's 10 s window (matches `@rakomi/sdk-core`). */
const REFRESH_RETRY_ONCE_DEADLINE_MS = 8000;

/** A 5xx after which the server may already have rotated the token: any 5xx except 503 and 521-523 (the request never reached an origin that could rotate it). */
function isRefreshRetryOnceStatus(status: number): boolean {
  return status >= 500 && status <= 599 && status !== 503 && !(status >= 521 && status <= 523);
}

/** An answer that settles a retried refresh: a success, or any answer below 500 other than 429 and 408. */
function isSettledAnswer(status: number): boolean {
  return status < 500 && status !== 429 && status !== 408;
}

/** The refresh token was sent, no answer settled it, and it is never sent again. The mark stays. */
function refreshOutcomeUnknown(): CliError {
  return new CliError(
    'Could not refresh your session: the Rakomi API did not give a usable answer and one retry did not settle it, so the ' +
      'refresh token is not sent again. Your current access token works until it expires; then run `rakomi login`.',
    EXIT.FAIL,
  );
}

/** A refresh that failed before its token was presented, or whose answer refused it: the token was not consumed. */
function notSent(err: unknown): CliError {
  const cause = err instanceof CliError && err.message.length > 0 ? err.message : 'the request could not be made.';
  return new CliError(
    `Could not refresh your session: ${cause} The refresh token was not consumed; you are still logged in.`,
    EXIT.FAIL,
  );
}

/** 5xx, 429 and 408 mean "try again later" — never that the session is over. */
function isTransientStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 408;
}

/** `Retry-After` in delta-seconds (RFC 9110 §10.2.3); the HTTP-date form is not shown. */
function retryAfterSeconds(header: string | null): number | undefined {
  if (header === null || !/^\d+$/.test(header.trim())) return undefined;
  return Number(header.trim());
}
